//! The control plane service: coordinates, never computes on or holds
//! protected data, and is not a cryptographic trust anchor. Trust results
//! are rebuilt from signed evidence and trusted keys.

use std::path::Path;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

use postgres::GenericClient;

use encompute_ir::{Code, Error, Result};
use encompute_privacy::{Checkpoint, Entry, Genesis, LedgerView};
use encompute_verification::ServiceSigner;

use crate::anchor::{open_store, Anchor, AnchorStore};
use crate::audit::{self, AuditDraft, Outcome};
use crate::authn::{Authenticator, Principal};
use crate::config::{AnchorConfig, Config, Env, MetricsAccess};
use crate::db::{db_err, Db};
use crate::log::LogLine;
use crate::metrics::Metrics;
use crate::transport::{HttpTransport, MessageTransport};

/// The context of one API call.
pub struct Ctx {
    pub principal: Principal,
    pub request_id: String,
}

impl Ctx {
    pub fn actor(&self) -> &str {
        &self.principal.id
    }

    pub fn draft(
        &self,
        action: &'static str,
        resource_type: &'static str,
        resource_id: &str,
        result: Outcome,
    ) -> AuditDraft {
        AuditDraft::new(
            &self.principal.id,
            &self.request_id,
            action,
            resource_type,
            resource_id,
            result,
        )
    }
}

pub struct Control {
    pub env: Env,
    pub service_id: String,
    pub db: Db,
    pub auth: Authenticator,
    pub signer: ServiceSigner,
    pub anchor: Anchor,
    pub metrics: Metrics,
    pub transport: Box<dyn MessageTransport>,
    pub audit_every: u64,
    /// Who may read `/metrics`.
    pub metrics_access: MetricsAccess,
    /// Ledgers this process created whose creation committed but whose
    /// anchoring failed (an anchor-store outage): the checkpoint the call
    /// itself computed, anchored again by the background tick. The memory is
    /// the process's own, which a database writer cannot touch; a crash
    /// loses it, and the operator then anchors the ledger deliberately
    /// (`anchor_unanchored`).
    pub pending_genesis: std::sync::Mutex<std::collections::BTreeMap<String, Checkpoint>>,
    /// The one of them that was tried last.
    pending_last: std::sync::Mutex<String>,
    /// Set when [`Control::enforce`] found the database undoing a
    /// transition the anchor holds: the first alarm's message. While set,
    /// every request (but `/live`, `/metrics`, `/v1/info`) is refused
    /// (ENC2202) and `/ready` answers 503. Cleared only by a restart (whose
    /// start-up check refuses a database that still undoes the anchor).
    pub latch: std::sync::Mutex<Option<String>>,
    /// Negatives a call found undone in its own commit-to-anchor window and
    /// refused (never acknowledged): tolerated by [`Control::enforce`] until
    /// the retry commits them again. Process memory.
    pub refused_negatives: std::sync::Mutex<std::collections::BTreeSet<String>>,
    /// The newest audit event this process has checked: the chain must keep
    /// it. Process memory, which a database writer cannot touch, so it
    /// covers events the anchor does not hold yet.
    pub audit_seen: std::sync::Mutex<AuditSeen>,
    /// The running check of the whole audit chain. Process memory.
    pub audit_recheck: std::sync::Mutex<AuditRecheck>,
    /// The audit alarm was raised, and no complete pass has found the chain
    /// whole since: `/ready` answers 503. Apart from the pass itself, so that
    /// `/ready` never waits for one.
    pub audit_alarmed: std::sync::atomic::AtomicBool,
    /// When the background work last got through; `None` until it runs.
    pub background: std::sync::Mutex<Option<Background>>,
    /// The background tasks that fail, each since when.
    pub failing: std::sync::Mutex<std::collections::BTreeMap<String, std::time::Instant>>,
    /// The recipients messages did not reach. Process memory.
    pub deliveries: std::sync::Mutex<crate::ops::Deliveries>,
    /// The assets that only their row shows as revoked: since when, or `None`
    /// once the log named them.
    unrecorded: std::sync::Mutex<std::collections::BTreeMap<String, Option<std::time::Instant>>>,
    /// A revocation has not reached its key broker for [`STALLED_AFTER`].
    pub undelivered: std::sync::atomic::AtomicBool,
    /// Which revocations wait for their key broker, as the signed audit
    /// events say. Process memory, filled from the checked chain.
    pub revocations: std::sync::Mutex<crate::ops::Revocations>,
    /// The database did not store an audit event since the start.
    pub suppressed: std::sync::atomic::AtomicBool,
    /// The last look at the newest audit events took over [`SLOW_CHECK`].
    pub audit_slow: std::sync::atomic::AtomicBool,
    /// An event that must not be forgotten waits for a checkpoint: the next
    /// one is made at once, however few events there are.
    pub checkpoint_owed: std::sync::atomic::AtomicBool,
}

/// Audit events (position, hash) this process checked up to.
#[derive(Clone)]
pub struct AuditSeen {
    last: (i64, String),
    /// The one before `last`: an event committed while `last` was being
    /// checked is learned only afterwards, and lies after this one.
    before: (i64, String),
}

impl Default for AuditSeen {
    fn default() -> Self {
        let genesis = (0, audit::GENESIS.to_owned());
        Self {
            last: genesis.clone(),
            before: genesis,
        }
    }
}

/// When the background thread last completed its work.
#[derive(Clone, Copy)]
pub struct Background {
    /// The last whole round of tasks.
    pub round: std::time::Instant,
    /// The last look at the audit chain that came to a result, good or bad,
    /// with the pass over the whole chain getting on.
    pub audit: std::time::Instant,
    /// When no audit checkpoint was overdue last (or one was refused with an
    /// alarm).
    pub checkpoint: std::time::Instant,
    /// The last whole round of message deliveries.
    pub deliveries: std::time::Instant,
}

/// The background work is stuck when it has not got through for this long:
/// `/ready` answers 503 then.
pub const STALLED_AFTER: std::time::Duration = std::time::Duration::from_secs(300);
/// How long an asset is shown as revoked by its row only before the log names
/// it.
const UNRECORDED_AFTER: std::time::Duration = std::time::Duration::from_secs(60);

/// A look at the newest audit events reads a few rows: one that takes longer
/// than this is held up in the database, and operations wait meanwhile.
const SLOW_CHECK: std::time::Duration = std::time::Duration::from_secs(5);

/// Runs `f`; a panic in it is an error, not the end of the thread.
fn caught(f: impl FnOnce() -> Result<()>) -> Result<()> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f))
        .unwrap_or_else(|_| Err(Error::new(Code::Remote, "stopped by a panic (see stderr)")))
}

/// The state of [`Control::recheck_audit`].
#[derive(Default)]
pub struct AuditRecheck {
    pass: audit::Recheck,
    /// When the last complete pass ended.
    done: Option<std::time::Instant>,
    /// When the pass under way began.
    began: Option<std::time::Instant>,
    /// What the last pass found, until one finds the chain whole again: no
    /// checkpoint is signed meanwhile.
    broken: Option<String>,
}

/// The time between two passes over the audit chain.
const RECHECK_EVERY: std::time::Duration = std::time::Duration::from_secs(60);
/// The ranges of events one step of a pass reads: 5000 events a tick.
const RECHECK_CHUNKS: usize = 5;

/// Whether a pass over `events` that began `ago` takes far longer than one
/// does (about 2.5 s for each 5000 events, the pauses included): it is slowed
/// down or made to fail. Messages are delivered in a thread of their own, so
/// that a key broker that does not answer is not mistaken for it. Its steps then no longer count as looks at the
/// chain.
fn overdue(ago: std::time::Duration, events: i64) -> bool {
    let steps = u64::try_from(events / 5000).unwrap_or(0) + 1;
    ago > std::time::Duration::from_secs(steps.saturating_mul(4).saturating_add(120))
}

pub fn rollback(what: &str, detail: impl std::fmt::Display) -> Error {
    Error::new(
        Code::PrivacyLedger,
        format!("{what} STATE ROLLBACK: {detail}. STARTUP REFUSED: restore the missing entries, or run `encompute-control recover` (see docs/deployment.md)"),
    )
}

/// A rollback found while the service runs: the operation is refused (and
/// nothing is anchored).
pub fn runtime_rollback(what: &str, detail: impl std::fmt::Display) -> Error {
    Error::new(
        Code::PrivacyLedger,
        format!("{what} STATE ROLLBACK: {detail}. REFUSED: the database no longer extends the state anchor; stop the service, then restore the missing entries or run `encompute-control recover` (see docs/deployment.md)"),
    )
}

/// The background tasks that write to the state anchor what waits for it.
const ANCHOR_TASKS: [&str; 2] = ["anchor", "anchor_ledgers"];

/// Nothing the anchor recorded of a privacy ledger may be missing from the
/// database, and one it froze stays frozen. `rolled_back` words the error.
fn check_ledgers(
    c: &mut impl postgres::GenericClient,
    a: &crate::anchor::StateAnchor,
    rolled_back: &dyn Fn(&str, String) -> Error,
) -> Result<()> {
    // All of them: an operator has to know what recovery will freeze, and what
    // it cannot help with.
    let (mut rolled, mut changed) = (vec![], vec![]);
    for (asset, cp) in &a.ledgers {
        let Some(view) = read_ledger(c, asset)? else {
            // A frozen ledger whose asset the database does not hold
            // either cannot be spent (asset IDs are never reissued).
            if a.frozen.contains(asset) && revoked_status(c, asset)?.is_none() {
                continue;
            }
            rolled.push(format!("the privacy ledger of {asset} is missing"));
            continue;
        };
        let view = match view {
            Ok(v) => v,
            Err(e) => {
                changed.push(format!("the privacy ledger of {asset} cannot be read: {e}"));
                continue;
            }
        };
        if let Err(e) = view.verify() {
            changed.push(format!("the privacy ledger of {asset}: {}", e.message));
        } else if let Err(e) = view.extends(cp) {
            rolled.push(format!("the privacy ledger of {asset}: {}", e.message));
        }
    }
    let changed = (!changed.is_empty()).then(|| {
        format!(
            "{}. Its entries were changed in the database: recovery does not repair that, restore them from a backup first",
            changed.join("; ")
        )
    });
    match (rolled.is_empty(), changed) {
        (true, None) => {}
        (true, Some(c)) => return Err(Error::new(Code::PrivacyLedger, c)),
        (false, c) => {
            rolled.extend(c);
            return Err(rolled_back("PRIVACY", rolled.join("; ")));
        }
    }
    // A ledger the anchor froze stays frozen, whatever the database says.
    for asset in &a.frozen {
        let row = c
            .query_opt(
                "SELECT frozen_reason FROM privacy_ledgers WHERE asset_id = $1",
                &[asset],
            )
            .map_err(db_err)?;
        if let Some(r) = row {
            if r.get::<_, Option<String>>(0).is_none() {
                return Err(rolled_back(
                    "FREEZE",
                    format!("the privacy ledger of {asset} was frozen, but the database shows it spendable"),
                ));
            }
        }
    }
    Ok(())
}

/// Whether `e` says that a rollback was found, and not that the anchor's store
/// failed, which has the same code.
fn is_rollback(e: &Error) -> bool {
    e.code == Code::PrivacyLedger && e.message.contains("STATE ROLLBACK")
}

/// Which audit events a recovery keeps without a valid signature.
struct AuditTerms {
    /// The last event written before events were signed, and its hash.
    unsigned_to: i64,
    unsigned_root: String,
    /// Whether that rests on the operator's word.
    confirmed: bool,
    /// Later ones whose signature was destroyed.
    lost: audit::Ranges,
    /// The chain's last event, and whether the anchored one is missing.
    head: i64,
    rewound: bool,
}

/// The ranges of lost signatures the state anchor holds: past this, one
/// range from the first to the last (a valid signature within it is still
/// served as valid).
const MAX_LOST_RANGES: usize = 1000;

/// A recovery that cannot go on with this database: nothing was written.
fn recovery_refused(detail: impl std::fmt::Display) -> Error {
    Error::new(
        Code::TrustEvidence,
        format!("RECOVERY REFUSED: {detail} (see docs/deployment.md)"),
    )
}

/// The error every request gets once the control plane is latched.
pub fn latched(first: &str) -> Error {
    Error::new(
        Code::PrivacyLedger,
        format!("CONTROL PLANE LATCHED after a STATE ROLLBACK was found while running: {first}. Every request is refused until the database is restored (or `encompute-control recover` is run) and the service restarted"),
    )
}

/// The security-negative transitions one call committed (see
/// [`Control::anchor_negatives`]): the IDs its own transaction wrote.
#[derive(Debug, Default, Clone)]
pub struct Negatives {
    pub revoked: Vec<String>,
    pub disabled_services: Vec<String>,
    pub disabled_users: Vec<String>,
    pub ended_jobs: Vec<String>,
    pub withdrawn_grants: Vec<String>,
    pub removed_memberships: Vec<String>,
    pub removed_roles: Vec<String>,
}

impl Negatives {
    pub fn is_empty(&self) -> bool {
        self.revoked.is_empty()
            && self.disabled_services.is_empty()
            && self.disabled_users.is_empty()
            && self.ended_jobs.is_empty()
            && self.withdrawn_grants.is_empty()
            && self.removed_memberships.is_empty()
            && self.removed_roles.is_empty()
    }
}

/// The control plane's signing key: from the configured secret file; in
/// development, created next to a directory anchor on first start.
pub fn load_signer(cfg: &Config) -> Result<ServiceSigner> {
    if let Some(f) = &cfg.signing_key_file {
        return ServiceSigner::from_file(&cfg.service_id, f);
    }
    if cfg.env.is_production() {
        return Err(Error::new(
            Code::InsecureConfiguration,
            "production mode needs ENCOMPUTE_SIGNING_KEY_FILE",
        ));
    }
    let AnchorConfig::Dir(d) = &cfg.anchor else {
        return Err(Error::new(
            Code::InsecureConfiguration,
            "set ENCOMPUTE_SIGNING_KEY_FILE",
        ));
    };
    let p = d.join("development-signing.key");
    if !p.exists() {
        std::fs::create_dir_all(d)
            .map_err(|e| Error::new(Code::Artifact, format!("{}: {e}", d.display())))?;
        let s = ServiceSigner::generate(&cfg.service_id)?;
        write_secret(
            &p,
            encompute_verification::hex(s.seed().as_ref()).as_bytes(),
        )?;
    }
    ServiceSigner::from_file(&cfg.service_id, &p)
}

fn write_secret(p: &Path, b: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(p)
        .and_then(|mut f| f.write_all(b))
        .map_err(|e| Error::new(Code::Artifact, format!("{}: {e}", p.display())))
}

impl Control {
    /// Connects, migrates, opens the anchor and refuses to start on any
    /// rollback of privacy or audit state.
    pub fn start(cfg: &Config) -> Result<Self> {
        let db = Db::connect(&cfg.database_url)?;
        db.migrate()?;
        let signer = load_signer(cfg)?;
        let store = open_store(&cfg.anchor)?;
        let mut c = Self::with_parts(
            cfg.env,
            &cfg.service_id,
            db,
            Authenticator::new(
                cfg.env,
                &cfg.service_id,
                cfg.oidc.clone(),
                cfg.dev_token_secret.clone(),
            )
            .with_max_token_lifetime(cfg.max_token_lifetime_secs),
            signer,
            store,
            None,
            cfg.audit_checkpoint_every,
        )?;
        c.metrics_access = cfg.metrics.clone();
        Ok(c)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_parts(
        env: Env,
        service_id: &str,
        db: Db,
        auth: Authenticator,
        signer: ServiceSigner,
        store: Box<dyn AnchorStore>,
        transport: Option<Box<dyn MessageTransport>>,
        audit_every: u64,
    ) -> Result<Self> {
        let (anchor, existed) = Anchor::open(store, &signer)?;
        let transport = transport.unwrap_or_else(|| {
            Box::new(HttpTransport::new(
                ServiceSigner::from_seed(signer.id(), &signer.seed()).expect("valid ID"),
            ))
        });
        let c = Self {
            env,
            service_id: service_id.into(),
            db,
            auth,
            signer,
            anchor,
            metrics: Metrics::default(),
            transport,
            audit_every: audit_every.max(1),
            metrics_access: MetricsAccess::default_for(env),
            pending_genesis: Default::default(),
            pending_last: Default::default(),
            latch: Default::default(),
            refused_negatives: Default::default(),
            audit_seen: Default::default(),
            audit_recheck: Default::default(),
            audit_alarmed: Default::default(),
            failing: Default::default(),
            deliveries: Default::default(),
            unrecorded: Default::default(),
            undelivered: Default::default(),
            revocations: Default::default(),
            suppressed: Default::default(),
            audit_slow: Default::default(),
            checkpoint_owed: Default::default(),
            background: Default::default(),
        };
        c.ensure_self_registered()?;
        c.verify_state(existed)?;
        if !existed {
            // A fresh deployment: write the initial anchor now, so any later
            // start compares against it.
            c.anchor.update(&c.signer, |a| {
                a.audit_unsigned_to = Some(0);
                a.audit_unsigned_root = Some(audit::GENESIS.into());
            })?;
        }
        c.begin_audit_signing()?;
        c.note_anchor_size();
        c.alarm_unanchored_ledgers("startup");
        crate::anchor::warn_if_large(&c.service_id, "startup", c.anchor.bytes());
        c.warn_legacy_service_admins()?;
        LogLine::new(&c.service_id, "started")
            .field("anchor", c.anchor.describe())
            .field("env", format!("{:?}", c.env))
            .emit();
        Ok(c)
    }

    /// Sets the `encompute_anchor_bytes` gauge to the anchor's serialized
    /// size as last loaded or written (every write measures it).
    pub fn note_anchor_size(&self) {
        self.metrics.set(
            "encompute_anchor_bytes",
            "all",
            i64::try_from(self.anchor.bytes()).unwrap_or(i64::MAX),
        );
    }

    /// The `/metrics` exposition, with the gauges read at scrape time.
    pub fn render_metrics(&self) -> String {
        self.note_anchor_size();
        if let Some(b) = self.background() {
            for (name, at) in [
                ("encompute_background_age_seconds", b.round),
                ("encompute_audit_check_age_seconds", b.audit),
                ("encompute_audit_checkpoint_overdue_seconds", b.checkpoint),
            ] {
                let age = i64::try_from(at.elapsed().as_secs()).unwrap_or(i64::MAX);
                self.metrics.set(name, "all", age);
            }
        }
        self.metrics.render()
    }

    /// Service accounts that still hold security_admin (granted before the
    /// role was refused to services) are accepted in 0.3.x, loudly: a
    /// warning log line naming them, one audit event per affected
    /// organization per start (only when there are any) and the
    /// `encompute_legacy_service_admins` gauge. They never count as a
    /// policy's second pair of eyes. Refused from 0.4.0.
    pub fn warn_legacy_service_admins(&self) -> Result<Vec<serde_json::Value>> {
        let accounts = {
            let mut c = self.db.conn()?;
            crate::ops::legacy_service_admins(&mut *c, None)?
        };
        self.metrics.set(
            "encompute_legacy_service_admins",
            "all",
            accounts.len() as i64,
        );
        if accounts.is_empty() {
            return Ok(accounts);
        }
        let label = |a: &serde_json::Value| {
            format!(
                "{}/{}",
                a["organization"].as_str().unwrap_or(""),
                a["id"].as_str().unwrap_or("")
            )
        };
        LogLine::new(&self.service_id, "legacy_service_admins")
            .field("count", accounts.len())
            .field(
                "service_accounts",
                accounts.iter().map(label).collect::<Vec<_>>().join(","),
            )
            .field(
                "action",
                format!(
                    "remove security_admin from these service accounts (POST /v1/organizations/{{organization}}/memberships/remove {{\"principal\": ID, \"role\": \"security_admin\"}}): accepted with this warning in 0.3.x, refused from {}",
                    crate::ops::LEGACY_SERVICE_ADMINS_REFUSED_FROM
                ),
            )
            .emit();
        let mut by_org: std::collections::BTreeMap<String, Vec<String>> = Default::default();
        for a in &accounts {
            by_org
                .entry(a["organization"].as_str().unwrap_or("").to_owned())
                .or_default()
                .push(a["id"].as_str().unwrap_or("").to_owned());
        }
        self.db.tx(|t| {
            for (org, ids) in &by_org {
                // Audit references are at most 256 bytes: as many IDs as
                // fit (the count is always exact).
                let mut listed = String::new();
                for id in ids {
                    let sep = usize::from(!listed.is_empty());
                    if listed.len() + sep + id.len() > 256 {
                        break;
                    }
                    if sep == 1 {
                        listed.push('+');
                    }
                    listed.push_str(id);
                }
                audit::append(
                    t,
                    &self.signer,
                    AuditDraft::new(
                        &self.service_id,
                        "startup",
                        "security.legacy_service_admins",
                        "organization",
                        org,
                        Outcome::Allowed,
                    )
                    .org(org)
                    .r#ref("count", ids.len().to_string())
                    .r#ref("service_accounts", listed)
                    .r#ref(
                        "refused_from",
                        crate::ops::LEGACY_SERVICE_ADMINS_REFUSED_FROM,
                    ),
                )?;
            }
            Ok(())
        })?;
        Ok(accounts)
    }

    /// Opens for `recover` without refusing on a rollback (that is what
    /// recovery repairs).
    pub fn for_recovery(
        cfg: &Config,
        db: Db,
        signer: ServiceSigner,
        store: Box<dyn AnchorStore>,
    ) -> Result<Self> {
        let (anchor, _) = Anchor::open(store, &signer)?;
        Ok(Self {
            env: cfg.env,
            service_id: cfg.service_id.clone(),
            db,
            auth: Authenticator::new(cfg.env, &cfg.service_id, vec![], None),
            transport: Box::new(HttpTransport::new(
                ServiceSigner::from_seed(signer.id(), &signer.seed()).expect("valid ID"),
            )),
            signer,
            anchor,
            metrics: Metrics::default(),
            audit_every: cfg.audit_checkpoint_every.max(1),
            metrics_access: MetricsAccess::Closed,
            pending_genesis: Default::default(),
            pending_last: Default::default(),
            latch: Default::default(),
            refused_negatives: Default::default(),
            audit_seen: Default::default(),
            audit_recheck: Default::default(),
            audit_alarmed: Default::default(),
            failing: Default::default(),
            deliveries: Default::default(),
            unrecorded: Default::default(),
            undelivered: Default::default(),
            revocations: Default::default(),
            suppressed: Default::default(),
            audit_slow: Default::default(),
            checkpoint_owed: Default::default(),
            background: Default::default(),
        })
    }

    /// The control plane's own service account (so its messages and
    /// requests verify like any other service's).
    fn ensure_self_registered(&self) -> Result<()> {
        self.db.tx(|t| {
            let pk = self.signer.public_key_hex();
            let existing = t
                .query_opt(
                    "SELECT public_key FROM service_accounts WHERE id = $1",
                    &[&self.service_id],
                )
                .map_err(db_err)?;
            match existing {
                Some(r) if r.get::<_, String>(0) == pk => Ok(()),
                Some(_) => Err(Error::new(
                    Code::InsecureConfiguration,
                    format!(
                        "service account {} is registered with another key: this is not the same control plane (wrong signing key file?)",
                        self.service_id
                    ),
                )),
                None => {
                    t.execute(
                        "INSERT INTO service_accounts (id, organization_id, kind, public_key, status)
                         VALUES ($1, NULL, 'control', $2, 'active')",
                        &[&self.service_id, &pk],
                    )
                    .map_err(db_err)?;
                    Ok(())
                }
            }
        })
    }

    /// The database must extend the anchor: nothing anchored may be missing,
    /// and no anchored security-negative transition (freeze, revocation,
    /// disable, cancellation, approval withdrawal, membership or role
    /// removal) may be undone.
    pub fn verify_state(&self, anchor_existed: bool) -> Result<()> {
        let a = self.anchor.snapshot();
        let mut conn = self.db.conn()?;
        // One state of the database throughout: a service that writes
        // meanwhile does not make its own chain look broken.
        let mut tx = conn
            .build_transaction()
            .isolation_level(postgres::IsolationLevel::RepeatableRead)
            .read_only(true)
            .start()
            .map_err(db_err)?;
        let c = &mut tx;
        let unsigned_to = match a.audit_unsigned_to {
            Some(n) => n,
            None => audit::last_unsigned(&mut *c)?,
        };
        // The anchored event has to be among the very rows that are checked:
        // a query of its own could be answered differently.
        // The same holds for the last unsigned one.
        let anchored = (a.audit_seq, a.audit_root.clone());
        let old_end = a.audit_unsigned_to.zip(a.audit_unsigned_root.clone());
        let want = std::iter::once(anchored).chain(old_end.clone()).collect();
        let mut revocations = crate::ops::Revocations::default();
        // An event of a revocation that no checkpoint covers yet: owed again
        // after a restart.
        let mut owed = false;
        let ((seq, root), missing) = audit::verify_holding(
            &mut *c,
            0,
            audit::GENESIS,
            Some(
                &audit::EventKey::new(&self.signer, unsigned_to)
                    .with_lost(a.audit_signatures_lost.clone()),
            ),
            &want,
            None,
            &mut |e| {
                owed |= e.seq > a.audit_seq && crate::ops::Revocations::revokes(e);
                if e.seq > unsigned_to {
                    revocations.see(e);
                } else {
                    revocations.see_unsigned(e);
                }
            },
        )?;
        if !anchor_existed {
            let spent: i64 = c
                .query_one("SELECT count(*) FROM privacy_entries", &[])
                .map_err(db_err)?
                .get(0);
            if seq > 0 || spent > 0 {
                return Err(rollback(
                    "ANCHOR",
                    format!(
                        "the database holds {seq} audit events and {spent} privacy entries but the state anchor ({}) is missing",
                        self.anchor.describe()
                    ),
                ));
            }
            return Ok(());
        }
        if let Some((n, _)) = old_end.filter(|e| missing.contains(e)) {
            return Err(rollback(
                "AUDIT",
                format!(
                    "audit event {n}, the last one from before events were signed, is missing or not the one the anchor recorded"
                ),
            ));
        }
        if !missing.is_empty() {
            // An older database can also have lost spending, or undone a
            // revocation: name them, as they are what the operator has to
            // know before a recovery.
            let plain = |what: &str, detail: String| {
                Error::new(
                    Code::PrivacyLedger,
                    format!("; {what} STATE ROLLBACK: {detail}"),
                )
            };
            let undone: String = [
                check_ledgers(&mut *c, &a, &plain),
                check_negatives(&mut *c, &a, &|_| false, &plain, None),
            ]
            .into_iter()
            .filter_map(|r| r.err().filter(|e| e.code == Code::PrivacyLedger))
            // Also a changed ledger, which is no rollback.
            .map(|e| format!("; {}", e.message.trim_start_matches("; ")))
            .collect();
            return Err(rollback(
                "AUDIT",
                format!(
                    "the anchor recorded audit event {} but the database's chain ends at {seq} or differs{undone}",
                    a.audit_seq
                ),
            ));
        }
        check_ledgers(&mut *c, &a, &rollback)?;
        check_negatives(&mut *c, &a, &|_| false, &rollback, None)?;
        self.note_audit_seen(seq, root);
        *self.revocations() = revocations;
        self.checkpoint_owed.fetch_or(owed, Relaxed);
        Ok(())
    }

    /// The first start of 0.3.7 on a deployment that did not sign its audit
    /// events: anchors the chain as it stands and the position up to which
    /// events carry no signature, with that event's hash, in one update.
    /// Nothing proves who wrote those events, so they stay marked as not
    /// individually signed; every later one must be signed. Done once: the
    /// position never moves up. The first signed event says so; it is written
    /// before the anchor is, so an interrupted start leaves the unsigned
    /// events closed off by it.
    fn begin_audit_signing(&self) -> Result<()> {
        let mut unrecorded = vec![];
        let mut began = None;
        self.anchor.try_update(&self.signer, |a| {
            began = None;
            if a.audit_unsigned_to.is_some() {
                return Ok(false);
            }
            let anchored = a.audit_seq;
            let (unsigned_to, root, cp) = self.db.tx(|t| {
                t.query_one("SELECT seq FROM audit_head WHERE id FOR UPDATE", &[])
                    .map_err(db_err)?;
                // The position and its hash come from the very rows that are
                // checked: a query of its own could be answered differently,
                // and the operator compares them with the backup.
                let anchor = (a.audit_seq, a.audit_root.clone());
                let chain = audit::survey(t, &self.signer, &[anchor.clone()].into())?;
                if !chain.found.contains(&anchor) {
                    return Err(rollback(
                        "AUDIT",
                        format!("the anchored audit event {anchored} is missing or differs"),
                    ));
                }
                let (n, root) = chain.unsigned_end.clone();
                if let Some((_, bad)) = chain.not_signed.last().filter(|(_, b)| *b > n) {
                    return Err(rollback(
                        "AUDIT",
                        format!("audit event {bad} is not signed by this control plane, but an earlier one is"),
                    ));
                }
                self.say_signing_started(t, n, &root, anchored)?;
                // From the end of the chain just checked, whatever the
                // database shows of it now.
                let cp = audit::checkpoint_extending(
                    t,
                    &self.signer,
                    chain.head.0,
                    &chain.head.1,
                    &audit::EventKey::new(&self.signer, n),
                    &Default::default(),
                    None,
                )?;
                Ok((n, root, cp))
            })?;
            // Revocations that no event mentions: only a row said so.
            unrecorded = {
                let known = self.revocations();
                let r = a.revoked.iter().filter(|x| !known.mentions(x));
                r.cloned().collect()
            };
            a.revoked_unrecorded.extend(unrecorded.iter().cloned());
            a.audit_unsigned_to = Some(unsigned_to);
            a.audit_unsigned_root = Some(root.clone());
            a.audit_seq = cp.seq;
            a.audit_root = cp.root;
            began = Some((unsigned_to, root, anchored));
            Ok(true)
        })?;
        let Some((unsigned_to, root, anchored)) = began else {
            return Ok(());
        };
        LogLine::new(&self.service_id, "audit_signing_started")
            .field("unsigned_to", unsigned_to)
            .field("unsigned_root", root)
            .field("previously_anchored", anchored)
            .emit();
        self.say_unrecorded(unrecorded);
        // Looks at the events just written.
        self.watch_audit()
    }

    /// Names assets that only their row shows as revoked, each once.
    fn say_unrecorded(&self, assets: Vec<String>) {
        if assets.is_empty() {
            return;
        }
        LogLine::new(&self.service_id, "revocations_without_record")
            .field("assets", assets.join(","))
            .field(
                "action",
                "the database shows these assets as revoked, but no signed or anchored audit event says that anyone revoked them: ask their owners. An owner who did revokes the asset again, and its key broker is told",
            )
            .emit();
        let mut seen = self.unrecorded.lock().unwrap_or_else(|p| p.into_inner());
        seen.extend(assets.into_iter().map(|x| (x, None)));
    }

    /// Names the assets marked in the anchor as revoked by their row only,
    /// once they have been for a minute: another process may have revoked one
    /// a moment ago, and its event is not read yet.
    fn watch_unrecorded(&self) {
        let marked = self.anchor.with_state(|a| a.revoked_unrecorded.clone());
        let now = std::time::Instant::now();
        let due: Vec<String> = {
            let mut seen = self.unrecorded.lock().unwrap_or_else(|p| p.into_inner());
            seen.retain(|x, _| marked.contains(x));
            for x in marked {
                seen.entry(x).or_insert(Some(now));
            }
            let late = |t: &std::time::Instant| now.duration_since(*t) >= UNRECORDED_AFTER;
            seen.iter()
                .filter(|(_, since)| since.as_ref().is_some_and(late))
                .map(|(x, _)| x.clone())
                .collect()
        };
        self.say_unrecorded(due);
    }

    /// The assets already named by the log line `revocations_without_record`
    /// (tests).
    #[doc(hidden)]
    pub fn unrecorded_named(&self) -> Vec<String> {
        let seen = self.unrecorded.lock().unwrap_or_else(|p| p.into_inner());
        seen.iter()
            .filter(|(_, since)| since.is_none())
            .map(|(x, _)| x.clone())
            .collect()
    }

    /// Those not yet named have been marked for a minute longer (tests).
    #[doc(hidden)]
    pub fn unrecorded_waited(&self) {
        let mut seen = self.unrecorded.lock().unwrap_or_else(|p| p.into_inner());
        for t in seen.values_mut().flatten() {
            *t = t.checked_sub(UNRECORDED_AFTER).unwrap_or(*t);
        }
    }

    /// The first signed event after unsigned ones, unless it is there: it says
    /// where they end, and the revocations that wait are named after it.
    fn say_signing_started(
        &self,
        t: &mut postgres::Transaction<'_>,
        unsigned_to: i64,
        root: &str,
        anchored: i64,
    ) -> Result<()> {
        let said = t
            .query_opt(
                "SELECT 1 FROM audit_events WHERE seq > $1 AND action = 'audit.signing.started' LIMIT 1",
                &[&unsigned_to],
            )
            .map_err(db_err)?;
        if said.is_some() {
            return Ok(());
        }
        audit::append(
            t,
            &self.signer,
            AuditDraft::new(
                &self.service_id,
                "startup",
                "audit.signing.started",
                "audit",
                "chain",
                Outcome::Succeeded,
            )
            .r#ref("unsigned_to", unsigned_to.to_string())
            .r#ref("unsigned_root", root.to_owned())
            .r#ref("previously_anchored", anchored.to_string()),
        )?;
        self.note_waiting(t)
    }

    /// What checks the audit events' signatures. An anchor without the
    /// position (none is left after start-up) accepts no unsigned event.
    pub fn audit_key(&self) -> audit::EventKey {
        self.anchor.with_state(|a| self.audit_key_of(a))
    }

    fn audit_key_of(&self, a: &crate::anchor::StateAnchor) -> audit::EventKey {
        audit::EventKey::new(&self.signer, a.audit_unsigned_to.unwrap_or(0))
            .with_lost(a.audit_signatures_lost.clone())
    }

    /// Where a check that has to come across all of `written` starts: the
    /// newest checked event before them.
    fn audit_base(&self, written: &crate::db::Written) -> (i64, String) {
        let seen = self.audit_seen();
        match written.first() {
            Some((seq, _)) if *seq <= seen.before.0 => AuditSeen::default().last,
            Some((seq, _)) if *seq <= seen.last.0 => seen.before,
            _ => seen.last,
        }
    }

    /// The limits of a running check from event `from` to the head.
    fn audit_limits(&self, from: i64) -> audit::Limits {
        let head = self.audit_seen().last.0.max(self.db.newest_written());
        audit::Limits::for_events(head.saturating_sub(from))
    }

    fn audit_seen(&self) -> AuditSeen {
        self.audit_seen
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn note_audit_seen(&self, seq: i64, hash: String) {
        let mut g = self.audit_seen.lock().unwrap_or_else(|p| p.into_inner());
        if seq > g.last.0 {
            g.before = std::mem::replace(&mut g.last, (seq, hash));
        }
    }

    /// Checks the events written since the last look (links, hashes and
    /// signatures), that the newest one seen then is still there, and that
    /// every event this process committed since is one of them.
    pub fn watch_audit(&self) -> Result<()> {
        let key = self.audit_key();
        let written = self.db.written();
        let (from, root) = self.audit_base(&written);
        let mut must = written.clone();
        must.insert(self.audit_seen().last);
        let limits = self.audit_limits(from);
        let began = std::time::Instant::now();
        let mut new = vec![];
        let r = self.db.tx(|t| {
            new.clear();
            limits.apply(t)?;
            t.query_one("SELECT seq FROM audit_head WHERE id FOR UPDATE", &[])
                .map_err(db_err)?;
            let (end, missing) = audit::verify_holding(
                t,
                from,
                &root,
                Some(&key),
                &must,
                Some(&limits),
                &mut |e| {
                    if crate::ops::Revocations::concerns(e) {
                        new.push(e.clone());
                    }
                },
            )?;
            audit::none_missing(&missing)?;
            Ok(end)
        });
        let slow = began.elapsed() > SLOW_CHECK;
        if slow && !self.audit_slow.swap(true, Relaxed) {
            LogLine::new(&self.service_id, "audit_check_slow")
                .field("seconds", began.elapsed().as_secs())
                .emit();
        }
        self.audit_slow.store(slow, Relaxed);
        let (seq, root) = r?;
        self.note_audit_seen(seq, root);
        {
            let mut known = self.revocations();
            new.iter().for_each(|e| known.see(e));
        }
        self.db.forget_written(&written);
        // An event the database refused to store is in no chain, and its
        // operation was refused; but someone suppresses them.
        match self.db.take_dropped() {
            Some(why) => {
                self.suppressed.store(true, Relaxed);
                Err(Error::new(Code::TrustEvidence, why))
            }
            None => Ok(()),
        }
    }

    /// Looks at the newest events now, for an asset in the database whose
    /// registration none of those read so far mentions. What it finds wrong is
    /// said like in the background, and does not stop the caller.
    pub(crate) fn read_new_events(&self, asset: &str) -> Result<()> {
        let known = self
            .db
            .conn()?
            .query_opt("SELECT 1 FROM assets WHERE id = $1", &[&asset])
            .map_err(db_err)?;
        if known.is_none() {
            return Ok(());
        }
        if let Err(e) = self.watch_audit() {
            if e.code == Code::TrustEvidence {
                self.rollback_alarm("audit", &e.message);
            }
        }
        Ok(())
    }

    /// One step of the check that goes over the whole chain again while the
    /// service runs, so that an event changed or removed after it was
    /// checked is noticed without a restart: a pass begins a minute after
    /// the last one ended, and each tick reads up to 5000 events of it.
    /// Until a pass finds the chain whole again, a broken one is not
    /// checkpointed.
    fn recheck_audit(&self) -> Result<()> {
        let mut g = self.lock_recheck();
        if !g.pass.running() && g.done.is_some_and(|d| d.elapsed() < RECHECK_EVERY) {
            return Ok(());
        }
        let (key, seen) = (self.audit_key(), self.audit_seen().last);
        if !g.pass.running() {
            g.began = None;
        }
        let began = *g.began.get_or_insert_with(std::time::Instant::now);
        let limits = audit::Limits::for_events(0);
        let r = self
            .db
            .tx(|t| g.pass.step(t, &key, seen.clone(), RECHECK_CHUNKS, &limits));
        match &r {
            Ok(false) => {
                if overdue(began.elapsed(), g.pass.until()) {
                    return Err(Error::new(
                        Code::Remote,
                        "the check of the whole audit chain takes far longer than it should",
                    ));
                }
            }
            Ok(true) => {
                g.done = Some(std::time::Instant::now());
                g.broken = None;
                self.audit_alarmed.store(false, Relaxed);
            }
            Err(e) if e.code == Code::TrustEvidence => {
                g.done = None;
                g.broken = Some(e.message.clone());
            }
            Err(_) => {}
        }
        r.map(|_| ())
    }

    /// Checks the whole audit chain again, now ([`Self::tick`] does so in
    /// steps).
    pub fn recheck_audit_now(&self) -> Result<()> {
        self.lock_recheck().done = None;
        loop {
            self.recheck_audit()?;
            if !self.lock_recheck().pass.running() {
                return Ok(());
            }
        }
    }

    fn lock_recheck(&self) -> std::sync::MutexGuard<'_, AuditRecheck> {
        self.audit_recheck.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Explicit recovery after a detected rollback. Ledgers behind the
    /// anchor are **frozen**: treated as exhausted, so spending the
    /// database forgot can never be spent again; ledgers the anchor froze
    /// before are frozen again; a ledger whose row the database lost (its
    /// asset still held) is re-created frozen. A rewound audit chain is recorded as a
    /// gap. Anchored revocations, disables, job cancellations, approval
    /// withdrawals, membership removals and role removals the database
    /// forgot are applied again. All of it is audited, then the
    /// anchor is re-signed.
    ///
    /// Audit events without a valid signature are accepted only when the
    /// anchored hash of the last one, or a checkpoint this control plane
    /// signed, covers them. A backup from before the first start of 0.3.7 may end
    /// after its last checkpoint: `audit_head`, its last event's position
    /// and hash, then has to be given by the operator, who read it from the
    /// backup. Whenever it is given, the chain must hold exactly that event.
    pub fn recover(
        &self,
        operator: &str,
        audit_head: Option<&(i64, String)>,
    ) -> Result<Vec<String>> {
        let mut a = self.anchor.snapshot();
        let mut notes = vec![];
        let mut frozen = vec![];
        {
            let mut c = self.db.conn()?;
            for (asset, cp) in &a.ledgers {
                let behind = match load_ledger(&mut *c, asset)? {
                    None => true,
                    Some(v) => v.extends(cp).is_err(),
                };
                if behind {
                    frozen.push((
                        asset.clone(),
                        cp.clone(),
                        "rolled back behind anchored entry",
                    ));
                }
            }
            for asset in &a.frozen {
                if frozen.iter().any(|(x, _, _)| x == asset) {
                    continue;
                }
                let unfrozen = c
                    .query_opt(
                        "SELECT 1 FROM privacy_ledgers WHERE asset_id = $1 AND frozen_reason IS NULL",
                        &[asset],
                    )
                    .map_err(db_err)?
                    .is_some();
                if unfrozen {
                    let cp =
                        a.ledgers
                            .get(asset)
                            .cloned()
                            .unwrap_or(encompute_privacy::Checkpoint {
                                seq: 0,
                                root: String::new(),
                            });
                    frozen.push((asset.clone(), cp, "frozen in the state anchor at entry"));
                }
            }
        }
        let terms = self.db.tx(|t| {
            // Checked before anything is written, with the head locked until
            // the recovery's own events follow what was checked: an event
            // this control plane did not sign, and nothing covers, stops the
            // recovery (it is never signed here to repair it). A chain
            // restored from before events were signed moves the position
            // down, so what follows is signed.
            let terms = self.unsigned_audit(t, &a, audit_head)?;
            if a.audit_unsigned_to.is_none() && terms.unsigned_to > 0 {
                notes.push(format!(
                    "audit chain: events up to {} carry no signature and stay marked as not individually signed",
                    terms.unsigned_to
                ));
            }
            // A backup from before events were signed: signing begins anew.
            if terms.unsigned_to > 0 {
                self.say_signing_started(
                    t,
                    terms.unsigned_to,
                    &terms.unsigned_root,
                    a.audit_seq,
                )?;
            }
            for (asset, cp, why) in &frozen {
                let reason = format!("{why} {} (root {}); frozen by {operator}", cp.seq, cp.root);
                let updated = t
                    .execute(
                        "UPDATE privacy_ledgers SET frozen_reason = $2 WHERE asset_id = $1",
                        &[asset, &reason],
                    )
                    .map_err(db_err)?;
                // The database lost the ledger's row but still holds the
                // asset: the row is re-created, frozen (see
                // `recreate_frozen_ledger`). Without the asset nothing can
                // spend it (asset IDs are never reissued) and the anchor's
                // freeze holds.
                let recreated =
                    updated == 0 && recreate_frozen_ledger(t, asset, &reason)?.is_some();
                let mut d = AuditDraft::new(
                    operator,
                    "recovery",
                    "privacy.ledger.frozen",
                    "asset",
                    asset,
                    Outcome::Succeeded,
                )
                .r#ref("anchored_seq", cp.seq.to_string())
                .r#ref("anchored_root", cp.root.clone());
                if recreated {
                    d = d.r#ref("ledger", "recreated_missing_row");
                }
                audit::append(t, &self.signer, d)?;
                notes.push(if recreated {
                    format!(
                        "privacy ledger {asset}: missing from the database; re-created frozen (treated as exhausted; its original budget is unknown)"
                    )
                } else {
                    format!("privacy ledger {asset}: frozen (treated as exhausted)")
                });
            }
            // What the chain that was checked holds decides, not a query of
            // its own.
            if terms.rewound {
                audit::append(
                    t,
                    &self.signer,
                    AuditDraft::new(
                        operator,
                        "recovery",
                        "audit.gap.recorded",
                        "audit",
                        "chain",
                        Outcome::Succeeded,
                    )
                    .r#ref("anchored_seq", a.audit_seq.to_string())
                    .r#ref("anchored_root", a.audit_root.clone()),
                )?;
                notes.push(format!(
                    "audit chain: events after {} were lost; the gap is recorded",
                    terms.head
                ));
            }
            if terms.confirmed {
                audit::append(
                    t,
                    &self.signer,
                    AuditDraft::new(
                        operator,
                        "recovery",
                        "audit.unsigned.confirmed",
                        "audit",
                        "chain",
                        Outcome::Succeeded,
                    )
                    .r#ref("unsigned_to", terms.unsigned_to.to_string())
                    .r#ref("unsigned_root", terms.unsigned_root.clone()),
                )?;
                notes.push(format!(
                    "audit chain: the unsigned events up to {} are kept on {operator}'s word that the backup holds them",
                    terms.unsigned_to
                ));
            }
            if let (Some((first, _)), Some((_, last))) = (terms.lost.first(), terms.lost.last()) {
                if terms.lost != a.audit_signatures_lost {
                    let count: i64 = terms.lost.iter().map(|(x, y)| y - x + 1).sum();
                    audit::append(
                        t,
                        &self.signer,
                        AuditDraft::new(
                            operator,
                            "recovery",
                            "audit.signatures.lost",
                            "audit",
                            "chain",
                            Outcome::Succeeded,
                        )
                        .r#ref("first", first.to_string())
                        .r#ref("last", last.to_string())
                        .r#ref("events", count.to_string()),
                    )?;
                    notes.push(format!(
                        "audit chain: the signatures of {count} events from {first} to {last} are missing or damaged; the events are kept, because the state anchor or a signed checkpoint covers them, and are marked signature_lost"
                    ));
                }
            }
            // The keys the assets were registered with, for the revocations
            // applied again below.
            let mut known = crate::ops::Revocations::default();
            let key = audit::EventKey::new(&self.signer, terms.unsigned_to)
                .with_lost(terms.lost.clone());
            audit::verify_holding(
                t,
                0,
                audit::GENESIS,
                Some(&key),
                &Default::default(),
                None,
                &mut |e| {
                    if e.seq > terms.unsigned_to {
                        known.see(e);
                    } else {
                        known.see_unsigned(e);
                    }
                },
            )?;
            *self.revocations() = known;
            Ok(terms)
        })?;
        // Revocations the restored database forgot are applied again: the
        // asset is revoked, jobs not yet running fail, the broker is told.
        // So is one the database still shows, but whose events were lost: no
        // event says any more that its key broker is to be told.
        // One that only a row of the database showed is not: nobody is known to
        // have revoked the asset, and a key broker destroys the key for good.
        // An anchor from before 0.3.7 does not say which those are (its first
        // start works that out, and may not have come yet): the events do,
        // unless some were lost. Then nothing is sent, and an operator asks.
        if a.audit_unsigned_to.is_none() {
            let unmentioned: Vec<String> = {
                let known = self.revocations();
                let r = a.revoked.iter().filter(|x| !known.mentions(x));
                r.cloned().collect()
            };
            if !terms.rewound {
                a.revoked_unrecorded.extend(unmentioned);
            } else if !unmentioned.is_empty() {
                notes.push(format!(
                    "revoked in the state anchor, but no audit event that is left says that anyone revoked them; ask their owners before you revoke a key in a key broker: {}",
                    unmentioned.join(", ")
                ));
            }
        }
        let recorded = a.recorded_revocations();
        let mut gone: Vec<&str> = vec![];
        let mut held: Vec<String> = vec![];
        for asset in &a.revoked {
            let mut again = None;
            self.db.tx(|t| {
                again = None;
                let lost = self.revocations().lost_message(asset, &recorded);
                let Some(row) = crate::authz::asset_row(t, asset)? else {
                    if lost {
                        gone.push(asset);
                    }
                    return Ok(());
                };
                if !recorded.contains(asset) && !self.revocations().signed().contains(asset) {
                    if row.status != "revoked" {
                        t.execute(
                            "UPDATE assets SET status = 'revoked', revoked_at = now() WHERE id = $1",
                            &[asset],
                        )
                        .map_err(db_err)?;
                        audit::append(
                            t,
                            &self.signer,
                            AuditDraft::new(
                                operator,
                                "recovery",
                                "asset.revocation.unconfirmed",
                                "asset",
                                asset,
                                Outcome::Succeeded,
                            )
                            .org(&row.organization),
                        )?;
                    }
                    let why = if self.revocations().mentions(asset) {
                        "only an audit event from before events were signed, which the state anchor did not confirm, says that anyone revoked it"
                    } else {
                        "no audit event says that anyone revoked it"
                    };
                    notes.push(format!(
                        "asset {asset}: shown as revoked before, but {why}; it stays unusable, and its key broker was not told. If its owner did revoke it, they revoke it again"
                    ));
                    return Ok(());
                }
                if row.status == "revoked" && !lost {
                    return Ok(());
                }
                if lost {
                    // The message of before, if it is still there: replaced.
                    t.execute(
                        "UPDATE outbox SET delivered_at = now(), last_error = 'replaced by a recovery'
                          WHERE delivered_at IS NULL AND envelope->'payload'->>'asset' = $1",
                        &[asset],
                    )
                    .map_err(db_err)?;
                }
                let (_, waits) = self.revoke_in(
                    t,
                    operator,
                    "recovery",
                    &row,
                    Some(crate::ops::REAPPLIED),
                )?;
                notes.push(format!("asset {asset}: revocation re-applied"));
                again = Some(waits);
                Ok(())
            })?;
            if let Some(waits) = again {
                if let Some((id, _)) = waits.as_ref().filter(|(_, w)| w.is_held()) {
                    held.push(format!("{asset} (message {id})"));
                }
                self.revocations().wrote(asset, waits);
            }
        }
        if !gone.is_empty() {
            notes.push(format!(
                "revoked, but the database holds neither the asset nor an event that says whether its key broker was told; check these keys in the key broker itself: {}",
                gone.join(", ")
            ));
        }
        if terms.rewound {
            held = self.hold_revocations(operator)?;
        }
        if !held.is_empty() {
            let when = if terms.rewound {
                ""
            } else {
                " in an earlier recovery"
            };
            notes.push(format!(
                "audit events were lost{when}, so nothing shows whether these keys were replaced after their revocation; no key broker is told. Check each key in the key broker itself, then run `encompute-control resolve-revocation`: {}",
                held.join(", ")
            ));
        }
        // Events were lost, and with them perhaps the one that says that a
        // revocation from before 0.3.7 still waited. Nobody can tell any more.
        if terms.rewound {
            let known = self.revocations();
            let unsure: Vec<&str> = a
                .revoked
                .iter()
                .filter(|x| recorded.contains(*x) && known.unsure(x))
                .map(String::as_str)
                .collect();
            if !unsure.is_empty() {
                notes.push(format!(
                    "revoked before 0.3.7, and no audit event says whether the key broker was told; check these keys in the key broker itself: {}",
                    unsure.join(", ")
                ));
            }
        }
        // Disabled service accounts and users are disabled again.
        for (table, action, rtype, ids) in [
            (
                "service_accounts",
                "service_account.disabled",
                "service_account",
                &a.disabled_services,
            ),
            ("users", "user.disabled", "user", &a.disabled_users),
        ] {
            if ids.is_empty() {
                continue;
            }
            let ids: Vec<&String> = ids.iter().collect();
            self.db.tx(|t| {
                let rows = t
                    .query(
                        &format!(
                            "UPDATE {table} SET status = 'disabled' WHERE id = ANY($1) AND status <> 'disabled'
                             RETURNING id, organization_id"
                        ),
                        &[&ids],
                    )
                    .map_err(db_err)?;
                for r in rows {
                    let (id, org): (String, Option<String>) = (r.get(0), r.get(1));
                    let mut d = AuditDraft::new(operator, "recovery", action, rtype, &id, Outcome::Succeeded)
                        .r#ref("reason", "anchored_disable_reapplied");
                    if let Some(o) = &org {
                        d = d.org(o);
                    }
                    audit::append(t, &self.signer, d)?;
                    notes.push(format!("{rtype} {id}: disable re-applied"));
                }
                Ok(())
            })?;
        }
        // Cancelled and failed jobs end again (never run twice).
        if !a.ended_jobs.is_empty() {
            let ids: Vec<&String> = a.ended_jobs.iter().collect();
            self.db.tx(|t| {
                let rows: Vec<(String, String, String)> = t
                    .query(
                        "SELECT id, state, organization_id FROM jobs
                          WHERE id = ANY($1) AND state NOT IN ('failed', 'cancelled') ORDER BY id FOR UPDATE",
                        &[&ids],
                    )
                    .map_err(db_err)?
                    .iter()
                    .map(|r| (r.get(0), r.get(1), r.get(2)))
                    .collect();
                let why = "cancelled or failed before the database was restored; not run again";
                for (id, state, org) in rows {
                    if crate::model::JobState::parse(&state)?.is_terminal() {
                        // Only a write to the database gets here (succeeded
                        // after it ended): ended wins.
                        t.execute(
                            "UPDATE jobs SET state = 'failed', error = $2, updated_at = now() WHERE id = $1",
                            &[&id, &why],
                        )
                        .map_err(db_err)?;
                    } else {
                        self.transition_in(t, operator, "recovery", &id, crate::model::JobState::Failed, Some(why))?;
                    }
                    audit::append(
                        t,
                        &self.signer,
                        AuditDraft::new(operator, "recovery", "job.failed", "job", &id, Outcome::Failed)
                            .org(&org)
                            .r#ref("reason", "anchored_termination_reapplied"),
                    )?;
                    notes.push(format!("job {id}: termination re-applied"));
                }
                Ok(())
            })?;
        }
        // Withdrawn approvals and ended grants are withdrawn again.
        if !a.withdrawn_grants.is_empty() {
            let ids: Vec<&String> = a.withdrawn_grants.iter().collect();
            self.db.tx(|t| {
                let owners = |t: &mut postgres::Transaction<'_>, sql: &str| -> Result<Vec<(String, String, String)>> {
                    Ok(t.query(sql, &[&ids])
                        .map_err(db_err)?
                        .iter()
                        .map(|r| (r.get(0), r.get(1), r.get(2)))
                        .collect())
                };
                let held = owners(
                    t,
                    "SELECT ap.approval_id, ap.asset_id, a.organization_id FROM asset_approvals ap
                       JOIN assets a ON a.id = ap.asset_id WHERE ap.approval_id = ANY($1)
                     UNION ALL
                     SELECT am.grant_id, am.asset_id, a.organization_id FROM asset_approval_members am
                       JOIN assets a ON a.id = am.asset_id WHERE am.grant_id = ANY($1)
                     ORDER BY 1",
                )?;
                if held.is_empty() {
                    return Ok(());
                }
                crate::ops::withdraw_grants(t, operator, "approval_id = ANY($1)", "grant_id = ANY($1)", &[&ids])?;
                for (id, asset, org) in held {
                    audit::append(
                        t,
                        &self.signer,
                        AuditDraft::new(operator, "recovery", "asset.approval_withdrawn", "asset", &asset, Outcome::Succeeded)
                            .org(&org)
                            .r#ref("approval", id.clone())
                            .r#ref("reason", "anchored_withdrawal_reapplied"),
                    )?;
                    notes.push(format!("approval {id} of asset {asset}: withdrawal re-applied"));
                }
                Ok(())
            })?;
        }
        // Removed project memberships are removed again. (The grants and
        // jobs the removal ended are anchored on their own, above.)
        if !a.removed_memberships.is_empty() {
            let ids: Vec<&String> = a.removed_memberships.iter().collect();
            self.db.tx(|t| {
                let held: Vec<(String, String, String, String)> = t
                    .query(
                        "DELETE FROM project_members m USING projects p
                          WHERE p.id = m.project_id AND m.membership_id = ANY($1)
                         RETURNING m.membership_id, m.project_id, m.organization_id, p.organization_id",
                        &[&ids],
                    )
                    .map_err(db_err)?
                    .iter()
                    .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3)))
                    .collect();
                for (id, project, member, owner) in held {
                    t.execute(
                        "INSERT INTO removed_memberships (id, project_id, organization_id, removed_by)
                         VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
                        &[&id, &project, &member, &operator],
                    )
                    .map_err(db_err)?;
                    audit::append(
                        t,
                        &self.signer,
                        AuditDraft::new(operator, "recovery", "project.member_removed", "project", &project, Outcome::Succeeded)
                            .org(&owner)
                            .project(&project)
                            .r#ref("member", member.clone())
                            .r#ref("membership", id.clone())
                            .r#ref("reason", "anchored_removal_reapplied"),
                    )?;
                    notes.push(format!(
                        "membership {id} ({member} in project {project}): removal re-applied"
                    ));
                }
                Ok(())
            })?;
        }
        // Removed organization roles are removed again.
        if !a.removed_roles.is_empty() {
            let ids: Vec<&String> = a.removed_roles.iter().collect();
            self.db.tx(|t| {
                let held: Vec<(String, String, String, String)> = t
                    .query(
                        "DELETE FROM memberships WHERE membership_id = ANY($1)
                         RETURNING membership_id, principal_id, organization_id, role",
                        &[&ids],
                    )
                    .map_err(db_err)?
                    .iter()
                    .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3)))
                    .collect();
                for (id, principal, org, role) in held {
                    t.execute(
                        "INSERT INTO removed_roles (id, principal_id, organization_id, role, removed_by)
                         VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING",
                        &[&id, &principal, &org, &role, &operator],
                    )
                    .map_err(db_err)?;
                    audit::append(
                        t,
                        &self.signer,
                        AuditDraft::new(operator, "recovery", "membership.removed", "principal", &principal, Outcome::Succeeded)
                            .org(&org)
                            .r#ref("roles", role.clone())
                            .r#ref("memberships", id.clone())
                            .r#ref("reason", "anchored_removal_reapplied"),
                    )?;
                    notes.push(format!(
                        "role {id} ({role} of {principal} in {org}): removal re-applied"
                    ));
                }
                Ok(())
            })?;
        }
        let (seq, root, ledgers) = {
            let mut c = self.db.conn()?;
            // Everything written since the check above must be signed too,
            // and what was checked, or written here, must still be there.
            let mut must = self.db.written();
            must.insert((terms.unsigned_to, terms.unsigned_root.clone()));
            let (seq, root) = audit::verify_from(
                &mut *c,
                0,
                audit::GENESIS,
                Some(
                    &audit::EventKey::new(&self.signer, terms.unsigned_to)
                        .with_lost(terms.lost.clone()),
                ),
                &must,
                None,
            )?;
            let mut ledgers = a.ledgers.clone();
            for (asset, _, _) in &frozen {
                if let Some(v) = load_ledger(&mut *c, asset)? {
                    ledgers.insert(asset.clone(), v.checkpoint()?);
                }
            }
            (seq, root, ledgers)
        };
        self.anchor.update(&self.signer, |x| {
            x.audit_seq = seq;
            x.audit_root = root.clone();
            x.audit_unsigned_to = Some(terms.unsigned_to);
            x.audit_unsigned_root = Some(terms.unsigned_root.clone());
            x.audit_signatures_lost = terms.lost.clone();
            x.revoked_unrecorded
                .extend(a.revoked_unrecorded.iter().cloned());
            x.ledgers = ledgers.clone();
            for (asset, _, _) in &frozen {
                x.frozen.insert(asset.clone());
            }
        })?;
        self.sync_anchor()?;
        Ok(notes)
    }

    /// For a recovery: locks and checks the audit chain, and settles which
    /// of its events may be without a valid signature.
    fn unsigned_audit(
        &self,
        t: &mut impl GenericClient,
        a: &crate::anchor::StateAnchor,
        audit_head: Option<&(i64, String)>,
    ) -> Result<AuditTerms> {
        t.query_one("SELECT seq FROM audit_head WHERE id FOR UPDATE", &[])
            .map_err(db_err)?;
        let checkpoints = audit::signed_checkpoints(t, &self.signer)?;
        let anchored = (a.audit_seq, a.audit_root.clone());
        let old_end = a.audit_unsigned_to.zip(a.audit_unsigned_root.clone());
        let mut want = checkpoints.clone();
        want.insert(anchored.clone());
        want.extend(old_end.clone());
        want.extend(audit_head.cloned());
        let chain = audit::survey(t, &self.signer, &want)?;
        let holds = chain.found.contains(&anchored);
        // The last event a statement signed by this control plane covers.
        let covered = chain
            .found
            .iter()
            .filter(|e| **e == anchored || checkpoints.contains(e))
            .map(|(seq, _)| *seq)
            .max()
            .unwrap_or(0);
        let ((to, root), known) = match old_end {
            // The chain holds the last unsigned event the anchor knows.
            Some(end) if chain.found.contains(&end) => (end, true),
            Some((n, _)) if chain.unsigned_end.0 >= n => {
                return Err(recovery_refused(format!(
                    "the audit events up to {n}, written before events were signed, are not the ones the state anchor covers: they were changed. Restore a backup that holds them unchanged"
                )));
            }
            // A chain from before that event; or none was fixed yet, and
            // the chain is as anchored: like the first start.
            _ => (chain.unsigned_end, a.audit_unsigned_to.is_none() && holds),
        };
        // Whatever the operator says the backup ends with is compared with
        // the chain, also when nothing depends on it.
        if let Some(said) = audit_head {
            if !chain.found.contains(said) {
                return Err(recovery_refused(format!(
                    "the audit chain does not hold event {} with the hash given with --audit-head (it ends at {}): events are missing or changed, or this is not that backup",
                    said.0, chain.head.0
                )));
            }
            if let Some((_, last)) = chain.not_signed.last().filter(|(_, b)| *b > said.0) {
                return Err(recovery_refused(format!(
                    "--audit-head says the backup ends at audit event {}, but event {last} after it is not signed by this control plane",
                    said.0
                )));
            }
        }
        let confirmed = !known && covered < to;
        if confirmed && audit_head.is_none() {
            return Err(recovery_refused(format!(
                "the audit events {} to {to} carry no signature, and neither the state anchor nor a signed checkpoint covers them, so nothing shows that they are genuine. Read the last audit event's position and hash from the backup itself (SELECT seq, hash FROM audit_head). Only if they are {to} and {root}, run the recovery again with --audit-head {to}:{root}",
                covered + 1
            )));
        }
        // Later events without a valid signature: genuine if covered, since
        // nothing is anchored or signed before the signatures are checked.
        let mut lost: audit::Ranges = chain
            .not_signed
            .into_iter()
            .filter(|(_, b)| *b > to)
            .map(|(x, y)| (x.max(to + 1), y))
            .collect();
        if let Some((_, last)) = lost.last().filter(|(_, b)| *b > covered) {
            return Err(recovery_refused(format!(
                "audit event {last} is not signed by this control plane, and nothing it signed covers the event: this control plane did not write it"
            )));
        }
        if let (true, Some((x, _)), Some((_, y))) =
            (lost.len() > MAX_LOST_RANGES, lost.first(), lost.last())
        {
            lost = vec![(*x, *y)];
        }
        // What follows in this recovery, and its last check, build on the
        // chain found here, also when nothing is written now.
        crate::db::note_checked(chain.head.0, &chain.head.1);
        Ok(AuditTerms {
            unsigned_to: to,
            unsigned_root: root,
            confirmed,
            lost,
            head: chain.head.0,
            rewound: !holds,
        })
    }

    /// The spendable ledgers the state anchor holds no checkpoint for: a
    /// creation whose anchoring failed, or a ledger row a database writer
    /// inserted. Their genesis is not authenticated by anything outside the
    /// database, so [`Control::privacy_spend`] refuses them (ENC2202) until
    /// an operator anchors them ([`Control::anchor_unanchored`]). Ledgers
    /// the anchor froze or the database froze never spend.
    pub fn unanchored_ledgers(&self) -> Result<Vec<String>> {
        let ids: Vec<String> = {
            let mut c = self.db.conn()?;
            c.query(
                "SELECT asset_id FROM privacy_ledgers WHERE frozen_reason IS NULL ORDER BY asset_id",
                &[],
            )
            .map_err(db_err)?
            .iter()
            .map(|r| r.get(0))
            .collect()
        };
        let pending = self
            .pending_genesis
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .keys()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>();
        Ok(self.anchor.with_state(|a| {
            ids.into_iter()
                .filter(|id| !a.ledgers.contains_key(id) && !a.frozen.contains(id))
                .filter(|id| !pending.contains(id))
                .collect()
        }))
    }

    /// Sets the `encompute_unanchored_ledgers` gauge and, when there are
    /// any, logs the alarm naming them and the operator's step. Never
    /// refuses to start: the ledgers refuse spends.
    pub fn alarm_unanchored_ledgers(&self, when: &str) {
        let Ok(ids) = self.unanchored_ledgers() else {
            return;
        };
        self.metrics
            .set("encompute_unanchored_ledgers", "all", ids.len() as i64);
        if ids.is_empty() {
            return;
        }
        LogLine::new(&self.service_id, "unanchored_ledgers")
            .field("when", when)
            .field("count", ids.len())
            .field("assets", ids.join(","))
            .field(
                "action",
                "these privacy ledgers refuse every spend (ENC2202): their genesis was never recorded in the state anchor; check each genesis against the data owner's records, then run `encompute-control anchor-ledgers --operator NAME --asset ID` (see docs/deployment.md)",
            )
            .emit();
    }

    /// The deliberate, audited step that makes unanchored ledgers spendable:
    /// anchors each one's checkpoint as the database holds it now. Trusts
    /// the database for these ledgers (the operator vouches for the genesis,
    /// having compared it with the owner's records): each is audited
    /// (`privacy.ledger.genesis_anchored`, with the checkpoint root and
    /// budget) before it is anchored, and each is reported. `assets` names
    /// them; `None` anchors every unanchored ledger. A named ledger that is
    /// not unanchored is refused.
    pub fn anchor_unanchored(
        &self,
        operator: &str,
        assets: Option<&[String]>,
    ) -> Result<Vec<String>> {
        let unanchored = self.unanchored_ledgers()?;
        let targets: Vec<String> = match assets {
            None => unanchored,
            Some(named) => {
                for a in named {
                    if !unanchored.contains(a) {
                        return Err(Error::new(
                            Code::BadInput,
                            format!("{a} is not an unanchored privacy ledger"),
                        ));
                    }
                }
                named.to_vec()
            }
        };
        let mut notes = vec![];
        for asset in targets {
            let view = {
                let mut c = self.db.conn()?;
                load_ledger(&mut *c, &asset)?
            }
            .ok_or_else(|| Error::new(Code::NotFound, format!("privacy ledger of {asset}")))?;
            view.verify()?;
            let cp = view.checkpoint()?;
            let b = &view.genesis.budget;
            let describe = format!(
                "epsilon {} delta {} per {:?}, {} entries, checkpoint root {}",
                b.epsilon,
                b.delta,
                b.unit,
                view.entries.len(),
                cp.root
            );
            self.db.tx(|t| {
                let org: Option<String> = t
                    .query_opt(
                        "SELECT organization_id FROM assets WHERE id = $1",
                        &[&asset],
                    )
                    .map_err(db_err)?
                    .map(|r| r.get(0));
                let mut d = AuditDraft::new(
                    operator,
                    "recovery",
                    "privacy.ledger.genesis_anchored",
                    "asset",
                    &asset,
                    Outcome::Succeeded,
                )
                .r#ref("checkpoint_seq", cp.seq.to_string())
                .r#ref("checkpoint_root", cp.root.clone())
                .r#ref("epsilon", b.epsilon.to_string())
                .r#ref("delta", b.delta.to_string());
                if let Some(o) = &org {
                    d = d.org(o);
                }
                audit::append(t, &self.signer, d).map(|_| ())
            })?;
            self.anchor.try_update(&self.signer, |a| {
                if a.ledgers.contains_key(&asset) {
                    return Ok(false);
                }
                a.ledgers.insert(asset.clone(), cp.clone());
                Ok(true)
            })?;
            self.pending_genesis
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&asset);
            LogLine::new(&self.service_id, "ledger_genesis_anchored")
                .field("operator", operator)
                .field("asset", &asset)
                .field("ledger", &describe)
                .emit();
            notes.push(format!("privacy ledger {asset}: anchored ({describe})"));
        }
        self.alarm_unanchored_ledgers("anchor-ledgers");
        Ok(notes)
    }

    /// Anchors again the creations whose anchoring failed (an outage) and
    /// that this process still remembers: what was committed, verified
    /// against the database as in [`Control::anchor_committed`].
    pub fn anchor_pending_genesis(&self) -> Result<()> {
        self.anchor_pending_within(PENDING_ROUND)
    }

    /// The same with another time limit. At least one is tried, and the next
    /// pass begins after the last one tried: slow ones never keep another
    /// from its turn. Fails while any of them waits.
    #[doc(hidden)]
    pub fn anchor_pending_within(&self, limit: std::time::Duration) -> Result<()> {
        let mut pending: Vec<(String, Checkpoint)> = self
            .pending_genesis
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let mut last = self.pending_last.lock().unwrap_or_else(|p| p.into_inner());
        let done = pending.partition_point(|(asset, _)| *asset <= *last);
        pending.rotate_left(done);
        // One that cannot be anchored does not keep the others from it.
        let began = std::time::Instant::now();
        let mut problem = None;
        let count = pending.len();
        for (n, (asset, cp)) in pending.into_iter().enumerate() {
            if n > 0 && began.elapsed() > limit {
                let left = count - n;
                problem = problem.or_else(|| {
                    Some(Error::new(
                        Code::Remote,
                        format!("{left} new privacy ledgers still wait for the state anchor"),
                    ))
                });
                break;
            }
            last.clone_from(&asset);
            let held = || self.anchor.with_state(|a| a.ledgers.contains_key(&asset));
            let tried = if held() {
                Ok(())
            } else {
                self.anchor_committed(&asset, &cp, true)
            };
            if held() {
                self.pending_genesis
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(&asset);
            }
            match tried {
                // The database no longer holds what was committed: the
                // committed genesis is anchored, and the alarm raised, as at
                // creation.
                Err(e) if is_rollback(&e) && held() => {}
                // It still waits.
                Err(e) => problem = problem.or(Some(e)),
                Ok(()) => {}
            }
        }
        problem.map_or(Ok(()), Err)
    }

    /// Anchors the privacy ledger of `asset` as the database now holds it.
    /// Under the anchor's lock, the ledger must extend the anchored
    /// checkpoint: one that does not (rolled back, reset or rewritten while
    /// the service runs) is refused and never anchored, so the anchor only
    /// moves forward along the same chain.
    ///
    /// This follows the database head and so cannot tell that an entry a
    /// call committed was erased since: a call that acknowledges anything
    /// anchors with [`Control::anchor_committed`] instead.
    pub fn anchor_ledger(&self, asset: &str) -> Result<()> {
        self.anchor
            .try_update(&self.signer, |a| {
                let view = {
                    let mut c = self.db.conn()?;
                    load_ledger(&mut *c, asset)?
                }
                .ok_or_else(|| {
                    runtime_rollback(
                        "PRIVACY",
                        format!("the privacy ledger of {asset} is missing"),
                    )
                })?;
                view.verify()?;
                let cp = view.checkpoint()?;
                if let Some(anchored) = a.ledgers.get(asset) {
                    view.extends(anchored).map_err(|e| {
                        self.rollback_alarm("privacy", asset);
                        runtime_rollback(
                            "PRIVACY",
                            format!("the privacy ledger of {asset}: {}", e.message),
                        )
                    })?;
                    if anchored.seq >= cp.seq {
                        return Ok(false);
                    }
                }
                a.ledgers.insert(asset.to_owned(), cp);
                Ok(true)
            })
            .map(|_| ())
    }

    /// Anchors what a call just committed, and fails unless the database
    /// still holds exactly that. `committed` is the checkpoint the call
    /// computed inside its own transaction (the entry it appended, the
    /// entry a duplicate answer returns, or the genesis of a new ledger).
    ///
    /// Under the anchor's lock the ledger is read again: it must extend
    /// `committed` (the hash at that position is the committed one) and the
    /// anchored checkpoint. One that does not was changed between the commit
    /// and now (an entry erased, a genesis rewritten): the rollback alarm is
    /// raised and the call is refused, so the caller never acknowledges
    /// state the ledger no longer holds. What is recorded is `committed`,
    /// never whatever the database shows now, so a change after this write is
    /// refused at the next spend and at start-up.
    ///
    /// A refused `creation` whose ledger row exists but differs still anchors
    /// the genesis the call committed (when nothing is anchored yet), so the
    /// rewritten ledger the attacker left behind can never be spent on.
    pub fn anchor_committed(
        &self,
        asset: &str,
        committed: &Checkpoint,
        creation: bool,
    ) -> Result<()> {
        let mut refused = None;
        self.anchor.try_update(&self.signer, |a| {
            refused = None;
            let view = {
                let mut c = self.db.conn()?;
                load_ledger(&mut *c, asset)?
            }
            .ok_or_else(|| {
                self.rollback_alarm("privacy", asset);
                runtime_rollback(
                    "PRIVACY",
                    format!("the privacy ledger of {asset} is missing"),
                )
            })?;
            view.verify()
                .inspect_err(|_| self.rollback_alarm("privacy", asset))?;
            if let Err(e) = view.extends(committed) {
                self.rollback_alarm("privacy", asset);
                refused = Some(runtime_rollback(
                    "PRIVACY",
                    format!(
                        "the privacy ledger of {asset} no longer holds what was committed: {}",
                        e.message
                    ),
                ));
                if creation && !a.ledgers.contains_key(asset) {
                    a.ledgers.insert(asset.to_owned(), committed.clone());
                    return Ok(true);
                }
                return Ok(false);
            }
            if let Some(anchored) = a.ledgers.get(asset) {
                view.extends(anchored).map_err(|e| {
                    self.rollback_alarm("privacy", asset);
                    runtime_rollback(
                        "PRIVACY",
                        format!("the privacy ledger of {asset}: {}", e.message),
                    )
                })?;
                if anchored.seq >= committed.seq {
                    return Ok(false);
                }
            }
            a.ledgers.insert(asset.to_owned(), committed.clone());
            Ok(true)
        })?;
        refused.map_or(Ok(()), Err)
    }

    /// Anchors the security-negative transitions a call just committed, and
    /// fails unless the database still holds them. `n` is what the call
    /// itself wrote in its own transaction (the asset it revoked, the
    /// account it disabled, the jobs it failed, the grants it withdrew, the
    /// memberships and roles it removed), never a re-read of whatever the
    /// database shows now: a database writer who undoes the transition
    /// between the commit and this call would otherwise leave nothing to
    /// anchor and the call acknowledged.
    ///
    /// The anchor records `n` first (it only ever adds), so a restart refuses
    /// a database that undoes it. Then the database is checked as at
    /// start-up, restricted to `n`: one that undoes it raises the rollback
    /// alarm and the call is refused (ENC2202), so the caller never
    /// acknowledges a transition the database no longer holds. Retrying is
    /// correct: the transition is committed again.
    pub fn anchor_negatives(&self, n: &Negatives) -> Result<()> {
        if n.is_empty() {
            return Ok(());
        }
        self.anchor.try_update(&self.signer, |a| {
            let mut changed = false;
            for id in &n.revoked {
                changed |= a.revoked_unrecorded.remove(id);
            }
            for (set, ids) in [
                (&mut a.revoked, &n.revoked),
                (&mut a.disabled_services, &n.disabled_services),
                (&mut a.disabled_users, &n.disabled_users),
                (&mut a.ended_jobs, &n.ended_jobs),
                (&mut a.withdrawn_grants, &n.withdrawn_grants),
                (&mut a.removed_memberships, &n.removed_memberships),
                (&mut a.removed_roles, &n.removed_roles),
            ] {
                for id in ids {
                    changed |= set.insert(id.clone());
                }
            }
            Ok(changed)
        })?;
        let mut probe = crate::anchor::StateAnchor::empty(&self.signer);
        probe.revoked = n.revoked.iter().cloned().collect();
        probe.disabled_services = n.disabled_services.iter().cloned().collect();
        probe.disabled_users = n.disabled_users.iter().cloned().collect();
        probe.ended_jobs = n.ended_jobs.iter().cloned().collect();
        probe.withdrawn_grants = n.withdrawn_grants.iter().cloned().collect();
        probe.removed_memberships = n.removed_memberships.iter().cloned().collect();
        probe.removed_roles = n.removed_roles.iter().cloned().collect();
        let mut c = self.db.conn()?;
        let ids: Vec<&String> = [
            &n.revoked,
            &n.disabled_services,
            &n.disabled_users,
            &n.ended_jobs,
            &n.withdrawn_grants,
            &n.removed_memberships,
            &n.removed_roles,
        ]
        .into_iter()
        .flatten()
        .collect();
        let r = check_negatives(
            &mut *c,
            &probe,
            &|_| false,
            &|what, detail| {
                self.rollback_alarm("security-negative", what);
                runtime_rollback(
                    what,
                    format!(
                    "{detail}; the call is not acknowledged and the anchor holds the transition"
                ),
                )
            },
            None,
        );
        let mut tolerated = self
            .refused_negatives
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        match &r {
            // The call was refused and told so: the retry commits the
            // transition again, which the live enforcement waits for.
            Err(_) => tolerated.extend(ids.into_iter().cloned()),
            Ok(()) => {
                for id in ids {
                    tolerated.remove(id);
                }
            }
        }
        r
    }

    /// Continuous enforcement: the database must still extend every
    /// security-negative transition the anchor holds, as at start-up. Run
    /// before every request (so a restored revocation, disable, cancellation,
    /// withdrawal or removal never permits the operation it denied) and by
    /// the background tick. A database that undoes one raises the rollback
    /// alarm and LATCHES the control plane: this and every later request is
    /// refused (ENC2202) and `/ready` answers 503, until the state is
    /// restored (or `recover` is run) and the service restarted.
    ///
    /// The check is one indexed query per transition kind over the anchored
    /// IDs, cheap while the sets are small, and it runs on EVERY request:
    /// nothing a database writer, a lock wait, a slow anchor write or a busy
    /// machine can influence makes it skip. (An earlier version skipped
    /// checks for a while after a slow one; the measured time included waits
    /// the writer controls, so a lock held for 200 ms bought two seconds in
    /// which a restored revocation passed unseen, ENC-SF-2026-413 B1.)
    /// The check cannot wait forever: it runs in its own transaction with a
    /// lock and a statement timeout ([`ENFORCE_TIMEOUT`]). A check that
    /// cannot complete FAILS the request (a database error is not a
    /// rollback, so it does not latch); it never counts as a pass.
    pub fn enforce(&self) -> Result<()> {
        if let Some(m) = self.latch.lock().unwrap_or_else(|p| p.into_inner()).clone() {
            return Err(latched(&m));
        }
        let tolerated = self
            .refused_negatives
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let r = self.anchor.with_state(|a| {
            let mut c = self.db.conn()?;
            let mut t = c.transaction().map_err(db_err)?;
            check_negatives(
                &mut t,
                a,
                &|id| tolerated.contains(id),
                &runtime_rollback,
                Some(std::time::Instant::now()),
            )
        });
        match r {
            Ok(()) => Ok(()),
            Err(e) if e.code == Code::PrivacyLedger => {
                self.rollback_alarm("live-negative", "anchor");
                LogLine::new(&self.service_id, "control_plane_latched")
                    .field("reason", &e.message)
                    .emit();
                let mut l = self.latch.lock().unwrap_or_else(|p| p.into_inner());
                let m = l.get_or_insert_with(|| e.message.clone()).clone();
                Err(latched(&m))
            }
            // A database error is not a rollback: the request fails on its own.
            Err(e) => Err(e),
        }
    }

    /// The latch's message, if the control plane is latched.
    pub fn latched(&self) -> Option<String> {
        self.latch.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    /// Anchors the security-negative state the database holds and the
    /// anchor does not yet: revoked assets, disabled service accounts and
    /// users, cancelled and failed jobs, withdrawn asset approvals, removed
    /// project memberships and organization roles. Only ever adds. Runs after the
    /// operations that make such transitions and in the background (a
    /// crash between a commit and its anchoring is caught up here). A revoked
    /// asset that no signed event names is marked as such, until one does.
    pub fn sync_anchor(&self) -> Result<()> {
        let (revoked, services, users, jobs, withdrawn, removed, roles) = {
            let mut c = self.db.conn()?;
            let ids = |c: &mut crate::db::Conn, sql: &str| -> Result<Vec<String>> {
                Ok(c.query(sql, &[])
                    .map_err(db_err)?
                    .iter()
                    .map(|r| r.get(0))
                    .collect())
            };
            (
                ids(&mut c, "SELECT id FROM assets WHERE status = 'revoked'")?,
                ids(
                    &mut c,
                    "SELECT id FROM service_accounts WHERE status = 'disabled'",
                )?,
                ids(&mut c, "SELECT id FROM users WHERE status = 'disabled'")?,
                ids(
                    &mut c,
                    "SELECT id FROM jobs WHERE state IN ('failed', 'cancelled')",
                )?,
                ids(&mut c, "SELECT id FROM withdrawn_grants")?,
                ids(&mut c, "SELECT id FROM removed_memberships")?,
                ids(&mut c, "SELECT id FROM removed_roles")?,
            )
        };
        let signed = self.revocations().signed().clone();
        self.anchor
            .try_update(&self.signer, |a| {
                let marked = a.revoked_unrecorded.clone();
                a.revoked_unrecorded
                    .extend(revoked.iter().filter(|x| !a.revoked.contains(*x)).cloned());
                a.revoked_unrecorded.retain(|x| !signed.contains(x));
                let before = a.revoked.len()
                    + a.disabled_services.len()
                    + a.disabled_users.len()
                    + a.ended_jobs.len()
                    + a.withdrawn_grants.len()
                    + a.removed_memberships.len()
                    + a.removed_roles.len();
                a.revoked.extend(revoked.iter().cloned());
                a.disabled_services.extend(services.iter().cloned());
                a.disabled_users.extend(users.iter().cloned());
                a.ended_jobs.extend(jobs.iter().cloned());
                a.withdrawn_grants.extend(withdrawn.iter().cloned());
                a.removed_memberships.extend(removed.iter().cloned());
                a.removed_roles.extend(roles.iter().cloned());
                Ok(marked != a.revoked_unrecorded
                    || before
                        != a.revoked.len()
                            + a.disabled_services.len()
                            + a.disabled_users.len()
                            + a.ended_jobs.len()
                            + a.withdrawn_grants.len()
                            + a.removed_memberships.len()
                            + a.removed_roles.len())
            })
            .map(|_| ())?;
        self.watch_unrecorded();
        Ok(())
    }

    /// Logs and counts a rollback found while the service runs.
    pub fn rollback_alarm(&self, what: &str, resource: &str) {
        if what == "audit" {
            self.audit_alarmed.store(true, Relaxed);
            self.lock_recheck().done = None;
        }
        self.metrics.inc("encompute_state_rollback_total", what);
        LogLine::new(&self.service_id, "state_rollback_detected")
            .field("state", what)
            .field("resource", resource)
            .emit();
    }

    /// Signs and anchors the audit head, only if the chain extends the
    /// anchored root (the events from the anchored one to the head link
    /// and hash correctly, each is signed by this control plane, and the
    /// anchored event and the newest one seen are still there). The chain is
    /// read without the anchor's lock, which every request needs; the anchor
    /// moves only if it still holds the event the check began from.
    pub fn checkpoint_audit(&self) -> Result<audit::AuditCheckpoint> {
        for _ in 0..5 {
            let a = self.anchor.snapshot();
            let cp = self.audit_checkpoint_from(&a)?;
            let mut moved = false;
            self.anchor.try_update(&self.signer, |x| {
                moved = (x.audit_seq, &x.audit_root) != (a.audit_seq, &a.audit_root);
                if moved || cp.seq <= x.audit_seq {
                    return Ok(false);
                }
                x.audit_seq = cp.seq;
                x.audit_root = cp.root.clone();
                Ok(true)
            })?;
            if !moved {
                return Ok(cp);
            }
        }
        Err(Error::new(
            Code::Remote,
            "the state anchor kept changing during the audit checkpoint; try again",
        ))
    }

    /// Checks the chain from what `a` anchors, or from the newest event
    /// checked, and signs its head.
    fn audit_checkpoint_from(
        &self,
        a: &crate::anchor::StateAnchor,
    ) -> Result<audit::AuditCheckpoint> {
        let written = self.db.written();
        let base = self.audit_base(&written);
        let anchored = (a.audit_seq, a.audit_root.clone());
        let mut must = written;
        must.insert(self.audit_seen().last);
        must.insert(anchored.clone());
        let (from, root) = if anchored.0 < base.0 { anchored } else { base };
        let broken = self.lock_recheck().broken.clone();
        let limits = self.audit_limits(from);
        self.db
            .tx(|t| {
                if let Some(m) = &broken {
                    return Err(Error::new(Code::TrustEvidence, m.clone()));
                }
                audit::checkpoint_extending(
                    t,
                    &self.signer,
                    from,
                    &root,
                    &self.audit_key_of(a),
                    &must,
                    Some(&limits),
                )
            })
            .map_err(|e| {
                if e.code == Code::TrustEvidence {
                    self.rollback_alarm("audit", "chain");
                    runtime_rollback(
                        "AUDIT",
                        format!(
                            "the chain does not extend anchored audit event {}: {}",
                            a.audit_seq, e.message
                        ),
                    )
                } else {
                    e
                }
            })
    }

    /// Checkpoints when enough events accumulated since the last one; a
    /// chain that fell behind the anchor raises an alarm (the checkpoint
    /// refuses it). What the database says of its head can only make a
    /// checkpoint due: the events this process checked or wrote count
    /// whatever it answers.
    pub fn maybe_checkpoint(&self) -> Result<()> {
        let anchored = self.anchor.snapshot().audit_seq;
        let head: Result<i64> = self.db.conn().and_then(|mut c| {
            c.query_one("SELECT seq FROM audit_head WHERE id", &[])
                .and_then(|r| r.try_get(0))
                .map_err(db_err)
        });
        let known = self.audit_seen().last.0.max(self.db.newest_written());
        let behind = head.as_ref().is_ok_and(|h| *h < anchored);
        let newest = head.as_ref().map_or(known, |h| known.max(*h));
        let owed = self.checkpoint_owed.swap(false, Relaxed);
        if !behind && !owed && newest.saturating_sub(anchored) < self.audit_every as i64 {
            return head.map(|_| ());
        }
        self.checkpoint_audit().map(|_| ()).inspect_err(|e| {
            self.checkpoint_owed.fetch_or(owed, Relaxed);
            LogLine::new(&self.service_id, "audit_checkpoint_failed")
                .field("error", &e.message)
                .emit();
        })
    }

    /// Records a denial in its own transaction (the denied operation's
    /// transaction rolled back).
    pub fn audit_denied(&self, draft: AuditDraft) {
        let _ = self
            .db
            .tx(|t| audit::append(t, &self.signer, draft.clone()).map(|_| ()));
    }

    /// Periodic work: scheduling, message delivery, evaluator health,
    /// nonce cleanup, audit checkpoints. Runs until the process exits.
    pub fn run_background(self: &std::sync::Arc<Self>) {
        let me = self.clone();
        let now = std::time::Instant::now();
        *me.lock_background() = Some(Background {
            round: now,
            audit: now,
            checkpoint: now,
            deliveries: now,
        });
        // Messages in a thread of their own: a key broker that does not
        // answer holds up no other work.
        let sender = me.clone();
        std::thread::spawn(move || loop {
            sender.tick_deliveries();
            std::thread::sleep(Duration::from_secs(2));
        });
        std::thread::spawn(move || loop {
            me.tick_work();
            std::thread::sleep(Duration::from_secs(2));
        });
    }

    fn lock_background(&self) -> std::sync::MutexGuard<'_, Option<Background>> {
        self.background.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// When the background work last got through; `None` when it does not run.
    pub fn background(&self) -> Option<Background> {
        *self.lock_background()
    }

    /// What keeps the service from being ready, for `/ready` and operators;
    /// empty when nothing does. The background work and the audit checks
    /// must have got through lately, and the audit chain must be whole as
    /// far as anyone knows.
    pub fn problems(&self) -> Vec<&'static str> {
        let mut out = vec![];
        if self.latched().is_some() {
            out.push("latched");
        }
        if let Some(b) = self.background() {
            for (name, at) in [
                ("background", b.round),
                ("audit_check", b.audit),
                ("audit_checkpoint", b.checkpoint),
            ] {
                if at.elapsed() > STALLED_AFTER {
                    out.push(name);
                }
            }
        }
        if self.audit_alarmed.load(Relaxed) {
            out.push("audit_chain");
        }
        // Every request needs what this task reads.
        if self.failing_long().iter().any(|t| t == "enforce") {
            out.push("enforcement");
        }
        // Without it no revocation is in force after a restore, and no key
        // broker is told, whether or not a checkpoint is due.
        if self
            .failing_long()
            .iter()
            .any(|t| ANCHOR_TASKS.contains(&t.as_str()))
        {
            out.push("state_anchor");
        }
        out
    }

    /// What needs an operator while the service can still be used: `/ready`
    /// names them and answers 200, because taking the control plane out of
    /// service would not help. A key broker that has not got a revocation, an
    /// audit event the database did not store (until the next start: nothing
    /// shows that the cause is gone), a look at the newest events that was held
    /// up, and background work that keeps failing.
    pub fn warnings(&self) -> Vec<String> {
        let mut out = vec![];
        if self.undelivered.load(Relaxed) {
            out.push("key_revocation_undelivered".to_owned());
        }
        // They have a thread of their own; one that hangs fails nothing.
        if self
            .background()
            .is_some_and(|b| b.deliveries.elapsed() > STALLED_AFTER)
        {
            out.push("background_deliveries".to_owned());
        }
        if self.suppressed.load(Relaxed) {
            out.push("audit_events_suppressed".to_owned());
        }
        if self.audit_slow.load(Relaxed) {
            out.push("audit_check_slow".to_owned());
        }
        out.extend(
            self.failing_long()
                .into_iter()
                .map(|t| format!("background_{t}")),
        );
        out
    }

    /// The background tasks that have failed for [`STALLED_AFTER`].
    fn failing_long(&self) -> Vec<String> {
        self.lock_failing()
            .iter()
            .filter(|(_, since)| since.elapsed() > STALLED_AFTER)
            .map(|(t, _)| t.clone())
            .collect()
    }

    fn lock_failing(
        &self,
    ) -> std::sync::MutexGuard<'_, std::collections::BTreeMap<String, std::time::Instant>> {
        self.failing.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Runs one background task: a failure or panic is logged, counted and
    /// remembered.
    fn report(&self, what: &str, f: &dyn Fn() -> Result<()>) {
        let r = caught(f);
        {
            let mut failing = self.lock_failing();
            match &r {
                Ok(()) => {
                    failing.remove(what);
                }
                Err(_) => {
                    failing
                        .entry(what.to_owned())
                        .or_insert_with(std::time::Instant::now);
                }
            }
        }
        if let Err(e) = r {
            self.metrics.inc("encompute_background_errors_total", what);
            LogLine::new(&self.service_id, "background_error")
                .field("task", what)
                .field("error", e.message)
                .emit();
        }
    }

    /// One round of everything periodic.
    pub fn tick(&self) {
        self.tick_work();
        self.tick_deliveries();
    }

    /// One round of message deliveries.
    fn tick_deliveries(&self) {
        self.report("outbox", &|| self.deliver_outbox());
        self.report("undelivered", &|| self.measure_undelivered());
        if let Some(b) = &mut *self.lock_background() {
            b.deliveries = std::time::Instant::now();
        }
    }

    /// One round of the other periodic work. A task that fails does not keep
    /// the others from running.
    fn tick_work(&self) {
        let report = |what: &str, f: &dyn Fn() -> Result<()>| self.report(what, f);
        report("health", &|| self.expire_evaluators());
        report("schedule", &|| self.schedule_pending());
        report("enforce", &|| self.enforce());
        report("anchor_ledgers", &|| self.anchor_pending_genesis());
        report("anchor", &|| self.sync_anchor());
        report("nonces", &|| {
            self.db
                .conn()
                .and_then(|mut c| crate::authn::prune_nonces(&mut *c))
                .map(|_| ())
        });
        report("audit", &|| {
            let r = self.watch_audit().and_then(|()| self.recheck_audit());
            let found = match &r {
                Err(e) if e.code == Code::TrustEvidence => {
                    self.rollback_alarm("audit", &e.message);
                    true
                }
                r => r.is_ok(),
            };
            if !found {
                return r;
            }
            if let Some(b) = &mut *self.lock_background() {
                b.audit = std::time::Instant::now();
            }
            Ok(())
        });
        report("checkpoint", &|| {
            let r = self.maybe_checkpoint();
            // A rollback found raised the alarm; any other failure, also of
            // the anchor's store, leaves the newest events unanchored.
            if r.as_ref().map_or_else(is_rollback, |()| true) {
                if let Some(b) = &mut *self.lock_background() {
                    b.checkpoint = std::time::Instant::now();
                }
            }
            r
        });
        // Here too: deliveries that hang cannot say so themselves.
        report("undelivered", &|| self.measure_undelivered());
        report("metrics", &|| self.measure());
        if let Some(b) = &mut *self.lock_background() {
            b.round = std::time::Instant::now();
        }
    }

    /// Sets the gauges read from the database.
    fn measure(&self) -> Result<()> {
        self.note_anchor_size();
        let ids = self.unanchored_ledgers()?;
        self.metrics
            .set("encompute_unanchored_ledgers", "all", ids.len() as i64);
        let mut c = self.db.conn()?;
        for (gauge, sql) in [
            (
                "encompute_queue_depth",
                "SELECT count(*) FROM jobs WHERE state IN ('authorized', 'queued')",
            ),
            (
                "encompute_legacy_service_admins",
                "SELECT count(*) FROM memberships m JOIN service_accounts s ON s.id = m.principal_id
                  WHERE m.role = 'security_admin'",
            ),
        ] {
            let r = c.query_one(sql, &[]).map_err(db_err)?;
            self.metrics.set(gauge, "all", r.get(0));
        }
        Ok(())
    }
}

/// Re-creates the `privacy_ledgers` row of `asset`, **frozen**, when the
/// database lost it but still holds the asset (recovery). A frozen ledger
/// never spends, so only its identity must be right: the asset, its
/// organization and its policy's ID are the asset's; the budget, which
/// only the lost genesis recorded, is a placeholder that could not afford
/// any release either (the smallest positive epsilon and delta, per
/// organization), and the freeze reason says so. It has no entries: the
/// anchor is re-pointed to it afterwards, like any ledger recovery froze.
/// `None` when the asset is not held either.
fn recreate_frozen_ledger(
    t: &mut impl GenericClient,
    asset: &str,
    reason: &str,
) -> Result<Option<Genesis>> {
    let Some(r) = t
        .query_opt(
            "SELECT organization_id, policy FROM assets WHERE id = $1",
            &[&asset],
        )
        .map_err(db_err)?
    else {
        return Ok(None);
    };
    let org: String = r.get(0);
    let policy: serde_json::Value = r.get(1);
    let genesis = Genesis {
        version: encompute_privacy::ledger::LEDGER_VERSION,
        asset_id: asset.to_owned(),
        budget: encompute_ir::confidentiality::PrivacyBudget {
            unit: encompute_ir::confidentiality::PrivacyUnit::Organization,
            epsilon: f64::MIN_POSITIVE,
            delta: f64::MIN_POSITIVE,
        },
        privacy_policy_id: encompute_verification::service::sha256_hex(
            &encompute_verification::canonical::canonical_json(&policy)?,
        ),
    };
    let reason = format!(
        "{reason}; the database had lost this ledger: re-created by recovery with its entries and budget unknown (placeholder budget)"
    );
    t.execute(
        "INSERT INTO privacy_ledgers (asset_id, organization_id, genesis, frozen_reason)
         VALUES ($1, $2, $3, $4)",
        &[
            &asset,
            &org,
            &serde_json::to_value(&genesis).map_err(db_err)?,
            &reason,
        ],
    )
    .map_err(db_err)?;
    Ok(Some(genesis))
}

/// The longest one pass anchors new privacy ledgers: other background work
/// waits meanwhile.
const PENDING_ROUND: std::time::Duration = std::time::Duration::from_secs(30);

/// What bounds the live check's wait on the database: it fails (the request
/// fails, nothing latches) rather than wait longer on a lock a writer holds.
/// Set before each of its queries, since code in the database can lift it for
/// the ones after its own.
const ENFORCE_TIMEOUT: &str = "SET LOCAL lock_timeout = '5s'; SET LOCAL statement_timeout = '5s'";
/// How long all of its queries may take before the next one is not begun.
const ENFORCE_WITHIN: std::time::Duration = std::time::Duration::from_secs(5);

/// Fails with `fail(what, detail)` when the database undoes a security-negative
/// transition `a` records: a revoked asset that is not revoked, a disabled
/// service account or user that is not disabled, a cancelled or failed job
/// that is not ended, a withdrawn approval, a removed project membership or a
/// removed role that the database holds again. Run at start-up over the whole
/// anchor, and by [`Control::anchor_negatives`] over what a call committed.
/// With `bounded_since`, each query and all of them together are bounded.
fn check_negatives(
    c: &mut impl GenericClient,
    a: &crate::anchor::StateAnchor,
    skip: &dyn Fn(&str) -> bool,
    fail: &dyn Fn(&str, String) -> Error,
    bounded_since: Option<std::time::Instant>,
) -> Result<()> {
    // The first row of `sql` over `ids` that `skip` does not excuse (absent
    // rows are fine: IDs are never reissued, so an absent one cannot act,
    // run or be used).
    let mut undone =
        |sql: &str, ids: &std::collections::BTreeSet<String>| -> Result<Option<(String, String)>> {
            if ids.is_empty() {
                return Ok(None);
            }
            if let Some(began) = bounded_since {
                if began.elapsed() > ENFORCE_WITHIN {
                    return Err(Error::new(
                        Code::Remote,
                        "database: the check of revoked and ended state takes too long",
                    ));
                }
                c.batch_execute(ENFORCE_TIMEOUT).map_err(db_err)?;
            }
            let ids: Vec<&String> = ids.iter().collect();
            Ok(c.query(sql, &[&ids])
                .map_err(db_err)?
                .iter()
                .map(|r| (r.get::<_, String>(0), r.get::<_, String>(1)))
                .find(|(id, _)| !skip(id)))
        };
    // A revoked asset must still be revoked. Disabled principals stay
    // disabled; cancelled and failed jobs stay ended.
    for (what, sql, ids) in [
        (
            "REVOCATION",
            "SELECT id, status FROM assets WHERE id = ANY($1) AND status <> 'revoked' ORDER BY id",
            &a.revoked,
        ),
        (
            "SERVICE ACCOUNT",
            "SELECT id, status FROM service_accounts WHERE id = ANY($1) AND status <> 'disabled' ORDER BY id",
            &a.disabled_services,
        ),
        (
            "USER",
            "SELECT id, status FROM users WHERE id = ANY($1) AND status <> 'disabled' ORDER BY id",
            &a.disabled_users,
        ),
        (
            "JOB",
            "SELECT id, state FROM jobs WHERE id = ANY($1) AND state NOT IN ('failed', 'cancelled') ORDER BY id",
            &a.ended_jobs,
        ),
    ] {
        if let Some((id, status)) = undone(sql, ids)? {
            let detail = match what {
                "REVOCATION" => format!("asset {id} was revoked, but the database shows it {status}"),
                "JOB" => format!("job {id} was cancelled or failed, but the database shows it {status}"),
                _ => format!("{} {id} was disabled, but the database shows it {status}", what.to_lowercase()),
            };
            return Err(fail(what, detail));
        }
    }
    // A withdrawn approval (or ended grant) stays withdrawn: its ID is
    // never reused, so a database holding it again was restored.
    if let Some((id, asset)) = undone(
        "SELECT approval_id, asset_id FROM asset_approvals WHERE approval_id = ANY($1)
             UNION ALL
             SELECT grant_id, asset_id FROM asset_approval_members WHERE grant_id = ANY($1)
             ORDER BY 1",
        &a.withdrawn_grants,
    )? {
        return Err(fail(
            "APPROVAL",
            format!("approval {id} of asset {asset} was withdrawn, but the database holds it"),
        ));
    }
    // A removed project membership stays removed, likewise: the
    // organization would see the project, submit jobs in it and be
    // covered by approvals given to its members again.
    if let Some((id, who)) = undone(
        "SELECT membership_id, organization_id || ' in project ' || project_id FROM project_members
              WHERE membership_id = ANY($1) ORDER BY 1",
        &a.removed_memberships,
    )? {
        return Err(fail(
            "MEMBERSHIP",
            format!("membership {id} ({who}) was removed, but the database holds it"),
        ));
    }
    // A removed organization role stays removed, likewise: the
    // principal would act with it again.
    if let Some((id, who)) = undone(
        "SELECT membership_id, role || ' of ' || principal_id || ' in ' || organization_id FROM memberships
              WHERE membership_id = ANY($1) ORDER BY 1",
        &a.removed_roles,
    )? {
        return Err(fail(
            "ROLE",
            format!("role {id} ({who}) was removed, but the database holds it"),
        ));
    }
    Ok(())
}

/// An asset's status, or `None` if the database does not hold it.
fn revoked_status(c: &mut impl GenericClient, asset: &str) -> Result<Option<String>> {
    Ok(
        c.query_opt("SELECT status FROM assets WHERE id = $1", &[&asset])
            .map_err(db_err)?
            .map(|r| r.get(0)),
    )
}

/// A privacy ledger's view from the database, or `None`.
pub fn load_ledger(c: &mut impl GenericClient, asset: &str) -> Result<Option<LedgerView>> {
    read_ledger(c, asset)?.transpose().map_err(db_err)
}

/// As [`load_ledger`], with a row that cannot be read (the inner error, a text)
/// kept apart from a database that does not answer.
fn read_ledger(
    c: &mut impl GenericClient,
    asset: &str,
) -> Result<Option<std::result::Result<LedgerView, String>>> {
    fn value<T: serde::de::DeserializeOwned>(r: &postgres::Row) -> std::result::Result<T, String> {
        let v: serde_json::Value = r.try_get(0).map_err(|e| e.to_string())?;
        serde_json::from_value(v).map_err(|e| e.to_string())
    }
    let Some(g) = c
        .query_opt(
            "SELECT genesis FROM privacy_ledgers WHERE asset_id = $1",
            &[&asset],
        )
        .map_err(db_err)?
    else {
        return Ok(None);
    };
    let rows = c
        .query(
            "SELECT entry FROM privacy_entries WHERE asset_id = $1 ORDER BY seq",
            &[&asset],
        )
        .map_err(db_err)?;
    let view = value::<Genesis>(&g).and_then(|genesis| {
        let entries = rows
            .iter()
            .map(value::<Entry>)
            .collect::<std::result::Result<_, _>>()?;
        Ok(LedgerView { genesis, entries })
    });
    Ok(Some(view))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A pass may take a few minutes on a large trail, but not without end.
    #[test]
    fn a_pass_that_takes_too_long_is_overdue() {
        let s = std::time::Duration::from_secs;
        assert!(!overdue(s(100), 100));
        assert!(overdue(s(131), 100));
        assert!(!overdue(s(900), 1_000_000));
        assert!(overdue(s(2131), 1_000_000));
    }
}
