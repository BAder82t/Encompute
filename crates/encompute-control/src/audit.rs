//! The audit trail: append-only, hash-chained events, with signed
//! checkpoints of the chain's root (anchored outside the database).
//!
//! Every security-sensitive state transition writes one event in the same
//! transaction as the change it records. Events carry identifiers only:
//! never keys, plaintext data, model weights or gradients (`refs` values are
//! checked to be identifiers or digests).

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use postgres::GenericClient;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use encompute_ir::{Code, Error, Result};
use encompute_verification::canonical::canonical_json;
use encompute_verification::hex;
use encompute_verification::service::{
    verify_signed, ServiceSigner, AUDIT_CHECKPOINT, AUDIT_EVENT,
};

use crate::db::{db_err, Written};

pub const GENESIS: &str = "genesis";
const EVENT_DOMAIN: &[u8] = b"encompute.audit-event.v1\0";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Allowed,
    Denied,
    Succeeded,
    Failed,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::Allowed => "allowed",
            Outcome::Denied => "denied",
            Outcome::Succeeded => "succeeded",
            Outcome::Failed => "failed",
        }
    }

    fn parse(s: &str) -> Result<Self> {
        Ok(match s {
            "allowed" => Outcome::Allowed,
            "denied" => Outcome::Denied,
            "succeeded" => Outcome::Succeeded,
            "failed" => Outcome::Failed,
            _ => return Err(Error::new(Code::Artifact, format!("audit outcome {s:?}"))),
        })
    }
}

/// An event to record.
#[derive(Clone, Debug)]
pub struct AuditDraft {
    pub organization: Option<String>,
    pub actor: String,
    pub action: &'static str,
    pub resource_type: &'static str,
    pub resource_id: String,
    pub project: Option<String>,
    pub result: Outcome,
    pub request_id: String,
    /// Related IDs (plan, policy, spec, key version...): identifiers only.
    pub refs: BTreeMap<String, String>,
}

impl AuditDraft {
    pub fn new(
        actor: &str,
        request_id: &str,
        action: &'static str,
        resource_type: &'static str,
        resource_id: &str,
        result: Outcome,
    ) -> Self {
        Self {
            organization: None,
            actor: actor.into(),
            action,
            resource_type,
            resource_id: resource_id.into(),
            project: None,
            result,
            request_id: request_id.into(),
            refs: BTreeMap::new(),
        }
    }

    pub fn org(mut self, org: &str) -> Self {
        self.organization = Some(org.into());
        self
    }

    pub fn project(mut self, p: &str) -> Self {
        self.project = Some(p.into());
        self
    }

    pub fn r#ref(mut self, k: &str, v: impl Into<String>) -> Self {
        self.refs.insert(k.into(), v.into());
        self
    }
}

/// A recorded event, as it is hashed and served.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditEvent {
    pub seq: i64,
    pub event_id: String,
    /// Unix time in microseconds.
    pub at_us: i64,
    pub organization: Option<String>,
    pub actor: String,
    pub action: String,
    pub resource_type: String,
    pub resource_id: String,
    pub project: Option<String>,
    pub result: Outcome,
    pub request_id: String,
    pub refs: BTreeMap<String, String>,
    pub prev_hash: String,
    pub hash: String,
}

impl AuditEvent {
    fn compute_hash(&self) -> Result<String> {
        let mut e = self.clone();
        e.hash = String::new();
        let mut h = Sha256::new();
        h.update(EVENT_DOMAIN);
        h.update(canonical_json(&e)?);
        Ok(hex(&h.finalize()))
    }
}

/// What the control plane signs for each event: the event whole (its
/// position, the previous event's hash and its own) and the service that
/// wrote it, so a signature fits no other event, position, chain or service.
#[derive(Serialize)]
struct EventStatement<'a> {
    version: u32,
    service: &'a str,
    event: &'a AuditEvent,
}

impl<'a> EventStatement<'a> {
    fn new(service: &'a str, event: &'a AuditEvent) -> Self {
        Self {
            version: 1,
            service,
            event,
        }
    }
}

/// What checks the events' signatures: the control plane's identity, and the
/// last event that needs none (it was written before events were signed; the
/// state anchor holds the position, outside the database).
#[derive(Clone, Debug)]
pub struct EventKey {
    pub service: String,
    pub public_key: String,
    pub unsigned_to: i64,
}

impl EventKey {
    pub fn new(signer: &ServiceSigner, unsigned_to: i64) -> Self {
        Self {
            service: signer.id().into(),
            public_key: signer.public_key_hex(),
            unsigned_to,
        }
    }

    fn check(&self, e: &AuditEvent, signature: Option<&str>) -> Result<()> {
        let Some(signature) = signature else {
            return Err(chain_err(format!(
                "audit event {} is not signed: this control plane did not write it",
                e.seq
            )));
        };
        verify_signed(
            &self.public_key,
            AUDIT_EVENT,
            &EventStatement::new(&self.service, e),
            signature,
        )
        .map_err(|_| {
            chain_err(format!(
                "the signature of audit event {} is not valid: this control plane did not write it",
                e.seq
            ))
        })
    }

    /// How an event served to an auditor is authenticated.
    fn status(&self, e: &AuditEvent, signature: Option<&str>) -> SignatureStatus {
        // Positions start at 1: nothing writes one below.
        if e.seq < 1 {
            SignatureStatus::Invalid
        } else if e.seq <= self.unsigned_to {
            SignatureStatus::NotIndividuallySigned
        } else if self.check(e, signature).is_ok() && e.compute_hash().is_ok_and(|h| h == e.hash) {
            SignatureStatus::Valid
        } else {
            SignatureStatus::Invalid
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureStatus {
    /// Signed by this control plane when it was written. That says who
    /// wrote the event, not that the operation it records was committed.
    Valid,
    /// Written before events were signed one by one: only the checkpoints
    /// cover it, and they do not prove who wrote it.
    NotIndividuallySigned,
    /// Unsigned or badly signed where a signature is required: this control
    /// plane did not write it.
    Invalid,
}

/// An event as auditors read it.
#[derive(Clone, Debug, Serialize)]
pub struct ServedEvent {
    #[serde(flatten)]
    pub event: AuditEvent,
    pub signature_status: SignatureStatus,
}

/// Identifiers and digests only: a value that could be a payload is refused.
fn check_ref_value(k: &str, v: &str) -> Result<()> {
    let ok = v.len() <= 256
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:/@+".contains(&b));
    if !ok {
        return Err(Error::new(
            Code::BadInput,
            format!("audit reference {k} must be an identifier or digest"),
        ));
    }
    Ok(())
}

fn to_system_time(us: i64) -> SystemTime {
    UNIX_EPOCH + Duration::from_micros(us.max(0) as u64)
}

fn from_system_time(t: SystemTime) -> i64 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as i64)
        .unwrap_or(0)
}

/// Appends `draft` to the chain inside the caller's transaction, signed by
/// `signer`. The chain head row is locked, so concurrent appends serialize.
/// Fails unless the database reports the row and the head as written; what
/// was written is remembered once the transaction commits
/// ([`crate::db::Db::written`]).
pub fn append(
    t: &mut impl GenericClient,
    signer: &ServiceSigner,
    draft: AuditDraft,
) -> Result<AuditEvent> {
    for (k, v) in &draft.refs {
        check_ref_value(k, v)?;
    }
    check_ref_value("resource_id", &draft.resource_id)?;
    let head = t
        .query_one("SELECT seq, hash FROM audit_head WHERE id FOR UPDATE", &[])
        .map_err(db_err)?;
    let seq: i64 = head.get::<_, i64>(0) + 1;
    let prev_hash: String = head.get(1);
    let at_us = from_system_time(SystemTime::now());
    let mut e = AuditEvent {
        seq,
        event_id: crate::model::new_id("evt"),
        at_us,
        organization: draft.organization,
        actor: draft.actor,
        action: draft.action.into(),
        resource_type: draft.resource_type.into(),
        resource_id: draft.resource_id,
        project: draft.project,
        result: draft.result,
        request_id: draft.request_id,
        refs: draft.refs,
        prev_hash,
        hash: String::new(),
    };
    e.hash = e.compute_hash()?;
    let signature = signer.sign(AUDIT_EVENT, &EventStatement::new(signer.id(), &e))?;
    let rows = t
        .execute(
            "INSERT INTO audit_events (seq, event_id, at, organization_id, actor, action,
             resource_type, resource_id, project_id, result, request_id, refs, prev_hash, hash,
             signature)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)",
            &[
                &e.seq,
                &e.event_id,
                &to_system_time(e.at_us),
                &e.organization,
                &e.actor,
                &e.action,
                &e.resource_type,
                &e.resource_id,
                &e.project,
                &e.result.as_str(),
                &e.request_id,
                &serde_json::to_value(&e.refs).expect("serializable"),
                &e.prev_hash,
                &e.hash,
                &signature,
            ],
        )
        .map_err(db_err)?;
    let heads = t
        .execute(
            "UPDATE audit_head SET seq = $1, hash = $2 WHERE id",
            &[&e.seq, &e.hash],
        )
        .map_err(db_err)?;
    if (rows, heads) != (1, 1) {
        let why = format!(
            "database: audit event {} was not stored ({rows} rows, {heads} heads written), so the operation it records is refused",
            e.seq
        );
        crate::db::note_dropped(&why);
        return Err(Error::new(Code::Remote, why));
    }
    crate::db::note_appended(e.seq, &e.hash);
    Ok(e)
}

fn row_to_event(r: &postgres::Row) -> Result<AuditEvent> {
    let at: SystemTime = r.get("at");
    Ok(AuditEvent {
        seq: r.get("seq"),
        event_id: r.get("event_id"),
        at_us: from_system_time(at),
        organization: r.get("organization_id"),
        actor: r.get("actor"),
        action: r.get("action"),
        resource_type: r.get("resource_type"),
        resource_id: r.get("resource_id"),
        project: r.get("project_id"),
        result: Outcome::parse(r.get("result"))?,
        request_id: r.get("request_id"),
        refs: serde_json::from_value(r.get("refs")).map_err(db_err)?,
        prev_hash: r.get("prev_hash"),
        hash: r.get("hash"),
    })
}

/// Events after `after`, oldest first, optionally for one organization.
pub fn list(
    c: &mut impl GenericClient,
    organization: Option<&str>,
    after: i64,
    limit: i64,
) -> Result<Vec<AuditEvent>> {
    list_rows(c, organization, after, limit)?
        .iter()
        .map(row_to_event)
        .collect()
}

/// [`list`], each event with how its signature checks out under `key`.
pub fn list_served(
    c: &mut impl GenericClient,
    organization: Option<&str>,
    after: i64,
    limit: i64,
    key: &EventKey,
) -> Result<Vec<ServedEvent>> {
    list_rows(c, organization, after, limit)?
        .iter()
        .map(|r| {
            let event = row_to_event(r)?;
            let signature: Option<String> = r.get("signature");
            Ok(ServedEvent {
                signature_status: key.status(&event, signature.as_deref()),
                event,
            })
        })
        .collect()
}

fn list_rows(
    c: &mut impl GenericClient,
    organization: Option<&str>,
    after: i64,
    limit: i64,
) -> Result<Vec<postgres::Row>> {
    match organization {
        Some(o) => c.query(
            "SELECT * FROM audit_events WHERE organization_id = $1 AND seq > $2
             ORDER BY seq LIMIT $3",
            &[&o, &after, &limit],
        ),
        None => c.query(
            "SELECT * FROM audit_events WHERE seq > $1 ORDER BY seq LIMIT $2",
            &[&after, &limit],
        ),
    }
    .map_err(db_err)
}

fn chain_err(m: impl Into<String>) -> Error {
    Error::new(Code::TrustEvidence, m)
}

/// Recomputes the whole chain: every hash, link and sequence number, but no
/// signature. Returns (last seq, root).
pub fn verify_chain(c: &mut impl GenericClient) -> Result<(i64, String)> {
    verify_from(c, 0, GENESIS, None)
}

/// The last event without a signature (0 for none). Events were signed from
/// some position on, so an unsigned event after a signed one is refused.
pub fn last_unsigned(c: &mut impl GenericClient) -> Result<i64> {
    let r = c
        .query_one(
            "SELECT coalesce(max(seq) FILTER (WHERE signature IS NULL), 0),
                    min(seq) FILTER (WHERE signature IS NOT NULL)
               FROM audit_events",
            &[],
        )
        .map_err(db_err)?;
    let (unsigned, signed): (i64, Option<i64>) = (r.get(0), r.get(1));
    if signed.is_some_and(|s| s < unsigned) {
        return Err(chain_err(format!(
            "audit event {unsigned} is not signed, but an earlier one is: this control plane did not write it"
        )));
    }
    Ok(unsigned)
}

/// Rows read at once. The ranges are by position, so that no two rows at
/// one position can fall on either side of a range's end.
const CHUNK: i64 = 1000;

/// Checks the events after `from` (whose hash is `prev`) up to `to`, at most
/// [`CHUNK`] positions: each is there once, links to the one before and
/// hashes correctly; with `key`, each past `key.unsigned_to` is signed.
/// Returns the last one checked (`from` itself when there is none).
fn verify_chunk(
    c: &mut impl GenericClient,
    from: i64,
    prev: String,
    to: i64,
    key: Option<&EventKey>,
) -> Result<(i64, String)> {
    let to = to.min(from.saturating_add(CHUNK));
    let (mut seq, mut prev) = (from, prev);
    for r in &c
        .query(
            "SELECT * FROM audit_events WHERE seq > $1 AND seq <= $2 ORDER BY seq",
            &[&from, &to],
        )
        .map_err(db_err)?
    {
        let e = row_to_event(r)?;
        if e.seq != seq + 1 || e.prev_hash != prev {
            return Err(chain_err(format!(
                "audit event {} is out of order or unchained (deleted, reordered or inserted events)",
                e.seq
            )));
        }
        if e.compute_hash()? != e.hash {
            return Err(chain_err(format!("audit event {} was modified", e.seq)));
        }
        if let Some(k) = key.filter(|k| e.seq > k.unsigned_to) {
            k.check(&e, r.get::<_, Option<String>>("signature").as_deref())?;
        }
        prev = e.hash;
        seq = e.seq;
    }
    Ok((seq, prev))
}

/// No row lies outside the positions 1 to `last`.
fn none_outside(c: &mut impl GenericClient, last: i64) -> Result<()> {
    let r = c
        .query_opt(
            "SELECT seq FROM audit_events WHERE seq < 1 OR seq > $1 ORDER BY seq LIMIT 1",
            &[&last],
        )
        .map_err(db_err)?;
    match r {
        None => Ok(()),
        Some(r) => Err(chain_err(format!(
            "audit event {} is outside the chain, which ends at {last}",
            r.get::<_, i64>(0)
        ))),
    }
}

/// Every event of `written` is in the database as this process wrote it.
pub fn holds_written(c: &mut impl GenericClient, written: &Written) -> Result<()> {
    if written.is_empty() {
        return Ok(());
    }
    let seqs: Vec<i64> = written.iter().map(|(seq, _)| *seq).collect();
    let found: Written = c
        .query(
            "SELECT seq, hash FROM audit_events WHERE seq = ANY($1)",
            &[&seqs],
        )
        .map_err(db_err)?
        .iter()
        .map(|r| (r.get(0), r.get(1)))
        .collect();
    match written.difference(&found).next() {
        None => Ok(()),
        Some((seq, _)) => Err(chain_err(format!(
            "audit event {seq}, which this control plane wrote, is missing or differs"
        ))),
    }
}

/// A pass over the whole chain in small steps, while the service runs: the
/// events up to the newest one checked when the pass began, each hash and
/// link again. Its position is process memory.
#[derive(Debug)]
pub struct Recheck {
    at: i64,
    hash: String,
    /// The event the pass ends at, when one is under way.
    until: Option<(i64, String)>,
}

impl Default for Recheck {
    fn default() -> Self {
        Self {
            at: 0,
            hash: GENESIS.into(),
            until: None,
        }
    }
}

impl Recheck {
    /// Whether a pass is under way.
    pub fn running(&self) -> bool {
        self.until.is_some()
    }

    /// Goes on with the pass (or begins one that ends at `seen`) for
    /// `chunks` ranges of events. True when the pass is complete: the whole
    /// chain still leads to `seen`. A failed one starts over.
    pub fn step(
        &mut self,
        c: &mut impl GenericClient,
        seen: (i64, String),
        chunks: usize,
    ) -> Result<bool> {
        let (to, root) = self.until.get_or_insert(seen).clone();
        let r = (0..chunks).try_for_each(|_| {
            if self.at < to {
                let (seq, hash) = verify_chunk(c, self.at, self.hash.clone(), to, None)?;
                if seq == self.at {
                    return Err(chain_err(format!("audit event {} is missing", seq + 1)));
                }
                (self.at, self.hash) = (seq, hash);
            }
            Ok(())
        });
        let done = match r {
            Ok(()) if self.at < to => return Ok(false),
            Ok(()) if self.hash != root => Err(chain_err(format!(
                "the chain up to audit event {to} was rewritten"
            ))),
            Ok(()) => Ok(true),
            Err(e) => Err(e),
        };
        *self = Self::default();
        done
    }
}

/// The last checkpoint at or before `to` that `signer` signed and the chain
/// still matches (the genesis when there is none).
pub fn last_checkpoint(
    c: &mut impl GenericClient,
    signer: &ServiceSigner,
    to: i64,
) -> Result<(i64, String)> {
    let rows = c
        .query(
            "SELECT p.seq, p.root, p.signer, p.signature
               FROM audit_checkpoints p JOIN audit_events e ON e.seq = p.seq AND e.hash = p.root
              WHERE p.seq <= $1 ORDER BY p.seq DESC",
            &[&to],
        )
        .map_err(db_err)?;
    Ok(rows
        .iter()
        .map(|r| AuditCheckpoint {
            seq: r.get(0),
            root: r.get(1),
            signer: r.get(2),
            signer_public_key: signer.public_key_hex(),
            signature: r.get(3),
        })
        .find(|cp| cp.signer == signer.id() && cp.verify(&signer.public_key_hex()).is_ok())
        .map_or((0, GENESIS.into()), |cp| (cp.seq, cp.root)))
}

/// Checks the chain from event `from` (whose hash must be `root`; the
/// genesis for 0) to the head: every later hash, link and sequence number,
/// that no row lies outside it, and the head row; with `key`, also the signature of every later event past
/// `key.unsigned_to`. Returns (last seq, root).
pub fn verify_from(
    c: &mut impl GenericClient,
    from: i64,
    root: &str,
    key: Option<&EventKey>,
) -> Result<(i64, String)> {
    if hash_at(c, from)?.as_deref() != Some(root) {
        return Err(chain_err(format!(
            "audit event {from} is missing or differs from the one seen before (deleted or rewritten events)"
        )));
    }
    let (mut seq, mut prev) = (from, root.to_owned());
    loop {
        let (to, hash) = verify_chunk(c, seq, prev, i64::MAX, key)?;
        prev = hash;
        if to == seq {
            break;
        }
        seq = to;
    }
    none_outside(c, seq)?;
    let head = c
        .query_one("SELECT seq, hash FROM audit_head WHERE id", &[])
        .map_err(db_err)?;
    let (hs, hh): (i64, String) = (head.get(0), head.get(1));
    if hs != seq || hh != prev {
        return Err(chain_err("the audit head does not match the chain"));
    }
    Ok((seq, prev))
}

/// The hash of event `seq` (or the genesis for 0).
pub fn hash_at(c: &mut impl GenericClient, seq: i64) -> Result<Option<String>> {
    if seq == 0 {
        return Ok(Some(GENESIS.into()));
    }
    Ok(
        c.query_opt("SELECT hash FROM audit_events WHERE seq = $1", &[&seq])
            .map_err(db_err)?
            .map(|r| r.get(0)),
    )
}

/// A signed statement of the chain's root at `seq`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditCheckpoint {
    pub seq: i64,
    pub root: String,
    pub signer: String,
    pub signer_public_key: String,
    #[serde(default)]
    pub signature: String,
}

impl AuditCheckpoint {
    fn statement(&self) -> AuditCheckpoint {
        AuditCheckpoint {
            signature: String::new(),
            ..self.clone()
        }
    }

    pub fn verify(&self, public_key: &str) -> Result<()> {
        if self.signer_public_key != public_key {
            return Err(chain_err("the audit checkpoint was signed by another key"));
        }
        verify_signed(
            public_key,
            AUDIT_CHECKPOINT,
            &self.statement(),
            &self.signature,
        )
    }
}

/// Signs and stores a checkpoint of the current head, only if the chain
/// extends event `anchored_seq` with hash `anchored_root` (the last anchored
/// checkpoint): the events from there to the head are checked first, each
/// one's signature included, with the head locked so none is appended
/// meanwhile. A chain that does not extend it (events deleted or rewritten,
/// an older database restored), or an event this control plane did not sign,
/// is refused (ENC2301) and nothing is signed.
pub fn checkpoint_extending(
    c: &mut impl GenericClient,
    signer: &ServiceSigner,
    anchored_seq: i64,
    anchored_root: &str,
    unsigned_to: i64,
) -> Result<AuditCheckpoint> {
    c.query_one("SELECT seq FROM audit_head WHERE id FOR UPDATE", &[])
        .map_err(db_err)?;
    let (seq, root) = verify_from(
        c,
        anchored_seq,
        anchored_root,
        Some(&EventKey::new(signer, unsigned_to)),
    )?;
    let mut cp = AuditCheckpoint {
        seq,
        root,
        signer: signer.id().into(),
        signer_public_key: signer.public_key_hex(),
        signature: String::new(),
    };
    cp.signature = signer.sign(AUDIT_CHECKPOINT, &cp.statement())?;
    c.execute(
        "INSERT INTO audit_checkpoints (seq, root, signer, signature) VALUES ($1, $2, $3, $4)
         ON CONFLICT (seq) DO NOTHING",
        &[&cp.seq, &cp.root, &cp.signer, &cp.signature],
    )
    .map_err(db_err)?;
    Ok(cp)
}
