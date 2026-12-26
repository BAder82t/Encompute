//! The audit trail: append-only, hash-chained events, with signed
//! checkpoints of the chain's root (anchored outside the database).
//!
//! Every security-sensitive state transition writes one event in the same
//! transaction as the change it records. Events carry identifiers only:
//! never keys, plaintext data, model weights or gradients (`refs` values are
//! checked to be identifiers or digests).

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use postgres::fallible_iterator::FallibleIterator;
use postgres::types::{FromSql, ToSql};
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

/// Ranges of positions, both ends included.
pub type Ranges = Vec<(i64, i64)>;

/// What checks the events' signatures: the control plane's identity, the
/// last event that needs none (it was written before events were signed) and
/// the later ones whose signature is known to be destroyed. The state anchor
/// holds both, outside the database.
#[derive(Clone, Debug)]
pub struct EventKey {
    pub service: String,
    pub public_key: String,
    pub unsigned_to: i64,
    /// Events whose signature was destroyed, accepted by a recovery because
    /// the anchored hash covers them.
    pub lost: Ranges,
}

impl EventKey {
    pub fn new(signer: &ServiceSigner, unsigned_to: i64) -> Self {
        Self {
            service: signer.id().into(),
            public_key: signer.public_key_hex(),
            unsigned_to,
            lost: vec![],
        }
    }

    pub fn with_lost(mut self, lost: Ranges) -> Self {
        self.lost = lost;
        self
    }

    fn is_lost(&self, seq: i64) -> bool {
        self.lost.iter().any(|(a, b)| (*a..=*b).contains(&seq))
    }

    /// The event carries a valid signature, or is one that needs none.
    fn accepts(&self, e: &AuditEvent, signature: Option<&str>) -> Result<()> {
        if e.seq <= self.unsigned_to || self.is_lost(e.seq) {
            return Ok(());
        }
        self.check(e, signature)
    }

    fn check(&self, e: &AuditEvent, signature: Option<&str>) -> Result<()> {
        let Some(signature) = signature else {
            return Err(chain_err(format!(
                "audit event {} is not signed: this control plane did not write it, or its signature was removed",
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
                "the signature of audit event {} is not valid: this control plane did not write it, or the signature was damaged",
                e.seq
            ))
        })
    }

    /// How an event served to an auditor is authenticated.
    fn status(&self, e: &AuditEvent, signature: Option<&str>) -> SignatureStatus {
        // Positions start at 1: nothing writes one below.
        if e.seq < 1 || !e.compute_hash().is_ok_and(|h| h == e.hash) {
            SignatureStatus::Invalid
        } else if e.seq <= self.unsigned_to {
            SignatureStatus::NotIndividuallySigned
        } else if self.check(e, signature).is_ok() {
            SignatureStatus::Valid
        } else if self.is_lost(e.seq) {
            SignatureStatus::SignatureLost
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
    /// Its signature was destroyed. An operator's recovery kept the event,
    /// because the state anchor or a signed checkpoint covered it.
    SignatureLost,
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

fn is_reference(v: &str) -> bool {
    v.len() <= 256
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:/@+".contains(&b))
}

/// A name someone chose, as an event refers to it: the name itself, or its
/// digest when it is not an identifier. An operation that must be recorded
/// does not fail because of a name.
pub(crate) fn name_reference(name: &str) -> String {
    if is_reference(name) {
        return name.to_owned();
    }
    let digest = encompute_verification::service::sha256_hex(name.as_bytes());
    format!("sha256:{digest}")
}

/// Identifiers and digests only: a value that could be a payload is refused.
fn check_ref_value(k: &str, v: &str) -> Result<()> {
    if !is_reference(v) {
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
/// Fails when the chain ends before the newest event this process committed,
/// and unless the database returns the row and the head as written; what was
/// written is remembered once the transaction commits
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
    let (last, prev_hash): (i64, String) = (get(&head, 0)?, get(&head, 1)?);
    if let Some((seq, hash)) = crate::db::newest_appended() {
        if last < seq || (last == seq && prev_hash != hash) {
            let why = format!(
                "database: the audit chain ends at event {last}, without event {seq} as this control plane wrote it, so the operation is refused"
            );
            crate::db::note_dropped(&why);
            return Err(Error::new(Code::Remote, why));
        }
    }
    let seq = last + 1;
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
    let stored = |rows: Vec<postgres::Row>| {
        matches!(&rows[..], [r] if r.try_get(0).ok() == Some(e.seq)
            && r.try_get(1).ok().as_ref() == Some(&e.hash))
    };
    let row = t
        .query(
            "INSERT INTO audit_events (seq, event_id, at, organization_id, actor, action,
             resource_type, resource_id, project_id, result, request_id, refs, prev_hash, hash,
             signature)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
         RETURNING seq, hash",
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
    let head = t
        .query(
            "UPDATE audit_head SET seq = $1, hash = $2 WHERE id RETURNING seq, hash",
            &[&e.seq, &e.hash],
        )
        .map_err(db_err)?;
    if !(stored(row) && stored(head)) {
        let why = format!(
            "database: audit event {} was not stored as written, so the operation it records is refused",
            e.seq
        );
        crate::db::note_dropped(&why);
        return Err(Error::new(Code::Remote, why));
    }
    crate::db::note_appended(e.seq, &e.hash);
    Ok(e)
}

/// The longest field read, in characters. The control plane writes none
/// near it, so a longer one is read cut off and its event does not verify.
/// The functions and the operator that cut are named with their schema, so
/// that another one earlier in the search path is not used instead.
const MAX_FIELD: usize = 65_536;

/// The columns of an event, each at most [`MAX_FIELD`] long.
fn columns() -> String {
    let text = [
        "event_id",
        "organization_id",
        "actor",
        "action",
        "resource_type",
        "resource_id",
        "project_id",
        "result",
        "request_id",
        "prev_hash",
        "hash",
        "signature",
    ]
    .map(|c| format!("pg_catalog.left({c}, {MAX_FIELD}) AS {c}"))
    .join(", ");
    format!(
        "seq, CASE WHEN pg_catalog.length(at::pg_catalog.text) OPERATOR(pg_catalog.<=) 64 THEN at END AS at, {text}, CASE WHEN pg_catalog.length(refs::pg_catalog.text) OPERATOR(pg_catalog.<=) {MAX_FIELD} THEN refs END AS refs"
    )
}

/// A column by position. Nothing read from the database may panic: a NULL
/// or another type where the control plane writes none is a changed chain.
fn get<'a, T: FromSql<'a>>(r: &'a postgres::Row, i: usize) -> Result<T> {
    r.try_get(i)
        .map_err(|_| chain_err("the audit chain holds a value this control plane never writes"))
}

fn row_to_event(r: &postgres::Row) -> Result<AuditEvent> {
    let seq: i64 = r
        .try_get("seq")
        .map_err(|_| chain_err("an audit event has no position"))?;
    let bad = |c: &str| {
        chain_err(format!(
            "audit event {seq} was modified: its {c} is not one this control plane writes"
        ))
    };
    fn col<'a, T: FromSql<'a>>(
        r: &'a postgres::Row,
        c: &str,
        bad: &dyn Fn(&str) -> Error,
    ) -> Result<T> {
        r.try_get(c).map_err(|_| bad(c))
    }
    Ok(AuditEvent {
        seq,
        event_id: col(r, "event_id", &bad)?,
        at_us: from_system_time(col(r, "at", &bad)?),
        organization: col(r, "organization_id", &bad)?,
        actor: col(r, "actor", &bad)?,
        action: col(r, "action", &bad)?,
        resource_type: col(r, "resource_type", &bad)?,
        resource_id: col(r, "resource_id", &bad)?,
        project: col(r, "project_id", &bad)?,
        result: Outcome::parse(col(r, "result", &bad)?).map_err(|_| bad("result"))?,
        request_id: col(r, "request_id", &bad)?,
        refs: serde_json::from_value(col(r, "refs", &bad)?).map_err(|_| bad("refs"))?,
        prev_hash: col(r, "prev_hash", &bad)?,
        hash: col(r, "hash", &bad)?,
    })
}

/// The signature of an event, `None` when it has none (or not a text).
fn signature_of(r: &postgres::Row) -> Option<String> {
    r.try_get("signature").ok().flatten()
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
    let mut last = after;
    list_rows(c, organization, after, limit)?
        .iter()
        .map(|r| {
            let event = row_to_event(r)?;
            // One event for one position: a second one is not served beside
            // the first.
            if event.seq <= last {
                return Err(chain_err(format!(
                    "the database returned audit event {} twice or out of order",
                    event.seq
                )));
            }
            last = event.seq;
            Ok(ServedEvent {
                signature_status: key.status(&event, signature_of(r).as_deref()),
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
    let columns = columns();
    match organization {
        Some(o) => c.query(
            &format!(
                "SELECT {columns} FROM audit_events WHERE organization_id = $1 AND seq > $2
                 ORDER BY seq LIMIT $3"
            ),
            &[&o, &after, &limit],
        ),
        None => c.query(
            &format!("SELECT {columns} FROM audit_events WHERE seq > $1 ORDER BY seq LIMIT $2"),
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
    verify_from(c, 0, GENESIS, None, &Written::new(), None)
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
    let (unsigned, signed): (i64, Option<i64>) = (get(&r, 0)?, get(&r, 1)?);
    if signed.is_some_and(|s| s < unsigned) {
        return Err(chain_err(format!(
            "audit event {unsigned} is not signed, but an earlier one is: this control plane did not write it"
        )));
    }
    Ok(unsigned)
}

/// What bounds a check's waits on the database while the service runs, so
/// that a lock held or a query slowed down there cannot hold up the
/// background work, or for long the operations that wait for the chain's
/// head. Set again before each range of events is read (code in the database
/// can lift it for the statements after its own), and the time that passed
/// is measured here.
pub struct Limits {
    began: std::time::Instant,
    within: Duration,
}

/// The longest one statement of a bounded check takes.
const STATEMENT_LIMITS: &str = "SET LOCAL lock_timeout = '5s'; SET LOCAL statement_timeout = '5s'";

impl Limits {
    /// For a check of about `events` events: far more than it needs.
    pub fn for_events(events: i64) -> Self {
        let events = u64::try_from(events).unwrap_or(0);
        Self {
            began: std::time::Instant::now(),
            within: Duration::from_secs(20).saturating_add(Duration::from_millis(events)),
        }
    }

    pub fn apply(&self, c: &mut impl GenericClient) -> Result<()> {
        if self.began.elapsed() > self.within {
            return Err(Error::new(
                Code::Remote,
                "the check of the audit chain takes far longer than it should",
            ));
        }
        c.batch_execute(STATEMENT_LIMITS).map_err(db_err)
    }
}

/// Rows read at once. The ranges are by position, so that no two rows at
/// one position can fall on either side of a range's end.
const CHUNK: i64 = 1000;

/// Checks the events after `from` (whose hash is `prev`) up to `to`, at most
/// [`CHUNK`] positions: each is there once, links to the one before and
/// hashes correctly. `each` then sees it with its signature. The rows are
/// read one by one and the first bad one ends the check. Returns the last
/// one checked (`from` itself when there is none).
fn verify_chunk(
    c: &mut impl GenericClient,
    from: i64,
    prev: String,
    to: i64,
    each: &mut dyn FnMut(&AuditEvent, Option<&str>) -> Result<()>,
) -> Result<(i64, String)> {
    let to = to.min(from.saturating_add(CHUNK));
    let (mut seq, mut prev) = (from, prev);
    let params: [&(dyn ToSql + Sync); 2] = [&from, &to];
    let mut rows = c
        .query_raw(
            &format!(
                "SELECT {} FROM audit_events WHERE seq > $1 AND seq <= $2 ORDER BY seq",
                columns()
            ),
            params,
        )
        .map_err(db_err)?;
    while let Some(r) = rows.next().map_err(db_err)? {
        let e = row_to_event(&r)?;
        if e.seq != seq + 1 || e.prev_hash != prev {
            return Err(chain_err(format!(
                "audit event {} is out of order or unchained (deleted, reordered or inserted events)",
                e.seq
            )));
        }
        if e.compute_hash().ok().as_ref() != Some(&e.hash) {
            return Err(chain_err(format!("audit event {} was modified", e.seq)));
        }
        each(&e, signature_of(&r).as_deref())?;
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
            get::<i64>(&r, 0)?
        ))),
    }
}

/// A pass over the whole chain in small steps, while the service runs: the
/// events up to the newest one checked when the pass began, each hash, link
/// and signature again. Its position is process memory.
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
    /// The event the pass under way ends at.
    pub fn until(&self) -> i64 {
        self.until.as_ref().map_or(0, |(seq, _)| *seq)
    }

    /// Whether a pass is under way.
    pub fn running(&self) -> bool {
        self.until.is_some()
    }

    /// Goes on with the pass (or begins one that ends at `seen`) for
    /// `chunks` ranges of events. True when the pass is complete: the whole
    /// chain still leads to `seen`. One that finds the chain broken starts
    /// over; one the database did not answer goes on where it was, so that
    /// failing it does not keep it from the events ahead for ever.
    pub fn step(
        &mut self,
        c: &mut impl GenericClient,
        key: &EventKey,
        seen: (i64, String),
        chunks: usize,
        limits: &Limits,
    ) -> Result<bool> {
        let (to, root) = self.until.get_or_insert(seen).clone();
        let r = (0..chunks).try_for_each(|_| {
            if self.at < to {
                limits.apply(c)?;
                let (seq, hash) =
                    verify_chunk(c, self.at, self.hash.clone(), to, &mut |e, signature| {
                        key.accepts(e, signature)
                    })?;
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
            Err(e) if e.code != Code::TrustEvidence => return Err(e),
            Err(e) => Err(e),
        };
        *self = Self::default();
        done
    }
}

/// The checkpoints `signer` signed, by the position and hash they cover.
pub fn signed_checkpoints(c: &mut impl GenericClient, signer: &ServiceSigner) -> Result<Written> {
    let rows = c
        .query(
            "SELECT seq, pg_catalog.left(root, 256), pg_catalog.left(signer, 256),
                    pg_catalog.left(signature, 1024)
               FROM audit_checkpoints",
            &[],
        )
        .map_err(db_err)?;
    let mut out = Written::new();
    for r in &rows {
        // One that cannot be read says nothing.
        let (Ok(seq), Ok(root), Ok(by), Ok(signature)) =
            (r.try_get(0), r.try_get(1), r.try_get(2), r.try_get(3))
        else {
            continue;
        };
        let cp = AuditCheckpoint {
            seq,
            root,
            signer: by,
            signer_public_key: signer.public_key_hex(),
            signature,
        };
        if cp.signer == signer.id() && cp.verify(&signer.public_key_hex()).is_ok() {
            out.insert((cp.seq, cp.root));
        }
    }
    Ok(out)
}

/// What a recovery finds in a chain whose hashes and links are right.
#[derive(Debug)]
pub struct Survey {
    pub head: (i64, String),
    /// The events (position, hash) asked for that the chain holds.
    pub found: Written,
    /// The last event before the first one this control plane signed.
    pub unsigned_end: (i64, String),
    /// The events without a valid signature.
    pub not_signed: Ranges,
}

/// Reads the whole chain once, checks its hashes and links, and reports
/// which of `want` it holds and which events this control plane signed.
pub fn survey(
    c: &mut impl GenericClient,
    signer: &ServiceSigner,
    want: &Written,
) -> Result<Survey> {
    let key = EventKey::new(signer, 0);
    let genesis = (0, GENESIS.to_owned());
    let mut found: Written = want.get(&genesis).cloned().into_iter().collect();
    let mut not_signed = Ranges::new();
    let mut unsigned_end = None;
    let head = walk(c, 0, GENESIS, None, &mut |e, signature| {
        let at = (e.seq, e.hash.clone());
        if want.contains(&at) {
            found.insert(at);
        }
        if key.check(e, signature).is_ok() {
            unsigned_end.get_or_insert((e.seq - 1, e.prev_hash.clone()));
        } else {
            match not_signed.last_mut() {
                Some((_, b)) if *b == e.seq - 1 => *b = e.seq,
                _ => not_signed.push((e.seq, e.seq)),
            }
        }
        Ok(())
    })?;
    Ok(Survey {
        unsigned_end: unsigned_end.unwrap_or_else(|| head.clone()),
        head,
        found,
        not_signed,
    })
}

/// Checks the chain from event `from` (whose hash must be `root`; the
/// genesis for 0) to the head: every later hash, link and sequence number,
/// that no row lies outside it, and the head row; with `key`, also the
/// signature of every later event that needs one. Every event of `must`
/// (none before `from`) has to be among the very rows that were hashed: a
/// separate query could be answered differently. Returns (last seq, root).
pub fn verify_from(
    c: &mut impl GenericClient,
    from: i64,
    root: &str,
    key: Option<&EventKey>,
    must: &Written,
    limits: Option<&Limits>,
) -> Result<(i64, String)> {
    let (end, missing) = verify_holding(c, from, root, key, must, limits, &mut |_| {})?;
    none_missing(&missing)?;
    Ok(end)
}

/// Fails when `missing` names an event.
pub fn none_missing(missing: &Written) -> Result<()> {
    match missing.first() {
        None => Ok(()),
        Some((seq, _)) => Err(chain_err(format!(
            "audit event {seq}, which this control plane wrote or checked before, is missing or differs"
        ))),
    }
}

/// [`verify_from`], returning the events of `want` the chain does not hold.
/// `see` is given each event that was accepted, oldest first.
pub fn verify_holding(
    c: &mut impl GenericClient,
    from: i64,
    root: &str,
    key: Option<&EventKey>,
    want: &Written,
    limits: Option<&Limits>,
    see: &mut dyn FnMut(&AuditEvent),
) -> Result<((i64, String), Written)> {
    let mut missing = want.clone();
    missing.remove(&(from, root.to_owned()));
    let end = walk(c, from, root, limits, &mut |e, signature| {
        missing.remove(&(e.seq, e.hash.clone()));
        key.map_or(Ok(()), |k| k.accepts(e, signature))?;
        see(e);
        Ok(())
    })?;
    Ok((end, missing))
}

/// Every event after `from` to the head, `each` seeing it once it is checked.
fn walk(
    c: &mut impl GenericClient,
    from: i64,
    root: &str,
    limits: Option<&Limits>,
    each: &mut dyn FnMut(&AuditEvent, Option<&str>) -> Result<()>,
) -> Result<(i64, String)> {
    let bounded = |c: &mut _| limits.map_or(Ok(()), |l| l.apply(c));
    bounded(c)?;
    if hash_at(c, from)?.as_deref() != Some(root) {
        return Err(chain_err(format!(
            "audit event {from} is missing or differs from the one seen before (deleted or rewritten events)"
        )));
    }
    let (mut seq, mut prev) = (from, root.to_owned());
    loop {
        bounded(c)?;
        let (to, hash) = verify_chunk(c, seq, prev, i64::MAX, each)?;
        prev = hash;
        if to == seq {
            break;
        }
        seq = to;
    }
    bounded(c)?;
    none_outside(c, seq)?;
    bounded(c)?;
    let head = c
        .query_one("SELECT seq, hash FROM audit_head WHERE id", &[])
        .map_err(db_err)?;
    if (get::<i64>(&head, 0)?, get::<String>(&head, 1)?) != (seq, prev.clone()) {
        return Err(chain_err("the audit head does not match the chain"));
    }
    Ok((seq, prev))
}

/// The hash of event `seq` (or the genesis for 0).
pub fn hash_at(c: &mut impl GenericClient, seq: i64) -> Result<Option<String>> {
    if seq == 0 {
        return Ok(Some(GENESIS.into()));
    }
    c.query_opt(
        "SELECT pg_catalog.left(hash, 256) FROM audit_events WHERE seq = $1",
        &[&seq],
    )
    .map_err(db_err)?
    .map(|r| get(&r, 0))
    .transpose()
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
/// extends event `from` with hash `root` and holds every event of `must`
/// (the anchored one, and those this process wrote or checked): the events
/// from there to the head are checked first, each one's signature included,
/// with the head locked so none is appended meanwhile. A chain that does not
/// (events deleted or rewritten, an older database restored), or an event
/// this control plane did not sign, is refused (ENC2301) and nothing is
/// signed.
pub fn checkpoint_extending(
    c: &mut impl GenericClient,
    signer: &ServiceSigner,
    from: i64,
    root: &str,
    key: &EventKey,
    must: &Written,
    limits: Option<&Limits>,
) -> Result<AuditCheckpoint> {
    if let Some(l) = limits {
        l.apply(c)?;
    }
    c.query_one("SELECT seq FROM audit_head WHERE id FOR UPDATE", &[])
        .map_err(db_err)?;
    let (seq, root) = verify_from(c, from, root, Some(key), must, limits)?;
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
