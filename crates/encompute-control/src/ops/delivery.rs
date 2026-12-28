//! Delivering messages to other services: key revocations to key brokers.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};

use postgres::GenericClient;
use serde_json::Value;

use encompute_ir::{Code, Error, Result};
use encompute_verification::service::{now, open, seal_with_id, MessageEnvelope, Scope};

use crate::audit::{self, AuditDraft, AuditEvent, Outcome};
use crate::control::{Control, STALLED_AFTER};
use crate::db::db_err;
use crate::log::LogLine;

/// How long one round of deliveries may take before it leaves the rest to
/// the next one (a send under way is finished, 30 s at most): the other
/// background work waits meanwhile.
const ROUND: Duration = Duration::from_secs(30);
/// The messages one round reads for each recipient: as many of those not
/// looked at yet, and of the others.
const PER_RECIPIENT: i64 = 100;
/// The longest pause before a recipient that keeps failing is tried again.
const LONGEST_PAUSE: Duration = Duration::from_secs(60);
/// How long a message may be used, and how long before the end it is signed
/// anew.
pub(crate) const VALID_FOR: u64 = 7 * 24 * 3600;
const RENEW_BEFORE: u64 = 3600;
/// How often the log says again why a message is held back.
const SAY_AGAIN: Duration = Duration::from_secs(3600);
/// How many outbox rows that no event mentions are remembered.
const STRANGERS: usize = 10_000;
/// The messages one round reads in all: as many of those a signed event
/// mentions, and of the others.
const PER_ROUND: i64 = 2_000;
/// The largest message read, in bytes. One the control plane wrote has a few
/// thousand.
const LARGEST: i32 = 64 * 1024;
/// The same as stored: a row can be stored compressed, to a hundredth of what
/// it takes to read it.
const LARGEST_STORED: i32 = 8 * 1024;

/// What failed lately. Process memory.
#[derive(Default)]
pub struct Deliveries {
    /// The recipients (by URL) whose last message failed: how often in a
    /// row, and when the next one may be sent.
    recipients: BTreeMap<String, (u32, Instant)>,
    /// How often each waiting message failed.
    messages: BTreeMap<String, u32>,
    /// What a recipient took, by outbox row, until the database has stored
    /// that it did.
    unrecorded: BTreeMap<String, Taken>,
    /// The messages that were looked at, but did not get through.
    looked: BTreeMap<String, Looked>,
    /// Why the log last said that a waiting message is held back in a row
    /// under another ID, and when; by the message's own ID.
    moved: BTreeMap<String, (String, Instant)>,
    /// The messages (by the ID they were signed with) that a thread is sending
    /// or recording: a request and the background thread can do so at once.
    under_way: BTreeSet<String>,
    /// The revocations without a message that the log has named.
    named: BTreeSet<String>,
    /// Whether there are more rows that no event mentions than are
    /// remembered: the log said so once, and names no more of them.
    crowded: bool,
}

/// A message that did not get through.
struct Looked {
    /// When it was last looked at: the next round looks at the others first,
    /// so that no number of them keeps one that can be sent from being read.
    at: Instant,
    /// Why it was passed over, if it was, and when the log last said so.
    why: String,
    said: Instant,
}

/// A message under way, until this is dropped.
struct UnderWay<'a> {
    control: &'a Control,
    message: String,
}

impl Drop for UnderWay<'_> {
    fn drop(&mut self) {
        self.control.deliveries().under_way.remove(&self.message);
    }
}

/// A message its recipient took.
#[derive(Clone)]
struct Taken {
    message: String,
    recipient: String,
    organization: Option<String>,
    /// The revoked asset, for a revocation.
    asset: Option<String>,
}

/// One revocation that waits, as the signed event that says so has it.
#[derive(Clone)]
pub(crate) struct Waiting {
    asset: String,
    organization: Option<String>,
    broker: String,
    /// Since when (seconds).
    at: u64,
    /// The hash of the address it is for, if one was known.
    address: Option<String>,
    /// Held back by a recovery that lost events: the key may have been
    /// replaced, and the event that says so may be among them.
    held: bool,
    /// An earlier release made no message for it, and there is nothing to
    /// send: the hash and the version of the key its row showed at the first
    /// start of 0.3.8.
    never_queued: Option<(String, String)>,
}

impl Waiting {
    /// Whether a recovery left it to an operator.
    pub(crate) fn is_held(&self) -> bool {
        self.held
    }

    /// As the audit event `e` says.
    pub(crate) fn of(e: &AuditEvent) -> Self {
        Self {
            asset: e.resource_id.clone(),
            organization: e.organization.clone(),
            broker: e.refs.get("broker").cloned().unwrap_or_default(),
            at: u64::try_from(e.at_us / 1_000_000).unwrap_or(0),
            address: e.refs.get("address_sha256").cloned(),
            held: e.refs.contains_key("held"),
            never_queued: e.refs.contains_key("never_queued").then(|| {
                let get = |k: &str| e.refs.get(k).cloned().unwrap_or_default();
                (get("key_sha256"), get("key_version"))
            }),
        }
    }
}

/// The ID of a revocation's message, and how it waits.
pub(crate) type Message = (String, Waiting);

/// What a signed event says of a broker's address: enough to notice another
/// one, without showing it to those who read the audit trail.
pub(crate) fn address_hash(url: &str) -> String {
    encompute_verification::service::sha256_hex(url.as_bytes())
}

impl Deliveries {
    fn failures(&self, url: &str) -> u32 {
        self.recipients.get(url).map_or(0, |(n, _)| *n)
    }

    fn paused(&self, url: &str) -> bool {
        self.recipients
            .get(url)
            .is_some_and(|(_, at)| Instant::now() < *at)
    }

    fn failed(&mut self, url: &str, message: &str) {
        let n = self.failures(url).saturating_add(1);
        self.recipients
            .insert(url.to_owned(), (n, Instant::now() + pause(n)));
        *self.messages.entry(message.to_owned()).or_default() += 1;
        self.looked_at(message);
    }

    fn sent(&mut self, url: &str, message: &str) {
        self.recipients.remove(url);
        self.messages.remove(message);
        self.looked.remove(message);
    }

    /// Notes that a message was looked at and did not get through.
    fn looked_at(&mut self, message: &str) -> &mut Looked {
        let t = Instant::now();
        let l = self
            .looked
            .entry(message.to_owned())
            .or_insert_with(|| Looked {
                at: t,
                why: String::new(),
                said: t,
            });
        l.at = t;
        l
    }

    /// Notes that a message was passed over; whether the log is to say so.
    /// `known`: a signed event mentions it.
    fn passed_over(&mut self, message: &str, why: &str, known: bool) -> bool {
        let quiet = self.crowded && !known;
        let l = self.looked_at(message);
        let say = l.why != why || l.at.duration_since(l.said) > SAY_AGAIN;
        if say {
            l.why = why.to_owned();
            l.said = l.at;
        }
        say && !quiet
    }

    /// Notes that the waiting message `message` is held back in a row under
    /// another ID; whether the log is to say so.
    fn held_in_another_row(&mut self, message: &str, why: &str) -> bool {
        let said = self.moved.get(message);
        let say = said.is_none_or(|(w, at)| w != why || at.elapsed() > SAY_AGAIN);
        if say {
            self.moved
                .insert(message.to_owned(), (why.to_owned(), Instant::now()));
        }
        say
    }

    /// The messages looked at, the one longest ago first. Kept are those that
    /// still wait, and rows that no event mentions as long as they were looked
    /// at lately: of too many, those looked at last.
    fn looked_in_order(&mut self, waiting: &[String]) -> Vec<String> {
        let waits = |id: &String| waiting.binary_search(id).is_ok();
        self.moved.retain(|id, _| waits(id));
        self.looked
            .retain(|id, l| waits(id) || l.at.elapsed() < SAY_AGAIN);
        let mut strangers: Vec<Instant> = self
            .looked
            .iter()
            .filter(|(id, _)| !waits(id))
            .map(|(_, l)| l.at)
            .collect();
        // Over again only once there are far fewer.
        let limit = if self.crowded {
            STRANGERS / 2
        } else {
            STRANGERS
        };
        self.crowded = strangers.len() > limit;
        if strangers.len() > STRANGERS {
            strangers.sort_unstable_by(|a, b| b.cmp(a));
            let oldest = strangers[STRANGERS - 1];
            self.looked.retain(|id, l| waits(id) || l.at >= oldest);
        }
        let mut ids: Vec<(Instant, String)> = self
            .looked
            .iter()
            .map(|(id, l)| (l.at, id.clone()))
            .collect();
        ids.sort();
        ids.into_iter().map(|(_, id)| id).collect()
    }
}

const SENT: &str = "key.revocation.sent";
const WAITING: &str = "key.revocation.waiting";
const DELIVERED: &str = "key.revocation.delivered";
const RESOLVED: &str = "key.revocation.resolved";

/// The key an asset was registered with, as the audit event says: enough to
/// recognise it, without showing its name to those who read the trail.
/// Events from before 0.3.8 do not have it.
pub(crate) fn key_hash(organization: &str, broker: &str, key_ref: &str) -> String {
    let parts = serde_json::json!([organization, broker, key_ref]);
    encompute_verification::service::sha256_hex(parts.to_string().as_bytes())
}

/// What the event of an asset's registration says of its key.
struct Registered {
    /// Whether it was registered with a key at all.
    has_key: bool,
    key: Option<String>,
}

impl Registered {
    fn of(e: &AuditEvent) -> Self {
        Self {
            has_key: e.refs.contains_key("key_provider"),
            key: e.refs.get("key_sha256").cloned(),
        }
    }
}

const REGISTERED: &str = "asset.registered";
const REVOKED: &str = "asset.revoked";
const GAP: &str = "audit.gap.recorded";
/// Why a recovery revokes an asset again.
pub(crate) const REAPPLIED: &str = "anchored_revocation_reapplied";

/// Which revocations wait for their key broker, by message ID, as the signed
/// audit events say: the outbox is only a table, in which a message can be
/// deleted, or an old one marked as never delivered.
#[derive(Default)]
pub struct Revocations {
    waiting: BTreeMap<String, Waiting>,
    done: BTreeSet<String>,
    /// The assets registered, with a key or without.
    keys: BTreeMap<String, Registered>,
    /// The assets revoked, by a signed event.
    revoked: BTreeSet<String>,
    /// The assets revoked by an event from before events were signed. It
    /// counts only if the state anchor held the revocation when signing
    /// began: anyone who could write to the database could have added such an
    /// event.
    revoked_before: BTreeSet<String>,
    /// The assets a signed event names a revocation's message for.
    told: BTreeSet<String>,
    /// Whether a recovery lost events, at any time: an asset that uses a
    /// revoked key now may have been registered in one of them.
    gap: bool,
}

impl Revocations {
    /// Whether `e` changes anything here.
    pub fn concerns(e: &AuditEvent) -> bool {
        [SENT, WAITING, DELIVERED, RESOLVED, REGISTERED, REVOKED].contains(&e.action.as_str())
    }

    /// Whether `e` is part of a revocation: what an anchored checkpoint is
    /// owed for.
    pub(crate) fn revokes(e: &AuditEvent) -> bool {
        Self::concerns(e) && e.action != REGISTERED
    }

    /// Takes in an event from before events were signed: what it says of an
    /// asset's key and revocation. Which revocations waited then is said by
    /// signed events.
    pub fn see_unsigned(&mut self, e: &AuditEvent) {
        if e.action == REGISTERED {
            // An asset is registered once: a second event was planted.
            self.keys
                .entry(e.resource_id.clone())
                .or_insert_with(|| Registered::of(e));
        } else if e.action == REVOKED {
            self.revoked_before.insert(e.resource_id.clone());
        }
    }

    /// Takes in an event of the checked chain; oldest first, again and again
    /// if need be.
    pub fn see(&mut self, e: &AuditEvent) {
        self.gap |= e.action == GAP;
        if e.action == REVOKED {
            self.revoked.insert(e.resource_id.clone());
        } else {
            self.see_unsigned(e);
        }
        let Some(id) = e.refs.get("message").filter(|_| Self::concerns(e)) else {
            return;
        };
        if e.resource_type == "asset" {
            self.told.insert(e.resource_id.clone());
        }
        if e.action == DELIVERED || e.action == RESOLVED {
            self.finished(id);
        } else if !self.done.contains(id) {
            self.waiting.insert(id.clone(), Waiting::of(e));
        }
    }

    /// Those that wait have waited `seconds` longer (tests).
    #[doc(hidden)]
    pub fn waited(&mut self, seconds: u64) {
        for w in self.waiting.values_mut() {
            w.at = w.at.saturating_sub(seconds);
        }
    }

    fn finished(&mut self, id: &str) {
        self.waiting.remove(id);
        self.done.insert(id.to_owned());
    }

    /// Why the revocation `m` is not to be sent, whatever the outbox says.
    fn refuses(&self, m: &MessageEnvelope) -> Option<&'static str> {
        if self.done.contains(&m.message_id) {
            return Some("it was delivered before");
        }
        (!self.waiting.contains_key(&m.message_id))
            .then_some("no signed audit event checked so far says that it waits")
    }

    /// Takes in what this process just wrote, before the event is read back:
    /// a revocation of `asset`, and the message that waits for it.
    pub(crate) fn wrote(&mut self, asset: &str, waits: Option<Message>) {
        self.revoked.insert(asset.to_owned());
        if waits.is_some() {
            self.told.insert(asset.to_owned());
        }
        if let Some((id, w)) = waits.filter(|(id, _)| !self.done.contains(id)) {
            self.waiting.insert(id, w);
        }
    }

    /// Whether an event read so far says that `asset` was registered.
    pub(crate) fn registered(&self, asset: &str) -> bool {
        self.keys.contains_key(asset)
    }

    /// Whether a recovery lost events, at any time.
    pub(crate) fn has_gap(&self) -> bool {
        self.gap
    }

    /// The assets a signed event says were revoked.
    pub(crate) fn signed(&self) -> &BTreeSet<String> {
        &self.revoked
    }

    /// Whether any event says that `asset` was revoked, signed or not.
    pub(crate) fn mentions(&self, asset: &str) -> bool {
        self.revoked.contains(asset) || self.revoked_before.contains(asset)
    }

    /// Whether an event says that `asset` was revoked; one that is not signed
    /// counts if the state anchor holds the revocation, and not from a row
    /// only (`recorded`).
    pub(crate) fn is_revoked(&self, asset: &str, recorded: &BTreeSet<String>) -> bool {
        self.revoked.contains(asset) || self.revoked_earlier(asset, recorded)
    }

    fn revoked_earlier(&self, asset: &str, recorded: &BTreeSet<String>) -> bool {
        self.revoked_before.contains(asset) && recorded.contains(asset)
    }

    /// Whether the events lack what became of the anchored revocation of
    /// `asset`: neither a message for its key broker, nor that it was revoked
    /// before 0.3.8 (which left no such event).
    pub(crate) fn lost_message(&self, asset: &str, recorded: &BTreeSet<String>) -> bool {
        !self.told.contains(asset)
            && !self.revoked_earlier(asset, recorded)
            && self.keys.get(asset).is_none_or(|r| r.has_key)
    }

    /// Whether `asset` was revoked before 0.3.8, and no event says whether its
    /// key broker still waited for that.
    pub(crate) fn unsure(&self, asset: &str) -> bool {
        self.revoked_before.contains(asset)
            && !self.told.contains(asset)
            && self.keys.get(asset).is_none_or(|r| r.has_key)
    }

    /// Whether `asset` was registered with a key other than the one its row
    /// shows (`None`: no key that can be read), or without one, or no event
    /// says that it was registered. Registered before 0.3.8, only whether it
    /// had a key is known.
    pub(crate) fn key_changed(&self, asset: &str, shown: Option<&str>) -> bool {
        match (self.keys.get(asset), shown) {
            (Some(r), Some(k)) => !r.has_key || r.key.as_deref().is_some_and(|x| x != k),
            (Some(r), None) => r.has_key,
            // Its registration was lost: whether it had a key is not known.
            (None, _) => true,
        }
    }

    /// Whether the events say which key `asset` was registered with.
    fn knows_key(&self, asset: &str) -> bool {
        self.keys
            .get(asset)
            .is_some_and(|r| !r.has_key || r.key.is_some())
    }

    /// An asset other than `asset`, not revoked, that was registered with
    /// `key`.
    fn other_with_key(
        &self,
        asset: &str,
        key: &str,
        recorded: &BTreeSet<String>,
    ) -> Option<String> {
        self.keys
            .iter()
            .find(|(id, r)| {
                r.key.as_deref() == Some(key) && *id != asset && !self.is_revoked(id, recorded)
            })
            .map(|(id, _)| id.clone())
    }
}

/// The hash and the version of the key `key` that the row of an asset of
/// `organization` shows.
fn shown_key(organization: &str, key: &Value) -> (String, String) {
    let get = |k: &str| key[k].as_str().unwrap_or("");
    (
        key_hash(organization, get("broker"), get("key_ref")),
        key["key_version"].to_string(),
    )
}

/// None for the first three failures in a row, then 2 s, 4 s and so on.
fn pause(failures: u32) -> Duration {
    match failures.checked_sub(4) {
        None => Duration::ZERO,
        Some(n) => Duration::from_secs(2 << n.min(5)).min(LONGEST_PAUSE),
    }
}

impl Control {
    fn deliveries(&self) -> std::sync::MutexGuard<'_, Deliveries> {
        self.deliveries.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub(crate) fn revocations(&self) -> std::sync::MutexGuard<'_, Revocations> {
        self.revocations.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Claims a message, unless another thread is sending or recording it.
    fn under_way(&self, message: &str) -> Option<UnderWay<'_>> {
        self.deliveries()
            .under_way
            .insert(message.to_owned())
            .then(|| UnderWay {
                control: self,
                message: message.to_owned(),
            })
    }

    /// Delivers pending outbox messages (at least once), each until its
    /// recipient takes it. Every recipient gets one message in turn. One that
    /// fails gets no further message in the round, and longer and longer
    /// pauses after it, so it does not hold up the others. A message that
    /// cannot be read, that this control plane did not sign, that was
    /// delivered before, or that would destroy another asset's key, is passed
    /// over, and the next round looks at the others first.
    /// First what was taken before and could not be recorded.
    pub fn deliver_outbox(&self) -> Result<()> {
        let began = Instant::now();
        let mut problem = None;
        let unrecorded = self.deliveries().unrecorded.clone();
        for (id, taken) in unrecorded {
            if began.elapsed() > ROUND {
                break;
            }
            // The thread that sent it may still be recording it, or be done.
            let Some(_claim) = self.under_way(&taken.message) else {
                continue;
            };
            if !self.deliveries().unrecorded.contains_key(&id) {
                continue;
            }
            if let Err(e) = self.record_delivery(&id, &taken) {
                problem = Some(e);
            }
        }
        if let Err(e) = self.name_never_queued() {
            problem = problem.or(Some(e));
        }
        // Then the revocations signed events mention, and only then the rest:
        // whatever else is in the outbox does not keep one of them back.
        for known in [true, false] {
            if let Err(e) = self.deliver_messages(began, known) {
                problem = problem.or(Some(e));
            }
        }
        problem.map_or(Ok(()), Err)
    }

    /// The part of [`Control::deliver_outbox`] a request waits for: the
    /// messages that a signed event mentions.
    pub(crate) fn deliver_waiting(&self) -> Result<()> {
        self.deliver_messages(Instant::now(), true)
    }

    /// One round, which `began` then, over the messages that a signed event
    /// mentions, or (not `known`) over the others.
    fn deliver_messages(&self, began: Instant, known: bool) -> Result<()> {
        if began.elapsed() > ROUND {
            return Ok(());
        }
        let mut problem = None;
        // A broker whose address was not known when the asset was revoked: the
        // one it has now.
        let waiting: Vec<String> = self.revocations().waiting.keys().cloned().collect();
        let looked = {
            let mut d = self.deliveries();
            let was = d.crowded;
            let looked = d.looked_in_order(&waiting);
            if d.crowded && !was {
                LogLine::new(&self.service_id, "outbox_crowded")
                    .field(
                        "action",
                        "the outbox holds more than 10000 rows that no signed audit event mentions: none is sent, and the log does not name each any more; someone is writing to the database",
                    )
                    .emit();
            }
            looked
        };
        let rows = self
            .db
            .conn()?
            .query(
                // Of too many rows, as many of each recipient. One that is too
                // large is not read (its size as stored is looked at first,
                // which needs no reading).
                "SELECT message_id, url,
                        CASE WHEN pg_column_size(envelope) <= $7
                             THEN CASE WHEN octet_length(envelope::text) <= $6
                                       THEN envelope END END
                   FROM (
                  SELECT * FROM (
                   SELECT o.*, min(attempts) OVER r AS tried, min(created_at) OVER r AS since
                     FROM (
                     SELECT message_id, to_url AS url, envelope, attempts, created_at,
                            p.at IS NULL AS new,
                            row_number() OVER (PARTITION BY to_url, p.at IS NULL
                                ORDER BY p.at, attempts, created_at) AS n
                       FROM (SELECT x.*, CASE WHEN x.url <> '' THEN x.url ELSE
                                 (SELECT s.url FROM service_accounts s
                                   WHERE s.id = x.recipient AND s.kind = 'keybroker'
                                     AND s.status = 'active'
                                     AND (s.organization_id IS NULL
                                          OR s.organization_id = x.envelope->>'organization'))
                                 END AS to_url
                               FROM outbox x WHERE x.delivered_at IS NULL
                                AND (x.message_id = ANY($2)) = $5) y
                       LEFT JOIN unnest($3::text[]) WITH ORDINALITY AS p (id, at)
                         ON p.id = y.message_id
                      WHERE to_url IS NOT NULL) o
                    WHERE n <= $1 WINDOW r AS (PARTITION BY url)) a
                   ORDER BY new DESC, n, tried, since LIMIT $4) l
                  ORDER BY tried, since, url, new, n",
                &[
                    &PER_RECIPIENT,
                    &waiting,
                    &looked,
                    &PER_ROUND,
                    &known,
                    &LARGEST,
                    &LARGEST_STORED,
                ],
            )
            .map_err(db_err)?;
        // The recipient with the least tried and oldest message first. For
        // each: those passed over before (which takes no time, or
        // they can be sent now), then the new ones, then those that failed.
        let mut order: Vec<(String, Vec<(String, MessageEnvelope)>)> = vec![];
        let mut places: BTreeMap<String, usize> = BTreeMap::new();
        for r in &rows {
            let Ok(id) = r.try_get::<_, String>(0) else {
                problem = Some(unread("a message"));
                continue;
            };
            let (Ok(url), Ok(envelope)) = (r.try_get::<_, String>(1), r.try_get::<_, Value>(2))
            else {
                problem = Some(self.unreadable(&id, known));
                continue;
            };
            let Ok(m) = serde_json::from_value::<MessageEnvelope>(envelope) else {
                problem = Some(self.unreadable(&id, known));
                continue;
            };
            let place = *places.entry(url).or_insert_with_key(|url| {
                order.push((url.clone(), vec![]));
                order.len() - 1
            });
            order[place].1.push((id, m));
        }
        {
            let mut d = self.deliveries();
            d.messages.retain(|id, _| waiting.binary_search(id).is_ok());
            order.sort_by_key(|(url, _)| d.failures(url));
            for (_, messages) in &mut order {
                messages.sort_by_key(|(id, _)| d.messages.get(id).copied().unwrap_or(0));
            }
            order.retain(|(url, _)| !d.paused(url));
        }
        let anchor = self.anchor.snapshot();
        let recorded = anchor.recorded_revocations();
        let mut queues: Vec<_> = order
            .into_iter()
            .map(|(url, messages)| (url, messages.into_iter()))
            .collect();
        while !queues.is_empty() {
            queues.retain_mut(|(url, messages)| loop {
                if began.elapsed() > ROUND {
                    return false;
                }
                let Some((id, m)) = messages.next() else {
                    return false;
                };
                match self.deliver(url, &id, m, known, &anchor.revoked, &recorded) {
                    Ok(Some(taken)) => return taken,
                    Ok(None) => {}
                    Err(e) => problem = Some(e),
                }
            });
        }
        problem.map_or(Ok(()), Err)
    }

    /// Notes that a row cannot be read. The log names each, once an hour: a
    /// round reports only one problem.
    fn unreadable(&self, id: &str, known: bool) -> Error {
        let e = unread(&format!("message {id}"));
        if self.deliveries().passed_over(id, &e.message, known) {
            LogLine::new(&self.service_id, "outbox_unreadable")
                .id("message", Some(id))
                .field("error", &e.message)
                .emit();
        }
        e
    }

    /// Sends one message, unless it is not to be sent: `None` then.
    /// Otherwise whether the recipient took it. `waited`: it was read as one
    /// that a signed event mentions.
    fn deliver(
        &self,
        url: &str,
        id: &str,
        m: MessageEnvelope,
        waited: bool,
        anchored: &BTreeSet<String>,
        recorded: &BTreeSet<String>,
    ) -> Result<Option<bool>> {
        let Some(_claim) = self.under_way(&m.message_id) else {
            return Ok(None);
        };
        // Taken since the row was read, by a request or the background thread.
        let since = waited && self.revocations().done.contains(id);
        if since || self.deliveries().unrecorded.contains_key(id) {
            return Ok(None);
        }
        let known = self.revocations().waiting.contains_key(id);
        let passed = |why: &str| {
            if self.deliveries().passed_over(id, why, known) {
                LogLine::new(&self.service_id, "outbox_passed_over")
                    .id("message", Some(id))
                    .field("error", why)
                    .emit();
            }
            Ok(None)
        };
        // Said once an hour: a held message may wait for long.
        let hold = |asset: &str, other: Option<String>, why: &str| {
            // In a row under another ID, however many there are: once for the
            // message, which is one that waits.
            let moved =
                id != m.message_id && self.revocations().waiting.contains_key(&m.message_id);
            let say = if moved {
                let mut d = self.deliveries();
                d.looked_at(id);
                d.held_in_another_row(&m.message_id, why)
            } else {
                self.deliveries().passed_over(id, why, known)
            };
            if say {
                let mut l = LogLine::new(&self.service_id, "key_revocation_held")
                    // The ID it was signed with: `resolve-revocation` takes it.
                    .id("message", Some(&m.message_id))
                    .field("asset", asset)
                    .field("key", m.payload["key_ref"].as_str().unwrap_or(""))
                    .field(
                        "key_version",
                        m.payload["key_version"].as_u64().unwrap_or(0),
                    );
                if let Some(o) = other {
                    l = l.field("other_asset", o);
                }
                if id != m.message_id {
                    l = l.field("outbox_row", id);
                }
                l.field("action", why).emit();
            }
            Ok(None)
        };
        let signed = open(
            &m,
            &self.signer.public_key_hex(),
            &m.recipient,
            now().min(m.expires_at),
        );
        if let Err(e) = signed {
            return passed(&e.message);
        }
        let revocation = m.kind == REVOKED;
        if let Some(why) = self.revocations().refuses(&m).filter(|_| revocation) {
            return passed(why);
        }
        let asset = revocation.then(|| m.payload["asset"].as_str().unwrap_or("").to_owned());
        if let Some(asset) = &asset {
            // A key broker learns of a revocation only once the anchor holds
            // it: a restored database cannot then un-revoke an asset whose
            // key the broker already destroyed without it being noticed.
            if !anchored.contains(asset) {
                self.deliveries().looked_at(id);
                return Ok(None);
            }
            let known = self.revocations().waiting.get(&m.message_id).cloned();
            if known.as_ref().is_some_and(|w| w.held) {
                return hold(
                    asset,
                    None,
                    "a recovery lost audit events, so nothing shows whether this key was replaced since: check the key in the broker. Unless an asset still uses it, stop the broker, revoke this version (`encompute keys revoke --asset KEY --version N`, with the --broker and key options the broker runs with) and start it again. Then run `encompute-control resolve-revocation --operator NAME --message ID` (see docs/deployment.md)",
                );
            }
            // Where the signed event says; without an address then, the one
            // the broker's account has now, whatever the row says.
            let address = match known.as_ref().and_then(|w| w.address.clone()) {
                Some(a) => Some(a),
                None => self.broker_address(&m)?.as_deref().map(address_hash),
            };
            if address != Some(address_hash(url)) {
                return hold(
                    asset,
                    None,
                    "its address in the outbox is not the one the key broker had when the asset was revoked: nothing is sent there. Someone changed it, or the broker moved. Put the address back, or stop the broker, revoke the key in its own state, start it again and run `encompute-control resolve-revocation --operator NAME --message ID` (see docs/deployment.md)",
                );
            }
            if let Some(other) = self.other_asset(&m, recorded)? {
                return hold(
                    asset,
                    Some(other),
                    "the broker revokes every version of a key, and another active asset uses the same one. If that asset uses the same version, revoke it too: nothing else can be done before. If it uses another version, stop the broker, revoke only this one (`encompute keys revoke --asset KEY --version N`, with the --broker and key options the broker runs with), start it again and run `encompute-control resolve-revocation --operator NAME --message ID` (see docs/deployment.md)",
                );
            }
        }
        let taken = Taken {
            // The ID it was signed with, whatever the row says.
            message: m.message_id.clone(),
            recipient: m.recipient.clone(),
            organization: m.organization.clone(),
            asset,
        };
        if let Err(e) = self.renewed(m).and_then(|m| self.transport.send(url, &m)) {
            let mut l = LogLine::new(&self.service_id, "outbox_retry")
                .id("message", Some(id))
                .field("recipient", &taken.recipient);
            if let Some(asset) = &taken.asset {
                l = l.field("asset", asset);
            }
            l.field("error", &e.message).emit();
            self.deliveries().failed(url, id);
            // Counted up to a bound, so that the number can always be stored.
            self.db
                .conn()?
                .execute(
                    "UPDATE outbox SET attempts = LEAST(attempts, 1000000) + 1, last_error = $2 WHERE message_id = $1",
                    &[&id, &e.message],
                )
                .map_err(db_err)?;
            return Ok(Some(false));
        }
        {
            let mut d = self.deliveries();
            d.sent(url, id);
            d.unrecorded.insert(id.to_owned(), taken.clone());
        }
        self.revocations().finished(&taken.message);
        self.record_delivery(id, &taken)?;
        Ok(Some(true))
    }

    /// Stores that the message of row `id` was taken. Kept in mind until that
    /// succeeds: it is not sent again meanwhile.
    fn record_delivery(&self, id: &str, taken: &Taken) -> Result<()> {
        self.db.tx(|t| {
            t.execute(
                "UPDATE outbox SET delivered_at = now(), attempts = LEAST(attempts, 1000000) + 1 WHERE message_id = $1",
                &[&id],
            )
            .map_err(db_err)?;
            if let Some(asset) = &taken.asset {
                let mut d = AuditDraft::new(
                    &self.service_id,
                    "background",
                    DELIVERED,
                    "asset",
                    asset,
                    Outcome::Succeeded,
                )
                .r#ref("broker", audit::name_reference(&taken.recipient))
                .r#ref("message", taken.message.clone());
                if let Some(o) = &taken.organization {
                    d = d.org(o);
                }
                audit::append(t, &self.signer, d)?;
            }
            Ok(())
        })?;
        self.deliveries().unrecorded.remove(id);
        if taken.asset.is_some() {
            // Cut off the end of the chain while the service is stopped, the
            // event would be forgotten and the message sent again.
            self.checkpoint_owed.store(true, Relaxed);
        }
        Ok(())
    }

    /// The address the key broker of the revocation `m` has now.
    fn broker_address(&self, m: &MessageEnvelope) -> Result<Option<String>> {
        Ok(self
            .db
            .conn()?
            .query_opt(
                "SELECT url FROM service_accounts
                  WHERE id = $1 AND kind = 'keybroker' AND status = 'active'
                    AND (organization_id IS NULL OR organization_id = $2)",
                &[&m.recipient, &m.organization],
            )
            .map_err(db_err)?
            .and_then(|r| r.get(0)))
    }

    /// Another active asset with the key of the revocation `m`, registered
    /// before or after it: the broker would destroy that asset's key too.
    fn other_asset(
        &self,
        m: &MessageEnvelope,
        recorded: &BTreeSet<String>,
    ) -> Result<Option<String>> {
        let key = m.payload["key_ref"].as_str().unwrap_or("");
        let asset = m.payload["asset"].as_str().unwrap_or("");
        // What the audit events say, then the database: an asset registered
        // before 0.3.8 is known from there only.
        let hash = key_hash(m.organization.as_deref().unwrap_or(""), &m.recipient, key);
        let other = self.revocations().other_with_key(asset, &hash, recorded);
        if other.is_some() {
            return Ok(other);
        }
        let rows = self
            .db
            .conn()?
            .query(
                "SELECT id FROM assets
                  WHERE status = 'active' AND organization_id = $1 AND key_ref->>'broker' = $2
                    AND key_ref->>'key_ref' = $3 AND id <> $4
                  ORDER BY id",
                &[&m.organization, &m.recipient, &key, &asset],
            )
            .map_err(db_err)?;
        let known = self.revocations();
        Ok(rows
            .iter()
            .filter_map(|r| r.try_get::<_, String>(0).ok())
            .find(|id| !known.knows_key(id)))
    }

    /// The first start of 0.3.8: names the revocations of an earlier release
    /// that still wait for their key broker, and those it never made a message
    /// for. No other message from before is sent.
    pub(crate) fn note_waiting(&self, t: &mut impl GenericClient) -> Result<()> {
        let rows = t
            .query(
                // None that is too large, as in a round.
                "SELECT CASE WHEN pg_column_size(envelope) <= $2
                             THEN CASE WHEN octet_length(envelope::text) <= $1
                                       THEN envelope END END, url
                   FROM outbox WHERE delivered_at IS NULL ORDER BY created_at",
                &[&LARGEST, &LARGEST_STORED],
            )
            .map_err(db_err)?;
        let mut told = BTreeSet::new();
        for r in &rows {
            let Some(m) = r
                .try_get(0)
                .ok()
                .and_then(|v| serde_json::from_value::<MessageEnvelope>(v).ok())
            else {
                continue;
            };
            let ours = open(
                &m,
                &self.signer.public_key_hex(),
                &m.recipient,
                now().min(m.expires_at),
            )
            .is_ok();
            let (true, Some(asset)) = (ours, m.payload["asset"].as_str()) else {
                continue;
            };
            let mut d = AuditDraft::new(
                &self.service_id,
                "startup",
                WAITING,
                "asset",
                asset,
                Outcome::Succeeded,
            )
            .r#ref("broker", audit::name_reference(&m.recipient))
            .r#ref("message", m.message_id.clone());
            let url = r.try_get::<_, String>(1).unwrap_or_default();
            if !url.is_empty() {
                d = d.r#ref("address_sha256", address_hash(&url));
            }
            if let Some(o) = &m.organization {
                d = d.org(o);
            }
            audit::append(t, &self.signer, d)?;
            told.insert(asset.to_owned());
        }
        self.note_never_queued(t, &told)
    }

    /// The revocations an earlier release made no message for, because the
    /// key broker had no address or its service account was disabled (or the
    /// message is no longer one that can be sent): the broker still holds the
    /// key. Nothing is sent now either, since the key may have been replaced
    /// since. An operator is told (`name_never_queued`), until they say that it
    /// was dealt with.
    /// `told`: the assets whose message waits. An asset that only its row
    /// shows as revoked is reported as such (`revocations_without_record`).
    fn note_never_queued(&self, t: &mut impl GenericClient, told: &BTreeSet<String>) -> Result<()> {
        let rows = t
            .query(
                // From the events that were just checked: a recovery has not
                // taken them in yet. No release deletes a message. One that
                // is too large to be the control plane's own is not read.
                "SELECT a.id, a.organization_id, a.key_ref FROM assets a
                  WHERE a.status = 'revoked' AND a.key_ref->>'broker' IS NOT NULL
                    AND a.id IN (SELECT resource_id FROM audit_events WHERE action = 'asset.revoked')
                    AND a.id NOT IN (
                      SELECT CASE WHEN pg_column_size(envelope) <= $1
                                  THEN COALESCE(envelope->'payload'->>'asset', '') ELSE '' END
                        FROM outbox WHERE delivered_at IS NOT NULL)
                  ORDER BY a.id",
                &[&LARGEST_STORED],
            )
            .map_err(db_err)?;
        for r in &rows {
            let (asset, organization): (String, String) = (r.get(0), r.get(1));
            if told.contains(&asset) {
                continue;
            }
            let key: Value = r.get(2);
            let broker = key["broker"].as_str().unwrap_or("");
            let message = crate::model::new_id("msg");
            let shown = shown_key(&organization, &key);
            audit::append(
                t,
                &self.signer,
                AuditDraft::new(
                    &self.service_id,
                    "startup",
                    WAITING,
                    "asset",
                    &asset,
                    Outcome::Succeeded,
                )
                .org(&organization)
                .r#ref("broker", audit::name_reference(broker))
                .r#ref("message", message)
                .r#ref("never_queued", "true")
                .r#ref("key_sha256", shown.0)
                .r#ref("key_version", shown.1),
            )?;
        }
        Ok(())
    }

    /// Names in the log, once in each run of the service, the revocations an
    /// earlier release made no message for and no operator has dealt with.
    fn name_never_queued(&self) -> Result<()> {
        let waiting: Vec<(String, Waiting)> = {
            let named = self.deliveries().named.clone();
            self.revocations()
                .waiting
                .iter()
                .filter(|(id, w)| w.never_queued.is_some() && !named.contains(*id))
                .map(|(id, w)| (id.clone(), w.clone()))
                .collect()
        };
        if waiting.is_empty() {
            return Ok(());
        }
        let recorded = self.anchor.snapshot().recorded_revocations();
        for (message, w) in waiting {
            let row = self
                .db
                .conn()?
                .query_opt(
                    "SELECT a.key_ref,
                            (SELECT o.id FROM assets o
                              WHERE o.status = 'active' AND o.id <> a.id
                                AND o.organization_id = a.organization_id
                                AND o.key_ref->>'broker' = a.key_ref->>'broker'
                                AND o.key_ref->>'key_ref' = a.key_ref->>'key_ref'
                              ORDER BY o.key_ref->>'key_version'
                                       IS DISTINCT FROM a.key_ref->>'key_version', o.id
                              LIMIT 1)
                       FROM assets a WHERE a.id = $1",
                    &[&w.asset],
                )
                .map_err(db_err)?;
            let (key, other): (Value, Option<String>) = row.map_or((Value::Null, None), |r| {
                (
                    r.try_get(0).unwrap_or_default(),
                    r.try_get(1).ok().flatten(),
                )
            });
            let org = w.organization.as_deref().unwrap_or("");
            let mut l = LogLine::new(&self.service_id, "key_revocation_never_queued")
                .id("message", Some(&message))
                .field("asset", &w.asset);
            // Its row named another key at the first start: which one to revoke,
            // the database cannot say.
            if w.never_queued != Some(shown_key(org, &key)) {
                l.field(
                    "action",
                    "an earlier release made no message to a key broker for the revocation of this asset, and the database no longer shows the key that it showed at the first start of 0.3.8. Somebody changed it. Find the key in the asset owner's records or in a log of an earlier start, and do not revoke the one in the database. When it is dealt with, run `encompute-control resolve-revocation --operator NAME --message ID` (see docs/deployment.md)",
                )
                .emit();
                self.deliveries().named.insert(message);
                continue;
            }
            l = l
                .field("broker", key["broker"].as_str().unwrap_or(&w.broker))
                .field("key", key["key_ref"].as_str().unwrap_or(""))
                .field("key_version", key["key_version"].as_u64().unwrap_or(0));
            // Also what the audit events say: a changed row of the other asset
            // does not hide it.
            let signed = w
                .never_queued
                .as_ref()
                .and_then(|(hash, _)| self.revocations().other_with_key(&w.asset, hash, &recorded));
            if let Some(s) = signed.filter(|s| Some(s) != other.as_ref()) {
                l = l.field("other_asset_in_audit_trail", s);
            }
            if let Some(o) = other {
                l = l.field("other_asset", o);
            }
            l.field(
                "action",
                "an audit event from before the upgrade says that this asset was revoked, but there is no message to its key broker, which may still release the key, and none is sent now. Ask the asset's owner whether they revoked it, and whether this was its key: neither the event nor the database is proof. If so, and no active asset uses this version of the key (`other_asset` is one that the database shows with the same key, and with the same version if there is one; `other_asset_in_audit_trail` is one that a signed event shows with the same key, in whatever version), stop the broker, revoke this version (`encompute keys revoke --asset KEY --version N`, with the --broker and key options the broker runs with) and start it again. Then run `encompute-control resolve-revocation --operator NAME --message ID` (see docs/deployment.md)",
            )
            .emit();
            self.deliveries().named.insert(message);
        }
        Ok(())
    }

    /// After a recovery that lost audit events: no revocation that waits is
    /// sent any more without an operator. A key can have been replaced, by an
    /// asset whose registration is among the lost events, and a key broker
    /// destroys it for good. Returns the assets, with the message of each.
    pub(crate) fn hold_revocations(&self, operator: &str) -> Result<Vec<String>> {
        let waiting: Vec<(String, Waiting)> = self
            .revocations()
            .waiting
            .iter()
            .map(|(id, w)| (id.clone(), w.clone()))
            .collect();
        for (message, w) in waiting.iter().filter(|(_, w)| !w.held) {
            self.db.tx(|t| {
                let mut d = AuditDraft::new(
                    operator,
                    "recovery",
                    WAITING,
                    "asset",
                    &w.asset,
                    Outcome::Succeeded,
                )
                .r#ref("broker", w.broker.clone())
                .r#ref("message", message.clone())
                .r#ref("held", "events_lost");
                if let Some((key, version)) = &w.never_queued {
                    d = d
                        .r#ref("never_queued", "true")
                        .r#ref("key_sha256", key.clone())
                        .r#ref("key_version", version.clone());
                }
                if let Some(a) = &w.address {
                    d = d.r#ref("address_sha256", a.clone());
                }
                if let Some(o) = &w.organization {
                    d = d.org(o);
                }
                audit::append(t, &self.signer, d).map(|_| ())
            })?;
        }
        Ok(waiting
            .into_iter()
            .map(|(id, w)| format!("{} (message {id})", w.asset))
            .collect())
    }

    /// An operator's word that nothing is left to do for a revocation its
    /// key broker did not confirm: the key was revoked in the broker's own
    /// state, or the broker is gone. Recorded, and no longer reported.
    pub fn resolve_revocation(&self, operator: &str, message: &str) -> Result<()> {
        let known = self.revocations().waiting.get(message).cloned();
        let Some(Waiting { broker, .. }) = known else {
            return Err(Error::new(
                Code::NotFound,
                format!("no revocation waits under message {message}"),
            ));
        };
        self.db.tx(|t| {
            t.execute(
                "UPDATE outbox SET delivered_at = now(), last_error = 'resolved by an operator' WHERE message_id = $1",
                &[&message],
            )
            .map_err(db_err)?;
            audit::append(
                t,
                &self.signer,
                AuditDraft::new(
                    operator,
                    "recovery",
                    RESOLVED,
                    "message",
                    message,
                    Outcome::Succeeded,
                )
                .r#ref("broker", broker.clone())
                .r#ref("message", message.to_owned()),
            )
            .map(|_| ())
        })?;
        self.revocations().finished(message);
        Ok(())
    }

    /// `m`, signed again with the same ID and content when it runs out: a
    /// revocation is delivered however long its key broker was away. Only a
    /// message this control plane signed is signed again.
    fn renewed(&self, m: MessageEnvelope) -> Result<MessageEnvelope> {
        let t = now();
        if t.saturating_add(RENEW_BEFORE) < m.expires_at {
            return Ok(m);
        }
        open(
            &m,
            &self.signer.public_key_hex(),
            &m.recipient,
            t.min(m.expires_at),
        )?;
        seal_with_id(
            &self.signer,
            &m.kind,
            &m.recipient,
            Scope {
                organization: m.organization,
                project: m.project,
                job: m.job,
                round: m.round,
            },
            &m.payload,
            VALID_FOR,
            Some(m.message_id),
        )
    }

    /// Measures how long the oldest revocation has waited for its key
    /// broker, by the signed audit events and by the outbox, and raises the
    /// alarm when that is too long: also for one that is no longer in the
    /// outbox. Disabling the broker's service account does not end the wait (it
    /// destroys no key, and the account is a row of the database): an operator
    /// does, with `resolve-revocation`.
    pub(crate) fn measure_undelivered(&self) -> Result<()> {
        let oldest = self.revocations().waiting.values().map(|w| w.at).min();
        let known = oldest.map_or(0, |at| {
            i64::try_from(now().saturating_sub(at)).unwrap_or(i64::MAX)
        });
        // Said before the database is asked, which may take its time. Not
        // cleared yet: the outbox may say otherwise.
        if u64::try_from(known).unwrap_or(0) > STALLED_AFTER.as_secs() {
            self.note_undelivered(known);
        }
        let listed = self.db.conn().and_then(|mut c| {
            c.query_one(
                "SELECT COALESCE(EXTRACT(EPOCH FROM now() - min(o.created_at)), 0)::bigint
                   FROM outbox o JOIN service_accounts s ON s.id = o.recipient
                  WHERE o.delivered_at IS NULL AND s.status = 'active'",
                &[],
            )
            .and_then(|r| r.try_get::<_, i64>(0))
            .map_err(db_err)
        });
        self.note_undelivered(known.max(*listed.as_ref().unwrap_or(&0)));
        listed.map(|_| ())
    }

    fn note_undelivered(&self, age: i64) {
        self.metrics
            .set("encompute_undelivered_revocation_seconds", "all", age);
        let late = u64::try_from(age).unwrap_or(0) > STALLED_AFTER.as_secs();
        if late && !self.undelivered.swap(late, Relaxed) {
            LogLine::new(&self.service_id, "key_revocation_undelivered")
                .field("seconds", age)
                .emit();
        }
        self.undelivered.store(late, Relaxed);
    }
}

fn unread(which: &str) -> Error {
    Error::new(
        Code::Remote,
        format!("{which} in the outbox cannot be read, and so is not delivered; the others are"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_recipient_that_keeps_failing_is_asked_less_often() {
        let s: Vec<u64> = (1..12).map(|n| pause(n).as_secs()).collect();
        assert_eq!(s, [0, 0, 0, 2, 4, 8, 16, 32, 60, 60, 60]);
        assert_eq!(pause(u32::MAX), LONGEST_PAUSE);
    }

    /// However many unknown rows there are, the log says once an hour why a
    /// message in a row under another ID is held back.
    #[test]
    fn a_message_in_another_row_is_named_once_an_hour() {
        let mut d = Deliveries::default();
        let waiting = ["known".to_owned()];
        assert!(d.held_in_another_row("known", "why"));
        for _ in 0..3 {
            for i in 0..STRANGERS + 500 {
                d.passed_over(&format!("x-{i}"), "why", false);
            }
            d.looked_in_order(&waiting);
            assert!(!d.held_in_another_row("known", "why"));
        }
        assert!(d.held_in_another_row("known", "another"));
        d.moved.get_mut("known").unwrap().1 -= SAY_AGAIN + Duration::from_secs(1);
        assert!(d.held_in_another_row("known", "another"));
        d.looked_in_order(&[]);
        assert!(d.moved.is_empty());
    }

    /// More rows that no event mentions than are remembered: the log names no
    /// more of them, and still says why a revocation is held back.
    #[test]
    fn too_many_unknown_rows_are_not_logged_each() {
        let mut d = Deliveries::default();
        let waiting = ["known".to_owned()];
        assert!(d.passed_over("known", "why", true));
        for i in 0..STRANGERS + 500 {
            assert!(d.passed_over(&format!("x-{i}"), "why", false));
        }
        for round in 0..3 {
            let looked = d.looked_in_order(&waiting);
            assert!(d.crowded);
            assert_eq!(looked.len(), STRANGERS + 1);
            assert!(looked.contains(&"known".to_owned()));
            for i in 0..600 {
                assert!(!d.passed_over(&format!("x-{i}"), "why", false), "{round}");
            }
            assert!(!d.passed_over("known", "why", true));
            assert!(d.passed_over("known", &format!("another {round}"), true));
            assert!(d.passed_over("known", "why", true));
        }
        d.looked.retain(|id, _| id == "known");
        d.looked_in_order(&waiting);
        assert!(!d.crowded);
        assert!(d.passed_over("x-new", "why", false));
    }
}
