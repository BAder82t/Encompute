//! Delivering messages to other services: key revocations to key brokers.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};

use serde_json::Value;

use encompute_ir::{Code, Error, Result};
use encompute_verification::service::{now, open, seal_with_id, MessageEnvelope, Scope};

use crate::control::{Control, STALLED_AFTER};
use crate::db::db_err;
use crate::log::LogLine;

/// How long one round of deliveries may take before it leaves the rest to
/// the next one (a send under way is finished, 30 s at most): the other
/// background work waits meanwhile.
const ROUND: Duration = Duration::from_secs(30);
/// The messages one round reads for each recipient.
const PER_RECIPIENT: i64 = 100;
/// The longest pause before a recipient that keeps failing is tried again.
const LONGEST_PAUSE: Duration = Duration::from_secs(60);
/// How long a message may be used, and how long before the end it is signed
/// anew.
pub(crate) const VALID_FOR: u64 = 7 * 24 * 3600;
const RENEW_BEFORE: u64 = 3600;

/// The recipients (by URL) whose last message failed: how often in a row,
/// and when the next one may be sent.
#[derive(Default)]
pub struct Deliveries(BTreeMap<String, (u32, Instant)>);

impl Deliveries {
    fn failures(&self, url: &str) -> u32 {
        self.0.get(url).map_or(0, |(n, _)| *n)
    }

    fn paused(&self, url: &str) -> bool {
        self.0.get(url).is_some_and(|(_, at)| Instant::now() < *at)
    }

    fn failed(&mut self, url: &str) {
        let n = self.failures(url).saturating_add(1);
        self.0
            .insert(url.to_owned(), (n, Instant::now() + pause(n)));
    }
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

    /// Delivers pending outbox messages (at least once), each until its
    /// recipient takes it. A recipient that fails gets no further message in
    /// the round, and longer and longer pauses after it, so it does not hold
    /// up the others; one whose messages went through is served first. A
    /// message that cannot be read is reported and passed over.
    pub fn deliver_outbox(&self) -> Result<()> {
        let rows = self
            .db
            .conn()?
            .query(
                "SELECT message_id, url, envelope FROM (
                     SELECT message_id, url, envelope, attempts, created_at,
                            row_number() OVER (PARTITION BY url ORDER BY attempts, created_at) AS n
                       FROM outbox WHERE delivered_at IS NULL) o
                  WHERE n <= $1 ORDER BY attempts, created_at",
                &[&PER_RECIPIENT],
            )
            .map_err(db_err)?;
        // By recipient, the one with the least tried and oldest message first.
        let mut order: Vec<(String, Vec<(String, Value)>)> = vec![];
        let mut unreadable = None;
        for r in &rows {
            match (r.try_get(0), r.try_get::<_, String>(1), r.try_get(2)) {
                (Ok(id), Ok(url), Ok(envelope)) => {
                    match order.iter_mut().find(|(u, _)| *u == url) {
                        Some((_, messages)) => messages.push((id, envelope)),
                        None => order.push((url, vec![(id, envelope)])),
                    }
                }
                _ => unreadable = Some("a message".to_owned()),
            }
        }
        let anchored = self.anchor.snapshot();
        order.sort_by_key(|(url, _)| self.deliveries().failures(url));
        let began = Instant::now();
        for (url, messages) in order {
            if self.deliveries().paused(&url) {
                continue;
            }
            for (id, envelope) in messages {
                if began.elapsed() > ROUND {
                    break;
                }
                let Ok(m) = serde_json::from_value::<MessageEnvelope>(envelope) else {
                    unreadable = Some(format!("message {id}"));
                    continue;
                };
                // A key broker learns of a revocation only once the anchor
                // holds it: a restored database cannot then un-revoke an
                // asset whose key the broker already destroyed without it
                // being noticed.
                if m.kind == "asset.revoked"
                    && !m.payload["asset"]
                        .as_str()
                        .is_some_and(|a| anchored.revoked.contains(a))
                {
                    continue;
                }
                let sent = self.renewed(m).and_then(|m| self.transport.send(&url, &m));
                let failed = sent.is_err();
                let mut c = self.db.conn()?;
                match sent {
                    Ok(()) => c.execute("UPDATE outbox SET delivered_at = now(), attempts = attempts + 1 WHERE message_id = $1", &[&id]),
                    Err(e) => {
                        LogLine::new(&self.service_id, "outbox_retry").id("message", Some(&id)).field("error", &e.message).emit();
                        // Counted up to a bound, so that the number can
                        // always be stored.
                        c.execute(
                            "UPDATE outbox SET attempts = LEAST(attempts, 1000000) + 1, last_error = $2 WHERE message_id = $1",
                            &[&id, &e.message],
                        )
                    }
                }
                .map_err(db_err)?;
                if failed {
                    self.deliveries().failed(&url);
                    break;
                }
                self.deliveries().0.remove(&url);
            }
        }
        match unreadable {
            None => Ok(()),
            Some(which) => Err(Error::new(
                Code::Remote,
                format!(
                    "{which} in the outbox cannot be read, and so is not delivered; the others are"
                ),
            )),
        }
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
    /// broker, and raises the alarm when that is too long. A broker whose
    /// service account was disabled is still sent the message, but nobody
    /// is asked to look after it.
    pub(crate) fn measure_undelivered(&self) -> Result<()> {
        let age: i64 = self
            .db
            .conn()?
            .query_one(
                "SELECT COALESCE(EXTRACT(EPOCH FROM now() - min(o.created_at)), 0)::bigint
                   FROM outbox o JOIN service_accounts s ON s.id = o.recipient
                  WHERE o.delivered_at IS NULL AND s.status = 'active'",
                &[],
            )
            .map_err(db_err)?
            .try_get(0)
            .map_err(db_err)?;
        self.metrics
            .set("encompute_undelivered_revocation_seconds", "all", age);
        let late = u64::try_from(age).unwrap_or(0) > STALLED_AFTER.as_secs();
        if late && !self.undelivered.swap(late, Relaxed) {
            LogLine::new(&self.service_id, "key_revocation_undelivered")
                .field("seconds", age)
                .emit();
        }
        self.undelivered.store(late, Relaxed);
        Ok(())
    }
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
}
