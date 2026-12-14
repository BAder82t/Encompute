//! The SecAgg coordinator's outbox: the control-plane messages that follow
//! a release.
//!
//! Only messages that do not gate a release are queued: the commits of a
//! round's reservations (`privacy.event` with a `commit`) and the round's
//! completion (`secagg.round.completed`). A reservation is always sent
//! first and synchronously: if the control plane does not record it,
//! nothing is released. The messages that follow are written here before
//! the release and then delivered, so a coordinator that stops, or a
//! control plane that is down, at that moment no longer loses them.
//!
//! The file is one JSON document, replaced atomically (a temporary file in
//! the same directory, fsynced, renamed, the directory fsynced; mode 0600),
//! under an exclusive lock (`<file>.lock`), so a coordinator and a flush
//! never write at once. The lock is never held during a send: a release
//! that queues its messages never waits on the network. An entry leaves the
//! file only after the control plane accepted it. A file that cannot be read or does not parse is an error
//! that names it; it is never replaced, truncated or skipped.
//!
//! Delivery is idempotent: an entry's ID is derived from its round, kind and
//! payload under the coordinator's service key, and is the message ID of
//! every send of it. The control plane applies a message once by its ID,
//! and a privacy event once by its event ID. Without the key nobody can
//! predict an ID (and claim it first with another message) or forge an
//! entry; an entry of another kind is never delivered. Removing or
//! reordering whole entries is not detected.

use std::path::{Path, PathBuf};
use std::time::Duration;

use std::sync::Arc;

use encompute_ir::{Code, Error, Result};
use encompute_verification::service::sha256_hex;
use encompute_verification::ServiceSigner;
use serde::{Deserialize, Serialize};

use super::{io, sibling, write_atomic, write_atomic_staged, WriteFail};

/// The outbox beside a ledger directory.
pub const FILE_NAME: &str = "control-outbox.json";
const VERSION: u32 = 1;

/// One queued message.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    /// The message ID of every send of this entry.
    pub id: String,
    pub round: String,
    pub kind: String,
    pub payload: serde_json::Value,
    /// Unix seconds when it was queued.
    pub queued_at: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    version: u32,
    entries: Vec<Entry>,
}

/// The signature domain of message IDs: never the domain of a message.
const ID_DOMAIN: &str = "encompute/secagg-message-id/v1";

/// The message ID of `kind` with `payload` in `round`, sent by `me`: the
/// same message always has the same ID, in this process and in a later
/// one. It is a hash of `me`'s signature over the message (Ed25519 signing
/// is deterministic), so only the holder of the service key can compute it
/// (review finding OB-F1: an ID anyone could compute could be claimed
/// first by another sender, and the control plane would then answer the
/// real message as a duplicate).
pub fn message_id(
    me: &ServiceSigner,
    round: &str,
    kind: &str,
    payload: &serde_json::Value,
) -> Result<String> {
    let sig = me.sign(
        ID_DOMAIN,
        &serde_json::json!({
            "round": round,
            "kind": kind,
            "payload": payload,
        }),
    )?;
    Ok(format!("msg_{}", &sha256_hex(sig.as_bytes())[..32]))
}

/// What may wait in the outbox: a commit or a round's completion. A
/// reservation gates a release and is never queued.
pub fn queueable(kind: &str, payload: &serde_json::Value) -> bool {
    match kind {
        "secagg.round.completed" => true,
        "privacy.event" => payload["event"]["kind"] == "commit",
        _ => false,
    }
}

/// What a delivery did.
#[derive(Debug)]
pub struct Delivery {
    pub sent: usize,
    pub left: usize,
    /// Why delivery stopped before the end, if it did.
    pub stopped: Option<Error>,
}

pub struct Outbox {
    path: PathBuf,
    me: Arc<ServiceSigner>,
}

impl Outbox {
    /// The outbox at `path`, of the coordinator whose service key is `me`.
    pub fn at(path: impl Into<PathBuf>, me: Arc<ServiceSigner>) -> Self {
        Self {
            path: path.into(),
            me,
        }
    }

    /// The outbox of a ledger directory.
    pub fn beside(ledger: &Path, me: Arc<ServiceSigner>) -> Self {
        Self::at(ledger.join(FILE_NAME), me)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The coordinator's service key, which seals every delivery.
    pub fn signer(&self) -> Arc<ServiceSigner> {
        self.me.clone()
    }

    fn corrupt(&self, why: impl std::fmt::Display) -> Error {
        Error::new(
            Code::Artifact,
            format!(
                "the control-plane outbox {} is damaged ({why}). Nothing was delivered, \
                 removed or overwritten: its entries are still in the file. Restore it from \
                 a copy, or move it aside after reading what it holds, then run \
                 `encompute aggregate flush`",
                self.path.display()
            ),
        )
    }

    /// Takes the exclusive lock, waiting a little for another process.
    fn lock(&self) -> Result<std::fs::File> {
        let lock_path = sibling(&self.path, "lock");
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&lock_path)
            .map_err(|e| io(&lock_path, e))?;
        let start = std::time::Instant::now();
        loop {
            match lock.try_lock() {
                Ok(()) => return Ok(lock),
                Err(std::fs::TryLockError::WouldBlock) => {}
                Err(std::fs::TryLockError::Error(e)) => return Err(io(&lock_path, e)),
            }
            if start.elapsed() > Duration::from_secs(30) {
                return Err(Error::new(
                    Code::Artifact,
                    format!(
                        "the control-plane outbox is in use by another process ({} is locked)",
                        lock_path.display()
                    ),
                ));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn read_unlocked(&self) -> Result<Vec<Entry>> {
        let bytes = match std::fs::read(&self.path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
            Err(e) => return Err(self.corrupt(format!("cannot be read: {e}"))),
        };
        if bytes.is_empty() {
            return Err(self.corrupt("it is empty"));
        }
        let doc: Document = serde_json::from_slice(&bytes)
            .map_err(|e| self.corrupt(format!("it does not parse: {e}")))?;
        if doc.version != VERSION {
            return Err(self.corrupt(format!("it is version {}", doc.version)));
        }
        for e in &doc.entries {
            if !queueable(&e.kind, &e.payload) {
                return Err(self.corrupt(format!(
                    "entry {} is a {} message of a kind that is never queued",
                    e.id, e.kind
                )));
            }
            let want = message_id(&self.me, &e.round, &e.kind, &e.payload)?;
            if e.id != want {
                return Err(self.corrupt(format!(
                    "entry {} does not match its contents under the service key of {} (it was \
                     edited, or queued under another key)",
                    e.id,
                    self.me.id()
                )));
            }
        }
        Ok(doc.entries)
    }

    fn write_unlocked(&self, entries: Vec<Entry>) -> Result<()> {
        let doc = Document {
            version: VERSION,
            entries,
        };
        let mut bytes = serde_json::to_vec_pretty(&doc).expect("serializable");
        bytes.push(b'\n');
        write_atomic(&self.path, &bytes)
    }

    /// The queued entries, oldest first. A missing file holds none.
    pub fn read(&self) -> Result<Vec<Entry>> {
        if !self.path.exists() {
            return Ok(vec![]);
        }
        let _lock = self.lock()?;
        self.read_unlocked()
    }

    /// Queues `items` for `round` after what is there, durably: when this
    /// returns, they are in the file. An item already queued is not queued
    /// twice. Returns how many were added.
    pub fn append(&self, round: &str, items: &[(&str, serde_json::Value)]) -> Result<usize> {
        if let Some(dir) = self.path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir).map_err(|e| io(dir, e))?;
        }
        let _lock = self.lock()?;
        let mut entries = self.read_unlocked()?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut added = 0;
        for (kind, payload) in items {
            if !queueable(kind, payload) {
                return Err(Error::new(
                    Code::PrivacyLedger,
                    format!("a {kind} message of this kind is never queued: nothing was queued"),
                ));
            }
            let id = message_id(&self.me, round, kind, payload)?;
            if entries.iter().any(|e| e.id == id) {
                continue;
            }
            entries.push(Entry {
                id,
                round: round.to_owned(),
                kind: (*kind).to_owned(),
                payload: payload.clone(),
                queued_at: now,
            });
            added += 1;
        }
        if added > 0 {
            let doc = Document {
                version: VERSION,
                entries,
            };
            let mut bytes = serde_json::to_vec_pretty(&doc).expect("serializable");
            bytes.push(b'\n');
            write_atomic_staged(&self.path, &bytes).map_err(|f| match f {
                WriteFail::Before(e) => e,
                // In the file, but a power loss may undo it: not queued as
                // far as the caller can rely on.
                WriteFail::Replaced(e) => Error::new(
                    e.code,
                    format!(
                        "they are in {}, but may not survive a power loss ({}); the next start \
                         or `encompute aggregate flush` delivers them",
                        self.path.display(),
                        e.message
                    ),
                ),
            })?;
        }
        Ok(added)
    }

    /// Sends the entries in order with `send`, removing each from the file
    /// only after `send` accepted it. Stops at the first refusal, so later
    /// entries never overtake it; that entry and the rest stay queued. A
    /// damaged file is an error and nothing is sent.
    ///
    /// The head is read under the lock and sent without it (review finding
    /// N2: a slow control plane must not hold up a release that queues).
    /// Two deliverers may then send the same head; the receiver applies it
    /// once, and the next entry is sent only after the head left the file.
    pub fn deliver(&self, mut send: impl FnMut(&Entry) -> Result<()>) -> Result<Delivery> {
        if !self.path.exists() {
            return Ok(Delivery {
                sent: 0,
                left: 0,
                stopped: None,
            });
        }
        let mut sent = 0;
        loop {
            let head = {
                let _lock = self.lock()?;
                self.read_unlocked()?.into_iter().next()
            };
            let Some(first) = head else {
                return Ok(Delivery {
                    sent,
                    left: 0,
                    stopped: None,
                });
            };
            if let Err(e) = send(&first) {
                let _lock = self.lock()?;
                return Ok(Delivery {
                    sent,
                    left: self.read_unlocked()?.len(),
                    stopped: Some(e),
                });
            }
            sent += 1;
            // Durable before the next send: a crash repeats at most the
            // one entry in flight, which the receiver applies once. Another
            // deliverer may have removed it already.
            let _lock = self.lock()?;
            let mut entries = self.read_unlocked()?;
            if let Some(i) = entries.iter().position(|e| e.id == first.id) {
                entries.remove(i);
                self.write_unlocked(entries)?;
            }
        }
    }

    /// Removes the entry with this ID without sending it, and returns it:
    /// for a message the control plane refuses for good (its asset was
    /// revoked, say), which would otherwise hold back every later one.
    pub fn discard(&self, id: &str) -> Result<Entry> {
        let _lock = self.lock()?;
        let mut entries = self.read_unlocked()?;
        let i = entries.iter().position(|e| e.id == id).ok_or_else(|| {
            Error::new(
                Code::InsecureConfiguration,
                format!(
                    "no entry {id} in {}: nothing was removed (`aggregate flush --list` \
                     shows the IDs)",
                    self.path.display()
                ),
            )
        })?;
        let gone = entries.remove(i);
        self.write_unlocked(entries)?;
        Ok(gone)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn dir(name: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("encompute-outbox-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn key(seed: u8) -> Arc<ServiceSigner> {
        Arc::new(ServiceSigner::from_seed("secagg-1", &[seed; 32]).unwrap())
    }

    fn outbox(d: &Path) -> Outbox {
        Outbox::beside(d, key(7))
    }

    fn items() -> Vec<(&'static str, serde_json::Value)> {
        vec![
            (
                "privacy.event",
                json!({"asset": "a", "event": {"kind": "commit", "n": 1}}),
            ),
            (
                "privacy.event",
                json!({"asset": "b", "event": {"kind": "commit", "n": 2}}),
            ),
            ("secagg.round.completed", json!({"duration_ms": 5})),
        ]
    }

    #[test]
    fn entries_keep_their_order_and_the_file_is_private() {
        let d = dir("order");
        let ob = outbox(&d);
        assert!(ob.read().unwrap().is_empty());
        assert_eq!(ob.append("r1", &items()).unwrap(), 3);
        // The same messages again are not queued twice.
        assert_eq!(ob.append("r1", &items()).unwrap(), 0);
        let e = ob.read().unwrap();
        assert_eq!(
            e.iter().map(|e| e.kind.as_str()).collect::<Vec<_>>(),
            ["privacy.event", "privacy.event", "secagg.round.completed"]
        );
        assert_eq!(e[0].payload["asset"], "a");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = std::fs::metadata(ob.path()).unwrap().permissions().mode();
            assert_eq!(m & 0o777, 0o600);
        }
        // The ID depends on the round, kind and payload (and the key).
        let done = json!({"duration_ms": 5});
        assert_eq!(
            e[2].id,
            message_id(&key(7), "r1", "secagg.round.completed", &done).unwrap()
        );
        assert_ne!(
            e[2].id,
            message_id(&key(7), "r2", "secagg.round.completed", &done).unwrap()
        );
    }

    /// Review finding OB-F1: an ID nobody else can compute. The same
    /// message under the same key has the same ID (a resend is applied
    /// once); under another key, or as a plain hash of the contents (what
    /// any participant could compute), it differs.
    #[test]
    fn ids_are_keyed_by_the_coordinators_service_key() {
        let p = json!({"asset": "a", "event": {"kind": "commit", "n": 1}});
        let id = message_id(&key(7), "r1", "privacy.event", &p).unwrap();
        assert_eq!(id, message_id(&key(7), "r1", "privacy.event", &p).unwrap());
        assert_ne!(id, message_id(&key(8), "r1", "privacy.event", &p).unwrap());
        let plain = encompute_verification::canonical::canonical_json(
            &json!({"round": "r1", "kind": "privacy.event", "payload": p}),
        )
        .unwrap();
        assert_ne!(id, format!("msg_{}", &sha256_hex(&plain)[..32]));
        assert!(id.starts_with("msg_") && id.len() == 36, "{id}");
    }

    /// Review finding OB-F8: an entry queued under another key, or of a
    /// kind that is never queued (a reservation), is refused and never
    /// sent; nothing of another kind can be queued.
    #[test]
    fn a_foreign_entry_or_one_of_another_kind_is_refused() {
        let d = dir("foreign");
        Outbox::beside(&d, key(8)).append("r1", &items()).unwrap();
        let ob = outbox(&d);
        let e = ob.deliver(|_| panic!("nothing is sent")).unwrap_err();
        assert!(e.message.contains("another key"), "{}", e.message);
        std::fs::remove_file(ob.path()).unwrap();
        let reserve = json!({"asset": "a", "event": {"kind": "reserve", "n": 1}});
        for (kind, payload) in [
            ("privacy.event", reserve.clone()),
            ("job.completed", json!({"receipt": {}})),
        ] {
            assert!(ob.append("r1", &[(kind, payload.clone())]).is_err());
            assert!(!ob.path().exists());
            // Written by hand with the right ID: still refused.
            let doc = json!({"version": 1, "entries": [{
                "id": message_id(&key(7), "r1", kind, &payload).unwrap(),
                "round": "r1", "kind": kind, "payload": payload, "queued_at": 0,
            }]});
            std::fs::write(ob.path(), serde_json::to_vec(&doc).unwrap()).unwrap();
            let e = ob.deliver(|_| panic!("nothing is sent")).unwrap_err();
            assert!(e.message.contains("never queued"), "{}", e.message);
            std::fs::remove_file(ob.path()).unwrap();
        }
    }

    /// Review finding OB-F7: an entry refused for good can be removed by
    /// its ID, and the rest stay in order.
    #[test]
    fn an_entry_can_be_discarded_by_its_id() {
        let d = dir("discard");
        let ob = outbox(&d);
        ob.append("r1", &items()).unwrap();
        let first = ob.read().unwrap()[0].clone();
        assert!(ob.discard("msg_nope").is_err());
        assert_eq!(ob.read().unwrap().len(), 3);
        assert_eq!(ob.discard(&first.id).unwrap(), first);
        let left = ob.read().unwrap();
        assert_eq!(left.len(), 2);
        assert_eq!(left[0].payload["asset"], "b");
    }

    #[test]
    fn an_entry_leaves_only_after_it_was_accepted_and_none_overtakes_another() {
        let d = dir("deliver");
        let ob = outbox(&d);
        ob.append("r1", &items()).unwrap();
        // The second send fails: the first is gone, the second and third stay.
        let mut n = 0;
        let r = ob
            .deliver(|_| {
                n += 1;
                if n == 2 {
                    Err(Error::new(Code::Remote, "down"))
                } else {
                    Ok(())
                }
            })
            .unwrap();
        assert_eq!((r.sent, r.left), (1, 2));
        assert!(r.stopped.is_some());
        assert_eq!(n, 2, "the third was sent past the failed second");
        let left = ob.read().unwrap();
        assert_eq!(left.len(), 2);
        assert_eq!(left[0].payload["asset"], "b");
        // Later, in order.
        let mut seen = vec![];
        let r = ob
            .deliver(|e| {
                seen.push(e.kind.clone());
                Ok(())
            })
            .unwrap();
        assert_eq!((r.sent, r.left), (2, 0));
        assert_eq!(seen, ["privacy.event", "secagg.round.completed"]);
        assert!(ob.read().unwrap().is_empty());
    }

    #[test]
    fn a_send_in_flight_does_not_hold_the_outbox() {
        // Review finding N2: a flush waiting on a slow control plane must not
        // make a release's append wait (it would give up after 30 s, with
        // the round's budget reserved and nothing released).
        let d = dir("inflight");
        outbox(&d).append("r1", &items()[..1]).unwrap();
        let (sending, wait) = std::sync::mpsc::channel();
        let (appended, done) = std::sync::mpsc::channel();
        let dd = d.clone();
        let flush = std::thread::spawn(move || {
            let mut first = true;
            outbox(&dd)
                .deliver(|_| {
                    if std::mem::take(&mut first) {
                        sending.send(()).unwrap();
                        // Held in the send until the append is through.
                        done.recv_timeout(Duration::from_secs(20))
                            .expect("the append waited for the send");
                    }
                    Ok(())
                })
                .unwrap()
        });
        wait.recv().unwrap();
        let t = std::time::Instant::now();
        assert_eq!(outbox(&d).append("r2", &items()[1..]).unwrap(), 2);
        assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
        appended.send(()).unwrap();
        let r = flush.join().unwrap();
        // The in-flight entry left once; the two queued meanwhile followed it.
        assert_eq!((r.sent, r.left), (3, 0));
        assert!(outbox(&d).read().unwrap().is_empty());
    }

    #[test]
    fn a_head_another_deliverer_removed_is_not_removed_twice() {
        let d = dir("twice");
        let ob = outbox(&d);
        ob.append("r1", &items()).unwrap();
        let mut seen = vec![];
        let r = ob
            .deliver(|e| {
                // Another deliverer sends and removes the head meanwhile.
                if seen.is_empty() {
                    let other = outbox(&d);
                    let mut es = other.read().unwrap();
                    assert_eq!(es[0].id, e.id);
                    other.discard(&es.remove(0).id).unwrap();
                }
                seen.push(e.payload.clone());
                Ok(())
            })
            .unwrap();
        // Nothing was skipped: the second and third were each sent once.
        assert_eq!(seen.len(), 3);
        assert_eq!(seen[1]["asset"], "b");
        assert_eq!(r.left, 0);
        assert!(ob.read().unwrap().is_empty());
    }

    #[test]
    fn a_damaged_file_is_an_error_and_is_never_rewritten() {
        let d = dir("damaged");
        let ob = outbox(&d);
        ob.append("r1", &items()).unwrap();
        let good = std::fs::read(ob.path()).unwrap();
        let text = String::from_utf8(good.clone()).unwrap();
        let cases = [
            b"".to_vec(),
            b"{".to_vec(),
            good[..good.len() - 7].to_vec(),
            text.replace("\"version\": 1", "\"version\": 2")
                .into_bytes(),
            text.replace("\"duration_ms\": 5", "\"duration_ms\": 6")
                .into_bytes(),
            text.replace("\"entries\"", "\"extra\": 1, \"entries\"")
                .into_bytes(),
        ];
        for bad in cases {
            std::fs::write(ob.path(), &bad).unwrap();
            let mut sent = 0;
            let e = ob
                .deliver(|_| {
                    sent += 1;
                    Ok(())
                })
                .unwrap_err();
            assert!(e.message.contains("damaged"), "{}", e.message);
            assert!(e.message.contains("control-outbox.json"), "{}", e.message);
            assert_eq!(sent, 0);
            assert!(ob.read().is_err());
            assert!(ob.append("r2", &items()).is_err());
            assert_eq!(std::fs::read(ob.path()).unwrap(), bad);
        }
    }

    #[test]
    fn a_missing_outbox_holds_nothing_and_delivers_nothing() {
        let ob = outbox(&dir("missing"));
        let r = ob.deliver(|_| panic!("nothing to send")).unwrap();
        assert_eq!((r.sent, r.left), (0, 0));
        assert!(!ob.path().exists());
    }
}
