//! The SecAgg coordinator's outbox: control-plane messages that could not
//! be delivered after the aggregate was released.
//!
//! Only messages that do not gate a release are queued. A reservation is
//! always sent first and synchronously: if the control plane does not record
//! it, nothing is released. What is queued is what follows a release (the
//! commits of its reservations and the round's completion), so a control
//! plane that is down at that moment no longer loses them.
//!
//! The file is one JSON document, replaced atomically (a temporary file in
//! the same directory, fsynced, renamed, the directory fsynced; mode 0600),
//! under an exclusive lock (`<file>.lock`), so a coordinator and a flush
//! never write at once. An entry leaves the file only after the control plane
//! accepted it. A file that cannot be read or does not parse is an error
//! that names it; it is never replaced, truncated or skipped.
//!
//! Delivery is idempotent: an entry's ID is derived from its round, kind and
//! payload, and is the message ID of every send of it. The control plane
//! applies a message once by its ID, and a privacy event once by its event ID.

use std::path::{Path, PathBuf};
use std::time::Duration;

use encompute_ir::{Code, Error, Result};
use encompute_verification::canonical::canonical_json;
use encompute_verification::service::sha256_hex;
use serde::{Deserialize, Serialize};

use super::{io, sibling, write_atomic};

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

/// The message ID of `kind` with `payload` in `round`: the same message
/// always has the same ID, in this process and in a later one.
pub fn message_id(round: &str, kind: &str, payload: &serde_json::Value) -> Result<String> {
    let bytes = canonical_json(&serde_json::json!({
        "round": round,
        "kind": kind,
        "payload": payload,
    }))?;
    Ok(format!("msg_{}", &sha256_hex(&bytes)[..32]))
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
}

impl Outbox {
    pub fn at(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// The outbox of a ledger directory.
    pub fn beside(ledger: &Path) -> Self {
        Self::at(ledger.join(FILE_NAME))
    }

    pub fn path(&self) -> &Path {
        &self.path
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
            let want = message_id(&e.round, &e.kind, &e.payload)?;
            if e.id != want {
                return Err(self.corrupt(format!(
                    "entry {} does not match its contents (it was edited or truncated)",
                    e.id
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
            let id = message_id(round, kind, payload)?;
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
            self.write_unlocked(entries)?;
        }
        Ok(added)
    }

    /// Sends the entries in order with `send`, removing each from the file
    /// only after `send` accepted it. Stops at the first refusal, so later
    /// entries never overtake it; that entry and the rest stay queued. A
    /// damaged file is an error and nothing is sent.
    pub fn deliver(&self, mut send: impl FnMut(&Entry) -> Result<()>) -> Result<Delivery> {
        if !self.path.exists() {
            return Ok(Delivery {
                sent: 0,
                left: 0,
                stopped: None,
            });
        }
        let _lock = self.lock()?;
        let mut entries = self.read_unlocked()?;
        let mut sent = 0;
        let mut stopped = None;
        while let Some(first) = entries.first() {
            if let Err(e) = send(first) {
                stopped = Some(e);
                break;
            }
            entries.remove(0);
            sent += 1;
            // Durable before the next send: a crash repeats at most the
            // one entry in flight, which the receiver applies once.
            self.write_unlocked(entries.clone())?;
        }
        Ok(Delivery {
            sent,
            left: entries.len(),
            stopped,
        })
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

    fn items() -> Vec<(&'static str, serde_json::Value)> {
        vec![
            ("privacy.event", json!({"asset": "a", "event": {"n": 1}})),
            ("privacy.event", json!({"asset": "b", "event": {"n": 2}})),
            ("secagg.round.completed", json!({"duration_ms": 5})),
        ]
    }

    #[test]
    fn entries_keep_their_order_and_the_file_is_private() {
        let d = dir("order");
        let ob = Outbox::beside(&d);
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
        // The ID depends on the round, kind and payload alone.
        assert_eq!(
            e[2].id,
            message_id("r1", "secagg.round.completed", &json!({"duration_ms": 5})).unwrap()
        );
        assert_ne!(
            e[2].id,
            message_id("r2", "secagg.round.completed", &json!({"duration_ms": 5})).unwrap()
        );
    }

    #[test]
    fn an_entry_leaves_only_after_it_was_accepted_and_none_overtakes_another() {
        let d = dir("deliver");
        let ob = Outbox::beside(&d);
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
    fn a_damaged_file_is_an_error_and_is_never_rewritten() {
        let d = dir("damaged");
        let ob = Outbox::beside(&d);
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
        let ob = Outbox::beside(&dir("missing"));
        let r = ob.deliver(|_| panic!("nothing to send")).unwrap();
        assert_eq!((r.sent, r.left), (0, 0));
        assert!(!ob.path().exists());
    }
}
