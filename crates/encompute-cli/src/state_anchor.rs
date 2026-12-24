//! The party-state freshness anchor for `aggregate join` (0.3.6).
//!
//! An anchored `--state` is format 2: it carries `anchor: {party, identity,
//! generation, previous, where}`, where `previous` is the SHA-256 of the exact
//! bytes of the file it replaced. The anchor (OpenBao/Vault KV-v2 or a file on
//! another volume) holds `{party, identity, generation, state_sha256}` and is
//! advanced by compare-and-set only after the new state file is durable.
//! There is no MAC and no new key: freshness comes from the hash chain.

use std::path::{Path, PathBuf};

use encompute_ir::{Code, Error, Result};
use serde::{Deserialize, Serialize};

/// What 0.3.5 and earlier find in `sequence` of an anchored state. They read
/// `sequence` as a number, so they refuse the file (ENC2102) before sending
/// anything.
pub(crate) const FENCE: &str =
    "anchored --state: use Encompute 0.3.6 or later with its --state-anchor";

pub(crate) fn sha256(bytes: &[u8]) -> String {
    format!(
        "sha256:{}",
        encompute_verification::service::sha256_hex(bytes)
    )
}

fn refuse(msg: impl Into<String>) -> Error {
    Error::new(Code::PrivacyLedger, msg)
}

fn config(msg: impl Into<String>) -> Error {
    Error::new(Code::InsecureConfiguration, msg)
}

/// The `anchor` field of a format 2 state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct AnchorRecord {
    pub(crate) party: String,
    pub(crate) identity: String,
    pub(crate) generation: u64,
    /// `sha256:` and the hash of the file this one replaced (none: no file).
    pub(crate) previous: Option<String>,
    /// Where the anchor was when this state was written. Checked in one case
    /// only: a generation 1 state with no mark in the anchor (an interrupted
    /// first bind) is accepted only if this is the anchor now configured.
    #[serde(rename = "where")]
    pub(crate) at: String,
}

/// What the anchor holds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Mark {
    pub(crate) party: String,
    pub(crate) identity: String,
    pub(crate) generation: u64,
    pub(crate) state_sha256: String,
}

/// An anchor's answer: the mark (if any) and the store's compare-and-set
/// version (0: none).
#[derive(Debug)]
pub(crate) struct MarkRead {
    pub(crate) mark: Option<Mark>,
    pub(crate) version: u64,
}

/// Why an advance failed.
#[derive(Debug)]
pub(crate) enum AdvanceError {
    /// Someone else advanced the anchor.
    Conflict,
    /// The anchor could not be reached or answered badly.
    Unavailable(String),
}

pub(crate) trait AnchorStore {
    /// Where the anchor lives (not secret), for messages.
    fn describe(&self) -> String;
    fn read(&self) -> std::result::Result<MarkRead, String>;
    /// Writes `mark` only if the anchor is still at `expected` (0: none);
    /// returns the new version.
    fn advance(&self, mark: &Mark, expected: u64) -> std::result::Result<u64, AdvanceError>;
}

// --- the file anchor ----------------------------------------------------------

/// `{cas, mark}` in a file (mode 0600), compared and set under an flock on
/// `PATH.lock`.
pub(crate) struct FileAnchor {
    path: PathBuf,
}

#[derive(Serialize, Deserialize)]
struct FileRecord {
    cas: u64,
    mark: Mark,
}

impl FileAnchor {
    pub(crate) fn new(path: &Path, state: &Path) -> Result<Self> {
        // Recorded in --state as where it was bound: one spelling for one
        // file, whatever the working directory (`mark`, `./mark`, `/d/mark`).
        let path = &absolute(path);
        let (a, b) = (parent_dir(path), parent_dir(state));
        let canon = |d: &Path| d.canonicalize().unwrap_or_else(|_| d.to_path_buf());
        if canon(a) == canon(b) {
            return Err(config(format!(
                "--state-anchor file:{} is in the directory of --state: a restore of the \
                 directory would restore both. Put the anchor on another volume",
                path.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if let (Ok(x), Ok(y)) = (std::fs::metadata(a), std::fs::metadata(b)) {
                if x.dev() == y.dev() {
                    eprintln!(
                        "warning: the file anchor {} is on the same device as --state: a \
                         snapshot of the device restores both",
                        path.display()
                    );
                }
            }
        }
        Ok(Self {
            path: path.to_path_buf(),
        })
    }

    fn locked<T>(&self, f: impl FnOnce() -> T) -> std::result::Result<T, String> {
        let mut lock = self.path.as_os_str().to_owned();
        lock.push(".lock");
        let lock = PathBuf::from(lock);
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&lock)
            .map_err(|e| format!("{}: {e}", lock.display()))?;
        let start = std::time::Instant::now();
        loop {
            match file.try_lock() {
                Ok(()) => break,
                Err(std::fs::TryLockError::WouldBlock) => {
                    if start.elapsed() > std::time::Duration::from_secs(10) {
                        return Err(format!("{} stays locked", lock.display()));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(std::fs::TryLockError::Error(e)) => {
                    return Err(format!("{}: {e}", lock.display()))
                }
            }
        }
        Ok(f())
    }

    fn read_record(&self) -> std::result::Result<Option<FileRecord>, String> {
        match std::fs::read(&self.path) {
            Ok(b) => serde_json::from_slice(&b)
                .map(Some)
                .map_err(|e| format!("{}: malformed anchor: {e}", self.path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("{}: {e}", self.path.display())),
        }
    }
}

impl AnchorStore for FileAnchor {
    fn describe(&self) -> String {
        format!("file:{}", self.path.display())
    }

    fn read(&self) -> std::result::Result<MarkRead, String> {
        self.locked(|| self.read_record())?.map(|r| match r {
            Some(r) => MarkRead {
                mark: Some(r.mark),
                version: r.cas,
            },
            None => MarkRead {
                mark: None,
                version: 0,
            },
        })
    }

    fn advance(&self, mark: &Mark, expected: u64) -> std::result::Result<u64, AdvanceError> {
        let r = self
            .locked(|| -> std::result::Result<u64, AdvanceError> {
                let cur = self
                    .read_record()
                    .map_err(AdvanceError::Unavailable)?
                    .map_or(0, |r| r.cas);
                if cur != expected {
                    return Err(AdvanceError::Conflict);
                }
                let rec = FileRecord {
                    cas: cur + 1,
                    mark: mark.clone(),
                };
                let mut tmp = self.path.as_os_str().to_owned();
                tmp.push(".tmp");
                let tmp = PathBuf::from(tmp);
                let _ = std::fs::remove_file(&tmp);
                let mut o = std::fs::OpenOptions::new();
                o.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    o.mode(0o600);
                }
                let bytes = serde_json::to_vec_pretty(&rec).expect("JSON");
                use std::io::Write;
                o.open(&tmp)
                    .and_then(|mut f| f.write_all(&bytes).and_then(|()| f.sync_all()))
                    .and_then(|()| std::fs::rename(&tmp, &self.path))
                    .and_then(|()| sync_dir(&self.path))
                    .map_err(|e| {
                        AdvanceError::Unavailable(format!("{}: {e}", self.path.display()))
                    })?;
                Ok(rec.cas)
            })
            .map_err(AdvanceError::Unavailable)?;
        r
    }
}

/// Makes the rename of `p` durable: fsyncs its directory (as the state's own
/// write does).
fn sync_dir(p: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    std::fs::File::open(parent_dir(p)).and_then(|d| d.sync_all())?;
    #[cfg(not(unix))]
    let _ = p;
    Ok(())
}

/// The directory that holds `p`: `.` for a bare file name.
pub(crate) fn parent_dir(p: &Path) -> &Path {
    p.parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

/// `p` from the working directory, without `.` components (`..` is kept:
/// resolving it lexically could name another file through a symlink).
fn absolute(p: &Path) -> PathBuf {
    let p = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir().map_or_else(|_| p.to_path_buf(), |d| d.join(p))
    };
    p.components().collect()
}

// --- the spec -----------------------------------------------------------------

/// `--state-anchor` / `ENCOMPUTE_STATE_ANCHOR`.
pub(crate) enum Spec {
    BaoKv { mount: String },
    File(PathBuf),
}

impl Spec {
    pub(crate) fn parse(s: &str) -> Result<Self> {
        if let Some(m) = s.strip_prefix("bao-kv:") {
            let ok = !m.is_empty()
                && m.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
            if !ok {
                return Err(config(
                    "--state-anchor bao-kv:MOUNT: MOUNT is letters, digits, '-', '_' and '.'",
                ));
            }
            return Ok(Self::BaoKv { mount: m.into() });
        }
        if let Some(p) = s.strip_prefix("file:") {
            if p.is_empty() {
                return Err(config("--state-anchor file:PATH needs a path"));
            }
            return Ok(Self::File(PathBuf::from(p)));
        }
        Err(config(
            "--state-anchor is bao-kv:MOUNT or file:PATH (or set ENCOMPUTE_STATE_ANCHOR)",
        ))
    }

    /// The flag, else the environment variable (empty is unset).
    pub(crate) fn from_flag_or_env(flag: Option<&str>) -> Result<Option<Self>> {
        let v = match flag {
            Some(f) => Some(f.to_owned()),
            None => std::env::var("ENCOMPUTE_STATE_ANCHOR")
                .ok()
                .filter(|v| !v.is_empty()),
        };
        v.as_deref().map(Self::parse).transpose()
    }

    pub(crate) fn open(
        &self,
        party: &str,
        identity: &str,
        state: &Path,
    ) -> Result<Box<dyn AnchorStore>> {
        match self {
            Self::File(p) => Ok(Box::new(FileAnchor::new(p, state)?)),
            Self::BaoKv { mount } => Ok(Box::new(crate::bao::KvAnchor::from_env(
                mount, party, identity,
            )?)),
        }
    }
}

// --- opening ------------------------------------------------------------------

/// What opening decided.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Opened {
    /// State and anchor agree.
    Accept,
    /// The state is one write ahead and chained: advance the anchor to it.
    Advance,
    /// Unanchored or missing state and no anchor: bind now.
    FirstBind,
}

/// The state as the rules see it.
pub(crate) struct Seen<'a> {
    /// Hash of the file's bytes (none: no file).
    pub(crate) hash: Option<&'a str>,
    pub(crate) anchor: Option<&'a AnchorRecord>,
}

/// The rules of the design's section 3.3. `at` is where the anchor lives.
pub(crate) fn decide(
    s: &Seen<'_>,
    mark: Option<&Mark>,
    party: &str,
    identity: &str,
    at: &str,
) -> Result<Opened> {
    if let Some(m) = mark {
        if m.party != party || m.identity != identity {
            return Err(refuse(format!(
                "the anchor at {at} belongs to {} with identity {}, not {party} with identity \
                 {identity}: nothing was sent",
                m.party, m.identity
            )));
        }
    }
    let Some(a) = s.anchor else {
        return match mark {
            None => Ok(Opened::FirstBind),
            Some(m) => Err(refuse(format!(
                "--state is not anchored (or missing), but {at} records generation {} for \
                 {party}: it was restored from before the anchor was turned on, rewritten by an \
                 older Encompute, or deleted. Nothing was sent.",
                m.generation
            ))),
        };
    };
    if a.party != party || a.identity != identity {
        return Err(refuse(format!(
            "--state belongs to {} with identity {}, not {party} with identity {identity}: \
             nothing was sent",
            a.party, a.identity
        )));
    }
    let h = s.hash.unwrap_or_default();
    let Some(m) = mark else {
        return if a.generation == 1 && a.at == at {
            Ok(Opened::Advance)
        } else if a.generation == 1 {
            Err(refuse(format!(
                "--state was bound at {} (generation 1), but the anchor configured now is {at}, \
                 and it holds no mark: another anchor is configured, or the anchor was deleted: \
                 nothing was sent. If {at} is the anchor that bind meant (the first join stopped \
                 before it reached the anchor), configure it as {} again, or set .anchor.where in \
                 --state to {at} (see \"Editing an anchored --state\" in the guide)",
                a.at, a.at
            )))
        } else {
            Err(refuse(format!(
                "--state is anchored (generation {}), but there is no anchor at {at}: it was \
                 deleted or another anchor is configured. Nothing was sent.",
                a.generation
            )))
        };
    };
    let g = a.generation;
    if g < m.generation {
        Err(refuse(format!(
            "--state is generation {g}, older than generation {} recorded at {at}: an older copy \
             of --state was restored, and spent budget would be spent again. Restore the latest \
             --state ({}). Nothing was sent.",
            m.generation, m.state_sha256
        )))
    } else if g == m.generation {
        if h == m.state_sha256 {
            Ok(Opened::Accept)
        } else {
            Err(refuse(format!(
                "--state is generation {g} as recorded at {at}, but its SHA-256 differs: another \
                 state was written under that generation, or it was edited (see \"Editing an \
                 anchored --state\" in the guide). Nothing was sent."
            )))
        }
    } else if g == m.generation + 1 {
        if a.previous.as_deref() == Some(m.state_sha256.as_str()) {
            Ok(Opened::Advance)
        } else {
            Err(refuse(format!(
                "--state is generation {g}, one write ahead of {at} but not chained to the state \
                 it records. Nothing was sent."
            )))
        }
    } else {
        Err(refuse(format!(
            "--state is generation {g}, more than one write ahead of generation {} at {at}: it \
             was written without its anchor. Nothing was sent.",
            m.generation
        )))
    }
}

/// How a failed anchored save left things.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SaveStage {
    /// Nothing was written.
    NotWritten,
    /// The file is durable; the anchor was not advanced.
    AnchorBehind,
    /// The file was replaced, but its directory could not be synced (so
    /// the replace may not survive a power loss); the anchor was not
    /// advanced.
    Replaced,
}

pub(crate) struct SaveFailure {
    pub(crate) stage: SaveStage,
    pub(crate) error: Error,
}

/// The anchor as a join holds it: the store, the hash of the state file it
/// last wrote or read, and the store's version.
pub(crate) struct Binding {
    pub(crate) store: Box<dyn AnchorStore>,
    pub(crate) party: String,
    pub(crate) identity: String,
    pub(crate) held: Option<String>,
    pub(crate) version: u64,
    pub(crate) generation: u64,
}

impl Binding {
    pub(crate) fn at(&self) -> String {
        self.store.describe()
    }

    fn unavailable(&self, cause: &str, tail: &str) -> Error {
        refuse(format!(
            "state anchor unavailable ({}): {cause}; {tail}",
            self.at()
        ))
    }

    /// Advances the anchor to `hash` at `generation`.
    pub(crate) fn advance(&mut self, generation: u64, hash: &str, tail: &str) -> Result<()> {
        let mark = Mark {
            party: self.party.clone(),
            identity: self.identity.clone(),
            generation,
            state_sha256: hash.to_owned(),
        };
        match self.store.advance(&mark, self.version) {
            Ok(v) => {
                self.version = v;
                self.generation = generation;
                self.held = Some(hash.to_owned());
                Ok(())
            }
            Err(AdvanceError::Conflict) => Err(refuse(format!(
                "the anchor at {} was advanced by someone else: another copy of this --state is \
                 in use; {tail}",
                self.at()
            ))),
            Err(AdvanceError::Unavailable(c)) => Err(self.unavailable(&c, tail)),
        }
    }
}

/// Reads the anchor and applies the rules; for `Advance` and `FirstBind` the
/// caller then writes or advances. Returns the binding positioned at the
/// anchor's version.
pub(crate) fn open_binding(
    store: Box<dyn AnchorStore>,
    party: &str,
    identity: &str,
    seen: &Seen<'_>,
) -> Result<(Binding, Opened)> {
    let at = store.describe();
    let r = store.read().map_err(|c| {
        refuse(format!(
            "state anchor unavailable ({at}): {c}; nothing was sent"
        ))
    })?;
    let verdict = decide(seen, r.mark.as_ref(), party, identity, &at)?;
    let generation = r.mark.as_ref().map_or(0, |m| m.generation);
    let held = r.mark.map(|m| m.state_sha256);
    Ok((
        Binding {
            store,
            party: party.to_owned(),
            identity: identity.to_owned(),
            held,
            version: r.version,
            generation,
        },
        verdict,
    ))
}

#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    pub(crate) type Probe = Box<dyn Fn(&Mark)>;

    /// An in-memory anchor that can be made unreachable or to conflict.
    #[derive(Clone, Default)]
    pub(crate) struct MemAnchor {
        pub(crate) inner: Rc<RefCell<MemInner>>,
    }

    #[derive(Default)]
    pub(crate) struct MemInner {
        pub(crate) rec: Option<(u64, Mark)>,
        pub(crate) down: bool,
        /// Called with the mark at each advance (the durability probe).
        pub(crate) probe: Option<Probe>,
    }

    impl AnchorStore for MemAnchor {
        fn describe(&self) -> String {
            "memory:test".into()
        }
        fn read(&self) -> std::result::Result<MarkRead, String> {
            let i = self.inner.borrow();
            if i.down {
                return Err("unreachable".into());
            }
            Ok(match &i.rec {
                Some((v, m)) => MarkRead {
                    mark: Some(m.clone()),
                    version: *v,
                },
                None => MarkRead {
                    mark: None,
                    version: 0,
                },
            })
        }
        fn advance(&self, mark: &Mark, expected: u64) -> std::result::Result<u64, AdvanceError> {
            let mut i = self.inner.borrow_mut();
            if i.down {
                return Err(AdvanceError::Unavailable("unreachable".into()));
            }
            if let Some(p) = &i.probe {
                p(mark);
            }
            let cur = i.rec.as_ref().map_or(0, |r| r.0);
            if cur != expected {
                return Err(AdvanceError::Conflict);
            }
            i.rec = Some((cur + 1, mark.clone()));
            Ok(cur + 1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::MemAnchor;
    use super::*;

    const P: &str = "hospital-a";
    const K: &str = "aa";

    fn rec(g: u64, previous: Option<&str>) -> AnchorRecord {
        AnchorRecord {
            party: P.into(),
            identity: K.into(),
            generation: g,
            previous: previous.map(str::to_owned),
            at: "memory:test".into(),
        }
    }

    fn mark(g: u64, h: &str) -> Mark {
        Mark {
            party: P.into(),
            identity: K.into(),
            generation: g,
            state_sha256: h.into(),
        }
    }

    fn d(hash: Option<&str>, a: Option<&AnchorRecord>, m: Option<&Mark>) -> Result<Opened> {
        decide(&Seen { hash, anchor: a }, m, P, K, "memory:test")
    }

    #[test]
    fn open_rules() {
        // The two accepting rows pass, so the refusals are no blanket refusal.
        let a9 = rec(9, Some("sha256:p"));
        assert_eq!(
            d(Some("sha256:h9"), Some(&a9), Some(&mark(9, "sha256:h9"))).unwrap(),
            Opened::Accept
        );
        let a10 = rec(10, Some("sha256:h9"));
        assert_eq!(
            d(Some("sha256:h10"), Some(&a10), Some(&mark(9, "sha256:h9"))).unwrap(),
            Opened::Advance
        );
        // First bind: unanchored or missing, no anchor.
        assert_eq!(d(None, None, None).unwrap(), Opened::FirstBind);
        assert_eq!(d(Some("sha256:x"), None, None).unwrap(), Opened::FirstBind);
        // An interrupted first bind.
        assert_eq!(
            d(Some("sha256:h1"), Some(&rec(1, None)), None).unwrap(),
            Opened::Advance
        );
        // ... but only against the anchor it was bound at: another location is
        // refused, naming both.
        let mut elsewhere = rec(1, None);
        elsewhere.at = "file:/old/mark".into();
        let e = d(Some("sha256:h1"), Some(&elsewhere), None).unwrap_err();
        assert_eq!(e.code.as_str(), "ENC2202", "{}", e.message);
        assert!(
            e.message.contains("file:/old/mark")
                && e.message.contains("memory:test")
                && e.message.contains("nothing was sent"),
            "{}",
            e.message
        );
        // ... and says how to go on when it is the same anchor under another
        // name (a corrected BAO_ADDR after a first bind that never reached it).
        assert!(
            e.message.contains("configure it as file:/old/mark again")
                && e.message
                    .contains("set .anchor.where in --state to memory:test"),
            "{}",
            e.message
        );
        let refused = |r: Result<Opened>, needle: &str| {
            let e = r.unwrap_err();
            assert_eq!(e.code.as_str(), "ENC2202", "{}", e.message);
            assert!(e.message.contains(needle), "{}", e.message);
        };
        // Older than the anchor.
        refused(
            d(
                Some("sha256:h5"),
                Some(&rec(5, None)),
                Some(&mark(9, "sha256:h9")),
            ),
            "older copy",
        );
        // A fork or a hand edit at the same generation.
        refused(
            d(Some("sha256:other"), Some(&a9), Some(&mark(9, "sha256:h9"))),
            "SHA-256 differs",
        );
        // One ahead but not chained; more than one ahead.
        refused(
            d(
                Some("sha256:h10"),
                Some(&rec(10, Some("sha256:zzz"))),
                Some(&mark(9, "sha256:h9")),
            ),
            "not chained",
        );
        refused(
            d(
                Some("sha256:h11"),
                Some(&rec(11, Some("sha256:h10"))),
                Some(&mark(9, "sha256:h9")),
            ),
            "more than one write ahead",
        );
        // Missing or unanchored where an anchor exists.
        refused(d(None, None, Some(&mark(9, "sha256:h9"))), "not anchored");
        refused(
            d(Some("sha256:x"), None, Some(&mark(9, "sha256:h9"))),
            "not anchored",
        );
        // Anchored, but the anchor is gone and the state is past its bind.
        refused(d(Some("sha256:h"), Some(&a9), None), "no anchor");
        // Another party's state, and another party's anchor.
        let mut other = rec(9, None);
        other.party = "hospital-b".into();
        refused(
            d(Some("sha256:h9"), Some(&other), Some(&mark(9, "sha256:h9"))),
            "belongs to hospital-b",
        );
        let mut m = mark(9, "sha256:h9");
        m.identity = "bb".into();
        refused(d(Some("sha256:h9"), Some(&a9), Some(&m)), "belongs to");
    }

    #[test]
    fn the_file_anchor_compares_and_sets_under_its_lock() {
        let dir = std::env::temp_dir().join(format!("enc-anchor-cas-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (a_dir, s_dir) = (dir.join("anchor"), dir.join("state"));
        std::fs::create_dir_all(&a_dir).unwrap();
        std::fs::create_dir_all(&s_dir).unwrap();
        let path = a_dir.join("mark");
        let anchor = std::sync::Arc::new(FileAnchor::new(&path, &s_dir.join("a.state")).unwrap());
        // Eight threads, five rounds: from the same version, exactly one wins.
        let mut version = 0;
        for round in 0..5u64 {
            let wins = std::sync::atomic::AtomicU64::new(0);
            std::thread::scope(|sc| {
                for t in 0..8 {
                    let (anchor, wins) = (&anchor, &wins);
                    sc.spawn(move || {
                        let m = mark(round + 1, &format!("sha256:{round}-{t}"));
                        if anchor.advance(&m, version).is_ok() {
                            wins.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        }
                    });
                }
            });
            assert_eq!(
                wins.load(std::sync::atomic::Ordering::SeqCst),
                1,
                "round {round}"
            );
            version = anchor.read().unwrap().version;
            assert_eq!(version, round + 1);
        }
        // Negative control: a single thread succeeds every time.
        let one = FileAnchor::new(&a_dir.join("solo"), &s_dir.join("a.state")).unwrap();
        for i in 0..5 {
            assert_eq!(one.advance(&mark(i + 1, "sha256:x"), i).unwrap(), i + 1);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_file_anchor_has_one_spelling_and_syncs_its_directory() {
        let dir = std::env::temp_dir().join(format!("enc-anchor-spell-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let state = std::env::temp_dir()
            .join(format!("enc-anchor-spell-s-{}", std::process::id()))
            .join("a.state");
        let at = |p: &Path| FileAnchor::new(p, &state).unwrap().describe();
        assert_eq!(at(&dir.join("./mark")), at(&dir.join("mark")));
        assert_eq!(
            at(&dir.join("mark")),
            format!("file:{}", dir.join("mark").display())
        );
        // A bare name is recorded from the working directory.
        let cwd = std::env::current_dir().unwrap();
        assert_eq!(
            at(Path::new("mark")),
            format!("file:{}", cwd.join("mark").display())
        );
        assert_eq!(at(Path::new("./mark")), at(Path::new("mark")));
        // A bare name's directory is `.`, and it is synced (not skipped).
        assert_eq!(parent_dir(Path::new("mark")), Path::new("."));
        assert_eq!(parent_dir(&dir.join("mark")), dir.as_path());
        sync_dir(Path::new("mark")).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_file_anchor_in_the_directory_of_the_state_is_refused() {
        let dir = std::env::temp_dir().join(format!("enc-anchor-dir-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let e = FileAnchor::new(&dir.join("mark"), &dir.join("a.state"))
            .err()
            .unwrap();
        assert_eq!(e.code.as_str(), "ENC2605", "{}", e.message);
        let other = std::env::temp_dir().join(format!("enc-anchor-dir2-{}", std::process::id()));
        std::fs::create_dir_all(&other).unwrap();
        assert!(FileAnchor::new(&other.join("mark"), &dir.join("a.state")).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&other);
    }

    #[test]
    fn specs_parse_strictly() {
        assert!(Spec::parse("bao-kv:secret").is_ok());
        assert!(Spec::parse("file:/mnt/other/mark").is_ok());
        for bad in ["", "bao-kv:", "bao-kv:a/b", "file:", "s3:bucket", "secret"] {
            let e = Spec::parse(bad).err().unwrap();
            assert_eq!(e.code.as_str(), "ENC2605", "{bad}");
        }
    }

    #[test]
    fn a_memory_anchor_conflicts_and_goes_down() {
        let m = MemAnchor::default();
        assert_eq!(m.advance(&mark(1, "sha256:a"), 0).unwrap(), 1);
        assert!(matches!(
            m.advance(&mark(2, "sha256:b"), 0),
            Err(AdvanceError::Conflict)
        ));
        m.inner.borrow_mut().down = true;
        assert!(m.read().is_err());
    }
}
