//! One user at a time for a broker's state file. A running broker keeps the
//! state in memory and writes it whole: a key revoked in the file meanwhile
//! would come back with the broker's next save.

use std::fs::{File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use encompute_ir::{Code, Error, Result};

/// How long a broker that starts waits for the lock: the one it replaces may
/// still be ending, or a key command be at work.
const START_WAIT: Duration = Duration::from_secs(10);

/// Held by the one broker that serves a state file, or by the one command that
/// changes it. The operating system releases it when the process ends, however
/// it ends. Where files cannot be locked it holds nothing, which is said on
/// stderr; [`KeyBroker::save`] still refuses to write over a state it has not
/// read.
///
/// [`KeyBroker::save`]: crate::KeyBroker::save
pub struct StateLock {
    _file: File,
}

/// The file that `path` leads to, through any symbolic link: one state file has
/// one lock, and is never replaced by a copy next to it. `path` itself if there
/// is none yet.
pub(crate) fn real(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_owned())
}

/// Whether the file system has no locks (or its lock service does not
/// answer), rather than somebody else the lock.
fn no_locks(e: &std::io::Error) -> bool {
    // ENOLCK
    let code = if cfg!(target_os = "linux") { 37 } else { 77 };
    e.kind() == std::io::ErrorKind::Unsupported || (cfg!(unix) && e.raw_os_error() == Some(code))
}

impl StateLock {
    /// For a broker that serves the state at `path`. Take it before the state
    /// is read.
    pub fn serving(path: &Path) -> Result<Self> {
        let until = Instant::now() + START_WAIT;
        loop {
            match Self::take(path)? {
                Some(l) => return Ok(l),
                None if Instant::now() < until => {
                    std::thread::sleep(Duration::from_millis(100));
                }
                None => {
                    return Err(refuse(format!(
                        "{}: another key broker runs on it, or a key command is changing it. One broker at a time can serve a state file",
                        path.display()
                    )))
                }
            }
        }
    }

    /// For a command that changes the state at `path`. Take it before the
    /// state is read.
    pub fn changing(path: &Path) -> Result<Self> {
        Self::take(path)?.ok_or_else(|| {
            refuse(format!(
                "{}: a key broker is running on it, or another key command is changing it. Nothing was changed. Stop the broker, run this command again, then start the broker: it does not notice a change made while it runs",
                path.display()
            ))
        })
    }

    /// `None`: somebody else has it.
    fn take(path: &Path) -> Result<Option<Self>> {
        let state = real(path);
        let mut name = state.as_os_str().to_owned();
        name.push(".lock");
        let name = PathBuf::from(name);
        let mut o = OpenOptions::new();
        // A network file system wants both for a lock.
        o.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let file = o.open(&name).map_err(|e| {
            refuse(format!(
                "the lock file {}: {e}. It has to belong to the user the broker runs as; while no broker or key command runs, it can be removed",
                name.display()
            ))
        })?;
        // Made by another user (root, say) it would keep the broker's user out.
        #[cfg(unix)]
        if let Ok(m) = std::fs::metadata(&state) {
            use std::os::unix::fs::MetadataExt;
            let _ = std::os::unix::fs::fchown(&file, Some(m.uid()), Some(m.gid()));
        }
        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Ok(None),
            Err(TryLockError::Error(e)) if no_locks(&e) => eprintln!(
                "warning: {} cannot be locked ({e}): stop the key broker yourself before any command that changes its state",
                name.display()
            ),
            Err(TryLockError::Error(e)) => {
                return Err(refuse(format!("the lock file {}: {e}", name.display())))
            }
        }
        Ok(Some(Self { _file: file }))
    }
}

fn refuse(why: String) -> Error {
    Error::new(Code::KeyRelease, why)
}
