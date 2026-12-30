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
    state: PathBuf,
}

/// The file that `path` leads to, through any symbolic link: one state file has
/// one lock, and a save replaces it and not the link. `path` itself if there is
/// no such file yet.
pub(crate) fn real(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_owned())
}

/// Whether the file system has no locks (or its lock service does not
/// answer), rather than somebody else the lock.
fn no_locks(e: &std::io::Error) -> bool {
    #[cfg(unix)]
    if e.raw_os_error() == Some(libc::ENOLCK) {
        return true;
    }
    e.kind() == std::io::ErrorKind::Unsupported
}

/// For a file that is never a symbolic link: opening one that somebody put in
/// its place fails, instead of writing to whatever it leads to. Readable by its
/// owner only.
pub(crate) fn private(o: &mut OpenOptions) -> &mut OpenOptions {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    o
}

/// Readable and writable by the owner, whatever the umask took away when the
/// file was made.
pub(crate) fn owner_only(f: &File) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Only then: not every file system lets the mode be changed.
        if f.metadata()?.permissions().mode() & 0o600 != 0o600 {
            f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
    }
    #[cfg(not(unix))]
    let _ = f;
    Ok(())
}

/// Opens the lock file `name` of `state`, or makes it.
fn open(name: &Path, state: &Path) -> std::io::Result<File> {
    let mut o = OpenOptions::new();
    // A network file system wants both for a lock.
    o.read(true).write(true);
    match private(o.clone().create_new(true)).open(name) {
        Ok(f) => {
            owner_only(&f)?;
            // Made by another user (root, say) it would keep the broker's user
            // out. Only a file that is new and empty is given away.
            #[cfg(unix)]
            if let Ok(m) = std::fs::metadata(state) {
                use std::os::unix::fs::MetadataExt;
                let _ = std::os::unix::fs::fchown(&f, Some(m.uid()), Some(m.gid()));
            }
            #[cfg(not(unix))]
            let _ = state;
            Ok(f)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => private(&mut o).open(name),
        Err(e) => Err(e),
    }
}

impl StateLock {
    /// The state file that is locked. Use this from now on, and not the path it
    /// was found by: a symbolic link can be moved to another file.
    pub fn state(&self) -> &Path {
        &self.state
    }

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
        // A lock file is made only beside a broker's state (or where one is
        // about to be made), not beside whatever a planted link leads to.
        if state.exists() && std::fs::symlink_metadata(&name).is_err() {
            crate::KeyBroker::read(&state)?;
        }
        let file = open(&name, &state).map_err(|e| {
            let what = if std::fs::symlink_metadata(&name).is_ok() {
                "It has to be a file that belongs to the user the broker runs as. While no broker and no key command runs, it can be removed"
            } else {
                "It cannot be made: the user the broker runs as needs write access to this directory"
            };
            refuse(format!("the lock file {}: {e}. {what}", name.display()))
        })?;
        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Ok(None),
            Err(TryLockError::Error(e)) if no_locks(&e) => eprintln!(
                "warning: {} cannot be locked ({e}): stop the key broker yourself before any command that changes its state",
                name.display()
            ),
            Err(TryLockError::Error(e)) => {
                return Err(refuse(format!(
                    "the lock file {}: {e}. Put the state file on a file system that supports locks",
                    name.display()
                )))
            }
        }
        Ok(Some(Self { _file: file, state }))
    }
}

fn refuse(why: String) -> Error {
    Error::new(Code::KeyRelease, why)
}
