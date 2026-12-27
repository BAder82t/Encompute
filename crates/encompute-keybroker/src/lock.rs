//! One writer at a time for a broker's state file. A running broker keeps
//! the state in memory and writes it whole: a key revoked in the file
//! meanwhile would come back with the broker's next save.

use std::fs::{File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};

use encompute_ir::{Code, Error, Result};

/// Held while a broker runs on a state file, or while a command changes it.
/// The operating system releases it when the process ends, however it ends.
/// On a file system without locks it holds nothing; [`KeyBroker::save`] then
/// still refuses to write over a state it has not read.
///
/// [`KeyBroker::save`]: crate::KeyBroker::save
pub struct StateLock {
    _file: File,
}

impl StateLock {
    /// For a broker that serves the state at `path`. Take it before the state
    /// is read.
    pub fn serving(path: &Path) -> Result<Self> {
        Self::take(
            path,
            File::try_lock_shared,
            "a key command is changing it: start the broker again when that command has ended",
        )
    }

    /// For a command that changes the state at `path`. Take it before the
    /// state is read.
    pub fn changing(path: &Path) -> Result<Self> {
        Self::take(
            path,
            File::try_lock,
            "a key broker is running on it, or another key command is changing it. Nothing was changed. Stop the broker, run this command again, then start the broker: it does not notice a change made while it runs",
        )
    }

    fn take(
        path: &Path,
        lock: impl Fn(&File) -> std::result::Result<(), TryLockError>,
        busy: &str,
    ) -> Result<Self> {
        let refuse = |why: String| Error::new(Code::KeyRelease, why);
        let mut name = path.as_os_str().to_owned();
        name.push(".lock");
        let name = PathBuf::from(name);
        let mut o = OpenOptions::new();
        o.write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let file = o
            .open(&name)
            .map_err(|e| refuse(format!("{}: {e}", name.display())))?;
        match lock(&file) {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                return Err(refuse(format!("{}: {busy}", path.display())))
            }
            Err(TryLockError::Error(e)) if e.kind() == std::io::ErrorKind::Unsupported => {}
            Err(TryLockError::Error(e)) => return Err(refuse(format!("{}: {e}", name.display()))),
        }
        Ok(Self { _file: file })
    }
}
