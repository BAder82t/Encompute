//! An optional passphrase on a client's `secret.key`.
//!
//! An unencrypted `secret.key` is the sealed secret-key envelope (it starts
//! with `ENCM`). An encrypted one starts with a different magic and holds
//! that envelope under a key derived from a passphrase:
//!
//! ```text
//! "ENCSKPW1" | m_kib u32 | t u32 | p u32 | salt 16 | nonce 12 | ciphertext + tag 16
//! ```
//!
//! The key is Argon2id (version 0x13) over the passphrase and salt. The cipher
//! is ChaCha20-Poly1305. The first 48 bytes (the whole header) are the
//! associated data, so changing a parameter, the salt or the nonce makes the
//! file fail to open. Integers are little-endian.
//!
//! The passphrase comes from a file (`ENCOMPUTE_SECRET_KEY_PASSPHRASE_FILE`)
//! or from the environment (`ENCOMPUTE_SECRET_KEY_PASSPHRASE`), never from a
//! command-line argument. The file wins when both are set.

use std::path::{Path, PathBuf};

use argon2::{Algorithm, Argon2, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use encompute_ir::{Code, Error, Result};
use zeroize::{Zeroize, Zeroizing};

/// First eight bytes of an encrypted `secret.key`. Not the envelope magic.
pub const MAGIC: &[u8; 8] = b"ENCSKPW1";
/// Environment variable naming a file that holds the passphrase (preferred).
pub const ENV_FILE: &str = "ENCOMPUTE_SECRET_KEY_PASSPHRASE_FILE";
/// Environment variable that holds the passphrase itself.
pub const ENV_VALUE: &str = "ENCOMPUTE_SECRET_KEY_PASSPHRASE";

const SALT: usize = 16;
const NONCE: usize = 12;
const TAG: usize = 16;
/// Magic, three parameters, salt, nonce: all of it is associated data.
pub const HEADER: usize = 8 + 12 + SALT + NONCE;

/// Bounds a reader accepts, so a planted file cannot exhaust memory or time.
pub const MIN_M_KIB: u32 = 1024;
pub const MAX_M_KIB: u32 = 256 * 1024;
pub const MAX_T: u32 = 10;
pub const MAX_P: u32 = 4;
/// A passphrase file is a short secret, not data.
const MAX_PASSPHRASE_FILE: u64 = 4096;

/// Argon2id cost parameters, stored in the file header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    /// Memory in KiB.
    pub m_kib: u32,
    /// Passes.
    pub t: u32,
    /// Lanes.
    pub p: u32,
}

impl Default for Params {
    /// 64 MiB, three passes, one lane: well under a second on a laptop.
    fn default() -> Self {
        Params {
            m_kib: 64 * 1024,
            t: 3,
            p: 1,
        }
    }
}

fn err(msg: impl Into<String>) -> Error {
    Error::new(Code::WrongKey, msg)
}

fn validate(p: Params) -> Result<()> {
    if (MIN_M_KIB..=MAX_M_KIB).contains(&p.m_kib)
        && (1..=MAX_T).contains(&p.t)
        && (1..=MAX_P).contains(&p.p)
    {
        Ok(())
    } else {
        Err(err(format!(
            "unsupported key-derivation parameters (memory {} KiB, {} passes, {} lanes)",
            p.m_kib, p.t, p.p
        )))
    }
}

/// Whether these bytes are an encrypted `secret.key`.
pub fn is_encrypted(bytes: &[u8]) -> bool {
    bytes.starts_with(MAGIC)
}

/// Read the header of an encrypted file and bound its parameters. Needs no
/// passphrase, and allocates nothing. For `migrate` and the audit.
pub fn check_header(file: &[u8]) -> Result<Params> {
    if !is_encrypted(file) || file.len() < HEADER + TAG {
        return Err(err("not a valid encrypted key file"));
    }
    let u = |o: usize| u32::from_le_bytes(file[o..o + 4].try_into().expect("4 bytes"));
    let p = Params {
        m_kib: u(8),
        t: u(12),
        p: u(16),
    };
    validate(p)?;
    Ok(p)
}

fn derive(pass: &[u8], salt: &[u8], p: Params) -> Result<Zeroizing<[u8; 32]>> {
    validate(p)?;
    let params = argon2::Params::new(p.m_kib, p.t, p.p, Some(32))
        .map_err(|_| err("unsupported key-derivation parameters"))?;
    let mut out = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(pass, salt, &mut *out)
        .map_err(|_| err("key derivation failed"))?;
    Ok(out)
}

fn cipher(key: &Zeroizing<[u8; 32]>) -> ChaCha20Poly1305 {
    let mut k = **key;
    let c = ChaCha20Poly1305::new(&k.into());
    k.zeroize();
    c
}

/// Encrypt `plain` under `pass` with the default parameters.
pub fn seal(plain: &[u8], pass: &[u8]) -> Result<Vec<u8>> {
    seal_with(plain, pass, Params::default())
}

/// Encrypt `plain` under `pass` with explicit parameters (tests use small ones).
pub fn seal_with(plain: &[u8], pass: &[u8], params: Params) -> Result<Vec<u8>> {
    if pass.is_empty() {
        return Err(err("the passphrase is empty"));
    }
    validate(params)?;
    let mut out = Vec::with_capacity(HEADER + plain.len() + TAG);
    out.extend_from_slice(MAGIC);
    for v in [params.m_kib, params.t, params.p] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    let mut rnd = [0u8; SALT + NONCE];
    getrandom::getrandom(&mut rnd).map_err(|e| err(format!("no randomness: {e}")))?;
    out.extend_from_slice(&rnd);
    let key = derive(pass, &rnd[..SALT], params)?;
    let nonce: [u8; NONCE] = rnd[SALT..].try_into().expect("12 bytes");
    let ct = cipher(&key)
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: plain,
                aad: &out,
            },
        )
        .map_err(|_| err("encryption failed"))?;
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypt an encrypted `secret.key`. A wrong passphrase and an altered file
/// give the same error.
pub fn open(file: &[u8], pass: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    // Bounds first: nothing is allocated for a header that asks for too much.
    let params = check_header(file)?;
    if pass.is_empty() {
        return Err(err("the passphrase is empty"));
    }
    let (header, ct) = file.split_at(HEADER);
    let key = derive(pass, &header[20..20 + SALT], params)?;
    let nonce: [u8; NONCE] = header[20 + SALT..].try_into().expect("12 bytes");
    cipher(&key)
        .decrypt(
            &Nonce::from(nonce),
            Payload {
                msg: ct,
                aad: header,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| err("cannot decrypt: wrong passphrase, or the file was altered"))
}

/// A passphrase file: a regular file, not group- or world-writable, at most a
/// few KiB, with one trailing newline stripped. An empty passphrase is refused.
pub fn passphrase_from_file(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let io = |e: std::io::Error| err(format!("passphrase file {}: {e}", path.display()));
    let meta = std::fs::metadata(path).map_err(io)?;
    if !meta.is_file() {
        return Err(err(format!(
            "passphrase file {} is not a regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o022 != 0 {
            return Err(err(format!(
                "passphrase file {} is mode {mode:o}: it must be writable by its owner only \
                 (chmod 600, or 644 for a mounted secret)",
                path.display()
            )));
        }
    }
    if meta.len() > MAX_PASSPHRASE_FILE {
        return Err(err(format!(
            "passphrase file {} is larger than {MAX_PASSPHRASE_FILE} bytes",
            path.display()
        )));
    }
    let mut bytes = Zeroizing::new(std::fs::read(path).map_err(io)?);
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
    }
    if bytes.is_empty() {
        return Err(err(format!("passphrase file {} is empty", path.display())));
    }
    Ok(bytes)
}

/// The passphrase from the two sources: the file wins. `None` when neither is
/// set. A source that is set but empty or unreadable is an error, never a
/// silent fallback.
pub fn passphrase_from_sources(
    file: Option<&str>,
    value: Option<&str>,
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    if let Some(f) = file {
        if f.is_empty() {
            return Err(err(format!("{ENV_FILE} is set but empty")));
        }
        return passphrase_from_file(Path::new(f)).map(Some);
    }
    match value {
        None => Ok(None),
        Some("") => Err(err(format!("{ENV_VALUE} is set but empty"))),
        Some(v) => Ok(Some(Zeroizing::new(v.as_bytes().to_vec()))),
    }
}

/// The passphrase from the environment, if one is configured.
pub fn passphrase_from_env() -> Result<Option<Zeroizing<Vec<u8>>>> {
    let get = |name: &str| match std::env::var(name) {
        Ok(v) => Ok(Some(Zeroizing::new(v))),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(_) => Err(err(format!("{name} is not valid text"))),
    };
    let (file, value) = (get(ENV_FILE)?, get(ENV_VALUE)?);
    passphrase_from_sources(
        file.as_ref().map(|s| s.as_str()),
        value.as_ref().map(|s| s.as_str()),
    )
}

/// Read a `secret.key` in either form, taking the passphrase from the
/// environment when the file is encrypted. The environment is not consulted
/// for an unencrypted key.
pub fn read_secret_key(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let bytes = read_file(path)?;
    if !is_encrypted(&bytes) {
        return Ok(bytes);
    }
    let pass = passphrase_from_env()?;
    decrypt_read(path, &bytes, pass.as_deref().map(|p| p.as_slice()))
}

/// Like [`read_secret_key`] with the passphrase given.
pub fn read_secret_key_with(path: &Path, pass: Option<&[u8]>) -> Result<Zeroizing<Vec<u8>>> {
    let bytes = read_file(path)?;
    if !is_encrypted(&bytes) {
        return Ok(bytes);
    }
    decrypt_read(path, &bytes, pass)
}

fn read_file(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    std::fs::read(path)
        .map(Zeroizing::new)
        .map_err(|e| err(format!("{}: {e}", path.display())))
}

fn decrypt_read(path: &Path, bytes: &[u8], pass: Option<&[u8]>) -> Result<Zeroizing<Vec<u8>>> {
    let Some(pass) = pass else {
        return Err(err(format!(
            "{} is encrypted: set {ENV_FILE} to a file holding the passphrase \
             (or {ENV_VALUE})",
            path.display()
        )));
    };
    open(bytes, pass).map_err(|e| err(format!("{}: {}", path.display(), e.message)))
}

/// Encrypt an unencrypted `secret.key` in place, atomically.
pub fn encrypt_in_place(path: &Path, pass: &[u8]) -> Result<()> {
    encrypt_in_place_with(path, pass, Params::default())
}

/// [`encrypt_in_place`] with explicit parameters.
pub fn encrypt_in_place_with(path: &Path, pass: &[u8], params: Params) -> Result<()> {
    let plain = read_file(path)?;
    if is_encrypted(&plain) {
        return Err(err(format!("{} is already encrypted", path.display())));
    }
    if !plain.starts_with(encompute_protocol::MAGIC) {
        return Err(err(format!(
            "{} is not a secret key file (it does not hold a key envelope)",
            path.display()
        )));
    }
    let sealed = seal_with(&plain, pass, params)?;
    // Prove the new file opens before it replaces the key.
    if *open(&sealed, pass)? != *plain {
        return Err(err("the encrypted file did not read back; nothing changed"));
    }
    write_atomic(path, &sealed)
}

/// Remove the encryption from a `secret.key` in place, atomically.
pub fn decrypt_in_place(path: &Path, pass: &[u8]) -> Result<()> {
    let bytes = read_file(path)?;
    if !is_encrypted(&bytes) {
        return Err(err(format!("{} is not encrypted", path.display())));
    }
    let plain = decrypt_read(path, &bytes, Some(pass))?;
    write_atomic(path, &plain)
}

/// Replace `path` with `bytes`: a temporary file next to it (mode 0600,
/// exclusive create), written and synced, renamed over the target, then the
/// directory synced. The old file stays whole until the rename, and the
/// target is never missing or half-written.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let io = |e: std::io::Error| err(format!("{}: {e}", path.display()));
    // Rewrite the file a symlink points at, not the link.
    let target: PathBuf = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_owned());
    let dir = match target.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_owned(),
        _ => PathBuf::from("."),
    };
    let name = target
        .file_name()
        .ok_or_else(|| err(format!("{}: not a file path", path.display())))?
        .to_string_lossy()
        .into_owned();
    let mut rnd = [0u8; 8];
    getrandom::getrandom(&mut rnd).map_err(|e| err(format!("no randomness: {e}")))?;
    let tmp = dir.join(format!(
        ".{name}.tmp-{}-{}",
        std::process::id(),
        rnd.iter().map(|b| format!("{b:02x}")).collect::<String>()
    ));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let result = (|| {
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, &target)
    })();
    if let Err(e) = result {
        let _ = std::fs::remove_file(&tmp);
        return Err(io(e));
    }
    // From here the file is already replaced: say so if the sync fails.
    #[cfg(unix)]
    if let Err(e) = std::fs::File::open(&dir).and_then(|d| d.sync_all()) {
        return Err(err(format!(
            "{}: the file was replaced, but its directory could not be synced ({e}); \
             the new content is in place",
            path.display()
        )));
    }
    Ok(())
}
