#![cfg(unix)]
//! A client's `secret.key` can be encrypted at rest under a passphrase.
//! These tests attack the file format and the readers: a wrong or missing
//! passphrase, damaged or tampered files, planted parameters, the passphrase
//! sources, and the crash-safe in-place rewrite.

use encompute_runtime::keyfile::{self, Params};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Small, fast parameters. The defaults (64 MiB, 3 passes) are for real keys.
const FAST: Params = Params {
    m_kib: 1024,
    t: 1,
    p: 1,
};
const PASS: &[u8] = b"correct horse battery staple";
const HEADER: usize = 48;

/// What a real `secret.key` starts with (the envelope magic), then key bytes.
fn plain_key() -> Vec<u8> {
    let mut v = b"ENCM\x01\x00".to_vec();
    v.extend((0..200u32).map(|i| (i * 7 + 3) as u8));
    v
}

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("encompute-keyfile-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn mode(p: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

fn set_mode(p: &Path, m: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
}

#[test]
fn round_trip_and_format() {
    let plain = plain_key();
    let sealed = keyfile::seal_with(&plain, PASS, FAST).unwrap();
    assert!(keyfile::is_encrypted(&sealed));
    assert!(!keyfile::is_encrypted(&plain));
    // Never confusable with an envelope, and the key is not in the clear.
    assert!(!sealed.starts_with(encompute_protocol::MAGIC));
    assert!(!sealed.windows(plain.len()).any(|w| w == plain));
    assert_eq!(sealed.len(), HEADER + plain.len() + 16);
    assert_eq!(keyfile::check_header(&sealed).unwrap(), FAST);
    assert_eq!(&*keyfile::open(&sealed, PASS).unwrap(), &plain[..]);
    // Fresh salt and nonce every time.
    let again = keyfile::seal_with(&plain, PASS, FAST).unwrap();
    assert_ne!(sealed, again);
    assert_eq!(&*keyfile::open(&again, PASS).unwrap(), &plain[..]);
}

#[test]
fn default_parameters() {
    let p = Params::default();
    assert_eq!((p.m_kib, p.t, p.p), (64 * 1024, 3, 1));
}

#[test]
fn wrong_passphrase_fails_closed_and_reveals_nothing() {
    let plain = plain_key();
    let sealed = keyfile::seal_with(&plain, PASS, FAST).unwrap();
    let e = keyfile::open(&sealed, b"correct horse battery stapl").unwrap_err();
    let text = format!("{e} {e:?}");
    assert!(text.contains("wrong passphrase"), "{text}");
    assert!(!text.contains("correct horse"), "{text}");
    // The same message for a damaged file: it never says which.
    let mut bad = sealed.clone();
    let n = bad.len();
    bad[n - 1] ^= 1;
    let e2 = keyfile::open(&bad, PASS).unwrap_err();
    assert_eq!(e.message, e2.message);
}

#[test]
fn every_truncation_is_refused() {
    let sealed = keyfile::seal_with(&plain_key(), PASS, FAST).unwrap();
    for n in 0..sealed.len() {
        assert!(
            keyfile::open(&sealed[..n], PASS).is_err(),
            "truncated to {n} bytes opened"
        );
    }
    // And with bytes appended.
    let mut longer = sealed.clone();
    longer.push(0);
    assert!(keyfile::open(&longer, PASS).is_err());
}

#[test]
fn every_flipped_bit_position_is_refused() {
    let sealed = keyfile::seal_with(&plain_key(), PASS, FAST).unwrap();
    for i in 0..sealed.len() {
        let mut b = sealed.clone();
        b[i] ^= 0x01;
        assert!(keyfile::open(&b, PASS).is_err(), "byte {i} flipped, opened");
    }
}

#[test]
fn header_is_authenticated() {
    let sealed = keyfile::seal_with(&plain_key(), PASS, FAST).unwrap();
    // Re-encoding the parameters to equally valid values still fails: the
    // header is the associated data (and an input to the key).
    for (off, new) in [(8usize, 2048u32), (12, 2), (16, 2)] {
        let mut b = sealed.clone();
        b[off..off + 4].copy_from_slice(&new.to_le_bytes());
        assert!(keyfile::open(&b, PASS).is_err(), "offset {off}");
    }
    // Salt and nonce.
    for off in [20usize, 36] {
        let mut b = sealed.clone();
        b[off] ^= 0xff;
        assert!(keyfile::open(&b, PASS).is_err(), "offset {off}");
    }
    // A different magic is not this format.
    let mut b = sealed.clone();
    b[7] = b'9';
    assert!(!keyfile::is_encrypted(&b));
    assert!(keyfile::open(&b, PASS).is_err());
}

#[test]
fn oversized_parameters_are_refused_before_any_allocation() {
    let sealed = keyfile::seal_with(&plain_key(), PASS, FAST).unwrap();
    let cases: [(u32, u32, u32); 7] = [
        (u32::MAX, 1, 1),
        (keyfile::MAX_M_KIB + 1, 1, 1),
        (1024, keyfile::MAX_T + 1, 1),
        (1024, u32::MAX, 1),
        (1024, 1, keyfile::MAX_P + 1),
        (1024, 1, u32::MAX),
        (keyfile::MIN_M_KIB - 1, 1, 1),
    ];
    for (m, t, p) in cases {
        let mut b = sealed.clone();
        b[8..12].copy_from_slice(&m.to_le_bytes());
        b[12..16].copy_from_slice(&t.to_le_bytes());
        b[16..20].copy_from_slice(&p.to_le_bytes());
        let start = Instant::now();
        let e = keyfile::open(&b, PASS).unwrap_err();
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "({m},{t},{p}) took {:?}",
            start.elapsed()
        );
        assert!(e.message.contains("parameters"), "{}", e.message);
        assert!(keyfile::check_header(&b).is_err());
    }
    // t = 0 and p = 0 are refused too.
    for (t, p) in [(0u32, 1u32), (1, 0)] {
        let mut b = sealed.clone();
        b[12..16].copy_from_slice(&t.to_le_bytes());
        b[16..20].copy_from_slice(&p.to_le_bytes());
        assert!(keyfile::open(&b, PASS).is_err());
    }
    // Sealing with absurd parameters is refused as well.
    let huge = Params {
        m_kib: u32::MAX,
        t: 1,
        p: 1,
    };
    assert!(keyfile::seal_with(&plain_key(), PASS, huge).is_err());
}

#[test]
fn empty_passphrase_is_refused() {
    assert!(keyfile::seal_with(&plain_key(), b"", FAST).is_err());
    let sealed = keyfile::seal_with(&plain_key(), PASS, FAST).unwrap();
    assert!(keyfile::open(&sealed, b"").is_err());
}

#[test]
fn passphrase_file_rules() {
    let d = scratch("pf");
    let f = d.join("pass");
    let read = |bytes: &[u8], m: u32| {
        std::fs::write(&f, bytes).unwrap();
        set_mode(&f, m);
        keyfile::passphrase_from_file(&f)
    };
    assert_eq!(&*read(b"hunter2", 0o600).unwrap(), b"hunter2");
    // One trailing newline only.
    assert_eq!(&*read(b"hunter2\n", 0o600).unwrap(), b"hunter2");
    assert_eq!(&*read(b"hunter2\n\n", 0o600).unwrap(), b"hunter2\n");
    assert_eq!(&*read(b"hunter2 ", 0o600).unwrap(), b"hunter2 ");
    // A mounted secret is often 0644; group or world writable is refused.
    assert!(read(b"hunter2", 0o644).is_ok());
    for m in [0o620, 0o602, 0o666, 0o660] {
        let e = read(b"hunter2", m).unwrap_err();
        assert!(!e.message.contains("hunter2"), "{}", e.message);
        assert!(e.message.contains("writable"), "{}", e.message);
    }
    // Empty (also just a newline) is refused.
    assert!(read(b"", 0o600).is_err());
    assert!(read(b"\n", 0o600).is_err());
    // A directory, a missing file and an oversized file are refused.
    assert!(keyfile::passphrase_from_file(&d).is_err());
    assert!(keyfile::passphrase_from_file(&d.join("nope")).is_err());
    assert!(read(&vec![b'a'; 1 << 20], 0o600).is_err());
}

#[test]
fn passphrase_sources_prefer_the_file() {
    let d = scratch("src");
    let f = d.join("pass");
    std::fs::write(&f, "from-file\n").unwrap();
    set_mode(&f, 0o600);
    let fs = f.to_str().unwrap();
    assert!(keyfile::passphrase_from_sources(None, None)
        .unwrap()
        .is_none());
    assert_eq!(
        &*keyfile::passphrase_from_sources(Some(fs), Some("from-env"))
            .unwrap()
            .unwrap(),
        b"from-file"
    );
    assert_eq!(
        &*keyfile::passphrase_from_sources(None, Some("from-env"))
            .unwrap()
            .unwrap(),
        b"from-env"
    );
    // A variable that is set but empty is an error, not "no passphrase".
    assert!(keyfile::passphrase_from_sources(None, Some("")).is_err());
    assert!(keyfile::passphrase_from_sources(Some(""), None).is_err());
    // A named file that is missing is an error even when the other is set.
    assert!(keyfile::passphrase_from_sources(Some("/no/such/file"), Some("x")).is_err());
}

#[test]
fn readers_handle_both_forms() {
    let d = scratch("read");
    let f = d.join("secret.key");
    let plain = plain_key();

    // Unencrypted: unchanged, with or without a passphrase around.
    std::fs::write(&f, &plain).unwrap();
    assert_eq!(
        &*keyfile::read_secret_key_with(&f, None).unwrap(),
        &plain[..]
    );
    assert_eq!(
        &*keyfile::read_secret_key_with(&f, Some(PASS)).unwrap(),
        &plain[..]
    );

    // Encrypted.
    std::fs::write(&f, keyfile::seal_with(&plain, PASS, FAST).unwrap()).unwrap();
    assert_eq!(
        &*keyfile::read_secret_key_with(&f, Some(PASS)).unwrap(),
        &plain[..]
    );
    let e = keyfile::read_secret_key_with(&f, None).unwrap_err();
    assert!(
        e.message.contains("ENCOMPUTE_SECRET_KEY_PASSPHRASE_FILE"),
        "{}",
        e.message
    );
    assert!(e.message.contains("encrypted"), "{}", e.message);
    let e = keyfile::read_secret_key_with(&f, Some(b"nope")).unwrap_err();
    assert!(e.message.contains("wrong passphrase"), "{}", e.message);
    assert!(e.message.contains(f.to_str().unwrap()), "{}", e.message);
    // Missing file.
    assert!(keyfile::read_secret_key_with(&d.join("absent"), None).is_err());
}

#[test]
fn in_place_encrypt_and_decrypt_round_trip() {
    let d = scratch("inplace");
    let f = d.join("secret.key");
    let plain = plain_key();
    std::fs::write(&f, &plain).unwrap();
    set_mode(&f, 0o644);

    keyfile::encrypt_in_place_with(&f, PASS, FAST).unwrap();
    let on_disk = std::fs::read(&f).unwrap();
    assert!(keyfile::is_encrypted(&on_disk));
    assert_eq!(mode(&f), 0o600);
    assert_eq!(&*keyfile::open(&on_disk, PASS).unwrap(), &plain[..]);
    // Only the key file remains: no temporary file is left behind.
    assert_eq!(std::fs::read_dir(&d).unwrap().count(), 1);

    // Encrypting twice is refused and leaves the file alone.
    assert!(keyfile::encrypt_in_place_with(&f, PASS, FAST).is_err());
    assert_eq!(std::fs::read(&f).unwrap(), on_disk);

    // The wrong passphrase cannot remove the encryption.
    assert!(keyfile::decrypt_in_place(&f, b"wrong").is_err());
    assert_eq!(std::fs::read(&f).unwrap(), on_disk);

    keyfile::decrypt_in_place(&f, PASS).unwrap();
    assert_eq!(std::fs::read(&f).unwrap(), plain);
    assert_eq!(mode(&f), 0o600);
    assert_eq!(std::fs::read_dir(&d).unwrap().count(), 1);

    // Decrypting a plain key is refused.
    assert!(keyfile::decrypt_in_place(&f, PASS).is_err());
    assert_eq!(std::fs::read(&f).unwrap(), plain);
}

#[test]
fn in_place_refuses_what_is_not_a_key() {
    let d = scratch("notkey");
    let f = d.join("secret.key");
    std::fs::write(&f, b"hello, not an envelope").unwrap();
    assert!(keyfile::encrypt_in_place_with(&f, PASS, FAST).is_err());
    assert_eq!(std::fs::read(&f).unwrap(), b"hello, not an envelope");
    assert!(keyfile::encrypt_in_place_with(&d.join("absent"), PASS, FAST).is_err());
    assert!(keyfile::encrypt_in_place_with(&f, b"", FAST).is_err());
}

#[test]
fn a_failed_rewrite_leaves_the_original_whole() {
    let d = scratch("crash");
    let f = d.join("secret.key");
    let plain = plain_key();
    std::fs::write(&f, &plain).unwrap();
    set_mode(&f, 0o600);
    // The directory refuses a new file, so the temporary cannot be made.
    set_mode(&d, 0o500);
    let r = keyfile::encrypt_in_place_with(&f, PASS, FAST);
    set_mode(&d, 0o700);
    if std::fs::write(d.join(".probe"), b"").is_ok() {
        // Writable even at 0500 (running as root): nothing to prove here.
        return;
    }
    assert!(r.is_err());
    assert_eq!(std::fs::read(&f).unwrap(), plain);
    assert_eq!(std::fs::read_dir(&d).unwrap().count(), 1);
}

#[test]
fn a_stale_temporary_does_not_block_or_leak() {
    let d = scratch("stale");
    let f = d.join("secret.key");
    let plain = plain_key();
    std::fs::write(&f, &plain).unwrap();
    // A crash can leave a temporary behind; the key itself is untouched,
    // and the next rewrite succeeds.
    std::fs::write(d.join(".secret.key.tmp-0"), b"half").unwrap();
    keyfile::encrypt_in_place_with(&f, PASS, FAST).unwrap();
    assert_eq!(
        &*keyfile::read_secret_key_with(&f, Some(PASS)).unwrap(),
        &plain[..]
    );
}

#[test]
fn write_atomic_sets_mode_and_replaces() {
    let d = scratch("atomic");
    let f = d.join("secret.key");
    std::fs::write(&f, b"old").unwrap();
    set_mode(&f, 0o666);
    keyfile::write_atomic(&f, b"new").unwrap();
    assert_eq!(std::fs::read(&f).unwrap(), b"new");
    assert_eq!(mode(&f), 0o600);
    assert_eq!(std::fs::read_dir(&d).unwrap().count(), 1);
}
