//! `secret.key` under a passphrase, end to end through the real binary:
//! generate, use, audit, migrate, encrypt and decrypt in place, and the ways
//! it must fail closed. The passphrase is never on a command line and never
//! in any output.
#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::Command;

const ADULT: &str = "encompute 0.1
program adult precision 0.001
%0 = input \"age\" [0.0, 120.0] : secret u8
%1 = const [18.0] : public u8
%2 = ge %0, %1 : secret bool
output \"adult\" = %2
";
const PASS: &str = "tr0ub4dor-and-three-more-words";
const FILE_VAR: &str = "ENCOMPUTE_SECRET_KEY_PASSPHRASE_FILE";
const VALUE_VAR: &str = "ENCOMPUTE_SECRET_KEY_PASSPHRASE";

fn run(args: &[&str], env: &[(&str, &str)]) -> (i32, String, String) {
    let mut c = Command::new(env!("CARGO_BIN_EXE_encompute"));
    c.args(args).env_remove(FILE_VAR).env_remove(VALUE_VAR);
    for (k, v) in env {
        c.env(k, v);
    }
    let out = c.output().unwrap();
    let (o, e): (String, String) = (
        String::from_utf8_lossy(&out.stdout).into(),
        String::from_utf8_lossy(&out.stderr).into(),
    );
    // The passphrase is in no output, ever.
    assert!(!o.contains(PASS) && !e.contains(PASS), "{args:?}: {o}{e}");
    (out.status.code().unwrap_or(-1), o, e)
}

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "encompute-cli-keyfile-{name}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

fn passfile(dir: &Path, name: &str, text: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let f = dir.join(name);
    std::fs::write(&f, text).unwrap();
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
    f
}

fn model(dir: &Path) -> PathBuf {
    std::fs::write(dir.join("adult.eir"), ADULT).unwrap();
    let art = dir.join("adult.encompute");
    let (code, _, err) = run(&["compile", s(&dir.join("adult.eir")), "-o", s(&art)], &[]);
    assert_eq!(code, 0, "{err}");
    art
}

fn serve() -> String {
    use encompute_evaluator::server::{Evaluator, Limits};
    let server = encompute_verification::http::Server::http("127.0.0.1:0").unwrap();
    let url = format!("http://{}", server.server_addr());
    std::thread::spawn(move || {
        Evaluator::new(encompute_evaluator::Backends::MOCK, Limits::default()).serve(server)
    });
    url
}

fn encrypted(p: &Path) -> bool {
    std::fs::read(p).unwrap().starts_with(b"ENCSKPW1")
}

fn remote(art: &Path, keys: &Path, url: &str, env: &[(&str, &str)]) -> (i32, String, String) {
    run(
        &[
            "run",
            s(art),
            "--remote",
            url,
            "--keys",
            s(keys),
            "--input",
            "age=30",
        ],
        env,
    )
}

#[test]
fn unencrypted_stays_the_default_and_still_works() {
    let dir = scratch("default");
    let art = model(&dir);
    let keys = dir.join("keys");
    let (code, out, err) = run(
        &[
            "keys",
            "generate",
            s(&art),
            "-o",
            s(&keys),
            "--mode",
            "mock",
        ],
        &[],
    );
    assert_eq!(code, 0, "{err}");
    assert!(!out.contains("encrypted"), "{out}");
    assert!(!encrypted(&keys.join("secret.key")));
    // A passphrase in the environment changes nothing for an unencrypted key.
    let url = serve();
    let (code, out, err) = remote(&art, &keys, &url, &[(VALUE_VAR, "unused")]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(out.trim(), "{\n  \"adult\": true\n}");
    let (code, _, err) = remote(&art, &keys, &url, &[]);
    assert_eq!(code, 0, "{err}");
}

#[test]
fn generate_encrypted_then_use_audit_and_fail_closed() {
    let dir = scratch("enc");
    let art = model(&dir);
    let keys = dir.join("keys");
    let pf = passfile(&dir, "pass", &format!("{PASS}\n"));
    let (code, out, err) = run(
        &[
            "keys",
            "generate",
            s(&art),
            "-o",
            s(&keys),
            "--mode",
            "mock",
            "--passphrase-file",
            s(&pf),
        ],
        &[],
    );
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("secret.key encrypted"), "{out}");
    assert!(encrypted(&keys.join("secret.key")));
    assert!(!encrypted(&keys.join("eval.keys")));
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(keys.join("secret.key"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);

    let url = serve();
    // From the passphrase file.
    let (code, out, err) = remote(&art, &keys, &url, &[(FILE_VAR, s(&pf))]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(out.trim(), "{\n  \"adult\": true\n}");
    // From the environment value.
    let (code, _, err) = remote(&art, &keys, &url, &[(VALUE_VAR, PASS)]);
    assert_eq!(code, 0, "{err}");

    // No passphrase: fails closed and says what to set.
    let (code, out, err) = remote(&art, &keys, &url, &[]);
    assert_eq!(code, 2, "{out}{err}");
    assert!(err.contains("error[ENC1605]"), "{err}");
    assert!(
        err.contains("is encrypted") && err.contains(FILE_VAR),
        "{err}"
    );
    assert!(out.is_empty(), "{out}");
    // A wrong one.
    let (code, out, err) = remote(&art, &keys, &url, &[(VALUE_VAR, "not the passphrase")]);
    assert_eq!(code, 2, "{out}{err}");
    assert!(err.contains("wrong passphrase"), "{err}");
    assert!(!err.contains("not the passphrase"), "{err}");
    // A passphrase file anyone can write to is refused.
    let loose = passfile(&dir, "loose", PASS);
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o666)).unwrap();
    }
    let (code, _, err) = remote(&art, &keys, &url, &[(FILE_VAR, s(&loose))]);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("writable by its owner only"), "{err}");
    // An empty passphrase.
    let (code, _, err) = remote(&art, &keys, &url, &[(VALUE_VAR, "")]);
    assert_eq!(code, 2, "{err}");

    // A damaged file fails the same way as a wrong passphrase.
    let bad = dir.join("bad");
    std::fs::create_dir_all(&bad).unwrap();
    std::fs::copy(keys.join("eval.keys"), bad.join("eval.keys")).unwrap();
    let mut b = std::fs::read(keys.join("secret.key")).unwrap();
    let n = b.len();
    b[n - 5] ^= 1;
    std::fs::write(bad.join("secret.key"), &b).unwrap();
    let (code, _, err) = remote(&art, &bad, &url, &[(FILE_VAR, s(&pf))]);
    assert_eq!(code, 2, "{err}");
    assert!(
        err.contains("wrong passphrase, or the file was altered"),
        "{err}"
    );

    // The audit reports the form without needing the passphrase.
    let (code, out, err) = run(&["audit", s(&art), "--keys", s(&keys)], &[]);
    assert_eq!(code, 0, "{out}{err}");
    assert!(out.contains("PASS  keys.secret_permissions"), "{out}");
    assert!(out.contains("encrypted"), "{out}");
}

#[test]
fn the_passphrase_is_never_a_command_line_argument() {
    let dir = scratch("argv");
    let art = model(&dir);
    for flag in ["--passphrase", "--password"] {
        let (code, _, _) = run(
            &[
                "keys",
                "generate",
                s(&art),
                "-o",
                s(&dir.join("k")),
                "--mode",
                "mock",
                flag,
                "x",
            ],
            &[],
        );
        assert_eq!(code, 2, "{flag}");
        assert!(!dir.join("k").exists(), "{flag} generated keys");
    }
}

#[test]
fn encrypt_requires_a_passphrase_and_generate_does_not_half_write() {
    let dir = scratch("nopass");
    let art = model(&dir);
    let keys = dir.join("keys");
    // --encrypt with no passphrase source: refused before anything is written.
    let (code, _, err) = run(
        &[
            "keys",
            "generate",
            s(&art),
            "-o",
            s(&keys),
            "--mode",
            "mock",
            "--encrypt",
        ],
        &[],
    );
    assert_eq!(code, 2, "{err}");
    assert!(err.contains(FILE_VAR), "{err}");
    assert!(!keys.join("secret.key").exists());
    // --encrypt with the environment value works.
    let (code, _, err) = run(
        &[
            "keys",
            "generate",
            s(&art),
            "-o",
            s(&keys),
            "--mode",
            "mock",
            "--encrypt",
        ],
        &[(VALUE_VAR, PASS)],
    );
    assert_eq!(code, 0, "{err}");
    assert!(encrypted(&keys.join("secret.key")));
}

#[test]
fn encrypt_and_decrypt_in_place() {
    let dir = scratch("inplace");
    let art = model(&dir);
    let keys = dir.join("keys");
    let (code, _, err) = run(
        &[
            "keys",
            "generate",
            s(&art),
            "-o",
            s(&keys),
            "--mode",
            "mock",
        ],
        &[],
    );
    assert_eq!(code, 0, "{err}");
    let original = std::fs::read(keys.join("secret.key")).unwrap();
    let pf = passfile(&dir, "pass", PASS);
    let url = serve();

    // No passphrase: nothing changes.
    let (code, _, err) = run(&["keys", "encrypt", s(&keys)], &[]);
    assert_eq!(code, 2, "{err}");
    assert_eq!(std::fs::read(keys.join("secret.key")).unwrap(), original);

    let (code, out, err) = run(
        &["keys", "encrypt", s(&keys), "--passphrase-file", s(&pf)],
        &[],
    );
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("encrypted"), "{out}");
    assert!(encrypted(&keys.join("secret.key")));
    let (code, _, err) = remote(&art, &keys, &url, &[(FILE_VAR, s(&pf))]);
    assert_eq!(code, 0, "{err}");
    let names: Vec<_> = std::fs::read_dir(&keys)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert!(
        names.iter().all(|n| !n.to_string_lossy().contains(".tmp-")),
        "{names:?}"
    );

    // Twice is refused; the file is as it was.
    let sealed = std::fs::read(keys.join("secret.key")).unwrap();
    let (code, _, err) = run(
        &["keys", "encrypt", s(&keys), "--passphrase-file", s(&pf)],
        &[],
    );
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("already encrypted"), "{err}");
    assert_eq!(std::fs::read(keys.join("secret.key")).unwrap(), sealed);

    // Wrong passphrase cannot decrypt.
    let wrong = passfile(&dir, "wrong", "some other passphrase");
    let (code, _, err) = run(
        &["keys", "decrypt", s(&keys), "--passphrase-file", s(&wrong)],
        &[],
    );
    assert_eq!(code, 2, "{err}");
    assert_eq!(std::fs::read(keys.join("secret.key")).unwrap(), sealed);

    // The file path works as well as the directory, and decrypt restores the bytes.
    let (code, _, err) = run(
        &["keys", "decrypt", s(&keys.join("secret.key"))],
        &[(VALUE_VAR, PASS)],
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(std::fs::read(keys.join("secret.key")).unwrap(), original);
    let (code, _, err) = remote(&art, &keys, &url, &[]);
    assert_eq!(code, 0, "{err}");
    let (code, _, err) = run(&["keys", "decrypt", s(&keys)], &[(VALUE_VAR, PASS)]);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("not encrypted"), "{err}");
}

fn snapshot(p: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut v: Vec<_> = std::fs::read_dir(p)
        .unwrap()
        .map(|e| {
            let e = e.unwrap().path();
            (e.clone(), std::fs::read(e).unwrap())
        })
        .collect();
    v.sort();
    v
}

#[test]
fn migrate_recognises_an_encrypted_key_as_current_and_never_rewrites_it() {
    let dir = scratch("migrate");
    let art = model(&dir);
    let keys = dir.join("keys");
    let pf = passfile(&dir, "pass", PASS);
    let (code, _, err) = run(
        &[
            "keys",
            "generate",
            s(&art),
            "-o",
            s(&keys),
            "--mode",
            "mock",
            "--passphrase-file",
            s(&pf),
        ],
        &[],
    );
    assert_eq!(code, 0, "{err}");
    let before = snapshot(&keys);
    for extra in [&["--check"][..], &["--check", "--json"], &[]] {
        let mut args = vec!["migrate", s(&keys)];
        args.extend_from_slice(extra);
        let (code, out, err) = run(&args, &[]);
        assert_eq!(code, 0, "{args:?}: {out}{err}");
        if !extra.contains(&"--json") {
            assert!(out.contains("key directory, format 1: current"), "{out}");
        }
        assert_eq!(snapshot(&keys), before, "{args:?} changed the directory");
    }
    // The key file alone.
    let (code, out, err) = run(&["migrate", s(&keys.join("secret.key")), "--check"], &[]);
    assert_eq!(code, 0, "{out}{err}");
    assert!(out.contains("current"), "{out}");
    assert_eq!(snapshot(&keys), before);

    // A planted header asking for absurd memory is refused, not opened.
    let bad = dir.join("planted");
    std::fs::create_dir_all(&bad).unwrap();
    std::fs::copy(keys.join("eval.keys"), bad.join("eval.keys")).unwrap();
    let mut b = std::fs::read(keys.join("secret.key")).unwrap();
    b[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
    std::fs::write(bad.join("secret.key"), &b).unwrap();
    let (code, _, err) = run(&["migrate", s(&bad), "--check"], &[]);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("parameters"), "{err}");
    // A truncated encrypted file is refused too.
    std::fs::write(bad.join("secret.key"), &b[..20]).unwrap();
    let (code, _, err) = run(&["migrate", s(&bad), "--check"], &[]);
    assert_eq!(code, 2, "{err}");
}
