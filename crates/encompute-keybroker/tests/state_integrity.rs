//! The broker's state file is authenticated under its KEK (review finding
//! KB-2): whoever can write `broker.json` or its backup, but holds neither
//! the KEK nor the root key, cannot change what is released, or to whom.

use encompute_attestation::mock::{MockHardware, MockProvider};
use encompute_attestation::{
    AttestationPolicy, Attester, DebugPolicy, TcbStatus, TeeKind, Verifier, WorkloadSession,
};
use encompute_ir::Code;
use encompute_keybroker::{
    BrokerMode, KeyBroker, KeyContext, KeyMaterial, LocalKekStore, SecretStore, StoreSecurity,
    StoredKey,
};
use encompute_verification::EvaluatorSigner;
use serde_json::Value;

const SPEC: &str = "11111111111111111111111111111111111111111111111111111111111111aa";
const POLICY: &str = "22222222222222222222222222222222222222222222222222222222222222bb";
const ARTIFACT: &str = "33333333333333333333333333333333333333333333333333333333333333cc";
const IMAGE: &str = "sha256:4444444444444444444444444444444444444444444444444444444444444444";
const EVIL_IMAGE: &str = "sha256:6666666666666666666666666666666666666666666666666666666666666666";
const KEK: [u8; 32] = [5; 32];

fn hw() -> MockHardware {
    MockHardware::from_seed(&[7; 32])
}

fn verifier() -> Verifier {
    Verifier::new().with(MockProvider::new(&hw().public_key()).unwrap())
}

fn kek() -> Box<dyn SecretStore> {
    Box::new(LocalKekStore::from_key(KEK))
}

fn policy() -> AttestationPolicy {
    let mut p = AttestationPolicy::new(SPEC, Some(POLICY));
    p.allowed_tee = vec![TeeKind::Mock];
    p.allowed_images = vec![IMAGE.into()];
    p.allow_development = true;
    p
}

fn tmp(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!(
        "encompute-kb-state-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A development-mode broker whose keys are wrapped under a KEK, holding
/// `patients` (rotated once: version 1 is superseded, not revoked).
fn saved_broker(path: &std::path::Path) {
    let mut b = KeyBroker::new("hospital", BrokerMode::Development, verifier(), kek()).unwrap();
    b.set_organization("hospital").unwrap();
    b.add_secret(
        "patients",
        Some(KeyMaterial::from_bytes(b"patients-key-v1").unwrap()),
        policy(),
    )
    .unwrap();
    b.rotate_key("patients").unwrap();
    b.save(path).unwrap();
}

/// Attests as `image` and asks for `patients`.
fn release_to(b: &mut KeyBroker, image: &str) -> encompute_ir::Result<Vec<u8>> {
    let session = WorkloadSession::new(&EvaluatorSigner::generate().unwrap().identity());
    let c = b.challenge().unwrap();
    let e = hw()
        .attester(image)
        .attest(&c, &session.binding(&c, SPEC, Some(POLICY), ARTIFACT))
        .unwrap();
    let (_, grant) = b.release_with(&e, "patients")?;
    Ok(session.open(&grant).unwrap().to_vec())
}

fn edit(path: &std::path::Path, f: impl FnOnce(&mut Value)) {
    let mut v: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    f(&mut v);
    std::fs::write(path, serde_json::to_vec_pretty(&v).unwrap()).unwrap();
}

/// Review finding KB-2 (ENC-SF-2026-043, the proof of concept, inverted): adding the
/// attacker's image to a release policy in the state file no longer
/// releases the key to it; the edited file does not open at all. The same
/// holds for every other field that gates release.
#[test]
fn an_edited_state_file_does_not_open() {
    let dir = tmp("edit");
    let path = dir.join("broker.json");
    saved_broker(&path);
    let saved = std::fs::read(&path).unwrap();

    // The untouched state opens, releases to the approved image only.
    let mut b = KeyBroker::load(&path, verifier(), kek()).unwrap();
    assert_eq!(
        release_to(&mut b, EVIL_IMAGE).unwrap_err().code,
        Code::WorkloadPolicy
    );
    assert_eq!(
        release_to(&mut b, IMAGE).unwrap().len(),
        32,
        "the current (rotated) key"
    );

    type Edit = (&'static str, Box<dyn Fn(&mut Value)>);
    let edits: Vec<Edit> = vec![
        (
            "attacker image allowed",
            Box::new(|v| {
                v["secrets"]["patients"]["release_policy"]["allowed_images"]
                    .as_array_mut()
                    .unwrap()
                    .push(EVIL_IMAGE.into())
            }),
        ),
        (
            "images replaced",
            Box::new(|v| {
                v["secrets"]["patients"]["release_policy"]["allowed_images"] =
                    serde_json::json!([EVIL_IMAGE])
            }),
        ),
        (
            "debug allowed",
            Box::new(|v| {
                v["secrets"]["patients"]["release_policy"]["debug"] =
                    serde_json::to_value(DebugPolicy::Allowed).unwrap()
            }),
        ),
        (
            "minimum TCB lowered",
            Box::new(|v| {
                v["secrets"]["patients"]["release_policy"]["minimum_tcb"] =
                    serde_json::to_value(TcbStatus::Unknown).unwrap()
            }),
        ),
        (
            "evidence age widened",
            Box::new(|v| {
                v["secrets"]["patients"]["release_policy"]["max_evidence_age_secs"] =
                    u64::MAX.into()
            }),
        ),
        (
            "execution spec replaced",
            Box::new(|v| {
                v["secrets"]["patients"]["release_policy"]["execution_spec_id"] =
                    "ff".repeat(32).into()
            }),
        ),
        (
            "mode flipped",
            Box::new(|v| v["mode"] = "production".into()),
        ),
        (
            "organization changed",
            Box::new(|v| v["organization"] = "attacker".into()),
        ),
        (
            "asset organization changed",
            Box::new(|v| v["secrets"]["patients"]["organization"] = "attacker".into()),
        ),
        (
            "superseded key version made current again",
            Box::new(|v| v["secrets"]["patients"]["key_version"] = 1.into()),
        ),
        (
            "current version marked revoked",
            Box::new(|v| v["secrets"]["patients"]["versions"]["2"]["revoked"] = true.into()),
        ),
        (
            "grant-signing key removed (a new one would be made)",
            Box::new(|v| {
                v.as_object_mut().unwrap().remove("grant_signing_key");
            }),
        ),
        (
            "generation rewound",
            Box::new(|v| v["generation"] = 0.into()),
        ),
        (
            "MAC of another state",
            Box::new(|v| v["mac"] = "00".repeat(32).into()),
        ),
        ("MAC malformed", Box::new(|v| v["mac"] = "zz".into())),
    ];
    for (what, f) in edits {
        std::fs::write(&path, &saved).unwrap();
        edit(&path, |v| f(v));
        let e = KeyBroker::load(&path, verifier(), kek())
            .err()
            .unwrap_or_else(|| panic!("{what}: the edited state opened"));
        assert_eq!(e.code, Code::KeyRelease, "{what}: {e}");
        assert!(e.message.contains("fails authentication"), "{what}: {e}");
        // ... and the owner's legacy path does not accept it either: a
        // state with a MAC must verify.
        assert!(
            KeyBroker::load_legacy(&path, verifier(), kek()).is_err(),
            "{what}"
        );
    }

    // Re-serializing the same content (whitespace, field order) is not an
    // edit.
    std::fs::write(&path, &saved).unwrap();
    edit(&path, |_| {});
    let mut b = KeyBroker::load(&path, verifier(), kek()).unwrap();
    assert!(release_to(&mut b, IMAGE).is_ok());

    // A KEK the state was not saved under does not open it (as before).
    std::fs::write(&path, &saved).unwrap();
    assert!(KeyBroker::load(
        &path,
        verifier(),
        Box::new(LocalKekStore::from_key([6; 32]))
    )
    .is_err());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Review finding KB-2 (ENC-SF-2026-043): legitimate changes (through the broker) are
/// re-authenticated on save, and every save advances the generation.
#[test]
fn owner_changes_are_reauthenticated_and_generations_advance() {
    let dir = tmp("owner");
    let path = dir.join("broker.json");
    saved_broker(&path);
    let generation = |p: &std::path::Path| {
        serde_json::from_slice::<Value>(&std::fs::read(p).unwrap()).unwrap()["generation"]
            .as_u64()
            .unwrap()
    };
    let g0 = generation(&path);
    assert!(g0 >= 1);

    let mut b = KeyBroker::load(&path, verifier(), kek()).unwrap();
    let mut wider = policy();
    wider.allowed_images.push(EVIL_IMAGE.into());
    b.set_policy("patients", wider).unwrap();
    b.save(&path).unwrap();
    assert_eq!(generation(&path), g0 + 1);
    b.save(&path).unwrap();
    assert_eq!(generation(&path), g0 + 2);

    let mut b = KeyBroker::load(&path, verifier(), kek()).unwrap();
    assert!(
        release_to(&mut b, EVIL_IMAGE).is_ok(),
        "the owner's own policy change"
    );
    b.revoke_all("patients").unwrap();
    b.save(&path).unwrap();
    assert_eq!(generation(&path), g0 + 3);
    let mut b = KeyBroker::load(&path, verifier(), kek()).unwrap();
    assert_eq!(
        release_to(&mut b, IMAGE).unwrap_err().code,
        Code::KeyRelease
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A key revoked in the state file while a broker runs on it stays revoked:
/// the broker does not write the state it holds over one it has not read. A
/// save that failed does not keep the next one from working.
#[test]
fn a_running_broker_does_not_undo_a_change_of_its_file() {
    let dir = tmp("overwritten");
    let path = dir.join("broker.json");
    saved_broker(&path);
    let running = KeyBroker::load(&path, verifier(), kek()).unwrap();
    running.save(&path).unwrap();
    assert!(running.save(&dir.join("missing/broker.json")).is_err());
    running.save(&path).unwrap();

    let mut by_hand = KeyBroker::load(&path, verifier(), kek()).unwrap();
    by_hand.revoke("patients", None).unwrap();
    by_hand.save(&path).unwrap();
    let revoked = std::fs::read(&path).unwrap();
    for _ in 0..2 {
        let e = running.save(&path).unwrap_err();
        assert_eq!(e.code, Code::KeyRelease);
        assert!(e.message.contains("Restart the broker"), "{}", e.message);
        assert_eq!(std::fs::read(&path).unwrap(), revoked);
    }
    let mut restarted = KeyBroker::load(&path, verifier(), kek()).unwrap();
    assert!(release_to(&mut restarted, IMAGE).is_err());
    restarted.save(&path).unwrap();

    // Nor over another change of the same state, which has the same generation.
    let (one, other) = (
        KeyBroker::load(&path, verifier(), kek()).unwrap(),
        KeyBroker::load(&path, verifier(), kek()).unwrap(),
    );
    one.save(&path).unwrap();
    assert!(other.save(&path).is_err());
    let mut restarted = KeyBroker::load(&path, verifier(), kek()).unwrap();
    restarted.revoke_all("patients").unwrap();
    restarted.save(&path).unwrap();

    // Nor over one that cannot be read, or an older copy put back.
    std::fs::write(&path, b"{").unwrap();
    assert!(restarted.save(&path).is_err());
    std::fs::write(&path, &revoked).unwrap();
    assert!(restarted.save(&path).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), revoked);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// One state file has one lock and one content, whatever symbolic link leads to
/// it. A lock file that the broker's user cannot open is named.
#[cfg(unix)]
#[test]
fn a_state_file_has_one_lock_whatever_leads_to_it() {
    use encompute_keybroker::StateLock;
    use std::os::unix::fs::PermissionsExt;
    let dir = tmp("lock");
    let (path, link) = (dir.join("broker.json"), dir.join("link.json"));
    saved_broker(&path);
    std::os::unix::fs::symlink(&path, &link).unwrap();

    let held = StateLock::serving(&link).unwrap();
    for p in [&path, &link] {
        let e = StateLock::changing(p).err().expect("changed while served");
        assert!(e.message.contains("Stop the broker"), "{}", e.message);
    }
    // A second broker waits for a while, and then does not start.
    let e = StateLock::serving(&path).err().expect("served twice");
    assert!(e.message.contains("One broker at a time"), "{}", e.message);
    // The one it replaces may still be ending.
    let ending = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(500));
        drop(held);
    });
    drop(StateLock::serving(&path).unwrap());
    ending.join().unwrap();

    let mut b = KeyBroker::load(&link, verifier(), kek()).unwrap();
    b.revoke_all("patients").unwrap();
    b.save(&link).unwrap();
    assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
    let mut b = KeyBroker::load(&path, verifier(), kek()).unwrap();
    assert!(release_to(&mut b, IMAGE).is_err());

    // Whoever took the lock keeps to the file that it is for.
    let held = StateLock::changing(&link).unwrap();
    let copy = dir.join("copy.json");
    std::fs::copy(&path, &copy).unwrap();
    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink(&copy, &link).unwrap();
    assert_eq!(held.state(), std::fs::canonicalize(&path).unwrap());
    drop(held);

    let lock = dir.join("broker.json.lock");
    std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o000)).unwrap();
    // (Root opens it all the same.)
    if std::fs::File::open(&lock).is_err() {
        let e = StateLock::serving(&path).err().unwrap();
        assert!(e.message.contains("broker.json.lock"), "{}", e.message);
        assert!(e.message.contains("can be removed"), "{}", e.message);
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Somebody who can write to the directory puts symbolic links where the broker
/// writes its own files: nothing that they lead to is made, changed or given
/// away, which matters when root runs a key command.
#[cfg(unix)]
#[test]
fn a_planted_link_is_not_followed() {
    use encompute_keybroker::StateLock;
    let dir = tmp("planted");
    let path = dir.join("broker.json");
    saved_broker(&path);
    let b = KeyBroker::load(&path, verifier(), kek()).unwrap();
    let before = std::fs::read(&path).unwrap();
    let (there, missing) = (dir.join("victim"), dir.join("not-there"));
    std::fs::write(&there, b"mine").unwrap();
    let (lock, writing) = (dir.join("broker.json.lock"), dir.join("broker.json.tmp"));
    for victim in [&there, &missing] {
        for own in [&lock, &writing] {
            std::os::unix::fs::symlink(victim, own).unwrap();
        }
        let e = StateLock::changing(&path).err().expect("followed");
        assert!(e.message.contains("can be removed"), "{}", e.message);
        std::fs::remove_file(&lock).unwrap();
        // The other one is replaced.
        b.save(&path).unwrap();
        assert!(!std::fs::symlink_metadata(&path).unwrap().is_symlink());
        assert!(std::fs::symlink_metadata(&writing).is_err());
    }
    // Nor is a file that somebody made there and still holds open.
    std::fs::write(&writing, b"").unwrap();
    let mut theirs = std::fs::File::open(&writing).unwrap();
    b.save(&path).unwrap();
    let mut read = vec![];
    std::io::Read::read_to_end(&mut theirs, &mut read).unwrap();
    assert!(read.is_empty(), "the state was written to a planted file");
    assert_eq!(std::fs::read(&there).unwrap(), b"mine");
    assert!(!missing.exists());
    assert_ne!(std::fs::read(&path).unwrap(), before);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A state path that leads to a file of another program: refused, and no lock
/// file is made beside that file.
#[cfg(unix)]
#[test]
fn no_lock_file_is_made_beside_a_file_that_is_not_a_brokers_state() {
    use encompute_keybroker::StateLock;
    let dir = tmp("not-a-state");
    let (theirs, path) = (dir.join("passwd"), dir.join("broker.json"));
    std::fs::write(&theirs, b"root:x:0:0").unwrap();
    std::os::unix::fs::symlink(&theirs, &path).unwrap();
    assert!(StateLock::changing(&path).is_err());
    assert!(StateLock::serving(&path).is_err());
    assert!(!dir.join("passwd.lock").exists());
    assert_eq!(std::fs::read(&theirs).unwrap(), b"root:x:0:0");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Two states whose names differ only after the last dot do not share a
/// temporary file, and a state may itself be named like one.
#[test]
fn each_state_file_has_its_own_temporary_file() {
    let dir = tmp("own-tmp");
    for name in ["broker.json", "broker.tmp", "broker.json.tmp"] {
        saved_broker(&dir.join(name));
    }
    let first = dir.join("broker.json");
    // The name that was shared before: what is there is left alone.
    let other = std::fs::read(dir.join("broker.tmp")).unwrap();
    let b = KeyBroker::load(&first, verifier(), kek()).unwrap();
    b.save(&first).unwrap();
    assert_eq!(std::fs::read(dir.join("broker.tmp")).unwrap(), other);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Review finding KB-2 (ENC-SF-2026-043): a state file from an earlier Encompute (no MAC) is
/// never silently accepted, whatever mode it claims; its owner
/// authenticates it explicitly (`encompute keys upgrade-state`).
#[test]
fn an_unauthenticated_state_needs_its_owner_to_upgrade_it() {
    let dir = tmp("legacy");
    let path = dir.join("broker.json");
    saved_broker(&path);
    // What an earlier Encompute wrote: no generation, no MAC.
    edit(&path, |v| {
        let o = v.as_object_mut().unwrap();
        o.remove("mac");
        o.remove("generation");
    });
    let legacy = std::fs::read(&path).unwrap();
    for mode in ["development", "production"] {
        std::fs::write(&path, &legacy).unwrap();
        edit(&path, |v| v["mode"] = mode.into());
        let e = KeyBroker::load(&path, verifier(), kek()).err().unwrap();
        assert_eq!(e.code, Code::KeyRelease, "{mode}: {e}");
        assert!(e.message.contains("upgrade-state"), "{mode}: {e}");
    }

    // The owner's explicit upgrade: the next save authenticates it.
    std::fs::write(&path, &legacy).unwrap();
    let b = KeyBroker::load_legacy(&path, verifier(), kek()).unwrap();
    assert!(b.state().mac.is_none());
    b.save(&path).unwrap();
    let mut b = KeyBroker::load(&path, verifier(), kek()).unwrap();
    assert!(b.state().mac.is_some());
    assert!(release_to(&mut b, IMAGE).is_ok());

    // Once upgraded, an edit is refused again.
    edit(&path, |v| {
        v["secrets"]["patients"]["release_policy"]["allowed_images"] =
            serde_json::json!([EVIL_IMAGE])
    });
    assert!(KeyBroker::load(&path, verifier(), kek()).is_err());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A production-grade store that cannot authenticate state (a KMS store
/// that did not implement it).
struct NoStateMac(LocalKekStore);

impl SecretStore for NoStateMac {
    fn name(&self) -> &'static str {
        "no-state-mac"
    }
    fn security(&self) -> StoreSecurity {
        StoreSecurity::Production
    }
    fn key_id(&self) -> Option<String> {
        Some("k".into())
    }
    fn wrap(&self, ctx: &KeyContext<'_>, key: &KeyMaterial) -> encompute_ir::Result<StoredKey> {
        self.0.wrap(ctx, key)
    }
    fn unwrap_for_release(
        &self,
        ctx: &KeyContext<'_>,
        stored: &StoredKey,
    ) -> encompute_ir::Result<KeyMaterial> {
        self.0.unwrap_for_release(ctx, stored)
    }
}

/// Review finding KB-2 (ENC-SF-2026-043): fail closed. A production store that cannot
/// authenticate the state backs no broker, new or reopened.
#[test]
fn a_production_store_must_authenticate_state() {
    let store = || Box::new(NoStateMac(LocalKekStore::from_key(KEK))) as Box<dyn SecretStore>;
    for mode in [BrokerMode::Production, BrokerMode::Development] {
        let e = KeyBroker::new("hospital", mode, verifier(), store())
            .err()
            .unwrap();
        assert_eq!(e.code, Code::KeyRelease, "{e}");
        assert!(e.message.contains("cannot authenticate"), "{e}");
    }
}
