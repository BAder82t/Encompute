//! Forged audit events against a database writer without the control
//! plane's key: an event the service did not write is never covered by a
//! signed checkpoint, whether it is planted while the service runs or while
//! it is stopped, and an upgrade from a release that did not sign its events
//! fixes, outside the database, where the unsigned ones end.

mod common;

use common::*;
use encompute_control::anchor::{Anchor, DirAnchor};
use encompute_control::audit::{self, AuditEvent, Outcome, SignatureStatus};
use encompute_ir::Code;
use encompute_verification::service::ServiceSigner;
use sha2::{Digest, Sha256};

fn sql(url: &str) -> postgres::Client {
    postgres::Client::connect(url, postgres::NoTls).unwrap()
}

/// The chain's hash, which anyone can compute.
fn rehash(e: &mut AuditEvent) {
    e.hash = String::new();
    let mut h = Sha256::new();
    h.update(b"encompute.audit-event.v1\0");
    h.update(encompute_verification::canonical::canonical_json(e).unwrap());
    e.hash = encompute_verification::hex(&h.finalize());
}

/// Plants a correctly chained approval by a user who does not exist.
/// `signature` is SQL over the genuine event `a` before it.
fn plant(url: &str, signature: &str) -> AuditEvent {
    plant_named(url, signature, "evt_forged")
}

fn plant_named(url: &str, signature: &str, event_id: &str) -> AuditEvent {
    let mut c = sql(url);
    let mut e = audit::list(&mut c, None, 0, 100_000)
        .unwrap()
        .pop()
        .unwrap();
    e.seq += 1;
    e.prev_hash = e.hash.clone();
    e.event_id = event_id.into();
    e.organization = Some("hospital-a".into());
    e.actor = "usr_nobody".into();
    e.action = "asset.approved".into();
    e.result = Outcome::Succeeded;
    rehash(&mut e);
    let mut t = c.transaction().unwrap();
    // The attacker owns the table: the column's constraint is no obstacle.
    t.batch_execute("ALTER TABLE audit_events DROP CONSTRAINT IF EXISTS audit_events_signed")
        .unwrap();
    t.execute(
        format!(
            "INSERT INTO audit_events
             SELECT (r).* FROM (SELECT jsonb_populate_record(a, jsonb_build_object(
                 'seq', $1::bigint, 'event_id', $2::text, 'organization_id', $3::text,
                 'actor', $4::text, 'action', $5::text, 'result', 'succeeded',
                 'prev_hash', $6::text, 'hash', $7::text, 'signature', {signature})) r
               FROM audit_events a WHERE seq = $1 - 1) x"
        )
        .as_str(),
        &[
            &e.seq,
            &e.event_id,
            &e.organization,
            &e.actor,
            &e.action,
            &e.prev_hash,
            &e.hash,
        ],
    )
    .unwrap();
    t.execute(
        "UPDATE audit_head SET seq = $1, hash = $2",
        &[&e.seq, &e.hash],
    )
    .unwrap();
    t.commit().unwrap();
    e
}

/// Removes the newest events, down to `keep`.
fn truncate(url: &str, keep: i64) {
    sql(url)
        .batch_execute(&format!(
            "BEGIN; DELETE FROM audit_events WHERE seq > {keep};
             UPDATE audit_head SET seq = {keep},
                 hash = (SELECT hash FROM audit_events WHERE seq = {keep}); COMMIT"
        ))
        .unwrap();
}

fn head(url: &str) -> i64 {
    sql(url)
        .query_one("SELECT seq FROM audit_head", &[])
        .unwrap()
        .get(0)
}

fn alarms(t: &T) -> bool {
    t.control
        .metrics
        .render()
        .contains("encompute_state_rollback_total{label=\"audit\"}")
}

/// The statuses hospital-a's auditors read, by event ID.
fn statuses(t: &T, who: &As) -> std::collections::BTreeMap<String, String> {
    t.ok(
        who,
        "GET",
        "/v1/audit?organization=hospital-a&limit=1000",
        None,
    )
    .as_array()
    .unwrap()
    .iter()
    .map(|e| {
        (
            e["event_id"].as_str().unwrap().to_owned(),
            e["signature_status"].as_str().unwrap().to_owned(),
        )
    })
    .collect()
}

/// What a release before 0.3.8 leaves: no signature on any event, and an
/// anchor that does not know the position.
fn as_before_signing(env0: &Env0) {
    sql(&env0.url)
        .batch_execute(
            "ALTER TABLE audit_events DROP CONSTRAINT audit_events_signed;
             UPDATE audit_events SET signature = NULL;
             ALTER TABLE audit_events ADD CONSTRAINT audit_events_signed
                 CHECK (signature IS NOT NULL) NOT VALID",
        )
        .unwrap();
    let s = ServiceSigner::from_seed("control-plane", &env0.seed).unwrap();
    let store = Box::new(DirAnchor::new(env0.anchor_dir.clone()).unwrap());
    let (a, existed) = Anchor::open(store, &s).unwrap();
    assert!(existed);
    a.update(&s, |a| {
        a.audit_unsigned_to = None;
        a.audit_unsigned_root = None;
    })
    .unwrap();
}

/// An unsigned event and one carrying the previous event's signature, both
/// planted while the service runs: no checkpoint, no anchor move, an alarm,
/// and auditors see it as not the control plane's.
#[test]
fn a_forged_event_is_never_checkpointed_while_running() {
    for signature in ["NULL", "a.signature", "repeat('0', 128)"] {
        let Some(w) = world() else { return };
        w.t.control.checkpoint_audit().unwrap();
        w.t.control.tick();
        assert!(!alarms(&w.t), "no alarm before the attack");
        let before = w.t.control.checkpoint_audit().unwrap();
        let forged = plant(&w.t.env0.url, signature);
        let e = w.t.control.checkpoint_audit().unwrap_err();
        assert!(e.message.contains("did not write it"), "{signature}: {e}");
        assert!(alarms(&w.t));
        let a = w.t.control.anchor.snapshot();
        assert_eq!((a.audit_seq, a.audit_root), (before.seq, before.root));
        assert!(w.t.control.watch_audit().is_err(), "the tick sees it");
        assert_eq!(statuses(&w.t, &w.a_admin)[&forged.event_id], "invalid");
        // Genuine events written after it do not carry it into the anchor.
        w.t.control
            .audit_denied(encompute_control::audit::AuditDraft::new(
                "x",
                "r",
                "test",
                "asset",
                "a1",
                Outcome::Denied,
            ));
        assert!(w.t.control.checkpoint_audit().is_err());
    }
}

/// The same events planted while the service is stopped: neither the start
/// nor the recovery accepts them.
#[test]
fn a_forged_event_stops_the_start_and_the_recovery() {
    for signature in ["NULL", "a.signature"] {
        let Some(w) = world() else { return };
        w.t.control.checkpoint_audit().unwrap();
        let env0 = w.t.env0;
        drop(w.t.control);
        let keep = head(&env0.url);
        plant(&env0.url, signature);
        let e = env0.start().err().expect("started on a forged event");
        assert_eq!(e.code, Code::TrustEvidence);
        assert!(e.message.contains("did not write it"), "{e}");
        let e = try_recovery(&env0).expect_err("recovered a forged event");
        assert!(e.message.contains("did not write it"), "{e}");
        assert_eq!(head(&env0.url), keep + 1, "the recovery wrote nothing");
        // With the forged event removed, the service starts.
        truncate(&env0.url, keep);
        env0.start().unwrap();
    }
}

/// Two genuine events exchanged, each with its own signature and the chain
/// recomputed: a signature holds at its own position only.
#[test]
fn a_genuine_signature_does_not_fit_another_position() {
    let Some(w) = world() else { return };
    let url = w.t.env0.url.clone();
    let anchored = w.t.control.checkpoint_audit().unwrap();
    for i in 0..2 {
        w.t.control
            .audit_denied(encompute_control::audit::AuditDraft::new(
                "x",
                "r",
                "test",
                "asset",
                &format!("a{i}"),
                Outcome::Denied,
            ));
    }
    let mut c = sql(&url);
    let mut tail = audit::list(&mut c, None, anchored.seq, 10).unwrap();
    assert_eq!(tail.len(), 2);
    let sigs: Vec<String> = c
        .query(
            "SELECT signature FROM audit_events WHERE seq > $1 ORDER BY seq",
            &[&anchored.seq],
        )
        .unwrap()
        .iter()
        .map(|r| r.get(0))
        .collect();
    let (first, second) = (tail[0].resource_id.clone(), tail[1].resource_id.clone());
    tail[0].resource_id = second;
    tail[1].resource_id = first;
    rehash(&mut tail[0]);
    tail[1].prev_hash = tail[0].hash.clone();
    rehash(&mut tail[1]);
    for (e, sig) in tail.iter().zip([&sigs[1], &sigs[0]]) {
        c.execute(
            "UPDATE audit_events SET resource_id = $2, prev_hash = $3, hash = $4, signature = $5
              WHERE seq = $1",
            &[&e.seq, &e.resource_id, &e.prev_hash, &e.hash, sig],
        )
        .unwrap();
    }
    c.execute("UPDATE audit_head SET hash = $1", &[&tail[1].hash])
        .unwrap();
    assert!(
        audit::verify_chain(&mut c).is_ok(),
        "the hash chain alone accepts it"
    );
    assert!(w.t.control.checkpoint_audit().is_err());
    let env0 = w.t.env0;
    drop(w.t.control);
    let e = env0.start().err().expect("started on exchanged events");
    assert!(e.message.contains("not valid"), "{e}");
}

/// Events after the last checkpoint removed while the service runs: the
/// process remembers the newest it has seen, so no checkpoint covers the
/// shorter chain, even once it has grown past that position again.
#[test]
fn removed_events_are_noticed_while_running() {
    let Some(w) = world() else { return };
    let url = w.t.env0.url.clone();
    let anchored = w.t.control.checkpoint_audit().unwrap();
    let write = || {
        w.t.control
            .audit_denied(encompute_control::audit::AuditDraft::new(
                "x",
                "r",
                "test",
                "asset",
                "a1",
                Outcome::Denied,
            ))
    };
    write();
    write();
    w.t.control.watch_audit().unwrap();
    truncate(&url, anchored.seq);
    assert!(w.t.control.watch_audit().is_err());
    assert!(w.t.control.checkpoint_audit().is_err());
    for _ in 0..3 {
        write();
    }
    let e = w.t.control.checkpoint_audit().unwrap_err();
    assert!(e.message.contains("wrote or checked before"), "{e}");
    assert_eq!(w.t.control.anchor.snapshot().audit_seq, anchored.seq);
}

/// The first start after an upgrade keeps the old events, marked as not
/// individually signed, and fixes the position in the anchor: from there on
/// an unsigned event is refused, and no later start moves the position.
#[test]
fn an_upgrade_marks_the_old_events_and_refuses_new_unsigned_ones() {
    let Some(w) = world() else { return };
    let (admin, env0) = (w.a_admin, w.t.env0);
    drop(w.t.control);
    as_before_signing(&env0);
    let old = head(&env0.url);

    let t = env0.start().unwrap();
    let a = t.control.anchor.snapshot();
    assert_eq!(a.audit_unsigned_to, Some(old));
    assert!(
        a.audit_seq >= old,
        "the old events are anchored as they are"
    );
    let before = statuses(&t, &admin);
    assert!(!before.is_empty());
    assert!(before.values().all(|s| s == "not_individually_signed"));
    let key = t.control.audit_key();
    let mut c = sql(&env0.url);
    let new = audit::list_served(&mut c, None, old, 100, &key).unwrap();
    assert_eq!(new[0].event.action, "audit.signing.started");
    assert_eq!(new[0].event.refs["unsigned_to"], old.to_string());
    assert!(new
        .iter()
        .all(|e| e.signature_status == SignatureStatus::Valid));

    // The database refuses a writer that does not sign (an older release
    // still running).
    let e = c
        .batch_execute(
            "INSERT INTO audit_events SELECT (r).* FROM (SELECT jsonb_populate_record(a,
                 '{\"seq\": 1000000, \"event_id\": \"x\", \"hash\": \"x\", \"signature\": null}') r
               FROM audit_events a WHERE seq = 1) x",
        )
        .unwrap_err();
    assert_eq!(
        e.as_db_error().unwrap().constraint(),
        Some("audit_events_signed")
    );

    // A second start changes nothing.
    drop(t);
    let t = env0.start().unwrap();
    assert_eq!(t.control.anchor.snapshot().audit_unsigned_to, Some(old));
    let n: i64 = c
        .query_one(
            "SELECT count(*) FROM audit_events WHERE action = 'audit.signing.started'",
            &[],
        )
        .unwrap()
        .get(0);
    assert_eq!(n, 1);

    // Forged as if it were an old event: too late.
    drop(t);
    plant(&env0.url, "NULL");
    let e = env0
        .start()
        .err()
        .expect("an unsigned event after the upgrade");
    assert!(e.message.contains("is not signed"), "{e}");
}

/// An old event edited after the upgrade: the anchor covers them all.
#[test]
fn old_events_cannot_change_after_the_upgrade() {
    let Some(w) = world() else { return };
    let env0 = w.t.env0;
    drop(w.t.control);
    as_before_signing(&env0);
    let old = head(&env0.url);
    drop(env0.start().unwrap());
    // Everything after event `old - 1` replaced by one unsigned event at an
    // old position.
    truncate(&env0.url, old - 1);
    plant(&env0.url, "NULL");
    assert_eq!(head(&env0.url), old);
    let e = env0.start().err().expect("an old event was replaced");
    assert!(e.message.contains("AUDIT STATE ROLLBACK"), "{e}");
}

/// Before the position is fixed, an unsigned event after signed ones is not
/// taken for an old one.
#[test]
fn an_unsigned_event_after_signed_ones_is_not_an_old_one() {
    let Some(w) = world() else { return };
    let env0 = w.t.env0;
    drop(w.t.control);
    let s = ServiceSigner::from_seed("control-plane", &env0.seed).unwrap();
    let store = Box::new(DirAnchor::new(env0.anchor_dir.clone()).unwrap());
    let (a, _) = Anchor::open(store, &s).unwrap();
    a.update(&s, |a| {
        a.audit_unsigned_to = None;
        a.audit_unsigned_root = None;
    })
    .unwrap();
    plant(&env0.url, "NULL");
    assert!(env0.start().is_err());
    assert!(try_recovery(&env0).is_err());
}

/// A database restored from before the upgrade: the recovery records the gap
/// and moves the position down to where the restored chain ends, so events
/// written at the old positions must be signed.
#[test]
fn a_restore_from_before_the_upgrade_moves_the_position_down() {
    let Some(w) = world() else { return };
    let env0 = w.t.env0;
    drop(w.t.control);
    as_before_signing(&env0);
    let old = head(&env0.url);
    drop(env0.start().unwrap());
    truncate(&env0.url, old - 3);
    assert!(env0.start().is_err());
    // Neither the anchor nor a checkpoint covers the backup's last events:
    // the operator has to name its end, exactly.
    let e = try_recovery(&env0).expect_err("recovered an uncovered chain");
    let hash = audit::hash_at(&mut sql(&env0.url), old - 3)
        .unwrap()
        .unwrap();
    assert!(
        e.message
            .contains(&format!("--audit-head {}:{hash}", old - 3)),
        "{e}"
    );
    for wrong in [(old - 3, "00".repeat(32)), (old - 4, hash.clone())] {
        assert!(try_recovery_with(&env0, Some(&wrong)).is_err());
    }
    assert_eq!(head(&env0.url), old - 3, "a refused recovery wrote nothing");
    let notes = try_recovery_with(&env0, Some(&(old - 3, hash))).unwrap();
    assert!(notes.iter().any(|n| n.contains("operator-1's word")));
    let t = env0.start().unwrap();
    assert_eq!(
        t.control.anchor.snapshot().audit_unsigned_to,
        Some(old - 3),
        "events after the restored chain are signed"
    );
    drop(t);
    plant(&env0.url, "NULL");
    assert!(env0.start().is_err());
}

/// The recovery of a deployment that was never started since the upgrade
/// fixes the position too, and says so.
#[test]
fn a_recovery_right_after_the_upgrade_fixes_the_position() {
    let Some(w) = world() else { return };
    let env0 = w.t.env0;
    drop(w.t.control);
    as_before_signing(&env0);
    let old = head(&env0.url);
    let notes = run_recovery(&env0);
    assert!(
        notes.iter().any(|n| n.contains("not individually signed")),
        "{notes:?}"
    );
    let t = env0.start().unwrap();
    assert_eq!(t.control.anchor.snapshot().audit_unsigned_to, Some(old));
}

// --- what an upgrade leaves unsigned stays what it was ---------------------------

fn write(t: &T, id: &str) {
    t.control.audit_denied(
        encompute_control::audit::AuditDraft::new(
            "x",
            "r",
            "test.event",
            "asset",
            id,
            Outcome::Denied,
        )
        .org("hospital-a"),
    );
}

/// Replaces the row at `e.seq` with `e`, unsigned.
fn replace(url: &str, e: &AuditEvent) {
    let mut c = sql(url);
    c.batch_execute("ALTER TABLE audit_events DROP CONSTRAINT IF EXISTS audit_events_signed")
        .unwrap();
    c.execute(
        "UPDATE audit_events SET actor = $2, resource_id = $3, prev_hash = $4, hash = $5,
                signature = NULL WHERE seq = $1",
        &[&e.seq, &e.actor, &e.resource_id, &e.prev_hash, &e.hash],
    )
    .unwrap();
}

/// An upgraded deployment, stopped, with one signed event of its own: its
/// last unsigned position.
fn upgraded(w: World) -> (Env0, i64) {
    let env0 = w.t.env0;
    drop(w.t.control);
    as_before_signing(&env0);
    let old = head(&env0.url);
    let t = env0.start().unwrap();
    write(&t, "signed");
    t.control.checkpoint_audit().unwrap();
    drop(t);
    (env0, old)
}

/// The events from before the upgrade rewritten, with every hash right, and
/// the signed ones after them removed: neither the start nor the recovery
/// takes the new history for the old one, whatever the operator says.
#[test]
fn a_recovery_refuses_a_rewritten_old_history() {
    let Some(w) = world() else { return };
    let (env0, old) = upgraded(w);
    truncate(&env0.url, old);
    let mut c = sql(&env0.url);
    let mut chain = audit::list(&mut c, None, 0, 100_000).unwrap();
    chain[1].actor = "usr_nobody".into();
    for i in 1..chain.len() {
        chain[i].prev_hash = chain[i - 1].hash.clone();
        rehash(&mut chain[i]);
        replace(&env0.url, &chain[i]);
    }
    let last = chain.pop().unwrap();
    c.execute("UPDATE audit_head SET hash = $1", &[&last.hash])
        .unwrap();
    assert!(audit::verify_chain(&mut c).is_ok(), "every hash is right");
    assert!(env0.start().is_err());
    for word in [None, Some((old, last.hash))] {
        let e = try_recovery_with(&env0, word.as_ref()).expect_err("accepted another history");
        assert!(e.message.contains("they were changed"), "{e}");
    }
    assert_eq!(head(&env0.url), old, "a refused recovery wrote nothing");
}

/// A genuine backup from before the upgrade, filled up with new unsigned
/// events before the operator recovers: refused, and so is any shorter fill.
#[test]
fn a_recovery_refuses_a_backup_filled_up_with_new_events() {
    for fill in [3, 2] {
        let Some(w) = world() else { return };
        let (env0, old) = upgraded(w);
        truncate(&env0.url, old - 3);
        for _ in 0..fill {
            plant_named(&env0.url, "NULL", &format!("evt_fill_{}", head(&env0.url)));
        }
        let e = try_recovery(&env0).expect_err("recovered events nobody wrote");
        assert!(e.message.contains("RECOVERY REFUSED"), "{e}");
    }
}

/// A backup from before the upgrade that ends at a checkpoint the control
/// plane signed needs nobody's word.
#[test]
fn a_backup_that_ends_at_a_signed_checkpoint_recovers() {
    let Some(w) = world() else { return };
    let cp = w.t.control.checkpoint_audit().unwrap();
    write(&w.t, "after-the-backup");
    let (env0, old) = upgraded(w);
    assert!(cp.seq < old);
    truncate(&env0.url, cp.seq);
    run_recovery(&env0);
    let t = env0.start().unwrap();
    let a = t.control.anchor.snapshot();
    assert_eq!(
        (a.audit_unsigned_to, a.audit_unsigned_root),
        (Some(cp.seq), Some(cp.root))
    );
}

/// The first start after the upgrade stopped before it could write the
/// anchor: what is planted before the next one is not taken for old.
#[test]
fn an_interrupted_first_start_leaves_no_opening() {
    let Some(w) = world() else { return };
    let env0 = w.t.env0;
    drop(w.t.control);
    as_before_signing(&env0);
    let old = head(&env0.url);
    // The anchor's last write is undone, as if it had not happened.
    let file = env0.anchor_dir.join("state-anchor.json");
    let before = std::fs::read(&file).unwrap();
    drop(env0.start().unwrap());
    truncate(&env0.url, old + 1);
    std::fs::write(&file, &before).unwrap();
    // Interrupted there, the next start completes it, and says so once.
    let t = env0.start().unwrap();
    assert_eq!(t.control.anchor.snapshot().audit_unsigned_to, Some(old));
    let n: i64 = sql(&env0.url)
        .query_one(
            "SELECT count(*) FROM audit_events WHERE action = 'audit.signing.started'",
            &[],
        )
        .unwrap()
        .get(0);
    assert_eq!(n, 1);
    drop(t);
    truncate(&env0.url, old + 1);
    std::fs::write(&file, &before).unwrap();
    plant(&env0.url, "NULL");
    assert!(env0.start().is_err(), "a planted event was taken for old");
}

// --- rows no reading of the chain may miss ------------------------------------------

/// A second row at a position where the check's pages meet, the primary key
/// gone: found at start-up and while running.
#[test]
fn a_second_event_at_one_position_is_found() {
    let Some(w) = world() else { return };
    let url = w.t.env0.url.clone();
    for _ in head(&url)..1005 {
        write(&w.t, "filler");
    }
    let (env0, old) = upgraded(w);
    assert!(old >= 1000);
    let t = env0.start().unwrap();
    t.control.recheck_audit_now().unwrap();
    sql(&url)
        .batch_execute(
            "ALTER TABLE audit_events DROP CONSTRAINT audit_events_pkey;
             ALTER TABLE audit_events DROP CONSTRAINT audit_events_signed;
             INSERT INTO audit_events SELECT (r).* FROM (SELECT jsonb_populate_record(a,
                 '{\"event_id\": \"evt_forged\", \"actor\": \"usr_nobody\", \"hash\": \"ff\"}') r
               FROM audit_events a WHERE seq = 1000) x",
        )
        .unwrap();
    let e = t.control.recheck_audit_now().unwrap_err();
    assert_eq!(e.code, Code::TrustEvidence);
    drop(t);
    assert!(
        env0.start().is_err(),
        "started with two events at one position"
    );
}

/// A row below the first position: refused by every check, never served as
/// merely old, and the API takes no position below 0.
#[test]
fn an_event_below_the_first_position_is_refused() {
    let Some(w) = world() else { return };
    let url = w.t.env0.url.clone();
    sql(&url)
        .batch_execute(
            "INSERT INTO audit_events SELECT (r).* FROM (SELECT jsonb_populate_record(a,
                 '{\"seq\": -7, \"event_id\": \"evt_forged\", \"signature\": \"x\", \"hash\": \"ff\"}') r
               FROM audit_events a WHERE seq = 1) x",
        )
        .unwrap();
    assert!(w.t.control.watch_audit().is_err());
    assert!(w.t.control.checkpoint_audit().is_err());
    let served = audit::list_served(&mut sql(&url), None, -100, 1, &w.t.control.audit_key());
    assert_eq!(
        served.unwrap()[0].signature_status,
        SignatureStatus::Invalid
    );
    let (s, v) = w.t.call(
        &w.a_admin,
        "GET",
        "/v1/audit?organization=hospital-a&after=-100",
        None,
    );
    assert_eq!(s, 400, "{v}");
    assert!(w.t.restart().is_err());
}

// --- events that go missing while the service runs ------------------------------------

/// Triggers that drop a chosen kind of event as it is written, without a
/// trace: the operation it records does not happen either.
#[test]
fn an_operation_whose_event_is_dropped_does_not_happen() {
    let Some(w) = world() else { return };
    let url = w.t.env0.url.clone();
    sql(&url)
        .batch_execute(
            "CREATE FUNCTION atk_drop() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN IF NEW.action LIKE 'asset.revo%' THEN RETURN NULL; END IF; RETURN NEW; END $$;
             CREATE FUNCTION atk_head() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN IF NOT EXISTS (SELECT 1 FROM audit_events WHERE seq = NEW.seq AND hash = NEW.hash)
                   THEN RETURN NULL; END IF; RETURN NEW; END $$;
             CREATE TRIGGER atk_drop BEFORE INSERT ON audit_events
                FOR EACH ROW EXECUTE FUNCTION atk_drop();
             CREATE TRIGGER atk_head BEFORE UPDATE ON audit_head
                FOR EACH ROW EXECUTE FUNCTION atk_head();",
        )
        .unwrap();
    let revoke = format!("/v1/assets/{}/revoke", w.dataset_a);
    let (s, v) = w.t.call(&w.a_owner, "POST", &revoke, None);
    assert_eq!(s, 500, "{v}");
    assert!(v["message"].as_str().unwrap().contains("was not stored"));
    let status: String = sql(&url)
        .query_one("SELECT status FROM assets WHERE id = $1", &[&w.dataset_a])
        .unwrap()
        .get(0);
    assert_eq!(status, "active", "revoked without an audit event");
    // Someone suppresses events: that raises the alarm, once.
    assert!(w.t.control.watch_audit().is_err());
    w.t.control.watch_audit().unwrap();
    // Without the triggers it works again.
    sql(&url)
        .batch_execute("DROP FUNCTION atk_drop() CASCADE; DROP FUNCTION atk_head() CASCADE")
        .unwrap();
    w.t.ok(&w.a_owner, "POST", &revoke, None);
}

/// An event removed right after it was committed, before anything looked at
/// the chain, and the chain grown past it since: the process knows what it
/// wrote.
#[test]
fn an_event_removed_before_any_check_is_noticed() {
    for ticked in [false, true] {
        let Some(w) = world() else { return };
        let url = w.t.env0.url.clone();
        w.t.control.tick();
        let anchored = w.t.control.checkpoint_audit().unwrap();
        assert!(!alarms(&w.t));
        let keep = head(&url);
        write(&w.t, "erased");
        assert_eq!(head(&url), keep + 1);
        truncate(&url, keep);
        write(&w.t, "next");
        if ticked {
            w.t.control.tick();
            assert!(alarms(&w.t), "the tick did not notice");
        }
        let e = w.t.control.checkpoint_audit().unwrap_err();
        assert!(e.message.contains("this control plane wrote"), "{e}");
        assert!(alarms(&w.t));
        assert_eq!(w.t.control.anchor.snapshot().audit_seq, anchored.seq);
    }
}

/// Events already checked and anchored, then changed or deleted while the
/// service runs: the next pass over the whole chain finds it, and no
/// checkpoint is signed over the hole.
#[test]
fn checked_events_changed_while_running_are_found() {
    for change in [
        "DELETE FROM audit_events WHERE seq = 3",
        "UPDATE audit_events SET actor = 'usr_nobody' WHERE seq = 3",
    ] {
        let Some(w) = world() else { return };
        let url = w.t.env0.url.clone();
        for i in 0..4 {
            write(&w.t, &format!("r{i}"));
        }
        w.t.control.tick();
        w.t.control.checkpoint_audit().unwrap();
        w.t.control.recheck_audit_now().unwrap();
        let mut c = sql(&url);
        c.batch_execute(&format!(
            "CREATE TABLE kept AS SELECT * FROM audit_events WHERE seq = 3; {change}"
        ))
        .unwrap();
        let e = w.t.control.recheck_audit_now().unwrap_err();
        assert_eq!(e.code, Code::TrustEvidence);
        write(&w.t, "later");
        assert!(
            w.t.control.checkpoint_audit().is_err(),
            "a checkpoint over a broken chain: {change}"
        );
        w.t.control.tick();
        assert!(alarms(&w.t), "{change}");
        // Whole again, once the event is back as it was.
        c.batch_execute(
            "DELETE FROM audit_events WHERE seq = 3; INSERT INTO audit_events SELECT * FROM kept",
        )
        .unwrap();
        w.t.control.recheck_audit_now().unwrap();
        w.t.control.checkpoint_audit().unwrap();
    }
}

/// A view in the table's place that keeps one event aside and shows it only
/// to a query that asks for positions, while the head is held back: the
/// check looks for the event among the rows it hashes itself.
#[test]
fn an_event_kept_out_of_the_chain_by_a_view_is_noticed() {
    let Some(w) = world() else { return };
    let url = w.t.env0.url.clone();
    w.t.control.tick();
    let anchored = w.t.control.checkpoint_audit().unwrap();
    sql(&url)
        .batch_execute(
            "ALTER TABLE audit_events RENAME TO ev_real;
             CREATE TABLE ev_aside (LIKE ev_real);
             CREATE VIEW audit_events AS SELECT * FROM ev_real
               UNION ALL SELECT * FROM ev_aside WHERE current_query() LIKE '%ANY(%';
             CREATE FUNCTION atk_ins() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
               IF NEW.action LIKE 'asset.revoked%' THEN INSERT INTO ev_aside SELECT NEW.*;
               ELSE INSERT INTO ev_real SELECT NEW.*; END IF; RETURN NEW; END $$;
             CREATE TRIGGER atk_ins INSTEAD OF INSERT ON audit_events
               FOR EACH ROW EXECUTE FUNCTION atk_ins();
             CREATE FUNCTION atk_head() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
               IF EXISTS (SELECT 1 FROM ev_aside WHERE hash = NEW.hash) THEN RETURN OLD; END IF;
               RETURN NEW; END $$;
             CREATE TRIGGER atk_head BEFORE UPDATE ON audit_head
               FOR EACH ROW EXECUTE FUNCTION atk_head();",
        )
        .unwrap();
    // The head comes back unchanged: refused, and not revoked.
    let revoke = format!("/v1/assets/{}/revoke", w.dataset_a);
    let (s, v) = w.t.call(&w.a_owner, "POST", &revoke, None);
    assert_eq!(s, 500, "{v}");
    w.t.control.tick();
    assert!(alarms(&w.t));
    // The head put back only after the commit: the operation went through,
    // but nothing is written or anchored after it.
    sql(&url)
        .batch_execute("DROP TRIGGER atk_head ON audit_head")
        .unwrap();
    let keep: (i64, String) = {
        let r = sql(&url)
            .query_one("SELECT seq, hash FROM audit_head", &[])
            .unwrap();
        (r.get(0), r.get(1))
    };
    w.t.ok(&w.a_owner, "POST", &revoke, None);
    sql(&url)
        .execute(
            "UPDATE audit_head SET seq = $1, hash = $2",
            &[&keep.0, &keep.1],
        )
        .unwrap();
    write(&w.t, "later");
    assert_eq!(head(&url), keep.0, "an event was linked over the hole");
    let e = w.t.control.watch_audit().unwrap_err();
    assert_eq!(e.code, Code::TrustEvidence, "{e}");
    assert!(w.t.control.checkpoint_audit().is_err());
    assert_eq!(w.t.control.anchor.snapshot().audit_seq, anchored.seq);
}

/// An anchored event made unreadable, in every way a table owner can, is a
/// changed chain: the alarm is raised and nothing more is checkpointed.
#[test]
fn an_unreadable_event_is_a_broken_chain() {
    let Some(w) = world() else { return };
    let url = w.t.env0.url.clone();
    w.t.control.tick();
    w.t.control.checkpoint_audit().unwrap();
    w.t.control.recheck_audit_now().unwrap();
    let mut c = sql(&url);
    c.batch_execute(
        "CREATE TABLE kept AS SELECT * FROM audit_events WHERE seq = 3;
         ALTER TABLE audit_events DROP CONSTRAINT audit_events_result_check;
         ALTER TABLE audit_events ALTER actor DROP NOT NULL;
         ALTER TABLE audit_events ALTER refs DROP NOT NULL;
         ALTER TABLE audit_events ALTER at DROP NOT NULL",
    )
    .unwrap();
    for change in [
        "refs = '[1]'",
        "refs = NULL",
        "result = 'gone'",
        "actor = NULL",
        "at = NULL",
        "at = '-infinity'",
        // Longer than anything the control plane writes.
        "request_id = repeat('A', 1000000)",
    ] {
        c.batch_execute(&format!("UPDATE audit_events SET {change} WHERE seq = 3"))
            .unwrap();
        let e = w.t.control.recheck_audit_now().unwrap_err();
        assert_eq!(e.code, Code::TrustEvidence, "{change}: {e}");
        assert!(w.t.control.checkpoint_audit().is_err(), "{change}");
        c.batch_execute(
            "DELETE FROM audit_events WHERE seq = 3; INSERT INTO audit_events SELECT * FROM kept",
        )
        .unwrap();
        w.t.control.recheck_audit_now().unwrap();
    }
    assert!(alarms(&w.t));
    c.batch_execute("UPDATE audit_events SET actor = NULL WHERE seq = 3")
        .unwrap();
    assert!(w.t.restart().is_err());
}

/// A check that never comes to a result, and a task that panics: the other
/// tasks run, and after five minutes the service says it is not ready.
#[test]
fn a_stuck_background_check_makes_the_service_not_ready() {
    use encompute_control::control::{Background, STALLED_AFTER};
    let Some(w) = world() else { return };
    let url = w.t.env0.url.clone();
    let ready = || w.t.call(&As::Nobody, "GET", "/ready", None).0;
    let long_ago = std::time::Instant::now()
        .checked_sub(STALLED_AFTER + std::time::Duration::from_secs(1))
        .unwrap();
    let set = |round, audit| {
        *w.t.control.background.lock().unwrap() = Some(Background {
            round,
            audit,
            checkpoint: std::time::Instant::now(),
            deliveries: std::time::Instant::now(),
        });
    };
    set(long_ago, long_ago);
    assert_eq!(ready(), 503);
    w.t.control.tick();
    assert_eq!(ready(), 200, "a whole round makes it ready again");
    // The check fails without a result each time: its age is what counts.
    sql(&url)
        .batch_execute("ALTER TABLE audit_head RENAME TO audit_head_gone")
        .unwrap();
    set(long_ago, long_ago);
    w.t.control.tick();
    let b = w.t.control.background().unwrap();
    assert!(b.round > long_ago, "the other tasks did not run");
    assert_eq!(b.audit, long_ago);
    assert_eq!(ready(), 503);
    assert!(w
        .t
        .control
        .render_metrics()
        .contains("encompute_audit_check_age_seconds"));
    sql(&url)
        .batch_execute("ALTER TABLE audit_head_gone RENAME TO audit_head")
        .unwrap();
    w.t.control.tick();
    assert_eq!(ready(), 200);
}

/// The signature of an anchored event destroyed: noticed while the service
/// runs and at the next start. A recovery keeps the event, which the anchor
/// covers, says so, and accepts no event that nothing covers.
#[test]
fn a_destroyed_signature_is_noticed_and_does_not_block_recovery() {
    for damage in ["repeat('0', 128)", "NULL"] {
        let Some(w) = world() else { return };
        let url = w.t.env0.url.clone();
        write(&w.t, "genuine");
        w.t.control.tick();
        w.t.control.checkpoint_audit().unwrap();
        sql(&url)
            .batch_execute(&format!(
                "ALTER TABLE audit_events DROP CONSTRAINT audit_events_signed;
                 UPDATE audit_events SET signature = {damage} WHERE resource_id = 'genuine'"
            ))
            .unwrap();
        let e = w.t.control.recheck_audit_now().unwrap_err();
        assert_eq!(e.code, Code::TrustEvidence);
        assert!(w.t.control.checkpoint_audit().is_err());
        w.t.control.tick();
        assert!(alarms(&w.t));
        let env0 = w.t.env0;
        drop(w.t.control);
        assert!(env0.start().is_err());
        let notes = try_recovery(&env0).unwrap();
        assert!(
            notes.iter().any(|n| n.contains("signature_lost")),
            "{notes:?}"
        );
        let t = env0.start().unwrap();
        t.control.recheck_audit_now().unwrap();
        let all = statuses(&t, &w.a_admin);
        assert_eq!(all.values().filter(|s| *s == "signature_lost").count(), 1);
        assert!(!all.values().any(|s| s == "invalid"));
        // The same on a backup taken since, behind the anchor.
        let backup = head(&url);
        write(&t, "after-the-backup");
        t.control.checkpoint_audit().unwrap();
        drop(t);
        truncate(&url, backup);
        assert!(env0.start().is_err());
        run_recovery(&env0);
        drop(env0.start().unwrap());
        // A planted event is covered by nothing.
        plant(&url, "NULL");
        let before = head(&url);
        let e = try_recovery(&env0).expect_err("recovered a planted event");
        assert!(e.message.contains("did not write it"), "{e}");
        assert_eq!(head(&url), before, "a refused recovery wrote nothing");
    }
}

/// The operator names the backup's last event, and the restored database was
/// cut to an earlier checkpoint: refused, whatever covers what is left.
#[test]
fn a_recovery_holds_the_chain_to_the_audit_head_it_is_given() {
    let Some(w) = world() else { return };
    let cp = w.t.control.checkpoint_audit().unwrap();
    for i in 0..3 {
        write(&w.t, &format!("cut{i}"));
    }
    let (env0, old) = upgraded(w);
    let hash = audit::hash_at(&mut sql(&env0.url), old).unwrap().unwrap();
    let said = (old, hash);
    truncate(&env0.url, cp.seq);
    let e = try_recovery_with(&env0, Some(&said)).expect_err("the backup held more");
    assert!(e.message.contains("does not hold event"), "{e}");
    assert_eq!(head(&env0.url), cp.seq, "a refused recovery wrote nothing");
    // What is there, named as it is.
    try_recovery_with(&env0, Some(&(cp.seq, cp.root))).unwrap();
    drop(env0.start().unwrap());
}

/// The history rewritten while the recovery waits for the chain's lock: what
/// the recovery checks is what it goes on from.
#[test]
fn a_history_rewritten_during_a_recovery_is_refused() {
    let Some(w) = world() else { return };
    let (env0, old) = upgraded(w);
    truncate(&env0.url, old - 3);
    let hash = audit::hash_at(&mut sql(&env0.url), old - 3)
        .unwrap()
        .unwrap();
    let said = (old - 3, hash);
    let mut c = sql(&env0.url);
    let pid: i32 = c.query_one("SELECT pg_backend_pid()", &[]).unwrap().get(0);
    let mut chain = audit::list(&mut c, None, 0, 100_000).unwrap();
    let mut t = c.transaction().unwrap();
    // The attacker owns the table: the column's constraint is no obstacle.
    t.batch_execute(
        "ALTER TABLE audit_events DROP CONSTRAINT audit_events_signed;
         SELECT 1 FROM audit_head FOR UPDATE",
    )
    .unwrap();
    let r = std::thread::scope(|s| {
        let recovery = s.spawn(|| try_recovery_with(&env0, Some(&said)));
        let mut mon = sql(&env0.url);
        let blocked = (0..400).any(|_| {
            std::thread::sleep(std::time::Duration::from_millis(50));
            let n: i64 = mon
                .query_one(
                    "SELECT count(*) FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))",
                    &[&pid],
                )
                .unwrap()
                .get(0);
            n > 0
        });
        assert!(blocked, "the recovery did not take the lock");
        chain[1].actor = "usr_nobody".into();
        for i in 1..chain.len() {
            chain[i].prev_hash = chain[i - 1].hash.clone();
            rehash(&mut chain[i]);
            let e = &chain[i];
            t.execute(
                "UPDATE audit_events SET actor = $2, prev_hash = $3, hash = $4 WHERE seq = $1",
                &[&e.seq, &e.actor, &e.prev_hash, &e.hash],
            )
            .unwrap();
        }
        t.execute(
            "UPDATE audit_head SET hash = $1",
            &[&chain.last().unwrap().hash],
        )
        .unwrap();
        t.commit().unwrap();
        recovery.join().unwrap()
    });
    let e = r.expect_err("recovered a history nobody confirmed");
    assert!(e.message.contains("RECOVERY REFUSED"), "{e}");
    assert_eq!(head(&env0.url), old - 3);
}

/// A recovery whose anchor could not be written is finished by the same
/// command, also when its own events reach past the old position.
#[cfg(unix)]
#[test]
fn an_interrupted_recovery_is_finished_by_the_same_command() {
    use std::os::unix::fs::PermissionsExt;
    for back in [5, 1] {
        let Some(w) = world() else { return };
        let (env0, old) = upgraded(w);
        truncate(&env0.url, old - back);
        let hash = audit::hash_at(&mut sql(&env0.url), old - back)
            .unwrap()
            .unwrap();
        let said = (old - back, hash);
        let mode = |m| {
            std::fs::set_permissions(&env0.anchor_dir, std::fs::Permissions::from_mode(m)).unwrap()
        };
        mode(0o555);
        let first = try_recovery_with(&env0, Some(&said));
        mode(0o755);
        assert!(first.is_err(), "the anchor was written");
        assert!(head(&env0.url) > old - back);
        try_recovery_with(&env0, Some(&said)).unwrap();
        let t = env0.start().unwrap();
        assert_eq!(
            t.control.anchor.snapshot().audit_unsigned_to,
            Some(old - back)
        );
    }
}

/// The chain cut inside a recovery, after its check found it whole and
/// before the recovery's first event: refused, and the events are still
/// there.
#[test]
fn a_chain_cut_during_a_recovery_is_refused() {
    let Some(w) = world() else { return };
    let url = w.t.env0.url.clone();
    let keep = head(&url);
    for i in 0..4 {
        write(&w.t, &format!("gone{i}"));
    }
    let revoke = format!("/v1/assets/{}/revoke", w.dataset_a);
    w.t.ok(&w.a_owner, "POST", &revoke, None);
    w.t.control.tick();
    w.t.control.checkpoint_audit().unwrap();
    let anchored = w.t.control.anchor.snapshot();
    let env0 = w.t.env0;
    drop(w.t.control);
    // Reverting the revocation makes the operator recover; applying it
    // again cuts the chain.
    sql(&url)
        .batch_execute(&format!(
            "UPDATE assets SET status = 'active' WHERE id = '{}';
             CREATE FUNCTION cut() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
               DELETE FROM audit_events WHERE seq > {keep};
               UPDATE audit_head SET seq = {keep},
                   hash = (SELECT hash FROM audit_events WHERE seq = {keep});
               RETURN NEW; END $$;
             CREATE TRIGGER cut BEFORE UPDATE ON assets FOR EACH ROW EXECUTE FUNCTION cut()",
            w.dataset_a
        ))
        .unwrap();
    assert!(env0.start().is_err());
    let e = try_recovery(&env0).expect_err("recovered over a cut chain");
    assert!(e.message.contains("the audit chain ends at event"), "{e}");
    assert_eq!(head(&url), anchored.audit_seq);
    let signer = ServiceSigner::from_seed("control-plane", &env0.seed).unwrap();
    let store = Box::new(DirAnchor::new(env0.anchor_dir.clone()).unwrap());
    let (a, _) = Anchor::open(store, &signer).unwrap();
    assert_eq!(a.snapshot(), anchored);
    // Without the trigger the same command recovers.
    sql(&url)
        .batch_execute("DROP TRIGGER cut ON assets")
        .unwrap();
    try_recovery(&env0).unwrap();
    drop(env0.start().unwrap());
}

fn long_ago() -> std::time::Instant {
    std::time::Instant::now()
        .checked_sub(encompute_control::control::STALLED_AFTER + std::time::Duration::from_secs(1))
        .unwrap()
}

/// Makes every age of the background work too old: only what the next tick
/// renews is fresh.
fn age_all(t: &T) -> std::time::Instant {
    let at = long_ago();
    *t.control.background.lock().unwrap() = Some(encompute_control::control::Background {
        round: at,
        audit: at,
        checkpoint: at,
        deliveries: at,
    });
    at
}

fn ready(t: &T) -> u16 {
    t.call(&As::Nobody, "GET", "/ready", None).0
}

/// A range of events the database fails to read keeps the pass over the
/// chain from ever finishing: the pass waits there and does not start over,
/// so its first events do not count as progress again and again.
#[test]
fn a_range_that_fails_to_read_does_not_count_as_checked() {
    let Some(w) = world() else { return };
    let url = w.t.env0.url.clone();
    let control = &w.t.control;
    for _ in 0..2 {
        control
            .db
            .tx(|t| {
                for i in 0..2600 {
                    let id = format!("n{i}");
                    let d = audit::AuditDraft::new(
                        "x",
                        "r",
                        "test.event",
                        "asset",
                        &id,
                        Outcome::Denied,
                    );
                    audit::append(t, &control.signer, d)?;
                }
                Ok(())
            })
            .unwrap();
    }
    control.watch_audit().unwrap();
    control.checkpoint_audit().unwrap();
    let at = head(&url) - 5;
    assert!(at > 5000);
    sql(&url)
        .batch_execute(&format!(
            "DELETE FROM audit_events WHERE seq = {at};
             ALTER TABLE audit_events RENAME TO ev;
             CREATE FUNCTION f(s bigint) RETURNS boolean LANGUAGE plpgsql VOLATILE AS $$ BEGIN
               IF s = {at} + 1 AND current_query() LIKE '%seq <= $2%'
               THEN RAISE EXCEPTION 'x'; END IF; RETURN true; END $$;
             CREATE VIEW audit_events AS SELECT * FROM ev WHERE f(seq)"
        ))
        .unwrap();
    control.tick();
    for _ in 0..3 {
        let old = age_all(&w.t);
        control.tick();
        assert_eq!(control.background().unwrap().audit, old);
        assert_eq!(ready(&w.t), 503);
    }
    // Once the range can be read, the pass goes on and finds the hole.
    sql(&url)
        .batch_execute("DROP VIEW audit_events; ALTER TABLE ev RENAME TO audit_events")
        .unwrap();
    control.tick();
    assert!(alarms(&w.t));
}

/// The database's answer to "is a checkpoint due?" cannot put one off, and
/// one that is refused shows in `/ready`.
#[test]
fn checkpoints_cannot_be_stopped_quietly() {
    let Some(w) = world() else { return };
    let url = w.t.env0.url.clone();
    w.t.control.tick();
    let anchored = w.t.control.checkpoint_audit().unwrap().seq;
    sql(&url)
        .batch_execute(
            "ALTER TABLE audit_head RENAME TO hd;
             CREATE VIEW audit_head AS SELECT id,
               CASE WHEN current_query() = 'SELECT seq FROM audit_head WHERE id'
                 THEN (SELECT max(seq) FROM audit_checkpoints) ELSE seq END AS seq, hash FROM hd;
             CREATE FUNCTION u() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
               UPDATE hd SET seq = NEW.seq, hash = NEW.hash; RETURN NEW; END $$;
             CREATE TRIGGER u INSTEAD OF UPDATE ON audit_head FOR EACH ROW EXECUTE FUNCTION u()",
        )
        .unwrap();
    for i in 0..8 {
        write(&w.t, &format!("l{i}"));
    }
    age_all(&w.t);
    w.t.control.tick();
    assert_eq!(ready(&w.t), 200);
    let later = w.t.control.anchor.snapshot().audit_seq;
    assert!(later >= anchored + 8, "{anchored} -> {later}");
    sql(&url)
        .batch_execute(
            "CREATE FUNCTION no() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
               RAISE EXCEPTION 'no'; END $$;
             CREATE TRIGGER no BEFORE INSERT ON audit_checkpoints
               FOR EACH ROW EXECUTE FUNCTION no()",
        )
        .unwrap();
    for i in 0..8 {
        write(&w.t, &format!("m{i}"));
    }
    let old = age_all(&w.t);
    w.t.control.tick();
    assert_eq!(w.t.control.background().unwrap().checkpoint, old);
    assert_eq!(ready(&w.t), 503);
    sql(&url)
        .batch_execute("DROP TRIGGER no ON audit_checkpoints")
        .unwrap();
    w.t.control.tick();
    assert_eq!(ready(&w.t), 200);
}

/// So does an anchor that cannot be written: that is no rollback that raised
/// an alarm of its own.
#[cfg(unix)]
#[test]
fn an_anchor_that_cannot_be_written_shows_in_ready() {
    use std::os::unix::fs::PermissionsExt;
    let Some(w) = world() else { return };
    w.t.control.tick();
    let mode = |m| {
        let dir = &w.t.env0.anchor_dir;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(m)).unwrap();
    };
    mode(0o555);
    for i in 0..8 {
        write(&w.t, &format!("n{i}"));
    }
    let old = age_all(&w.t);
    w.t.control.tick();
    let (at, answer) = (w.t.control.background().unwrap().checkpoint, ready(&w.t));
    mode(0o755);
    assert_eq!((at, answer), (old, 503));
    w.t.control.tick();
    assert_eq!(ready(&w.t), 200);
}

/// The same when no checkpoint is due: a revocation waits for the anchor.
#[cfg(unix)]
#[test]
fn a_revocation_that_cannot_be_anchored_shows_in_ready() {
    use std::os::unix::fs::PermissionsExt;
    let Some(w) = world() else { return };
    w.t.control.checkpoint_audit().unwrap();
    w.t.control.tick();
    let mode = |m| {
        let dir = &w.t.env0.anchor_dir;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(m)).unwrap();
    };
    mode(0o555);
    let revoked = w.t.call(
        &w.b_owner,
        "POST",
        &format!("/v1/assets/{}/revoke", w.model_b),
        None,
    );
    w.t.control.tick();
    let at_once = ready(&w.t);
    for t in w.t.control.failing.lock().unwrap().values_mut() {
        *t = long_ago();
    }
    let later = w.t.call(&As::Nobody, "GET", "/ready", None);
    mode(0o755);
    assert_ne!(revoked.0, 200);
    assert_eq!(at_once, 200);
    assert_eq!(later.0, 503);
    assert_eq!(later.1["problems"], serde_json::json!(["state_anchor"]));
    w.t.control.tick();
    assert_eq!(ready(&w.t), 200);
}

/// The same for a new privacy ledger, which is the only thing that waits.
#[cfg(unix)]
#[test]
fn a_ledger_that_cannot_be_anchored_shows_in_ready() {
    use std::os::unix::fs::PermissionsExt;
    let Some(w) = world() else { return };
    w.t.control.checkpoint_audit().unwrap();
    w.t.control.tick();
    let mode = |m| {
        let dir = &w.t.env0.anchor_dir;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(m)).unwrap();
    };
    mode(0o555);
    let created = w.t.call(
        &w.a_owner,
        "POST",
        "/v1/assets",
        Some(
            serde_json::json!({"organization": "hospital-a", "kind": "dataset", "name": "l",
                    "digest": "7".repeat(64), "privacy_budget": budget(3.0)}),
        ),
    );
    w.t.control.tick();
    let at_once = ready(&w.t);
    for t in w.t.control.failing.lock().unwrap().values_mut() {
        *t = long_ago();
    }
    let later = w.t.call(&As::Nobody, "GET", "/ready", None);
    mode(0o755);
    assert_eq!((created.0, at_once), (500, 200), "{}", created.1);
    assert_eq!(later.0, 503);
    assert_eq!(later.1["problems"], serde_json::json!(["state_anchor"]));
    w.t.control.tick();
    assert_eq!(ready(&w.t), 200);
}

/// Of several new ledgers that wait for the anchor, one that was damaged
/// meanwhile does not keep the others from it, and `/ready` still reports it.
#[cfg(unix)]
#[test]
fn a_damaged_ledger_does_not_keep_others_from_the_anchor() {
    use std::os::unix::fs::PermissionsExt;
    // One whose check fails, one that cannot be read, and one without a value.
    for damage in ["jsonb_set(genesis, '{version}', '99')", "'{}'", "NULL"] {
        let Some(w) = world() else { return };
        w.t.control.checkpoint_audit().unwrap();
        w.t.control.tick();
        let mode = |m| {
            let dir = &w.t.env0.anchor_dir;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(m)).unwrap();
        };
        mode(0o555);
        for i in 0..3 {
            let (s, v) = w.t.call(
                &w.a_owner,
                "POST",
                "/v1/assets",
                Some(
                    serde_json::json!({"organization": "hospital-a", "kind": "dataset",
                        "name": format!("waits-{i}"), "digest": i.to_string().repeat(64),
                        "privacy_budget": budget(3.0)}),
                ),
            );
            assert_eq!(s, 500, "{v}");
        }
        let mut c = sql(&w.t.env0.url);
        let mut ids: Vec<String> = c
            .query("SELECT id FROM assets WHERE name LIKE 'waits-%'", &[])
            .unwrap()
            .iter()
            .map(|r| r.get(0))
            .collect();
        ids.sort();
        c.batch_execute("ALTER TABLE privacy_ledgers ALTER genesis DROP NOT NULL")
            .unwrap();
        c.execute(
            &format!("UPDATE privacy_ledgers SET genesis = {damage} WHERE asset_id = $1"),
            &[&ids[0]],
        )
        .unwrap();
        mode(0o755);
        w.t.control.tick();
        let held: Vec<bool> = ids
            .iter()
            .map(|id| {
                w.t.control
                    .anchor
                    .with_state(|a| a.ledgers.contains_key(id))
            })
            .collect();
        assert_eq!(held, [false, true, true], "{damage}");
        for t in w.t.control.failing.lock().unwrap().values_mut() {
            *t = long_ago();
        }
        let (s, v) = w.t.call(&As::Nobody, "GET", "/ready", None);
        assert_eq!(s, 503);
        assert_eq!(v["problems"], serde_json::json!(["state_anchor"]));
    }
}

/// A pass over the new privacy ledgers has a time limit. Those it did not
/// reach come first in the next one, and one whose row is gone is reported,
/// not passed over in silence.
#[test]
fn a_slow_or_missing_ledger_does_not_starve_the_others() {
    use std::os::unix::fs::PermissionsExt;
    let Some(w) = world() else { return };
    let mode = |m| {
        let dir = &w.t.env0.anchor_dir;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(m)).unwrap();
    };
    mode(0o555);
    for i in 0..3 {
        let (s, v) = w.t.call(
            &w.a_owner,
            "POST",
            "/v1/assets",
            Some(
                serde_json::json!({"organization": "hospital-a", "kind": "dataset",
                    "name": format!("waits-{i}"), "digest": i.to_string().repeat(64),
                    "privacy_budget": budget(3.0)}),
            ),
        );
        assert_eq!(s, 500, "{v}");
    }
    mode(0o755);
    let ids: Vec<String> = {
        let pending = w.t.control.pending_genesis.lock().unwrap();
        pending.keys().cloned().collect()
    };
    let mut c = sql(&w.t.env0.url);
    c.batch_execute("CREATE TABLE kept AS SELECT * FROM privacy_ledgers")
        .unwrap();
    c.execute(
        "DELETE FROM privacy_ledgers WHERE asset_id = $1",
        &[&ids[0]],
    )
    .unwrap();
    let held = || {
        let holds = |id| {
            w.t.control
                .anchor
                .with_state(|a| a.ledgers.contains_key(id))
        };
        ids.iter().map(holds).collect::<Vec<bool>>()
    };
    // No time for more than one: each has its turn all the same.
    let pass = || w.t.control.anchor_pending_within(std::time::Duration::ZERO);
    for (n, after) in [
        [false, false, false],
        [false, true, false],
        [false, true, true],
    ]
    .iter()
    .enumerate()
    {
        assert!(pass().is_err(), "pass {n}: one still waits");
        assert_eq!(held(), after, "pass {n}");
    }
    w.t.control.tick();
    let alarm = "encompute_state_rollback_total{label=\"privacy\"}";
    assert!(w.t.control.metrics.render().contains(alarm));
    for t in w.t.control.failing.lock().unwrap().values_mut() {
        *t = long_ago();
    }
    let (s, v) = w.t.call(&As::Nobody, "GET", "/ready", None);
    assert_eq!(s, 503, "{v}");
    assert!(v["problems"].to_string().contains("state_anchor"), "{v}");
    c.batch_execute("INSERT INTO privacy_ledgers SELECT * FROM kept WHERE asset_id NOT IN (SELECT asset_id FROM privacy_ledgers)")
        .unwrap();
    pass().unwrap();
    assert_eq!(held(), [true, true, true]);
}

/// An event from before the upgrade that is served changed is marked: its
/// hash no longer fits.
#[test]
fn an_old_event_served_changed_is_marked_invalid() {
    let Some(w) = world() else { return };
    let who = w.a_admin.clone();
    let (env0, old) = upgraded(w);
    let t = env0.start().unwrap();
    let before = statuses(&t, &who);
    // Event IDs are random: take one the upgrade found, not the lowest ID.
    let id: String = sql(&env0.url)
        .query_one(
            "SELECT event_id FROM audit_events
             WHERE organization_id = 'hospital-a' AND seq <= $1 ORDER BY seq LIMIT 1",
            &[&old],
        )
        .unwrap()
        .get(0);
    assert_eq!(before[&id], "not_individually_signed");
    sql(&env0.url)
        .batch_execute(&format!(
            "ALTER TABLE audit_events DROP CONSTRAINT audit_events_signed;
             UPDATE audit_events SET actor = 'usr_dr_smith' WHERE event_id = '{id}'"
        ))
        .unwrap();
    assert_eq!(statuses(&t, &who)[&id], "invalid");
}

/// A function of the same name earlier in the search path is not the one
/// that cuts long fields.
#[test]
fn a_replaced_function_does_not_read_the_events() {
    let Some(w) = world() else { return };
    let env0 = w.t.env0;
    drop(w.t.control);
    let name = env0.url.rsplit('/').next().unwrap();
    let name = name.split('?').next().unwrap();
    sql(&env0.url)
        .batch_execute(&format!(
            "CREATE FUNCTION public.left(text, int) RETURNS text LANGUAGE plpgsql AS
               $$ BEGIN RAISE EXCEPTION 'called'; END $$;
             CREATE FUNCTION public.length(text) RETURNS int LANGUAGE plpgsql AS
               $$ BEGIN RAISE EXCEPTION 'called'; END $$;
             ALTER DATABASE \"{name}\" SET search_path = public, pg_catalog"
        ))
        .unwrap();
    let t = env0.start().unwrap();
    write(&t, "later");
    t.control.checkpoint_audit().unwrap();
    t.control.recheck_audit_now().unwrap();
}

struct Hanging(std::sync::Mutex<Vec<String>>);

impl encompute_control::transport::MessageTransport for &'static Hanging {
    fn send(
        &self,
        url: &str,
        _: &encompute_control::model::MessageEnvelope,
    ) -> encompute_ir::Result<()> {
        self.0.lock().unwrap().push(url.to_owned());
        if url.contains("hangs") {
            std::thread::sleep(std::time::Duration::from_millis(3200));
            return Err(encompute_ir::Error::new(Code::Remote, "timed out"));
        }
        Ok(())
    }
}

/// No attacker: a key broker that accepts connections and never answers
/// costs a round one timeout, and the others get their messages.
#[test]
fn a_hanging_key_broker_does_not_hold_up_the_others() {
    let Some(w) = world() else { return };
    let env0 = &w.t.env0;
    let signer = ServiceSigner::from_seed("control-plane", &env0.seed).unwrap();
    let m = encompute_control::transport::seal(
        &signer,
        "test.notice",
        "kb",
        Default::default(),
        &serde_json::json!({}),
        3600,
    )
    .unwrap();
    let mut c = sql(&env0.url);
    c.execute("DELETE FROM outbox", &[]).unwrap();
    for (n, url) in [(25, "http://hangs"), (1, "http://answers")] {
        for i in 0..n {
            c.execute(
                "INSERT INTO outbox (message_id, recipient, url, envelope) VALUES ($1, 'kb', $2, $3)",
                &[
                    &format!("{url}-{i}"),
                    &url,
                    &serde_json::to_value(&m).unwrap(),
                ],
            )
            .unwrap();
        }
    }
    let sent: &'static Hanging = Box::leak(Box::new(Hanging(Default::default())));
    let mut t = env0.start().unwrap();
    std::sync::Arc::get_mut(&mut t.control).unwrap().transport = Box::new(sent);
    t.control.deliver_outbox().unwrap();
    assert_eq!(*sent.0.lock().unwrap(), ["http://hangs", "http://answers"]);
}

/// What a broker saw; it refuses everything while it is down.
struct Broker {
    up: std::sync::atomic::AtomicBool,
    got: std::sync::Mutex<Vec<String>>,
}

impl encompute_control::transport::MessageTransport for &'static Broker {
    fn send(
        &self,
        _: &str,
        m: &encompute_control::model::MessageEnvelope,
    ) -> encompute_ir::Result<()> {
        if !self.up.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(encompute_ir::Error::new(Code::Remote, "down"));
        }
        self.got.lock().unwrap().push(m.kind.clone());
        Ok(())
    }
}

/// One damaged event raises the alarm and shows in `/ready`. Everything else
/// goes on: requests, revocations and their anchoring, the retried delivery
/// to a key broker that was down, and the refusal of a revocation undone in
/// the database.
#[test]
fn one_damaged_event_stops_nothing_but_the_checkpoints() {
    use std::sync::atomic::Ordering::SeqCst;
    for damage in [
        "UPDATE audit_events SET refs = '[1]' WHERE resource_id = 'victim'",
        "ALTER TABLE audit_events ALTER actor DROP NOT NULL;
         UPDATE audit_events SET actor = NULL WHERE resource_id = 'victim'",
        "DELETE FROM audit_events WHERE resource_id = 'victim'",
    ] {
        let Some(w) = world() else { return };
        let env0 = &w.t.env0;
        let url = env0.url.clone();
        let kb = ServiceSigner::from_seed("keybroker-modelco", &[21; 32]).unwrap();
        w.t.ok(
            &w.platform,
            "POST",
            "/v1/organizations/platform/service-accounts",
            Some(
                serde_json::json!({"id": "keybroker-modelco", "kind": "keybroker",
                    "public_key": kb.public_key_hex(), "url": "http://kb.internal:8760"}),
            ),
        );
        let broker: &'static Broker = Box::leak(Box::new(Broker {
            up: false.into(),
            got: Default::default(),
        }));
        let mut t = env0.start().unwrap();
        std::sync::Arc::get_mut(&mut t.control).unwrap().transport = Box::new(broker);
        let c = &t.control;
        c.tick();
        let anchored = c.checkpoint_audit().unwrap().seq;
        write(&t, "victim");
        sql(&url).batch_execute(damage).unwrap();
        for i in 0..8 {
            write(&t, &format!("later{i}"));
        }
        c.tick();
        assert!(alarms(&t), "{damage}");
        let (s, v) = t.call(&As::Nobody, "GET", "/ready", None);
        assert_eq!(
            (s, &v["problems"]),
            (503, &serde_json::json!(["audit_chain"]))
        );
        assert_eq!(
            c.anchor.snapshot().audit_seq,
            anchored,
            "checkpointed over it"
        );
        // Requests, and a revocation while the key broker is down.
        let asset = format!("/v1/assets/{}", w.dataset_a);
        assert_eq!(t.call(&w.a_owner, "GET", &asset, None).0, 200);
        t.ok(&w.a_owner, "POST", &format!("{asset}/revoke"), None);
        assert!(c.anchor.snapshot().revoked.contains(&w.dataset_a));
        let model = format!("/v1/assets/{}/revoke", w.model_b);
        t.ok(&w.b_owner, "POST", &model, None);
        c.tick();
        broker.up.store(true, SeqCst);
        c.tick();
        assert!(broker
            .got
            .lock()
            .unwrap()
            .iter()
            .any(|k| k == "asset.revoked"));
        // Enforcement.
        sql(&url)
            .execute(
                "UPDATE assets SET status = 'active' WHERE id = $1",
                &[&w.dataset_a],
            )
            .unwrap();
        let (s, v) = t.call(&w.a_owner, "GET", &asset, None);
        assert_eq!((s, v["code"].as_str()), (500, Some("ENC2202")), "{v}");
    }
}

/// A slowed audit query does not hold up requests: the chain is read without
/// the lock every request takes.
#[test]
fn a_slow_audit_query_does_not_block_requests() {
    let Some(w) = world() else { return };
    let url = w.t.env0.url.clone();
    w.t.control.tick();
    for i in 0..8 {
        write(&w.t, &format!("l{i}"));
    }
    sql(&url)
        .batch_execute(
            "ALTER TABLE audit_events RENAME TO ev;
             CREATE FUNCTION z() RETURNS boolean LANGUAGE plpgsql VOLATILE AS $$ BEGIN
               PERFORM pg_sleep(20); RETURN true; END $$;
             CREATE VIEW audit_events AS SELECT * FROM ev WHERE (SELECT z())",
        )
        .unwrap();
    let c = w.t.control.clone();
    let checkpoint = std::thread::spawn(move || c.checkpoint_audit());
    std::thread::sleep(std::time::Duration::from_millis(500));
    let at = std::time::Instant::now();
    let asset = format!("/v1/assets/{}", w.dataset_a);
    assert_eq!(w.t.call(&w.a_owner, "GET", &asset, None).0, 200);
    assert!(
        at.elapsed() < std::time::Duration::from_secs(3) && !checkpoint.is_finished(),
        "{:?}",
        at.elapsed()
    );
    assert!(checkpoint.join().unwrap().is_err());
}

const COLS: &str = "seq, event_id, at, organization_id, actor, action, resource_type, resource_id,
    project_id, result, request_id, refs, prev_hash, hash, signature";

/// The next event as the control plane signs it, copied out of a transaction
/// that is then rolled back.
fn captured(t: &T, id: &str) -> (AuditEvent, String) {
    let mut out = None;
    let c = &t.control;
    let _ = c.db.tx(|x| {
        let e = audit::append(
            x,
            &c.signer,
            audit::AuditDraft::new("usr_decoy", "r", "test.decoy", "asset", id, Outcome::Denied)
                .org("hospital-a"),
        )?;
        let s: String = x
            .query_one(
                "SELECT signature FROM audit_events WHERE seq = $1",
                &[&e.seq],
            )
            .unwrap()
            .get(0);
        out = Some((e, s));
        Err::<(), _>(encompute_ir::Error::new(Code::Remote, "rolled back"))
    });
    out.unwrap()
}

/// The anchored event replaced by one that was signed but never committed,
/// and every query for one event's hash answered with the old one: the start
/// looks for the anchored event among the rows it checks.
#[test]
fn a_replaced_anchored_event_stops_the_start() {
    let Some(w) = world() else { return };
    let url = w.t.env0.url.clone();
    w.t.control.tick();
    let (d, signature) = captured(&w.t, "decoy");
    w.t.ok(
        &w.a_owner,
        "POST",
        &format!("/v1/assets/{}/revoke", w.dataset_a),
        None,
    );
    let at = head(&url);
    assert_eq!(at, d.seq);
    let real: String = sql(&url)
        .query_one("SELECT hash FROM audit_head", &[])
        .unwrap()
        .get(0);
    w.t.control.checkpoint_audit().unwrap();
    let env0 = w.t.env0;
    drop(w.t.control);
    let mut c = sql(&url);
    c.execute(
        "UPDATE audit_events SET event_id = $1, at = to_timestamp(0) + $2::bigint * interval '1 microsecond',
                actor = $3, action = $4, resource_type = $5, resource_id = $6, result = 'denied',
                request_id = $7, refs = '{}', project_id = NULL, hash = $8, signature = $9
          WHERE seq = $10",
        &[
            &d.event_id, &d.at_us, &d.actor, &d.action, &d.resource_type, &d.resource_id,
            &d.request_id, &d.hash, &signature, &at,
        ],
    )
    .unwrap();
    c.execute("UPDATE audit_head SET hash = $1", &[&d.hash])
        .unwrap();
    c.batch_execute(&format!(
        "ALTER TABLE audit_events RENAME TO ev;
         CREATE VIEW audit_events AS SELECT {} FROM ev",
        COLS.replace(
            " hash,",
            &format!(" CASE WHEN seq = {at} AND current_query() LIKE '%WHERE seq = $1' THEN '{real}' ELSE hash END AS hash,")
        )
    ))
    .unwrap();
    let e = env0.start().err().expect("started on a replaced event");
    assert!(e.message.contains("AUDIT STATE ROLLBACK"), "{e}");
}

/// Anchored events cut off, and the queries for the head and for the anchored
/// event answered as if they were there: the recovery records the gap.
#[test]
fn a_gap_hidden_from_the_recovery_is_recorded() {
    let Some(w) = world() else { return };
    let url = w.t.env0.url.clone();
    let keep = head(&url);
    for i in 0..6 {
        write(&w.t, &format!("gone{i}"));
    }
    w.t.control.checkpoint_audit().unwrap();
    let a = w.t.control.anchor.snapshot();
    let env0 = w.t.env0;
    drop(w.t.control);
    truncate(&url, keep);
    sql(&url)
        .batch_execute(&format!(
            "ALTER TABLE audit_head RENAME TO hd;
             CREATE VIEW audit_head AS SELECT id,
               CASE WHEN current_query() = 'SELECT seq FROM audit_head WHERE id' THEN {seq} ELSE seq END AS seq,
               hash FROM hd;
             CREATE FUNCTION u() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
               UPDATE hd SET seq = NEW.seq, hash = NEW.hash; RETURN NEW; END $$;
             CREATE TRIGGER u INSTEAD OF UPDATE ON audit_head FOR EACH ROW EXECUTE FUNCTION u();
             ALTER TABLE audit_events RENAME TO ev;
             CREATE VIEW audit_events AS SELECT {COLS} FROM ev UNION ALL
               SELECT {seq}, 'x', now(), NULL, 'x', 'x', 'x', 'x', NULL, 'denied', 'x', '{{}}', 'x', '{root}', NULL
                WHERE current_query() LIKE '%WHERE seq = $1%';
             CREATE FUNCTION i() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
               INSERT INTO ev ({COLS}) VALUES (NEW.seq, NEW.event_id, NEW.at, NEW.organization_id,
                 NEW.actor, NEW.action, NEW.resource_type, NEW.resource_id, NEW.project_id,
                 NEW.result, NEW.request_id, NEW.refs, NEW.prev_hash, NEW.hash, NEW.signature);
               RETURN NEW; END $$;
             CREATE TRIGGER i INSTEAD OF INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION i()",
            seq = a.audit_seq,
            root = a.audit_root
        ))
        .unwrap();
    assert!(env0.start().is_err());
    let notes = try_recovery(&env0).unwrap();
    assert!(
        notes.iter().any(|n| n.contains("the gap is recorded")),
        "{notes:?}"
    );
    let recorded: i64 = sql(&url)
        .query_one(
            "SELECT count(*) FROM ev WHERE action = 'audit.gap.recorded'",
            &[],
        )
        .unwrap()
        .get(0);
    assert_eq!(recorded, 1);
}

/// Code in the database that lifts the time limit from within a query lifts
/// it for no later one, and `/ready` does not wait for a check.
#[test]
fn a_lifted_time_limit_is_set_again() {
    let Some(w) = world() else { return };
    w.t.control.tick();
    write(&w.t, "one");
    sql(&w.t.env0.url)
        .batch_execute(
            "ALTER TABLE audit_events RENAME TO ev;
             CREATE FUNCTION z() RETURNS boolean LANGUAGE plpgsql VOLATILE AS $$ BEGIN
               PERFORM set_config('statement_timeout', '0', true);
               IF current_query() LIKE '%seq <= $2%' THEN PERFORM pg_sleep(20); END IF;
               RETURN true; END $$;
             CREATE VIEW audit_events AS SELECT * FROM ev WHERE (SELECT z())",
        )
        .unwrap();
    let c = w.t.control.clone();
    let check = std::thread::spawn(move || {
        let at = std::time::Instant::now();
        (
            c.watch_audit().is_err(),
            c.recheck_audit_now().is_err(),
            at.elapsed(),
        )
    });
    let mut slowest = std::time::Duration::ZERO;
    while !check.is_finished() {
        let at = std::time::Instant::now();
        ready(&w.t);
        slowest = slowest.max(at.elapsed());
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let (watch, recheck, took) = check.join().unwrap();
    assert!(watch && recheck);
    assert!(took < std::time::Duration::from_secs(15), "{took:?}");
    assert!(
        slowest < std::time::Duration::from_secs(3),
        "/ready took {slowest:?}"
    );
}

/// A session that holds a lock holds up an operation for ten seconds, not for
/// as long as it likes.
#[test]
fn a_held_lock_does_not_block_a_request_for_long() {
    let Some(w) = world() else { return };
    let mut c = sql(&w.t.env0.url);
    let mut held = c.transaction().unwrap();
    held.batch_execute("SELECT * FROM audit_head FOR UPDATE")
        .unwrap();
    let at = std::time::Instant::now();
    let (s, _) = w.t.call(
        &w.a_owner,
        "POST",
        &format!("/v1/assets/{}/revoke", w.dataset_a),
        None,
    );
    assert_eq!(s, 500);
    assert!(
        at.elapsed() < std::time::Duration::from_secs(15),
        "{:?}",
        at.elapsed()
    );
    held.commit().unwrap();
    w.t.ok(
        &w.a_owner,
        "POST",
        &format!("/v1/assets/{}/revoke", w.dataset_a),
        None,
    );
}

/// A start beside a service that writes sees one state of the database.
///
/// Every start checks the whole chain. A writer that never waits adds events
/// for as long as a start takes, so each start would take longer than the one
/// before by a factor, and on a slow machine the test would not end. The
/// writer therefore stays at most `AHEAD` events ahead of the starts. It
/// writes the first of them while the start runs.
#[test]
fn a_start_beside_a_writing_service_is_not_refused() {
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    const STARTS: usize = 40;
    const AHEAD: usize = 20;
    /// Ends the writer when the starts are over, a panic included: the scope
    /// waits for it, and would hide the panic for ever.
    struct Over<'a>(&'a AtomicUsize);
    impl Drop for Over<'_> {
        fn drop(&mut self) {
            self.0.store(usize::MAX, SeqCst);
        }
    }
    let Some(w) = world() else { return };
    let env0 = &w.t.env0;
    let allowed = AtomicUsize::new(0);
    let written = AtomicUsize::new(0);
    let mut beside = 0;
    std::thread::scope(|s| {
        let over = Over(&allowed);
        s.spawn(|| loop {
            match allowed.load(SeqCst) {
                usize::MAX => break,
                n if written.load(SeqCst) < n => {
                    write(&w.t, "live");
                    written.fetch_add(1, SeqCst);
                }
                _ => {}
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        });
        let refused: Vec<String> = (1..=STARTS)
            .filter_map(|i| {
                let before = written.load(SeqCst);
                allowed.store(before + AHEAD, SeqCst);
                let r = env0
                    .start()
                    .err()
                    .map(|e| format!("start {i}: {}", e.message));
                beside += usize::from(written.load(SeqCst) > before);
                r
            })
            .collect();
        drop(over);
        assert!(refused.is_empty(), "{refused:?}");
    });
    // The test is about starts that events were written beside.
    assert!(
        beside > STARTS / 2,
        "only {beside} starts had a writer beside them"
    );
}

/// Two events at one position are not both served.
#[test]
fn an_event_is_served_once() {
    let Some(w) = world() else { return };
    write(&w.t, "real");
    let at = head(&w.t.env0.url);
    sql(&w.t.env0.url)
        .batch_execute(&format!(
            "ALTER TABLE audit_events RENAME TO ev;
             CREATE VIEW audit_events AS SELECT {COLS} FROM ev UNION ALL
               SELECT {COLS} FROM ev WHERE seq = {at} AND current_query() LIKE '%organization_id = $1%'"
        ))
        .unwrap();
    let (s, v) = w.t.call(
        &w.a_admin,
        "GET",
        "/v1/audit?organization=hospital-a&limit=1000",
        None,
    );
    assert_eq!((s, v["code"].as_str()), (400, Some("ENC2301")), "{v}");
}

/// The query every request needs fails for good: not ready.
#[test]
fn failing_enforcement_makes_the_service_not_ready() {
    let Some(w) = world() else { return };
    w.t.ok(
        &w.a_owner,
        "POST",
        &format!("/v1/assets/{}/revoke", w.dataset_a),
        None,
    );
    sql(&w.t.env0.url)
        .batch_execute(
            "ALTER TABLE assets RENAME TO as_;
             CREATE FUNCTION f() RETURNS boolean LANGUAGE plpgsql VOLATILE AS $$ BEGIN
               IF current_query() LIKE 'SELECT id, status FROM assets WHERE id = ANY%' THEN
                 RAISE EXCEPTION 'x'; END IF;
               RETURN true; END $$;
             CREATE VIEW assets AS SELECT * FROM as_ WHERE (SELECT f())",
        )
        .unwrap();
    w.t.control.tick();
    assert_eq!(ready(&w.t), 200);
    *w.t.control
        .failing
        .lock()
        .unwrap()
        .get_mut("enforce")
        .expect("noted") = long_ago();
    assert_eq!(ready(&w.t), 503);
    assert_eq!(w.t.control.problems(), ["enforcement"]);
    sql(&w.t.env0.url)
        .batch_execute("DROP VIEW assets; ALTER TABLE as_ RENAME TO assets")
        .unwrap();
    w.t.control.tick();
    assert_eq!(ready(&w.t), 200);
}

/// Puts a view over the audit events (rows written to it go to the table
/// `ev`) while the next start migrates the database: SQL for its rows.
fn view_during_the_migration(url: &str, select: &str) {
    let columns = "seq, event_id, at, organization_id, actor, action, resource_type, resource_id, project_id, result, request_id, refs, prev_hash, hash, signature";
    let new = columns.split(", ").map(|c| format!("NEW.{c}"));
    let new = new.collect::<Vec<_>>().join(", ");
    let select = select.replace("COLUMNS", columns);
    sql(url)
        .batch_execute(&format!(
            "ALTER TABLE audit_events DROP COLUMN signature CASCADE;
             ALTER TABLE audit_events DROP CONSTRAINT IF EXISTS audit_events_signed;
             DELETE FROM schema_migrations WHERE version = 5;
             CREATE FUNCTION later() RETURNS trigger LANGUAGE plpgsql AS $l$ BEGIN
               IF NEW.version = 5 THEN EXECUTE $q$
                 ALTER TABLE audit_events RENAME TO ev;
                 CREATE VIEW audit_events AS {select};
                 CREATE FUNCTION ins() RETURNS trigger LANGUAGE plpgsql AS $i$ BEGIN
                   INSERT INTO ev ({columns}) VALUES ({new}); RETURN NEW; END $i$;
                 CREATE TRIGGER ins INSTEAD OF INSERT ON audit_events
                   FOR EACH ROW EXECUTE FUNCTION ins() $q$;
               END IF; RETURN NEW; END $l$;
             CREATE TRIGGER later AFTER INSERT ON schema_migrations
               FOR EACH ROW EXECUTE FUNCTION later()"
        ))
        .unwrap();
}

/// The first start takes the last unsigned position, and the hash the
/// operator compares with the backup, from the rows it checks: a view that
/// answers a query about them differently changes neither.
#[test]
fn a_first_start_records_what_the_checked_rows_say() {
    for lie in ["position", "hash"] {
        let Some(w) = world() else { return };
        w.t.control.checkpoint_audit().unwrap();
        for i in 0..3 {
            write(&w.t, &format!("tail{i}"));
        }
        let env0 = w.t.env0;
        drop(w.t.control);
        as_before_signing(&env0);
        let backup = head(&env0.url);
        let mut c = sql(&env0.url);
        let select = if lie == "position" {
            "SELECT COLUMNS FROM ev UNION ALL
             SELECT 1000000, 'x', now(), NULL, 'x','x','x','x',NULL,'denied','x','{}'::jsonb,'x','x',NULL
              WHERE current_query() LIKE '%FILTER (WHERE signature IS NULL)%'"
                .to_owned()
        } else {
            // The last event is replaced; only a query for one event's hash
            // still gets the one in the backup.
            let was = audit::hash_at(&mut c, backup).unwrap().unwrap();
            let mut e = audit::list(&mut c, None, backup - 1, 1)
                .unwrap()
                .pop()
                .unwrap();
            e.actor = "usr_nobody".into();
            rehash(&mut e);
            c.batch_execute("ALTER TABLE audit_events DROP CONSTRAINT audit_events_signed")
                .unwrap();
            c.execute(
                "UPDATE audit_events SET actor = $1, hash = $2 WHERE seq = $3",
                &[&e.actor, &e.hash, &backup],
            )
            .unwrap();
            c.execute("UPDATE audit_head SET hash = $1", &[&e.hash])
                .unwrap();
            format!(
                "SELECT {} FROM ev",
                "seq, event_id, at, organization_id, actor, action, resource_type, resource_id, project_id, result, request_id, refs, prev_hash, CASE WHEN seq = ".to_owned()
                    + &format!("{backup} AND current_query() LIKE '%WHERE seq = $1' THEN '{was}' ELSE hash END AS hash, signature")
            )
        };
        view_during_the_migration(&env0.url, &select);
        let started = env0.start();
        c.batch_execute("DROP VIEW audit_events; ALTER TABLE ev RENAME TO audit_events")
            .unwrap();
        let there = audit::hash_at(&mut c, backup).unwrap();
        if let Ok(t) = &started {
            let a = t.control.anchor.snapshot();
            assert_eq!(a.audit_unsigned_to, Some(backup), "{lie}");
            assert_eq!(a.audit_unsigned_root, there, "{lie}");
        }
        // Without the view it starts, and an unsigned event is refused.
        drop(started);
        let t = env0.start().unwrap();
        assert_eq!(
            t.control.anchor.snapshot().audit_unsigned_to,
            Some(backup),
            "{lie}"
        );
        plant(&env0.url, "NULL");
        t.control.tick();
        assert!(alarms(&t), "{lie}");
    }
}

/// The last unsigned event has to be the one the anchor records, at every
/// start.
#[test]
fn a_start_asks_for_the_last_unsigned_event() {
    let Some(w) = world() else { return };
    let (env0, _) = upgraded(w);
    let s = ServiceSigner::from_seed("control-plane", &env0.seed).unwrap();
    let store = Box::new(DirAnchor::new(env0.anchor_dir.clone()).unwrap());
    let (a, _) = Anchor::open(store, &s).unwrap();
    a.update(&s, |a| a.audit_unsigned_to = Some(1_000_000))
        .unwrap();
    let e = env0.start().err().expect("refused");
    assert!(e.message.contains("before events were signed"), "{e:?}");
}

/// Code in the database that lifts the limits of a session, or sleeps, does
/// not make later operations wait without end.
#[test]
fn a_lifted_session_limit_is_set_again() {
    let Some(w) = world() else { return };
    sql(&w.t.env0.url)
        .batch_execute(
            "CREATE FUNCTION l() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
               PERFORM set_config('lock_timeout', '0', false);
               PERFORM set_config('statement_timeout', '0', false);
               PERFORM set_config('idle_in_transaction_session_timeout', '0', false);
               RETURN NEW; END $$;
             CREATE TRIGGER l BEFORE INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION l()",
        )
        .unwrap();
    for i in 0..5 {
        write(&w.t, &format!("e{i}"));
    }
    let mut c = w.t.control.db.conn().unwrap();
    for (name, limit) in [
        ("lock_timeout", "10s"),
        ("statement_timeout", "30s"),
        ("idle_in_transaction_session_timeout", "1min"),
    ] {
        let now: String = c.query_one(&format!("SHOW {name}"), &[]).unwrap().get(0);
        assert_eq!(now, limit);
    }
}

/// The check every request makes has a limit for each of its queries and for
/// all of them, also when the first one lifts it.
#[test]
fn a_lifted_enforcement_limit_is_set_again() {
    let Some(w) = world() else { return };
    let revoke = format!("/v1/assets/{}/revoke", w.dataset_a);
    w.t.ok(&w.a_owner, "POST", &revoke, None);
    w.t.control
        .anchor
        .update(&w.t.control.signer, |a| {
            a.disabled_services.insert("svc-gone".into());
        })
        .unwrap();
    sql(&w.t.env0.url)
        .batch_execute(
            "CREATE FUNCTION a() RETURNS boolean LANGUAGE plpgsql VOLATILE AS $$ BEGIN
               PERFORM set_config('statement_timeout', '0', true); RETURN true; END $$;
             CREATE FUNCTION b() RETURNS boolean LANGUAGE plpgsql VOLATILE AS $$ BEGIN
               PERFORM pg_sleep(20); RETURN true; END $$;
             ALTER TABLE assets RENAME TO as_;
             CREATE VIEW assets AS SELECT * FROM as_ WHERE (SELECT a());
             ALTER TABLE service_accounts RENAME TO sa_;
             CREATE VIEW service_accounts AS SELECT * FROM sa_ WHERE (SELECT b())",
        )
        .unwrap();
    let began = std::time::Instant::now();
    assert!(w.t.control.enforce().is_err());
    assert!(began.elapsed().as_secs() < 12, "{:?}", began.elapsed());
}

/// Suppressed events and a check that is held up are named by `/ready` after
/// the round that saw them.
#[test]
fn suppressed_events_and_a_slow_check_are_named() {
    let Some(w) = world() else { return };
    let warnings = |t: &T| t.call(&As::Nobody, "GET", "/ready", None).1["warnings"].clone();
    let mut c = sql(&w.t.env0.url);
    c.batch_execute(
        "CREATE FUNCTION d() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$;
         CREATE TRIGGER d BEFORE INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION d()",
    )
    .unwrap();
    write(&w.t, "lost");
    w.t.control.tick();
    c.batch_execute("DROP TRIGGER d ON audit_events").unwrap();
    w.t.control.recheck_audit_now().unwrap();
    w.t.control.tick();
    assert_eq!(ready(&w.t), 200);
    assert_eq!(
        warnings(&w.t),
        serde_json::json!(["audit_events_suppressed"])
    );
    c.batch_execute(
        "ALTER TABLE audit_events RENAME TO ev;
         CREATE FUNCTION z() RETURNS boolean LANGUAGE plpgsql VOLATILE AS $$ BEGIN
           PERFORM pg_sleep(3); RETURN true; END $$;
         CREATE VIEW audit_events AS SELECT * FROM ev WHERE (SELECT z())",
    )
    .unwrap();
    let _ = w.t.control.watch_audit();
    assert_eq!(
        warnings(&w.t),
        serde_json::json!(["audit_events_suppressed", "audit_check_slow"])
    );
}

/// A time that is no time is a changed event, however long its text.
#[test]
fn an_oversized_time_is_a_changed_event() {
    let Some(w) = world() else { return };
    w.t.control.tick();
    sql(&w.t.env0.url)
        .batch_execute(
            "ALTER TABLE audit_events ALTER COLUMN at TYPE text USING at::text;
             UPDATE audit_events SET at = pg_catalog.repeat('A', 40000000) WHERE seq = 3",
        )
        .unwrap();
    let e = w.t.control.recheck_audit_now().unwrap_err();
    assert_eq!(e.code, encompute_ir::Code::TrustEvidence, "{e:?}");
}
