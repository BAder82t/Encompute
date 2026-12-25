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

/// What a release before 0.3.7 leaves: no signature on any event, and an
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
    assert!(e.message.contains("seen before"), "{e}");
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
