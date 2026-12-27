//! Persistent state: privacy spending is race-safe, idempotent, survives
//! restarts, and cannot be rolled back by restoring an older database; the
//! audit chain is tamper-evident and anchored the same way.

mod common;

use std::sync::Arc;

use common::*;
use serde_json::json;

use encompute_control::audit::{AuditDraft, Outcome};

fn spent(w: &World, d: &str) -> f64 {
    w.t.ok(&w.a_auditor, "GET", &format!("/v1/privacy/{d}"), None)["spent"]["epsilon"]
        .as_f64()
        .unwrap()
}

#[test]
fn privacy_spending_is_race_safe_and_idempotent() {
    let Some(w) = world() else { return };
    let d = w.dataset_a.clone();
    // How many releases of this cost fit the budget (epsilon 3)?
    let sigma2 = 18;
    let ev: encompute_privacy::PrivacyEvent =
        serde_json::from_value(reserve("probe", sigma2)).unwrap();
    let budget = encompute_ir::confidentiality::PrivacyBudget {
        unit: encompute_ir::confidentiality::PrivacyUnit::Patient,
        epsilon: 3.0,
        delta: 1e-6,
    };
    let fits =
        encompute_privacy::ledger::affordable(ev.rho().unwrap(), None, &budget).unwrap() as usize;
    assert!(
        fits > 1 && fits < 16,
        "choose sigma2 so the race is meaningful: {fits}"
    );
    let w = Arc::new(w);
    let results: Vec<u16> = (0..16)
        .map(|i| {
            let (w, d) = (w.clone(), d.clone());
            std::thread::spawn(move || {
                let (s, v) = w.t.call(
                    &w.a_owner,
                    "POST",
                    &format!("/v1/privacy/{d}/events"),
                    Some(reserve(&format!("race-{i}"), sigma2)),
                );
                if s == 409 {
                    assert_eq!(v["code"], "ENC2201", "{v}");
                }
                s
            })
        })
        .collect::<Vec<_>>()
        .into_iter()
        .map(|h| h.join().unwrap())
        .collect();
    assert_eq!(
        results.iter().filter(|s| **s == 200).count(),
        fits,
        "{results:?}"
    );
    assert_eq!(results.iter().filter(|s| **s == 409).count(), 16 - fits);
    let before = spent(&w, &d);
    assert!(before <= 3.0);
    // Duplicate delivery of a recorded event: not charged twice.
    let (s, v) = w.t.call(
        &w.a_owner,
        "POST",
        &format!("/v1/privacy/{d}/events"),
        Some(reserve("race-0", sigma2)),
    );
    if results[0] == 200 {
        assert_eq!(s, 200);
        assert_eq!(v["duplicate"], true);
    }
    assert_eq!(spent(&w, &d), before);
    // The same event ID with other contents is a conflict.
    let (s, _) = w.t.call(
        &w.a_owner,
        "POST",
        &format!("/v1/privacy/{d}/events"),
        Some(reserve("race-0", sigma2 + 1)),
    );
    assert!(s == 409);
    // Denials are audited, and the ledger verifies.
    let export = w.t.ok(
        &w.a_auditor,
        "GET",
        &format!("/v1/privacy/{d}/ledger"),
        None,
    );
    let view: encompute_privacy::LedgerView = serde_json::from_value(export).unwrap();
    view.verify().unwrap();
    assert_eq!(view.entries.len(), fits);
    let audit = w.t.ok(&w.a_auditor, "GET", "/v1/audit?limit=1000", None);
    assert!(audit
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["action"] == "privacy.denied"));
}

#[test]
fn restart_keeps_spending_and_restoring_an_older_backup_is_refused() {
    let Some(w) = world() else { return };
    let d = w.dataset_a.clone();
    for i in 0..3 {
        w.t.ok(
            &w.a_owner,
            "POST",
            &format!("/v1/privacy/{d}/events"),
            Some(reserve(&format!("s-{i}"), 200)),
        );
    }
    let after3 = spent(&w, &d);
    let World {
        t,
        a_owner,
        a_auditor,
        ..
    } = w;
    let url = t.env0.url.clone();
    // Restart: the spending is still there.
    let t = t.restart().unwrap();
    let view = |t: &T| t.ok(&a_auditor, "GET", &format!("/v1/privacy/{d}"), None);
    assert_eq!(view(&t)["spent"]["epsilon"].as_f64().unwrap(), after3);
    // Back up now, spend more, then restore the older backup.
    let env0 = t.env0;
    drop(t.control);
    let backup = format!("{}_backup", url.rsplit('/').next().unwrap());
    backup_database(&url, &backup);
    let t = env0.start().unwrap();
    t.ok(
        &a_owner,
        "POST",
        &format!("/v1/privacy/{d}/events"),
        Some(reserve("s-after-backup", 200)),
    );
    let spent4 = view(&t)["spent"]["epsilon"].as_f64().unwrap();
    assert!(spent4 > after3);
    let env0 = t.env0;
    drop(t.control);
    restore_database(&backup, &url);
    let e = env0
        .start()
        .err()
        .expect("an older backup started silently");
    assert!(
        e.message.contains("PRIVACY STATE ROLLBACK") || e.message.contains("AUDIT STATE ROLLBACK"),
        "{e}"
    );
    assert!(e.message.contains("STARTUP REFUSED"), "{e}");

    // Explicit recovery: the rolled-back ledger is frozen (exhausted), so
    // the forgotten spending can never be spent again.
    let notes = run_recovery(&env0);
    assert!(
        notes.iter().any(|n| n.contains(&d) && n.contains("frozen")),
        "{notes:?}"
    );
    let t = env0.start().unwrap();
    let v = view(&t);
    assert!(v["frozen"].as_str().unwrap().contains("rolled back"), "{v}");
    let (s, v) = t.call(
        &a_owner,
        "POST",
        &format!("/v1/privacy/{d}/events"),
        Some(reserve("after-recovery", 200)),
    );
    assert_eq!(s, 409, "{v}");
    assert_eq!(v["code"], "ENC2201");
    // The recovery is on the record.
    let audit = t.ok(&a_auditor, "GET", "/v1/audit?limit=1000", None);
    assert!(!audit.as_array().unwrap().is_empty());
    let mut c = t.control.db.conn().unwrap();
    let frozen: i64 = c
        .query_one(
            "SELECT count(*) FROM audit_events WHERE action = 'privacy.ledger.frozen'",
            &[],
        )
        .unwrap()
        .get(0);
    assert_eq!(frozen, 1);
}

#[test]
fn audit_chain_is_tamper_evident_and_anchored() {
    let Some(w) = world() else { return };
    let t = &w.t;
    let cp = t.ok(&w.platform, "POST", "/v1/audit/checkpoints", None);
    assert!(cp["seq"].as_i64().unwrap() > 5);
    let cp: encompute_control::audit::AuditCheckpoint = serde_json::from_value(cp).unwrap();
    cp.verify(&t.control.signer.public_key_hex()).unwrap();
    // Payload-shaped references are refused: audit carries identifiers only.
    let mut c = t.control.db.conn().unwrap();
    let e = encompute_control::audit::append(
        &mut *c,
        &t.control.signer,
        AuditDraft::new("x", "r", "test", "asset", "a1", Outcome::Succeeded)
            .r#ref("note", "patient name: Jane Doe"),
    )
    .unwrap_err();
    assert_eq!(e.code, encompute_ir::Code::BadInput);
    // Editing an event breaks the chain; startup refuses.
    c.execute(
        "UPDATE audit_events SET action = 'asset.approved' WHERE seq = 3",
        &[],
    )
    .unwrap();
    assert!(encompute_control::audit::verify_chain(&mut *c).is_err());
    drop(c);
    let env0 = w.t.env0;
    drop(w.t.control);
    let e = env0.start().err().expect("a tampered audit chain started");
    assert!(e.message.contains("modified"), "{e}");
}

#[test]
fn truncated_audit_and_tampered_or_missing_anchor_are_refused() {
    let Some(w) = world() else { return };
    w.t.ok(&w.platform, "POST", "/v1/audit/checkpoints", None);
    let env0 = w.t.env0;
    drop(w.t.control);
    // Deleting the anchored tail of the chain (and fixing the head row, as
    // an attacker with database access would) is detected.
    {
        let mut c = postgres::Client::connect(&env0.url, postgres::NoTls).unwrap();
        let head: i64 = c
            .query_one("SELECT seq FROM audit_head", &[])
            .unwrap()
            .get(0);
        c.batch_execute(&format!(
            "DELETE FROM audit_events WHERE seq > {n};
             UPDATE audit_head SET seq = {n}, hash = (SELECT hash FROM audit_events WHERE seq = {n})",
            n = head - 2
        ))
        .unwrap();
    }
    let e = env0.start().err().expect("a truncated audit trail started");
    assert!(e.message.contains("AUDIT STATE ROLLBACK"), "{e}");

    // A tampered anchor (signature) is refused.
    let Some(w) = world() else { return };
    let env0 = w.t.env0;
    drop(w.t.control);
    let p = env0.anchor_dir.join("state-anchor.json");
    let mut a: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
    a["ledgers"] = json!({});
    std::fs::write(&p, serde_json::to_vec(&a).unwrap()).unwrap();
    let e = env0.start().err().expect("a tampered anchor was accepted");
    assert!(e.message.contains("signature"), "{e}");
    // A missing anchor with a populated database is refused.
    std::fs::remove_file(&p).unwrap();
    let e = env0.start().err().expect("a missing anchor was accepted");
    assert!(e.message.contains("missing"), "{e}");
}

#[test]
fn secagg_privacy_events_arrive_once_through_messages() {
    let Some(w) = world() else { return };
    let t = &w.t;
    let d = w.dataset_a.clone();
    let sa =
        Arc::new(encompute_verification::ServiceSigner::from_seed("secagg-1", &[31; 32]).unwrap());
    t.ok(
        &w.platform,
        "POST",
        "/v1/organizations/platform/service-accounts",
        Some(json!({"id": "secagg-1", "kind": "secagg", "public_key": sa.public_key_hex()})),
    );
    let ev: encompute_privacy::PrivacyEvent =
        serde_json::from_value(reserve("round-7-release", 200)).unwrap();
    // A SecAgg service the owner did not authorize cannot spend this
    // tenant's budget (even though it is a platform service).
    let (s, v) = t.call(
        &As::Service(sa.clone()),
        "POST",
        &format!("/v1/privacy/{d}/events"),
        Some(reserve("rogue", 200)),
    );
    assert_eq!(s, 404, "{v}");
    let spender = |who: &As, svc: &str| {
        t.call(
            who,
            "POST",
            &format!("/v1/privacy/{d}/spenders"),
            Some(json!({"service": svc})),
        )
        .0
    };
    assert_eq!(
        spender(&w.b_owner, "secagg-1"),
        404,
        "another tenant cannot authorize spenders"
    );
    assert_eq!(
        spender(&w.a_owner, "evaluator-1"),
        400,
        "only SecAgg services spend"
    );
    assert_eq!(spender(&w.a_owner, "secagg-1"), 200);
    let m = encompute_verification::service::seal(
        &sa,
        "privacy.event",
        "control-plane",
        encompute_verification::service::Scope {
            round: Some("round-7".into()),
            ..Default::default()
        },
        &json!({"asset": d, "event": ev}),
        300,
    )
    .unwrap();
    let body = serde_json::to_value(&m).unwrap();
    let first = t.ok(
        &As::Service(sa.clone()),
        "POST",
        "/v1/messages",
        Some(body.clone()),
    );
    let again = t.ok(&As::Service(sa.clone()), "POST", "/v1/messages", Some(body));
    assert_eq!(first["duplicate"], false);
    assert_eq!(again["duplicate"], true);
    let v = t.ok(&w.a_auditor, "GET", &format!("/v1/privacy/{d}"), None);
    assert_eq!(v["entries"], 1);
    // The same event re-sent in a new message (a redelivery by the
    // coordinator) is recognized by its event ID: still one entry.
    let m2 = encompute_verification::service::seal(
        &sa,
        "privacy.event",
        "control-plane",
        Default::default(),
        &json!({"asset": d, "event": ev}),
        300,
    )
    .unwrap();
    let r = t.ok(
        &As::Service(sa),
        "POST",
        "/v1/messages",
        Some(serde_json::to_value(&m2).unwrap()),
    );
    assert_eq!(r["duplicate"], true);
    let v = t.ok(&w.a_auditor, "GET", &format!("/v1/privacy/{d}"), None);
    assert_eq!(v["entries"], 1);
}

/// Another service account that sends a message first under the ID of a
/// coordinator's privacy event (review finding OB-F1) does not make the
/// event a "duplicate": the ledger applies it by its event ID. And an event
/// already applied, re-sent after its asset was revoked, is still answered
/// as a duplicate (a coordinator's outbox never blocks on it).
#[test]
fn a_message_id_claimed_by_another_sender_does_not_stand_in_for_a_privacy_event() {
    let Some(w) = world() else { return };
    let t = &w.t;
    let d = w.dataset_a.clone();
    let sa =
        Arc::new(encompute_verification::ServiceSigner::from_seed("secagg-2", &[32; 32]).unwrap());
    let other =
        Arc::new(encompute_verification::ServiceSigner::from_seed("secagg-x", &[33; 32]).unwrap());
    for (id, s) in [("secagg-2", &sa), ("secagg-x", &other)] {
        t.ok(
            &w.platform,
            "POST",
            "/v1/organizations/platform/service-accounts",
            Some(json!({"id": id, "kind": "secagg", "public_key": s.public_key_hex()})),
        );
    }
    t.ok(
        &w.a_owner,
        "POST",
        &format!("/v1/privacy/{d}/spenders"),
        Some(json!({"service": "secagg-2"})),
    );
    let ev: encompute_privacy::PrivacyEvent =
        serde_json::from_value(reserve("round-9-release", 200)).unwrap();
    let seal = |s: &encompute_verification::ServiceSigner,
                id: &str,
                kind: &str,
                payload: serde_json::Value| {
        serde_json::to_value(
            encompute_verification::service::seal_with_id(
                s,
                kind,
                "control-plane",
                encompute_verification::service::Scope {
                    round: Some("round-9".into()),
                    ..Default::default()
                },
                &payload,
                300,
                Some(id.to_owned()),
            )
            .unwrap(),
        )
        .unwrap()
    };
    let commit: encompute_privacy::PrivacyEvent =
        serde_json::from_value(json!({"kind": "commit", "event_id": "round-9-release",
                                      "output_commitment": "c".repeat(64)}))
        .unwrap();
    let entries = || {
        t.ok(&w.a_auditor, "GET", &format!("/v1/privacy/{d}"), None)["entries"]
            .as_u64()
            .unwrap()
    };
    let mut sent = vec![];
    // For the reservation and then its commit: the other account claims the
    // ID first with a message any account may send; the coordinator's event
    // under that ID is applied, not answered as a duplicate.
    for (n, (id, e)) in [
        ("msg_0123456789abcdef0123456789abcdef", &ev),
        ("msg_fedcba9876543210fedcba9876543210", &commit),
    ]
    .into_iter()
    .enumerate()
    {
        let claimed = t.ok(
            &As::Service(other.clone()),
            "POST",
            "/v1/messages",
            Some(seal(
                &other,
                id,
                "secagg.round.completed",
                json!({"duration_ms": 1}),
            )),
        );
        assert_eq!(claimed["recorded"], true);
        let event = seal(&sa, id, "privacy.event", json!({"asset": d, "event": e}));
        let r = t.ok(
            &As::Service(sa.clone()),
            "POST",
            "/v1/messages",
            Some(event.clone()),
        );
        assert_eq!(r["duplicate"], false, "{r}");
        assert_eq!(entries(), n as u64 + 1);
        sent.push(event);
    }
    // Re-sent after the asset was revoked: each a duplicate, nothing added.
    t.ok(&w.a_owner, "POST", &format!("/v1/assets/{d}/revoke"), None);
    for event in sent {
        let again = t.ok(
            &As::Service(sa.clone()),
            "POST",
            "/v1/messages",
            Some(event),
        );
        assert_eq!(again["duplicate"], true, "{again}");
    }
    assert_eq!(entries(), 2);
}

#[test]
fn revocation_racing_submissions_leaves_no_usable_job() {
    let Some(w) = world() else { return };
    let plan = w.plan(&exact_own(&w.model_b));
    let w = Arc::new(w);
    let submitters: Vec<_> = (0..8)
        .map(|i| {
            let (w, plan) = (w.clone(), plan.clone());
            std::thread::spawn(move || {
                let (s, v) = w.job(&plan, &[&w.model_b], &format!("race-{i}"));
                assert!(s == 201 || s == 409, "{s} {v}");
            })
        })
        .collect();
    let revoker = {
        let w = w.clone();
        std::thread::spawn(move || {
            w.t.ok(
                &w.b_owner,
                "POST",
                &format!("/v1/assets/{}/revoke", w.model_b),
                None,
            );
        })
    };
    for h in submitters {
        h.join().unwrap();
    }
    revoker.join().unwrap();
    // Whatever the interleaving: no job that uses the revoked model can
    // still start.
    let mut c = w.t.control.db.conn().unwrap();
    let live: i64 = c
        .query_one(
            "SELECT count(*) FROM jobs WHERE source_assets ? $1 AND state NOT IN ('failed', 'cancelled')",
            &[&w.model_b],
        )
        .unwrap()
        .get(0);
    assert_eq!(live, 0);
}

#[test]
fn concurrent_policy_approvals_apply_once() {
    let Some(w) = world() else { return };
    let p = w.t.ok(
        &w.b_sec,
        "POST",
        &format!("/v1/projects/{}/policies", w.project),
        Some(json!({"retention_days": 30})),
    );
    let id = p["id"].as_str().unwrap().to_owned();
    // The author cannot approve its own policy.
    let (s, _) = w.t.call(
        &w.b_sec,
        "POST",
        &format!("/v1/policies/{id}/approve"),
        None,
    );
    assert_eq!(s, 403);
    let w = Arc::new(w);
    let results: Vec<u16> = (0..6)
        .map(|_| {
            let (w, id) = (w.clone(), id.clone());
            std::thread::spawn(move || {
                w.t.call(
                    &w.b_sec2,
                    "POST",
                    &format!("/v1/policies/{id}/approve"),
                    None,
                )
                .0
            })
        })
        .collect::<Vec<_>>()
        .into_iter()
        .map(|h| h.join().unwrap())
        .collect();
    assert_eq!(
        results.iter().filter(|s| **s == 200).count(),
        1,
        "{results:?}"
    );
    assert!(results.iter().all(|s| *s == 200 || *s == 409));
    let mut c = w.t.control.db.conn().unwrap();
    let n: i64 = c
        .query_one(
            "SELECT count(*) FROM audit_events WHERE action = 'policy.approved'",
            &[],
        )
        .unwrap()
        .get(0);
    assert_eq!(n, 1);
}

/// Runs `encompute-control recover` on `env0`'s database and anchor.
fn recover(env0: &Env0) -> Vec<String> {
    run_recovery(env0)
}

/// A revocation is anchored: restoring a database backup taken before it
/// cannot make the asset usable again. Startup is refused (REVOCATION
/// STATE ROLLBACK); recovery re-applies the revocation (jobs that had not
/// started fail again, the key broker is told again).
#[test]
fn restoring_an_older_backup_cannot_unrevoke_an_asset() {
    let Some(w) = world() else { return };
    let kb =
        encompute_verification::ServiceSigner::from_seed("keybroker-modelco", &[21; 32]).unwrap();
    w.t.ok(
        &w.platform,
        "POST",
        "/v1/organizations/platform/service-accounts",
        Some(json!({"id": "keybroker-modelco", "kind": "keybroker",
                    "public_key": kb.public_key_hex(), "url": "http://kb.internal:8760"})),
    );
    let plan = w.plan(&exact_own(&w.model_b));
    let (_, j) = w.job(&plan, &[&w.model_b], "before-backup");
    let job = j["id"].as_str().unwrap().to_owned();
    let World {
        t,
        b_owner,
        b_dev,
        model_b,
        project,
        ..
    } = w;
    let url = t.env0.url.clone();
    let env0 = t.env0;
    drop(t.control);
    let backup = format!("{}_backup", url.rsplit('/').next().unwrap());
    backup_database(&url, &backup);
    let t = env0.start().unwrap();
    let out = t.ok(
        &b_owner,
        "POST",
        &format!("/v1/assets/{model_b}/revoke"),
        None,
    );
    assert_eq!(out["failed_jobs"], json!([job]));
    assert!(t.control.anchor.snapshot().revoked.contains(&model_b));
    let env0 = t.env0;
    drop(t.control);

    // The older database still shows the asset active: refused.
    restore_database(&backup, &url);
    let e = env0
        .start()
        .err()
        .expect("an older backup un-revoked an asset silently");
    assert!(e.message.contains("REVOCATION STATE ROLLBACK"), "{e}");
    assert!(e.message.contains(&model_b), "{e}");

    // Recovery re-applies it.
    let notes = recover(&env0);
    assert!(
        notes
            .iter()
            .any(|n| n.contains(&model_b) && n.contains("re-applied")),
        "{notes:?}"
    );
    let t = env0.start().unwrap();
    let a = t.ok(&b_owner, "GET", &format!("/v1/assets/{model_b}"), None);
    assert_eq!(a["status"], "revoked");
    let v = t.ok(&b_dev, "GET", &format!("/v1/jobs/{job}"), None);
    assert_eq!(v["state"], "failed", "{v}");
    let (s, v) = t.call_with(
        &b_dev,
        "POST",
        "/v1/jobs",
        Some(
            json!({"project": project, "plan": plan, "purpose": "medical-training",
                    "source_assets": [model_b], "requested_output": "out"}),
        ),
        &[("Idempotency-Key", "after-recovery")],
    );
    assert_eq!(s, 409, "{v}");
    // The broker is told again, and the recovery is on the record.
    let sent = t
        .control
        .db
        .conn()
        .unwrap()
        .query_one(
            "SELECT count(*) FROM outbox WHERE recipient = 'keybroker-modelco'",
            &[],
        )
        .unwrap()
        .get::<_, i64>(0);
    assert_eq!(sent, 1, "the restored database had no revocation message");
    let mut c = t.control.db.conn().unwrap();
    let n: i64 = c
        .query_one(
            "SELECT count(*) FROM audit_events WHERE action = 'asset.revoked' AND resource_id = $1
               AND refs->>'reason' = 'anchored_revocation_reapplied'",
            &[&model_b],
        )
        .unwrap()
        .get(0);
    assert_eq!(n, 1);
    encompute_control::audit::verify_chain(&mut *c).unwrap();
    // A second restart is clean.
    drop(c);
    let env0 = t.env0;
    drop(t.control);
    env0.start().unwrap();
}

/// An older backup that forgot both a revocation and privacy spending: the
/// revocation's audit checkpoint is anchored with it, so the audit chain is
/// what is found first. The refusal still names all three, start-up and
/// `verify-state` alike: the operator has to know that a ledger will be frozen.
#[test]
fn an_older_backup_is_refused_with_everything_it_forgot() {
    let Some(w) = world() else { return };
    let url = w.t.env0.url.clone();
    let (d, m) = (w.dataset_a.clone(), w.model_b.clone());
    let second = w.t.ok(
        &w.a_owner,
        "POST",
        "/v1/assets",
        Some(
            json!({"organization": "hospital-a", "kind": "dataset", "name": "second",
                    "digest": "e".repeat(64), "privacy_budget": budget(8.0)}),
        ),
    );
    let d2 = second["id"].as_str().unwrap().to_owned();
    for d in [&d, &d2] {
        w.t.ok(
            &w.a_owner,
            "POST",
            &format!("/v1/privacy/{d}/events"),
            Some(reserve("s-before-backup", 200)),
        );
    }
    let backup = format!("{}_backup", url.rsplit('/').next().unwrap());
    let env0 = w.t.env0;
    drop(w.t.control);
    backup_database(&url, &backup);
    let t = env0.start().unwrap();
    for d in [&d, &d2] {
        t.ok(
            &w.a_owner,
            "POST",
            &format!("/v1/privacy/{d}/events"),
            Some(reserve("s-after-backup", 200)),
        );
    }
    t.ok(&w.b_owner, "POST", &format!("/v1/assets/{m}/revoke"), None);
    let env0 = t.env0;
    drop(t.control);
    restore_database(&backup, &url);
    let e = env0.start().err().expect("an older backup started");
    for (what, id) in [("PRIVACY", &d), ("PRIVACY", &d2), ("REVOCATION", &m)] {
        let said = e
            .message
            .split(&format!("; {what} STATE ROLLBACK: "))
            .nth(1);
        assert!(said.is_some_and(|x| x.contains(id.as_str())), "{what}: {e}");
    }
    assert!(e.message.starts_with("AUDIT STATE ROLLBACK"), "{e}");
    assert_eq!(e.message.matches("STARTUP REFUSED").count(), 1, "{e}");
    // Also beside one that was changed, whichever comes first.
    for changed in [&d, &d2] {
        let n = postgres::Client::connect(&url, postgres::NoTls)
            .unwrap()
            .execute(
                "UPDATE privacy_entries SET entry = jsonb_set(entry, '{hash}', to_jsonb(repeat('0', 64)))
                  WHERE asset_id = $1",
                &[changed],
            )
            .unwrap();
        assert!(n > 0);
        let e = env0
            .start()
            .err()
            .expect("a changed ledger started")
            .message;
        assert!(e.contains(d.as_str()) && e.contains(d2.as_str()), "{e}");
        assert!(e.contains("recovery does not repair that"), "{e}");
        // The other one is still said to be rolled back, until it is changed too.
        assert_eq!(e.contains("PRIVACY STATE ROLLBACK"), changed == &d, "{e}");
    }
    // Nor does one that cannot be read at all hide the other.
    for (broken, statement) in [
        (
            &d,
            "UPDATE privacy_entries SET entry = '{}' WHERE asset_id = $1",
        ),
        (
            &d2,
            "UPDATE privacy_ledgers SET genesis = '7' WHERE asset_id = $1",
        ),
    ] {
        restore_database(&backup, &url);
        let n = postgres::Client::connect(&url, postgres::NoTls)
            .unwrap()
            .execute(statement, &[broken])
            .unwrap();
        assert!(n > 0);
        let e = env0
            .start()
            .err()
            .expect("an unreadable ledger started")
            .message;
        assert!(e.contains(d.as_str()) && e.contains(d2.as_str()), "{e}");
        assert!(
            e.contains(&format!("ledger of {broken} cannot be read")),
            "{e}"
        );
        assert!(e.contains("PRIVACY STATE ROLLBACK"), "{e}");
        assert!(e.contains("recovery does not repair that"), "{e}");
    }
    restore_database(&backup, &url);
    // Recovery freezes the ledger and revokes the asset again.
    let notes = run_recovery(&env0);
    for (id, what) in [(&d, "frozen"), (&d2, "frozen"), (&m, "re-applied")] {
        let found = notes
            .iter()
            .any(|n| n.contains(id.as_str()) && n.contains(what));
        assert!(found, "{notes:?}");
    }
    env0.start().unwrap();
}

/// Review finding SA-1 (ENC-SF-2026-048, related hardening): a reservation is charged only
/// if its declared sensitivity is at least what its own noise and
/// mechanism imply for the ledger's privacy unit (ENC2204), by the
/// release's own sensitivity rule; on rc.3 a spender could declare any
/// sensitivity and be charged almost nothing.
#[test]
fn a_reservation_cannot_under_declare_its_sensitivity() {
    let Some(w) = world() else { return };
    let d = w.dataset_a.clone();
    // Honest: the codec's scale 100, clip 1, noise multiplier 10, 8
    // coordinates: sigma2 = (10 * 100)^2. Without sampling one patient may
    // move a party's clipped contribution anywhere (k = 2): sensitivity
    // 200 + 3; with Poisson sampling (per-unit clipping), 100 + 3.
    let body = |event: &str, sensitivity: u64, sampled: bool| {
        let mut r = reserve(event, 1);
        r["sigma2"] = json!(1_000_000);
        r["sensitivity"] = json!(sensitivity);
        r["vector_len"] = json!(8);
        r["mechanism"]["noise_multiplier"] = json!("10.0");
        if sampled {
            r["mechanism"]["sampling_rate"] = json!("0.01");
        }
        r
    };
    let spend = |body: serde_json::Value| {
        w.t.call(
            &w.a_owner,
            "POST",
            &format!("/v1/privacy/{d}/events"),
            Some(body),
        )
    };
    let (s, v) = spend(body("honest", 203, false));
    assert_eq!(s, 200, "{v}");
    let (s, v) = spend(body("honest-sampled", 103, true));
    assert_eq!(s, 200, "{v}");
    // Under-declared: sensitivity 1 with the same noise is charged 40 000
    // times less; one short of the bound is refused too.
    for (event, sensitivity, sampled) in [
        ("cheat", 1, false),
        ("cheat-2", 202, false),
        ("cheat-3", 102, true),
    ] {
        let (s, v) = spend(body(event, sensitivity, sampled));
        assert_eq!(
            (s, v["code"].as_str()),
            (400, Some("ENC2204")),
            "{event}: {v}"
        );
    }
    // Malformed values are refused before any charge.
    let mut r = body("zero", 203, false);
    r["sigma2"] = json!(0);
    assert_eq!(spend(r).0, 400);
    let entries =
        w.t.ok(&w.a_auditor, "GET", &format!("/v1/privacy/{d}"), None);
    assert_eq!(entries["entries"], 2, "{entries}");
}
