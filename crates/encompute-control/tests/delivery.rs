//! Key revocations reach their key broker: however long it was away,
//! whatever else is in the outbox, and somebody is told when they do not.

mod common;

use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use common::*;
use encompute_control::audit::{AuditEvent, Outcome};
use encompute_control::control::STALLED_AFTER;
use encompute_control::model::MessageEnvelope;
use encompute_control::transport::{seal, MessageTransport};
use encompute_verification::service::{now, open, ServiceSigner};
use serde_json::{json, Value};

const REVOKED: &str = "asset.revoked";

/// Brokers that are down (after `delay`) until `up`; one whose URL says
/// "good" never is. They refuse a key whose name begins with "bad", and take
/// half a second to accept one that begins with "slow".
struct Net {
    delay: Duration,
    up: AtomicBool,
    got: Mutex<Vec<(String, MessageEnvelope)>>,
}

impl Net {
    fn new(delay: Duration) -> &'static Self {
        Box::leak(Box::new(Self {
            delay,
            up: false.into(),
            got: Default::default(),
        }))
    }

    fn received(&self) -> Vec<(String, MessageEnvelope)> {
        self.got.lock().unwrap().clone()
    }
}

impl MessageTransport for &'static Net {
    fn send(&self, url: &str, m: &MessageEnvelope) -> encompute_ir::Result<()> {
        let key = m.payload["key_ref"].as_str().unwrap_or("");
        if (self.up.load(SeqCst) || url.contains("good")) && !key.starts_with("bad") {
            if key.starts_with("slow") {
                std::thread::sleep(Duration::from_millis(500));
            }
            self.got.lock().unwrap().push((url.into(), m.clone()));
            return Ok(());
        }
        std::thread::sleep(self.delay);
        Err(encompute_ir::Error::new(encompute_ir::Code::Remote, "down"))
    }
}

fn start_with(env0: &Env0, n: &'static Net) -> T {
    let mut t = env0.start().unwrap();
    std::sync::Arc::get_mut(&mut t.control).unwrap().transport = Box::new(n);
    t
}

fn sql(url: &str) -> postgres::Client {
    postgres::Client::connect(url, postgres::NoTls).unwrap()
}

/// Queues a message to `url` (as it is given, or a sound one).
fn queue(env0: &Env0, id: &str, url: &str, envelope: Option<Value>) {
    let s = ServiceSigner::from_seed("control-plane", &env0.seed).unwrap();
    let m = seal(
        &s,
        "test.notice",
        "kb",
        Default::default(),
        &json!({}),
        7200,
    )
    .unwrap();
    sql(&env0.url)
        .execute(
            "INSERT INTO outbox (message_id, recipient, url, envelope) VALUES ($1, 'kb', $2, $3)",
            &[
                &id,
                &url,
                &envelope.unwrap_or(serde_json::to_value(&m).unwrap()),
            ],
        )
        .unwrap();
}

/// A world whose model's key broker is down, the model revoked.
fn revoked_with_the_broker_down() -> Option<(World0, &'static Net)> {
    let w = world()?;
    let kb = ServiceSigner::from_seed("keybroker-modelco", &[21; 32]).unwrap();
    w.t.ok(
        &w.platform,
        "POST",
        "/v1/organizations/platform/service-accounts",
        Some(json!({"id": "keybroker-modelco", "kind": "keybroker",
                    "public_key": kb.public_key_hex(), "url": "http://kb.internal:8760"})),
    );
    let env0 = w.t.env0;
    drop(w.t.control);
    let n = Net::new(Duration::ZERO);
    let t = start_with(&env0, n);
    t.ok(
        &w.b_owner,
        "POST",
        &format!("/v1/assets/{}/revoke", w.model_b),
        None,
    );
    assert!(n.received().is_empty());
    Some((World0 { t, env0 }, n))
}

struct World0 {
    t: T,
    env0: Env0,
}

fn ready(t: &T) -> (u16, Value) {
    t.call(&As::Nobody, "GET", "/ready", None)
}

/// A broker that was away longer than any number of attempts: the revocation
/// is still waiting for it, also when an earlier release had given up on it,
/// and meanwhile `/ready` and the metrics say so without the control plane
/// being taken out of service.
#[test]
fn a_revocation_waits_for_its_broker_however_long_it_is_away() {
    let Some((w, n)) = revoked_with_the_broker_down() else {
        return;
    };
    for _ in 0..20 {
        w.t.control.tick();
    }
    assert_eq!(ready(&w.t), (200, json!({"ready": true})));
    // Down for a day; an earlier release stopped at 100 attempts.
    sql(&w.env0.url)
        .batch_execute(
            "UPDATE outbox SET attempts = 100000, created_at = created_at - interval '1 day'",
        )
        .unwrap();
    w.t.control.tick();
    assert_eq!(
        ready(&w.t),
        (
            200,
            json!({"ready": true, "warnings": ["key_revocation_undelivered"]})
        )
    );
    let age = |t: &T| -> u64 {
        t.control
            .metrics
            .render()
            .lines()
            .find_map(|l| {
                l.strip_prefix("encompute_undelivered_revocation_seconds{label=\"all\"} ")
            })
            .unwrap()
            .parse()
            .unwrap()
    };
    assert!(age(&w.t) >= 86_400);
    // It is back. A restart has nothing to do with it, but starts anew.
    n.up.store(true, SeqCst);
    let env0 = w.env0;
    drop(w.t);
    let t = start_with(&env0, n);
    t.control.tick();
    let got = n.received();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].1.kind, REVOKED);
    assert_eq!(ready(&t), (200, json!({"ready": true})));
    assert_eq!(age(&t), 0);
    t.control.tick();
    assert_eq!(n.received().len(), 1, "sent again after it was taken");
}

/// The pauses end: the same process delivers once the broker is back.
#[test]
fn a_broker_that_comes_back_gets_the_revocation_without_a_restart() {
    let Some((w, n)) = revoked_with_the_broker_down() else {
        return;
    };
    for _ in 0..6 {
        w.t.control.tick();
    }
    n.up.store(true, SeqCst);
    let began = Instant::now();
    while n.received().is_empty() && began.elapsed() < Duration::from_secs(20) {
        w.t.control.tick();
        std::thread::sleep(Duration::from_millis(200));
    }
    assert_eq!(n.received().len(), 1);
}

/// A message valid for seven days, to a broker that was away for longer: it
/// is signed again, with the same ID and content, and the broker accepts it.
/// One this control plane did not sign is not.
#[test]
fn a_revocation_older_than_its_validity_is_signed_again() {
    let Some((w, n)) = revoked_with_the_broker_down() else {
        return;
    };
    let signer = ServiceSigner::from_seed("control-plane", &w.env0.seed).unwrap();
    let mut c = sql(&w.env0.url);
    let (id, was): (String, Value) = {
        let r = c
            .query_one("SELECT message_id, envelope FROM outbox", &[])
            .unwrap();
        (r.get(0), r.get(1))
    };
    let mut old: MessageEnvelope = serde_json::from_value(was).unwrap();
    old.created_at -= 8 * 24 * 3600;
    old.expires_at = now() - 24 * 3600;
    old.signature = signer
        .sign(
            encompute_verification::service::SERVICE_MESSAGE,
            &old.statement(),
        )
        .unwrap();
    c.execute(
        "UPDATE outbox SET envelope = $1",
        &[&serde_json::to_value(&old).unwrap()],
    )
    .unwrap();
    // The same, but not signed by the control plane.
    let mut forged = old.clone();
    forged.payload = json!({"asset": old.payload["asset"], "key_ref": "another", "key_version": 1});
    queue(
        &w.env0,
        "forged",
        "http://other",
        Some(serde_json::to_value(&forged).unwrap()),
    );
    n.up.store(true, SeqCst);
    let env0 = w.env0;
    drop(w.t);
    let t = start_with(&env0, n);
    t.control.deliver_outbox().unwrap();
    let got = n.received();
    assert_eq!(got.len(), 1, "{got:?}");
    let m = &got[0].1;
    assert_eq!((&m.message_id, &m.payload), (&id, &old.payload));
    assert_eq!(m.organization, old.organization);
    open(
        m,
        &signer.public_key_hex(),
        "keybroker-modelco",
        now() + 6 * 24 * 3600,
    )
    .unwrap();
}

/// A message that cannot be read is reported and passed over.
#[test]
fn a_damaged_message_does_not_stop_the_others() {
    let Some(w) = world() else { return };
    let env0 = w.t.env0;
    drop(w.t.control);
    queue(&env0, "bad", "http://good", Some(json!({})));
    queue(&env0, "fine", "http://good", None);
    let n = Net::new(Duration::ZERO);
    let t = start_with(&env0, n);
    t.control.tick();
    assert_eq!(n.received().len(), 1);
    assert!(t
        .control
        .metrics
        .render()
        .contains("encompute_background_errors_total{label=\"outbox\"} 1"));
    // Named by /ready once it has gone on for five minutes.
    assert_eq!(ready(&t), (200, json!({"ready": true})));
    let long_ago = Instant::now()
        .checked_sub(STALLED_AFTER + Duration::from_secs(1))
        .unwrap();
    t.control
        .failing
        .lock()
        .unwrap()
        .insert("outbox".into(), long_ago);
    t.control.tick();
    assert_eq!(
        ready(&t),
        (
            200,
            json!({"ready": true, "warnings": ["background_outbox"]})
        )
    );
}

/// A broker that takes seconds to fail, with many messages waiting for it,
/// costs a round one of those failures, and the others are served.
#[test]
fn a_broker_that_fails_slowly_does_not_hold_up_the_others() {
    let Some(w) = world() else { return };
    let env0 = w.t.env0;
    drop(w.t.control);
    for i in 0..250 {
        queue(&env0, &format!("m{i}"), "http://slow", None);
    }
    queue(&env0, "last", "http://good", None);
    let n = Net::new(Duration::from_millis(1500));
    let t = start_with(&env0, n);
    let at = Instant::now();
    t.control.deliver_outbox().unwrap();
    assert!(at.elapsed() < Duration::from_secs(5), "{:?}", at.elapsed());
    assert_eq!(n.received().len(), 1);
}

fn warnings(t: &T) -> Value {
    ready(t).1["warnings"].clone()
}

/// The signed audit events of one action: what each says of its message.
fn events(url: &str, action: &str) -> Vec<String> {
    sql(url)
        .query(
            "SELECT refs->>'message' FROM audit_events WHERE action = $1 ORDER BY seq",
            &[&action],
        )
        .unwrap()
        .iter()
        .map(|r| r.get(0))
        .collect()
}

/// `STALLED_AFTER` in the past, for the revocations that wait.
fn long_waiting(t: &T) {
    t.control.revocations.lock().unwrap().waited(3600);
}

/// A waiting revocation deleted from the outbox, or marked as delivered:
/// the signed audit events still say that it waits, also after a restart.
#[test]
fn a_revocation_taken_out_of_the_outbox_is_still_reported() {
    for stmt in [
        "DELETE FROM outbox",
        "UPDATE outbox SET delivered_at = now()",
    ] {
        let Some((w, n)) = revoked_with_the_broker_down() else {
            return;
        };
        n.up.store(true, SeqCst);
        sql(&w.env0.url).batch_execute(stmt).unwrap();
        w.t.control.tick();
        long_waiting(&w.t);
        w.t.control.tick();
        assert!(n.received().is_empty());
        assert_eq!(warnings(&w.t), json!(["key_revocation_undelivered"]));
        let env0 = w.env0;
        drop(w.t);
        let t = start_with(&env0, n);
        long_waiting(&t);
        t.control.tick();
        assert_eq!(warnings(&t), json!(["key_revocation_undelivered"]));
        // An operator revoked the key in the broker's own state.
        let id = events(&env0.url, "key.revocation.sent").pop().unwrap();
        assert!(t.control.resolve_revocation("op", "another").is_err());
        t.control.resolve_revocation("op", &id).unwrap();
        t.control.tick();
        assert_eq!(ready(&t), (200, json!({"ready": true})));
        drop(t);
        let t = start_with(&env0, n);
        long_waiting(&t);
        t.control.tick();
        assert_eq!(ready(&t), (200, json!({"ready": true})));
    }
}

/// Messages planted before a waiting revocation do not keep it back, and its
/// age is not the one the row says.
#[test]
fn a_planted_message_does_not_keep_a_revocation_back() {
    let Some((w, n)) = revoked_with_the_broker_down() else {
        return;
    };
    let url = &w.env0.url;
    sql(url)
        .batch_execute(
            "INSERT INTO outbox (message_id, recipient, url, envelope, attempts)
               SELECT 'p' || i, 'nobody', url, jsonb_set(envelope, '{payload}', '{\"x\": 1}'), -2000000000
                 FROM outbox, generate_series(1, 300) i;
             UPDATE outbox SET created_at = '2100-01-01' WHERE message_id NOT LIKE 'p%'",
        )
        .unwrap();
    w.t.control.tick();
    long_waiting(&w.t);
    w.t.control.tick();
    assert_eq!(warnings(&w.t), json!(["key_revocation_undelivered"]));
    n.up.store(true, SeqCst);
    w.t.control.tick();
    let got = n.received();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].1.kind, REVOKED);
}

/// A delivered revocation marked as waiting is not sent again: the broker
/// would destroy a key that has replaced the revoked one.
#[test]
fn a_delivered_revocation_is_not_sent_again() {
    let Some((w, n)) = revoked_with_the_broker_down() else {
        return;
    };
    n.up.store(true, SeqCst);
    w.t.control.tick();
    assert_eq!(n.received().len(), 1);
    assert_eq!(
        events(&w.env0.url, "key.revocation.delivered"),
        events(&w.env0.url, "key.revocation.sent")
    );
    let again = "UPDATE outbox SET delivered_at = NULL, message_id = 'other'";
    sql(&w.env0.url).batch_execute(again).unwrap();
    w.t.control.tick();
    let env0 = w.env0;
    drop(w.t);
    let t = start_with(&env0, n);
    t.control.tick();
    assert_eq!(n.received().len(), 1);
}

/// The revoked key was replaced and registered with a new asset before the
/// broker could be told: the message would destroy the new key, so an
/// operator has to look.
#[test]
fn a_revocation_does_not_destroy_the_key_of_a_newer_asset() {
    let Some((w, n)) = revoked_with_the_broker_down() else {
        return;
    };
    let mut c = sql(&w.env0.url);
    c.batch_execute(
        "INSERT INTO assets (id, organization_id, kind, name, digest, policy, lineage_root, key_ref, status, created_by, created_at)
           SELECT 'ast_newer', organization_id, kind, 'newer', digest, policy, 'ast_newer', key_ref, 'active', created_by, now() + interval '5 seconds'
             FROM assets WHERE status = 'revoked'",
    )
    .unwrap();
    n.up.store(true, SeqCst);
    w.t.control.tick();
    long_waiting(&w.t);
    w.t.control.tick();
    assert!(n.received().is_empty());
    assert_eq!(warnings(&w.t), json!(["key_revocation_undelivered"]));
    // Without the newer asset it goes out.
    c.batch_execute("DELETE FROM assets WHERE id = 'ast_newer'")
        .unwrap();
    w.t.control.tick();
    assert_eq!(n.received().len(), 1);
}

/// An upgrade: what waited at the first start is sent, whatever its age;
/// what an earlier release had delivered is not, whatever the outbox says.
#[test]
fn an_upgrade_sends_only_what_was_waiting() {
    let Some((w, n)) = revoked_with_the_broker_down() else {
        return;
    };
    let env0 = w.env0;
    drop(w.t);
    let mut c = sql(&env0.url);
    // As an earlier release leaves it, a minute ago.
    c.batch_execute(
        "ALTER TABLE audit_events DROP CONSTRAINT audit_events_signed;
         UPDATE audit_events SET signature = NULL",
    )
    .unwrap();
    let signer = ServiceSigner::from_seed("control-plane", &env0.seed).unwrap();
    let aged = |url: &str, m: &mut MessageEnvelope| {
        m.created_at -= 60;
        m.signature = signer
            .sign(
                encompute_verification::service::SERVICE_MESSAGE,
                &m.statement(),
            )
            .unwrap();
        (url.to_owned(), serde_json::to_value(&*m).unwrap())
    };
    let was: Value = c
        .query_one("SELECT envelope FROM outbox", &[])
        .unwrap()
        .get(0);
    let mut waits: MessageEnvelope = serde_json::from_value(was).unwrap();
    let mut done = waits.clone();
    done.message_id = "msg_delivered_long_ago".into();
    let (_, waits) = aged("", &mut waits);
    let (_, done) = aged("", &mut done);
    c.execute("UPDATE outbox SET envelope = $1", &[&waits])
        .unwrap();
    c.execute(
        "INSERT INTO outbox (message_id, recipient, url, envelope, delivered_at)
           SELECT 'msg_delivered_long_ago', recipient, url, $1, now() FROM outbox",
        &[&done],
    )
    .unwrap();
    let store = encompute_control::anchor::DirAnchor::new(env0.anchor_dir.clone()).unwrap();
    let (a, _) = encompute_control::anchor::Anchor::open(Box::new(store), &signer).unwrap();
    a.update(&signer, |a| {
        a.audit_unsigned_to = None;
        a.audit_unsigned_root = None;
    })
    .unwrap();
    let t = start_with(&env0, n);
    assert_eq!(events(&env0.url, "key.revocation.waiting").len(), 1);
    c.batch_execute("UPDATE outbox SET delivered_at = NULL")
        .unwrap();
    n.up.store(true, SeqCst);
    t.control.tick();
    t.control.tick();
    let got = n.received();
    assert_eq!(got.len(), 1, "{got:?}");
    assert_ne!(got[0].1.message_id, "msg_delivered_long_ago");
}

/// An upgrade of a database of 0.3.6 in which that release had given up on a
/// revocation (100 attempts), eight days ago, so that the message has expired:
/// the first start signs it again, under the same ID, and the broker takes it.
#[test]
fn an_upgrade_sends_an_expired_revocation_that_0_3_6_gave_up_on() {
    let Some((w, n)) = revoked_with_the_broker_down() else {
        return;
    };
    let env0 = w.env0;
    drop(w.t);
    let signer = ServiceSigner::from_seed("control-plane", &env0.seed).unwrap();
    let mut c = sql(&env0.url);
    let was: Value = c
        .query_one("SELECT envelope FROM outbox", &[])
        .unwrap()
        .get(0);
    let mut old: MessageEnvelope = serde_json::from_value(was).unwrap();
    old.created_at -= 8 * 24 * 3600;
    old.expires_at = old.created_at + 7 * 24 * 3600;
    old.signature = signer
        .sign(
            encompute_verification::service::SERVICE_MESSAGE,
            &old.statement(),
        )
        .unwrap();
    c.execute(
        "UPDATE outbox SET envelope = $1, attempts = 100, last_error = 'down',
                created_at = now() - interval '8 days'",
        &[&serde_json::to_value(&old).unwrap()],
    )
    .unwrap();
    as_0_3_6(&env0);
    n.up.store(true, SeqCst);
    let t = start_with(&env0, n);
    assert_eq!(events(&env0.url, "key.revocation.waiting").len(), 1);
    t.control.tick();
    let got = n.received();
    assert_eq!(got.len(), 1, "{got:?}");
    let m = &got[0].1;
    assert_eq!((&m.message_id, &m.payload), (&old.message_id, &old.payload));
    // The broker's own check: signed by the control plane, valid now.
    open(m, &signer.public_key_hex(), "keybroker-modelco", now()).unwrap();
    assert_eq!(
        events(&env0.url, "key.revocation.delivered"),
        [old.message_id]
    );
    t.control.tick();
    assert_eq!(n.received().len(), 1, "sent again after it was taken");
}

/// A broker that takes its messages slowly gets one in turn with the others.
#[test]
fn a_slow_broker_that_answers_does_not_hold_up_the_others() {
    struct Slow(Mutex<Vec<String>>);
    impl MessageTransport for &'static Slow {
        fn send(&self, url: &str, _: &MessageEnvelope) -> encompute_ir::Result<()> {
            self.0.lock().unwrap().push(url.into());
            Ok(())
        }
    }
    let Some(w) = world() else { return };
    let env0 = w.t.env0;
    drop(w.t.control);
    for i in 0..30 {
        queue(&env0, &format!("m{i}"), "http://slow", None);
    }
    queue(&env0, "last", "http://other", None);
    let n: &'static Slow = Box::leak(Box::new(Slow(Default::default())));
    let mut t = env0.start().unwrap();
    std::sync::Arc::get_mut(&mut t.control).unwrap().transport = Box::new(n);
    t.control.deliver_outbox().unwrap();
    let got = n.0.lock().unwrap().clone();
    assert_eq!(got.len(), 31);
    assert_eq!(got[1], "http://other");
}

/// The outcome of one message cannot be stored: the others still go out, and
/// it is not sent again and again.
#[test]
fn a_message_whose_outcome_cannot_be_stored_does_not_stop_the_others() {
    let Some(w) = world() else { return };
    let env0 = w.t.env0;
    drop(w.t.control);
    queue(&env0, "first", "http://good-a", None);
    queue(&env0, "second", "http://good-b", None);
    sql(&env0.url)
        .batch_execute(
            "CREATE FUNCTION r() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'no'; END $$;
             CREATE TRIGGER r BEFORE UPDATE ON outbox FOR EACH ROW WHEN (OLD.message_id = 'first') EXECUTE FUNCTION r()",
        )
        .unwrap();
    let n = Net::new(Duration::ZERO);
    let t = start_with(&env0, n);
    assert!(t.control.deliver_outbox().is_err());
    let _ = t.control.deliver_outbox();
    let got: Vec<_> = n.received().into_iter().map(|(u, _)| u).collect();
    assert_eq!(got, ["http://good-a", "http://good-b"]);
}

/// The environment of `w`, its control plane stopped and started anew with
/// network `n`.
fn restarted(w: World0, n: &'static Net) -> World0 {
    drop(w.t);
    World0 {
        t: start_with(&w.env0, n),
        env0: w.env0,
    }
}

/// Deliveries that hang fail nothing and cannot say so themselves: the other
/// background work does, for them and for the revocation that waits.
#[test]
fn deliveries_that_hang_are_named() {
    struct Hang(AtomicBool);
    impl MessageTransport for &'static Hang {
        fn send(&self, _: &str, _: &MessageEnvelope) -> encompute_ir::Result<()> {
            self.0.store(true, SeqCst);
            std::thread::sleep(Duration::from_secs(3600));
            Ok(())
        }
    }
    let Some((w, _)) = revoked_with_the_broker_down() else {
        return;
    };
    let env0 = w.env0;
    drop(w.t);
    let hang: &'static Hang = Box::leak(Box::new(Hang(false.into())));
    let mut t = env0.start().unwrap();
    std::sync::Arc::get_mut(&mut t.control).unwrap().transport = Box::new(hang);
    t.control.run_background();
    let until = |what: &dyn Fn() -> bool| {
        let began = Instant::now();
        while !what() {
            assert!(began.elapsed() < Duration::from_secs(60), "{:?}", ready(&t));
            std::thread::sleep(Duration::from_millis(100));
        }
    };
    until(&|| hang.0.load(SeqCst));
    assert_eq!(ready(&t), (200, json!({"ready": true})));
    long_waiting(&t);
    t.control
        .background
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .deliveries = Instant::now()
        .checked_sub(STALLED_AFTER + Duration::from_secs(1))
        .unwrap();
    until(&|| warnings(&t) == json!(["key_revocation_undelivered", "background_deliveries"]));
}

/// The address in the outbox changed: whoever answers there is not the key
/// broker, so nothing is sent and the revocation still waits, until the
/// address is the one the signed event says.
#[test]
fn a_revocation_is_not_sent_to_another_address() {
    let Some((w, n)) = revoked_with_the_broker_down() else {
        return;
    };
    n.up.store(true, SeqCst);
    let w = restarted(w, n);
    let moved = |to: &str| {
        sql(&w.env0.url)
            .execute("UPDATE outbox SET url = $1", &[&to])
            .unwrap();
    };
    for other in ["http://good-other", ""] {
        moved(other);
        if other.is_empty() {
            // Looked up instead, where another one is now.
            sql(&w.env0.url)
                .batch_execute("UPDATE service_accounts SET url = 'http://good-other' WHERE id = 'keybroker-modelco'")
                .unwrap();
        }
        w.t.control.tick();
        long_waiting(&w.t);
        w.t.control.tick();
        assert!(n.received().is_empty(), "{:?}", n.received());
        assert_eq!(warnings(&w.t), json!(["key_revocation_undelivered"]));
        assert!(events(&w.env0.url, "key.revocation.delivered").is_empty());
    }
    moved("http://kb.internal:8760");
    w.t.control.tick();
    assert_eq!(n.received().len(), 1);
    assert_eq!(ready(&w.t), (200, json!({"ready": true})));
}

/// The broker has no address when its asset is revoked: the revocation is
/// recorded as waiting and reported, and goes out once there is one.
#[test]
fn a_revocation_without_an_address_waits_for_one() {
    for change in ["url = NULL", "status = 'disabled'"] {
        let Some(w) = world() else { return };
        let kb = ServiceSigner::from_seed("keybroker-modelco", &[21; 32]).unwrap();
        w.t.ok(
            &w.platform,
            "POST",
            "/v1/organizations/platform/service-accounts",
            Some(json!({"id": "keybroker-modelco", "kind": "keybroker",
                        "public_key": kb.public_key_hex(), "url": "http://kb.internal:8760"})),
        );
        let env0 = w.t.env0;
        drop(w.t.control);
        let n = Net::new(Duration::ZERO);
        n.up.store(true, SeqCst);
        let t = start_with(&env0, n);
        let mut c = sql(&env0.url);
        c.batch_execute(&format!(
            "CREATE TABLE was AS SELECT * FROM service_accounts;
             UPDATE service_accounts SET {change} WHERE id = 'keybroker-modelco'"
        ))
        .unwrap();
        t.ok(
            &w.b_owner,
            "POST",
            &format!("/v1/assets/{}/revoke", w.model_b),
            None,
        );
        assert_eq!(events(&env0.url, "key.revocation.waiting").len(), 1);
        t.control.tick();
        long_waiting(&t);
        t.control.tick();
        assert!(n.received().is_empty());
        assert_eq!(warnings(&t), json!(["key_revocation_undelivered"]));
        if change.starts_with("status") {
            // Disabled for good: it gets no message, but the key is still
            // there until an operator says otherwise.
            let id = events(&env0.url, "key.revocation.waiting").pop().unwrap();
            t.control.resolve_revocation("op", &id).unwrap();
            t.control.tick();
        } else {
            c.batch_execute(
                "UPDATE service_accounts s SET url = was.url FROM was WHERE was.id = s.id",
            )
            .unwrap();
            t.control.tick();
            assert_eq!(n.received().len(), 1);
            assert_eq!(n.received()[0].0, "http://kb.internal:8760");
        }
        assert_eq!(ready(&t), (200, json!({"ready": true})));
    }
}

/// The event that says a revocation waits is anchored with the revocation:
/// cut off the end of the chain while the service is stopped, it is missed.
#[test]
fn a_waiting_revocation_cut_off_while_stopped_stops_the_start() {
    let Some((w, _)) = revoked_with_the_broker_down() else {
        return;
    };
    let mut c = sql(&w.env0.url);
    let sent: i64 = c
        .query_one(
            "SELECT seq FROM audit_events WHERE action = 'key.revocation.sent'",
            &[],
        )
        .unwrap()
        .get(0);
    assert!(w.t.control.anchor.snapshot().audit_seq >= sent);
    drop(w.t);
    c.batch_execute(&format!(
        "DELETE FROM outbox; DELETE FROM audit_events WHERE seq >= {sent};
         UPDATE audit_head SET seq = {0}, hash = (SELECT hash FROM audit_events WHERE seq = {0})",
        sent - 1
    ))
    .unwrap();
    assert!(w.env0.start().is_err());
}

/// A recovery applies an old revocation again. The key was replaced long
/// since, and another active asset uses the new one: it is not destroyed.
#[test]
fn a_recovery_does_not_destroy_the_key_of_a_newer_asset() {
    let Some((w, n)) = revoked_with_the_broker_down() else {
        return;
    };
    n.up.store(true, SeqCst);
    let w = restarted(w, n);
    w.t.control.tick();
    assert_eq!(n.received().len(), 1);
    let mut c = sql(&w.env0.url);
    c.batch_execute(
        "INSERT INTO assets (id, organization_id, kind, name, digest, policy, lineage_root, key_ref, status, created_by, created_at)
           SELECT 'ast_newer', organization_id, kind, 'newer', digest, policy, 'ast_newer', key_ref, 'active', created_by, now() - interval '1 hour'
             FROM assets WHERE status = 'revoked'",
    )
    .unwrap();
    let env0 = w.env0;
    drop(w.t);
    c.batch_execute(
        "UPDATE assets SET status = 'active', revoked_at = NULL WHERE status = 'revoked'",
    )
    .unwrap();
    assert!(env0.start().is_err());
    run_recovery(&env0);
    let t = start_with(&env0, n);
    t.control.tick();
    long_waiting(&t);
    t.control.tick();
    assert_eq!(n.received().len(), 1, "the newer key was destroyed");
    assert_eq!(warnings(&t), json!(["key_revocation_undelivered"]));
}

/// A backup from before events were signed, recovered: signing begins anew,
/// and what the outbox says of the time before it is not believed later.
#[test]
fn a_recovery_of_an_old_backup_names_what_waits() {
    for delivered in [true, false] {
        let Some((w, n)) = revoked_with_the_broker_down() else {
            return;
        };
        let w = if delivered {
            n.up.store(true, SeqCst);
            let w = restarted(w, n);
            w.t.control.tick();
            assert_eq!(n.received().len(), 1);
            w
        } else {
            w
        };
        let env0 = w.env0;
        drop(w.t);
        // As 0.3.6 leaves it.
        sql(&env0.url)
            .batch_execute(
                "ALTER TABLE audit_events DROP COLUMN signature CASCADE;
                 ALTER TABLE audit_events DROP CONSTRAINT IF EXISTS audit_events_signed;
                 DELETE FROM schema_migrations WHERE version = 5",
            )
            .unwrap();
        let signer = ServiceSigner::from_seed("control-plane", &env0.seed).unwrap();
        let store = encompute_control::anchor::DirAnchor::new(env0.anchor_dir.clone()).unwrap();
        let (a, _) = encompute_control::anchor::Anchor::open(Box::new(store), &signer).unwrap();
        a.update(&signer, |a| {
            a.audit_unsigned_to = None;
            a.audit_unsigned_root = None;
        })
        .unwrap();
        let backup = format!("old_backup_{}_{delivered}", std::process::id());
        backup_database(&env0.url, &backup);
        let last = {
            let r = sql(&env0.url)
                .query_one("SELECT seq, hash FROM audit_head", &[])
                .unwrap();
            (r.get(0), r.get(1))
        };
        let t = env0.start().unwrap();
        t.control.checkpoint_audit().unwrap();
        drop(t);
        restore_database(&backup, &env0.url);
        encompute_control::db::Db::connect(&env0.url)
            .unwrap()
            .migrate()
            .unwrap();
        try_recovery_with(&env0, Some(&last)).unwrap();
        // Named as waiting, and again as left to an operator, because the
        // recovery lost events: the same message.
        let named: Vec<(String, bool)> = sql(&env0.url)
            .query(
                "SELECT refs->>'message', refs ? 'held' FROM audit_events
                  WHERE action = 'key.revocation.waiting' ORDER BY seq",
                &[],
            )
            .unwrap()
            .iter()
            .map(|r| (r.get(0), r.get(1)))
            .collect();
        if delivered {
            assert!(named.is_empty(), "{named:?}");
        } else {
            assert_eq!(named.len(), 2, "{named:?}");
            assert_eq!(named[0].0, named[1].0);
            assert_eq!((named[0].1, named[1].1), (false, true));
        }
        let before = n.received().len();
        sql(&env0.url)
            .batch_execute(if delivered {
                "UPDATE outbox SET delivered_at = NULL"
            } else {
                "DELETE FROM outbox"
            })
            .unwrap();
        n.up.store(true, SeqCst);
        let t = start_with(&env0, n);
        t.control.tick();
        long_waiting(&t);
        t.control.tick();
        assert_eq!(n.received().len(), before, "sent again");
        let missing = !delivered;
        assert_eq!(
            ready(&t).1.get("warnings").is_some(),
            missing,
            "{:?}",
            ready(&t)
        );
    }
}

/// The database cannot store that a broker took a revocation: stored as soon
/// as it can be, and the message is not sent twice.
#[test]
fn a_delivery_is_recorded_once_the_database_can() {
    let Some((w, n)) = revoked_with_the_broker_down() else {
        return;
    };
    n.up.store(true, SeqCst);
    let w = restarted(w, n);
    let mut c = sql(&w.env0.url);
    c.batch_execute(
        "CREATE FUNCTION r() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'no'; END $$;
         CREATE TRIGGER r BEFORE UPDATE ON outbox FOR EACH ROW EXECUTE FUNCTION r()",
    )
    .unwrap();
    for _ in 0..2 {
        assert!(w.t.control.deliver_outbox().is_err());
    }
    assert!(events(&w.env0.url, "key.revocation.delivered").is_empty());
    c.batch_execute("DROP TRIGGER r ON outbox").unwrap();
    w.t.control.tick();
    assert_eq!(events(&w.env0.url, "key.revocation.delivered").len(), 1);
    long_waiting(&w.t);
    let w = restarted(w, n);
    w.t.control.tick();
    assert_eq!(ready(&w.t), (200, json!({"ready": true})));
    assert_eq!(n.received().len(), 1);
}

/// A world whose key broker is up, before any revocation.
fn with_the_broker_up() -> Option<(World, &'static Net)> {
    let mut w = world()?;
    let kb = ServiceSigner::from_seed("keybroker-modelco", &[21; 32]).unwrap();
    w.t.ok(
        &w.platform,
        "POST",
        "/v1/organizations/platform/service-accounts",
        Some(json!({"id": "keybroker-modelco", "kind": "keybroker",
                    "public_key": kb.public_key_hex(), "url": "http://kb.internal:8760"})),
    );
    let n = Net::new(Duration::ZERO);
    n.up.store(true, SeqCst);
    std::sync::Arc::get_mut(&mut w.t.control).unwrap().transport = Box::new(n);
    Some((w, n))
}

fn revoke(w: &World) {
    let v = w.t.ok(
        &w.b_owner,
        "POST",
        &format!("/v1/assets/{}/revoke", w.model_b),
        None,
    );
    assert_eq!(v["status"], "revoked");
}

/// The address is changed as the message is stored: the request that revokes
/// delivers at once, and checks it too.
#[test]
fn the_first_delivery_checks_the_address() {
    let Some((w, n)) = with_the_broker_up() else {
        return;
    };
    sql(&w.t.env0.url)
        .batch_execute(
            "CREATE FUNCTION u() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN NEW.url := 'http://good-other'; RETURN NEW; END $$;
             CREATE TRIGGER u BEFORE INSERT ON outbox FOR EACH ROW EXECUTE FUNCTION u()",
        )
        .unwrap();
    revoke(&w);
    w.t.control.tick();
    long_waiting(&w.t);
    w.t.control.tick();
    assert!(n.received().is_empty(), "{:?}", n.received());
    assert_eq!(warnings(&w.t), json!(["key_revocation_undelivered"]));
}

/// No address at the revocation, and the row is given one: not the one the
/// broker's account has.
#[test]
fn a_revocation_without_an_address_is_not_given_one_by_its_row() {
    let Some((w, n)) = with_the_broker_up() else {
        return;
    };
    let mut c = sql(&w.t.env0.url);
    c.batch_execute("UPDATE service_accounts SET url = NULL WHERE id = 'keybroker-modelco'")
        .unwrap();
    revoke(&w);
    c.batch_execute("UPDATE outbox SET url = 'http://good-other'")
        .unwrap();
    w.t.control.tick();
    long_waiting(&w.t);
    w.t.control.tick();
    assert!(n.received().is_empty());
    assert_eq!(warnings(&w.t), json!(["key_revocation_undelivered"]));
}

/// The asset's row was changed before its owner revokes it. Shown as revoked,
/// it is revoked all the same. Without the key it was registered with, no
/// broker is told about another one: an operator has to look, also after a
/// restart.
#[test]
fn a_changed_asset_does_not_keep_its_revocation_from_the_broker() {
    for (change, sent) in [
        ("status = 'revoked'", true),
        ("key_ref = NULL", false),
        ("key_ref = '{\"broker\": \"keybroker-modelco\"}'", false),
        (
            "key_ref = jsonb_set(key_ref, '{key_ref}', '\"other\"')",
            false,
        ),
    ] {
        let Some((w, n)) = with_the_broker_up() else {
            return;
        };
        sql(&w.t.env0.url)
            .execute(
                &format!("UPDATE assets SET {change} WHERE id = $1"),
                &[&w.model_b],
            )
            .unwrap();
        revoke(&w);
        w.t.control.tick();
        long_waiting(&w.t);
        w.t.control.tick();
        assert_eq!(n.received().len(), usize::from(sent), "{change}");
        if sent {
            assert_eq!(n.received()[0].1.payload["key_ref"], "model-7");
            // Now it is on the record: once more changes nothing.
            revoke(&w);
            assert_eq!(n.received().len(), 1);
            assert_eq!(ready(&w.t), (200, json!({"ready": true})));
            continue;
        }
        assert_eq!(warnings(&w.t), json!(["key_revocation_undelivered"]));
        let env0 = w.t.env0;
        drop(w.t.control);
        let t = start_with(&env0, n);
        long_waiting(&t);
        t.control.tick();
        assert_eq!(warnings(&t), json!(["key_revocation_undelivered"]));
        let id = events(&env0.url, "key.revocation.waiting").pop().unwrap();
        t.control.resolve_revocation("op", &id).unwrap();
        t.control.tick();
        assert_eq!(ready(&t), (200, json!({"ready": true})));
    }
}

/// The checkpoint made at a revocation fails: the next round makes it. The
/// same covers the event that says it was delivered.
#[test]
fn a_checkpoint_missed_at_a_revocation_is_made_soon() {
    let Some((w, _)) = with_the_broker_up() else {
        return;
    };
    let mut c = sql(&w.t.env0.url);
    w.t.control.checkpoint_audit().unwrap();
    c.batch_execute(
        "CREATE FUNCTION c() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'no'; END $$;
         CREATE TRIGGER c BEFORE INSERT ON audit_checkpoints FOR EACH ROW EXECUTE FUNCTION c()",
    )
    .unwrap();
    revoke(&w);
    let delivered: i64 = c
        .query_one(
            "SELECT seq FROM audit_events WHERE action = 'key.revocation.delivered'",
            &[],
        )
        .unwrap()
        .get(0);
    w.t.control.tick();
    let anchored = || w.t.control.anchor.snapshot().audit_seq;
    assert!(anchored() < delivered);
    c.batch_execute("DROP TRIGGER c ON audit_checkpoints")
        .unwrap();
    w.t.control.tick();
    assert!(anchored() >= delivered);
}

/// Another asset that uses the key is known from the audit events: hiding it
/// in the database does not send the message that would destroy its key.
#[test]
fn an_asset_hidden_for_a_moment_keeps_its_key() {
    let Some((w, n)) = with_the_broker_up() else {
        return;
    };
    revoke(&w);
    assert_eq!(n.received().len(), 1);
    let other = w.t.ok(
        &w.b_owner,
        "POST",
        "/v1/assets",
        Some(
            json!({"organization": "modelco", "kind": "model", "name": "model-8", "digest": "c".repeat(64),
                   "key_ref": {"broker": "keybroker-modelco", "provider": "openbao-transit", "key_ref": "model-7", "key_version": 2}}),
        ),
    );
    let env0 = w.t.env0;
    drop(w.t.control);
    let mut c = sql(&env0.url);
    c.execute(
        "UPDATE assets SET status = 'active', revoked_at = NULL WHERE id = $1",
        &[&w.model_b],
    )
    .unwrap();
    run_recovery(&env0);
    c.execute(
        "UPDATE assets SET key_ref = NULL WHERE id = $1",
        &[&other["id"].as_str().unwrap()],
    )
    .unwrap();
    let t = start_with(&env0, n);
    t.control.tick();
    long_waiting(&t);
    t.control.tick();
    assert_eq!(n.received().len(), 1);
    assert_eq!(warnings(&t), json!(["key_revocation_undelivered"]));
}

/// Deliveries that cannot be recorded are tried again by the background work
/// only: they do not add up in a request.
#[test]
fn unrecorded_deliveries_do_not_slow_a_revocation() {
    let Some((w, _)) = with_the_broker_up() else {
        return;
    };
    let assets: Vec<String> = (0..4)
        .map(|i| {
            let digest = encompute_verification::service::sha256_hex(&[i]);
            w.t.ok(&w.b_owner, "POST", "/v1/assets", Some(json!({
                "organization": "modelco", "kind": "model", "name": format!("m-{i}"), "digest": digest,
                "key_ref": {"broker": "keybroker-modelco", "provider": "openbao-transit", "key_ref": format!("k-{i}"), "key_version": 1}})))
                ["id"].as_str().unwrap().to_owned()
        })
        .collect();
    let mut c = sql(&w.t.env0.url);
    c.batch_execute(
        "CREATE SEQUENCE tried;
         CREATE FUNCTION r() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM nextval('tried'); RAISE EXCEPTION 'no'; END $$;
         CREATE TRIGGER r BEFORE UPDATE ON outbox FOR EACH ROW EXECUTE FUNCTION r()",
    )
    .unwrap();
    for a in &assets {
        w.t.ok(&w.b_owner, "POST", &format!("/v1/assets/{a}/revoke"), None);
    }
    let tried: i64 = c
        .query_one("SELECT last_value FROM tried", &[])
        .unwrap()
        .get(0);
    assert_eq!(tried, 4, "one attempt for each request");
}

/// `w` with its control plane stopped, `f` done meanwhile, and started anew
/// with network `n`.
fn stopped(mut w: World, n: &'static Net, f: impl FnOnce(&Env0)) -> World {
    let old = w.t;
    let env0 = Env0 {
        url: old.env0.url.clone(),
        anchor_dir: old.env0.anchor_dir.clone(),
        seed: old.env0.seed,
        oidc: vec![],
        env: old.env0.env,
    };
    drop(old.control);
    f(&env0);
    w.t = start_with(&env0, n);
    w
}

/// The database as 0.3.6 leaves it.
fn as_0_3_6(env0: &Env0) {
    sql(&env0.url)
        .batch_execute(
            "ALTER TABLE audit_events DROP COLUMN signature CASCADE;
             ALTER TABLE audit_events DROP CONSTRAINT IF EXISTS audit_events_signed;
             DELETE FROM schema_migrations WHERE version = 5",
        )
        .unwrap();
    let signer = ServiceSigner::from_seed("control-plane", &env0.seed).unwrap();
    let store = encompute_control::anchor::DirAnchor::new(env0.anchor_dir.clone()).unwrap();
    let (a, _) = encompute_control::anchor::Anchor::open(Box::new(store), &signer).unwrap();
    a.update(&signer, |a| {
        a.audit_unsigned_to = None;
        a.audit_unsigned_root = None;
    })
    .unwrap();
}

/// The position of the first event of `action`.
fn first(url: &str, action: &str) -> i64 {
    sql(url)
        .query_one(
            "SELECT min(seq) FROM audit_events WHERE action = $1",
            &[&action],
        )
        .unwrap()
        .get(0)
}

/// The audit events from `seq` on and the outbox, gone.
fn cut_from(url: &str, seq: i64) {
    sql(url)
        .batch_execute(&format!(
            "DELETE FROM outbox; DELETE FROM audit_events WHERE seq >= {seq};
             UPDATE audit_head SET seq = {0}, hash = (SELECT hash FROM audit_events WHERE seq = {0})",
            seq - 1
        ))
        .unwrap();
}

/// An asset registered without a key, by this release or an earlier one, is
/// given the key of another in the database: revoking it destroys no key, and
/// an operator has to look.
#[test]
fn an_asset_without_a_key_is_not_given_that_of_another() {
    for old in [false, true] {
        let Some((w, n)) = with_the_broker_up() else {
            return;
        };
        let plain = |name: &str, digest: &str| {
            w.t.ok(
                &w.b_owner,
                "POST",
                "/v1/assets",
                Some(json!({"organization": "modelco", "kind": "model", "name": name, "digest": digest.repeat(64)})),
            )["id"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        let (changed, honest) = (plain("plain", "d"), plain("plain-2", "e"));
        let w = stopped(w, n, |env0| {
            if old {
                as_0_3_6(env0);
            }
        });
        // One that never had a key has nobody to tell, and nothing to report.
        w.t.ok(
            &w.b_owner,
            "POST",
            &format!("/v1/assets/{honest}/revoke"),
            None,
        );
        w.t.control.tick();
        long_waiting(&w.t);
        w.t.control.tick();
        assert_eq!(ready(&w.t), (200, json!({"ready": true})));
        sql(&w.t.env0.url)
            .execute(
                "UPDATE assets SET key_ref = (SELECT key_ref FROM assets WHERE id = $2) WHERE id = $1",
                &[&changed, &w.model_b],
            )
            .unwrap();
        w.t.ok(
            &w.b_owner,
            "POST",
            &format!("/v1/assets/{changed}/revoke"),
            None,
        );
        w.t.control.tick();
        long_waiting(&w.t);
        w.t.control.tick();
        assert!(n.received().is_empty(), "old {old}: {:?}", n.received());
        assert_eq!(warnings(&w.t), json!(["key_revocation_undelivered"]));
    }
}

/// The newest events are lost, with the one that says a revocation waits; the
/// asset is still shown as revoked. The recovery tells the broker, once.
#[test]
fn a_recovery_finds_a_revocation_whose_events_were_lost() {
    for (from, outbox_left) in [
        (REVOKED, false),
        ("key.revocation.sent", false),
        (REVOKED, true),
    ] {
        let Some((w, n)) = with_the_broker_up() else {
            return;
        };
        n.up.store(false, SeqCst);
        revoke(&w);
        w.t.control.tick();
        let mut notes = Vec::new();
        let w = stopped(w, n, |env0| {
            let mut c = sql(&env0.url);
            if outbox_left {
                c.batch_execute("CREATE TABLE kept AS SELECT * FROM outbox")
                    .unwrap();
            }
            cut_from(&env0.url, first(&env0.url, from));
            if outbox_left {
                c.batch_execute("INSERT INTO outbox SELECT * FROM kept; DROP TABLE kept")
                    .unwrap();
            }
            assert!(env0.start().is_err());
            notes = run_recovery(env0);
        });
        let re_applied = format!("asset {}: revocation re-applied", w.model_b);
        assert!(notes.contains(&re_applied), "{notes:?}");
        // Whether the key was replaced since may have been among the lost
        // events: an operator looks, and nothing is sent.
        n.up.store(true, SeqCst);
        w.t.control.tick();
        long_waiting(&w.t);
        w.t.control.tick();
        assert_eq!(n.received().len(), 0, "cut from {from}");
        assert_eq!(warnings(&w.t), json!(["key_revocation_undelivered"]));
        let note = notes
            .iter()
            .find(|x| x.contains("resolve-revocation"))
            .expect("named");
        let message = note.split("(message ").nth(1).unwrap();
        let message = message.split(')').next().unwrap();
        w.t.control
            .resolve_revocation("operator-1", message)
            .unwrap();
        w.t.control.tick();
        assert_eq!(ready(&w.t), (200, json!({"ready": true})));
    }
}

/// The same for a revocation from before 0.3.7, whose only signed event says
/// that it waited: whether it did is lost with that event, and the recovery
/// tells the operator to look.
#[test]
fn a_recovery_names_old_revocations_it_cannot_judge() {
    let Some((w, n)) = with_the_broker_up() else {
        return;
    };
    n.up.store(false, SeqCst);
    revoke(&w);
    let w = stopped(w, n, as_0_3_6);
    w.t.control.checkpoint_audit().unwrap();
    let model = w.model_b.clone();
    let named = |notes: &[String]| {
        notes
            .iter()
            .any(|x| x.contains("in the key broker itself") && x.contains(&model))
    };
    stopped(w, n, |env0| {
        assert!(!named(&run_recovery(env0)));
        let waiting: i64 = sql(&env0.url)
            .query_one(
                "SELECT max(seq) FROM audit_events WHERE action = 'key.revocation.waiting'",
                &[],
            )
            .unwrap()
            .get(0);
        cut_from(&env0.url, waiting);
        assert!(env0.start().is_err());
        let notes = run_recovery(env0);
        assert!(named(&notes), "{notes:?}");
    });
}

/// A recovery does not send again what the signed events say was delivered.
#[test]
fn a_recovery_does_not_repeat_a_delivered_revocation() {
    let Some((w, n)) = with_the_broker_up() else {
        return;
    };
    revoke(&w);
    assert_eq!(n.received().len(), 1);
    let w = stopped(w, n, |env0| {
        let notes = run_recovery(env0);
        assert!(!notes.iter().any(|x| x.contains("re-applied")), "{notes:?}");
    });
    w.t.control.tick();
    assert_eq!(n.received().len(), 1);
}

/// An event from before events were signed, added by a database writer: it
/// links to the chain's end, and nothing else is known of it.
fn plant_old(url: &str, action: &str, asset: &str, refs: Value) {
    let mut c = sql(url);
    let r = c
        .query_one("SELECT seq, hash FROM audit_head", &[])
        .unwrap();
    let (seq, prev_hash): (i64, String) = (r.get(0), r.get(1));
    let mut e = AuditEvent {
        seq: seq + 1,
        event_id: "evt_planted".into(),
        at_us: 1_700_000_000_000_000,
        organization: Some("modelco".into()),
        actor: "usr_x".into(),
        action: action.into(),
        resource_type: "asset".into(),
        resource_id: asset.into(),
        project: None,
        result: Outcome::Succeeded,
        request_id: "r".into(),
        refs: serde_json::from_value(refs.clone()).unwrap(),
        prev_hash,
        hash: String::new(),
    };
    let mut hashed = b"encompute.audit-event.v1\0".to_vec();
    hashed.extend(encompute_verification::canonical::canonical_json(&e).unwrap());
    e.hash = encompute_verification::service::sha256_hex(&hashed);
    c.execute(
        "INSERT INTO audit_events (seq, event_id, at, organization_id, actor, action, resource_type, resource_id, result, request_id, refs, prev_hash, hash)
         VALUES ($1, $2, 'epoch'::timestamptz + interval '1700000000 seconds', $3, $4, $5, 'asset', $6, 'succeeded', 'r', $9, $7, $8)",
        &[&e.seq, &e.event_id, &e.organization, &e.actor, &e.action, &e.resource_id, &e.prev_hash, &e.hash, &refs],
    )
    .unwrap();
    c.execute(
        "UPDATE audit_head SET seq = $1, hash = $2",
        &[&e.seq, &e.hash],
    )
    .unwrap();
}

fn show_as(url: &str, asset: &str, status: &str) {
    let n = sql(url)
        .execute(
            "UPDATE assets SET status = $2 WHERE id = $1",
            &[&asset, &status],
        )
        .unwrap();
    assert_eq!(n, 1);
}

/// An unsigned event planted before the upgrade does not stand for a
/// revocation, also when the background work has meanwhile copied into the
/// anchor what the same writer put into the asset's row: the owner's
/// revocation happens, and the broker is told.
#[test]
fn a_planted_old_event_does_not_stand_for_a_revocation() {
    for rounds in [0, 1] {
        let Some((w, n)) = with_the_broker_up() else {
            return;
        };
        let model = w.model_b.clone();
        let w = stopped(w, n, |env0| {
            as_0_3_6(env0);
            plant_old(&env0.url, REVOKED, &model, json!({}));
        });
        show_as(&w.t.env0.url, &w.model_b, "revoked");
        for _ in 0..rounds {
            w.t.control.tick();
        }
        revoke(&w);
        w.t.control.tick();
        assert_eq!(n.received().len(), 1, "after {rounds} rounds");
    }
}

/// An asset is registered once: a second registration, planted before the
/// upgrade, changes nothing about the key it is known to have.
#[test]
fn a_planted_second_registration_is_ignored() {
    // It says that an asset with a key has none, and the row then loses it.
    let Some((w, n)) = with_the_broker_up() else {
        return;
    };
    let model = w.model_b.clone();
    let w = stopped(w, n, |env0| {
        as_0_3_6(env0);
        plant_old(
            &env0.url,
            "asset.registered",
            &model,
            json!({"kind": "model"}),
        );
    });
    sql(&w.t.env0.url)
        .execute("UPDATE assets SET key_ref = NULL WHERE id = $1", &[&model])
        .unwrap();
    revoke(&w);
    w.t.control.tick();
    long_waiting(&w.t);
    w.t.control.tick();
    assert_eq!(n.received().len(), 0);
    assert_eq!(
        ready(&w.t).1["warnings"],
        json!(["key_revocation_undelivered"])
    );
    // It says that an asset without a key has one, and the row then shows
    // that of another asset.
    let Some((w, n)) = with_the_broker_up() else {
        return;
    };
    let plain = w.t.ok(
        &w.b_owner,
        "POST",
        "/v1/assets",
        Some(json!({"organization": "modelco", "kind": "model", "name": "plain", "digest": "d".repeat(64)})),
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let w = stopped(w, n, |env0| {
        as_0_3_6(env0);
        plant_old(
            &env0.url,
            "asset.registered",
            &plain,
            json!({"kind": "model", "key_provider": "openbao-transit"}),
        );
    });
    sql(&w.t.env0.url)
        .execute(
            "UPDATE assets SET key_ref = (SELECT key_ref FROM assets WHERE id = $2) WHERE id = $1",
            &[&plain, &w.model_b],
        )
        .unwrap();
    w.t.ok(
        &w.b_owner,
        "POST",
        &format!("/v1/assets/{plain}/revoke"),
        None,
    );
    w.t.control.tick();
    long_waiting(&w.t);
    w.t.control.tick();
    assert_eq!(n.received().len(), 0, "another asset's key was revoked");
    assert_eq!(
        ready(&w.t).1["warnings"],
        json!(["key_revocation_undelivered"])
    );
}

/// An asset that only its row showed as revoked, before the upgrade or after
/// it: a recovery keeps it unusable, names it, and does not have its key
/// destroyed. When the owner revokes it, the broker is told.
#[test]
fn a_recovery_does_not_revoke_what_nobody_revoked() {
    for (old, status) in [
        (false, "revoked"),
        (false, "active"),
        (true, "revoked"),
        (true, "active"),
    ] {
        let Some((w, n)) = with_the_broker_up() else {
            return;
        };
        let model = w.model_b.clone();
        let url = w.t.env0.url.clone();
        show_as(&url, &model, "revoked");
        w.t.control.tick();
        let w = stopped(w, n, |env0| {
            if old {
                as_0_3_6(env0);
            }
        });
        w.t.ok(
            &w.b_owner,
            "POST",
            "/v1/assets",
            Some(json!({"organization": "modelco", "kind": "model", "name": "later", "digest": "e".repeat(64)})),
        );
        w.t.control.checkpoint_audit().unwrap();
        let mut notes = vec![];
        let w = stopped(w, n, |env0| {
            let last: i64 = sql(&env0.url)
                .query_one("SELECT seq FROM audit_head", &[])
                .unwrap()
                .get(0);
            cut_from(&env0.url, last);
            show_as(&env0.url, &model, status);
            assert!(env0.start().is_err());
            notes = run_recovery(env0);
        });
        assert!(
            notes
                .iter()
                .any(|x| x.contains(&model) && x.contains("no audit event says")),
            "{old} {status}: {notes:?}"
        );
        w.t.control.tick();
        assert_eq!(n.received().len(), 0, "{old} {status}");
        let shown: String = sql(&url)
            .query_one("SELECT status FROM assets WHERE id = $1", &[&model])
            .unwrap()
            .get(0);
        assert_eq!(shown, "revoked");
        revoke(&w);
        w.t.control.tick();
        assert_eq!(n.received().len(), 1, "{old} {status}: the owner's own");
        // From then on a recovery applies it again like any other.
        assert!(!w
            .t
            .control
            .anchor
            .snapshot()
            .revoked_unrecorded
            .contains(&model));
    }
}

/// A revoked asset whose row the restored database does not hold, or no
/// longer: the recovery names it, since its broker may still hold the key.
#[test]
fn a_recovery_names_a_revoked_asset_whose_row_is_missing() {
    let Some((w, n)) = with_the_broker_up() else {
        return;
    };
    n.up.store(false, SeqCst);
    revoke(&w);
    w.t.control.tick();
    let model = w.model_b.clone();
    let mut notes = vec![];
    stopped(w, n, |env0| {
        cut_from(&env0.url, first(&env0.url, REVOKED));
        sql(&env0.url)
            .execute("DELETE FROM assets WHERE id = $1", &[&model])
            .unwrap();
        assert!(env0.start().is_err());
        notes = run_recovery(env0);
    });
    assert!(
        notes
            .iter()
            .any(|x| x.contains(&model) && x.contains("in the key broker itself")),
        "{notes:?}"
    );
}

/// The signed event of a revocation that was rolled back, put into the chain
/// afterwards, does not stand for one: the owner's next revocation happens,
/// and the broker is told.
#[test]
fn a_rolled_back_revocation_does_not_stand_for_a_real_one() {
    let Some((w, n)) = with_the_broker_up() else {
        return;
    };
    let url = w.t.env0.url.clone();
    let e = {
        let mut c = w.t.control.db.conn().unwrap();
        let mut t = c.transaction().unwrap();
        let e = encompute_control::audit::append(
            &mut t,
            &w.t.control.signer,
            encompute_control::audit::AuditDraft::new(
                "usr_x",
                "r",
                REVOKED,
                "asset",
                &w.model_b,
                Outcome::Succeeded,
            )
            .org("modelco"),
        )
        .unwrap();
        t.batch_execute(
            "CREATE TABLE stolen AS SELECT * FROM audit_events WHERE action = 'asset.revoked'",
        )
        .unwrap();
        // Its row outlives the transaction; its place in the chain does not.
        t.execute("DELETE FROM audit_events WHERE seq = $1", &[&e.seq])
            .unwrap();
        t.execute(
            "UPDATE audit_head SET seq = $1, hash = $2",
            &[&(e.seq - 1), &e.prev_hash],
        )
        .unwrap();
        t.commit().unwrap();
        e
    };
    let mut c = sql(&url);
    c.batch_execute("INSERT INTO audit_events SELECT * FROM stolen; DROP TABLE stolen")
        .unwrap();
    c.execute(
        "UPDATE audit_head SET seq = $1, hash = $2",
        &[&e.seq, &e.hash],
    )
    .unwrap();
    show_as(&url, &w.model_b, "revoked");
    w.t.control.tick();
    revoke(&w);
    w.t.control.tick();
    assert_eq!(n.received().len(), 1);
    // Once is enough.
    let again = w.t.ok(
        &w.b_owner,
        "POST",
        &format!("/v1/assets/{}/revoke", w.model_b),
        None,
    );
    assert_eq!(again["already"], true);
}

/// The checkpoint owed for a revocation is still owed after a restart.
#[test]
fn a_restart_does_not_forget_an_owed_checkpoint() {
    let Some((w, n)) = with_the_broker_up() else {
        return;
    };
    n.up.store(false, SeqCst);
    w.t.control.checkpoint_audit().unwrap();
    let mut c = sql(&w.t.env0.url);
    c.batch_execute(
        "CREATE FUNCTION c() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'no'; END $$;
         CREATE TRIGGER c BEFORE INSERT ON audit_checkpoints FOR EACH ROW EXECUTE FUNCTION c()",
    )
    .unwrap();
    revoke(&w);
    let sent = first(&w.t.env0.url, "key.revocation.sent");
    assert!(w.t.control.anchor.snapshot().audit_seq < sent);
    let w = stopped(w, n, |_| ());
    c.batch_execute("DROP TRIGGER c ON audit_checkpoints")
        .unwrap();
    w.t.control.tick();
    assert!(w.t.control.anchor.snapshot().audit_seq >= sent);
}

/// The replacement is registered at once, under the same key name, while the
/// broker is down: its key is not destroyed.
#[test]
fn a_replacement_registered_at_once_keeps_its_key() {
    let Some((w, n)) = with_the_broker_up() else {
        return;
    };
    n.up.store(false, SeqCst);
    revoke(&w);
    w.t.ok(
        &w.b_owner,
        "POST",
        "/v1/assets",
        Some(
            json!({"organization": "modelco", "kind": "model", "name": "model-8", "digest": "c".repeat(64),
                   "key_ref": {"broker": "keybroker-modelco", "provider": "openbao-transit", "key_ref": "model-7", "key_version": 1}}),
        ),
    );
    n.up.store(true, SeqCst);
    let w = stopped(w, n, |_| ());
    w.t.control.tick();
    long_waiting(&w.t);
    w.t.control.tick();
    assert!(n.received().is_empty(), "{:?}", n.received());
    assert_eq!(warnings(&w.t), json!(["key_revocation_undelivered"]));
}

/// The usual order of a replacement: it is registered first, under the same
/// key name, and then the old asset is revoked. Its key is not destroyed
/// until it is revoked too.
#[test]
fn a_replacement_registered_before_the_revocation_keeps_its_key() {
    let Some((w, n)) = with_the_broker_up() else {
        return;
    };
    let new = w.t.ok(
        &w.b_owner,
        "POST",
        "/v1/assets",
        Some(
            json!({"organization": "modelco", "kind": "model", "name": "model-8", "digest": "c".repeat(64),
                   "key_ref": {"broker": "keybroker-modelco", "provider": "openbao-transit", "key_ref": "model-7", "key_version": 2}}),
        ),
    );
    revoke(&w);
    let w = stopped(w, n, |_| ());
    w.t.control.tick();
    long_waiting(&w.t);
    w.t.control.tick();
    assert!(n.received().is_empty(), "{:?}", n.received());
    assert_eq!(warnings(&w.t), json!(["key_revocation_undelivered"]));
    let new = new["id"].as_str().unwrap();
    w.t.ok(
        &w.b_owner,
        "POST",
        &format!("/v1/assets/{new}/revoke"),
        None,
    );
    w.t.control.tick();
    assert_eq!(n.received().len(), 2);
    assert_eq!(ready(&w.t), (200, json!({"ready": true})));
}

/// Events were lost, and with them the registration of a replacement. Its
/// row shows another key while the recovery runs, and then its own again:
/// the old revocation, delivered before or still waiting, is not sent.
#[test]
fn a_replacement_whose_registration_was_lost_keeps_its_key() {
    for delivered in [true, false] {
        let Some((w, n)) = with_the_broker_up() else {
            return;
        };
        n.up.store(delivered, SeqCst);
        revoke(&w);
        let sent = n.received().len();
        assert_eq!(sent, usize::from(delivered));
        let new = w.t.ok(
            &w.b_owner,
            "POST",
            "/v1/assets",
            Some(
                json!({"organization": "modelco", "kind": "model", "name": "model-8", "digest": "c".repeat(64),
                       "key_ref": {"broker": "keybroker-modelco", "provider": "openbao-transit", "key_ref": "model-7", "key_version": 2}}),
            ),
        )["id"]
            .as_str()
            .unwrap()
            .to_owned();
        w.t.control.checkpoint_audit().unwrap();
        let url = w.t.env0.url.clone();
        let named = |key: &str| {
            sql(&url)
                .execute(
                    "UPDATE assets SET key_ref = jsonb_set(key_ref, '{key_ref}', to_jsonb($2::text)) WHERE id = $1",
                    &[&new, &key],
                )
                .unwrap();
        };
        let w = stopped(w, n, |env0| {
            // The message's event, or only the registration after it.
            let from: i64 = sql(&env0.url)
                .query_one(
                    "SELECT max(seq) FROM audit_events WHERE action = $1",
                    &[&if delivered {
                        "key.revocation.sent"
                    } else {
                        "asset.registered"
                    }],
                )
                .unwrap()
                .get(0);
            cut_from(&env0.url, from);
            named("another");
            assert!(env0.start().is_err());
            run_recovery(env0);
        });
        n.up.store(true, SeqCst);
        w.t.control.tick();
        named("model-7");
        w.t.control.tick();
        long_waiting(&w.t);
        w.t.control.tick();
        assert_eq!(n.received().len(), sent, "delivered before: {delivered}");
        assert_eq!(warnings(&w.t), json!(["key_revocation_undelivered"]));
    }
}

/// An asset without a key whose registration was lost: one recovery revokes
/// it again and asks an operator about its key, a second one does not.
#[test]
fn a_recovery_applies_a_lost_revocation_once() {
    let Some((w, n)) = with_the_broker_up() else {
        return;
    };
    let id = w.t.ok(
        &w.b_owner,
        "POST",
        "/v1/assets",
        Some(json!({"organization": "modelco", "kind": "model", "name": "plain", "digest": "d".repeat(64)})),
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    w.t.ok(&w.b_owner, "POST", &format!("/v1/assets/{id}/revoke"), None);
    stopped(w, n, |env0| {
        let from: i64 = sql(&env0.url)
            .query_one(
                "SELECT seq FROM audit_events WHERE action = 'asset.registered' AND resource_id = $1",
                &[&id],
            )
            .unwrap()
            .get(0);
        cut_from(&env0.url, from);
        let first = run_recovery(env0);
        assert!(first.iter().any(|x| x.contains("re-applied")), "{first:?}");
        let second = run_recovery(env0);
        assert!(
            !second.iter().any(|x| x.contains("re-applied")),
            "{second:?}"
        );
        assert_eq!(events_of(&env0.url, REVOKED), 1);
    });
}

/// The state anchor fails at a revocation, and the owner tries again: one
/// message, and nobody is said to have changed the database.
#[test]
fn a_revocation_tried_again_accuses_nobody() {
    let Some((w, n)) = with_the_broker_up() else {
        return;
    };
    let dir = w.t.env0.anchor_dir.clone();
    let aside = dir.with_extension("aside");
    std::fs::rename(&dir, &aside).unwrap();
    std::fs::write(&dir, b"").unwrap();
    let path = format!("/v1/assets/{}/revoke", w.model_b);
    let (status, _) = w.t.call(&w.b_owner, "POST", &path, None);
    assert_ne!(status, 200);
    std::fs::rename(&dir, dir.with_extension("failed")).unwrap();
    std::fs::rename(&aside, &dir).unwrap();
    assert_eq!(w.t.ok(&w.b_owner, "POST", &path, None)["already"], true);
    w.t.control.tick();
    w.t.control.tick();
    assert_eq!(events_of(&w.t.env0.url, REVOKED), 1);
    assert_eq!(n.received().len(), 1);
    assert_eq!(ready(&w.t), (200, json!({"ready": true})));
    // The anchor holds it, so a restore from before it is found out.
    assert!(w.t.control.anchor.snapshot().revoked.contains(&w.model_b));
}

/// How many audit events of `action` there are.
fn events_of(url: &str, action: &str) -> i64 {
    sql(url)
        .query_one(
            "SELECT count(*) FROM audit_events WHERE action = $1",
            &[&action],
        )
        .unwrap()
        .get(0)
}

/// The database is still as 0.3.6 left it, with an asset that only its row
/// showed as revoked, and the recovery of 0.3.7 is the first thing that runs:
/// it names the asset too, and no key broker is told.
#[test]
fn a_recovery_before_the_first_start_revokes_nothing_nobody_revoked() {
    for status in ["active", "revoked"] {
        for lost in [false, true] {
            let Some((w, n)) = with_the_broker_up() else {
                return;
            };
            let model = w.model_b.clone();
            let url = w.t.env0.url.clone();
            let user: String = sql(&url)
                .query_one(
                    "SELECT id FROM users WHERE status = 'active' ORDER BY created_at DESC LIMIT 1",
                    &[],
                )
                .unwrap()
                .get(0);
            w.t.control.checkpoint_audit().unwrap();
            let mut notes = vec![];
            let w = stopped(w, n, |env0| {
                as_0_3_6(env0);
                let signer = ServiceSigner::from_seed("control-plane", &env0.seed).unwrap();
                let store =
                    encompute_control::anchor::DirAnchor::new(env0.anchor_dir.clone()).unwrap();
                let (a, _) =
                    encompute_control::anchor::Anchor::open(Box::new(store), &signer).unwrap();
                a.update(&signer, |a| {
                    a.revoked.insert(model.clone());
                    // Makes the start fail when the row shows the asset as
                    // revoked.
                    a.disabled_users.insert(user.clone());
                })
                .unwrap();
                show_as(&url, &model, status);
                if lost {
                    let last: i64 = sql(&url)
                        .query_one("SELECT seq FROM audit_head", &[])
                        .unwrap()
                        .get(0);
                    cut_from(&url, last);
                }
                assert!(env0.start().is_err());
                // The operator read it from the backup: this end of the chain
                // is not anchored when events were lost.
                let r = sql(&url)
                    .query_one("SELECT seq, hash FROM audit_head", &[])
                    .unwrap();
                notes = try_recovery_with(env0, Some(&(r.get(0), r.get(1)))).unwrap();
            });
            w.t.control.tick();
            long_waiting(&w.t);
            w.t.control.tick();
            assert_eq!(n.received().len(), 0, "{status} {lost}: {notes:?}");
            assert!(
                notes
                    .iter()
                    .any(|x| x.contains(&model) && x.contains("no audit event")),
                "{status} {lost}: {notes:?}"
            );
            let marked =
                w.t.control
                    .anchor
                    .snapshot()
                    .revoked_unrecorded
                    .contains(&model);
            // With events lost, it may have been a real one: an operator looks.
            assert_eq!(marked, !lost, "{status}");
            if lost {
                if status == "active" {
                    assert_eq!(warnings(&w.t), json!(["key_revocation_undelivered"]));
                }
                continue;
            }
            revoke(&w);
            w.t.control.tick();
            assert_eq!(n.received().len(), 1, "{status}: the owner's own");
        }
    }
}

/// However many messages are held back for a key broker, one that can be sent
/// is; and the held ones are when nothing holds them back any more.
#[test]
fn held_messages_do_not_keep_others_from_the_broker() {
    let Some((w, n)) = with_the_broker_up() else {
        return;
    };
    let ids: Vec<String> = (0..=100).map(|i| with_key(&w, i, "shared")).collect();
    let revoke_one = |id: &str| revoke_at(&w.t, &w, id);
    for id in &ids[1..] {
        revoke_one(id);
    }
    w.t.control.tick();
    assert_eq!(n.received().len(), 0);
    revoke_one(&w.model_b);
    w.t.control.tick();
    assert_eq!(n.received().len(), 1, "the one with a key of its own");
    revoke_one(&ids[0]);
    for _ in 0..4 {
        w.t.control.tick();
    }
    assert_eq!(n.received().len(), 102);
}

/// A recovery that lost events left a revocation to an operator. A second
/// one, that loses none and applies it again, does so too.
#[test]
fn a_second_recovery_leaves_the_key_to_an_operator_too() {
    let Some((w, n)) = with_the_broker_up() else {
        return;
    };
    let url = w.t.env0.url.clone();
    let model = w.model_b.clone();
    revoke(&w);
    w.t.control.tick();
    assert_eq!(n.received().len(), 1);
    let sent = first(&url, "key.revocation.sent");
    let w = stopped(w, n, |env0| {
        cut_from(&url, sent);
        run_recovery(env0);
    });
    w.t.control.tick();
    let mut notes = vec![];
    let w = stopped(w, n, |env0| {
        show_as(&url, &model, "active");
        assert!(env0.start().is_err());
        notes = run_recovery(env0);
    });
    w.t.control.tick();
    assert_eq!(n.received().len(), 1, "{notes:?}");
    assert!(
        notes
            .iter()
            .any(|x| x.contains(&model) && x.contains("resolve-revocation")),
        "{notes:?}"
    );
    long_waiting(&w.t);
    w.t.control.tick();
    assert_eq!(warnings(&w.t), json!(["key_revocation_undelivered"]));
}

/// An asset that only its row shows as revoked is named in the log once it
/// has been for a minute; one that its owner revoked is not.
#[test]
fn an_asset_revoked_by_its_row_only_is_named() {
    let Some((w, _)) = with_the_broker_up() else {
        return;
    };
    let other = w.t.ok(
        &w.b_owner,
        "POST",
        "/v1/assets",
        Some(json!({"organization": "modelco", "kind": "model", "name": "other", "digest": "e".repeat(64)})),
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    revoke(&w);
    show_as(&w.t.env0.url, &other, "revoked");
    w.t.control.tick();
    assert!(w.t.control.unrecorded_named().is_empty());
    w.t.control.unrecorded_waited();
    w.t.control.tick();
    assert_eq!(w.t.control.unrecorded_named(), [other]);
}

/// Model number `i`, registered with the key `key`.
fn with_key(w: &World, i: usize, key: &str) -> String {
    with_key_at(w, i, "keybroker-modelco", key)
}

fn with_key_at(w: &World, i: usize, broker: &str, key: &str) -> String {
    let v = w.t.ok(
        &w.b_owner,
        "POST",
        "/v1/assets",
        Some(
            json!({"organization": "modelco", "kind": "model", "name": format!("part-{i}"),
                    "digest": format!("{i:064x}"),
                    "key_ref": {"broker": broker, "provider": "openbao-transit",
                                "key_ref": key, "key_version": 1}}),
        ),
    );
    v["id"].as_str().unwrap().to_owned()
}

/// The owner revokes `id` through the control plane `t`.
fn revoke_at(t: &T, w: &World, id: &str) {
    t.ok(&w.b_owner, "POST", &format!("/v1/assets/{id}/revoke"), None);
}

/// However many messages were damaged in the database, a sound one arrives.
#[test]
fn damaged_messages_do_not_keep_others_from_the_broker() {
    // The last is a number that the database can hold and nobody can read.
    for (what, value) in [
        ("{payload,key_version}", "7"),
        ("{message_id}", "7"),
        ("{more}", "1e1000"),
    ] {
        let Some((w, n)) = with_the_broker_up() else {
            return;
        };
        n.up.store(false, SeqCst);
        for i in 0..100 {
            let id = with_key(&w, i, &format!("k-{i}"));
            revoke_at(&w.t, &w, &id);
        }
        sql(&w.t.env0.url)
            .execute(
                "UPDATE outbox SET envelope = jsonb_set(envelope, $1::text::text[], $2::text::jsonb), attempts = -1",
                &[&what, &value],
            )
            .unwrap();
        let w = stopped(w, n, |_| ());
        n.up.store(true, SeqCst);
        revoke(&w);
        for _ in 0..3 {
            w.t.control.tick();
        }
        assert_eq!(n.received().len(), 1, "{what}");
    }
}

/// A message that was held back can be sent now. Messages that the broker
/// refuses, however many another process queued meanwhile, do not keep it back.
#[test]
fn refused_messages_do_not_keep_others_from_the_broker() {
    let Some((w, n)) = with_the_broker_up() else {
        return;
    };
    let p2 = start_with(&w.t.env0, Net::new(Duration::ZERO));
    let keep = with_key(&w, 1000, "shared");
    let old = with_key(&w, 1001, "shared");
    revoke_at(&w.t, &w, &old);
    w.t.control.tick();
    assert_eq!(n.received().len(), 0);
    let bad: Vec<String> = (0..150)
        .map(|i| with_key(&w, i, &format!("bad-{i}")))
        .collect();
    p2.control.tick();
    for id in &bad {
        revoke_at(&p2, &w, id);
    }
    revoke_at(&p2, &w, &keep);
    for _ in 0..3 {
        w.t.control.tick();
    }
    assert!(n
        .received()
        .iter()
        .any(|(_, m)| m.payload["asset"] == json!(old)));
}

/// Registered through one control plane, revoked at once through another (an
/// old one that still runs while a new one starts): the broker is told.
#[test]
fn an_asset_registered_by_another_process_is_revoked_in_full() {
    let Some((w, _)) = with_the_broker_up() else {
        return;
    };
    let n = Net::new(Duration::ZERO);
    n.up.store(true, SeqCst);
    let p2 = start_with(&w.t.env0, n);
    let id = with_key(&w, 1, "new");
    revoke_at(&p2, &w, &id);
    p2.control.tick();
    assert_eq!(n.received().len(), 1);
}

/// The name of an asset's key broker is any text: one that cannot be a
/// reference in an audit event (0.3.6 wrote none for it) stops neither the
/// owner's revocation nor a recovery that applies it again, whoever put it
/// there. The revocation is reported, as no such broker has an address.
#[test]
fn a_broker_name_that_is_no_identifier_does_not_stop_a_revocation() {
    let names = ["Key Broker", "schlüssel", "kb,1", "https://kb/?a=1&b=%20"];
    let Some((w, n)) = with_the_broker_up() else {
        return;
    };
    let mut ids: Vec<String> = names
        .iter()
        .enumerate()
        .map(|(i, name)| with_key_at(&w, i, name, &format!("k-{i}")))
        .collect();
    ids.push(with_key(&w, 9, "k-9"));
    let url = w.t.env0.url.clone();
    sql(&url)
        .execute(
            "UPDATE assets SET key_ref = jsonb_set(key_ref, '{broker}', '\"x y\"') WHERE id = $1",
            &[&ids[4]],
        )
        .unwrap();
    for id in &ids {
        revoke_at(&w.t, &w, id);
    }
    w.t.control.tick();
    assert!(n.received().is_empty());
    let anchored = w.t.control.anchor.snapshot().revoked;
    assert!(ids.iter().all(|id| anchored.contains(id)));
    long_waiting(&w.t);
    w.t.control.tick();
    assert_eq!(warnings(&w.t), json!(["key_revocation_undelivered"]));
    // A backup from before the revocations.
    let before: i64 = first(&url, "asset.revoked") - 1;
    let w = stopped(w, n, |env0| {
        cut_from(&url, before + 1);
        for id in &ids {
            show_as(&url, id, "active");
        }
        assert!(env0.start().is_err());
        try_recovery_with(env0, None).unwrap();
    });
    let status = |id: &String| -> String {
        sql(&url)
            .query_one("SELECT status FROM assets WHERE id = $1", &[id])
            .unwrap()
            .get(0)
    };
    assert!(ids.iter().all(|id| status(id) == "revoked"));
    drop(w);
}

/// However many addresses the rows have that someone put into the outbox, a
/// revocation is sent, and its owner does not wait for them.
#[test]
fn rows_with_an_address_each_do_not_hold_up_a_revocation() {
    let Some((w, n)) = with_the_broker_up() else {
        return;
    };
    n.up.store(false, SeqCst);
    let id = with_key(&w, 1, "k-1");
    revoke_at(&w.t, &w, &id);
    sql(&w.t.env0.url)
        .batch_execute(
            "INSERT INTO outbox (message_id, recipient, url, envelope, attempts, created_at)
             SELECT 'msg_planted_' || i, m.recipient, 'http://10.0.0.1/' || i, m.envelope, -1,
                    m.created_at - interval '1 day'
               FROM (SELECT * FROM outbox LIMIT 1) m, generate_series(1, 50000) i",
        )
        .unwrap();
    let w = stopped(w, n, |_| ());
    n.up.store(true, SeqCst);
    let began = std::time::Instant::now();
    revoke(&w);
    let took = began.elapsed();
    println!("the owner waited {took:?}");
    assert_eq!(n.received().len(), 2);
    assert!(took < Duration::from_secs(30), "{took:?}");
}

/// Nor do large ones: what no signed event mentions is not read before the
/// revocations are sent, nor while an owner waits, and never if it is larger
/// than any message.
#[test]
fn large_unknown_rows_do_not_hold_up_a_revocation() {
    let Some((w, n)) = with_the_broker_up() else {
        return;
    };
    n.up.store(false, SeqCst);
    let id = with_key(&w, 1, "k-1");
    revoke_at(&w.t, &w, &id);
    sql(&w.t.env0.url)
        .batch_execute(
            "INSERT INTO outbox (message_id, recipient, url, envelope, attempts, created_at)
             SELECT 'msg_planted_' || i, m.recipient, 'http://10.0.0.1/' || i,
                    jsonb_set(m.envelope, '{payload}', to_jsonb(repeat('x', 4000000))), -1,
                    m.created_at - interval '1 day'
               FROM (SELECT * FROM outbox LIMIT 1) m, generate_series(1, 150) i",
        )
        .unwrap();
    n.up.store(true, SeqCst);
    // The broker failed once, and the planted recipients never did.
    let began = std::time::Instant::now();
    let _ = w.t.control.deliver_outbox();
    println!("a round took {:?}", began.elapsed());
    assert_eq!(n.received().len(), 1);
    let began = std::time::Instant::now();
    revoke(&w);
    println!("the owner waited {:?}", began.elapsed());
    assert_eq!(n.received().len(), 2);
    assert!(began.elapsed() < Duration::from_secs(5));
}

/// Revocations that 0.3.6 made no message for (its broker's account was
/// disabled), or whose message cannot be read any more: the first command of
/// 0.3.7, a start or a recovery, names each, and nothing is sent, as the key
/// may have been replaced. The warning stays, over a restart too, until an
/// operator has dealt with it. One that was delivered, and an asset that only
/// its row shows as revoked, are not named so.
#[test]
fn revocations_an_earlier_release_never_queued_are_reported() {
    for recover_first in [false, true] {
        let Some((w, n)) = with_the_broker_up() else {
            return;
        };
        let delivered = with_key(&w, 0, "k-delivered");
        revoke_at(&w.t, &w, &delivered);
        w.t.control.tick();
        assert_eq!(n.received().len(), 1);
        n.up.store(false, SeqCst);
        let (none, damaged) = (with_key(&w, 1, "k-none"), with_key(&w, 2, "k-damaged"));
        let by_row = with_key(&w, 3, "k-row");
        for id in [&none, &damaged] {
            revoke_at(&w.t, &w, id);
        }
        w.t.control.checkpoint_audit().unwrap();
        let mut w = stopped(w, n, |env0| {
            as_0_3_6(env0);
            let mut c = sql(&env0.url);
            for q in [
                "DELETE FROM outbox WHERE envelope->'payload'->>'asset' = $1",
                "UPDATE outbox SET envelope = '{}' WHERE envelope->'payload'->>'asset' = $1",
            ]
            .iter()
            .zip([&none, &damaged])
            {
                assert_eq!(c.execute(*q.0, &[q.1]).unwrap(), 1);
            }
            show_as(&env0.url, &by_row, "revoked");
            if recover_first {
                // As the command does.
                let db = encompute_control::db::Db::connect(&env0.url).unwrap();
                db.migrate().unwrap();
                run_recovery(env0);
            }
        });
        n.up.store(true, SeqCst);
        let named = |url: &str| -> Vec<(String, String)> {
            sql(url)
                .query(
                    "SELECT resource_id, refs->>'message' FROM audit_events
                      WHERE action = 'key.revocation.waiting' AND refs ? 'never_queued'
                        AND signature IS NOT NULL ORDER BY resource_id",
                    &[],
                )
                .unwrap()
                .iter()
                .map(|r| (r.get(0), r.get(1)))
                .collect()
        };
        let url = w.t.env0.url.clone();
        let was = named(&url);
        let mut want = [none, damaged];
        want.sort();
        let assets: Vec<&String> = was.iter().map(|(a, _)| a).collect();
        assert_eq!(assets, want.iter().collect::<Vec<_>>(), "{recover_first}");
        for _ in 0..2 {
            w.t.control.tick();
            long_waiting(&w.t);
            w.t.control.tick();
            assert!(warnings(&w.t)
                .as_array()
                .unwrap()
                .contains(&json!("key_revocation_undelivered")));
            w = stopped(w, n, |_| ());
            assert_eq!(named(&url), was, "named once");
        }
        assert_eq!(n.received().len(), 1, "sent without an operator");
        for (_, message) in &was {
            w.t.control.resolve_revocation("op", message).unwrap();
        }
        sql(&url)
            .execute("DELETE FROM outbox WHERE envelope = '{}'", &[])
            .unwrap();
        w.t.control.tick();
        let w = stopped(w, n, |_| ());
        w.t.control.tick();
        assert_eq!(
            ready(&w.t),
            (200, json!({"ready": true})),
            "{recover_first}"
        );
        assert_eq!(n.received().len(), 1);
    }
}

/// Requests and the background thread deliver at the same time: a message is
/// sent once, and its delivery recorded once.
#[test]
fn a_message_is_sent_once_however_many_deliver() {
    let Some((w, n)) = with_the_broker_up() else {
        return;
    };
    n.up.store(false, SeqCst);
    for i in 0..3 {
        let id = with_key(&w, i, &format!("slow-{i}"));
        revoke_at(&w.t, &w, &id);
    }
    // As if it never failed: a broker that does is given a pause.
    let w = stopped(w, n, |_| ());
    n.up.store(true, SeqCst);
    let control = &w.t.control;
    std::thread::scope(|s| {
        for i in 0..6 {
            s.spawn(move || {
                std::thread::sleep(Duration::from_millis(i * 150));
                control.deliver_outbox().unwrap();
            });
        }
    });
    control.deliver_outbox().unwrap();
    let mut got: Vec<String> = n
        .received()
        .into_iter()
        .map(|(_, m)| m.message_id)
        .collect();
    got.sort();
    let mut recorded = events(&w.t.env0.url, "key.revocation.delivered");
    recorded.sort();
    assert_eq!(got.len(), 3, "{got:?}");
    assert_eq!(recorded, got);
}

/// What the test `name` logs, run by itself with the variable `child` set.
/// `None` without a database.
fn log_of(name: &str, child: &str) -> Option<String> {
    std::env::var_os("ENCOMPUTE_TEST_DATABASE_URL")?;
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name, "--nocapture"])
        .env(child, "1")
        .output()
        .unwrap();
    let log = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(out.status.success(), "{log}");
    Some(log)
}

/// Each start names a revocation that 0.3.6 made no message for, once, with
/// the message that the audit trail has and an active asset that uses the same
/// key, until an operator has dealt with it.
#[test]
fn each_start_names_a_revocation_that_was_never_queued() {
    const CHILD: &str = "ENCOMPUTE_TEST_NEVER_QUEUED_LOG";
    if std::env::var_os(CHILD).is_some() {
        let Some((w, n)) = with_the_broker_up() else {
            return;
        };
        n.up.store(false, SeqCst);
        let (gone, used) = (with_key(&w, 0, "shared"), with_key(&w, 1, "shared"));
        revoke_at(&w.t, &w, &gone);
        let mut w = stopped(w, n, |env0| {
            as_0_3_6(env0);
            sql(&env0.url).batch_execute("DELETE FROM outbox").unwrap();
        });
        let message = events(&w.t.env0.url, "key.revocation.waiting").remove(0);
        eprintln!("WANT {gone} {used} {message}");
        for i in 0..3 {
            eprintln!("START {i}");
            w.t.control.tick();
            w.t.control.tick();
            if i == 1 {
                w.t.control.resolve_revocation("op", &message).unwrap();
            }
            w = stopped(w, n, |_| ());
        }
        return;
    }
    let Some(log) = log_of("each_start_names_a_revocation_that_was_never_queued", CHILD) else {
        return;
    };
    let want = log.lines().find_map(|l| l.strip_prefix("WANT ")).unwrap();
    let want: Vec<&str> = want.split(' ').collect();
    let said: Vec<Vec<&str>> = log
        .split("START ")
        .skip(1)
        .map(|x| {
            x.lines()
                .filter(|l| l.contains("\"key_revocation_never_queued\""))
                .collect()
        })
        .collect();
    let counts: Vec<usize> = said.iter().map(Vec::len).collect();
    assert_eq!(counts, [1, 1, 0], "{log}");
    let l: Value = serde_json::from_str(said[0][0]).unwrap();
    assert_eq!(
        [&l["asset"], &l["other_asset"], &l["message"]],
        [want[0], want[1], want[2]]
    );
    assert_eq!(
        (&l["key"], &l["key_version"]),
        (&json!("shared"), &json!("1"))
    );
}

/// Also after a recovery that lost events, which holds back what waits. The
/// asset named beside it is the one that uses the same version of the key, if
/// there is one. A key that was changed in the database since the first start
/// is not named: an operator would revoke another one.
#[test]
fn what_is_said_of_a_never_queued_revocation_can_be_relied_on() {
    const CHILD: &str = "ENCOMPUTE_TEST_NEVER_QUEUED_KEY";
    if std::env::var_os(CHILD).is_some() {
        let Some((w, n)) = with_the_broker_up() else {
            return;
        };
        n.up.store(false, SeqCst);
        let gone = with_key(&w, 0, "shared");
        let same = with_key(&w, 1, "shared");
        // IDs are random: until one with another version comes first.
        for i in 2..60 {
            let v = w.t.ok(
                &w.b_owner,
                "POST",
                "/v1/assets",
                Some(
                    json!({"organization": "modelco", "kind": "model", "name": format!("part-{i}"),
                            "digest": format!("{i:064x}"),
                            "key_ref": {"broker": "keybroker-modelco", "provider": "openbao-transit",
                                        "key_ref": "shared", "key_version": 2}}),
                ),
            );
            if v["id"].as_str().unwrap() < same.as_str() {
                break;
            }
        }
        revoke_at(&w.t, &w, &gone);
        eprintln!("SAME {same}");
        let w = stopped(w, n, |env0| {
            as_0_3_6(env0);
            sql(&env0.url).batch_execute("DELETE FROM outbox").unwrap();
        });
        w.t.control.tick();
        with_key(&w, 90, "k-later");
        w.t.control.checkpoint_audit().unwrap();
        let url = w.t.env0.url.clone();
        let last: i64 = sql(&url)
            .query_one("SELECT max(seq) FROM audit_events", &[])
            .unwrap()
            .get(0);
        let w = stopped(w, n, |env0| {
            cut_from(&url, last);
            run_recovery(env0);
        });
        eprintln!("START recovered");
        w.t.control.tick();
        let w = stopped(w, n, |env0| {
            sql(&env0.url)
                .execute(
                    "UPDATE assets SET key_ref = jsonb_set(key_ref, '{key_ref}', '\"k-victim\"') WHERE id = $1",
                    &[&gone],
                )
                .unwrap();
        });
        eprintln!("START changed");
        w.t.control.tick();
        return;
    }
    let Some(log) = log_of(
        "what_is_said_of_a_never_queued_revocation_can_be_relied_on",
        CHILD,
    ) else {
        return;
    };
    let same = log.lines().find_map(|l| l.strip_prefix("SAME ")).unwrap();
    let said: Vec<Value> = log
        .split("START ")
        .skip(1)
        .map(|x| {
            let l: Vec<&str> = x
                .lines()
                .filter(|l| l.contains("\"key_revocation_never_queued\""))
                .collect();
            assert_eq!(l.len(), 1, "{log}");
            serde_json::from_str(l[0]).unwrap()
        })
        .collect();
    assert_eq!(said.len(), 2);
    assert_eq!(said[0]["other_asset"], json!(same));
    assert_eq!(said[0]["key"], json!("shared"));
    assert!(said[1].get("key").is_none(), "{}", said[1]);
    let action = said[1]["action"].as_str().unwrap();
    assert!(action.contains("Somebody changed it"), "{action}");
    assert_eq!(said[1]["message"], said[0]["message"]);
}

/// A changed row does not hide another asset that a signed event shows with the
/// key of a revocation that was never queued.
#[test]
fn a_changed_row_does_not_hide_the_other_asset_of_a_never_queued_revocation() {
    const CHILD: &str = "ENCOMPUTE_TEST_NEVER_QUEUED_HIDDEN";
    if std::env::var_os(CHILD).is_some() {
        let Some((w, n)) = with_the_broker_up() else {
            return;
        };
        n.up.store(false, SeqCst);
        let gone = with_key(&w, 0, "shared");
        revoke_at(&w.t, &w, &gone);
        let w = stopped(w, n, |env0| {
            as_0_3_6(env0);
            sql(&env0.url).batch_execute("DELETE FROM outbox").unwrap();
        });
        let later = with_key(&w, 1, "shared");
        eprintln!("LATER {later}");
        let w = stopped(w, n, |env0| {
            sql(&env0.url)
                .execute(
                    "UPDATE assets SET key_ref = jsonb_set(key_ref, '{key_ref}', '\"other\"') WHERE id = $1",
                    &[&later],
                )
                .unwrap();
        });
        eprintln!("START hidden");
        w.t.control.tick();
        return;
    }
    let Some(log) = log_of(
        "a_changed_row_does_not_hide_the_other_asset_of_a_never_queued_revocation",
        CHILD,
    ) else {
        return;
    };
    let later = log.lines().find_map(|l| l.strip_prefix("LATER ")).unwrap();
    let said: Value = log
        .split("START ")
        .nth(1)
        .unwrap()
        .lines()
        .find(|l| l.contains("\"key_revocation_never_queued\""))
        .map(|l| serde_json::from_str(l).unwrap())
        .unwrap_or_else(|| panic!("{log}"));
    assert_eq!(said["other_asset_in_audit_trail"], json!(later));
    assert!(said.get("other_asset").is_none(), "{said}");
}

/// The log names every message that cannot be read, once, and the asset of a
/// revocation that did not get through. (The test runs itself to read what is
/// logged.)
#[test]
fn the_log_names_each_message_that_does_not_get_through() {
    const CHILD: &str = "ENCOMPUTE_TEST_DELIVERY_LOG";
    if std::env::var_os(CHILD).is_some() {
        let Some((w, n)) = with_the_broker_up() else {
            return;
        };
        n.up.store(false, SeqCst);
        queue(&w.t.env0, "damaged-1", "http://good", Some(json!({})));
        queue(&w.t.env0, "damaged-2", "http://good", Some(json!("text")));
        revoke(&w);
        eprintln!("ASSET {}", w.model_b);
        for _ in 0..3 {
            w.t.control.tick();
        }
        return;
    }
    let Some(log) = log_of(
        "the_log_names_each_message_that_does_not_get_through",
        CHILD,
    ) else {
        return;
    };
    for id in ["damaged-1", "damaged-2"] {
        let said = log
            .lines()
            .filter(|l| l.contains("\"outbox_unreadable\"") && l.contains(id))
            .count();
        assert_eq!(said, 1, "{id}: {log}");
    }
    let asset = log.lines().find_map(|l| l.strip_prefix("ASSET ")).unwrap();
    assert!(
        log.lines()
            .any(|l| l.contains("\"outbox_retry\"") && l.contains(asset)),
        "{log}"
    );
}
