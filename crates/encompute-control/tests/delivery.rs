//! Key revocations reach their key broker: however long it was away,
//! whatever else is in the outbox, and somebody is told when they do not.

mod common;

use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use common::*;
use encompute_control::control::STALLED_AFTER;
use encompute_control::model::MessageEnvelope;
use encompute_control::transport::{seal, MessageTransport};
use encompute_verification::service::{now, open, ServiceSigner};
use serde_json::{json, Value};

const REVOKED: &str = "asset.revoked";

/// Brokers that are down (after `delay`) until `up`; one whose URL says
/// "good" never is.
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
        if self.up.load(SeqCst) || url.contains("good") {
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
