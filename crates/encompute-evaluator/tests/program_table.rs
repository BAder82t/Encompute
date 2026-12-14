//! The program table is bounded (INV-441): at most `max_programs` uploaded
//! programs, each dropped after `max_idle` without use, least recently used
//! first. An evicted program fails closed with the existing "program not
//! loaded" error (ENC1701-class `WrongProgram`); it never runs as another
//! program, and uploading it again restores it.

use std::path::PathBuf;
use std::time::Duration;

use encompute_backend::{CkksClient, MockClient, MockConfig};
use encompute_evaluator::engine::{Engine, Local};
use encompute_evaluator::pool::Pool;
use encompute_evaluator::progtable::ProgramLimits;
use encompute_evaluator::{BackendKind, Backends, EvaluatorSession};
use encompute_ir::{Builder, Code, Program, Range, Shape};
use encompute_protocol::{sha256_hex, Envelope, Header, Kind};

fn program(w0: f64) -> Program {
    let mut b = Builder::new("t", 1e-3).unwrap();
    let x = b
        .input("x", Shape::Vector(4), Range::new(-1.0, 1.0))
        .unwrap();
    let w = b
        .constant(Shape::Vector(4), vec![w0, -1.0, 0.25, 2.0])
        .unwrap();
    let d = b.dot(w, x).unwrap();
    b.output("d", d).unwrap();
    b.finish().unwrap()
}

struct Prog {
    eir: String,
    pid: String,
    keys: Vec<u8>,
    key_id: String,
    request: Vec<u8>,
}

fn prog(w0: f64) -> Prog {
    let p = program(w0);
    let local = EvaluatorSession::new(p.clone(), BackendKind::Mock).unwrap();
    let c = local.compiled().ckks().unwrap();
    let ids = local.ids().clone();
    let client = MockClient::new(
        &c.params,
        &c.plan.rotations,
        MockConfig {
            seed: 5,
            noise: false,
        },
    );
    let payload = client.evaluation_keys().unwrap();
    let key_id = sha256_hex(&payload);
    let header = |kind: Kind| Header {
        kind,
        scheme: "CKKS".into(),
        backend: "mock".into(),
        backend_version: "0".into(),
        parameter_set_id: ids.parameter_set_id.clone(),
        program_id: matches!(kind, Kind::Inputs).then(|| ids.program_id.clone()),
        key_id: Some(key_id.clone()),
        items: vec![],
    };
    let keys = Envelope::new(header(Kind::EvaluationKeys), vec![("keys".into(), payload)]).encode();
    let ct = client
        .encrypt(&c.plan.encode_input(0, &[0.1, 0.5, -0.5, 0.25]))
        .unwrap();
    let request = Envelope::new(header(Kind::Inputs), vec![("x".into(), ct)]).encode();
    Prog {
        eir: p.to_string(),
        pid: ids.program_id,
        keys,
        key_id,
        request,
    }
}

fn limits(max_programs: usize) -> ProgramLimits {
    ProgramLimits {
        max_programs,
        max_idle: None,
    }
}

fn ids(e: &dyn Engine) -> Vec<String> {
    e.programs().into_iter().map(|p| p.program_id).collect()
}

#[test]
fn the_count_bound_evicts_the_least_recently_used_program() {
    let (a, b, c) = (prog(0.5), prog(0.6), prog(0.7));
    let e = Local::with_limits(Backends::MOCK, limits(2));
    e.add_program(&a.eir).unwrap();
    e.add_program(&b.eir).unwrap();
    // A job on `a` makes `b` the least recently used.
    e.register_keys(&a.pid, &a.keys).unwrap();
    e.execute(&a.pid, &a.request).unwrap();
    e.add_program(&c.eir).unwrap();
    let mut want = vec![a.pid.clone(), c.pid.clone()];
    want.sort();
    assert_eq!(ids(&e), want);
    assert_eq!(e.program_stats().loaded, 2);
    assert_eq!(e.program_stats().evictions, 1);
}

/// Adversarial: exceed the bound, then use the evicted program's ID. It
/// fails closed with the existing error and never runs another program, even
/// with its own valid request and keys.
#[test]
fn an_evicted_program_fails_closed_and_runs_nothing_else() {
    let (a, b) = (prog(0.5), prog(0.6));
    let e = Local::with_limits(Backends::MOCK, limits(1));
    e.add_program(&a.eir).unwrap();
    e.register_keys(&a.pid, &a.keys).unwrap();
    e.execute(&a.pid, &a.request).unwrap();
    e.add_program(&b.eir).unwrap();
    assert_eq!(ids(&e), vec![b.pid.clone()]);
    for r in [
        e.execute(&a.pid, &a.request).map(|_| ()),
        e.register_keys(&a.pid, &a.keys).map(|_| ()),
        e.has_key(&a.pid, &a.key_id).map(|_| ()),
    ] {
        assert_eq!(r.unwrap_err().code, Code::WrongProgram);
    }
    // The evicted program's request does not run as the resident program.
    e.register_keys(&b.pid, &b.keys).unwrap();
    assert!(e.execute(&b.pid, &a.request).is_err());
    // Uploading it again restores it (and evicts the other).
    e.add_program(&a.eir).unwrap();
    e.register_keys(&a.pid, &a.keys).unwrap();
    e.execute(&a.pid, &a.request).unwrap();
    assert_eq!(ids(&e), vec![a.pid.clone()]);
}

#[test]
fn an_idle_program_is_dropped_after_the_age_bound() {
    let a = prog(0.5);
    let e = Local::with_limits(
        Backends::MOCK,
        ProgramLimits {
            max_programs: 8,
            max_idle: Some(Duration::from_millis(300)),
        },
    );
    e.add_program(&a.eir).unwrap();
    assert_eq!(ids(&e).len(), 1);
    std::thread::sleep(Duration::from_millis(500));
    assert!(ids(&e).is_empty());
    assert_eq!(
        e.execute(&a.pid, &a.request).unwrap_err().code,
        Code::WrongProgram
    );
}

#[test]
fn re_uploading_a_loaded_program_keeps_one_entry() {
    let a = prog(0.5);
    let e = Local::with_limits(Backends::MOCK, limits(2));
    for _ in 0..5 {
        e.add_program(&a.eir).unwrap();
    }
    assert_eq!(ids(&e), vec![a.pid.clone()]);
    assert_eq!(e.program_stats().evictions, 0);
}

#[test]
fn the_default_bounds_are_finite() {
    let d = ProgramLimits::default();
    assert!(d.max_programs >= 1 && d.max_programs < 100_000);
    assert!(d.max_idle.is_some());
}

#[test]
fn limits_come_from_the_environment() {
    let env = |k: &str| match k {
        "ENCOMPUTE_MAX_PROGRAMS" => Some("7".to_string()),
        "ENCOMPUTE_PROGRAM_IDLE_SECS" => Some("90".to_string()),
        _ => None,
    };
    let l = ProgramLimits::from_env_with(env);
    assert_eq!(
        (l.max_programs, l.max_idle),
        (7, Some(Duration::from_secs(90)))
    );
    // Zero or unparsable values keep the defaults; "0" idle turns the age bound off.
    let bad = |k: &str| match k {
        "ENCOMPUTE_MAX_PROGRAMS" => Some("0".to_string()),
        "ENCOMPUTE_PROGRAM_IDLE_SECS" => Some("x".to_string()),
        _ => None,
    };
    assert_eq!(ProgramLimits::from_env_with(bad), ProgramLimits::default());
    let off = |k: &str| (k == "ENCOMPUTE_PROGRAM_IDLE_SECS").then(|| "0".to_string());
    assert_eq!(ProgramLimits::from_env_with(off).max_idle, None);
}

fn exe() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_encompute-evaluator"))
}

/// The worker pool bounds its program list too, and tells its workers, so an
/// evicted program is gone everywhere and a restarted worker does not bring it
/// back.
#[test]
fn the_pool_evicts_from_its_workers() {
    let (a, b) = (prog(0.5), prog(0.6));
    let pool = Pool::start_with_limits(Backends::MOCK, exe(), 2, limits(1)).unwrap();
    pool.add_program(&a.eir).unwrap();
    pool.register_keys(&a.pid, &a.keys).unwrap();
    pool.execute(&a.pid, &a.request).unwrap();
    pool.add_program(&b.eir).unwrap();
    assert_eq!(ids(&pool), vec![b.pid.clone()]);
    for _ in 0..4 {
        assert_eq!(
            pool.execute(&a.pid, &a.request).unwrap_err().code,
            Code::WrongProgram
        );
    }
    assert_eq!(pool.program_stats().evictions, 1);
    assert_eq!(pool.workers_holding(&a.pid), 0);
    assert_eq!(pool.workers_holding(&b.pid), 2);
}

fn idle(ms: u64) -> ProgramLimits {
    ProgramLimits {
        max_programs: 8,
        max_idle: Some(Duration::from_millis(ms)),
    }
}

/// A program the gateway drops for idling is dropped from the workers too,
/// so worker memory stays within the gateway's bound.
#[test]
fn the_pool_drops_idle_programs_from_its_workers() {
    let a = prog(0.5);
    let pool = Pool::start_with_limits(Backends::MOCK, exe(), 2, idle(300)).unwrap();
    pool.add_program(&a.eir).unwrap();
    assert_eq!(pool.workers_holding(&a.pid), 2);
    std::thread::sleep(Duration::from_millis(500));
    assert!(ids(&pool).is_empty());
    assert_eq!(pool.workers_holding(&a.pid), 0);
    assert_eq!(
        pool.execute(&a.pid, &a.request).unwrap_err().code,
        Code::WrongProgram
    );
}

/// An eviction never waits for a running job (review finding OB-F4): with
/// one worker busy, a job of an evicted program is refused and the listing
/// answers at once; the free worker drops the program now, the busy one
/// before its next operation.
#[test]
fn an_eviction_does_not_wait_for_a_busy_worker() {
    let a = prog(0.5);
    let pool =
        std::sync::Arc::new(Pool::start_with_limits(Backends::MOCK, exe(), 2, idle(300)).unwrap());
    pool.add_program(&a.eir).unwrap();
    pool.register_keys(&a.pid, &a.keys).unwrap();
    std::thread::sleep(Duration::from_millis(500));
    let busy = pool.occupy_worker(0);
    let (tx, rx) = std::sync::mpsc::channel();
    let p = pool.clone();
    let (pid, request) = (a.pid.clone(), a.request.clone());
    std::thread::spawn(move || {
        let refused = p.execute(&pid, &request).map(|_| ()).unwrap_err().code;
        tx.send((refused, ids(&*p))).unwrap();
    });
    let (refused, listed) = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("the eviction waited for the busy worker");
    assert_eq!(refused, Code::WrongProgram);
    assert!(listed.is_empty());
    drop(busy);
    // Worker 1 dropped it already; worker 0 still holds it, until its next
    // operation (or the next free-worker pass) drops it.
    assert_eq!(pool.workers_holding(&a.pid), 1);
    assert!(ids(&*pool).is_empty());
    assert_eq!(pool.workers_holding(&a.pid), 0);
}

/// Review finding N1: a program that idles out while another upload of it
/// waits for a busy worker is not dropped from the free worker that upload
/// already loaded it into. The gateway lists it, and every worker holds it.
#[test]
fn an_idle_program_is_not_dropped_from_a_worker_its_upload_already_reached() {
    let a = prog(0.5);
    let pool =
        std::sync::Arc::new(Pool::start_with_limits(Backends::MOCK, exe(), 2, idle(300)).unwrap());
    pool.add_program(&a.eir).unwrap();
    let busy = pool.occupy_worker(1);
    let p = pool.clone();
    let eir = a.eir.clone();
    // Loads it into worker 0, then waits for worker 1.
    let upload = std::thread::spawn(move || p.add_program(&eir).map(|_| ()));
    std::thread::sleep(Duration::from_millis(500));
    // Idle now: this listing sweeps it and drops what it can from free
    // workers (worker 0).
    assert!(ids(&*pool).is_empty());
    drop(busy);
    upload.join().unwrap().unwrap();
    assert_eq!(ids(&*pool), vec![a.pid.clone()]);
    assert_eq!(pool.workers_holding(&a.pid), 2);
}

/// A program that idled past the bound and is uploaded again, with no
/// listing in between, runs: the gateway never tells the workers to drop the
/// program it has just loaded again.
#[test]
fn an_idle_program_uploaded_again_runs_on_the_pool() {
    let a = prog(0.5);
    let pool = Pool::start_with_limits(Backends::MOCK, exe(), 2, idle(300)).unwrap();
    pool.add_program(&a.eir).unwrap();
    pool.register_keys(&a.pid, &a.keys).unwrap();
    pool.execute(&a.pid, &a.request).unwrap();
    std::thread::sleep(Duration::from_millis(500));
    pool.add_program(&a.eir).unwrap();
    assert_eq!(pool.workers_holding(&a.pid), 2);
    pool.register_keys(&a.pid, &a.keys).unwrap();
    for _ in 0..4 {
        pool.execute(&a.pid, &a.request).unwrap();
    }
}
