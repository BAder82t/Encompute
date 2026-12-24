//! The evaluator's HTTP API: with a control plane, program and key uploads
//! need a job grant (as jobs do); without one, local development uploads
//! directly. Job IDs are random, so a result cannot be fetched by guessing.

use std::sync::Arc;

use encompute_backend::{CkksClient, MockClient, MockConfig};
use encompute_evaluator::control::ControlLink;
use encompute_evaluator::server::{Evaluator, Limits};
use encompute_evaluator::{BackendKind, Backends, EvaluatorSession};
use encompute_ir::{Builder, Program, Range, Shape};
use encompute_protocol::{sha256_hex, Envelope, Header, Kind};
use encompute_verification::service::{JobGrant, H_JOB_GRANT, JOB_GRANT, JOB_GRANT_VERSION};
use encompute_verification::ServiceSigner;

fn program() -> Program {
    let mut b = Builder::new("u", 1e-3).unwrap();
    let x = b
        .input("x", Shape::Vector(4), Range::new(-1.0, 1.0))
        .unwrap();
    let w = b
        .constant(Shape::Vector(4), vec![0.5, -1.0, 0.25, 2.0])
        .unwrap();
    let d = b.dot(w, x).unwrap();
    b.output("d", d).unwrap();
    b.finish().unwrap()
}

struct Fixture {
    eir: String,
    ids: encompute_evaluator::Ids,
    keys: Vec<u8>,
    request: Vec<u8>,
}

fn fixture() -> Fixture {
    let p = program();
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
    let header = |kind: Kind, key_id: &str| Header {
        kind,
        scheme: "CKKS".into(),
        backend: "mock".into(),
        backend_version: "0".into(),
        parameter_set_id: ids.parameter_set_id.clone(),
        program_id: matches!(kind, Kind::Inputs).then(|| ids.program_id.clone()),
        key_id: Some(key_id.into()),
        items: vec![],
    };
    let payload = client.evaluation_keys().unwrap();
    let key_id = sha256_hex(&payload);
    let keys = Envelope::new(
        header(Kind::EvaluationKeys, &key_id),
        vec![("keys".into(), payload)],
    )
    .encode();
    let ct = client
        .encrypt(&c.plan.encode_input(0, &[0.1, 0.5, -0.5, 0.25]))
        .unwrap();
    let request = Envelope::new(header(Kind::Inputs, &key_id), vec![("x".into(), ct)]).encode();
    Fixture {
        eir: p.to_string(),
        ids,
        keys,
        request,
    }
}

fn start(ev: Evaluator) -> String {
    let server = encompute_verification::http::Server::http("127.0.0.1:0").unwrap();
    let url = format!("http://{}", server.server_addr());
    std::thread::spawn(move || ev.serve(server));
    url
}

fn post(url: &str, path: &str, body: &[u8], grant: Option<&str>) -> u16 {
    let mut r = ureq::post(&format!("{url}{path}"));
    if let Some(g) = grant {
        r = r.set(H_JOB_GRANT, g);
    }
    match r.send_bytes(body) {
        Ok(r) => r.status(),
        Err(ureq::Error::Status(s, _)) => s,
        Err(e) => panic!("{e}"),
    }
}

fn grant(control: &ServiceSigner, evaluator: &str, program_id: &str) -> String {
    grant_for_job(control, "job_1", evaluator, program_id)
}

fn grant_for_job(
    control: &ServiceSigner,
    job_id: &str,
    evaluator: &str,
    program_id: &str,
) -> String {
    let now = encompute_verification::service::now();
    grant_until(control, job_id, evaluator, program_id, now + 600)
}

fn grant_until(
    control: &ServiceSigner,
    job_id: &str,
    evaluator: &str,
    program_id: &str,
    expires_at: u64,
) -> String {
    let now = encompute_verification::service::now();
    let mut g = JobGrant {
        version: JOB_GRANT_VERSION,
        job_id: job_id.into(),
        organization: "modelco".into(),
        project: "prj_1".into(),
        plan_id: "pln_1".into(),
        spec_id: "s".repeat(64),
        program_id: program_id.into(),
        evaluator: evaluator.into(),
        backend: "mock".into(),
        profile: "p".into(),
        issued_at: now,
        expires_at,
        issuer: "control-plane".into(),
        issuer_public_key: control.public_key_hex(),
        signature: String::new(),
    };
    g.signature = control.sign(JOB_GRANT, &g.unsigned()).unwrap();
    g.to_header()
}

#[test]
fn uploads_need_a_grant_with_a_control_plane() {
    let f = fixture();
    let control = ServiceSigner::from_seed("control-plane", &[5; 32]).unwrap();
    // The control plane is never reached: uploads are checked locally.
    let link = ControlLink::new(
        "http://127.0.0.1:9",
        "control-plane",
        &control.public_key_hex(),
        ServiceSigner::from_seed("evaluator-1", &[6; 32]).unwrap(),
    );
    let url = start(Evaluator::new(Backends::MOCK, Limits::default()).with_control(Arc::new(link)));
    let pid = &f.ids.program_id;
    let good = grant(&control, "evaluator-1", pid);
    let other_evaluator = grant(&control, "evaluator-2", pid);
    let other_program = grant(&control, "evaluator-1", &"0".repeat(64));
    let forged = grant(
        &ServiceSigner::from_seed("control-plane", &[7; 32]).unwrap(),
        "evaluator-1",
        pid,
    );
    let keys = format!("/v1/programs/{pid}/keys");
    // Programs.
    assert_eq!(post(&url, "/v1/programs", f.eir.as_bytes(), None), 401);
    assert_eq!(
        post(&url, "/v1/programs", f.eir.as_bytes(), Some(&forged)),
        401
    );
    assert_eq!(
        post(
            &url,
            "/v1/programs",
            f.eir.as_bytes(),
            Some(&other_evaluator)
        ),
        401
    );
    assert_eq!(
        post(&url, "/v1/programs", f.eir.as_bytes(), Some(&other_program)),
        401
    );
    assert_eq!(
        post(&url, "/v1/programs", f.eir.as_bytes(), Some(&good)),
        200
    );
    // Keys.
    assert_eq!(post(&url, &keys, &f.keys, None), 401);
    assert_eq!(post(&url, &keys, &f.keys, Some(&other_program)), 401);
    assert_eq!(post(&url, &keys, &f.keys, Some(&good)), 200);
}

#[test]
fn local_uploads_need_no_grant_and_job_ids_are_random() {
    let f = fixture();
    let run = || {
        let url = start(Evaluator::new(Backends::MOCK, Limits::default()));
        let pid = &f.ids.program_id;
        assert_eq!(post(&url, "/v1/programs", f.eir.as_bytes(), None), 200);
        assert_eq!(
            post(&url, &format!("/v1/programs/{pid}/keys"), &f.keys, None),
            200
        );
        let job: serde_json::Value = ureq::post(&format!("{url}/v1/programs/{pid}/jobs"))
            .send_bytes(&f.request)
            .unwrap()
            .into_json()
            .unwrap();
        let id = job["job_id"].as_str().unwrap().to_owned();
        let mut out = vec![];
        std::io::Read::read_to_end(
            &mut ureq::get(&format!("{url}/v1/jobs/{id}/result"))
                .call()
                .unwrap()
                .into_reader(),
            &mut out,
        )
        .unwrap();
        (id, out)
    };
    // The first job's ID does not derive from the job counter and the
    // output (which whoever sees or predicts the output could compute).
    let ((a, out), (b, _)) = (run(), run());
    let tail = &out[out.len().saturating_sub(32)..];
    let derived = sha256_hex(&[&0u64.to_le_bytes()[..], tail].concat())[..32].to_owned();
    assert_ne!(
        a, derived,
        "the job ID is derived from the counter and output"
    );
    assert_eq!(a.len(), 32);
    assert!(a.bytes().all(|c| c.is_ascii_hexdigit()));
    assert_ne!(a, b);
}

fn get(url: &str, path: &str, grant: Option<&str>) -> (u16, serde_json::Value) {
    let mut r = ureq::get(&format!("{url}{path}"));
    if let Some(g) = grant {
        r = r.set(H_JOB_GRANT, g);
    }
    match r.call() {
        Ok(r) => (r.status(), r.into_json().unwrap_or_default()),
        Err(ureq::Error::Status(s, r)) => (s, r.into_json().unwrap_or_default()),
        Err(e) => panic!("{e}"),
    }
}

fn listed(info: &serde_json::Value) -> Vec<String> {
    info["programs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["program_id"].as_str().unwrap().to_owned())
        .collect()
}

fn controlled(control: &ServiceSigner) -> String {
    let link = ControlLink::new(
        "http://127.0.0.1:9",
        "control-plane",
        &control.public_key_hex(),
        ServiceSigner::from_seed("evaluator-1", &[6; 32]).unwrap(),
    );
    start(Evaluator::new(Backends::MOCK, Limits::default()).with_control(Arc::new(link)))
}

/// Review finding EV-1 (ENC-SF-2026-044): a program upload with a grant for another program
/// was refused (401) only after the program had been compiled and loaded
/// into every worker and the replay list, and listed in `/v1/info`. The
/// grant is now checked against the program's ID before anything is
/// compiled: a refused upload changes no state.
#[test]
fn a_refused_program_upload_loads_nothing() {
    let f = fixture();
    let control = ServiceSigner::from_seed("control-plane", &[5; 32]).unwrap();
    let url = controlled(&control);
    let pid = &f.ids.program_id;
    let other_program = grant(&control, "evaluator-1", &"0".repeat(64));
    let good = grant(&control, "evaluator-1", pid);
    for g in [None, Some(other_program.as_str())] {
        assert_eq!(post(&url, "/v1/programs", f.eir.as_bytes(), g), 401);
    }
    // Garbage with a valid grant: refused as unparsable, not compiled.
    assert_eq!(
        post(&url, "/v1/programs", b"not a program", Some(&good)),
        400
    );
    let (_, info) = get(&url, "/v1/info", Some(&good));
    assert!(
        listed(&info).is_empty(),
        "a refused program was loaded: {info}"
    );
    // Its keys cannot be registered either: the program is not there.
    assert_eq!(
        post(
            &url,
            &format!("/v1/programs/{pid}/keys"),
            &f.keys,
            Some(&good)
        ),
        404
    );
    assert_eq!(
        post(&url, "/v1/programs", f.eir.as_bytes(), Some(&good)),
        200
    );
    let (_, info) = get(&url, "/v1/info", Some(&good));
    assert_eq!(listed(&info), vec![pid.clone()]);
}

/// Review finding EV-5 (ENC-SF-2026-064): with a control plane, `/v1/info` listed every
/// tenant's programs to anyone, and `GET /v1/programs/{p}/keys/{k}` told
/// anyone whether a client's key was registered. The listing now shows only
/// the program a presented grant names, and the key lookup needs a grant
/// for the program.
#[test]
fn with_a_control_plane_programs_and_keys_are_not_advertised() {
    let f = fixture();
    let control = ServiceSigner::from_seed("control-plane", &[5; 32]).unwrap();
    let url = controlled(&control);
    let pid = &f.ids.program_id;
    let good = grant(&control, "evaluator-1", pid);
    let other_program = grant(&control, "evaluator-1", &"0".repeat(64));
    let forged = grant(
        &ServiceSigner::from_seed("control-plane", &[7; 32]).unwrap(),
        "evaluator-1",
        pid,
    );
    assert_eq!(
        post(&url, "/v1/programs", f.eir.as_bytes(), Some(&good)),
        200
    );
    assert_eq!(
        post(
            &url,
            &format!("/v1/programs/{pid}/keys"),
            &f.keys,
            Some(&good)
        ),
        200
    );
    // The evaluator's identity and backends are public; programs are not.
    for g in [None, Some(forged.as_str()), Some(other_program.as_str())] {
        let (status, info) = get(&url, "/v1/info", g);
        assert_eq!(status, 200);
        assert!(info["evaluator"]["public_key"].is_string());
        assert!(listed(&info).is_empty(), "{info}");
    }
    assert_eq!(
        listed(&get(&url, "/v1/info", Some(&good)).1),
        vec![pid.clone()]
    );
    // The key-presence oracle.
    let key_id = Envelope::decode(&f.keys).unwrap().header.key_id.unwrap();
    let path = format!("/v1/programs/{pid}/keys/{key_id}");
    for g in [None, Some(forged.as_str()), Some(other_program.as_str())] {
        assert_eq!(get(&url, &path, g).0, 401);
    }
    assert_eq!(get(&url, &path, Some(&good)).0, 200);
    let absent = format!("/v1/programs/{pid}/keys/{}", "f".repeat(64));
    assert_eq!(get(&url, &absent, Some(&good)).0, 404);
}

/// Without a control plane (local development) nothing changes: every
/// program is listed and key lookups need no grant.
#[test]
fn local_info_lists_every_program() {
    let f = fixture();
    let url = start(Evaluator::new(Backends::MOCK, Limits::default()));
    let pid = &f.ids.program_id;
    assert_eq!(post(&url, "/v1/programs", f.eir.as_bytes(), None), 200);
    assert_eq!(listed(&get(&url, "/v1/info", None).1), vec![pid.clone()]);
    let key_id = Envelope::decode(&f.keys).unwrap().header.key_id.unwrap();
    let path = format!("/v1/programs/{pid}/keys/{key_id}");
    assert_eq!(get(&url, &path, None).0, 404);
    assert_eq!(
        post(&url, &format!("/v1/programs/{pid}/keys"), &f.keys, None),
        200
    );
    assert_eq!(get(&url, &path, None).0, 200);
}

/// An upload grant is a job grant, and it admits one program upload and one
/// key upload (INV-440). A second program upload with a spent grant is
/// refused (409) and loads nothing new; another job's grant is not affected.
#[test]
fn a_spent_upload_grant_is_refused() {
    let f = fixture();
    let control = ServiceSigner::from_seed("control-plane", &[5; 32]).unwrap();
    let url = controlled(&control);
    let pid = &f.ids.program_id;
    let keys = format!("/v1/programs/{pid}/keys");
    let one = grant_for_job(&control, "job_a", "evaluator-1", pid);
    let two = grant_for_job(&control, "job_b", "evaluator-1", pid);
    assert_eq!(
        post(&url, "/v1/programs", f.eir.as_bytes(), Some(&one)),
        200
    );
    // Replaying the spent grant: refused, with an existing error code.
    assert_eq!(
        post(&url, "/v1/programs", f.eir.as_bytes(), Some(&one)),
        409
    );
    // The program upload spent the program upload only: the keys go in once.
    assert_eq!(post(&url, &keys, &f.keys, Some(&one)), 200);
    assert_eq!(post(&url, &keys, &f.keys, Some(&one)), 409);
    // Lookups and the listing are not uploads: they stay open to the grant.
    let (status, info) = get(&url, "/v1/info", Some(&one));
    assert_eq!((status, listed(&info)), (200, vec![pid.clone()]));
    let key_id = Envelope::decode(&f.keys).unwrap().header.key_id.unwrap();
    assert_eq!(get(&url, &format!("{keys}/{key_id}"), Some(&one)).0, 200);
    // Another job's grant is its own.
    assert_eq!(
        post(&url, "/v1/programs", f.eir.as_bytes(), Some(&two)),
        200
    );
    assert_eq!(post(&url, &keys, &f.keys, Some(&two)), 200);
}

/// A grant is valid through its expiry second, and its spent uploads are
/// remembered through it too (review finding OB-F6): a spent grant used in
/// its last second is never admitted again.
#[test]
fn a_spent_grant_stays_spent_through_its_last_second() {
    let f = fixture();
    let control = ServiceSigner::from_seed("control-plane", &[5; 32]).unwrap();
    let url = controlled(&control);
    let now = encompute_verification::service::now;
    // Only an answer given within the last second counts: one that lands
    // after it is refused as expired, with or without the fix (review
    // finding N6). Such an attempt is repeated with a new grant.
    for attempt in 0..5 {
        let last = now() + 1;
        let job = format!("job_e{attempt}");
        let g = grant_until(&control, &job, "evaluator-1", &f.ids.program_id, last);
        let first = post(&url, "/v1/programs", f.eir.as_bytes(), Some(&g));
        if now() > last {
            continue;
        }
        assert_eq!(first, 200);
        while now() < last {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let again = post(&url, "/v1/programs", f.eir.as_bytes(), Some(&g));
        if now() > last {
            continue;
        }
        assert_eq!(
            again, 409,
            "a spent grant was not refused as spent in its last second"
        );
        return;
    }
    panic!("no attempt answered within the grant's last second");
}

/// A refused upload leaves the grant unspent (INV-440): the client can fix
/// its request and use the same grant.
#[test]
fn a_refused_upload_leaves_the_grant_unspent() {
    let f = fixture();
    let control = ServiceSigner::from_seed("control-plane", &[5; 32]).unwrap();
    let url = controlled(&control);
    let pid = &f.ids.program_id;
    let keys = format!("/v1/programs/{pid}/keys");
    let g = grant_for_job(&control, "job_a", "evaluator-1", pid);
    // Garbage program, keys before the program: both refused, nothing spent.
    assert_eq!(post(&url, "/v1/programs", b"not a program", Some(&g)), 400);
    assert_eq!(post(&url, &keys, &f.keys, Some(&g)), 404);
    assert_eq!(post(&url, &keys, b"garbage", Some(&g)), 404);
    assert_eq!(post(&url, "/v1/programs", f.eir.as_bytes(), Some(&g)), 200);
    assert_eq!(post(&url, &keys, b"garbage", Some(&g)), 400);
    assert_eq!(post(&url, &keys, &f.keys, Some(&g)), 200);
    assert_eq!(post(&url, &keys, &f.keys, Some(&g)), 409);
}

/// Concurrent uploads with one grant: exactly one is admitted (INV-440).
#[test]
fn one_grant_admits_one_of_many_concurrent_uploads() {
    let f = fixture();
    let control = ServiceSigner::from_seed("control-plane", &[5; 32]).unwrap();
    let url = controlled(&control);
    let pid = f.ids.program_id.clone();
    let g = grant_for_job(&control, "job_a", "evaluator-1", &pid);
    let statuses: Vec<u16> = (0..8)
        .map(|_| {
            let (url, g, eir) = (url.clone(), g.clone(), f.eir.clone());
            std::thread::spawn(move || post(&url, "/v1/programs", eir.as_bytes(), Some(&g)))
        })
        .collect::<Vec<_>>()
        .into_iter()
        .map(|h| h.join().unwrap())
        .collect();
    assert_eq!(
        statuses.iter().filter(|s| **s == 200).count(),
        1,
        "{statuses:?}"
    );
    assert!(
        statuses.iter().all(|s| *s == 200 || *s == 409),
        "{statuses:?}"
    );
}

/// Without a control plane there is no grant to spend: local development
/// uploads stay repeatable.
#[test]
fn local_uploads_stay_repeatable() {
    let f = fixture();
    let url = start(Evaluator::new(Backends::MOCK, Limits::default()));
    for _ in 0..3 {
        assert_eq!(post(&url, "/v1/programs", f.eir.as_bytes(), None), 200);
    }
}
