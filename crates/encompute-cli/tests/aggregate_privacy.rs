//! Privacy at the aggregation boundary, through the CLI.
//!
//! - Review finding DP-1 (ENC-SF-2026-047): a budgeted aggregate with no `to` and no `dp` (a
//!   `Sealed` destination) compiled, ran without `--ledger`, and released
//!   the exact sum with no charge. Every aggregate is a release: it no
//!   longer compiles.
//! - Review finding SA-1 (ENC-SF-2026-048): under a control plane, a coordinator whose
//!   `--control-asset` mappings miss a budgeted asset (or are malformed)
//!   refuses before the round opens: no party contributes.
//! - Advisory GHSA-j974-rrjp-mqwq (ENC-SF-2026-414): two joins with one
//!   `--state`, at the same time, against two coordinators serving rounds
//!   on copies of one ledger, both released while the state counted one
//!   charge.

use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn encompute(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_encompute"))
        .args(args)
        .env_remove("ENCOMPUTE_CONTROL_URL")
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into(),
        String::from_utf8_lossy(&out.stderr).into(),
    )
}

fn workdir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "encompute-cli-aggprivacy-{name}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Three hospitals with patient-level budgets; `to` completes the output
/// line and `dp` the aggregate declaration.
fn program(to: &str, dp: &str) -> String {
    let mut eir = String::from(
        "encompute 0.1\nprogram fedavg precision 0.001 purpose \"t\"\nparty \"coordinator\" \"C\"\n",
    );
    for x in ["a", "b", "c"] {
        eir.push_str(&format!("party \"hospital-{x}\" \"H\"\n"));
    }
    for x in ["a", "b", "c"] {
        eir.push_str(&format!(
            "asset \"gradient-{x}\" gradient owners [\"hospital-{x}\"] readers [\"coordinator\"] \
             purposes [\"t\"] release aggregate_only privacy unit \"patient\" epsilon 3.0 \
             delta 1e-6\n"
        ));
    }
    for (i, x) in ["a", "b", "c"].iter().enumerate() {
        eir.push_str(&format!(
            "%{i} = input \"g{x}\" [-1.0, 1.0] asset \"gradient-{x}\" : secret vector<4>\n"
        ));
    }
    eir.push_str(&format!(
        "%3 = add %0, %1 : secret vector<4>\n%4 = add %3, %2 : secret vector<4>\n\
         output \"g\" = %4{to}\n\
         aggregate \"g\" sum minimum 3 colluding 2 clip [-1.0, 1.0] scale 4096 modulus 40{dp}\n"
    ));
    eir
}

const DP: &str = " dp discrete_gaussian clip_norm 1.0 noise_multiplier 12.0";

#[test]
fn a_sealed_budgeted_aggregate_without_dp_does_not_compile() {
    let dir = workdir("sealed");
    let p = |f: &str| dir.join(f).to_str().unwrap().to_owned();
    // The review's proof of concept: example 09 without `to` and `dp`.
    std::fs::write(p("sealed.eir"), program("", "")).unwrap();
    let (code, out, err) = encompute(&["compile", &p("sealed.eir"), "-o", &p("sealed.encompute")]);
    assert_ne!(code, 0, "{out}{err}");
    assert!(err.contains("ENC2203"), "{err}");
    assert!(err.contains("even when sealed"), "{err}");
    assert!(!std::path::Path::new(&p("sealed.encompute")).exists());
    // Sealed with DP compiles: the aggregate is charged like any release.
    std::fs::write(p("sealed-dp.eir"), program("", DP)).unwrap();
    let (code, out, err) = encompute(&[
        "compile",
        &p("sealed-dp.eir"),
        "-o",
        &p("sealed-dp.encompute"),
    ]);
    assert_eq!(code, 0, "{out}{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_control_plane_coordinator_needs_every_budgeted_mapping_before_the_round() {
    let dir = workdir("mapping");
    let p = |f: &str| dir.join(f).to_str().unwrap().to_owned();
    std::fs::write(p("f.eir"), program(" to \"coordinator\"", DP)).unwrap();
    let ok = |args: &[&str]| {
        let (code, out, err) = encompute(args);
        assert_eq!(code, 0, "{args:?}: {out}{err}");
        out
    };
    ok(&["compile", &p("f.eir"), "-o", &p("f.encompute")]);
    let mut ids = vec![];
    for x in ["a", "b", "c"] {
        let key = p(&format!("{x}.key"));
        let party = format!("hospital-{x}");
        ids.push(
            ok(&["aggregate", "identity", "--party", &party, "--key", &key])
                .trim()
                .to_owned(),
        );
    }
    std::fs::write(p("parties.json"), format!("[{}]", ids.join(","))).unwrap();
    let cases: [&[&str]; 4] = [
        // No mapping at all.
        &[],
        // One budgeted asset left out.
        &[
            "--control-asset",
            "gradient-a=ds-a",
            "--control-asset",
            "gradient-b=ds-b",
        ],
        // Misspelt.
        &[
            "--control-asset",
            "gradient-a=ds-a",
            "--control-asset",
            "gradient-b=ds-b",
            "--control-asset",
            "gradient_c=ds-c",
        ],
        // Malformed.
        &[
            "--control-asset",
            "gradient-a=ds-a",
            "--control-asset",
            "gradient-b=ds-b",
            "--control-asset",
            "gradient-c",
        ],
    ];
    for (i, mapping) in cases.iter().enumerate() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let listen = format!("127.0.0.1:{port}");
        let (ledger, out, receipt) = (
            p(&format!("ledger-{i}")),
            p(&format!("agg-{i}.json")),
            p(&format!("receipt-{i}.json")),
        );
        let mut args = vec![
            "aggregate",
            "serve",
            &p("f.encompute"),
            "--parties",
            &p("parties.json"),
            "--key",
            &p("coord.key"),
            "--listen",
            &listen,
            "--stage-timeout",
            "5",
            "--ledger",
            &ledger,
            "--out",
            &out,
            "--receipt",
            &receipt,
        ]
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>();
        args.extend(mapping.iter().map(|a| a.to_string()));
        let o = Command::new(env!("CARGO_BIN_EXE_encompute"))
            .args(&args)
            // A control plane is configured (the mapping is checked first).
            .env("ENCOMPUTE_CONTROL_URL", "http://127.0.0.1:9")
            .env("ENCOMPUTE_SERVICE_ID", "coordinator")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
            .wait_with_output()
            .unwrap();
        let (stdout, stderr) = (
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr),
        );
        assert!(!o.status.success(), "case {i}: {stdout}{stderr}");
        assert!(stderr.contains("--control-asset"), "case {i}: {stderr}");
        assert!(
            !stdout.contains("AGGREGATION COMPLETE"),
            "case {i}: {stdout}"
        );
        assert!(!std::path::Path::new(&out).exists(), "case {i}: released");
        // It never listened: no party could contribute.
        assert!(std::net::TcpStream::connect(("127.0.0.1", port)).is_err());
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A free local port (bound, then released).
fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

/// The output of a child process that is bounded by its own timeouts; it
/// is killed if it runs past `limit`.
fn finish(mut c: Child, limit: Duration) -> (bool, String, String) {
    let start = Instant::now();
    while c.try_wait().unwrap().is_none() {
        if start.elapsed() > limit {
            let _ = c.kill();
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let o = c.wait_with_output().unwrap();
    (
        o.status.success(),
        String::from_utf8_lossy(&o.stdout).into(),
        String::from_utf8_lossy(&o.stderr).into(),
    )
}

fn state_json(path: &std::path::Path) -> Option<serde_json::Value> {
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

/// Advisory GHSA-j974-rrjp-mqwq (ENC-SF-2026-414). A coordinator copies its
/// ledger directory and serves one round on each copy at the same time;
/// every party joins both with the same `--state`. The join used to check
/// the state's ledger checkpoint under the state's lock, release the lock
/// for the round, and record the new checkpoint afterwards, so the second
/// join checked the checkpoint the first had not replaced yet: both rounds
/// released, each copy (and the state) counted one charge, and the other
/// copy's spend was lost. Now the lock is held for the whole join: the
/// second join waits, sees the first round's checkpoint and refuses the
/// forked ledger (ENC2202). Every release is counted in every state.
#[test]
fn concurrent_joins_on_a_forked_ledger_never_release_an_uncounted_round() {
    let dir = workdir("fork");
    let p = |f: &str| dir.join(f).to_str().unwrap().to_owned();
    std::fs::write(p("f.eir"), program(" to \"coordinator\"", DP)).unwrap();
    let ok = |args: &[&str]| {
        let (code, out, err) = encompute(args);
        assert_eq!(code, 0, "{args:?}: {out}{err}");
        out
    };
    ok(&["compile", &p("f.eir"), "-o", &p("f.encompute")]);
    let parties = ["a", "b", "c"];
    let mut ids = vec![];
    for x in parties {
        let party = format!("hospital-{x}");
        ids.push(
            ok(&[
                "aggregate",
                "identity",
                "--party",
                &party,
                "--key",
                &p(&format!("{x}.key")),
            ])
            .trim()
            .to_owned(),
        );
        std::fs::write(p(&format!("{x}.json")), "[0.1, 0.2, -0.3, 0.4]").unwrap();
    }
    std::fs::write(p("parties.json"), format!("[{}]", ids.join(","))).unwrap();
    let spawn = |args: Vec<String>| {
        Command::new(env!("CARGO_BIN_EXE_encompute"))
            .args(args)
            .env_remove("ENCOMPUTE_CONTROL_URL")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    };
    // A coordinator serving round `seq` on ledger directory `ledger`.
    let serve = |seq: u64, ledger: &str| -> (Child, u16, String) {
        let port = free_port();
        let out = p(&format!("agg-{seq}.json"));
        let args = [
            "aggregate",
            "serve",
            &p("f.encompute"),
            "--parties",
            &p("parties.json"),
            "--key",
            &p("coord.key"),
            "--listen",
            &format!("127.0.0.1:{port}"),
            "--sequence",
            &seq.to_string(),
            "--stage-timeout",
            "20",
            "--ledger",
            &p(ledger),
            "--out",
            &out,
            "--receipt",
            &p(&format!("receipt-{seq}.json")),
        ];
        let c = spawn(args.iter().map(|a| a.to_string()).collect());
        // Listening before any party joins.
        let start = Instant::now();
        while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
            assert!(
                start.elapsed() < Duration::from_secs(30),
                "round {seq} never listened"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        (c, port, out)
    };
    let join = |x: &str, port: u16| {
        let args = [
            "aggregate",
            "join",
            &p("f.encompute"),
            "--parties",
            &p("parties.json"),
            "--coordinator",
            &format!("http://127.0.0.1:{port}"),
            "--party",
            &format!("hospital-{x}"),
            "--key",
            &p(&format!("{x}.key")),
            "--values",
            &p(&format!("{x}.json")),
            "--state",
            &p(&format!("{x}.state")),
            "--timeout",
            "60",
        ];
        spawn(args.iter().map(|a| a.to_string()).collect())
    };
    let limit = Duration::from_secs(120);
    // Charges each party's state has counted for its own asset: every
    // release appends a reservation and a commit to the ledger.
    let counted = |x: &str| -> u64 {
        let st = state_json(&dir.join(format!("{x}.state"))).expect("state");
        st["checkpoints"][format!("gradient-{x}")]["seq"]
            .as_u64()
            .expect("checkpoint")
            / 2
    };

    // Round 1 on ledger L: every party joins it, one join each.
    let (c1, port, out1) = serve(1, "L");
    let joins: Vec<Child> = parties.iter().map(|&x| join(x, port)).collect();
    for (x, j) in parties.iter().zip(joins) {
        let (ok, out, err) = finish(j, limit);
        assert!(ok, "round 1, hospital-{x}: {out}{err}");
    }
    let (ok1, out, err) = finish(c1, limit);
    assert!(ok1 && std::path::Path::new(&out1).exists(), "{out}{err}");
    for x in parties {
        let st = state_json(&dir.join(format!("{x}.state"))).unwrap();
        assert_eq!(st["checkpoints"][format!("gradient-{x}")]["seq"], 2, "{st}");
    }

    // The fork: a copy of L at the parties' checkpoint. Round 2 is served on
    // L, round 3 on the copy, at the same time.
    std::fs::create_dir_all(p("L2")).unwrap();
    for e in std::fs::read_dir(p("L")).unwrap() {
        let e = e.unwrap();
        std::fs::copy(e.path(), dir.join("L2").join(e.file_name())).unwrap();
    }
    let (c2, port2, out2) = serve(2, "L");
    let (c3, port3, out3) = serve(3, "L2");
    let first: Vec<Child> = parties.iter().map(|&x| join(x, port2)).collect();
    // Each party's second join starts once its first has recorded round 2
    // in the state (before contributing).
    let start = Instant::now();
    for x in parties {
        let path = dir.join(format!("{x}.state"));
        while !state_json(&path)
            .and_then(|s| s["sequences"].as_object().cloned())
            .is_some_and(|m| m.values().any(|n| n == 2))
        {
            assert!(
                start.elapsed() < limit,
                "hospital-{x} never recorded round 2"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    let second: Vec<Child> = parties.iter().map(|&x| join(x, port3)).collect();
    let first: Vec<_> = first.into_iter().map(|j| finish(j, limit)).collect();
    let second: Vec<_> = second.into_iter().map(|j| finish(j, limit)).collect();
    let (_, s2, e2) = finish(c2, limit);
    let (_, s3, e3) = finish(c3, limit);
    let released = [&out2, &out3]
        .iter()
        .filter(|o| std::path::Path::new(o).exists())
        .count() as u64;
    let log = format!(
        "round 2: {s2}{e2}\nround 3: {s3}{e3}\nfirst joins: {first:?}\nsecond joins: {second:?}"
    );
    // Every release that used a party's data is counted in its state: round
    // 1 plus each of rounds 2 and 3 that released.
    for x in parties {
        assert_eq!(
            counted(x),
            1 + released,
            "hospital-{x}: {} releases, {} counted in its state\n{log}",
            1 + released,
            counted(x)
        );
    }
    assert!(released < 2, "both forked rounds released\n{log}");
    // The first round released; every second join waited for it, then
    // refused the forked ledger.
    assert!(std::path::Path::new(&out2).exists(), "{log}");
    for (ok, _, err) in &second {
        assert!(!ok && err.contains("ENC2202"), "{log}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
