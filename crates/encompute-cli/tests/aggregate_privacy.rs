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
    program_with(to, dp, "3.0")
}

/// [`program`], with each asset's budget `epsilon`.
fn program_with(to: &str, dp: &str, epsilon: &str) -> String {
    let mut eir = String::from(
        "encompute 0.1\nprogram fedavg precision 0.001 purpose \"t\"\nparty \"coordinator\" \"C\"\n",
    );
    for x in ["a", "b", "c"] {
        eir.push_str(&format!("party \"hospital-{x}\" \"H\"\n"));
    }
    for x in ["a", "b", "c"] {
        eir.push_str(&format!(
            "asset \"gradient-{x}\" gradient owners [\"hospital-{x}\"] readers [\"coordinator\"] \
             purposes [\"t\"] release aggregate_only privacy unit \"patient\" epsilon {epsilon} \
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
    // The order was the one meant: a second join started while the first
    // held the lock, and waited for it (review finding F6).
    assert!(
        second
            .iter()
            .any(|(_, _, err)| err.contains("waiting for another join")),
        "no second join waited for the first\n{log}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

const PARTIES: [&str; 3] = ["a", "b", "c"];

/// The three hospitals of [`program_with`] (budget `epsilon`), compiled,
/// with identities and values; serves and joins rounds through the CLI.
struct Consortium {
    dir: std::path::PathBuf,
}

impl Consortium {
    fn new(name: &str, epsilon: &str) -> Self {
        let c = Self { dir: workdir(name) };
        std::fs::write(
            c.p("f.eir"),
            program_with(" to \"coordinator\"", DP, epsilon),
        )
        .unwrap();
        c.ok(&["compile", &c.p("f.eir"), "-o", &c.p("f.encompute")]);
        let mut ids = vec![];
        for x in PARTIES {
            let (party, key) = (format!("hospital-{x}"), c.p(&format!("{x}.key")));
            ids.push(
                c.ok(&["aggregate", "identity", "--party", &party, "--key", &key])
                    .trim()
                    .to_owned(),
            );
            std::fs::write(c.p(&format!("{x}.json")), "[0.1, 0.2, -0.3, 0.4]").unwrap();
        }
        std::fs::write(c.p("parties.json"), format!("[{}]", ids.join(","))).unwrap();
        c
    }

    fn p(&self, f: &str) -> String {
        self.dir.join(f).to_str().unwrap().to_owned()
    }

    fn ok(&self, args: &[&str]) -> String {
        let (code, out, err) = encompute(args);
        assert_eq!(code, 0, "{args:?}: {out}{err}");
        out
    }

    fn spawn(&self, args: &[String]) -> Child {
        Command::new(env!("CARGO_BIN_EXE_encompute"))
            .args(args)
            .env_remove("ENCOMPUTE_CONTROL_URL")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    }

    /// A coordinator serving round `seq` on ledger directory `ledger`,
    /// listening (so its ledgers are shown) before this returns.
    fn serve(&self, seq: u64, ledger: &str) -> (Child, u16, String) {
        self.serve_with(seq, ledger, 20)
    }

    /// [`Self::serve`], giving up a stage after `stage_timeout` seconds.
    fn serve_with(&self, seq: u64, ledger: &str, stage_timeout: u64) -> (Child, u16, String) {
        let port = free_port();
        let out = self.p(&format!("agg-{seq}.json"));
        let args = [
            "aggregate".into(),
            "serve".into(),
            self.p("f.encompute"),
            "--parties".into(),
            self.p("parties.json"),
            "--key".into(),
            self.p("coord.key"),
            "--listen".into(),
            format!("127.0.0.1:{port}"),
            "--sequence".into(),
            seq.to_string(),
            "--stage-timeout".into(),
            stage_timeout.to_string(),
            "--ledger".into(),
            self.p(ledger),
            "--out".into(),
            out.clone(),
            "--receipt".into(),
            self.p(&format!("receipt-{seq}.json")),
        ];
        let c = self.spawn(&args);
        let start = Instant::now();
        while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
            assert!(
                start.elapsed() < Duration::from_secs(30),
                "round {seq} never listened"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        (c, port, out)
    }

    fn join(&self, x: &str, port: u16, extra: &[&str]) -> Child {
        let mut args = vec![
            "aggregate".into(),
            "join".into(),
            self.p("f.encompute"),
            "--parties".into(),
            self.p("parties.json"),
            "--coordinator".into(),
            format!("http://127.0.0.1:{port}"),
            "--party".into(),
            format!("hospital-{x}"),
            "--key".into(),
            self.p(&format!("{x}.key")),
            "--values".into(),
            self.p(&format!("{x}.json")),
            "--state".into(),
            self.p(&format!("{x}.state")),
            "--timeout".into(),
            "60".into(),
        ];
        args.extend(extra.iter().map(|a| a.to_string()));
        self.spawn(&args)
    }

    /// Round `seq` on `ledger`, every party joining once: the joins'
    /// results, and the coordinator's with whether it released.
    fn round(&self, seq: u64, ledger: &str) -> (Vec<(bool, String, String)>, String, bool) {
        let limit = Duration::from_secs(120);
        let (c, port, out) = self.serve(seq, ledger);
        let joins: Vec<Child> = PARTIES.iter().map(|&x| self.join(x, port, &[])).collect();
        let joins = joins.into_iter().map(|j| finish(j, limit)).collect();
        let (_, so, se) = finish(c, limit);
        (
            joins,
            format!("{so}{se}"),
            std::path::Path::new(&out).exists(),
        )
    }

    fn state(&self, x: &str) -> serde_json::Value {
        state_json(&self.dir.join(format!("{x}.state"))).expect("state")
    }

    /// Moves every asset's ledger file in `from` to `to`, replacing any.
    fn move_ledgers(&self, from: &str, to: &str) {
        std::fs::create_dir_all(self.p(to)).unwrap();
        for x in PARTIES {
            let f = format!("gradient-{x}.ledger");
            std::fs::rename(self.dir.join(from).join(&f), self.dir.join(to).join(&f)).unwrap();
        }
    }
}

impl Drop for Consortium {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Round `seq` on L, its ledgers moved aside once the coordinator has shown
/// them (so it charges fresh ones at release), then put back: asserts the
/// round released and returns the joins' results.
fn release_on_a_ledger_moved_aside(c: &Consortium, seq: u64) -> Vec<(bool, String, String)> {
    let limit = Duration::from_secs(120);
    let (coord, port, out) = c.serve(seq, "L");
    c.move_ledgers("L", "aside");
    let joins: Vec<Child> = PARTIES.iter().map(|&x| c.join(x, port, &[])).collect();
    let joins: Vec<_> = joins.into_iter().map(|j| finish(j, limit)).collect();
    let (_, so, se) = finish(coord, limit);
    c.move_ledgers("aside", "L");
    assert!(
        std::path::Path::new(&out).exists(),
        "round {seq} was not released: {so}{se}\n{joins:?}"
    );
    joins
}

/// Advisory GHSA-j974-rrjp-mqwq (review finding F1). The offer shows the
/// ledgers when the round opens; at release the coordinator opens whatever
/// is in its ledger directory, creating a missing ledger. An operator who
/// moved the ledger files aside meanwhile got the round released on fresh
/// ledgers: every receipt showed entry 2, below each party's checkpoint, and
/// the join accepted it and recorded nothing, so no state counted the
/// release (repeatable every round, with no concurrency). Now a receipt
/// whose checkpoint does not advance is refused (ENC2202), the success line
/// is not printed, the round's charge stays counted, and the asset is
/// unresolved: no later round charging it is joined.
#[test]
fn a_receipt_from_another_ledger_than_the_one_shown_is_refused_and_left_unresolved() {
    let c = Consortium::new("moved", "3.0");
    for seq in [1, 2] {
        let (joins, log, released) = c.round(seq, "L");
        assert!(released, "round {seq}: {log}");
        for (ok, out, err) in &joins {
            assert!(ok, "round {seq}: {out}{err}");
        }
    }
    let joins = release_on_a_ledger_moved_aside(&c, 3);
    for ((ok, out, err), x) in joins.iter().zip(PARTIES) {
        let st = c.state(x);
        let log = format!("hospital-{x}: {out}{err}\nstate: {st}");
        assert!(!ok, "a release on another ledger was accepted\n{log}");
        assert!(!out.contains("CONTRIBUTION ACCEPTED"), "{log}");
        assert!(err.contains("ENC2202"), "{log}");
        assert!(
            err.contains("another ledger than the one it showed"),
            "{log}"
        );
        // Nothing forgotten: the checkpoint stays, the asset is unresolved
        // and round 3's charge is still counted (with those of rounds 1
        // and 2, which ledger L records: pending charges are never dropped).
        let asset = format!("gradient-{x}");
        assert_eq!(st["checkpoints"][&asset]["seq"], 4, "{log}");
        assert!(st["unresolved"][&asset].is_string(), "{log}");
        let pending = st["pending"].as_array().expect("pending");
        assert_eq!(pending.len(), 3, "{log}");
        assert!(
            pending.iter().all(|p| p["asset_id"] == asset.as_str()),
            "{log}"
        );
    }
    // The ledgers are back where they were shown; the next round on them is
    // refused before anyone contributes.
    let limit = Duration::from_secs(120);
    let (mut coord, port, out) = c.serve(4, "L");
    let joins: Vec<Child> = PARTIES.iter().map(|&x| c.join(x, port, &[])).collect();
    for (j, x) in joins.into_iter().zip(PARTIES) {
        let (ok, out, err) = finish(j, limit);
        assert!(!ok, "hospital-{x} joined an unresolved asset: {out}{err}");
        assert!(
            err.contains("ENC2202") && err.contains("unresolved"),
            "{err}"
        );
    }
    let _ = coord.kill();
    let _ = coord.wait();
    assert!(!std::path::Path::new(&out).exists(), "round 4 was released");
}

/// Advisory GHSA-j974-rrjp-mqwq (review round 2, finding N1). The receipt
/// check bounds only how far the charged ledger advanced, not that it is
/// the ledger shown: a substitute at least two entries longer, put in place
/// at release, gets a receipt that advances, and the join records it. A
/// recorded receipt used to retire the round's pending charge, as every
/// earlier round's had been: the substitute, which never held the rounds
/// run on the ledger shown, then stood in for the whole spend. Now pending
/// charges are kept, and one stops counting separately only when the ledger
/// shown holds its own reservation.
///
/// The budget, epsilon 1.85, affords five releases. The operator builds S
/// (three releases, same genesis); rounds 1 and 2 run on L; round 3 is
/// shown on L (4 entries) and charged on S (6 entries). Round 4 on S would
/// be S's four releases and itself, five, which used to be released; each
/// owner still counts rounds 1 and 2 as well, seven: refused.
#[test]
fn a_receipt_from_a_longer_substitute_ledger_leaves_every_round_counted() {
    let c = Consortium::new("substitute", "1.85");
    // S, built beforehand; here through rounds joined with other states.
    for seq in [101, 102, 103] {
        let (joins, log, released) = c.round(seq, "S");
        assert!(released, "building S, round {seq}: {log}");
        for (ok, out, err) in &joins {
            assert!(ok, "building S, round {seq}: {out}{err}");
        }
    }
    for x in PARTIES {
        std::fs::remove_file(c.p(&format!("{x}.state"))).unwrap();
    }
    for seq in [1, 2] {
        let (joins, log, released) = c.round(seq, "L");
        assert!(released, "round {seq}: {log}");
        for (ok, out, err) in &joins {
            assert!(ok, "round {seq}: {out}{err}");
        }
    }
    // Round 3, shown on L, released on S swapped in once the coordinator
    // listens. The residual: the receipt advances past the ledger shown
    // and the checkpoint in --state, so it is recorded.
    let limit = Duration::from_secs(120);
    let (coord, port, out) = c.serve(3, "L");
    c.move_ledgers("L", "shown");
    c.move_ledgers("S", "L");
    let joins: Vec<Child> = PARTIES.iter().map(|&x| c.join(x, port, &[])).collect();
    for (j, x) in joins.into_iter().zip(PARTIES) {
        let (ok, out, err) = finish(j, limit);
        assert!(ok, "hospital-{x}: {out}{err}");
        assert_eq!(c.state(x)["checkpoints"][format!("gradient-{x}")]["seq"], 8);
    }
    let (_, so, se) = finish(coord, limit);
    assert!(
        std::path::Path::new(&out).exists(),
        "round 3: {so}{se}"
    );
    // Round 4 on S, which extends every recorded checkpoint.
    let (joins, log, released) = c.round(4, "L");
    assert!(
        !released,
        "round 4 was released: 7 releases on a budget of 5 (rounds 1 and 2 forgotten)\n{log}\n{joins:?}"
    );
    for (ok, out, err) in &joins {
        assert!(!ok, "{out}{err}");
        assert!(err.contains("ENC2201"), "{err}");
        assert!(err.contains("counting 2 round(s)"), "{err}");
    }
    for x in PARTIES {
        let st = c.state(x);
        let pending = st["pending"].as_array().map(Vec::len);
        assert_eq!(pending, Some(3), "hospital-{x}: {st}");
    }
}

/// Advisory GHSA-j974-rrjp-mqwq (review finding F2). A join that failed
/// after contributing (here: its receipt refused after the release) used
/// to leave the round's charge counted nowhere, so the next round on a
/// ledger that did not record it was checked against the full budget. Now
/// the charge is written to --state before contributing and stays counted.
/// The budget affords two releases: round 1, then round 2 (released, its
/// joins failed); round 3 is refused although its ledger shows one release.
#[test]
fn a_join_that_fails_after_contributing_leaves_its_charge_counted() {
    let c = Consortium::new("pending", "1.2");
    let (joins, log, released) = c.round(1, "L");
    assert!(released, "round 1: {log}");
    for (ok, out, err) in &joins {
        assert!(ok, "round 1: {out}{err}");
    }
    for (ok, out, err) in release_on_a_ledger_moved_aside(&c, 2) {
        assert!(!ok, "round 2: {out}{err}");
    }
    // The owners check the ledger and resolve the assets (docs/errors.md,
    // ENC2202): no round is joined while they are unresolved.
    for x in PARTIES {
        let mut st = c.state(x);
        st.as_object_mut().unwrap().remove("unresolved");
        std::fs::write(c.p(&format!("{x}.state")), st.to_string()).unwrap();
    }
    let (joins, log, released) = c.round(3, "L");
    assert!(
        !released,
        "round 3 was released: 3 releases on a budget of 2\n{log}\n{joins:?}"
    );
    for (ok, out, err) in &joins {
        assert!(!ok, "{out}{err}");
        assert!(err.contains("ENC2201"), "{err}");
        assert!(err.contains("counting 1 round(s)"), "{err}");
    }
}

/// Review round 2, finding N2: the round's charge was written before the
/// first message (the key advertisement), so a round that failed before any
/// input was sent (here: one party of three joined, and the coordinator
/// gave up at the key stage) cost the owner a charge for ever, with nothing
/// released. Now it is written just before the masked input leaves: such a
/// round costs nothing (its sequence is still recorded), and a round that
/// gets past it is charged.
#[test]
fn a_round_that_fails_before_the_input_is_sent_costs_nothing() {
    let c = Consortium::new("beforeinput", "3.0");
    let limit = Duration::from_secs(120);
    let (coord, port, out) = c.serve_with(1, "L", 3);
    let (ok, o, e) = finish(c.join("a", port, &[]), limit);
    let (_, so, se) = finish(coord, limit);
    assert!(!ok, "{o}{e}");
    assert!(!std::path::Path::new(&out).exists(), "{so}{se}");
    let st = c.state("a");
    assert_eq!(
        st["pending"].as_array().map(Vec::len).unwrap_or(0),
        0,
        "a round that failed before the input was charged\n{st}"
    );
    assert!(
        st["sequences"]
            .as_object()
            .is_some_and(|m| !m.is_empty() && m.values().all(|v| v == 1)),
        "{st}"
    );
    // Past the input: charged (and kept after the receipt).
    let (joins, log, released) = c.round(2, "L");
    assert!(released, "round 2: {log}");
    for ((ok, out, err), x) in joins.iter().zip(PARTIES) {
        assert!(ok, "hospital-{x}: {out}{err}");
        let st = c.state(x);
        assert_eq!(st["pending"].as_array().map(Vec::len), Some(1), "{st}");
    }
}

/// Review finding F4: a join waiting for another join with the same
/// --state used to wait without bound (a slow coordinator could hold a
/// party's lock for a whole round). Now it gives up after --lock-timeout,
/// sending nothing.
#[test]
fn a_join_waits_a_bounded_time_for_the_state_lock() {
    let c = Consortium::new("lockwait", "3.0");
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(c.p("a.state.lock"))
        .unwrap();
    lock.lock().unwrap();
    // Nothing listens: the join never gets past the lock.
    let start = Instant::now();
    let j = c.join("a", free_port(), &["--lock-timeout", "2"]);
    let (ok, out, err) = finish(j, Duration::from_secs(30));
    let took = start.elapsed();
    assert!(!ok, "{out}{err}");
    assert!(err.contains("waiting for another join"), "{err}");
    assert!(
        err.contains("still running after 2 s") && err.contains("--lock-timeout"),
        "the wait was not bounded ({took:?}): {err}"
    );
    assert!(took < Duration::from_secs(20), "{took:?}");
    assert!(!std::path::Path::new(&c.p("a.state")).exists());
    drop(lock);
}
