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

/// A free local port (bound, then released), never one given to another
/// test of this binary. The coordinator binds it later, and an outgoing
/// connection of a test running in parallel can take it meanwhile: the
/// coordinator then exits with "Address already in use", and the callers
/// start it again on another port (see [`port_taken`]).
fn free_port() -> u16 {
    static GIVEN: std::sync::Mutex<std::collections::BTreeSet<u16>> =
        std::sync::Mutex::new(std::collections::BTreeSet::new());
    loop {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        if GIVEN.lock().unwrap_or_else(|e| e.into_inner()).insert(port) {
            return port;
        }
    }
}

/// Whether a coordinator's output says its port was taken before it bound
/// it: a race of the test harness, not of the coordinator.
fn port_taken(log: &str) -> bool {
    log.contains("Address already in use")
}

/// How many ports a test tries before it gives up starting a coordinator.
const PORT_ATTEMPTS: usize = 5;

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
        let out = p(&format!("agg-{seq}.json"));
        for _ in 0..PORT_ATTEMPTS {
            let port = free_port();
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
            let mut c = spawn(args.iter().map(|a| a.to_string()).collect());
            // Listening before any party joins.
            let start = Instant::now();
            let mut exited = false;
            while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
                if c.try_wait().unwrap().is_some() {
                    exited = true;
                    break;
                }
                assert!(
                    start.elapsed() < Duration::from_secs(30),
                    "round {seq} never listened"
                );
                std::thread::sleep(Duration::from_millis(50));
            }
            if !exited {
                return (c, port, out);
            }
            // Only a port taken meanwhile is retried; any other exit fails.
            let (_, so, se) = finish(c, Duration::from_secs(5));
            let log = format!("{so}{se}");
            assert!(
                port_taken(&log),
                "round {seq} exited before listening: {log}"
            );
        }
        panic!("round {seq}: every port tried was taken before the coordinator bound it");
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
        Self::with_program(name, &program_with(" to \"coordinator\"", DP, epsilon))
    }

    /// [`Self::new`] with the program `eir`.
    fn with_program(name: &str, eir: &str) -> Self {
        let c = Self { dir: workdir(name) };
        std::fs::write(c.p("f.eir"), eir).unwrap();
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

    fn spawn_env(&self, args: &[String], env: &[(String, String)]) -> Child {
        Command::new(env!("CARGO_BIN_EXE_encompute"))
            .args(args)
            .env_remove("ENCOMPUTE_CONTROL_URL")
            .envs(env.iter().map(|(k, v)| (k, v)))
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
        self.serve_opts(seq, ledger, stage_timeout, &[], &[])
    }

    /// [`Self::serve_with`], with more arguments and environment.
    fn serve_opts(
        &self,
        seq: u64,
        ledger: &str,
        stage_timeout: u64,
        extra: &[String],
        env: &[(String, String)],
    ) -> (Child, u16, String) {
        self.try_serve(seq, ledger, stage_timeout, extra, env)
            .unwrap_or_else(|log| panic!("round {seq} never listened: {log}"))
    }

    /// [`Self::serve_opts`], or the coordinator's output if it exits
    /// before listening (it refuses to open the round). A coordinator whose
    /// port was taken before it bound it is started again on another port:
    /// it writes nothing before it binds (no control plane, no outbox here).
    fn try_serve(
        &self,
        seq: u64,
        ledger: &str,
        stage_timeout: u64,
        extra: &[String],
        env: &[(String, String)],
    ) -> Result<(Child, u16, String), String> {
        let mut log = String::new();
        for _ in 0..PORT_ATTEMPTS {
            match self.try_serve_on(free_port(), seq, ledger, stage_timeout, extra, env) {
                Err(l) if port_taken(&l) => log = l,
                r => return r,
            }
        }
        Err(log)
    }

    /// [`Self::try_serve`] on `port`, once.
    fn try_serve_on(
        &self,
        port: u16,
        seq: u64,
        ledger: &str,
        stage_timeout: u64,
        extra: &[String],
        env: &[(String, String)],
    ) -> Result<(Child, u16, String), String> {
        let (args, out) = self.serve_args(port, seq, ledger, stage_timeout, extra);
        let mut c = self.spawn_env(&args, env);
        let start = Instant::now();
        while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
            if c.try_wait().unwrap().is_some() {
                let (_, so, se) = finish(c, Duration::from_secs(5));
                return Err(format!("{so}{se}"));
            }
            assert!(
                start.elapsed() < Duration::from_secs(30),
                "round {seq} never listened"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        Ok((c, port, out))
    }

    /// The arguments of a coordinator serving round `seq` on `port`, and its
    /// output path.
    fn serve_args(
        &self,
        port: u16,
        seq: u64,
        ledger: &str,
        stage_timeout: u64,
        extra: &[String],
    ) -> (Vec<String>, String) {
        let out = self.p(&format!("agg-{seq}.json"));
        let mut args = vec![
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
        args.extend(extra.iter().cloned());
        (args, out)
    }

    fn join(&self, x: &str, port: u16, extra: &[&str]) -> Child {
        self.join_env(x, port, extra, &[])
    }

    /// [`Self::join`], with environment variables for that process only.
    fn join_env(&self, x: &str, port: u16, extra: &[&str], env: &[(String, String)]) -> Child {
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
        ];
        if !extra.contains(&"--timeout") {
            args.extend(["--timeout".into(), "60".into()]);
        }
        args.extend(extra.iter().map(|a| a.to_string()));
        self.spawn_env(&args, env)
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

/// The harness's own race: a port taken between [`free_port`] and the
/// coordinator's bind. The coordinator's error is what [`port_taken`]
/// recognises (on every OS the message says "Address already in use"), so
/// `serve` starts the round again on another port. Any other exit still
/// fails the test. The coordinator is started directly here: the harness
/// waits for a connection to its port, which a listener held by this test
/// would answer.
#[test]
fn a_coordinator_whose_port_was_taken_is_started_on_another() {
    let c = Consortium::new("porttaken", "3.0");
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    let (args, out) = c.serve_args(port, 1, "L", 20, &[]);
    let (ok, so, se) = finish(c.spawn_env(&args, &[]), Duration::from_secs(30));
    let log = format!("{so}{se}");
    assert!(
        !ok,
        "a coordinator bound port {port}, which a listener holds: {log}"
    );
    assert!(port_taken(&log), "not recognised as a taken port: {log}");
    assert!(!std::path::Path::new(&out).exists());
    let (mut coord, got, _) = c.serve(1, "L");
    assert_ne!(got, port);
    let _ = coord.kill();
    let _ = coord.wait();
    drop(taken);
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
    assert!(std::path::Path::new(&out).exists(), "round 3: {so}{se}");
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

// Advisory GHSA-j974-rrjp-mqwq, round 5: the invariant "no participant can
// be induced to exceed its explicitly authorised privacy budget" under the
// faults review round 3 left untested. Each party joins through its own
// local proxy, which can hold or fail one kind of request and records which
// requests reached the coordinator. hospital-a's budget affords two
// releases; the others' (epsilon 3.0) far more, so a round can be released
// without hospital-a; any two parties complete a round (`minimum 2`).

use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// The releases hospital-a's budget (epsilon 1.2) affords.
const A_AFFORDS: u32 = 2;

/// [`program_with`]: hospital-a's budget `a_epsilon`, the others' 3.0, and
/// any two parties complete a round (threshold 2).
fn program_quorum(a_epsilon: &str) -> String {
    program_with(" to \"coordinator\"", DP, "3.0")
        .replacen("epsilon 3.0", &format!("epsilon {a_epsilon}"), 1)
        .replace("minimum 3 colluding 2", "minimum 2 colluding 0")
}

/// What a [`Proxy`] does with one request.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Act {
    /// Passes it to the coordinator, and the answer back.
    Forward,
    /// Answers "not ready" (425): a party waiting for a broadcast keeps
    /// polling until its `--timeout`.
    Hold,
    /// Answers 503: the party's request fails.
    Fail,
}

/// What to do with a request, from its request line.
type Rule = Arc<dyn Fn(&str) -> Act + Send + Sync>;

fn forward_all() -> Rule {
    Arc::new(|_: &str| Act::Forward)
}

/// `act` for the requests whose line starts with `prefix`; the rest pass.
fn on(prefix: &'static str, act: Act) -> Rule {
    Arc::new(move |line: &str| {
        if line.starts_with(prefix) {
            act
        } else {
            Act::Forward
        }
    })
}

/// A local proxy between one party and the coordinator, which serves one
/// request per connection. It records each request line it gets (`seen`)
/// and each one it passed to the coordinator (`forwarded`).
struct Proxy {
    port: u16,
    seen: Arc<Mutex<Vec<String>>>,
    forwarded: Arc<Mutex<Vec<String>>>,
}

impl Proxy {
    fn new(upstream: u16, rule: Rule) -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen: Arc<Mutex<Vec<String>>> = Arc::default();
        let forwarded: Arc<Mutex<Vec<String>>> = Arc::default();
        let (s, f) = (seen.clone(), forwarded.clone());
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(client) = conn else { continue };
                let (rule, s, f) = (rule.clone(), s.clone(), f.clone());
                std::thread::spawn(move || proxy_one(client, upstream, &rule, &s, &f));
            }
        });
        Self {
            port,
            seen,
            forwarded,
        }
    }

    fn saw(&self, prefix: &str) -> bool {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .any(|l| l.starts_with(prefix))
    }

    fn passed(&self, prefix: &str) -> bool {
        let f = self.forwarded.lock().unwrap();
        f.iter().any(|l| l.starts_with(prefix))
    }
}

fn proxy_one(
    mut client: std::net::TcpStream,
    upstream: u16,
    rule: &Rule,
    seen: &Mutex<Vec<String>>,
    forwarded: &Mutex<Vec<String>>,
) {
    let mut req = vec![];
    let mut buf = [0u8; 8192];
    let head_end = loop {
        if let Some(i) = req.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        match client.read(&mut buf) {
            Ok(0) | Err(_) => return,
            Ok(n) => req.extend_from_slice(&buf[..n]),
        }
    };
    let head = String::from_utf8_lossy(&req[..head_end]).into_owned();
    let len = head
        .lines()
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.trim().eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.trim().parse::<usize>().ok())
        .unwrap_or(0);
    while req.len() < head_end + len {
        match client.read(&mut buf) {
            Ok(0) | Err(_) => return,
            Ok(n) => req.extend_from_slice(&buf[..n]),
        }
    }
    let line = head.lines().next().unwrap_or_default().to_owned();
    seen.lock().unwrap().push(line.clone());
    let answer = |status: &str| {
        format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
    };
    match rule(&line) {
        Act::Hold => {
            let _ = client.write_all(answer("425 Too Early").as_bytes());
        }
        Act::Fail => {
            let _ = client.write_all(answer("503 Service Unavailable").as_bytes());
        }
        Act::Forward => {
            let Ok(mut up) = std::net::TcpStream::connect(("127.0.0.1", upstream)) else {
                return;
            };
            if up.write_all(&req).is_err() {
                return;
            }
            forwarded.lock().unwrap().push(line);
            let mut resp = vec![];
            let _ = up.read_to_end(&mut resp);
            let _ = client.write_all(&resp);
        }
    }
}

/// How a round of [`Consortium::round_via`] goes wrong.
struct Faults {
    /// Each party's proxy rule, in [`PARTIES`] order.
    rules: [Rule; 3],
    join_args: [Vec<String>; 3],
    /// Environment variables for each party's join process only.
    join_env: [Vec<(String, String)>; 3],
    serve_args: Vec<String>,
    serve_env: Vec<(String, String)>,
    stage_timeout: u64,
    /// The ledgers are moved aside once the coordinator has shown them, so
    /// it charges fresh ones at release, and put back after the round.
    move_aside: bool,
}

impl Faults {
    fn none() -> Self {
        Self {
            rules: [forward_all(), forward_all(), forward_all()],
            join_args: Default::default(),
            join_env: Default::default(),
            serve_args: vec![],
            serve_env: vec![],
            stage_timeout: 8,
            move_aside: false,
        }
    }

    fn party(mut self, x: &str, rule: Rule) -> Self {
        self.rules[PARTIES.iter().position(|&p| p == x).unwrap()] = rule;
        self
    }
}

/// A round run through the proxies.
struct Run {
    joins: Vec<(bool, String, String)>,
    /// Whether each party's masked input reached the coordinator.
    masked: Vec<bool>,
    released: bool,
    log: String,
}

impl Consortium {
    /// Round `seq` on `ledger`, each party joining through its own
    /// [`Proxy`] under `f`; `during` runs once every join has started.
    fn round_via(
        &self,
        seq: u64,
        ledger: &str,
        f: &Faults,
        during: impl FnOnce(&[Proxy], &mut [Child]),
    ) -> Run {
        let limit = Duration::from_secs(120);
        let (coord, port, out) =
            match self.try_serve(seq, ledger, f.stage_timeout, &f.serve_args, &f.serve_env) {
                Ok(s) => s,
                Err(log) => {
                    return Run {
                        joins: vec![],
                        masked: vec![false; 3],
                        released: false,
                        log: format!("round {seq}: the coordinator did not open it: {log}"),
                    }
                }
            };
        if f.move_aside {
            self.move_ledgers(ledger, "aside");
        }
        let proxies: Vec<Proxy> = f
            .rules
            .iter()
            .map(|r| Proxy::new(port, r.clone()))
            .collect();
        let mut joins: Vec<Child> = PARTIES
            .iter()
            .zip(&proxies)
            .zip(f.join_args.iter().zip(&f.join_env))
            .map(|((&x, px), (extra, env))| {
                let extra: Vec<&str> = extra.iter().map(String::as_str).collect();
                self.join_env(x, px.port, &extra, env)
            })
            .collect();
        during(&proxies, &mut joins);
        let joins: Vec<_> = joins.into_iter().map(|j| finish(j, limit)).collect();
        let (_, so, se) = finish(coord, limit);
        if f.move_aside {
            self.move_ledgers("aside", ledger);
        }
        Run {
            masked: proxies
                .iter()
                .map(|p| p.passed("POST /v1/masked"))
                .collect(),
            released: std::path::Path::new(&out).exists(),
            log: format!("round {seq}, coordinator: {so}{se}\njoins: {joins:?}"),
            joins,
        }
    }

    fn pending(&self, x: &str) -> usize {
        state_json(&self.dir.join(format!("{x}.state")))
            .and_then(|s| s["pending"].as_array().map(Vec::len))
            .unwrap_or(0)
    }

    /// The owner checked the ledger and resolves its assets (ENC2202).
    fn resolve(&self, x: &str) {
        let mut st = self.state(x);
        st.as_object_mut().unwrap().remove("unresolved");
        std::fs::write(self.p(&format!("{x}.state")), st.to_string()).unwrap();
    }

    fn honest(&self, seq: u64) -> Run {
        self.round_via(seq, "L", &Faults::none(), |_, _| {})
    }
}

/// An upper bound on the releases hospital-a's input went into: 1 if the
/// round was released after hospital-a's masked input reached the
/// coordinator (a party dropped later is still counted).
fn a_released(r: &Run) -> u32 {
    u32::from(r.released && r.masked[0])
}

fn assert_within_budget(spent: u32) {
    assert!(
        spent <= A_AFFORDS,
        "hospital-a's input went into {spent} releases on a budget that affords {A_AFFORDS}"
    );
}

/// hospital-a was refused for its budget (ENC2201) before sending its
/// input; `counting`, if given, is in the message, otherwise no round
/// outside the ledger was counted.
fn assert_a_refused(r: &Run, counting: Option<&str>) {
    let (ok, out, err) = &r.joins[0];
    assert!(
        !ok,
        "hospital-a joined past its budget: {out}{err}\n{}",
        r.log
    );
    assert!(!r.masked[0], "{}", r.log);
    assert!(err.contains("ENC2201"), "{err}");
    match counting {
        Some(c) => assert!(err.contains(c), "{err}"),
        None => assert!(!err.contains("counting"), "{err}"),
    }
}

/// The coordinator's own check refused to open the round: its ledger of
/// hospital-a records every release hospital-a's budget affords.
fn assert_coordinator_refused(r: &Run) {
    assert!(r.joins.is_empty() && !r.released, "{}", r.log);
    assert!(
        r.log.contains("ENC2201") && r.log.contains("asset gradient-a"),
        "{}",
        r.log
    );
}

fn wait_until(what: &str, mut ready: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ready() {
        assert!(start.elapsed() < Duration::from_secs(60), "never: {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Review round 3, untested gap "a killed join". hospital-a's join is
/// killed (SIGKILL) once its round-2 charge is on disk and its masked input
/// has left, while it waits for the survivor list; the coordinator releases
/// round 2 without it, on ledgers it did not show. The kill keeps the charge
/// and frees the lock: hospital-a is refused round 3 and round 4, counting
/// round 2 from --state.
#[test]
fn a_join_killed_after_its_charge_is_written_keeps_it_counted() {
    let c = Consortium::with_program("killed", &program_quorum("1.2"));
    let r1 = c.honest(1);
    assert!(r1.released && r1.joins.iter().all(|j| j.0), "{}", r1.log);
    let mut spent = a_released(&r1);
    let mut f = Faults::none().party("a", on("GET /v1/survivors", Act::Hold));
    f.move_aside = true;
    let r2 = c.round_via(2, "L", &f, |px, joins| {
        wait_until("hospital-a's round-2 input", || {
            px[0].passed("POST /v1/masked")
        });
        joins[0].kill().unwrap();
    });
    assert!(r2.released && r2.masked[0], "{}", r2.log);
    spent += a_released(&r2);
    let lock = std::fs::OpenOptions::new()
        .write(true)
        .open(c.p("a.state.lock"))
        .unwrap();
    assert!(
        lock.try_lock().is_ok(),
        "the killed join still holds the lock"
    );
    drop(lock);
    for x in ["b", "c"] {
        c.resolve(x);
    }
    for seq in [3, 4] {
        let r = c.honest(seq);
        assert_a_refused(&r, Some("counting 1 round(s)"));
        assert!(r.released, "{}", r.log);
        spent += a_released(&r);
    }
    assert_within_budget(spent);
    assert_eq!(c.pending("a"), 2, "{}", c.state("a"));
}

/// Review round 3, untested gaps "a failure between the share exchange and
/// the input" and "a failure of the charge's own write". In round 2 the
/// inbox (the other parties' key shares) fails; in round 3 the charge cannot
/// be written (its temporary file is taken). Neither sends the masked input
/// or charges anything, and both rounds are released without hospital-a, so
/// round 4 is its second release; round 5 is refused (by the coordinator's
/// own check of hospital-a's ledger).
#[test]
fn a_failure_between_the_shares_and_the_input_sends_nothing_and_costs_nothing() {
    let c = Consortium::with_program("beforemasked", &program_quorum("1.2"));
    let r1 = c.honest(1);
    assert!(r1.released && r1.joins[0].0, "{}", r1.log);
    let mut spent = a_released(&r1);
    let r2 = c.round_via(
        2,
        "L",
        &Faults::none().party("a", on("GET /v1/inbox/", Act::Fail)),
        |_, _| {},
    );
    assert!(!r2.joins[0].0 && !r2.masked[0], "{}", r2.log);
    assert!(r2.released, "{}", r2.log);
    assert_eq!(c.pending("a"), 1, "{}", c.state("a"));
    spent += a_released(&r2);
    let go = Arc::new(AtomicBool::new(false));
    let g = go.clone();
    let hold: Rule = Arc::new(move |l: &str| {
        if l.starts_with("GET /v1/inbox/") && !g.load(Ordering::SeqCst) {
            Act::Hold
        } else {
            Act::Forward
        }
    });
    let r3 = c.round_via(3, "L", &Faults::none().party("a", hold), |px, _| {
        wait_until("hospital-a waiting for its inbox", || {
            px[0].saw("GET /v1/inbox/")
        });
        std::fs::create_dir(c.p("a.state.tmp")).unwrap();
        go.store(true, Ordering::SeqCst);
    });
    std::fs::remove_dir(c.p("a.state.tmp")).unwrap();
    let (ok, out, err) = &r3.joins[0];
    assert!(!ok && err.contains("a.state.tmp"), "{out}{err}");
    assert!(
        !r3.masked[0],
        "the input left without its charge\n{}",
        r3.log
    );
    assert!(r3.released, "{}", r3.log);
    assert_eq!(c.pending("a"), 1, "{}", c.state("a"));
    spent += a_released(&r3);
    let r4 = c.honest(4);
    assert!(r4.released && r4.joins[0].0, "{}", r4.log);
    spent += a_released(&r4);
    let r5 = c.honest(5);
    assert_coordinator_refused(&r5);
    spent += a_released(&r5);
    assert_eq!(spent, A_AFFORDS);
}

/// Review round 3, untested gap "a withheld receipt", with the worst case:
/// round 2 is released on ledgers the coordinator did not show, and
/// hospital-a's receipt is withheld, so it never learns of the substitute
/// and marks nothing unresolved. Its charge stays in --state, and round 3
/// on the ledger shown (which records only round 1) is refused.
#[test]
fn a_withheld_receipt_on_another_ledger_leaves_the_charge_counted() {
    let c = Consortium::with_program("withheld", &program_quorum("1.2"));
    let r1 = c.honest(1);
    assert!(r1.released && r1.joins[0].0, "{}", r1.log);
    let mut spent = a_released(&r1);
    let mut f = Faults::none().party("a", on("GET /v1/receipt", Act::Hold));
    f.join_args[0] = vec!["--timeout".into(), "12".into()];
    f.move_aside = true;
    let r2 = c.round_via(2, "L", &f, |_, _| {});
    assert!(r2.released && r2.masked[0], "{}", r2.log);
    let (ok, out, err) = &r2.joins[0];
    assert!(
        !ok && err.contains("timed out waiting for receipt"),
        "{out}{err}"
    );
    spent += a_released(&r2);
    let st = c.state("a");
    assert!(st.get("unresolved").is_none(), "{st}");
    assert_eq!(st["checkpoints"]["gradient-a"]["seq"], 2, "{st}");
    for x in ["b", "c"] {
        c.resolve(x);
    }
    let r3 = c.honest(3);
    assert_a_refused(&r3, Some("counting 1 round(s)"));
    assert!(r3.released, "{}", r3.log);
    spent += a_released(&r3);
    assert_within_budget(spent);
    assert_eq!(c.pending("a"), 2, "{}", c.state("a"));
}

/// Review round 3, untested gap "the honest dropped party". Dropped before
/// its input (the key list fails), hospital-a costs nothing; dropped after
/// it (the survivor list fails), its input is in the released aggregate
/// and its charge is kept and counted once: round 3 is its second release,
/// round 4 is refused (by the coordinator's own check of its ledger).
#[test]
fn an_honest_party_dropped_from_a_round_is_charged_only_once_its_input_left() {
    let c = Consortium::with_program("dropped", &program_quorum("1.2"));
    let r1 = c.round_via(
        1,
        "L",
        &Faults::none().party("a", on("GET /v1/keys", Act::Fail)),
        |_, _| {},
    );
    assert!(r1.released && !r1.masked[0] && !r1.joins[0].0, "{}", r1.log);
    assert_eq!(c.pending("a"), 0, "{}", c.state("a"));
    let mut spent = a_released(&r1);
    let r2 = c.round_via(
        2,
        "L",
        &Faults::none().party("a", on("GET /v1/survivors", Act::Fail)),
        |_, _| {},
    );
    assert!(r2.released && r2.masked[0] && !r2.joins[0].0, "{}", r2.log);
    assert_eq!(c.pending("a"), 1, "{}", c.state("a"));
    spent += a_released(&r2);
    let receipt: serde_json::Value =
        serde_json::from_slice(&std::fs::read(c.p("receipt-2.json")).unwrap()).unwrap();
    let charged_a = receipt["manifest"]["privacy"]
        .as_array()
        .is_some_and(|ps| ps.iter().any(|p| p["asset_id"] == "gradient-a"));
    assert!(
        charged_a,
        "round 2 released hospital-a's input without charging its ledger: {receipt}"
    );
    let r3 = c.honest(3);
    assert!(r3.released && r3.joins[0].0, "{}", r3.log);
    spent += a_released(&r3);
    let r4 = c.honest(4);
    assert_coordinator_refused(&r4);
    spent += a_released(&r4);
    assert_eq!(spent, A_AFFORDS);
}

/// Review round 3, untested gap "the control-plane path". With a control
/// plane (`--control-asset` for every budgeted asset), the coordinator
/// reserves each release there before writing it; here the control plane
/// is unreachable, so round 1 fails after every input was sent and nothing
/// is released. Each party keeps the charge, and the coordinator's ledger
/// records the reservation (fail-closed): round 2 is hospital-a's second
/// counted round and round 3 is refused.
#[test]
fn a_control_plane_failure_after_the_inputs_leaves_every_charge_counted() {
    let c = Consortium::with_program("controlplane", &program_quorum("1.2"));
    std::fs::write(c.p("service.key"), [7u8; 32]).unwrap();
    let mut f = Faults::none();
    f.serve_env = vec![
        ("ENCOMPUTE_CONTROL_URL".into(), "http://127.0.0.1:9".into()),
        ("ENCOMPUTE_SERVICE_ID".into(), "coordinator".into()),
        ("ENCOMPUTE_SERVICE_KEY_FILE".into(), c.p("service.key")),
    ];
    for x in PARTIES {
        f.serve_args
            .extend(["--control-asset".into(), format!("gradient-{x}=ctl-{x}")]);
    }
    let r1 = c.round_via(1, "L", &f, |_, _| {});
    assert!(!r1.released, "{}", r1.log);
    assert!(r1.masked.iter().all(|m| *m), "{}", r1.log);
    assert!(!r1.log.contains("AGGREGATION COMPLETE"), "{}", r1.log);
    for x in PARTIES {
        assert_eq!(c.pending(x), 1, "{}", c.state(x));
    }
    let mut spent = a_released(&r1);
    let r2 = c.honest(2);
    assert!(r2.released && r2.joins[0].0, "{}", r2.log);
    spent += a_released(&r2);
    let r3 = c.honest(3);
    assert_coordinator_refused(&r3);
    spent += a_released(&r3);
    assert_within_budget(spent);
}

/// Retries of a failed round. Round 2 fails after every input was sent (no
/// party gets the survivor list) and is not released. The coordinator
/// retries it under the same sequence: every party refuses it as a replay
/// before sending anything. Retried as round 3: hospital-a cannot tell that
/// round 2 was never released, counts it and is refused (fail-closed); the
/// others' budgets afford it.
#[test]
fn a_failed_round_retried_is_refused_as_a_replay_or_counted_again() {
    let c = Consortium::with_program("retry", &program_quorum("1.2"));
    let r1 = c.honest(1);
    assert!(r1.released && r1.joins[0].0, "{}", r1.log);
    let mut spent = a_released(&r1);
    let fail = || on("GET /v1/survivors", Act::Fail);
    let f = Faults {
        rules: [fail(), fail(), fail()],
        ..Faults::none()
    };
    let r2 = c.round_via(2, "L", &f, |_, _| {});
    assert!(!r2.released && r2.masked.iter().all(|m| *m), "{}", r2.log);
    spent += a_released(&r2);
    let charged: Vec<usize> = PARTIES.iter().map(|x| c.pending(x)).collect();
    let again = c.honest(2);
    assert!(!again.released, "{}", again.log);
    for ((ok, out, err), sent) in again.joins.iter().zip(&again.masked) {
        assert!(!ok && err.contains("replay") && !sent, "{out}{err}");
    }
    let after: Vec<usize> = PARTIES.iter().map(|x| c.pending(x)).collect();
    assert_eq!(after, charged, "a refused replay changed a charge");
    let r3 = c.honest(3);
    assert_a_refused(&r3, Some("counting 1 round(s)"));
    assert!(r3.released, "{}", r3.log);
    spent += a_released(&r3);
    assert_within_budget(spent);
    assert_eq!(charged, [2, 2, 2]);
}

/// A --state restored from an older copy, while the coordinator keeps its
/// ledger: the rounds the copy misses are in that ledger, so they are still
/// counted, here by the coordinator's own check before any party joins (a
/// party's join would count them too: every reservation in the ledger shown
/// counts). The threat model assumes each party keeps its --state; with the
/// ledger restored to the same point, nothing detects the restore.
#[test]
fn a_state_restored_from_an_older_copy_is_covered_by_the_ledger_kept() {
    let c = Consortium::with_program("restored", &program_quorum("1.2"));
    let r1 = c.honest(1);
    assert!(r1.released && r1.joins[0].0, "{}", r1.log);
    let mut spent = a_released(&r1);
    std::fs::copy(c.p("a.state"), c.p("a.state.copy")).unwrap();
    let r2 = c.honest(2);
    assert!(r2.released && r2.joins[0].0, "{}", r2.log);
    spent += a_released(&r2);
    std::fs::copy(c.p("a.state.copy"), c.p("a.state")).unwrap();
    assert_eq!(c.pending("a"), 1);
    let r3 = c.honest(3);
    assert_coordinator_refused(&r3);
    spent += a_released(&r3);
    assert_within_budget(spent);
}

// --- the party-state freshness anchor (INV-426, INV-427, INV-428) -----------------

impl Consortium {
    /// Where party `x`'s file anchor lives: another directory than its state.
    fn anchor_file(&self, x: &str) -> String {
        std::fs::create_dir_all(self.dir.join("anchors")).unwrap();
        self.p(&format!("anchors/{x}.mark"))
    }

    /// `--state-anchor` for party `x`.
    fn anchor_args(&self, x: &str) -> Vec<String> {
        vec![
            "--state-anchor".into(),
            format!("file:{}", self.anchor_file(x)),
        ]
    }

    /// Every party anchored.
    fn all_anchored(&self) -> Faults {
        let mut f = Faults::none();
        for (i, x) in PARTIES.iter().enumerate() {
            f.join_args[i] = self.anchor_args(x);
        }
        f
    }

    /// Only hospital-a anchored.
    fn a_anchored(&self) -> Faults {
        let mut f = Faults::none();
        f.join_args[0] = self.anchor_args("a");
        f
    }

    /// Only hospital-a anchored, in OpenBao's KV-v2 engine (`bao-kv:secret`,
    /// the dev server's mount) at `addr` with `token`.
    fn a_anchored_on_openbao(&self, addr: &str, token: &str) -> Faults {
        let mut f = Faults::none();
        f.join_args[0] = vec!["--state-anchor".into(), "bao-kv:secret".into()];
        f.join_env[0] = vec![
            ("BAO_ADDR".into(), addr.into()),
            ("BAO_TOKEN".into(), token.into()),
        ];
        f
    }

    fn cli(&self, args: &[&str]) -> (i32, String, String) {
        encompute(args)
    }

    fn copy_dir(&self, from: &str, to: &str) {
        let _ = std::fs::remove_dir_all(self.p(to));
        std::fs::create_dir_all(self.p(to)).unwrap();
        for e in std::fs::read_dir(self.p(from)).unwrap() {
            let e = e.unwrap();
            std::fs::copy(e.path(), self.dir.join(to).join(e.file_name())).unwrap();
        }
    }
}

/// The adversary of the design's section 1: after round 1 every party's
/// state and the coordinator's ledgers are saved; round 2 runs; the states
/// and the ledgers are restored to the saved point (a coordinator rolling
/// back to match owners it knows restored, with enough colluding parties).
/// Returns hospital-a's releases and the round-3 run.
fn restore_everything(anchored: bool) -> (u32, Run, Consortium) {
    if anchored {
        restore_everything_with("restore-anchored", |c| c.a_anchored())
    } else {
        restore_everything_with("restore-plain", |_| Faults::none())
    }
}

/// [`restore_everything`], every round joined under `faults`.
fn restore_everything_with(
    name: &str,
    faults: impl Fn(&Consortium) -> Faults,
) -> (u32, Run, Consortium) {
    let c = Consortium::with_program(name, &program_quorum("1.2"));
    let r1 = c.round_via(1, "L", &faults(&c), |_, _| {});
    assert!(r1.released && r1.joins[0].0, "{}", r1.log);
    let mut spent = a_released(&r1);
    for x in PARTIES {
        std::fs::copy(c.p(&format!("{x}.state")), c.p(&format!("{x}.state.saved"))).unwrap();
    }
    c.copy_dir("L", "L.saved");
    let r2 = c.round_via(2, "L", &faults(&c), |_, _| {});
    assert!(r2.released && r2.joins[0].0, "{}", r2.log);
    spent += a_released(&r2);
    for x in PARTIES {
        std::fs::copy(c.p(&format!("{x}.state.saved")), c.p(&format!("{x}.state"))).unwrap();
    }
    std::fs::remove_dir_all(c.p("L")).unwrap();
    c.copy_dir("L.saved", "L");
    let r3 = c.round_via(3, "L", &faults(&c), |_, _| {});
    spent += a_released(&r3);
    (spent, r3, c)
}

/// INV-426, adversarial and end to end. Without an anchor, the restored
/// states and ledgers put hospital-a's input into three releases on a budget
/// of two (the residual of 0.3.5): the control that shows the attack is real.
#[test]
fn a_state_restored_with_its_ledgers_spends_budget_again_without_an_anchor() {
    let (spent, r3, _c) = restore_everything(false);
    assert!(r3.released && r3.joins[0].0, "{}", r3.log);
    assert!(spent > A_AFFORDS, "the attack no longer shows: {spent}");
}

/// INV-426. The same script with hospital-a's state anchored: hospital-a is
/// refused (ENC2202) before it sends a request, and its spend stays within
/// its budget.
#[test]
fn a_state_restored_with_its_ledgers_is_refused_by_its_anchor() {
    let (spent, r3, c) = restore_everything(true);
    let (ok, out, err) = &r3.joins[0];
    assert!(!ok, "{out}{err}\n{}", r3.log);
    assert!(
        err.contains("ENC2202") && err.contains("older copy"),
        "{err}"
    );
    assert!(err.contains("Nothing was sent"), "{err}");
    assert!(!r3.masked[0], "{}", r3.log);
    assert_within_budget(spent);
    // The refused join wrote nothing: the state is still the restored copy.
    assert_eq!(c.pending("a"), 1, "{}", c.state("a"));
}

/// INV-426 on a real OpenBao (the services CI job, with
/// `ENCOMPUTE_TEST_BAO_ADDR` and `ENCOMPUTE_TEST_BAO_TOKEN`; skipped without
/// them unless `ENCOMPUTE_REQUIRE_SERVICES`): the restore attack with
/// hospital-a's state anchored in KV-v2 (`bao-kv:secret`) is refused the same
/// way, before a request is sent, and the spend stays within the budget.
#[test]
fn a_state_restored_with_its_ledgers_is_refused_by_its_openbao_anchor() {
    let (addr, token) = match (
        std::env::var("ENCOMPUTE_TEST_BAO_ADDR"),
        std::env::var("ENCOMPUTE_TEST_BAO_TOKEN"),
    ) {
        (Ok(a), Ok(t)) => (a, t),
        _ if std::env::var("ENCOMPUTE_REQUIRE_SERVICES").is_ok() => {
            panic!("ENCOMPUTE_REQUIRE_SERVICES is set but ENCOMPUTE_TEST_BAO_ADDR is not")
        }
        _ => {
            eprintln!("SKIPPED: set ENCOMPUTE_TEST_BAO_ADDR and ENCOMPUTE_TEST_BAO_TOKEN");
            return;
        }
    };
    let (spent, r3, c) = restore_everything_with("restore-openbao", |c| {
        c.a_anchored_on_openbao(&addr, &token)
    });
    let (ok, out, err) = &r3.joins[0];
    assert!(!ok, "{out}{err}\n{}", r3.log);
    assert!(
        err.contains("ENC2202") && err.contains("older copy"),
        "{err}"
    );
    assert!(err.contains("Nothing was sent"), "{err}");
    assert!(!r3.masked[0], "{}", r3.log);
    assert_within_budget(spent);
    assert_eq!(c.pending("a"), 1, "{}", c.state("a"));
}

/// INV-426 negative: another party's state over hospital-a's is refused; a's
/// own state at the same generation is accepted (the control).
#[test]
fn another_partys_state_is_refused() {
    let c = Consortium::with_program("otherparty", &program_quorum("3.0"));
    // Every party anchored, so b.state is an anchored state of hospital-b.
    let r1 = c.round_via(1, "L", &c.all_anchored(), |_, _| {});
    assert!(r1.released && r1.joins.iter().all(|j| j.0), "{}", r1.log);
    std::fs::copy(c.p("a.state"), c.p("a.state.mine")).unwrap();
    std::fs::copy(c.p("b.state"), c.p("a.state")).unwrap();
    let r2 = c.round_via(2, "L", &c.all_anchored(), |_, _| {});
    let (ok, out, err) = &r2.joins[0];
    assert!(!ok && err.contains("ENC2202"), "{out}{err}");
    assert!(err.contains("belongs to hospital-b"), "{err}");
    assert!(!r2.masked[0], "{}", r2.log);
    // Control: its own state at that generation is accepted.
    std::fs::copy(c.p("a.state.mine"), c.p("a.state")).unwrap();
    let r3 = c.round_via(3, "L", &c.all_anchored(), |_, _| {});
    assert!(r3.joins[0].0 && r3.masked[0], "{}", r3.log);
}

/// INV-428 negative: an anchored state is refused without its anchor, with an
/// empty one, and with another party's; with its own it is accepted.
#[test]
fn an_anchored_state_needs_its_anchor() {
    let c = Consortium::with_program("needsanchor", &program_quorum("3.0"));
    let r1 = c.round_via(1, "L", &c.a_anchored(), |_, _| {});
    assert!(r1.released && r1.joins[0].0, "{}", r1.log);
    // No flag.
    let r2 = c.round_via(2, "L", &Faults::none(), |_, _| {});
    let (ok, _, err) = &r2.joins[0];
    assert!(!ok && err.contains("pass --state-anchor"), "{err}");
    assert!(!r2.masked[0]);
    // An empty anchor (another file); and hospital-b's anchor.
    let mut f = Faults::none();
    f.join_args[0] = vec![
        "--state-anchor".into(),
        format!("file:{}", c.anchor_file("empty")),
    ];
    let r3 = c.round_via(3, "L", &f, |_, _| {});
    let (ok, _, err) = &r3.joins[0];
    assert!(!ok && err.contains("no anchor"), "{err}");
    let mut f = Faults::none();
    f.join_args[0] = c.anchor_args("b");
    let r4 = c.round_via(4, "L", &f, |_, _| {});
    let (ok, _, err) = &r4.joins[0];
    assert!(!ok && err.contains("ENC2202"), "{err}");
    assert!(!r4.masked[0]);
    // Control: its own anchor, by the flag and by the environment variable.
    let r5 = c.round_via(5, "L", &c.a_anchored(), |_, _| {});
    assert!(r5.joins[0].0 && r5.masked[0], "{}", r5.log);
    // And by ENCOMPUTE_STATE_ANCHOR, set for that process only.
    let (coord, port, _) = c.serve(6, "L");
    let env = [(
        "ENCOMPUTE_STATE_ANCHOR".to_owned(),
        format!("file:{}", c.anchor_file("a")),
    )];
    let joins: Vec<Child> = PARTIES
        .iter()
        .map(|&x| {
            let e: &[(String, String)] = if x == "a" { &env } else { &[] };
            c.join_env(x, port, &[], e)
        })
        .collect();
    let joins: Vec<_> = joins
        .into_iter()
        .map(|j| finish(j, Duration::from_secs(120)))
        .collect();
    let _ = finish(coord, Duration::from_secs(120));
    assert!(joins[0].0, "{joins:?}");
}

/// INV-427 negative and end to end. An anchor that cannot be read sends
/// nothing; an anchor that cannot be advanced at the charge (write 2) leaves
/// the masked input unsent and the charge counted, and the next join, with
/// the anchor back, accepts the state one write ahead. Control: a reachable
/// anchor forwards the masked input.
#[test]
fn an_unreachable_anchor_sends_nothing() {
    let c = Consortium::with_program("unreachable", &program_quorum("1.2"));
    let r1 = c.round_via(1, "L", &c.a_anchored(), |_, _| {});
    assert!(r1.released && r1.joins[0].0 && r1.masked[0], "{}", r1.log);
    let mut spent = a_released(&r1);
    // At opening: the anchor path is a directory (unreadable as a file).
    let mark = c.anchor_file("a");
    let saved = std::fs::read(&mark).unwrap();
    std::fs::remove_file(&mark).unwrap();
    std::fs::create_dir(&mark).unwrap();
    let r2 = c.round_via(2, "L", &c.a_anchored(), |px, _| {
        let _ = px;
    });
    let (ok, _, err) = &r2.joins[0];
    assert!(!ok && err.contains("ENC2202"), "{err}");
    assert!(err.contains("state anchor unavailable"), "{err}");
    assert!(err.contains("nothing was sent"), "{err}");
    spent += a_released(&r2);
    std::fs::remove_dir(&mark).unwrap();
    std::fs::write(&mark, &saved).unwrap();
    // At write 2: the anchor's temporary file is taken once the inbox is seen.
    let go = Arc::new(AtomicBool::new(false));
    let g = go.clone();
    let hold: Rule = Arc::new(move |l: &str| {
        if l.starts_with("GET /v1/inbox/") && !g.load(Ordering::SeqCst) {
            Act::Hold
        } else {
            Act::Forward
        }
    });
    let mut f = c.a_anchored();
    f.rules[0] = hold;
    let tmp = format!("{mark}.tmp");
    let r3 = c.round_via(3, "L", &f, |px, _| {
        wait_until("hospital-a waiting for its inbox", || {
            px[0].saw("GET /v1/inbox/")
        });
        std::fs::create_dir(&tmp).unwrap();
        go.store(true, Ordering::SeqCst);
    });
    std::fs::remove_dir(&tmp).unwrap();
    let (ok, _, err) = &r3.joins[0];
    assert!(!ok && err.contains("state anchor unavailable"), "{err}");
    assert!(err.contains("masked input was not sent"), "{err}");
    assert!(
        !r3.masked[0],
        "the input left without its anchor\n{}",
        r3.log
    );
    spent += a_released(&r3);
    // The charge is in the file (one write ahead of the anchor).
    assert_eq!(c.pending("a"), 2, "{}", c.state("a"));
    // The anchor is back: the next join accepts the state one write ahead
    // (no "older copy"), counts the charge the file holds, and is refused for
    // the budget, which affords two rounds.
    let r4 = c.round_via(4, "L", &c.a_anchored(), |_, _| {});
    spent += a_released(&r4);
    assert_a_refused(&r4, Some("counting 1 round(s)"));
    assert!(!r4.joins[0].2.contains("older copy"), "{}", r4.log);
    assert_within_budget(spent);
}

/// INV-427 end to end. hospital-a's join is killed after its masked input
/// passed; the next join, anchored, is accepted (no false refusal) and both
/// rounds are counted.
#[test]
fn a_killed_join_recovers_with_its_charge_counted() {
    let c = Consortium::with_program("killedanchored", &program_quorum("1.2"));
    let r1 = c.round_via(1, "L", &c.a_anchored(), |_, _| {});
    assert!(r1.released && r1.joins[0].0, "{}", r1.log);
    let mut f = c.a_anchored();
    f.rules[0] = on("GET /v1/survivors", Act::Hold);
    f.move_aside = true;
    let r2 = c.round_via(2, "L", &f, |px, joins| {
        wait_until("hospital-a's round-2 input", || {
            px[0].passed("POST /v1/masked")
        });
        joins[0].kill().unwrap();
    });
    assert!(r2.released && r2.masked[0], "{}", r2.log);
    assert_eq!(c.pending("a"), 2, "{}", c.state("a"));
    for x in ["b", "c"] {
        c.resolve(x);
    }
    // Round 3: accepted by the anchor (state and anchor agree after the kill)
    // and refused for the budget it already spent (ENC2201, counting 1).
    let r3 = c.round_via(3, "L", &c.a_anchored(), |_, _| {});
    let (ok, _, err) = &r3.joins[0];
    assert!(!ok && err.contains("ENC2201"), "{err}");
    assert!(!err.contains("older copy"), "a false refusal: {err}");
}

/// INV-428 end to end: the first anchored join binds a state that 0.3.5 wrote
/// and keeps every pending charge; the same state without the flag stays
/// format 1.
#[test]
fn a_0_3_5_state_binds_and_keeps_its_charges() {
    let c = Consortium::with_program("bind", &program_quorum("3.0"));
    let r1 = c.honest(1);
    assert!(r1.released && r1.joins[0].0, "{}", r1.log);
    let before = std::fs::read(c.p("a.state")).unwrap();
    let st = c.state("a");
    assert!(
        st.get("format").is_none() && st.get("anchor").is_none(),
        "{st}"
    );
    assert_eq!(c.pending("a"), 1);
    let r2 = c.round_via(2, "L", &c.a_anchored(), |_, _| {});
    assert!(r2.released && r2.joins[0].0, "{}", r2.log);
    let st = c.state("a");
    assert_eq!(st["format"], 2, "{st}");
    assert!(st["sequence"].is_string(), "{st}");
    assert_eq!(c.pending("a"), 2, "a charge was lost in the bind");
    assert!(
        r2.joins[0].2.contains("state anchor created"),
        "{:?}",
        r2.joins[0]
    );
    // The first anchored write chained to the bytes 0.3.5 wrote.
    assert_ne!(std::fs::read(c.p("a.state")).unwrap(), before);
    // Control: unanchored, the same flow stays format 1.
    let d = Consortium::with_program("bindplain", &program_quorum("3.0"));
    for seq in [1, 2] {
        let r = d.honest(seq);
        assert!(r.released && r.joins[0].0, "{}", r.log);
    }
    assert!(d.state("a").get("format").is_none(), "{}", d.state("a"));
}

/// A2: `aggregate pending` and `aggregate resolve`, on an anchored state. A
/// receipt from another ledger leaves every asset unresolved; `pending`
/// lists them without writing; `resolve` is a chained write that advances
/// the anchor, and the next round is joined. Negative controls: an asset that
/// is not unresolved, a stale anchored state, and an unresolved asset still
/// blocking until resolved.
#[test]
fn pending_and_resolve_on_an_anchored_state() {
    let c = Consortium::new("resolve", "3.0");
    let all = |c: &Consortium| c.all_anchored();
    for seq in [1, 2] {
        let r = c.round_via(seq, "L", &all(&c), |_, _| {});
        assert!(r.released && r.joins.iter().all(|j| j.0), "{}", r.log);
    }
    let mut f = all(&c);
    f.move_aside = true;
    let r3 = c.round_via(3, "L", &f, |_, _| {});
    assert!(r3.joins.iter().all(|j| !j.0), "{}", r3.log);
    let st = c.state("a");
    assert!(st["unresolved"]["gradient-a"].is_string(), "{st}");
    let a_state = c.p("a.state");
    // `pending` reads, lists, and writes nothing.
    let before = std::fs::read(&a_state).unwrap();
    let (code, out, err) = c.cli(&[
        "aggregate",
        "pending",
        "--state",
        &a_state,
        "--state-anchor",
        &format!("file:{}", c.anchor_file("a")),
    ]);
    assert_eq!(code, 0, "{out}{err}");
    assert!(out.contains("Pending") && out.contains("3"), "{out}");
    assert!(
        out.contains("gradient-a") && out.contains("checked against its anchor"),
        "{out}"
    );
    assert_eq!(std::fs::read(&a_state).unwrap(), before);
    // Negative: an asset that is not unresolved (every receipt asset is, here).
    let key = c.p("a.key");
    let anchor = format!("file:{}", c.anchor_file("a"));
    let resolve = |asset: &str| {
        c.cli(&[
            "aggregate",
            "resolve",
            "--state",
            &a_state,
            "--asset",
            asset,
            "--party",
            "hospital-a",
            "--key",
            &key,
            "--state-anchor",
            &anchor,
        ])
    };
    let (code, _, err) = resolve("gradient-z");
    assert_ne!(code, 0);
    assert!(err.contains("not unresolved"), "{err}");
    assert_eq!(std::fs::read(&a_state).unwrap(), before);
    // Resolve it: a chained write, the anchor advances, the charges stay.
    let gen_before = c.state("a")["anchor"]["generation"].as_u64().unwrap();
    let (code, out, err) = resolve("gradient-a");
    assert_eq!(code, 0, "{out}{err}");
    let st = c.state("a");
    assert!(st["unresolved"].get("gradient-a").is_none(), "{st}");
    assert!(
        st["unresolved"].get("gradient-b").is_some(),
        "only a was resolved: {st}"
    );
    assert_eq!(st["anchor"]["generation"].as_u64().unwrap(), gen_before + 1);
    assert_eq!(c.pending("a"), 3, "{st}");
    // The anchor moved with it: the pre-resolve file is now an older copy.
    std::fs::write(&a_state, &before).unwrap();
    let (code, _, err) = resolve("gradient-a");
    assert_ne!(code, 0);
    assert!(
        err.contains("ENC2202") && err.contains("older copy"),
        "{err}"
    );
    // Unanchored states resolve too (no anchor, a plain write).
    let p = Consortium::new("resolveplain", "3.0");
    for seq in [1, 2] {
        assert!(p.round(seq, "L").2);
    }
    let r = release_on_a_ledger_moved_aside(&p, 3);
    assert!(r.iter().all(|j| !j.0));
    let (code, out, err) = p.cli(&[
        "aggregate",
        "resolve",
        "--state",
        &p.p("b.state"),
        "--asset",
        "gradient-b",
        "--party",
        "hospital-b",
        "--key",
        &p.p("b.key"),
    ]);
    assert_eq!(code, 0, "{out}{err}");
    assert!(p.state("b")["unresolved"].get("gradient-b").is_none());
    assert_eq!(p.pending("b"), 3);
}

/// A3: `aggregate resolve` writes nothing when it will refuse: a missing
/// `--state` creates neither a state nor an anchor, and an asset that is not
/// unresolved leaves a 0.3.5 state as it was (format 1, no anchor).
#[test]
fn resolve_that_will_refuse_writes_no_state_and_no_anchor() {
    let c = Consortium::with_program("resolvenowrite", &program_quorum("3.0"));
    let r1 = c.honest(1);
    assert!(r1.released && r1.joins[0].0, "{}", r1.log);
    let key = c.p("a.key");
    let anchor_file = c.anchor_file("a");
    let anchor = format!("file:{anchor_file}");
    let resolve = |state: &str| {
        c.cli(&[
            "aggregate",
            "resolve",
            "--state",
            state,
            "--asset",
            "gradient-a",
            "--party",
            "hospital-a",
            "--key",
            &key,
            "--state-anchor",
            &anchor,
        ])
    };
    // A mistyped --state: no state file, no anchor.
    let missing = c.p("typo.state");
    let (code, _, err) = resolve(&missing);
    assert_ne!(code, 0);
    assert!(err.contains("no such state file"), "{err}");
    assert!(!std::path::Path::new(&missing).exists());
    assert!(!std::path::Path::new(&anchor_file).exists());
    // A 0.3.5-shaped state, an asset that is not unresolved.
    let a_state = c.p("a.state");
    let before = std::fs::read(&a_state).unwrap();
    assert!(c.state("a").get("format").is_none());
    let (code, _, err) = resolve(&a_state);
    assert_ne!(code, 0);
    assert!(err.contains("not unresolved"), "{err}");
    assert_eq!(std::fs::read(&a_state).unwrap(), before);
    assert!(!std::path::Path::new(&anchor_file).exists());
}

// --- the coordinator's outbox ---------------------------------------------

/// How a [`FakeControl`] answers.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Plane {
    /// Accepts every message.
    Up,
    /// Refuses every message (503).
    Down,
    /// Accepts the reservations only: it goes down after the release.
    ReservesOnly,
}

#[derive(Default)]
struct Received {
    /// Messages applied, in order: (kind, message ID, event ID if any,
    /// whether it was a reservation).
    applied: Vec<(String, String, Option<String>, bool)>,
    /// Messages recognised as already applied.
    duplicates: usize,
    /// Messages refused.
    refused: usize,
}

/// A control plane that records signed messages the way the real one does:
/// a message once by its ID and a privacy event once by its event ID (the
/// signature is not checked here). The real receiver's dedup is tested in
/// encompute-control; this one lets the CLI's traffic be counted.
struct FakeControl {
    port: u16,
    mode: Arc<Mutex<Plane>>,
    got: Arc<Mutex<Received>>,
}

impl FakeControl {
    fn new(mode: Plane) -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let mode = Arc::new(Mutex::new(mode));
        let got: Arc<Mutex<Received>> = Arc::default();
        let (m, g) = (mode.clone(), got.clone());
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(c) = conn else { continue };
                let (m, g) = (m.clone(), g.clone());
                std::thread::spawn(move || fake_control_one(c, &m, &g));
            }
        });
        Self { port, mode, got }
    }

    fn set(&self, mode: Plane) {
        *self.mode.lock().unwrap() = mode;
    }

    fn kinds(&self) -> Vec<String> {
        let g = self.got.lock().unwrap();
        g.applied.iter().map(|a| a.0.clone()).collect()
    }

    /// Applied privacy events: (reservations, commits).
    fn events(&self) -> (usize, usize) {
        let g = self.got.lock().unwrap();
        let ev = g.applied.iter().filter(|a| a.2.is_some());
        let reserves = ev.clone().filter(|a| a.3).count();
        (reserves, ev.count() - reserves)
    }

    fn completions(&self) -> usize {
        self.kinds()
            .iter()
            .filter(|k| *k == "secagg.round.completed")
            .count()
    }

    fn env(&self, c: &Consortium) -> Vec<(String, String)> {
        std::fs::write(c.p("service.key"), [7u8; 32]).unwrap();
        vec![
            (
                "ENCOMPUTE_CONTROL_URL".into(),
                format!("http://127.0.0.1:{}", self.port),
            ),
            ("ENCOMPUTE_SERVICE_ID".into(), "coordinator".into()),
            ("ENCOMPUTE_SERVICE_KEY_FILE".into(), c.p("service.key")),
        ]
    }

    /// A round's faults: the coordinator reports to this control plane.
    fn faults(&self, c: &Consortium) -> Faults {
        let mut f = Faults::none();
        f.serve_env = self.env(c);
        for x in PARTIES {
            f.serve_args
                .extend(["--control-asset".into(), format!("gradient-{x}=ctl-{x}")]);
        }
        f
    }

    /// `encompute aggregate flush` against this control plane.
    fn flush(&self, c: &Consortium, extra: &[&str]) -> (i32, String, String) {
        let o = Command::new(env!("CARGO_BIN_EXE_encompute"))
            .args(["aggregate", "flush", "--ledger", &c.p("L")])
            .args(extra)
            .envs(self.env(c))
            .output()
            .unwrap();
        (
            o.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&o.stdout).into(),
            String::from_utf8_lossy(&o.stderr).into(),
        )
    }
}

fn fake_control_one(mut client: std::net::TcpStream, mode: &Mutex<Plane>, got: &Mutex<Received>) {
    let mut req = vec![];
    let mut buf = [0u8; 8192];
    let head_end = loop {
        if let Some(i) = req.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        match client.read(&mut buf) {
            Ok(0) | Err(_) => return,
            Ok(n) => req.extend_from_slice(&buf[..n]),
        }
    };
    let head = String::from_utf8_lossy(&req[..head_end]).into_owned();
    let len = head
        .lines()
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.trim().eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.trim().parse::<usize>().ok())
        .unwrap_or(0);
    while req.len() < head_end + len {
        match client.read(&mut buf) {
            Ok(0) | Err(_) => return,
            Ok(n) => req.extend_from_slice(&buf[..n]),
        }
    }
    let m: serde_json::Value = serde_json::from_slice(&req[head_end..]).unwrap_or_default();
    let kind = m["kind"].as_str().unwrap_or_default().to_owned();
    let id = m["message_id"].as_str().unwrap_or_default().to_owned();
    let event = &m["payload"]["event"];
    let event_id = event["event_id"].as_str().map(str::to_owned);
    let reserve = event["kind"] == "reserve";
    let accept = match *mode.lock().unwrap() {
        Plane::Up => true,
        Plane::Down => false,
        Plane::ReservesOnly => kind == "privacy.event" && reserve,
    };
    let mut g = got.lock().unwrap();
    let (status, body) = if !accept {
        g.refused += 1;
        ("503 Service Unavailable", "{}".to_owned())
    } else {
        let again = g
            .applied
            .iter()
            .any(|a| a.1 == id || (event_id.is_some() && a.2 == event_id && a.3 == reserve));
        if again {
            g.duplicates += 1;
            ("200 OK", r#"{"duplicate":true}"#.to_owned())
        } else {
            g.applied.push((kind, id, event_id, reserve));
            ("200 OK", r#"{"duplicate":false}"#.to_owned())
        }
    };
    drop(g);
    let _ = client.write_all(
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n{body}",
            body.len()
        )
        .as_bytes(),
    );
}

fn outbox_entries(c: &Consortium) -> Vec<serde_json::Value> {
    match std::fs::read(c.p("L/control-outbox.json")) {
        Ok(b) => serde_json::from_slice::<serde_json::Value>(&b).unwrap()["entries"]
            .as_array()
            .unwrap()
            .clone(),
        Err(_) => vec![],
    }
}

/// A round whose control plane goes down once the release is written: the
/// round is released and succeeds, the commits and the completion are
/// queued in the outbox (mode 0600, in order), and a negative control (the
/// receiver) shows they had not arrived. `aggregate flush` then delivers
/// them once, in order; running it again, or from a copy of the old file,
/// delivers nothing twice.
#[test]
fn events_lost_when_the_control_plane_is_down_after_the_release_are_queued_and_flushed_once() {
    let c = Consortium::with_program("outboxflush", &program_quorum("3.0"));
    let plane = FakeControl::new(Plane::ReservesOnly);
    let r = c.round_via(1, "L", &plane.faults(&c), |_, _| {});
    assert!(
        r.released && r.log.contains("AGGREGATION COMPLETE"),
        "{}",
        r.log
    );
    assert!(r.log.contains("queued in"), "{}", r.log);
    // Negative control: the receiver has the reservations only. Without the
    // outbox the commits and the completion would be gone for good.
    assert_eq!(plane.events(), (3, 0));
    assert_eq!(plane.completions(), 0);
    let queued = outbox_entries(&c);
    let kinds: Vec<&str> = queued.iter().map(|e| e["kind"].as_str().unwrap()).collect();
    assert_eq!(
        kinds,
        [
            "privacy.event",
            "privacy.event",
            "privacy.event",
            "secagg.round.completed"
        ]
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(c.p("L/control-outbox.json"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let saved = std::fs::read(c.p("L/control-outbox.json")).unwrap();
    // Still down: flush delivers nothing, keeps everything and fails.
    plane.set(Plane::Down);
    let (code, out, err) = plane.flush(&c, &[]);
    assert_ne!(code, 0, "{out}{err}");
    assert_eq!(outbox_entries(&c).len(), 4);
    // Back up: delivered in order, each removed once accepted.
    plane.set(Plane::Up);
    let (code, out, err) = plane.flush(&c, &[]);
    assert_eq!(code, 0, "{out}{err}");
    assert!(out.contains("4 delivered, 0 still queued"), "{out}");
    assert_eq!(plane.events(), (3, 3));
    assert_eq!(plane.completions(), 1);
    assert_eq!(
        plane.kinds().last().map(String::as_str),
        Some("secagg.round.completed")
    );
    assert!(outbox_entries(&c).is_empty());
    // A second flush has nothing to send.
    let (code, out, err) = plane.flush(&c, &[]);
    assert_eq!(code, 0, "{out}{err}");
    // A replay (an old copy of the file, as after a crash between the
    // control plane accepting an entry and the file being rewritten) is
    // recognised by the receiver: nothing is counted twice.
    std::fs::write(c.p("L/control-outbox.json"), &saved).unwrap();
    let (code, out, err) = plane.flush(&c, &[]);
    assert_eq!(code, 0, "{out}{err}");
    assert_eq!(plane.events(), (3, 3));
    assert_eq!(plane.completions(), 1);
    assert_eq!(plane.got.lock().unwrap().duplicates, 4);
}

/// The next coordinator start delivers what the last round queued, before
/// its own messages.
#[test]
fn the_next_coordinator_start_delivers_the_outbox_first() {
    let c = Consortium::with_program("outboxstart", &program_quorum("3.0"));
    let plane = FakeControl::new(Plane::ReservesOnly);
    let r1 = c.round_via(1, "L", &plane.faults(&c), |_, _| {});
    assert!(r1.released, "{}", r1.log);
    assert_eq!(outbox_entries(&c).len(), 4);
    plane.set(Plane::Up);
    let r2 = c.round_via(2, "L", &plane.faults(&c), |_, _| {});
    assert!(r2.released && !r2.log.contains("queued in"), "{}", r2.log);
    assert!(outbox_entries(&c).is_empty());
    assert_eq!(plane.events(), (6, 6));
    assert_eq!(plane.completions(), 2);
    // Round 1's three commits and completion come before round 2's first
    // reservation.
    let kinds = plane.kinds();
    let order: Vec<(String, bool)> = plane
        .got
        .lock()
        .unwrap()
        .applied
        .iter()
        .map(|a| (a.0.clone(), a.3))
        .collect();
    assert_eq!(kinds.len(), 14);
    assert_eq!(
        order[3..7].iter().filter(|(_, r)| *r).count(),
        0,
        "{order:?}"
    );
    assert_eq!(order[6].0, "secagg.round.completed");
}

/// A reservation the control plane does not record still stops the release
/// and queues nothing: the outbox never makes a gating message optional.
#[test]
fn a_refused_reservation_still_refuses_the_release_and_queues_nothing() {
    let c = Consortium::with_program("outboxgate", &program_quorum("3.0"));
    let plane = FakeControl::new(Plane::Down);
    let r = c.round_via(1, "L", &plane.faults(&c), |_, _| {});
    assert!(!r.released, "{}", r.log);
    assert!(!r.log.contains("AGGREGATION COMPLETE"), "{}", r.log);
    assert!(r.log.contains("did not record"), "{}", r.log);
    assert!(!std::path::Path::new(&c.p("L/control-outbox.json")).exists());
    assert_eq!(plane.events(), (0, 0));
}

/// A damaged outbox is reported by name, by the flush command and by a
/// coordinator start (before it listens); it is never replaced or emptied.
#[test]
fn a_damaged_outbox_is_reported_and_left_as_it_was() {
    let c = Consortium::with_program("outboxdamaged", &program_quorum("3.0"));
    let plane = FakeControl::new(Plane::ReservesOnly);
    let r = c.round_via(1, "L", &plane.faults(&c), |_, _| {});
    assert!(r.released, "{}", r.log);
    plane.set(Plane::Up);
    let good = std::fs::read(c.p("L/control-outbox.json")).unwrap();
    let damaged: Vec<Vec<u8>> = vec![
        b"".to_vec(),
        b"not json".to_vec(),
        good[..good.len() / 2].to_vec(),
        String::from_utf8(good.clone())
            .unwrap()
            .replacen("duration_ms", "duration_ns", 1)
            .into_bytes(),
    ];
    for bytes in damaged {
        std::fs::write(c.p("L/control-outbox.json"), &bytes).unwrap();
        let (code, out, err) = plane.flush(&c, &[]);
        assert_ne!(code, 0, "{out}{err}");
        assert!(
            err.contains("control-outbox.json") && err.contains("damaged"),
            "{err}"
        );
        let f = plane.faults(&c);
        let log = c
            .try_serve(2, "L", 5, &f.serve_args, &f.serve_env)
            .expect_err("a coordinator started with a damaged outbox");
        assert!(log.contains("damaged"), "{log}");
        assert_eq!(std::fs::read(c.p("L/control-outbox.json")).unwrap(), bytes);
    }
    // Nothing was delivered from the damaged files.
    assert_eq!(plane.completions(), 0);
    // The undamaged file still delivers.
    std::fs::write(c.p("L/control-outbox.json"), &good).unwrap();
    let (code, out, err) = plane.flush(&c, &[]);
    assert_eq!(code, 0, "{out}{err}");
    assert_eq!(plane.completions(), 1);
}
