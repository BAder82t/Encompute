"""Crash and kill injection for confidential fine-tuning. A real run is
crashed (or one of its processes killed) at each point of a round. Recovery
must then find:
- every privacy ledger valid;
- every released round charged (no privacy cost forgotten);
- no adapter usable that was not accepted at the commit point.

Resuming must then complete the run with a satisfied trust report. The
Rust coordinator's own ledger-level crash points (after reservation, during
noise, before and after commit) are covered by the assurance check
dp_crash_injection."""

import json
import os
import signal
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import pytest

torch = pytest.importorskip("torch")

import encompute  # noqa: E402
from encompute.torch import finetune as ft  # noqa: E402

try:
    CLI = ft._cli()
except encompute.EncomputeError:
    pytest.skip("the encompute CLI is not built", allow_module_level=True)

SETUP = textwrap.dedent("""
    import sys, torch, encompute
    import encompute.torch as et

    def dataset(seed, n=64):
        g = torch.Generator().manual_seed(seed)
        x = torch.randint(0, 64, (n, 8), generator=g)
        return et.private_dataset(x, (x[:, 0] < 32).long())

    p = encompute.Project("crash-lora", parties=["hospital-a", "hospital-b", "modelco"],
                          purpose="disease-training")
    torch.manual_seed(0)
    base = et.wrap_model("encompute.torch.models:tiny_classifier", vocab=64, dim=16)
    m = p.model("base-model", owner="modelco", module=base)
    a = p.data("patients-a", owner="hospital-a", dataset=dataset(1))
    b = p.data("patients-b", owner="hospital-b", dataset=dataset(2))
    r = p.finetune(model=m, data=[a, b], privacy="standard", allow_development=True,
                   config=et.LoRAConfig(rounds=2, local_steps=2), workdir=sys.argv[1],
                   verbose=False)
    r.close()
    sys.exit(0 if r.satisfied else 3)
""")

POINTS = [
    # (failpoint, whether the first run survives)
    ("after-local-training", False),      # a hospital worker dies before contributing
    ("after-contribution", False),        # ... after contributing
    ("kill-coordinator", False),          # the aggregation coordinator is killed mid-round
    # ... killed after every party joined the round: the resumed round must
    # use a new SecAgg sequence (the parties refuse a joined one as a replay).
    ("kill-coordinator-after-join", False),
    ("after-aggregate-release", False),   # the orchestrator dies after the DP release
    ("after-adapter-write", False),       # ... after sealing the provisional adapter
    ("before-checkpoint-write", False),
    ("during-checkpoint-write", False),   # a torn checkpoint write
    ("before-trust-update", False),       # ... just before the commit point
    ("after-trust-update", False),        # ... just after it, before files move into place
    ("kill-broker", True),                # the key broker dies after keys were released
]


def ledger_counts(mc: Path, asset: str):
    path = mc / "ledgers" / f"{asset}.ledger"
    if not path.exists():
        return 0, 0
    lines = path.read_text().splitlines()[1:]
    kinds = [json.loads(line)["event"]["kind"] for line in lines]
    return kinds.count("reserve"), kinds.count("commit")


@pytest.mark.parametrize("point,survives", POINTS)
def test_crash_then_recover_and_resume(point, survives, tmp_path):
    W = tmp_path / "run"
    env = dict(os.environ, ENCOMPUTE_TRAINING_FAILPOINT=point, ENCOMPUTE_CLI=CLI)
    p = subprocess.run([sys.executable, "-c", SETUP, str(W)], env=env, capture_output=True,
                       text=True, timeout=300)
    if survives:
        assert p.returncode == 0, p.stdout + p.stderr
    else:
        assert p.returncode != 0, f"{point} did not interrupt the run"

    rec = ft.recover(str(W))
    assert rec["problems"] == [], rec
    mc = W / "modelco"
    # No privacy cost forgotten: every released round is reserved and
    # committed in every charged ledger, accepted or not.
    released = len(rec["accepted"]) + len(rec["lost"])
    for asset in ("gradient-patients-a", "gradient-patients-b"):
        reserves, commits = ledger_counts(mc, asset)
        assert commits == released, (point, reserves, commits, rec)
        assert reserves >= commits
    # Nothing unaccepted is usable.
    assert not list((mc / "pending").glob("*")) if (mc / "pending").exists() else True
    for f in mc.glob("adapter-*.enc"):
        r = int(f.name.split("-")[1].split(".")[0])
        assert r == 0 or r in rec["accepted"], (point, f.name, rec)

    # Resume to completion.
    r = ft.finetune(resume=str(W), verbose=False)
    try:
        # Either all rounds complete, or the budget runs out: a lost round's
        # privacy stays spent, so it can leave no room for the last one.
        assert r.rounds == 2 or (r.stopped and "privacy budget exhausted" in r.stopped), \
            (point, r.rounds, r.stopped)
        assert r.satisfied, (point, r.report)
        if r.stopped:
            assert rec["lost"], "the budget ran out without a lost round"
        if len(rec["accepted"]) + (1 if not survives else 0) >= 1 and r.recovery["accepted"]:
            # An older accepted checkpoint is refused once later rounds exist.
            first = min(r.recovery["accepted"])
            if first < max(int(x.name.split("-")[1].split(".")[0])
                           for x in (mc / "checkpoints").glob("round-*.enc")):
                with pytest.raises(encompute.EncomputeError):
                    r.resume(str(mc / "checkpoints" / f"round-{first}.enc"))
    finally:
        r.close()



@pytest.fixture(scope="module")
def finished(tmp_path_factory):
    W = tmp_path_factory.mktemp("finished") / "run"
    env = dict(os.environ, ENCOMPUTE_TRAINING_FAILPOINT="", ENCOMPUTE_CLI=CLI)
    p = subprocess.run([sys.executable, "-c", SETUP, str(W)], env=env, capture_output=True,
                       text=True, timeout=300)
    assert p.returncode == 0, p.stdout + p.stderr
    return W


def test_results_of_one_run_share_its_broker(finished):
    """Only one broker can serve a state file: a resume beside a result that
    was not closed uses the broker that runs, and it stops with the last one."""
    first = ft.finetune(resume=str(finished), verbose=False)
    second = ft.finetune(resume=str(finished), verbose=False)
    try:
        assert second.satisfied, second.report
        broker = second._ctx["broker_proc"]
        assert first._ctx["broker_proc"] is broker
        first.close()
        first.close()  # counts once
        assert broker.poll() is None
        x = torch.zeros((2, 8), dtype=torch.long)
        assert second.infer(x).shape[0] == 2
        # A closed result opens it again when it is used.
        assert first.infer(x).shape[0] == 2
        assert first._ctx["broker_proc"] is broker
    finally:
        first.close()
        second.close()
    assert broker.poll() is not None


@pytest.mark.parametrize("where", ["_wait_port", "_run", "summary"])
def test_a_run_that_fails_gives_its_broker_back(finished, where, monkeypatch):
    """Also when it fails before the workers start or after they ended."""
    def fail(*a, **k):
        raise RuntimeError("stop here")

    started = []
    start = ft._start_broker

    def record(*a):
        started.append(start(*a))
        if where == "_run":
            monkeypatch.setattr(ft, "_run", fail)
        return started[-1]

    monkeypatch.setattr(ft, "_start_broker", record)
    if where == "_wait_port":
        monkeypatch.setattr(ft, "_wait_port", fail)
    elif where == "summary":
        monkeypatch.setattr(ft.FineTuneResult, "summary", fail)
    with pytest.raises(RuntimeError, match="stop here"):
        ft.finetune(resume=str(finished), verbose=False)
    assert (finished / "modelco").resolve() not in ft._BROKERS
    assert all(p.poll() is not None for p, _ in started)


BROKER = textwrap.dedent("""
    import json, os, signal, sys, threading, time
    from pathlib import Path
    from encompute.torch import finetune as ft
    W, how = Path(sys.argv[1]), sys.argv[2]
    mc, cli = W / "modelco", ft._cli()
    root = json.loads((W / "run.json").read_text())["mock_root"]
    if how == "threads":
        got, errors = [], []
        def use():
            try:
                for _ in range(5):
                    p, url = ft._start_broker(cli, mc, root)
                    got.append(p.pid)
                    assert ft._broker_runs(p)
                    time.sleep(0.02)
                    assert ft._broker_runs(p)
                    ft._release_broker(p)
            except BaseException as e:
                errors.append(repr(e))
        ts = [threading.Thread(target=use) for _ in range(8)]
        [t.start() for t in ts]; [t.join() for t in ts]
        assert not errors and len(got) == 40, errors
        assert not ft._BROKERS
        sys.exit(0)
    if how == "sigterm":
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        p, _ = ft._start_broker(cli, mc, root)
        t = time.monotonic()
        ft._release_broker(p)
        assert p.poll() is not None and time.monotonic() - t < 5
        sys.exit(0)
    if how == "handler":
        # A signal handler may give a broker back while its thread starts one.
        p, _ = ft._start_broker(cli, mc, root)
        real = ft._Broker.runs
        def runs(b):
            os.kill(os.getpid(), signal.SIGUSR1)
            return real(b)
        signal.signal(signal.SIGUSR1, lambda *_: ft._broker_runs(p))
        ft._Broker.runs = lambda b: (setattr(ft._Broker, "runs", real), runs(b))[1]
        q, _ = ft._start_broker(cli, mc, root)
        assert q is p
        ft._release_broker(p); ft._release_broker(p)
        assert p.poll() is not None
        sys.exit(0)
    if how == "fork-early":
        # A child forked while the broker starts does not keep it alive.
        wait, kids = ft._wait_port, []
        def forking(*a):
            kids.append(os.fork())
            if kids[-1] == 0:
                time.sleep(60)
                os._exit(0)
            return wait(*a)
        ft._wait_port = forking
        p, _ = ft._start_broker(cli, mc, root)
        t = time.monotonic()
        ft._release_broker(p)
        took = time.monotonic() - t
        os.kill(kids[0], signal.SIGKILL)
        assert p.returncode == 0 and took < 5, (p.returncode, took)
        sys.exit(0)
    # A forked child uses the broker of its parent, does not stop it, and does
    # not keep it alive.
    p, url = ft._start_broker(cli, mc, root)
    r, w = os.pipe()
    child = os.fork()
    if child == 0:
        q, same = ft._start_broker(cli, mc, root)
        ft._release_broker(q); ft._release_broker(q)
        same = same if ft._start_broker(cli, mc, root)[1] == same else None
        os.write(w, b"1" if same == url else b"0")
        time.sleep(60)
        os._exit(0)
    assert os.read(r, 1) == b"1"
    assert p.poll() is None
    print(p.pid, child, flush=True)
    os.kill(os.getpid(), signal.SIGKILL)
""")


@pytest.mark.skipif(not hasattr(os, "fork"), reason="needs fork")
@pytest.mark.parametrize("how", ["threads", "sigterm", "handler", "fork-early", "fork"])
def test_one_broker_in_threads_and_forked_processes(finished, how):
    args = [sys.executable, "-c", BROKER, str(finished), how]
    env = dict(os.environ, ENCOMPUTE_CLI=CLI)
    if how != "fork":
        p = subprocess.run(args, text=True, capture_output=True, timeout=120, env=env)
        assert p.returncode == 0, p.stdout + p.stderr
        return
    parent = subprocess.Popen(args, text=True, stdout=subprocess.PIPE, env=env)
    broker, child = map(int, parent.stdout.readline().split())
    parent.wait()
    try:
        until = time.monotonic() + 10
        while _alive(broker):
            assert time.monotonic() < until, "the forked child keeps the broker running"
            time.sleep(0.05)
        assert _alive(child)
    finally:
        os.kill(child, signal.SIGKILL)


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
