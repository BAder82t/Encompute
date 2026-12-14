"""Capture the flagship animation's facts from a real run.

Runs flagship_snippet.py (the exact code the animation shows), then the same
compiled program through a separate evaluator process with the release CLI,
saving the request and response envelopes it exchanged. Writes
recordings/<version>/flagship.json. Every value in that file is measured here.

    python capture_flagship.py RECORDINGS_DIR
"""

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

import numpy as np

import encompute

HERE = Path(__file__).resolve().parent
OUT = Path(sys.argv[1])
SNIPPET = (HERE / "flagship_snippet.py").read_text()


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def main() -> None:
    facts: dict = {"encompute_version": encompute.__version__, "openfhe": encompute.has_openfhe()}
    if not facts["openfhe"]:
        raise SystemExit("this build has no OpenFHE: the flagship needs encrypted mode")

    # 1. The snippet, exactly as shown.
    ns: dict = {}
    t0 = time.perf_counter()
    exec(compile(SNIPPET, "flagship_snippet.py", "exec"), ns)
    facts["snippet_seconds_incl_keygen"] = round(time.perf_counter() - t0, 3)
    score, x = ns["score"], ns["x"]
    reference, result = float(ns["reference"]), float(ns["result"])
    facts["inputs_first8"] = [round(float(v), 4) for v in x[:8]]
    facts["n_inputs"] = int(len(x))
    facts["reference"] = reference
    facts["encrypted"] = result
    facts["abs_error"] = abs(result - reference)
    facts["declared_precision"] = 1e-3
    print(f"reference (plaintext) {reference:.6f}")
    print(f"encrypted (CKKS)      {result:.6f}")
    print(f"absolute error        {facts['abs_error']:.2e} (declared precision 1e-3)")

    rep = score.test(cases=100, mode="encrypted")
    facts["test_cases"] = rep.cases
    facts["test_max_error"] = rep.max_error
    facts["test_passed"] = bool(rep.passed)
    print(f"sampled inputs        {rep.cases} encrypted cases, max error {rep.max_error:.2e}, passed {rep.passed}")

    facts["explain"] = score.explain()
    print(facts["explain"])
    facts["semantics"] = score.semantics
    facts["parameters"] = score.parameters
    facts["security"] = score.security
    bench = score.bench(reps=5, mode="encrypted")
    facts["bench"] = bench
    print("bench", json.dumps(bench))

    # 2. The same program on a separate evaluator process (release CLI).
    work = Path(tempfile.mkdtemp(prefix="flagship-"))
    client, server = work / "client", work / "evaluator"
    client.mkdir()
    server.mkdir()
    try:
        score.save(str(client / "score.encompute"))
        (client / "inputs.json").write_text(json.dumps({"x": [float(v) for v in x]}))
        subprocess.run(["encompute", "keys", "generate", str(client / "score.encompute"),
                        "-o", str(client / "keys"), "--mode", "encrypted"], check=True,
                       stdout=subprocess.DEVNULL)
        facts["client_keys"] = {p.name: p.stat().st_size for p in sorted((client / "keys").iterdir())}
        port = free_port()
        url = f"http://127.0.0.1:{port}"
        log = open(server / "log", "w")
        ev = subprocess.Popen(["encompute-evaluator", "serve", "--listen", f"127.0.0.1:{port}",
                               "--backend", "openfhe"], cwd=server, stderr=log, stdout=log)
        try:
            for _ in range(150):
                try:
                    info = json.load(urllib.request.urlopen(f"{url}/v1/info"))
                    break
                except OSError:
                    time.sleep(0.2)
            else:
                raise SystemExit("evaluator did not start")
            facts["evaluator_info"] = {k: info[k] for k in ("role", "holds_secret_keys") if k in info}
            t0 = time.perf_counter()
            run = subprocess.run(
                ["encompute", "run", str(client / "score.encompute"), "--remote", url,
                 "--keys", str(client / "keys"), "--inputs-file", str(client / "inputs.json"),
                 "--save-receipt", str(client / "receipt.json"),
                 "--save-envelopes", str(client / "envelopes")],
                check=True, capture_output=True, text=True)
            facts["remote_run_seconds"] = round(time.perf_counter() - t0, 3)
        finally:
            ev.terminate()
            ev.wait(timeout=10)
            log.close()
        print(run.stderr.strip())
        out = json.loads(run.stdout)
        facts["remote_result"] = out
        facts["remote_stderr"] = run.stderr.strip().splitlines()
        req = (client / "envelopes" / "request.bin").read_bytes()
        resp = (client / "envelopes" / "response.bin").read_bytes()
        facts["request_bytes"] = len(req)
        facts["response_bytes"] = len(resp)
        # A slice from the middle of the request: ciphertext coefficients, not headers.
        mid = len(req) // 2
        facts["request_hex_sample"] = req[mid:mid + 96].hex()
        facts["evaluator_requests"] = [l.strip() for l in (server / "log").read_text().splitlines() if "POST " in l]
        facts["secret_key_files_on_evaluator"] = sum(1 for _ in server.rglob("secret.key"))
        facts["receipt_fields"] = sorted(json.loads((client / "receipt.json").read_text()).keys())
        pinned = client / "keys" / "evaluator.pub"
        trust = ["--trust-evaluator", pinned.read_text().strip()] if pinned.exists() else []
        verify = subprocess.run(["encompute", "verify", str(client / "receipt.json"), *trust,
                                 "--model", str(client / "score.encompute"),
                                 "--request", str(client / "envelopes" / "request.bin"),
                                 "--response", str(client / "envelopes" / "response.bin")],
                                capture_output=True, text=True)
        facts["receipt_verify_exit"] = verify.returncode
        facts["receipt_verify_output"] = (verify.stdout + verify.stderr).strip().splitlines()
        print("\n".join(facts["receipt_verify_output"]))
        print(f"request envelope {len(req)} bytes, response envelope {len(resp)} bytes")
        print(f"evaluator: {facts['evaluator_info']}; secret.key files in its directory: "
              f"{facts['secret_key_files_on_evaluator']}")
    finally:
        shutil.rmtree(work, ignore_errors=True)

    (OUT / "flagship.json").write_text(json.dumps(facts, indent=2, default=str) + "\n")
    print(f"wrote recordings/{OUT.name}/flagship.json")


if __name__ == "__main__":
    main()
