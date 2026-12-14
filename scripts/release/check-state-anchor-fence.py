#!/usr/bin/env python3
"""Fence check: released 0.3.5 / 0.3.4 CLIs must refuse an anchored (format 2) --state
before sending anything, and must still join with an unanchored (format 1) one."""
import json, os, shutil, socket, subprocess, sys, threading, hashlib

B = sys.argv[1]                      # the 0.3.6 candidate binary
RELEASED = {"0.3.5": sys.argv[2], "0.3.4": sys.argv[3]}
OUT = sys.argv[4]
ENV = dict(os.environ, DYLD_FALLBACK_LIBRARY_PATH="/opt/homebrew/opt/libomp/lib")
ENV.pop("ENCOMPUTE_CONTROL_URL", None); ENV.pop("ENCOMPUTE_STATE_ANCHOR", None)

eir = 'encompute 0.1\nprogram fedavg precision 0.001 purpose "t"\nparty "coordinator" "C"\n'
for x in "abc":
    eir += f'party "hospital-{x}" "H"\n'
for x in "abc":
    eir += (f'asset "gradient-{x}" gradient owners ["hospital-{x}"] readers ["coordinator"] purposes ["t"] '
            f'release aggregate_only privacy unit "patient" epsilon 3.0 delta 1e-6\n')
for i, x in enumerate("abc"):
    eir += f'%{i} = input "g{x}" [-1.0, 1.0] asset "gradient-{x}" : secret vector<4>\n'
eir += ('%3 = add %0, %1 : secret vector<4>\n%4 = add %3, %2 : secret vector<4>\noutput "g" = %4 to "coordinator"\n'
        'aggregate "g" sum minimum 2 colluding 0 clip [-1.0, 1.0] scale 4096 modulus 40 '
        'dp discrete_gaussian clip_norm 1.0 noise_multiplier 12.0\n')

def run(exe, *args, **kw):
    r = subprocess.run([exe, *args], env=ENV, capture_output=True, text=True, **kw)
    return r.returncode, r.stdout, r.stderr

class Listener:
    """Counts connections: a request that leaves the party shows here."""
    def __init__(self):
        self.s = socket.socket(); self.s.bind(("127.0.0.1", 0)); self.s.listen(16)
        self.port = self.s.getsockname()[1]; self.n = 0
        threading.Thread(target=self.loop, daemon=True).start()
    def loop(self):
        while True:
            try: c, _ = self.s.accept()
            except OSError: return
            self.n += 1; c.close()

def sha(p): return hashlib.sha256(open(p, "rb").read()).hexdigest()

shutil.rmtree(OUT, ignore_errors=True); os.makedirs(OUT)
report = []
def check(name, ok, detail):
    report.append((name, ok, detail)); print(("PASS " if ok else "FAIL ") + name + ": " + detail)

# Keys and a 0.3.6 anchored state: the bind happens before any network call.
keys = os.path.join(OUT, "keys"); os.makedirs(keys)
def party_files(exe, d):
    os.makedirs(d, exist_ok=True)
    open(os.path.join(d, "f.eir"), "w").write(eir)
    assert run(exe, "compile", f"{d}/f.eir", "-o", f"{d}/f.encompute")[0] == 0
    ids = []
    for x in "abc":
        k = os.path.join(keys, f"{x}.key")
        rc, out, err = run(exe, "aggregate", "identity", "--party", f"hospital-{x}", "--key", k)
        assert rc == 0, err
        ids.append(out.strip())
        open(os.path.join(d, f"{x}.json"), "w").write("[0.1, 0.2, -0.3, 0.4]")
    open(os.path.join(d, "parties.json"), "w").write("[" + ",".join(ids) + "]")

def join(exe, d, state, port, *extra):
    return run(exe, "aggregate", "join", f"{d}/f.encompute", "--parties", f"{d}/parties.json",
               "--coordinator", f"http://127.0.0.1:{port}", "--party", "hospital-a", "--key", f"{keys}/a.key",
               "--values", f"{d}/a.json", "--state", state, "--timeout", "5", *extra)

dead = Listener()
b_dir = os.path.join(OUT, "b"); party_files(B, b_dir)
anchored = os.path.join(OUT, "anchored.state"); plain = os.path.join(OUT, "plain.state")
anchor_dir = os.path.join(OUT, "anchor-volume"); os.makedirs(anchor_dir)
rc, out, err = join(B, b_dir, anchored, dead.port, "--state-anchor", f"file:{anchor_dir}/mark")
st = json.load(open(anchored))
check("0.3.6 writes an anchored state (format 2, fenced sequence)",
      st.get("format") == 2 and isinstance(st.get("sequence"), str) and "anchor" in st, f"rc={rc} keys={sorted(st)}")
# an unanchored 0.3.6 state with a charge-bearing shape (format 1)
json.dump({"sequence": None, "checkpoints": {}, "sequences": {"x": 1}}, open(plain, "w"), indent=2)
rc, out, err = join(B, b_dir, plain, dead.port)
check("0.3.6 without --state-anchor leaves a format 1 state untouched",
      json.load(open(plain)).get("format") is None, f"rc={rc}")

for ver, exe in RELEASED.items():
    d = os.path.join(OUT, f"r{ver}"); party_files(exe, d)
    for label, src, want_refuse in (("anchored", anchored, True), ("unanchored", plain, False)):
        state = os.path.join(OUT, f"{ver}-{label}.state"); shutil.copy(src, state)
        before = sha(state); n0 = dead.n
        rc, out, err = join(exe, d, state, dead.port)
        sent = dead.n - n0
        refused = "ENC2102" in err
        if want_refuse:
            check(f"{ver} refuses the anchored state before sending anything",
                  rc != 0 and refused and sent == 0 and sha(state) == before,
                  f"rc={rc} ENC2102={refused} connections={sent} unchanged={sha(state)==before} :: {err.strip()[:160]}")
        else:
            check(f"{ver} still joins with the unanchored state (control)",
                  not refused and sent >= 1, f"rc={rc} ENC2102={refused} connections={sent}")
sys.exit(0 if all(ok for _, ok, _ in report) else 1)
