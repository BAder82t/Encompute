# Encompute guide

Encompute compiles ordinary Python into encrypted computation. You declare
which values are secret and their ranges; Encompute picks the encryption
scheme from the types, builds a plan, chooses 128-bit parameters, runs it
on an evaluator that never sees your data, and checks the encrypted result
against plaintext.

Two kinds of programs share one API:

```python
import numpy as np
import encompute
from encompute import secret, Tensor, u8, u16, u32

# Approximate: real numbers, CKKS (OpenFHE), within a declared precision.
w, b = np.random.default_rng(0).normal(0, 0.3, 32), 0.1

@encompute.compile(precision=1e-3)
def score(x: secret[Tensor[32], -1.0:1.0]):
    return encompute.sigmoid(encompute.dot(w, x) + b)

# Exact: integers and Booleans, comparisons, encrypted selection.
@encompute.compile()
def approve(age: secret[u8, 0:120], income: secret[u32, 0:1_000_000],
            debt: secret[u32, 0:500_000], risk: secret[u16, 0:1000]):
    return (age >= 18) & (debt * 100 < income * 40) & (risk <= 650)

x = np.random.default_rng(1).uniform(-1, 1, 32)
score(x)                                   # plaintext reference
score(x, mode="encrypted")                 # CKKS on OpenFHE
approve(35, 100_000, 20_000, 400, mode="mock")   # True, exactly
print(approve.test(cases=1000))            # 1000 matches, 0 mismatches
print(score.explain())                     # plan, parameters, precision, verification
score.save("score.encompute")              # reproducible artifact, no keys
```

Across organizations, Encompute lets parties build AI together without
revealing what each needs to keep private: confidentiality policies are
enforced by attested key release, secure aggregation and differential
privacy, and every step leaves verifiable evidence.

> **Use v0.3.8.** The current supported release is
> [`v0.3.8`](https://github.com/BAder82t/Encompute/releases/tag/v0.3.8).
> Security advisory
> [GHSA-rm8x-939m-3fgp](https://github.com/BAder82t/Encompute/security/advisories/GHSA-rm8x-939m-3fgp)
> (medium) covers privacy-budget accounting and governance-state rollback
> protection in the control plane. Per the advisory, `encompute-control`
> `>= 0.3.0-rc.1, < 0.3.1` is affected (the supported stable version
> affected is 0.3.0, and the four 0.3.0 release candidates share the flaws);
> the fixed version is 0.3.3, and 0.3.4 to 0.3.8 contain the same fixes.
> Advisory GHSA-j974-rrjp-mqwq (High) covers the privacy-budget check of
> `aggregate join`: `>= 0.3.0-rc.1, < 0.3.5` is affected and 0.3.5 fixes it; 0.3.6 can also detect a restored `--state` (opt-in).
> In 0.3.6 and earlier a database writer could plant audit events that the
> control plane then signed; 0.3.8 fixes it (ENC-SF-2026-416). `v0.3.1`, `v0.3.2` and `v0.3.7` were incomplete,
> unsupported release attempts: they have no completed GitHub release or
> signed release artifacts, and their container image tags must not be used.
> Upgrade to v0.3.8.

Security: see the advisory
[GHSA-rm8x-939m-3fgp](https://github.com/BAder82t/Encompute/security/advisories/GHSA-rm8x-939m-3fgp)
and [SECURITY.md](../SECURITY.md) (reporting and supported versions). The
advisory credits the maintainers' internal review, which was AI-assisted and
is not an independent audit. Internal reviews, assurance suites and test
matrices in this repository are not independent external audits. Earlier
documents describe a review of 0.3.0-rc.3 as independent or external; those
descriptions are kept as history and have not been re-verified. Findings from
earlier reviews are kept in [docs/security-findings.md](security-findings.md).
v0.3.8 has the documented residual limits of v0.3.3: see [KNOWN_LIMITATIONS.md](../KNOWN_LIMITATIONS.md)
and the advisory's "What 0.3.3 does not fix".

**Status: release 0.3.8** (security patch; see [release notes](release-notes-0.3.8.md)).
What you can rely on is in the
[support matrix](support-matrix.md); what Encompute does not do is in
[known limitations](../KNOWN_LIMITATIONS.md). See also the
[release notes](release-notes-0.3.0.md), [changelog](../CHANGELOG.md),
[performance](performance.md), [compatibility](compatibility.md),
[API stability](api-stability.md), [threat model](threat-model.md),
[cryptography](cryptography.md) and [error codes](errors.md).

| Area | Status |
|---|---|
| Approximate programs on OpenFHE CKKS | **Supported** (production) |
| Exact programs on OpenFHE exact (BinFHE) | **Supported** (production): optimized circuits, parallel gates |
| Exact programs on OpenFHE BGV | **Supported subset**: arithmetic-only `u8`/`u16`/`bool` programs, chosen by calibrated cost |
| TFHE-rs | **Research only** (`research-tfhe-rs`); production builds refuse it |
| Remote evaluator, worker processes | **Supported**, single node |
| Signed execution receipts | **Supported** (signed claims, not proofs) |
| Verified execution (execution proofs) | **Research only** (`vfhe-research`): re-execution on BGV, small exact subset |
| Confidentiality policies, planner, trust graph | **Supported** |
| Secure aggregation | **Supported** |
| Differential privacy: organization level, patient-level DP-SGD | **Supported** |
| PyTorch LoRA; Hugging Face Transformers + PEFT | **Supported subset**: sequence classification with BERT or DistilBERT |
| Attested key release on Google Confidential Space | **Experimental**: rehearsed locally and in CI, live GCP run pending. The mock is for development only |
| Control plane: PostgreSQL, OIDC, OpenBao/Vault BYOK, API v1 (frozen) | **Supported** |
| Docker Compose deployment | **Supported**; its bundled OpenBao runs in development mode |
| Python SDK | **Supported** |
| Platforms | Linux x86_64 and macOS arm64 **supported**; Linux arm64 **experimental** |
| Assurance | 150 invariants with positive, negative, adversarial and end-to-end evidence; a release gate in CI ([docs/assurance.md](assurance.md)) |
| Commercial dependency boundary | Audited: no TFHE-rs in the dependency graph, SBOM, binaries, wheel or container of a production build (`scripts/audit-commercial-build.sh`) |

## Start here

Every capability has a runnable example, with its threat model and what it
does and does not protect ([examples/](../examples/)):

| Time | Example |
|---|---|
| 5 minutes | [Private inference](../examples/01_ckks_private_inference/) |
| 10 minutes | [Multi-party secure aggregation](../examples/08_secure_aggregation/) |
| 15 minutes | [Automatic confidential planning](../examples/11_automatic_planner/) |
| Full demo | [Confidential collaboration](../examples/12_confidential_collaboration/) |
| AI flagship | [Confidential LoRA fine-tuning](../examples/15_confidential_lora/) |
| Patient privacy | [Patient-level DP-SGD](../examples/16_patient_private_lora/) |
| Hugging Face | [Transformers + PEFT fine-tuning](../examples/17_huggingface_peft/) |
| Confidential Space | [A training step in a hardware-attested workload](../examples/18_confidential_space_hf/) |

```sh
cargo build --bins && maturin develop -m crates/encompute-py/Cargo.toml
examples/run-all.sh quick
```

## What Encompute does

**Privacy types.** `secret[float, lo:hi]` and `secret[Tensor[n], lo:hi]`
(approximate); `secret[u8, lo:hi]` … `secret[u64, lo:hi]`,
`secret[i8, lo:hi]` … `secret[i64, lo:hi]` and `secret[bool_]` (exact).
Using a secret in `if`, `print`, `int()` or as a divisor is a compile-time
error with a stable code, not a silent leak. Exact values at the API are
integers within ±2^53, because values cross the API as
64-bit floats.

**Operations.**
- Approximate: `+ - *`, `sum`, `dot`, public-matrix `@`, `poly`, `sigmoid`,
  `x ** k`, division by public values.
- Exact: `+ - *`, comparisons, `& | ^ ~`, shifts, `//` and `%` by constants,
  `encompute.select`, `minimum`/`maximum`, `lookup`, `cast`.

**Compiler.** The program's types choose the scheme: approximate programs
lower to CKKS (SIMD packing, hybrid diagonal matrix–vector products,
Chebyshev approximation of `sigmoid` to the requested precision, parameters
checked against the HE Standard 128-bit table); exact programs lower to a
backend-independent plan, with integer range analysis proving that no
operation overflows (a possible overflow is ENC1303). Programs mixing both
kinds are refused: one encrypted scheme per program.

**Runtime.** `clear`, `mock` and `encrypted` modes. Client and evaluator
are separate roles talking only through versioned, checksummed envelopes
bound to scheme, backend, parameters, program and key; the evaluator never
receives the secret key and its binary links no client crypto. Locally both
roles run in one process (anyone who compromises it sees both);
`run --remote` puts a network between them.

**Testing.** `test()` / `encompute test` compares encrypted and plaintext
results: within the precision for approximate programs, exactly (matches
and mismatches, boundary values first) for exact ones.

**Backends.**
- **OpenFHE CKKS: production.** OpenFHE v1.5.1, statically linked, for
  approximate programs.
- **OpenFHE exact: production.** OpenFHE BinFHE (STD128, one ciphertext
  per bit, bootstrapped gates) for exact programs, run as an optimized
  circuit with parallel gates. OpenFHE BGV runs verified exact programs,
  and unverified programs whose operations are all in the BGV subset when
  it is estimated no slower.
- **TFHE-rs: research only.** TFHE-rs 1.8.1, behind the off-by-default
  `research-tfhe-rs` feature, for research and differential testing only:
  Zama requires a patent license for commercial use of its technology.
  Production builds cannot select it (BACKEND UNAVAILABLE), and
  `scripts/audit-commercial-build.sh` checks that none of it is linked.
- A plaintext mock for both kinds, for development and tests.

## Verification

Every evaluation (local or remote) returns an **execution receipt** signed
with the evaluator's Ed25519 identity. It binds the execution spec (program,
plan, parameters, scheme, backend), the key, and the exact encrypted request
and response. Clients verify it before decrypting; the evaluator's key is
pinned on first use or given with `--trust-evaluator`.

For exact programs the receipt also binds a **semantic transcript**: the
canonical list of operations connecting the request to the result
(`encompute transcript model.encompute`). It fixes what a future execution
proof must establish.

Encompute keeps three verification states apart:

| State | Meaning |
|---|---|
| `UNVERIFIED` | No receipt. |
| `RECEIPT VERIFIED` | This evaluator signed a statement binding this spec, key, request and response. |
| `EXECUTION VERIFIED` | A proof shows the response is a correct homomorphic evaluation of the transcript over the request. Research build, small exact subset. |

A receipt does **not** prove that the evaluator computed honestly, that the
result is correct, or that it was not fabricated: an evaluator can sign a
lie. Only an execution proof rules that out.

**Verified execution (research).** Programs compiled with
`verification="required"` run on OpenFHE BGV (u8, u16, bool; `+ - *`,
constants, `& | ^ ~`) and every result carries an execution proof. The
client re-runs the computation over the exact ciphertexts it sent, with its
own evaluation keys, and decrypts only if the response matches byte for
byte: no proof, no decryption. A malicious evaluator returning a random,
replayed, skipped, substituted or mutated result, even with a valid signed
receipt, is rejected. This proof is sound but not succinct: verifying costs
about one evaluation. A succinct proof is next.

```python
@encompute.compile(verification="required")
def precheck(income: secret[u16, 0:5000], member: secret[bool_], flagged: secret[bool_]):
    return {"score": income * 3 + 7, "ok": member & ~flagged}
```

Build with `--features vfhe-research` (implies `openfhe`) for the verifier;
`encompute run --remote` then prints `VERIFIED PRIVATE EXECUTION`, and
`encompute verify ... --proof exchange/proof.bin --evaluation-keys KEYS/eval.keys`
re-checks a saved result.

## Confidentiality policies

Programs can say who owns each input, who may learn what, what the
computation is for, and how results may be released; Encompute derives the
policy of every value and rejects illegal flows at compile time.

```python
from encompute import Party, asset, confidential, secret, Tensor

hospital, modelco, coordinator = Party("hospital-a"), Party("modelco"), Party("coordinator")
patients = asset("patients", owner=hospital, readers=[hospital], purposes=["disease-training"],
                 derive={"gradient": ("aggregate_only", [coordinator])})
weights = asset("weights", owner=modelco, readers=[modelco], purposes=["disease-training"],
                kind="model", derive={"gradient": ("aggregate_only", [coordinator])})

@encompute.compile(purpose="disease-training", precision=1e-2)
def step(x: secret[Tensor[4], -1.0:1.0, patients], w: secret[Tensor[4], -1.0:1.0, weights]):
    return confidential(x * w, kind="gradient", release="aggregate_only")

print(step.privacy())   # parties, assets, derived policies, flows, warnings
```

Neither owner may learn the other's asset; the gradient may leave only as
part of an aggregate, to the coordinator; revealing it directly is ENC1905.
The policy's ID is part of the execution spec, so receipts and proofs bind
it. The compiler checks these requirements; attested key release (below)
enforces who may run the program.

## Secure aggregation

Several parties contribute private vectors; only the aggregate is released,
and only if enough parties took part. An `aggregate_only` asset
can reach its recipient only through this boundary.

```python
from encompute import Party, Tensor, asset, secret, secure_aggregate

coordinator = Party("coordinator")
a, b, c = (asset(f"gradient-{x}", owner=Party(f"hospital-{x}"), readers=[coordinator],
                 purposes=["disease-training"], kind="gradient", release="aggregate_only")
           for x in "abc")

@encompute.compile(purpose="disease-training")
def fedavg(ga: secret[Tensor[4096], -1.0:1.0, a], gb: secret[Tensor[4096], -1.0:1.0, b],
           gc: secret[Tensor[4096], -1.0:1.0, c]):
    return secure_aggregate(ga + gb + gc, to=coordinator, minimum=3, colluding=2,
                            clip=(-1, 1), scale=65536, modulus_bits=32)
```

```sh
encompute aggregate serve fedavg.encompute --parties parties.json --key coordinator.key
encompute aggregate join fedavg.encompute --parties parties.json --coordinator URL \
    --party hospital-a --key a.key --values gradient-a.json --state a.round
```

### Reporting to a control plane

With `ENCOMPUTE_CONTROL_URL` (and `ENCOMPUTE_SERVICE_ID` and
`ENCOMPUTE_SERVICE_KEY_FILE`) set, `aggregate serve` reports the round to the
control plane: a privacy reservation for each charged asset, then the
release, then the commits and the round's duration. Map each budgeted asset
with `--control-asset LEDGER_ASSET=CONTROL_ASSET_ID`.

The reservations come first and are never queued. A coordinator tries each
three times; if the control plane does not record one, nothing is released.

The messages after the release are different: the aggregate's spend is
already reserved. The coordinator writes them (the commits and the round's
completion) to `control-outbox.json` in `--ledger` before it releases the
aggregate, then delivers them; if they cannot be written, nothing is
released. What the control plane does not accept stays in the file, and the
round succeeds. The file is
one JSON document, replaced atomically (written, fsynced and renamed) under a
lock, with mode 0600. It is delivered in order at the next `aggregate serve`
start, and by

```sh
encompute aggregate flush --ledger LEDGER_DIR        # deliver; --list shows what waits
encompute aggregate flush --ledger LEDGER_DIR --discard MSG_ID   # drop one, unsent
```

`flush` uses the coordinator's service key (`ENCOMPUTE_SERVICE_ID`,
`ENCOMPUTE_SERVICE_KEY_FILE`, and `ENCOMPUTE_CONTROL_URL` to deliver).

An entry is removed only after the control plane accepted it. Delivery stops
at the first message the control plane does not accept, so none overtakes
another, and the command then exits with an error. Each message has an ID
derived from its round, kind and payload under the coordinator's service key,
so a message sent twice (after a crash, or from a restored copy of the file)
is applied once, and nobody without the key can compute an ID first. The
control plane applies a privacy event by its event ID. A message the control
plane refuses for good (its asset was revoked, say) holds back the rest until
`--discard` removes it. An outbox that is empty, cut short, edited, holds an
entry made under another key or of a kind that is never queued, or is
unreadable is reported by name and left as it is:
`serve` does not start and `flush` delivers nothing until it is restored or
moved aside. A coordinator without `--ledger` has no outbox.

The protocol is Bonawitz et al.'s secure aggregation (malicious-coordinator
variant): the coordinator sees masked vectors only, even if it colludes
with up to the declared `colluding` parties; dropouts are tolerated down to
the threshold. Every party's message is signed and bound to its round;
the coordinator's own broadcasts are not signed, and its signed aggregation
receipt binds the round's outcome. Quantization is explicit and checked for
overflow at compile time. `--state` records each round a party joins; a
failed round is not rejoined, but replaced by a new one. Under differential
privacy it also counts the round's charge from just before the party's
masked input is sent, and never drops it, so a round that fails after that
still costs budget (one that fails earlier costs nothing), and joins that share a
`--state` run one at a time (`--lock-timeout`, default 600 seconds). Keep `--state` out of backups
that can be restored to an older copy, and never restore it to one: if
the coordinator's ledger is restored to the same point, nothing detects
it and spent budget is spent again, unless the state is anchored
(0.3.6; see [State anchor](#state-anchor)). Secure
aggregation hides contributions, not what the aggregate reveals: that needs
differential privacy.

Operating notes for a shared `--state` (advisory GHSA-j974-rrjp-mqwq,
fixed in 0.3.5):

- The lock is `STATE.lock`, next to the state file. It covers every
  aggregation spec, so a slow coordinator can make a party miss another
  coordinator's rounds for up to `--lock-timeout` seconds. Two rounds a
  coordinator serves at the same time on one ledger do not both run for such
  a party: the round whose ledger was shown before the party's other round
  released is refused (ENC2202, "the ledger has N entries but N+2 were
  already seen: it was rolled back or reset"). Run such rounds one after the
  other. A forked ledger is refused, not kept as evidence: keep the
  coordinator's receipts.
- Keep `--state` on a local filesystem: on a network filesystem `flock` may
  lock only on the local host, so two hosts sharing one `--state` can both
  run. Always pass the same path: a symlink or hard link to the state gets
  its own `STATE.lock` next to it and does not exclude a join that uses the
  other path. Never delete or replace `STATE.lock` while a join runs (for
  example as a "stale lock" cleanup): the next join would take a new lock
  and run at the same time.
- A round that fails before its masked input is sent (at the key
  advertisement or the key shares) costs nothing. After that, a failed,
  killed, withheld, invalid or refused round stays counted against the
  asset's budget: the owner cannot tell a round that never released from a
  release charged to a ledger it is not shown. A party dropped after it sent
  its input stays among the round's contributors, so its ledger is charged
  and the round counts once; the charge is an over-count only if the round
  fails, or is released without that input.
- A recorded receipt does not remove a pending charge: it stops counting
  separately only while the ledger shown to a join holds that round's own
  reservation with the same charge, so a substitute ledger cannot erase it.
  `--state` therefore grows by one `pending` entry per round joined past the
  input (a few hundred bytes), and each join scans them against the ledger
  shown. Review them with `jq .pending STATE`: each names the round, the
  asset, the ledger event and the charge (sensitivity, noise variance,
  sampling rate). A charge whose event the asset's ledger does not hold is
  a round the ledger does not record: ask the coordinator's operator why.
  There is no command to drop a charge, and deleting one by hand undoes the
  protection.
- A receipt whose checkpoint does not advance (the coordinator charged
  another ledger than the one it showed), or that another process wrote
  over, is refused, and its assets are marked unresolved in `--state`. Every
  later round in which any participant's asset is unresolved in this
  `--state` is refused before contributing, not only a round charging the
  owner's own asset, so one refused receipt also stops the owner's rounds of
  other aggregation specs naming that asset. The owner checks the ledger and
  resolves it with `encompute aggregate resolve --state STATE --asset ASSET
  --party PARTY --key KEY` (0.3.6; ENC2202 in [errors.md](errors.md)), which
  keeps every pending charge. `encompute aggregate pending --state STATE`
  lists the pending charges and the unresolved assets and writes nothing. An
  invalid or withheld receipt leaves the charge counted but marks nothing
  unresolved.

### State anchor

Since 0.3.6, `--state` can be anchored: its generation is kept somewhere a
restored copy of `--state` does not reach, and a join refuses an older copy
before it sends anything (ENC2202).

- Turn it on with `aggregate join --state-anchor SPEC` or
  `ENCOMPUTE_STATE_ANCHOR=SPEC` (a fine-tuning worker that runs
  `aggregate join` inherits the variable). `SPEC` is `bao-kv:MOUNT` (OpenBao or
  Vault KV-v2) or `file:PATH` (a file on another volume; a path in the
  directory of `--state` is refused, and one on the same device is warned
  about: a snapshot of the device restores both). It is sticky: once a state
  is anchored, a join without its anchor is refused, and `encompute migrate`
  never rewrites it. 0.3.5 and earlier refuse an anchored state.
- `bao-kv:MOUNT` takes the address from `BAO_ADDR` (or `VAULT_ADDR`; https, or
  http on loopback only) and the token from `BAO_TOKEN_FILE` (owner-only
  permissions) or `BAO_TOKEN`. A private CA is trusted with `BAO_CACERT`
  (it replaces the public roots); a client certificate with `BAO_CLIENT_CERT`
  and `BAO_CLIENT_KEY`. The key is
  `MOUNT/data/encompute/parties/PARTY/IDENTITY/state-generation`, where
  IDENTITY is the public key `aggregate identity` prints. The token needs
  `create`, `read` and `update` on that path and no `delete`; set
  `cas_required=true` on it.
- The first anchored join binds the state it finds (a 0.3.5 state keeps every
  pending charge) and prints its SHA-256: check that it is your latest
  `--state`. Every later write makes the file durable, then advances the
  anchor by compare-and-set; the write of a round's charge advances it before
  the masked input leaves. An anchor that cannot be reached stops the join
  (fail closed).
- Refused, with "Nothing was sent": a `--state` older than the anchor, another
  state at the same generation (a fork, or an edit), one written without its
  anchor, a missing or unanchored one where the anchor holds a generation, one
  of another party, and a second copy in use at the same time on another host
  or path (it loses the compare-and-set at its first write).
- Not detected: the anchor restored together with the state; a state restored
  to before the anchor was turned on and used without it; whoever administers
  the anchor lowering or deleting it; whoever can write `--state` building a
  state one write ahead and chained to the anchor. The party's operator is
  trusted. With the anchor, a missing or discarded `--state` is refused until the
  anchor's custodian resets the anchor; without the anchor, a fresh `--state`
  starts over.
- Recovery. Restore the copy of `--state` whose SHA-256 the message names.
  Never delete the anchor. Resetting it is the custodian's decision (it is in
  the Vault audit log) and loses the charges since the copy you restore.
- Editing an anchored `--state` by hand reads as a fork. Use
  `encompute aggregate resolve` to resolve an asset. If you must edit the
  file, keep it one write ahead and chained: add 1 to `.anchor.generation` and
  set `.anchor.previous` to `sha256:` followed by the `sha256sum` of the file
  before the edit; the next join accepts it and advances the anchor.
- A first join that stopped before it reached the anchor leaves `--state` at
  generation 1 and the anchor empty. That state opens only against the anchor
  named in its `.anchor.where` (a file anchor is recorded by its full path).
  If you corrected the anchor's address since, the join is refused: configure
  the anchor as before, or set `.anchor.where` to the new location. That one
  edit is enough here.
- A file anchor needs a filesystem that can sync a directory. On a network or
  FUSE mount that refuses this, every join stops before anything is sent: put
  the anchor on another volume, or use an OpenBao anchor.

## Differential privacy

Secure aggregation hides each party's contribution; differential privacy
limits what the released aggregates reveal, across every round.
Budgets belong to assets; the compiler finds every release of a budgeted
asset and requires a mechanism; the runtime charges each release to a
tamper-evident ledger and refuses releases over budget.

```python
grads = [asset(f"gradient-{x}", owner=h, readers=[coordinator], kind="gradient",
               release="aggregate_only", privacy="strong", unit="patient")
         for x, h in zip("abc", hospitals)]
...
    return secure_aggregate(ga + gb + gc, to=coordinator, minimum=3, colluding=2,
                            clip=(-1, 1), scale=4096, modulus_bits=40, privacy="strong")
```

`encompute privacy explain` shows each budget, what one release costs and
how many releases it affords; `encompute privacy budget --ledger DIR` shows
what has been spent. A level such as `"strong"` uses twice its listed noise
for a record, patient, user or device budget, because only each party's
whole contribution is clipped (without Poisson sampling nothing clips one
patient inside a party's contribution, so each is charged `2 × clip_norm`;
`strong` uses noise 12, not 6, which keeps the budget's release count and
doubles the noise on the aggregate; per-unit clipping with DP-SGD needs half
that noise); `privacy explain` shows it as
`preset=strong, sensitivity_factor=2, effective_noise_multiplier=12 (2x preset 6.0)`.
A DP plan with no budgeted asset produces no privacy receipt, so an
aggregation receipt has nothing to bind. The deterministic noise feature
exists for tests only and is refused in releases (ENC2204). A DP-SGD
training spec publishes no count derived from the data: the sampling rate
is set explicitly or derived from a number of privacy units each owner
approves for publication (`public_units`). That figure, if given, is
released by the owner's consent, outside the differential-privacy
guarantee. Dataset and grouping digests are salted commitments whose salt
stays with the owner.

Each layer answers one question: FHE/MPC keeps the
computation confidential, secure aggregation hides contributions,
differential privacy bounds what outputs reveal, attestation says which
workload ran, and execution proofs say it computed correctly.

## Planner

Declare who owns what, who must not see it, what may be released and
whether results must be verifiable; Encompute chooses the mechanisms, or
refuses.

```python
project = encompute.Project("medical-training",
                            parties=["hospital-a", "hospital-b", "modelco"])
a = project.data("patients-a", owner="hospital-a")
b = project.data("patients-b", owner="hospital-b")
model = project.model("base-model", owner="modelco")
run = project.train(model=model, data=[a, b], privacy="strong",
                    infrastructure={"tees": [{"tee": "intel-tdx",
                                              "provider": "gcp-confidential-space"}],
                                    "key_broker": True})
print(run.explain())   # requirement → mechanism → reason → evidence
```

```sh
encompute plan step.encompute -o plan.json   # or PLANNING FAILED, with reasons
encompute check step.encompute               # program, policy, privacy, plan
encompute explain step.encompute --deep      # candidates, rejections, assumptions
```

An independent validator checks every plan; its `encplan1:` ID binds
aggregation rounds (`--plan`) and the trust graph, whose report says
whether observed execution matched the plan.

## Confidential fine-tuning

PyTorch does the computation; Encompute decides who may hold what, and
proves it. One call fine-tunes a private model on several
parties' private data:

```python
import encompute.torch as et
base = project.model("base-model", owner="modelco",
                     module=et.wrap_model("encompute.torch.models:tiny_classifier"))
a = project.data("patients-a", owner="hospital-a", dataset=et.private_dataset(xa, ya))
b = project.data("patients-b", owner="hospital-b", dataset=et.private_dataset(xb, yb))
adapter = project.finetune(model=base, data=[a, b], method="lora",
                           privacy="standard", verification="required")
adapter.infer(x); adapter.lineage(); adapter.export_adapter()   # EXPORT DENIED
```

Each hospital's training worker attests before it receives the model key.
LoRA updates leave it only through secure aggregation with differential
privacy (organization-level: each hospital's clipped update). Adapters and
checkpoints are sealed; resuming can never roll back spent budget; every
adapter's lineage is signed and checked by the trust report. PyTorch runs
in plaintext inside the attested workload: the TEE, not PyTorch, protects
data in use. See [examples/15_confidential_lora](../examples/15_confidential_lora/).

For patient-level privacy, pass each record's patient and ask for DP-SGD:

```python
a = project.data("patients-a", owner="hospital-a",
                 dataset=et.private_dataset(xa, ya, unit_ids=patient_ids_a))
adapter = project.finetune(model=base, data=[a, b], privacy="strong-patient")
```

Each worker clips every patient's gradient, with all of the patient's
records grouped, and samples patients at random. The coordinator adds
noise to the securely aggregated sum. A Rényi DP accountant, checked
against an independent reference, charges each hospital's budget. A run
that would exceed the budget is denied before training, and the trust
report refuses a patient-level claim from organization-level training. See
[examples/16_patient_private_lora](../examples/16_patient_private_lora/).

### Hugging Face Transformers + PEFT

```python
base = et.huggingface("org/model", revision="<commit>")   # or a local directory
notes = et.private_text_dataset(texts, labels, tokenizer=base.encompute_tokenizer,
                                unit_ids=patient_ids)
model = project.model("clinical-model", owner="modelco", module=base)
adapter = project.finetune(model=model, data=[a, b], method="peft-lora",
                           privacy="strong-patient")
adapter.export_peft("adapter/")   # standard PEFT files, only if every owner permits
```

The model owner imports the model once into a content-addressed package:
- the revision is resolved to an immutable commit;
- only safetensors, configuration and tokenizer files are kept;
- remote code and pickled weights are refused;
- credentials are used for that download only.

Workers never download anything. They rebuild the Transformers-native
class, load the sealed weights, and add PEFT LoRA.

The training spec binds:
- the package (every file's digest);
- the tokenizer and each dataset's tokenization;
- the PEFT configuration and the adapter layout.

A patient's records keep their patient through tokenization and chunking.
Transformers supplies the architecture, PEFT the adapters and PyTorch the
training; Encompute supplies the confidentiality, privacy and evidence. See
[examples/17_huggingface_peft](../examples/17_huggingface_peft/).

## Trust graph

Every mechanism leaves evidence; the trust graph joins it into one bundle
and answers one question: can I trust what happened to my data?
Owners sign approvals of the program itself, and can revoke an asset,
which lists everything derived from it.

```sh
encompute trust init step.encompute --parties parties.json
encompute trust authorize --party hospital-a --key a.key
encompute aggregate serve step.encompute ... --trust-bundle trust.json
encompute trust report --parties parties.json --coordinator-key <hex>
```

The report rebuilds the graph from the signed evidence and checks every
signature against the keys you pass, never against keys in the bundle;
what it cannot check is reported as unchecked, and then it does not say
SATISFIED.

## Attested key release

Owners release asset keys only to a workload that proves, with hardware
attestation, that it runs the approved artifact under the approved
execution spec and policy, in an approved TEE, for a fresh session. The
key is sealed to a session key generated inside the TEE: the cloud
operator relays it but cannot open it.

```sh
# Owner: an attestation policy for the artifact, and a protected key.
encompute attest policy model.encompute --image sha256:… --tee intel_tdx > policy.json
encompute keys protect --asset weights --policy policy.json --broker-id https://broker.modelco.example
encompute keys serve --jwks google --listen 0.0.0.0:8760   # behind a TLS proxy

# Workload, inside Confidential Space: attest, receive, serve.
encompute workload keys model.encompute --key weights@https://broker.modelco.example --identity eval.id
encompute-evaluator serve model.encompute --identity eval.id --attestation attestation.json
```

A wrong image, spec or policy, a debug build, an outdated TCB, stale,
replayed, tampered or expired evidence, a substituted session or evaluator
key, or a revoked key: no key. Receipts from an attested evaluator bind the
attestation, and `encompute verify --attestation …` checks the chain
hardware → workload → evaluator key → receipt. Providers: Google
Confidential Space ([deploy/confidential-space](../deploy/confidential-space/))
and a development-only mock.

## Build

Requires Rust (pinned in `rust-toolchain.toml`), CMake, a C++17 compiler
and, on macOS, `brew install libomp`. On Linux, building the Python wheel
with OpenFHE also needs `patchelf` (`apt install patchelf`), which maturin
uses to bundle `libgomp`. On macOS, OpenFHE and torch each load an OpenMP
runtime when they run in one process.

```sh
cargo test                               # everything except OpenFHE and TFHE-rs
./scripts/install-openfhe.sh             # builds OpenFHE v1.5.1 (static) into .deps/openfhe
cargo test --workspace --features encompute-runtime/openfhe,encompute-evaluator/openfhe,encompute-cli/openfhe
```

Set `OPENFHE_ROOT` to use another static OpenFHE v1.5.1 install.

Exact programs on OpenFHE exact, and the commercial build audit:

```sh
cargo build --release -p encompute-cli -p encompute-evaluator \
  --features encompute-cli/openfhe,encompute-evaluator/openfhe
scripts/exact-demo.sh                        # encrypted eligibility decision via a separate evaluator
scripts/audit-commercial-build.sh target/release   # no TFHE-rs anywhere in the build
```

The control plane (PostgreSQL and OpenBao for the service tests; any dev
servers will do):

```sh
ENCOMPUTE_TEST_DATABASE_URL=postgres://USER:PASS@127.0.0.1:5432/postgres \
ENCOMPUTE_TEST_BAO_ADDR=http://127.0.0.1:8200 ENCOMPUTE_TEST_BAO_TOKEN=root \
  cargo test -p encompute-control -p encompute-keybroker
scripts/enterprise-e2e.sh              # the commercial golden path in production mode
deploy/docker-compose/smoke.sh         # the same through the Compose deployment
```

TFHE-rs (research feature; never in commercial builds):

```sh
cargo test --release -p encompute-runtime --features research-tfhe-rs --test research_tfhe
cargo test --release -p encompute-runtime --features openfhe,research-tfhe-rs --test cross_backend
```

### Python

```sh
python -m venv .venv && . .venv/bin/activate
pip install maturin pytest numpy
maturin develop --release --features openfhe   # omit --features for mock only
pytest -q
examples/run-all.sh quick   # or: python examples/01_ckks_private_inference/model.py
```

### CLI

```sh
cargo build --release --features openfhe -p encompute-cli
encompute compile model.py:score -o score.encompute     # or a .eir file
encompute run score.encompute --input x=0.1,0.2,... --mode encrypted
encompute test score.encompute --cases 1000 --mode encrypted
encompute explain score.encompute --measure 100 --mode encrypted
encompute bench score.encompute --mode encrypted
encompute audit score.encompute
encompute transcript approve.encompute          # exact programs
encompute privacy explain step.encompute        # confidentiality graph
```

### Remote evaluation

```sh
cargo build --release --features openfhe -p encompute-cli -p encompute-evaluator
encompute keys generate score.encompute -o score.keys          # secret.key stays here
encompute-evaluator serve score.encompute --listen 127.0.0.1:8750 --identity evaluator.key
# a TLS proxy on the evaluator host forwards https://EVALUATOR to 127.0.0.1:8750
encompute run score.encompute --remote https://EVALUATOR --keys score.keys --input x=... \
  --save-receipt result.receipt.json --save-envelopes exchange/
encompute verify result.receipt.json --model score.encompute \
  --request exchange/request.bin --response exchange/response.bin --trust-evaluator KEY
```

#### Encrypting `secret.key` (optional)

By default `secret.key` is a file with mode 0600 and no other protection. You
can encrypt it under a passphrase:

```sh
printf '%s\n' "$LONG_RANDOM_PASSPHRASE" > pass.txt && chmod 600 pass.txt
encompute keys generate score.encompute -o score.keys --passphrase-file pass.txt
encompute keys encrypt score.keys --passphrase-file pass.txt   # an existing key, in place
encompute keys decrypt score.keys --passphrase-file pass.txt   # remove the encryption
```

The passphrase is never a command-line argument. Every command that reads the
key (`run --remote`, a scheduled job, the Python SDK) takes it from
`ENCOMPUTE_SECRET_KEY_PASSPHRASE_FILE` (a file, preferred) or from
`ENCOMPUTE_SECRET_KEY_PASSPHRASE`. Without it, or with a wrong one, the command
stops with ENC1605 and says nothing about the key. A passphrase file must not
be writable by group or others, and one trailing newline is ignored. An
empty passphrase is refused. `encrypt` and `decrypt` write a new file next to
the key and rename it over the old one, so the key is never missing or half
written. `encompute migrate` and `encompute audit` recognise the encrypted file
without the passphrase. 0.3.5 and older cannot read it. The key derivation uses
64 MiB and three passes, so opening the key takes a fraction of a second.

`verify` exits 0 only when every binding was checked (the trusted
evaluator key, the artifact, the backend, the transcript, the evidence
kind, the key ID, the request and the response) and any proof the receipt
names was verified; 3 when some bindings were not supplied or a named
proof was not checked (a `NOT CHECKED:` line lists them); 1 when any
check fails; and 2 on an error such as a missing file or a bad argument. An attestation the receipt binds is checked only with
`--attestation` and `--attestation-policy`, and exit 0 does not require
it. The evaluator speaks plain HTTP: keep it on `127.0.0.1` or a private
network behind a TLS proxy, as above. `--listen 0.0.0.0:…` exposes it
unencrypted on every interface. On one machine, `--remote
http://127.0.0.1:8750` works without a proxy.
`scripts/audit-evaluator-binary.sh` checks that the evaluator binary
contains no Encompute key-generation, encryption or decryption code.

## Layout

| Path | Role |
|---|---|
| `crates/encompute-ir` | Scheme-independent SSA IR, `.eir` text form, reference semantics |
| `crates/encompute-analysis` | Range, overflow and privacy analyses |
| `crates/encompute-ckks` | Lowering to CKKS plans; Chebyshev approximation; parameter selection |
| `crates/encompute-exact` | Exact plans: lowering, validation, execution, semantic transcripts |
| `crates/encompute-backend` | Client and evaluator traits; mock backends |
| `crates/encompute-protocol` | Versioned, checksummed envelopes |
| `crates/encompute-verification` | Execution specs, signed receipts, transcripts, proofs and proof interfaces (no FHE dependency) |
| `crates/encompute-attestation` | Provider-neutral workload attestation, bindings, attestation policies, sealed key grants |
| `crates/encompute-keybroker` | Policy-gated key release to attested workloads (library, HTTP server, client) |
| `crates/encompute-secagg` | Secure aggregation (Bonawitz et al.) bound to policies, rounds and receipts |
| `crates/encompute-privacy` | Differential privacy: budgets, discrete Gaussian noise, zCDP accounting, ledger, receipts |
| `crates/encompute-training` | Confidential fine-tuning: training specs, sealed assets and checkpoints, adapter records, export control |
| `python/encompute/torch` | PyTorch integration: LoRA, attested training and inference workers, `Project.finetune` |
| `crates/encompute-planner` | Planner: trust requirements, mechanism selection, plan validator, PlanIds |
| `crates/encompute-trust` | Trust graph: authorizations, revocations, lineage, evidence, trust report |
| `crates/encompute-assurance` | Assurance suite: invariant catalog, adversarial checks, release-gate report (not published) |
| `crates/encompute-vfhe` | Re-execution proof verifier on OpenFHE BGV (research) |
| `crates/encompute-openfhe`, `-openfhe-client` | OpenFHE evaluator side; client side (keys, encryption, decryption), CKKS and BinFHE |
| `crates/encompute-openfhe-exact` | OpenFHE exact backend: envelopes, parameter profile, gate binding |
| `crates/encompute-tfhe`, `-tfhe-client` | TFHE-rs evaluator side; client side (research feature, never in commercial builds) |
| `crates/encompute-control` | Control plane: API v1, identities, tenancy, jobs, scheduler, privacy ledgers, state anchor, audit |
| `crates/encompute-evaluator` | Evaluator sessions and HTTP service; never links client crypto |
| `crates/encompute-runtime` | Execution, differential testing, explain, bench, audit, artifacts |
| `crates/encompute-cli` | `encompute` command |
| `crates/encompute-py`, `python/encompute` | Python SDK: extension module and tracing frontend |
| `examples/` | Runnable examples for every capability, `run-all.sh` ([examples/README.md](../examples/README.md)) |

## Roadmap

- **Succinct proofs**: a zkVM proof of the same relation, starting with
  a cost benchmark of one BGV ciphertext multiplication.
- ✓ Patient-level DP-SGD (per-patient clipping, Poisson sampling, Rényi DP
  accounting).
- ✓ Hugging Face Transformers + PEFT LoRA (sequence classification).
- ✓ Confidential Space training worker: a Hugging Face workload, hardware
  attestation gating the model and dataset keys. It is rehearsed locally and
  in CI; the live GCP run needs a project.
- ✓ OpenFHE CKKS (approximate programs).
- ✓ OpenFHE exact (BinFHE): the production exact backend, with a commercial
  build audit.
- ✓ TFHE-rs isolated to research builds.
- ✓ Enterprise deployment foundation: control plane, OIDC and service
  identities, tenant isolation, customer-managed keys, durable privacy
  state, audit, API v1, Compose deployment.
- ✓ OpenFHE performance and hybrid optimization: optimized circuits,
  parallel gate evaluation, BGV or BinFHE per program by calibrated cost.
  Functional bootstrapping was measured and not adopted.
- ✓ Release 0.3.0.
- → `encompute migrate` for the remaining artifact formats
  ([docs/compatibility.md](compatibility.md)).
- → Multi-machine orchestration.
- → A message-broker adapter, if needed; then Kubernetes.
- → Commercial UI.

## License

AGPL-3.0-only, with commercial licenses available: see [LICENSING.md](../LICENSING.md).
Encompute statically links OpenFHE (BSD 2-Clause); research builds with the
`research-tfhe-rs` feature also link TFHE-rs (BSD-3-Clause-Clear, plus Zama's patent
terms); see [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).
Security reports: [SECURITY.md](../SECURITY.md).
