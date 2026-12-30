# Encompute

Encompute compiles normal Python into encrypted computation. A user writes a
normal function and declares what inputs are secret and what range they have.
Encompute selects the encryption scheme from the types and picks 128-bit
parameters. Then it runs the function on an evaluator that never sees the
data. Then it checks the encrypted result against the plaintext result.

```python
import numpy as np
import encompute
from encompute import secret, Tensor, u8, u16, u32

w, b = np.random.default_rng(0).normal(0, 0.3, 32), 0.1

# Real numbers: CKKS, within a declared precision.
@encompute.compile(precision=1e-3)
def score(x: secret[Tensor[32], -1.0:1.0]):
    return encompute.sigmoid(encompute.dot(w, x) + b)

# Integers and Booleans: exact comparisons and logic.
@encompute.compile()
def approve(age: secret[u8, 0:120], income: secret[u32, 0:1_000_000],
            debt: secret[u32, 0:500_000], risk: secret[u16, 0:1000]):
    return (age >= 18) & (debt * 100 < income * 40) & (risk <= 650)

x = np.random.default_rng(1).uniform(-1, 1, 32)
print(score(x))                                  # 0.76889  plaintext reference
print(score(x, mode="encrypted"))                # 0.76916  CKKS on OpenFHE
print(approve(35, 100_000, 20_000, 400, mode="mock"))  # True, exactly
print(approve.test(cases=1000))                  # 1000 matches, 0 mismatches
print(score.explain())                           # plan, parameters, precision
```

`explain()` shows what was chosen and what the evaluator can learn:

```text
  x                       encrypted vector<32> in [-1, 1]
  evaluator can decrypt   no: it never receives the secret key
  scheme                  CKKS, OpenFHE 1.5.1
  security                128-bit classical (log2 QP 416 of 438 allowed)
  multiplicative depth    7 (budget 7)
  approximation           sigmoid over [-6.108, 6.308], degree 15, error 3.2e-4
  execution proof         NOT PRESENT (a receipt is a signed claim, not a proof)
```

Real numbers run on CKKS within the declared precision. Integers and Booleans
run exactly. Range analysis proves that no operation would cause an overflow.
A secret in an `if`, `print` or `int()` would give a compile-time error with a
stable code. It would not be a silent leak.

Production builds use OpenFHE only which is under the BSD 2-Clause license.
TFHE-rs is kept behind a research feature because Zama requires a patent
license for commercial use of its technology. The script
`scripts/audit-commercial-build.sh` is used to make sure that no code from
TFHE-rs is linked into a production build.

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

## Install

Encompute is on PyPI. The wheels include OpenFHE, so no compiler is needed.
They require Python 3.11 or later, on macOS (Apple silicon) or on Linux x86_64
with glibc 2.28 or later.

```sh
pip install "encompute==0.3.8" numpy
```

The macOS wheel on PyPI is the same file as the signed wheel of the
[v0.3.8 release](https://github.com/BAder82t/Encompute/releases/tag/v0.3.8).
The Linux wheel on PyPI is built from the same tag for glibc 2.28; the
release's own Linux wheel needs glibc 2.38. Each file on PyPI has a provenance
attestation showing that this repository's `pypi` workflow uploaded it. To
check the signed release files, see [verifying a release](docs/verify-release.md).
To build from source, see the [guide](docs/guide.md#build).

## Between organizations

The same compiler is the base for a runtime for multiple organizations that
are working on one computation and don't trust each other. Each party would
declare who is the owner of an input, who is allowed to read it, and how the
results can be released. Encompute would reject any illegal flows at compile
time. It would make sure that the rest is enforced using secure aggregation,
differential privacy and attested key release. All steps would leave signed
evidence that an owner can check later.

| Capability | Example |
|---|---|
| Confidentiality policies checked by the compiler | [06](examples/06_confidentiality_policy/) |
| Secure aggregation between parties | [08](examples/08_secure_aggregation/) |
| Differential privacy budgets and ledger | [09](examples/09_differential_privacy/) |
| Planner that chooses the mechanisms or refuses | [11](examples/11_automatic_planner/) |
| Confidential LoRA fine-tuning with PyTorch | [15](examples/15_confidential_lora/) |
| Hugging Face Transformers + PEFT | [17](examples/17_huggingface_peft/) |
| Signed receipts and the trust graph | [04](examples/04_execution_receipts/), [10](examples/10_trust_graph/) |

All 20 examples are runnable and each one states its threat model, see
[examples/](examples/). The [guide](docs/guide.md) describes every feature.

## What it costs

Encrypted computation is slow and the numbers below are taken from one M3 Max
laptop from Apple with 14 cores. The workloads for AI were measured using tiny
models only and these numbers would not say how a production-size model would
perform.

| Workload | Backend | Evaluation | Evaluation keys |
|---|---|---|---|
| Logistic regression, 32 features | OpenFHE CKKS | 302 ms | 45 MiB |
| 128×128 matrix–vector | OpenFHE CKKS | 94 ms | 17 MiB |
| Exact eligibility rule (381 gates) | OpenFHE BinFHE | 31.1 s on 1 worker, 7.8 s on 8 | 525 MiB |
| Hugging Face BERT + PEFT, 20 rounds | SecAgg + DP, mock TEE | 62.6 s total | n/a |

The full tables and the commands to reproduce them are in
[performance](docs/performance.md) and [benchmarks](docs/benchmarks.md).

## Status

`v0.3.8` is the current supported release. Attested key release on Google
Confidential Space has been rehearsed locally and in CI. A live run on GCP is
pending.

Security: see the advisory
[GHSA-rm8x-939m-3fgp](https://github.com/BAder82t/Encompute/security/advisories/GHSA-rm8x-939m-3fgp)
and [SECURITY.md](SECURITY.md) (reporting and supported versions). The
advisory credits the maintainers' internal review, which was AI-assisted and
is not an independent audit. Internal reviews, assurance suites and test
matrices in this repository are not independent external audits. Earlier
documents describe a review of 0.3.0-rc.3 as independent or external; those
descriptions are kept as history and have not been re-verified. Findings from
earlier reviews are kept in [docs/security-findings.md](docs/security-findings.md).
v0.3.8 has the documented residual limits of v0.3.3: see [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md)
and the advisory's "What 0.3.3 does not fix". The fixes in 0.3.5 to 0.3.8 were reviewed
internally with AI assistance. No external review has been done.

What is supported is in the [support matrix](docs/support-matrix.md) and what
Encompute does not do is in the [known limitations](KNOWN_LIMITATIONS.md).
See also the [threat model](docs/threat-model.md),
[cryptography](docs/cryptography.md), [API stability](docs/api-stability.md),
[release notes](docs/release-notes-0.3.8.md) and [changelog](CHANGELOG.md).

## License

AGPL-3.0-only, with commercial licenses available, see
[LICENSING.md](LICENSING.md). Encompute statically links OpenFHE (BSD
2-Clause), see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

Pull requests from external contributors cannot be merged until a contributor
license agreement is published, but issues are welcome
([CONTRIBUTING.md](CONTRIBUTING.md)). Security reports go through
[SECURITY.md](SECURITY.md).
