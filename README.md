<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/encompute-logo-dark.png">
    <img src="docs/assets/encompute-logo.png" alt="Encompute" width="440">
  </picture>
</p>

# Encompute

**Encompute is a compiler and trust runtime for confidential AI and
cross-organization computation.**

You write ordinary Python and mark which values are secret. Encompute encrypts
them, runs the program on a machine that never holds the key, and checks the
answer against plain Python.

<p align="center">
  <a href="https://github.com/BAder82t/Encompute/releases/download/media/flagship.mp4">
    <img src="https://github.com/BAder82t/Encompute/releases/download/media/flagship.gif"
         width="900" alt="Animation: a Python scoring function over 32 features is compiled with Encompute. The client encrypts the input, an evaluator that holds no secret key computes on the ciphertext with CKKS on OpenFHE, and the client decrypts 0.711288, against a plaintext result of 0.711375: an absolute error of 8.7e-05 within the declared 1e-3.">
  </a>
</p>
<p align="center"><sub>A real run on the v0.3.5 release. The evaluator never holds the secret key.</sub></p>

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

The results in the comments are taken from the v0.3.8 release wheel. Real
numbers run on CKKS within the declared precision. Integers and Booleans run
exactly. Range analysis proves that no operation would cause an overflow. A
secret in an `if`, `print` or `int()` would give a compile-time error with a
stable code. It would not be a silent leak.

Production builds use OpenFHE only which is under the BSD 2-Clause license.
TFHE-rs is kept behind a research feature because Zama requires a patent
license for commercial use of its technology. The script
`scripts/audit-commercial-build.sh` is used to make sure that no code from
TFHE-rs is linked into a production build.

Organizations can compute, train and collaborate over sensitive data without
centralizing the underlying records or surrendering control of their keys.
Encompute combines confidential computation with purpose-bound authorization,
privacy controls, governed release, lineage and auditable evidence.

The execution layer can use fully homomorphic encryption (FHE), secure
aggregation, differential privacy and attested confidential computing,
depending on the workload. The security boundary is not the application or the
AI model: authorization and release decisions are enforced by Encompute and by
organization-controlled key brokers.

> **Use v0.3.8.** The current supported release is
> [`v0.3.8`](https://github.com/BAder82t/Encompute/releases/tag/v0.3.8).
> **0.3.6 and earlier are affected by three security advisories** (medium) in the
> control plane and the key broker, which 0.3.8 fixes:
> [GHSA-wppq-248v-fww4](https://github.com/BAder82t/Encompute/security/advisories/GHSA-wppq-248v-fww4),
> [GHSA-5q32-27v9-r528](https://github.com/BAder82t/Encompute/security/advisories/GHSA-5q32-27v9-r528) and
> [GHSA-pm69-hqfr-38f2](https://github.com/BAder82t/Encompute/security/advisories/GHSA-pm69-hqfr-38f2).
> The Python package on its own is not affected. If you run a control plane or
> a key broker, upgrading is not enough: also check in the key broker itself
> that keys revoked earlier really are revoked. The third advisory says how.
> Security advisory
> [GHSA-j974-rrjp-mqwq](https://github.com/BAder82t/Encompute/security/advisories/GHSA-j974-rrjp-mqwq)
> (high) covers the privacy-budget check of `encompute aggregate join`:
> `>= 0.3.0-rc.1, < 0.3.5` is affected, and 0.3.5 and later contain the
> fix. 0.3.6 and later can also detect a restored `--state` (opt-in).
> Security advisory
> [GHSA-rm8x-939m-3fgp](https://github.com/BAder82t/Encompute/security/advisories/GHSA-rm8x-939m-3fgp)
> (medium) covers privacy-budget accounting and governance-state rollback
> protection in the control plane. Per the advisory, `encompute-control`
> `>= 0.3.0-rc.1, < 0.3.1` is affected (the supported stable version
> affected is 0.3.0, and the four 0.3.0 release candidates share the flaws);
> the fixed version is 0.3.3, and later releases contain the
> same fixes.
> `v0.3.1`, `v0.3.2` and `v0.3.7` were incomplete, unsupported release attempts: they
> have no completed GitHub release or signed release artifacts, and their
> container image tags must not be used.
> Upgrade to v0.3.8 and upgrade or recompile compiled `.encompute` artifacts.
> The upgrade changes the control plane's database and state anchor, so follow
> [the upgrade steps](https://github.com/BAder82t/Encompute/blob/v0.3.8/docs/deployment.md#upgrading-from-036-to-038),
> which start with a backup of both.
>
> **`main` is unreleased development** (version `0.4.0-rc.1` in the source;
> there is no `v0.4.*` tag or release). Its control-plane security work is
> still in progress and it is not production-ready. It contains the fix
> that v0.3.5 made for GHSA-j974-rrjp-mqwq, but not yet the fixes that v0.3.3
> made for GHSA-rm8x-939m-3fgp (porting them is on hold), the party-state anchor
> of 0.3.6, or the fixes of v0.3.8: build and deploy v0.3.8, not `main`.

## Who it is for

- **AI and application teams** that need useful answers from sensitive data
  without exposing the underlying records to every component in the workflow.
- **Security, privacy and compliance teams** that need enforceable controls
  over purpose, authorization, key release, privacy loss and result release.
- **Organizations collaborating across trust boundaries** that need to compute
  or train together while retaining ownership, key custody and independent
  authorization.
- **Regulated and sovereign environments** that require auditable evidence of
  what was authorized, computed and released.

## What makes Encompute different

Most privacy-preserving computation libraries answer one question: how do I
compute on encrypted data? Encompute also answers:

- Who authorized this computation?
- For what purpose?
- Over which exact assets and versions?
- Which organization controls each key?
- What information may be released?
- What privacy budget was consumed?
- What evidence remains afterward?

The cryptographic backend is one part of the system. Encompute's trust runtime
connects policy, authorization, confidential execution, controlled release,
lineage and evidence.

## What it guarantees, and what it does not

It guarantees, for the supported features
([support matrix](docs/support-matrix.md)):

- The machine that does the computing never gets the secret key. It sees
  encrypted values, not your data.
- Unsafe programs are refused when they are compiled: branching on a secret,
  printing it, or a number that could overflow.
- Encrypted results are checked against plain Python, within a precision you
  declare.
- Between organizations, rules about who may learn what are checked by the
  compiler. Keys can be released only to a workload that proves what it is
  (experimental on Google Confidential Space).

It does **not**:

- Hide the program. The computing machine sees the operations, public
  constants, shapes, declared ranges, timing and data sizes.
- Prove that the computing machine did the work honestly. A receipt is a
  signed claim. Proofs exist only in a research build.
- Protect data after you decrypt it and share it.
- Come with a proof of security for the whole system. The
  [known limitations](KNOWN_LIMITATIONS.md) list the rest. Read them before
  you use real data.
- Run fast. Encrypted computation costs far more than plain computation
  ([performance](docs/performance.md)).

Terms used here. **FHE** (fully homomorphic encryption): computing on
encrypted data. **CKKS**: an FHE scheme for real numbers, correct to a
declared precision. **SecAgg** (secure aggregation): parties add their
private vectors so that only the sum is revealed. **DP** (differential
privacy): added noise that limits what published results reveal about any
one person. **TEE** (trusted execution environment): hardware that can prove
what software it runs.

## Install

Encompute is on PyPI. The wheels include OpenFHE, so no compiler is needed.
They require Python 3.11 or later, on macOS (Apple silicon) or on Linux x86_64
with glibc 2.28 or later. On a Mac, also install the OpenMP library with
[Homebrew](https://brew.sh); without it, `import encompute` fails.
The `brew` line is for Mac only:

```sh
brew install libomp
pip install "encompute==0.3.8" numpy
```

The macOS wheel on PyPI is the same file as the signed wheel of the
[v0.3.8 release](https://github.com/BAder82t/Encompute/releases/tag/v0.3.8).
The Linux wheel on PyPI is built from the same tag for glibc 2.28; the
release's own Linux wheel needs glibc 2.38. Each file on PyPI has a provenance
attestation showing that this repository's `pypi` workflow uploaded it. To
check the signed release files, see [verifying a release](docs/verify-release.md).
To build from source, see [building from source](docs/guide/build.md).

## Try it in five minutes

You need Python 3.11 or later on macOS (Apple silicon) or Linux x86_64. This
installs the released package from PyPI and runs the starter,
[example 00](examples/00_hello_encrypted/). The clone supplies the example
script (it is on `main`; the v0.3.8 tag does not have it); the package you
run is the 0.3.8 release. The `brew` line is for Mac only: without it,
`import encompute` fails.

```sh
git clone https://github.com/BAder82t/Encompute && cd Encompute
python3 -m venv .hello && . .hello/bin/activate
brew install libomp
pip install "encompute==0.3.8" numpy
examples/00_hello_encrypted/run.sh
```

Check the version first with `python3 --version`. If you have no other Python
installed on Mac you will see that `python3` is Apple's Python 3.9. `pip` then
just says "No matching distribution found for encompute==0.3.8". In this case
we need to install a newer Python. We can do so for example by running
`brew install python@3.13`. Then make the environment with it:
`python3.13 -m venv .hello`.

Real output from the v0.3.8 wheel on PyPI, run on an Apple silicon Mac (sizes
and timings vary from run to run; the last step, three refusals of unsafe
actions, is left out here):

```text
== Score four private test results without revealing them ==
Step 1. The clinic's private data (the evaluator never sees this)
  panel = [0.62, 0.18, 0.91, 0.4]

Step 2. What the risk service is told: the program, not the data
  scheme    CKKS (approximate), 128-bit classical
  the evaluator can see:
    - program structure (operations and their order)
    - public constants (weights, coefficients)
    - input and output shapes
    - declared input ranges
  evaluator receives the secret key: no

Step 3. Encrypt, compute while encrypted, decrypt
  (the sizes below come from a second encrypted run with fresh keys)
  the clinic made a secret key and public keys, and encrypted the panel
  the evaluator received 1,574,609 bytes of ciphertext
    and 18,882,955 bytes of evaluation keys (no secret key)
  the evaluator computed sigmoid(weights . panel + bias) on ciphertext
  it returned 526,087 bytes: one ciphertext only the clinic can open
  the clinic decrypted it (timings in ms: keygen 526, encrypt 22, evaluate 50, decrypt 12)

Step 4. Check the answer against plain Python
  plain result      0.77171
  encrypted result  0.77161
  difference        0.00010  (allowed: 0.00100)
```

A clinic's four private numbers were encrypted, scored by a service that
never saw them in the clear, and decrypted. The scoring side held no secret
key.
The example's README explains each step and what it does not show.

### Run the other examples

`pip` installs the Python package only. Most of the other examples also need the
`encompute` programs. You don't have to build them: they are in the
[v0.3.8 release download](https://github.com/BAder82t/Encompute/releases/tag/v0.3.8).
In the same folder and environment as above, on a Mac (`git checkout v0.3.8`
gets the examples that match the release):

```sh
git checkout v0.3.8
curl -LO https://github.com/BAder82t/Encompute/releases/download/v0.3.8/encompute-0.3.8-macos-arm64.tar.gz
tar xzf encompute-0.3.8-macos-arm64.tar.gz
export BIN="$PWD/encompute-0.3.8-macos-arm64"
examples/08_secure_aggregation/run.sh
```

On Linux x86_64, use `encompute-0.3.8-linux-x86_64` in place of
`encompute-0.3.8-macos-arm64`, and first run `sudo apt install libgomp1`. The Linux programs need glibc 2.39 or later (Ubuntu 24.04 or Debian 13).
[Verifying a release](docs/verify-release.md) shows how to check the download.

With these files, examples 01 to 04, 06 to 12, 14, 19 and 20 run. Examples 05 and 13 need
a [build from source](docs/guide/build.md). Examples 15 to 18 also need PyTorch, and
on a Mac they stop with an OpenMP error: the released package uses Homebrew's
copy of that library, PyTorch brings its own, and both load in one process.

Tried it? Tell us what broke in the
[call for testing](https://github.com/BAder82t/Encompute/issues/57): install
problems, results that differ from this page, or unclear docs. Report
security problems privately, as [SECURITY.md](SECURITY.md) explains.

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

## Pick your path

| You are | Read | Then run |
|---|---|---|
| Developer | [Developer path](docs/guide/developer.md) | [01](examples/01_ckks_private_inference/), [02](examples/02_exact_private_logic/) |
| Security or compliance lead | [Security and compliance path](docs/guide/security-and-compliance.md) | [06](examples/06_confidentiality_policy/), [13](examples/13_assurance_suite/) |
| Institution deploying it | [Institution path](docs/guide/institutions.md) | [11](examples/11_automatic_planner/), [12](examples/12_confidential_collaboration/) |

Every capability has a runnable example; [examples/](examples/README.md)
has a table by goal. All topics are in the [guide](docs/guide/README.md):
[confidentiality policies](docs/guide/confidentiality-policies.md),
[secure aggregation](docs/guide/secure-aggregation.md),
[differential privacy](docs/guide/differential-privacy.md),
[planner](docs/guide/planner.md),
[confidential fine-tuning](docs/guide/confidential-fine-tuning.md),
[trust graph](docs/guide/trust-graph.md),
[attested key release](docs/guide/attested-key-release.md),
[verification](docs/guide/verification.md),
[remote evaluation](docs/guide/remote-evaluation.md) and
[building from source](docs/guide/build.md).

## Status and support

**Stable:** `v0.3.8`, the current supported release. It includes the
confidential-computation compiler and runtime, OpenFHE-backed encrypted
execution, secure aggregation, differential privacy, trust and evidence
machinery, confidential fine-tuning, the documented 0.3 support surface, the
control-plane fixes (made in v0.3.3) described in the security advisory
[GHSA-rm8x-939m-3fgp](https://github.com/BAder82t/Encompute/security/advisories/GHSA-rm8x-939m-3fgp),
and the `aggregate join` privacy-budget fix (made in v0.3.5) described in the
security advisory
[GHSA-j974-rrjp-mqwq](https://github.com/BAder82t/Encompute/security/advisories/GHSA-j974-rrjp-mqwq),
and the control-plane and key-broker fixes of v0.3.8 described in
[GHSA-wppq-248v-fww4](https://github.com/BAder82t/Encompute/security/advisories/GHSA-wppq-248v-fww4),
[GHSA-5q32-27v9-r528](https://github.com/BAder82t/Encompute/security/advisories/GHSA-5q32-27v9-r528) and
[GHSA-pm69-hqfr-38f2](https://github.com/BAder82t/Encompute/security/advisories/GHSA-pm69-hqfr-38f2).
The documentation that matches it is at the
[`v0.3.8` tag](https://github.com/BAder82t/Encompute/tree/v0.3.8) (for
example its
[deployment guide](https://github.com/BAder82t/Encompute/blob/v0.3.8/docs/deployment.md)
and [release notes](https://github.com/BAder82t/Encompute/blob/v0.3.8/docs/release-notes-0.3.8.md)).
Every release up to v0.3.6 is affected by the last three
(GHSA-5q32-27v9-r528 starts at 0.3.0-rc.4), every one
before v0.3.5 by GHSA-j974-rrjp-mqwq, and `v0.3.0` and
the 0.3.0 release candidates also by GHSA-rm8x-939m-3fgp;
`v0.3.1`, `v0.3.2` and `v0.3.7` are not supported (see the notice at the top).

**Development (`main`, unreleased):** additionally contains work in progress
for governed cross-organization computation: purpose-bound authorization,
organization-controlled governance keys, revocation, multi-owner key custody,
governance lineage and event logging, privacy-budget governance, and hardened
production deployment infrastructure. None of it is part of `v0.3.8`. Its
security remediation is not finished, so do not treat it as a stable or
production-ready release, and do not follow its 0.4 migration material on a
0.3.x deployment. Pages in this repository that describe it say so.

What is supported, what is a subset, and what is experimental, research only
or unsupported is in the [support matrix](docs/support-matrix.md), with a short
[summary](docs/guide/status-summary.md). Also: [known limitations](KNOWN_LIMITATIONS.md),
[release notes for v0.3.8](https://github.com/BAder82t/Encompute/blob/v0.3.8/docs/release-notes-0.3.8.md), [changelog](CHANGELOG.md),
[threat model](docs/threat-model.md), [security findings](docs/security-findings.md),
[repository layout](docs/guide/layout.md) and [roadmap](docs/guide/roadmap.md).

Security: see the advisories
[GHSA-wppq-248v-fww4](https://github.com/BAder82t/Encompute/security/advisories/GHSA-wppq-248v-fww4),
[GHSA-5q32-27v9-r528](https://github.com/BAder82t/Encompute/security/advisories/GHSA-5q32-27v9-r528),
[GHSA-pm69-hqfr-38f2](https://github.com/BAder82t/Encompute/security/advisories/GHSA-pm69-hqfr-38f2),
[GHSA-j974-rrjp-mqwq](https://github.com/BAder82t/Encompute/security/advisories/GHSA-j974-rrjp-mqwq)
and
[GHSA-rm8x-939m-3fgp](https://github.com/BAder82t/Encompute/security/advisories/GHSA-rm8x-939m-3fgp)
and [SECURITY.md](SECURITY.md) (reporting and supported versions). The fixes
come from the maintainers' internal review, which was AI-assisted and is not an
independent audit. Internal reviews, assurance suites and test
matrices in this repository are not independent external audits. Earlier
documents describe a review of 0.3.0-rc.3 as independent or external; those
descriptions are kept as history and have not been re-verified. Findings from
earlier reviews are kept in [docs/security-findings.md](docs/security-findings.md).
v0.3.8 has the documented residual limits of v0.3.3, plus those the v0.3.5 and
v0.3.8 fixes leave (in their release notes): see [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md)
and the GHSA-rm8x advisory's "What 0.3.3 does not fix".

## License

AGPL-3.0-only, with commercial licenses available: see [LICENSING.md](LICENSING.md).
Encompute statically links OpenFHE (BSD 2-Clause); research builds with the
`research-tfhe-rs` feature also link TFHE-rs (BSD-3-Clause-Clear, plus Zama's patent
terms); see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

Pull requests from external contributors cannot be merged until a contributor
license agreement is published, but issues are welcome
([CONTRIBUTING.md](CONTRIBUTING.md)).
