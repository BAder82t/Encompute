# Security policy

## Supported releases

| Release | Status | Security fixes |
|---|---|---|
| 0.3.x | current stable release (latest: 0.3.8, which signs every audit event so that a database writer cannot plant one the control plane then signs (ENC-SF-2026-416), on top of 0.3.6, which added an opt-in freshness anchor for the `aggregate join` state and other changes on top of 0.3.5; 0.3.5 fixed advisory GHSA-j974-rrjp-mqwq in the privacy-budget check of `aggregate join`, on top of 0.3.4, which updated dependencies, container base images and CI; the fixes in 0.3.5 to 0.3.8 were reviewed internally with AI assistance, not independently, and no external review has been done; 0.3.3 was the first release with the fixes for the privacy-accounting findings of the 0.3.1 source; 0.3.1, 0.3.2 and 0.3.7 were failed release attempts and must not be used; 0.3.0 images carry known base-package findings, see the 0.3.3 notes). Advisory GHSA-rm8x-939m-3fgp came from the maintainers' internal review, which was AI-assisted and is not an independent audit. A review of 0.3.0-rc.3 reported findings that are fixed in 0.3.0, several only partly; earlier documents describe that review as independent or external, which is kept as history and has not been re-verified, and the fixes themselves have not been independently reviewed. The review package is in [security-review/](security-review/) | yes |
| 0.3.6, 0.3.5, 0.3.4, 0.3.3 and 0.3.0 | superseded by 0.3.8 | no: upgrade to 0.3.8 (all are affected by ENC-SF-2026-416; 0.3.0-rc.1 to 0.3.4 are affected by GHSA-j974-rrjp-mqwq; the first start migrates the control-plane database and anchor, and earlier releases refuse both afterwards: follow the upgrade steps in [docs/deployment.md](docs/deployment.md)) |
| 0.3.0 release candidates (`0.3.0-rc.N`) | historical; superseded by 0.3.0 | no: upgrade to 0.3.0 |
| `main` | development | yes |
| 0.2.x | superseded | no: upgrade to 0.3 |
| 0.1.x | superseded | no |

Only the production build is in scope for security fixes: OpenFHE CKKS,
OpenFHE exact (BinFHE and the BGV subset), the control plane, key brokers,
secure aggregation and the Python SDK. Research features
(`research-tfhe-rs`, `vfhe-research`) are not supported releases. We
still welcome reports about them.

What each capability's status is: [docs/support-matrix.md](docs/support-matrix.md).

## Reporting a vulnerability

Report vulnerabilities privately through GitHub private vulnerability
reporting: **Security → Report a vulnerability** on this repository. Do not
open a public issue, pull request or discussion.

Please include:

- the affected version or commit, and the build features;
- the component (compiler, evaluator, control plane, key broker, SecAgg
  coordinator, Python SDK, deployment files);
- steps to reproduce, or a proof of concept;
- the impact you expect.

## What to expect

| Step | Target |
|---|---|
| Acknowledgement | within 3 business days |
| First assessment (valid or not, severity) | within 10 business days |
| Mitigation for a confirmed critical issue | within 7 days; the final fix as soon as practical |
| Fix or mitigation for a confirmed high issue | within 30 days |
| Fix for a confirmed medium or low issue | in a following release |

These are targets for a solo-maintained project, not contractual service
levels.

We keep you informed until the issue is closed. Tell us if you want credit
in the release notes.

## Responsible disclosure

- Give us a reasonable time to fix the issue before you disclose it. We
  aim to publish an advisory within 90 days of the report, or with the
  fix if it is earlier.
- We coordinate the disclosure date with you.
- Test only against your own deployments and data. Do not access, modify
  or delete other people's data, and do not degrade services you do not
  own.
- We will not pursue legal action for research that follows this policy
  in good faith.

## Scope

In scope:

- An evaluator, a control plane, a SecAgg coordinator or a network
  observer learning secret values.
- Key material in artifacts, logs, metrics, audit events or the database.
- Parameter selection below the stated 128-bit security.
- A result accepted without the checks the documentation promises:
  receipts, execution proofs (research build), attestation, trust reports.
- Key release without valid attestation, or to the wrong session.
- Privacy budget bypass: a release over budget, a double spend, or a
  ledger rollback that goes unnoticed.
- Tenant isolation failures in the control plane, and authentication or
  authorization bypass.
- A production build that links TFHE-rs, or selects it.
- Memory-safety issues in the OpenFHE shim.

Out of scope, because they are documented limitations
([KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md),
[docs/threat-model.md](docs/threat-model.md)):

- CKKS is not IND-CPA-D secure: decrypted results must never be returned
  to the evaluator.
- Without verified execution, an evaluator can sign a wrong result. A
  receipt is a signed claim, not a proof.
- Program structure, public weights, shapes, declared ranges, timing and
  ciphertext sizes are visible to the evaluator by design.
- The development attestation mock and the development-mode OpenBao in
  Docker Compose protect nothing.
- A malicious SecAgg coordinator can abort a round or report a wrong
  aggregate.
- Side channels on the client.
- Vulnerabilities in OpenFHE, PyTorch, Transformers, PEFT or other
  dependencies. Report those upstream. Tell us too if Encompute's use of
  them makes the issue worse.
