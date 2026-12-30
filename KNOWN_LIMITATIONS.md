# Known limitations

What Encompute 0.3 does not do, does slowly, or does only under
assumptions. Read this before you put real data through it. These are
documented limitations, not vulnerabilities: see [SECURITY.md](SECURITY.md)
for what to report.

> **Version boundary.** The supported release is **v0.3.8**. This file is on
> `main`, which is unreleased development (version `0.4.0-rc.1` in the
> source; no `v0.4.*` tag or release exists), so it mixes limitations of the
> 0.3 line with limitations of work in progress. The file as released is at
> the [`v0.3.8` tag](https://github.com/BAder82t/Encompute/blob/v0.3.8/KNOWN_LIMITATIONS.md);
> use it for a v0.3.8 deployment. Anything here that is not in that file, and
> everything about governed projects, describes unreleased `main`:
> it is not a v0.3.8 behaviour, and nothing here promises that an unfinished
> protection will ship. Releases before v0.3.8 get no security fixes (see
> [SECURITY.md](SECURITY.md)).
>
> `main` does not yet contain the fixes that v0.3.3 made for advisory
> [GHSA-rm8x-939m-3fgp](https://github.com/BAder82t/Encompute/security/advisories/GHSA-rm8x-939m-3fgp)
> (privacy-budget accounting and governance-state rollback protection), whose
> port to `main` is on hold, the opt-in state anchor that 0.3.6 added to
> `aggregate join`, or the control-plane and key-broker fixes of v0.3.8
> ([GHSA-wppq-248v-fww4](https://github.com/BAder82t/Encompute/security/advisories/GHSA-wppq-248v-fww4),
> [GHSA-5q32-27v9-r528](https://github.com/BAder82t/Encompute/security/advisories/GHSA-5q32-27v9-r528) and
> [GHSA-pm69-hqfr-38f2](https://github.com/BAder82t/Encompute/security/advisories/GHSA-pm69-hqfr-38f2)).
> It contains the fix that v0.3.5 made for advisory
> [GHSA-j974-rrjp-mqwq](https://github.com/BAder82t/Encompute/security/advisories/GHSA-j974-rrjp-mqwq)
> (the privacy-budget check of `aggregate join`). Do not run `main` with real
> data.

Related: [support matrix](docs/support-matrix.md),
[threat model](docs/threat-model.md),
[cryptography](docs/cryptography.md), [performance](docs/performance.md).

## What matters most

- The evaluator is trusted to be honest-but-curious and sees the program's
  structure: [Security model](#security-model).
- Never return decrypted CKKS (or exact) results to the evaluator:
  [Security model](#security-model).
- Differential privacy here is central: the coordinator sees the sum before
  noise: [Differential privacy](#differential-privacy).
- The privacy unit is whatever the data owner declares:
  [Differential privacy](#differential-privacy).
- A database and anchor restored together to an older state are not
  detected, and spend rolls back with them:
  [Security advisories and residuals](#security-advisories-and-residuals).
- Exact FHE is slow and its keys are large:
  [Encrypted computation](#encrypted-computation).
- PyTorch fine-tuning runs in plaintext inside the TEE: [Confidential
  AI](#confidential-ai).
- No Encompute service terminates TLS: [Scale and
  deployment](#scale-and-deployment).
- The client's secret key is stored unencrypted: [Security
  model](#security-model).
- `main` is unreleased and is not for real data; governed projects are
  described in [docs/public-sector.md](docs/public-sector.md#known-limitations-unreleased):
  [Public-sector governance](#public-sector-governance-unreleased).

## Security advisories and residuals

From the security advisory
[GHSA-rm8x-939m-3fgp](https://github.com/BAder82t/Encompute/security/advisories/GHSA-rm8x-939m-3fgp)
("What 0.3.3 does not fix"; 0.3.3 to 0.3.6 have the same control-plane security code, and 0.3.8 adds signed audit events). v0.3.8 does not
provide comprehensive protection against every form of database-administrator compromise. These are
that advisory's residuals only; the residuals of the fix for
[GHSA-j974-rrjp-mqwq](https://github.com/BAder82t/Encompute/security/advisories/GHSA-j974-rrjp-mqwq)
(a substitute ledger at least as long as the one shown, and a `--state` restored from an older copy
together with the ledgers, which 0.3.6 and later detect only with the opt-in state anchor) are in the
[0.3.6 release notes](https://github.com/BAder82t/Encompute/blob/v0.3.6/docs/release-notes-0.3.6.md),
and what 0.3.8 leaves open is in the
[0.3.8 release notes](https://github.com/BAder82t/Encompute/blob/v0.3.8/docs/release-notes-0.3.8.md).
The complete list for v0.3.8 is the
[KNOWN_LIMITATIONS.md at the v0.3.8 tag](https://github.com/BAder82t/Encompute/blob/v0.3.8/KNOWN_LIMITATIONS.md):

- **The database and the external anchor restored together to an older
  consistent state are not detected.** Privacy spend rolls back to the
  backup. Compromise of the signing key or of the anchor's custodian is out
  of scope. Keep the anchor outside the backup set, in the customer's
  vault.
- **Authority recreated under a new record id is not detected, and the
  anchor does not authenticate every new authority.** A role, membership or
  approval, or a user or service account recreated with the same subject or
  key, is not detected, because the anchor is keyed by id. The anchor does
  not independently authenticate every newly introduced database authority.
- **A request already past its check can be held for a time the database
  writer controls.** No duration is claimed, and resistance to a writer who
  holds locks to exploit that gap has not been independently established.
  Authorization is revalidated in the transaction that takes effect for the
  API operations listed in the v0.3.3 release notes; this narrows, and does
  not close, the gap between a request's check and its effect.
- **A privacy-ledger genesis that 0.3.0 already anchored is not repaired.**
  `anchor-ledgers` records what the database currently holds and does not
  validate the owner's original budget cap.
- **No supported downgrade to 0.3.0, and unanchored ledgers refuse spends.**
  Ledgers that were never anchored refuse spends until `anchor-ledgers` is
  run (ENC2202; see [docs/deployment.md](docs/deployment.md)).

## Security model

- **No formal proof of the whole system.** The cryptographic building
  blocks (CKKS, BinFHE, BGV, Ed25519, HPKE, secure aggregation, the
  discrete Gaussian) have published analyses. Their composition in
  Encompute has none. The assurance suite on `main` tests 187 security invariants
  (v0.3.8 and 0.3.6 have 167; v0.3.3 to v0.3.5 have 150)
  with positive, negative, adversarial and end-to-end evidence. A passing
  report means those invariants held for the tested cases. It does not
  prove the system secure.
- **Trust reports judge authorization expiry at verification time.** An
  owner's authorization with an expiry verifies only while it has not
  expired, so a report on a job that ran while the authorization was valid
  fails once it has expired. A bundle carries no signed execution time to
  judge it against; evaluating validity at execution time is planned. An
  authorization without a purpose or policy applies to every purpose or
  policy, and authorizations name no project.
- **Earlier review findings, and the 2026 security advisory.** The findings
  of an earlier review of 0.3.0-rc.3 and of their fixes
  (ENC-SF-2026-033 to 094) are listed as history in
  [docs/security-findings.md](docs/security-findings.md); some were only
  partly fixed, and the remainders are listed in this file and in that
  page's "Open" list. The security advisory
  [GHSA-rm8x-939m-3fgp](https://github.com/BAder82t/Encompute/security/advisories/GHSA-rm8x-939m-3fgp)
  came from the maintainers' internal, AI-assisted review. Internal reviews
  and test matrices are not independent external audits. Earlier documents
  describe a review of 0.3.0-rc.3 as independent or external; those
  descriptions are kept as history and have not been re-verified.
- **Receipts are signed claims, not proofs.** An evaluator signs what it
  says it computed. A dishonest evaluator can sign a wrong result, and the
  receipt still verifies. Only verified execution rules this out, and it
  is research only: it needs the `vfhe-research` build, covers only `u8`,
  `u16` and `bool` with `+ - *`, constants and `& | ^ ~` on BGV, and is
  sound but not succinct (the client redoes the whole computation to
  verify it). There is no proof for CKKS or BinFHE programs.
- **The evaluator is trusted to be honest-but-curious.** Malicious
  evaluators (outside verified execution), malicious clients and colluding
  parties are out of scope for FHE execution.
- **CKKS is not IND-CPA-D secure.** Never return decrypted CKKS results to
  the evaluator. Encompute adds no noise flooding. The same rule applies
  to exact programs, whose decryption failure probability is small but not
  zero.
- **"128-bit" is measured against the 2018 HE Standard tables.** The 2024
  Security Guidelines for Implementing Homomorphic Encryption, whose tables
  OpenFHE 1.6.2 adds, estimate lower. BinFHE `STD128`, the parameter set of
  the `openfhe-exact` profile, comes to about 124 bits (127 under the
  earlier model). A CKKS or BGV program whose log2 QP is within 1 to 13 bits
  of the table limit (for example 431 to 438 at ring dimension 2^14) is
  below 128 bits by the newer estimate. `explain()` shows a program's log2
  QP and its limit. Moving to the newer tables changes keys and ciphertexts,
  and is planned for 0.4.
- **The evaluator sees program structure.** Operations, public constants
  and weights, shapes, declared input ranges, timing and ciphertext sizes
  are visible to it by design. Encrypted model weights are not supported.
- **The client's secret key is stored unencrypted.** `secret.key` is
  written with file mode 0600 and no other protection. Protect it with
  disk encryption, or keep the key directory in a key store.
- **No built-in TLS server, and native TLS clients cover two connections.**
  No Encompute service terminates TLS, and the Compose deployment provides
  none. Terminate TLS in front of every service and keep the database on a
  private network; the [reference production
  topology](docs/production-deployment.md) does this by configuration (a
  reverse proxy with mutual TLS on its operations and key-broker listeners,
  and PostgreSQL that accepts only TLS). Natively, the control plane's
  PostgreSQL connection and the key broker's connection to OpenBao or Vault
  take TLS settings (production mode requires `sslmode=verify-full`; the
  named opt-outs are `ENCOMPUTE_ALLOW_UNVERIFIED_DATABASE_TLS` and
  `ENCOMPUTE_ALLOW_PLAINTEXT_DATABASE`). Every other HTTPS client trusts
  only the built-in public web roots and presents no client certificate:
  the CLI and the Python SDK, the control plane's identity provider key
  fetch and its OpenBao/Vault state-anchor client, and the attestation
  provider fetches. The evaluator's client of the control plane speaks
  plain HTTP on the backend network. The OpenBao client-certificate path is
  tested against a stand-in server only, the Postgres TLS client against
  PostgreSQL 16 only, and the work has had no external review (details in
  [docs/production-deployment.md](docs/production-deployment.md)).
- **Client side channels are out of scope,** and so are timing side
  channels of DP noise sampling.

Design notes that used to be listed here (unkeyed envelope checksums, the
BinFHE key ID and security labels, the evaluator linking all of OpenFHE) are
in [docs/cryptography.md](docs/cryptography.md), section 12. Local mode
sharing one process is in the [threat model](docs/threat-model.md).

## Encrypted computation

- **Exact FHE is slow and its keys are large.** Every AND, OR and XOR on
  OpenFHE exact is a bootstrapped gate of 54 to 62 ms on one core (Apple M3
  Max, measured several times). The eligibility rule of example 19 needs
  381 gates: 31.1 s on one worker, 7.8 s on 8. The slowest corpus programs
  take 69.6 s on one worker and 27.6 s on 8. An 8-bit addition costs 34
  gates, a 32-bit multiplication 2,824 gates. A client's BinFHE evaluation
  keys (bootstrapping and key switching) are about 525 MiB, generated in
  about 4.5 to 7 s and uploaded once per evaluator. Ciphertexts are 4.4 KiB
  per bit (141 KiB for a `u32`). Source: [docs/benchmarks.md](docs/benchmarks.md).
- **Exact programs support a fixed operation subset, one scheme per
  program.** Integers `u8`–`u64` and `i8`–`i64`, and `bool`: `+ - *`,
  comparisons, `& | ^ ~`, shifts, `//` and `%` by public constants,
  `select`, `minimum`, `maximum`, `lookup` with tables up to 256 entries,
  and `cast`. No division by a secret, no secret indexing or loops, no
  floating point. Exact values at the API are integers within ±2^53.
  Anything else is refused at compile time. BGV is used only when all
  operations are `u8`, `u16` or `bool` additions, subtractions,
  multiplications, constants and Boolean logic; one operation outside the
  subset keeps the whole program on BinFHE. Approximate (CKKS) and exact
  values cannot be mixed in one program, and BGV and BinFHE are never mixed
  within one program. Split the computation.
- **CKKS results are approximate** within the declared precision, and only
  for inputs within the declared ranges. The client checks ranges before
  encrypting; the evaluator cannot check them.

TFHE-rs is research only and refused by production builds (ENC1501); see
the [support matrix](docs/support-matrix.md). Functional bootstrapping is
not used (measured slower; [cryptography](docs/cryptography.md), section 12).

## Scale and deployment

- **The newest audit events are anchored with the next checkpoint, not at
  once.** The audit chain's head is anchored with every checkpoint of the
  governance log: before the call returns for each security deny event
  (a revocation, a disabled account, an ended job), and otherwise by the
  background pass, every two seconds. An ordinary audit event (one that
  grants or merely records, or a refused request) is covered only by the
  unkeyed hash chain until then, and a crash or a database truncation of
  exactly that tail inside the window is not detected. The audit chain has
  no mirror: a truncated chain is detected, not restored.
- **IDs can reveal existence through conflicts.** Other tenants' resources
  are "not found", but registering an ID that is already taken fails with
  a conflict. Project invitations answer the same whether the organization
  exists, but `create_user` still answers 409 for an identity that is
  already registered.
- **A job's sources are declarations, not data.** The control plane never
  sees inputs, so it cannot tell which data a client actually encrypts. It
  derives a job's sources from what its program declares: the purpose, and
  the registered assets its secret inputs are bound to by asset ID. The
  request's `source_assets` must list exactly those assets (none for a
  program that binds none); lineage, revocation, the audit trail and the
  trust report follow the derived set. The program's own `asset`
  declarations (owners, readers, purposes) are the submitter's text and
  are not compared with the registry; only the IDs are. Checking that a
  registered asset ID names a real asset also tells a submitter who
  already knows an ID that it exists.
- **The governance log grows without bound.** The state anchor is constant
  in size, but every security-negative transition and every privacy spend
  is an event of the governance log (about 300 bytes), kept in the
  database and never pruned there. The database grows with it, and so does
  the start check, which recomputes the whole log (4.3 seconds for 120,100
  events on a loaded machine; 10 million spends are about 3 GB). Only the
  mirror in the anchor store can be compacted, by an operator
  (`compact-governance-mirror`); a compaction is an anchor version bump, so
  there is no downgrade after the first one. Pruning the database's log is
  not built. Costs, recovery times and what was tested are in
  [docs/deployment.md](docs/deployment.md).
- **Privacy scopes and populations bound what the platform records, not
  what a coordinator releases.** The release is made off the platform by a
  SecAgg coordinator. The control plane reserves the job's cost before the
  job runs and refuses one that no scope or population can pay for, but a
  coordinator that releases more and never reports it is not caught: the
  control plane cannot see a release, so it is stopped only by what the
  parties check themselves (a coordinator's attestation bound to the plan,
  and the privacy receipts naming the scope and population ledgers). The
  noise is central: the coordinator sees the sum before noise. The control
  plane charges a reservation from its declared sensitivity and noise
  variance (never from a declared epsilon), and refuses one whose
  sensitivity is below what its own noise implies, whose mechanism is
  inconsistent, or that is not drawn with the production generator; but the
  noise multiplier, clip norm and sampling rate of a release it did not
  plan stay the coordinator's declaration (a reservation that over-declares
  the multiplier lowers its own floor, bounded below by the minimum cost).
  A governed job's release is different: the control plane computes it from
  the job's program, reserves it itself when the job starts, and refuses a
  coordinator's report that differs. A scope's `max_sources_per_unit` is
  the owners' claim: a person in more sources than declared is charged too
  little, and across populations the same person is charged in each, so
  budgets of different agencies still do not compose against one another.
- **A reserved release is never refunded.** A governed job reserves its
  differential-privacy release when it starts, before any noise exists. A
  job that then fails, is cancelled or is revoked keeps its charge (the
  release may have happened, and the control plane cannot tell); budget is
  only ever spent.
- **A population's cap is allocated once.** It is never raised, lowered or
  closed, and there is no way to withdraw a proposed scope (a mistaken
  proposal stays proposed; propose another with the right cap). Raising a
  cap needs a new series.
- **Recovery cannot rebuild a population or scope whose rows the database
  lost, nor a lost placement version.** A missing ledger is refused at
  start and a frozen one stays frozen; but `recover` re-creates a frozen
  placeholder only for an asset's ledger, so a lost population or scope
  needs its rows restored from a backup that holds them (the governance
  log's checkpoint still refuses every older state). The log holds a
  placement version's number and digest, not its constraints, so recovery
  records the loss in the project's log and the project is held to the
  version the database has until a member's security admin tightens it
  again; the owners' own constraints in their signed authorizations are
  unaffected.
- **A key broker without a generation mark can be rolled back to an older
  authenticated copy.** The state file is authenticated under a key derived
  from the KEK, so an edited file does not open. A governed production
  broker must also keep a generation mark in the organization's KMS
  (`--generation-mark openbao`); it then refuses an older copy, or a forked
  one, and grants nothing while the mark is unreachable. A standard broker
  may run without a mark: there an older copy that was genuinely
  authenticated still opens, and restoring it brings revoked keys back, so
  rollback is guarded by procedure only. The first start under a mark
  trusts the state file it finds, unless the operator passes the expected
  generation and MAC (`--expect-generation`, `--expect-state-mac`).
  Revocation does not crypto-shred: an old state file plus the unchanged
  KEK still yields the revoked keys. Keep broker backups access-controlled.
- **The evaluator keeps programs and spent upload grants in memory, on one
  node.** Uploaded programs stay in memory until the evaluator restarts (no
  eviction). An upload grant admits one upload; the evaluator keeps the
  spent ones until they expire and, after a restart, refuses every grant
  issued before it started (the grants not yet used are asked for again).
  That holds if the control plane's clock is not ahead of the evaluator's
  by more than the time between a grant's use and the restart. Several
  evaluator replicas behind one address would each keep their own memory:
  one grant could be spent once on each.
- **Secrets have environment-variable fallbacks.** `*_FILE` is preferred,
  but production mode also accepts the plain variable (for example
  `ENCOMPUTE_DATABASE_URL`, `BAO_TOKEN`).
- **Evaluator machine profiles are self-reported, and the scheduler's gate
  estimate is a constant.** The profiles steer scheduling estimates only,
  never a security decision. The estimate uses 55 ms per gate for every
  evaluator, whatever its hardware.

Supported platforms, Python versions, the macOS OpenMP note and the
benchmark machine are in the [support matrix](docs/support-matrix.md) and
[performance](docs/performance.md). The development-mode Compose OpenBao
and the `/metrics` token are in [docs/deployment.md](docs/deployment.md).

## Attestation and TEEs

- **Only Google Confidential Space** (Intel TDX) is implemented, and the
  live GCP run has not been done yet: it is rehearsed locally and in CI
  with a simulated launcher and a test JWKS. No AWS Nitro, Azure, AMD
  SEV-SNP or GPU TEE provider exists.
- **Attestation trusts the TEE vendor** and its attestation service (for
  Confidential Space: Google's verifier and launcher), and the reviewed
  image: the image digest is the measurement. The mock attestation provider
  protects nothing; production policies and brokers refuse its evidence.
- **Several key brokers per training job need a per-asset binding.** A
  training spec without `asset_brokers` names exactly one key broker: a
  workload would trust every broker the spec names for every asset, so
  with several, one broker could grant a key of its own choosing for an
  asset another owner's broker holds. With `asset_brokers`, each key is
  bound to one broker, and a workload accepts that key's grant only from
  that broker, under its pinned grant-signing key; the spec also says whose
  each broker is (`broker_organizations`). Two limits remain. Who runs a
  broker is the spec's word, which each participant checks before approving
  the spec (in a sovereign project the control plane also checks each
  source's owner broker when it plans). And the local `finetune` run holds
  every key at the model owner's broker, so there its binding names that
  one broker.

## Differential privacy

- **Central DP.** The SecAgg coordinator sees the aggregate before noise
  and is trusted to add the noise, as far as its attestation (bound to the
  privacy policy) goes. A coordinator that is not attested is trusted
  outright. The same holds for governed aggregates: each institution's
  budget is accounted in its own scope and population, but the noise is
  not added by anyone the institutions do not trust with the sum.
- **The privacy unit is what the data owner declares.** Patient-level
  guarantees hold only if `unit_ids` really identify patients, and every
  record of a patient carries the same ID. Encompute checks consistency,
  not truth.
- **Units are counted per party.** A person held by several parties is
  protected at group level: the unit is one patient (or record, user,
  device) inside one party, so a patient whose records k hospitals hold
  can move the aggregate up to k times the per-unit sensitivity (about k²ρ
  under zCDP). Encompute cannot link units across parties: set budgets
  with this in mind, or de-duplicate patients across parties before
  training. A patient-level budget without DP-SGD pays for an
  organization's sensitivity: aggregated without Poisson sampling, nothing
  clips one patient inside a party's contribution, so each is charged
  `2 × clip_norm`. The named levels compensate with twice their listed
  noise for such units (`strong`: noise 12, not 6), which keeps the
  budget's release count but also doubles the noise on the aggregate.
  Per-unit clipping (DP-SGD) needs half that noise.
- **Budgets cover releases through Encompute only.** Anything an owner
  releases about the same data elsewhere is not in the ledger.
- **Organization-level DP protects organizations, not individuals.** A
  hospital's whole update is the unit. Use patient-level DP-SGD
  (`privacy="strong-patient"`) to protect individual patients.
- **DP bounds what the released aggregate reveals** within (ε, δ). It
  does not hide the model architecture, the number of rounds or the
  training configuration, which are shared as metadata.
- **Secure aggregation does not guarantee a correct aggregate.** A
  malicious coordinator can abort a round or report a wrong aggregate. It
  cannot learn an honest party's input while it colludes with no more
  parties than the declared bound. Parties sign their messages; the
  coordinator's broadcasts are not signed.

Notes on privacy receipts, production randomness (ENC2204) and the public
owner-approved unit count are in [docs/cryptography.md](docs/cryptography.md),
section 12.

## Advisory GHSA-j974 residuals (aggregate join)

What remains after GHSA-j974 (every version with `aggregate join`):

- **A substitute ledger at least as long as the one shown is recorded, not
  detected.** The party checks that the receipt's checkpoint advances past
  the ledger shown, not that the new entries chain from it: the protocol
  does not send them. A coordinator (or its host) that swaps in another
  ledger of the asset at least as long gets its receipt recorded, and later
  rounds must extend that ledger. The owner's budget still counts every
  round it sent input to, but the coordinator's ledger and the receipts'
  cumulative epsilon then understate the spend: only the owner's `--state`
  holds the full count. Keep `--state` and the coordinator's receipts; a
  party that discards its `--state` loses the count.
- **A `--state` restored from an older copy can spend budget again.** This
  is not fixed on this line. While the coordinator keeps its ledger, a restored
  `--state` is safe: the coordinator refuses the round (ENC2201). If the
  ledgers are restored to the same point as the states (one backup of a
  whole single-host environment, or a coordinator rolling back to match an
  owner it knows restored, with enough colluding parties to meet the
  minimum), nothing detects it and spent budget is spent again; a test saw
  one party's input go into three releases on a budget of two. Keep
  `--state` out of restorable backups, or never restore it to an older
  copy. Closing this needs an anchor for `--state` outside its own failure
  domain: design work, not a patch.
- **Joins that share one `--state` run one at a time.** A join holds
  `STATE.lock` for its whole round; a second join waits at most
  `--lock-timeout` seconds (default 600), then fails without sending
  anything. A round that fails after the party's input was sent still costs
  budget (fail-closed), so a coordinator or a network that fails every
  round after the inputs can exhaust a budget without releasing anything.
  Pending charges are never dropped, and a refused receipt leaves its asset
  unresolved until the owner edits `--state` by hand (ENC2202; there is no
  command for this yet). The lock holds on one host, under one path, on a
  local disk. How to operate it, including the do-nots:
  [secure-aggregation.md](docs/guide/secure-aggregation.md).

## Confidential AI

- **PyTorch runs in plaintext inside the TEE.** Fine-tuning is protected
  by attestation, secure aggregation and DP, not by FHE. The TEE protects
  data in use.
- **Training support is narrow.** Hugging Face: only sequence
  classification, and only BERT and DistilBERT are tested end to end.
  RoBERTa is accepted but not tested end to end. Everything else is refused
  (ENC2504): decoder-only language models (GPT, Llama, Mistral and
  similar), text generation, token classification, question answering,
  vision and multimodal models, remote code (`trust_remote_code`,
  `auto_map`) and pickled weights. A model package binds the major.minor
  versions of Transformers, PEFT and PyTorch it was imported with; other
  versions are refused, so re-import the model to move. Only small models
  have been measured, on CPU: GPU training, quantization and multi-GPU
  training are not tested or supported. LoRA only: full fine-tuning and
  other adapter methods are not supported.
- **Local revocation checks are run by the beneficiary.** In local
  `finetune` runs the revocation checks for resume, inference and export
  read the model owner's trust bundle plus any owner-supplied bundles
  (`revocations=`); the model owner benefits from forgetting a revocation,
  so enforcement relies on owners revoking at their key brokers or control
  plane. In these checks a revocation of a parent asset that the trust
  report does not honour (signed by a non-owner, with an invalid
  signature, or revoking a single authorization) also refuses, so anyone
  whose bundle is passed in can stop the run until it is resolved; the
  trust report itself still honours only the owner's revocation.
- **Private training of Hugging Face models uses the slower reference
  gradient path on Transformers 5.** DP-SGD computes per-example gradients
  with `torch.func.vmap` when a model supports it and otherwise one
  autograd call per record (the reference path, which gives the same
  gradients). Transformers 5 builds the attention mask with data-dependent
  control flow, which `vmap` rejects, for both the `eager` and `sdpa`
  attention implementations, so BERT and DistilBERT packages take the
  reference path. Results and privacy accounting are unchanged (clipping
  bounds every unit on either path); training is slower, and the worker
  reports the path it used. Moving the training image to PyTorch 2.15.0,
  Transformers 5.27.1 and PEFT 0.22.0 removed the open advisories on those
  packages and their exceptions in `security/exceptions.toml`.

The plan validator's partial independence is in
[docs/assurance.md](docs/assurance.md), "Known gaps".

## Public-sector governance (unreleased)

Governance is unreleased development on `main` (not part of 0.3 or
v0.3.8). Its limits are in
[docs/public-sector.md](docs/public-sector.md#known-limitations-unreleased).
The ones that matter most are kept in this file, above:

- Privacy scopes and populations bound what the platform records, not what
  a coordinator releases ([Scale and deployment](#scale-and-deployment)).
- The governance log grows without bound
  ([Scale and deployment](#scale-and-deployment)).
- An anchor restored from the same backup forgets later spend
  ([Security advisories and residuals](#security-advisories-and-residuals)).

## Compatibility and upgrades

- **Every format reader accepts exactly one version.** A compiler change
  can require recompiling `.encompute` artifacts, and clients and
  evaluators must run the same Encompute minor release. `encompute migrate`
  exists: it identifies an artifact's kind and version and upgrades only
  two cases today, a compiled model of format 2, 3 or 4 (rebuilt from
  `program.eir` into a new copy at format 5, only when the stored program,
  plan, parameters and backend are exactly what this build compiles) and an
  aggregation party state file of version 0. Execution receipts of version
  1 and 2 are kept as they are, since a rewrite would break the evaluator's
  signature. It never touches key material, never re-signs, and never
  modifies its input. Specs, checkpoints, sealed assets, bundles, ledgers
  and broker state are identified but not upgraded. See
  [docs/compatibility.md](docs/compatibility.md).
- **Database migrations are forward only.** To downgrade, restore a backup
  taken before the upgrade. There is no supported downgrade to 0.3.0.

Legacy service accounts with `security_admin` (accepted in 0.3.x, refused
by 0.4.0) are covered in [docs/deployment.md](docs/deployment.md),
"Upgrading from 0.3.0-rc.3 or earlier". Python 3.11 or later is required;
CI tests 3.11 and 3.12 ([support matrix](docs/support-matrix.md)).

## Not built yet

| Gap | What exists today |
|---|---|
| Multi-machine execution of one job | One job runs on one machine. Worker processes (`--workers N`) and parallel gates use the cores of that machine only. The control plane can schedule jobs across several evaluators. |
| High availability | The Docker Compose deployment and the reference production topology run one control plane, one evaluator, one key broker and one database; the validation (`deploy/production/validate.sh`) checks configuration, not security properties. Migrations lock across control-plane replicas, but replicated control planes are not documented or tested. Replicas sharing one state anchor are not supported: a lost compare-and-set reloads and retries (three attempts, each recomputed from the stored anchor, counted in `encompute_anchor_cas_retry_total`), and under heavy contention (eight simultaneous starts on two control planes) an update can still lose all three: the call returns ENC2202 (`encompute_anchor_cas_retry_exhausted_total`), the decision stays committed, the cap is unchanged, and the evaluator's retry of the start (or the next checkpoint) anchors it. |
| FHE key rotation, threshold or multi-key decryption | One client holds each secret key and one holder decrypts a result. OpenFHE's threshold support is not used, and it is unverified for the BinFHE scheme that exact programs run on. A stronger profile (an attested decryptor, or threshold keys) is research. |
| CKKS bootstrapping | A CKKS program's multiplicative depth is bounded by the largest 128-bit parameter set (N = 2^16); deeper programs are refused (ENC1201). |
| Identity providers bound per organization | Any configured issuer's identity can be registered by any organization's admin, so an identity another organization will onboard can be registered first. |
| An outbox for the CLI's SecAgg coordinator | It reports to the control plane directly: if the control plane is unreachable, its privacy events are not retried later. |
| KMS adapters beyond OpenBao and Vault Transit | OpenBao 2.1.0 is tested in CI; Vault uses the same API but is not tested against Vault itself. No AWS, GCP or Azure KMS adapter. The state anchor's vault client does not take `BAO_CACERT` yet. |
| Kubernetes, Helm, message-broker adapter | HTTP delivery with an outbox is the only message transport. The reference topology has no volume encryption. |
