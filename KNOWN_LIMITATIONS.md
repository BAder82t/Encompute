# Known limitations

What Encompute 0.3 does not do, does slowly, or does only under
assumptions. Read this before you put real data through it. These are
documented limitations, not vulnerabilities: see [SECURITY.md](SECURITY.md)
for what to report.

Related: [support matrix](docs/support-matrix.md),
[threat model](docs/threat-model.md),
[cryptography](docs/cryptography.md), [performance](docs/performance.md).

## Security model

- **No formal proof of the whole system.** The cryptographic building
  blocks (CKKS, BinFHE, BGV, Ed25519, HPKE, secure aggregation, the
  discrete Gaussian) have published analyses. Their composition in
  Encompute has none. The assurance suite tests 150 security invariants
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
- **No independent audit.** Advisory GHSA-rm8x-939m-3fgp came from the
  maintainers' internal review, which was AI-assisted and is not an
  independent audit. A security review of 0.3.0-rc.3 has reported; earlier
  documents describe it as independent or external, and that description is
  kept as history and has not been re-verified. Its
  55 findings, 7 more from a later review of their fixes
  (ENC-SF-2026-033 to 094), and the fixes are listed in
  [docs/security-findings.md](docs/security-findings.md). Some are only
  partly fixed; the remainders are listed below and in that page's
  "Open" list.
- **Receipts are signed claims, not proofs.** An evaluator signs what it
  says it computed. A dishonest evaluator can sign a wrong result, and the
  receipt still verifies. Only verified execution rules this out, and it
  is research only.
- **Verified execution is research only.** It needs the `vfhe-research`
  build, covers only `u8`, `u16` and `bool` with `+ - *`, constants and
  `& | ^ ~` on BGV, and is sound but not succinct: the client redoes the
  whole computation to verify it. There is no proof for CKKS or BinFHE
  programs.
- **The evaluator is trusted to be honest-but-curious.** Malicious
  evaluators (outside verified execution), malicious clients and colluding
  parties are out of scope for FHE execution.
- **CKKS is not IND-CPA-D secure.** Never return decrypted CKKS results to
  the evaluator. Encompute adds no noise flooding. The same rule applies
  to exact programs, whose decryption failure probability is small but not
  zero.
- **The evaluator sees program structure.** Operations, public constants
  and weights, shapes, declared input ranges, timing and ciphertext sizes
  are visible to it by design. Encrypted model weights are not supported.
- **Envelope checksums are unkeyed SHA-256.** They detect corruption, not
  tampering: an attacker can recompute them. Integrity against an attacker
  comes from the receipts and from the program, parameter and key
  bindings, not from the checksum.
- **The BinFHE key ID is a random 16-byte label,** chosen at key
  generation. It is not a commitment to the keys: it tells keys apart, it
  does not prove which keys were used.
- **The BinFHE security labels are declared, not measured.** "128-bit" and
  "2^-135 per gate" for `BINFHE_STD128_GINX_BITS_V1` are the values
  OpenFHE states for its STD128 parameter set. Encompute did not measure
  them independently. CKKS parameters are checked against the HE Standard
  128-bit table; BinFHE parameters are taken from OpenFHE.
- **The evaluator binary links all of OpenFHE.** It statically links
  OpenFHE, including OpenFHE's own key-generation and decryption routines.
  It contains no Encompute key-generation, encryption or decryption code,
  and it never receives a secret key, so it cannot decrypt.
- **The client's secret key is stored unencrypted.** `secret.key` is
  written with file mode 0600 and no other protection. Protect it with
  disk encryption, or keep the key directory in a key store.
- **Local mode shares one process.** Without `--remote`, client and
  evaluator run in one process: anyone who compromises it sees both.
- **The evaluator speaks plain HTTP.** Put a TLS proxy in front of it.
- **No FHE key rotation and no threshold decryption.** One client holds
  each secret key.
- **Client side channels are out of scope,** and so are timing side
  channels of DP noise sampling.

## Encrypted computation

- **Exact FHE is slow.** Every AND, OR and XOR on OpenFHE exact is a
  bootstrapped gate of 54 to 62 ms on one core (Apple M3 Max, measured
  several times). The eligibility rule of example 19 needs 381 gates:
  31.1 s on one worker, 7.8 s on 8. The slowest corpus programs take
  69.6 s on one worker and 27.6 s on 8. An 8-bit addition costs 34 gates,
  a 32-bit multiplication 2,824 gates. Source:
  [docs/benchmarks.md](docs/benchmarks.md).
- **Exact evaluation keys are large.** About 525 MiB of BinFHE evaluation
  keys per client (bootstrapping and key switching), generated in about
  4.5 to 7 s and uploaded once per evaluator. Ciphertexts are 4.4 KiB per
  bit (141 KiB for a `u32`).
- **Exact programs support a fixed operation subset.** Integers `u8`–`u64`
  and `i8`–`i64`, and `bool`: `+ - *`, comparisons, `& | ^ ~`, shifts,
  `//` and `%` by public constants, `select`, `minimum`, `maximum`,
  `lookup` with tables up to 256 entries, and `cast`. No division by a
  secret, no secret indexing or loops, no floating point. Exact values at
  the API are integers within ±2^53. Anything else is refused at compile
  time.
- **BGV is used only for a narrow subset.** Programs whose operations are
  all `u8`, `u16` or `bool` additions, subtractions, multiplications,
  constants and Boolean logic may run on BGV. One operation outside the
  subset keeps the whole program on BinFHE.
- **One scheme per program.** Approximate (CKKS) and exact values cannot
  be mixed in one program, and BGV and BinFHE are never mixed within one
  program. Split the computation.
- **CKKS bootstrapping is not implemented.** A CKKS program's
  multiplicative depth is bounded by the largest 128-bit parameter set
  (N = 2^16); deeper programs are refused (ENC1201).
- **CKKS results are approximate** within the declared precision, and only
  for inputs within the declared ranges. The client checks ranges before
  encrypting; the evaluator cannot check them.
- **Functional bootstrapping is not used.** It was measured and was slower
  than Boolean gates on OpenFHE 1.5.1.
- **TFHE-rs is research only.** It is behind the off-by-default
  `research-tfhe-rs` feature, for research and differential testing. Zama
  requires a patent license for commercial use of TFHE-rs. Production
  builds refuse it (ENC1501 BACKEND UNAVAILABLE), and
  `scripts/audit-commercial-build.sh` checks that none of it is linked.

## Scale and deployment

- **Evaluators are single-node.** One job runs on one machine. Worker
  processes (`--workers N`) and parallel gates use the cores of that
  machine only. The control plane can schedule jobs across several
  evaluators, but there is no multi-machine execution of one job.
- **No high availability.** The Docker Compose deployment runs one
  control plane, one evaluator and one key broker. Migrations lock across
  control-plane replicas, but replicated control planes are not
  documented or tested.
- **The Compose OpenBao runs in development mode, in memory.** It stands
  in for a customer KMS in trials: its root keys disappear when it
  restarts, and its root token comes from `init.sh`. Point the key broker
  at your own OpenBao or Vault (over HTTPS) for real keys.
- **No built-in TLS.** No Encompute service terminates TLS, and the Compose
  deployment provides none. The control plane connects to PostgreSQL
  without TLS. Terminate TLS in front of every service and keep the
  database on a private network.
- **The newest audit events are only hash-chained.** Events after the last
  signed checkpoint (every 100 events by default) are covered by an
  unkeyed hash chain until the next checkpoint.
- **IDs can reveal existence through conflicts.** Other tenants' resources
  are "not found", but registering an ID that is already taken fails with
  a conflict. Project invitations answer the same whether the organization
  exists, but `create_user` still answers 409 for an identity that is
  already registered.
- **Identity providers are not bound per organization.** Any configured
  issuer's identity can be registered by any organization's admin, so an
  identity another organization will onboard can be registered first.
- **`/metrics` is closed in production.** It needs
  `Authorization: Bearer <metrics token>` (`ENCOMPUTE_METRICS_TOKEN_FILE`),
  unless `ENCOMPUTE_METRICS_PUBLIC=true`. Scrapers set up for rc.3 need
  the token.
- **One control-plane process per state anchor.** A lost compare-and-set
  reloads and retries, but replicas sharing one anchor are not supported.
  The whole anchor is rewritten on each update.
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
- **The anchor's sets of ended jobs, withdrawn approvals, removed
  project memberships and removed roles grow without bound.** Every
  spend, cancellation, withdrawal and removal rewrites and re-signs the
  whole anchor. OpenBao's KV store refuses entries above its raft
  `max_entry_size` (1 MiB by default), which is roughly 25,000 to 30,000
  ended jobs; past it anchor writes fail, and the control plane fails
  closed: privacy spends, cancellations and revocation acknowledgements
  stop. Watch the `encompute_anchor_bytes` gauge (the control plane also
  logs `anchor_size_warning` above 512 KiB) and raise `max_entry_size` before it is
  reached. The anchoring cost also grows with the deployment's age: each
  privacy spend re-loads and re-verifies the whole ledger to anchor it
  (besides verifying it inside the spend), and every revocation, disable,
  cancellation, withdrawal or removal rescans all the anchored-state
  tables. Both fail closed. A hash-chained governance event log will
  replace these sets, and these costs, before general availability.
- **Privacy spending before 0.3.3 was not bound to the anchor.** In 0.3.0
  and the 0.3 release candidates, a database writer (the model of threat
  model section 4.6, in a deployment whose anchor it cannot write) who
  erased a spend between its commit and its anchoring left the spend
  acknowledged and forgotten, and one who rewrote a new ledger's genesis in
  that window had the rewrite anchored. These versions claimed that
  committed spending is never forgotten; it was not. 0.3.3 acknowledges a
  spend or a creation only when the anchor holds exactly what it committed
  (ENC-SF-2026-326, ENC-SF-2026-329). Upgrade; there is no migration. A
  ledger changed after the anchor holds its entry is refused at the next
  spend and at start (a denial of service, not forgotten spending). A client
  may see ENC2202 for a spend whose entry was erased; retrying is correct.
  The first supported release containing these fixes is 0.3.3. 0.3.1 and
  0.3.2 were failed release attempts (no signed artifacts, no GitHub
  release) and must not be used.
- **An anchor restored from the same backup forgets later spend.** When
  the database and the anchor are restored together, privacy spend rolls
  back to the backup. Keep the anchor outside the backup set, in the
  customer's vault.
- **The evaluator program table has no eviction.** Uploaded programs stay
  in memory until the evaluator restarts.
- **Trust Graph queries are quadratic** in the number of records.
- **The control plane bounds privacy reservations, but does not recompute
  them.** A reservation whose declared sensitivity is below what its own
  noise implies is refused, but its noise multiplier and sampling rate are
  the coordinator's declaration.
- **Key broker state can be rolled back to an older authenticated copy.**
  The state file is authenticated under a key derived from the KEK, so an
  edited file does not open. An older copy that was genuinely
  authenticated still opens, and restoring it brings revoked keys back.
  Revocation does not crypto-shred: an old state file plus the unchanged
  KEK still yields the revoked keys. Keep broker backups access-controlled.
- **Evaluator upload grants are reusable** until they expire, and are not
  bound to a client.
- **A co-tenant can block a victim's evaluation-key upload.** A client that
  knows another client's key tag (it is in every ciphertext) can upload
  keys under it first; the victim's upload is then refused until that
  entry is evicted. The victim never gets a wrong result.
- **Secrets have environment-variable fallbacks.** `*_FILE` is preferred,
  but production mode also accepts the plain variable (for example
  `ENCOMPUTE_DATABASE_URL`, `BAO_TOKEN`).
- **The CLI's SecAgg coordinator reports to the control plane directly,**
  without an outbox: if the control plane is unreachable, its privacy
  events are not retried later.
- **Only OpenBao and Vault Transit** are supported root-key providers.
  OpenBao 2.1.0 is tested in CI; Vault uses the same API but is not tested
  against Vault itself. There is no AWS, GCP or Azure KMS adapter.
- **No Kubernetes, Helm or message-broker adapter yet.** HTTP delivery
  with an outbox is the only message transport.
- **Evaluator machine profiles are self-reported.** They steer scheduling
  estimates only, never a security decision.
- **The scheduler's gate estimate is a constant.** It uses 55 ms per gate
  for every evaluator, whatever its hardware.
- **Platforms.** Supported: Linux x86_64 and macOS arm64. Linux arm64 is
  experimental. macOS x86_64 and Windows are not supported.
- **macOS loads two OpenMP runtimes** when OpenFHE and torch run in one
  process.
- **The Linux wheel may bundle libgomp**, which THIRD_PARTY_NOTICES does
  not list. (Not yet checked against a built Linux wheel.)
- **Benchmarks come from one machine type** (Apple M3 Max). Linux servers
  and real TEEs have not been benchmarked.

## Attestation and TEEs

- **Only Google Confidential Space** (Intel TDX) is implemented, and the
  live GCP run has not been done yet: it is rehearsed locally and in CI
  with a simulated launcher and a test JWKS. No AWS Nitro, Azure, AMD
  SEV-SNP or GPU TEE provider exists.
- **The mock attestation provider protects nothing.** It signs whatever it
  is told. Production policies and brokers refuse its evidence.
- **Attestation trusts the TEE vendor** and its attestation service (for
  Confidential Space: Google's verifier and launcher), and the reviewed
  image: the image digest is the measurement.
- **One key broker per confidential training job.** A training spec names
  exactly one key broker. A workload trusts every broker its spec names for
  every asset, so with several, one broker could grant a key of its own
  choosing for an asset another owner's broker holds (a participant's
  contribution key among them). Jobs whose owners each run their own broker
  need a per-asset broker binding first; until then every asset of a job is
  protected by the one broker the spec names.

## Differential privacy

- **Central DP.** The SecAgg coordinator sees the aggregate before noise
  and is trusted to add the noise, as far as its attestation (bound to the
  privacy policy) goes. A coordinator that is not attested is trusted
  outright.
- **The privacy unit is what the data owner declares.** Patient-level
  guarantees hold only if `unit_ids` really identify patients, and every
  record of a patient carries the same ID. Encompute checks consistency,
  not truth.
- **A patient-level budget without DP-SGD pays for an organization's
  sensitivity.** Aggregated without Poisson sampling, nothing clips one
  patient (record, user, device) inside a party's contribution, so each is
  charged `2 × clip_norm`. The named levels compensate with twice their
  listed noise for such units (`strong`: noise 12, not 6), which keeps the
  budget's release count but also doubles the noise on the aggregate.
  Per-unit clipping (DP-SGD) needs half that noise.
- **Budgets cover releases through Encompute only.** Anything an owner
  releases about the same data elsewhere is not in the ledger.
- **A budget belongs to an asset ID under one privacy policy, not to the
  records behind it.** A program that declares the same records under
  another asset ID, or under another privacy policy once every owner has
  started a new `--state`, opens a new budget. The losses add up (ε and δ
  sum), and Encompute does not track the total. Keep each party's
  `--state`: it holds every asset ID it has contributed to one ledger, and
  so to one policy. With a control plane (`--control-asset`), spends are
  also drawn from the registered asset's single budget, whatever the
  program's noise.
- **Joins that share one `--state` run one at a time.** A join holds the
  state's lock (`STATE.lock`, next to the state file) for its whole round,
  so that it records the ledger's new checkpoint before another join checks
  against it (advisory GHSA-j974-rrjp-mqwq): a second join waits, at most
  `--lock-timeout` seconds (default 600), then fails without sending
  anything. The lock covers every aggregation spec, so a slow coordinator
  can make a party miss another coordinator's rounds for that long. Two
  rounds a coordinator serves at the same time on one ledger do not both
  run for such a party: the round whose ledger was shown before the party's
  other round released is refused (ENC2202, "the ledger has N entries but
  N+2 were already seen: it was rolled back or reset"). Run such rounds one
  after the other. A forked ledger is refused, not kept as evidence: keep
  the coordinator's receipts.
- **The state lock holds on one host, under one path, on a local disk.**
  Keep `--state` on a local filesystem: on a network filesystem `flock` may
  lock only on the local host, so two hosts sharing one `--state` can both
  run. Always pass the same path: a symlink or hard link to the state gets
  its own `STATE.lock` next to it and does not exclude a join that uses the
  other path. Never delete or replace `STATE.lock` while a join runs (for
  example as a "stale lock" cleanup): the next join would take a new lock
  and run at the same time.
- **A round whose input a join has sent costs budget even if it fails.**
  Just before its masked input leaves (the first message that depends on
  the values), the join writes the round's charge to `--state` (`pending`),
  under the state's lock. A round that fails before that (at the key
  advertisement or the key shares) costs nothing. A round that fails after
  it, is killed, or whose receipt is withheld, invalid or refused stays
  counted against the asset's budget: the owner cannot tell a round that
  never released from a release charged to a ledger it is not shown. An
  honest failure therefore spends budget (fail-closed), and a coordinator,
  or an unreliable network, that fails every round after the inputs are
  sent can exhaust a budget without releasing anything. A party that is
  dropped after it sent its input stays among the round's contributors:
  its ledger is charged and the round counts once. The charge is an
  over-count only if the round fails, or is released without that input.
- **Pending charges are never dropped.** A recorded receipt does not remove
  one: the charge stops counting separately only while the ledger shown to
  a join holds that round's own reservation with the same charge, so a
  substitute ledger cannot erase it. `--state` therefore grows by one
  `pending` entry per round joined past the input (a few hundred bytes),
  and each join scans them against the ledger shown. An owner reviews them
  in the `--state` JSON (for example `jq .pending STATE`): each names the
  round, the asset, the ledger event and the charge (sensitivity, noise
  variance, sampling rate). A charge whose event the asset's ledger does
  not hold is a round the ledger does not record: ask the coordinator's
  operator why. There is no command to drop a charge, and deleting one by
  hand undoes this protection.
- **A refused receipt leaves its asset unresolved until the owner acts.** A
  receipt whose checkpoint does not advance (the coordinator charged
  another ledger than the one it showed) or that another process wrote over
  is refused, and its assets are marked unresolved in `--state`. Every
  later round in which any participant's asset is unresolved in this
  `--state` is refused before contributing, not only a round charging the
  owner's own asset, so one refused receipt also stops the owner's rounds
  of other aggregation specs naming that asset, until the owner checks the
  ledger and resolves it by editing `--state` (ENC2202 in docs/errors.md);
  there is no command for this yet. An invalid or withheld receipt leaves
  the charge counted but marks nothing unresolved.
- **A substitute ledger long enough is recorded, not detected.** The party
  checks that the receipt's checkpoint advances past the ledger shown, not
  that the new entries chain from it: the protocol does not send them. A
  coordinator (or its host) that swaps in another ledger of the asset at
  least as long as the one shown at release gets its receipt recorded, and later
  rounds must extend that ledger. The owner's budget still counts every
  round it sent input to (pending charges above), but the coordinator's
  ledger and the receipts' cumulative epsilon then understate the spend:
  only the owner's `--state` holds the full count. Keep `--state` and the
  coordinator's receipts; a party that discards its `--state` loses the
  count.
- **A `--state` restored from an older copy can spend budget again.** This
  is in every version that has `aggregate join` and is not fixed in 0.3.5.
  While the coordinator keeps its ledger, a restored `--state` is safe: the
  coordinator refuses the round (ENC2201, a test covers it). If the
  ledgers are restored to the same point as the states, nothing detects it
  and spent budget is spent again. That happens when one backup restores a
  whole single-host environment, or when a coordinator rolls back to match
  an owner it knows restored, with enough colluding parties to meet the
  minimum. A test of the fix, kept as a patch and not in the suite,
  measured one party's input going into three releases on a budget of two.
  Keep `--state` out of restorable backups, or never restore it to an older
  copy. The threat model assumes each party keeps its `--state`. Closing
  this needs an anchor for `--state` outside its own failure domain, like
  the control plane's state anchor: design work, not a patch.
- **Organization-level DP protects organizations, not individuals.** A
  hospital's whole update is the unit. Use patient-level DP-SGD
  (`privacy="strong-patient"`) to protect individual patients.
- **DP bounds what the released aggregate reveals** within (ε, δ). It
  does not hide the model architecture, the number of rounds or the
  training configuration, which are shared as metadata.
- **A DP plan with no budgeted asset produces no privacy receipt**, so an
  aggregation receipt has nothing to bind.
- **Randomness must be production randomness.** The deterministic noise
  feature exists for tests only and is refused in releases (ENC2204).
- **A person held by several parties is protected at group level.** The
  unit is one patient (or record, user, device) inside one party. A
  patient whose records k hospitals hold can move the aggregate up to k
  times the per-unit sensitivity (about k²ρ under zCDP). Encompute cannot
  link units across parties: set budgets with this in mind, or
  de-duplicate patients across parties before training.
- **An owner-approved unit count is public.** A DP-SGD training spec
  publishes no count derived from the data: the sampling rate is set
  explicitly or derived from a number of privacy units each owner approves
  for publication (`public_units`). That figure, if given, is released by
  the owner's consent, outside the differential-privacy guarantee. Dataset
  and grouping digests are salted commitments whose salt stays with the
  owner.
- **Secure aggregation does not guarantee a correct aggregate.** A
  malicious coordinator can abort a round or report a wrong aggregate. It
  cannot learn an honest party's input while it colludes with no more
  parties than the declared bound. Parties sign their messages; the
  coordinator's broadcasts are not signed.

## Confidential AI

- **PyTorch runs in plaintext inside the TEE.** Fine-tuning is protected
  by attestation, secure aggregation and DP, not by FHE. The TEE protects
  data in use.
- **Hugging Face support is narrow.** Only sequence classification, and
  only BERT and DistilBERT are tested end to end. RoBERTa is accepted but
  not tested end to end. Everything else is refused (ENC2504): decoder-only
  language models (GPT, Llama, Mistral and similar), text generation, token
  classification, question answering, vision and multimodal models, remote
  code (`trust_remote_code`, `auto_map`) and pickled weights.
- **Library versions are pinned per model package.** A package binds the
  major.minor versions of Transformers, PEFT and PyTorch it was imported
  with. Other versions are refused; re-import the model to move.
- **Only small models have been measured,** on CPU. GPU training,
  quantization and multi-GPU training are not tested or supported.
- **LoRA only.** Full fine-tuning and other adapter methods are not
  supported.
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
- **The training image ships PyTorch 2.3 and Transformers 4.46, which
  have open CVEs.** The release's vulnerability gate scans the TEE images
  like every other image; these findings pass only through exceptions for
  the exact advisory, package and installed version, each with the
  analysis that the code is unreachable, the controls that keep it so, an
  upstream tracking link and an expiry (`security/exceptions.toml`). They
  were checked again on 2026-12-11 and expire on 2027-03-29; the upgrade
  lands on `main` before then, and this branch stays on PyTorch 2.3 and
  Transformers 4.46. 0.3.4 ships with these exceptions, so a later release
  is needed before 2027-03-29. For the
  Transformers regular-expression CVE (CVE-2025-3263) Encompute's loaders
  refuse a model `config.json` with a `configuration_files` list or over
  1 MiB; the library itself is not fixed, so other code that loads an
  untrusted `config.json` with it is not covered.
- **The plan validator is only partly independent.** It recomputes the
  program's semantics and applies its own floor of core requirements, but
  its exact-equality check still uses the planner's own derivation.

## Compatibility and upgrades

- **Every format reader accepts exactly one version.** There is no
  artifact migration tool yet (`encompute migrate` is planned). A compiler
  change can require recompiling `.encompute` artifacts, and clients and
  evaluators must run the same Encompute minor release. See
  [docs/compatibility.md](docs/compatibility.md).
- **Database migrations are forward only.** To downgrade, restore a backup
  taken before the upgrade.
- **Legacy service accounts with `security_admin` are accepted in 0.3.x.**
  A service account given `security_admin` before 0.3.0 keeps it (for
  disabling, revoking and audit reads); it is never stripped silently. It
  never counts as a policy's proposer or approver. The control plane
  warns on every start (log line, audit event,
  `encompute_legacy_service_admins` gauge), and
  `encompute security legacy-service-admins` lists them (exit 1). 0.4.0
  will refuse them, at startup or through a migration announced in
  advance. See "Upgrading from 0.3.0-rc.3 or earlier" in
  [docs/deployment.md](docs/deployment.md).
- **Python 3.11 or later** is required. CI tests 3.11 and 3.12.
- **Revocations, disables, cancellations, withdrawals and removals were not
  bound to the anchor before 0.3.3 (ENC-SF-2026-411, ENC-SF-2026-413).** In
  0.3.0, a database writer who undid one between the call's commit and its
  anchoring left it acknowledged and never anchored, and one reverted after
  the anchor held it permitted the denied operation until the next restart.
  0.3.3 anchors the IDs the call itself wrote (ENC2202 when the database no
  longer holds them) and checks the database against every anchored
  transition before each request and on each background tick, latching the
  control plane (ENC2202, `/ready` 503) on a mismatch. Limits: a request
  already past its check when a writer reverts can finish; the check runs
  on every request and is never skipped (about 18 ms at the 1 MiB anchor
  limit; a lock or slow anchor write only delays the request, and a check
  that cannot finish within 5 s fails it); the key broker's revocation
  message is a database row; the latch is a denial of service a writer can
  trigger. The anchor restored together with the database and
  compromised custody of the anchor or signing key remain out of scope.
  Revalidation inside the transaction covers the API operations that call
  `ops::revalidate`: creating an organization, user, service account,
  project, plan or policy proposal; disabling a user or service account;
  removing a role; recording a key rotation; adding or removing a project
  member; registering, approving, withdrawing the approval of and revoking
  an asset; authorizing a privacy spender and a privacy spend; approving a
  policy; submitting, cancelling, approving, starting and completing a job;
  the evaluator's receipt (REST and message); registering an evaluator and
  reporting its status; and the sending account and roles of every message kind
  `receive_message` accepts, including `key.release` (locked and re-read;
  a lock wait past 5 s fails the request; the message path does not lock
  assets or approvals, and a `job.completed` message waits for its job row
  without the 5 s bound). Not covered: bootstrap, the background tick (scheduling,
  evaluator expiry, outbox delivery, anchor sync and the audit checkpoint,
  `checkpoint_audit`), the command-line recovery commands, and read-only
  operations. The key broker's release decision is the broker's own; the
  control plane only records its report. It narrows the gap between the live
  check and the effect; it does not close or bound it. Status: the original
  check-to-use attack (B2) was NOT EXECUTED; the defensive revalidation is
  implemented; full database-writer TOCTOU resistance is NOT INDEPENDENTLY
  ESTABLISHED; the B3 limitation is unchanged (authority recreated under a
  new ID is not detected).
- **Release boundary.** 0.3.3 strengthens externally anchored privacy accounting, revocation and denial operations against identified database rollback attacks. It does not provide comprehensive protection against every form of database-administrator compromise or independently authenticate every newly introduced authority record. 0.3.4 does not change the code behind this boundary.
- **A ledger the anchor holds no genesis for refuses spends (ENC-SF-2026-412,
  fixed in 0.3.3).** If a crash or an anchor outage falls between a
  registration's commit and its anchoring (or a database writer inserts a
  ledger row), the ledger refuses every spend (ENC2202) and
  `encompute_unanchored_ledgers` counts it until the process re-anchors the
  creation it committed (outage) or an operator runs
  `encompute-control anchor-ledgers` after checking the genesis against the
  owner's records (crash, written row). That step trusts the database for
  those ledgers; nothing the owner signed binds the cap in 0.3.