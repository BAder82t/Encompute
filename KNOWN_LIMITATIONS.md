# Known limitations

What Encompute 0.3 does not do, does slowly, or does only under
assumptions. Read this before you put real data through it. These are
documented limitations, not vulnerabilities: see [SECURITY.md](SECURITY.md)
for what to report. This file describes the 0.3 line as released. The
supported release is v0.3.8 (see [SECURITY.md](SECURITY.md)).

Design notes, platform support and upgrade steps are in the docs:
[support matrix](docs/support-matrix.md),
[threat model](docs/threat-model.md),
[cryptography](docs/cryptography.md), [performance](docs/performance.md),
[deployment](docs/deployment.md), [compatibility](docs/compatibility.md).

## What matters most

- The evaluator is honest-but-curious and sees program structure: [security model](#security-model).
- Never return decrypted CKKS results to the evaluator: [security model](#security-model).
- Central DP trusts the coordinator to add the noise: [differential privacy](#differential-privacy).
- The privacy unit is what the data owner declares: [differential privacy](#differential-privacy).
- A `--state` restored from an older copy is detected only with a state anchor (0.3.6): [residuals](#security-advisories-and-residuals).
- The database and anchor restored together are not detected: [residuals](#security-advisories-and-residuals).
- Exact FHE is slow and its keys are large: [encrypted computation](#encrypted-computation).
- PyTorch runs in plaintext inside the TEE: [Confidential AI](#confidential-ai).
- No Encompute service terminates TLS: [scale and deployment](#scale-and-deployment).
- The client's secret key is unencrypted by default; a passphrase is optional (0.3.6): [security model](#security-model).

## Security advisories and residuals

Fixed bugs are not described here.
[GHSA-rm8x-939m-3fgp](https://github.com/BAder82t/Encompute/security/advisories/GHSA-rm8x-939m-3fgp)
(privacy spending, revocations and denials not bound to the anchor; fixed in
0.3.3) and
[GHSA-j974-rrjp-mqwq](https://github.com/BAder82t/Encompute/security/advisories/GHSA-j974-rrjp-mqwq)
(the privacy-budget check of `aggregate join`; fixed in 0.3.5) are described
in the [0.3.3 release notes](docs/release-notes-0.3.3.md), the
[0.3.5 release notes](docs/release-notes-0.3.5.md) and
[docs/security-findings.md](docs/security-findings.md). Earlier 0.3 releases
get no security fixes: upgrade to 0.3.8, following the upgrade steps in
[docs/deployment.md](docs/deployment.md). 0.3.1, 0.3.2 and 0.3.7 were failed
release attempts and must not be used.

What remains after GHSA-rm8x (0.3.3 to 0.3.6 have the same control-plane
security code; 0.3.8 adds signed audit events). v0.3.8 does not provide comprehensive protection against
every form of database-administrator compromise:

- **The database and the anchor restored together to an older state are not
  detected.** Privacy spend, and everything else since that state, rolls
  back to the backup. Keep the anchor outside the backup set, in the
  customer's vault. A key broker's state file can likewise be rolled back
  to an older authenticated copy, which brings revoked keys back;
  revocation does not crypto-shred (an old state file plus the unchanged
  KEK still yields the revoked keys), so keep broker backups
  access-controlled. Compromise of the signing key or of the anchor's
  custodian is out of scope.
- **Authority recreated under a new record id is not detected,** because
  the anchor is keyed by id: a role, membership or approval, or a user or
  service account recreated with the same subject or key. The anchor does
  not independently authenticate every newly introduced database authority.
- **A request already past its check can finish after a database writer
  reverts the state it checked.** Authorization is revalidated in the
  transaction that takes effect for the API operations listed in
  [docs/deployment.md](docs/deployment.md). This narrows the gap and does not
  close or bound it, and resistance to a writer who holds locks to exploit it
  has not been independently established. The check runs on every request
  (about 18 ms at the 1 MiB anchor limit; one that cannot finish within 5 s
  fails the request). The latch that follows a mismatch (ENC2202, `/ready`
  503) is a denial of service a writer can trigger, and the key broker's
  revocation message is a database row.
- **Ledger genesis.** A privacy-ledger genesis that 0.3.0 already anchored is
  not repaired: `anchor-ledgers` records what the database holds and does
  not validate the owner's original budget cap. A ledger the anchor holds
  no genesis for refuses spends (ENC2202, ENC-SF-2026-412) until an operator
  runs `encompute-control anchor-ledgers` after checking the genesis against
  the owner's records; that step trusts the database for those ledgers.
- **Someone who owns the database tables can always hide data or stop the
  service.** They can drop rows, block writes, or show different rows to
  different queries, and no check prevents that. The promise is narrower:
  they cannot forge an audit event, or undo a confirmed revocation or privacy
  spend, without the control plane detecting it at the latest at its next
  start. The known exceptions are in the points below.
- **An auditor can be shown other events than the control plane checked.** A
  table owner can replace the audit table with a view that leaves an event out
  only of the query that serves auditors. The control plane's own checks see
  every event, so no alarm is raised. Positions are shared by all
  organizations, so a gap in them tells an auditor nothing. An auditor who
  needs certainty compares the trail with a record kept outside the database.
  An event without a valid signature (one from before 0.3.8, or one marked
  `signature_lost`) can be shown changed in the same way, because anyone can
  compute a hash that fits. An event shown as `valid` cannot be changed, but
  it can be the signed event of an operation that was rolled back (see below).
- **Damage at the end of the audit chain stops every operation that writes an
  event.** That is a planted row right after the newest event, or the newest
  event removed. New jobs are not scheduled and a revocation is refused,
  because neither can be recorded. The alarm is raised, and revocations made
  before are still enforced and delivered. Damage to an older event stops only
  the checkpoints.
- **Audit events from before 0.3.8 are not individually signed.** A signed
  checkpoint over them does not prove that the control plane wrote them:
  before 0.3.8 it signed any correctly chained event it found in the database
  (ENC-SF-2026-416). `GET /v1/audit` marks them `not_individually_signed`.
- **An interrupted first start of 0.3.8 can leave room for a planted old
  event.** If the first start stops before it has written the state anchor,
  someone who can write to the database can remove its first signed event and
  add an unsigned one, which the next start takes for an old event (marked
  `not_individually_signed`), or replace the last old one. Comparing
  `unsigned_to` and `unsigned_root` with the backup shows both: that step of
  the upgrade is mandatory ([docs/deployment.md](docs/deployment.md)).
- **The newest audit events can be removed while the service is stopped.**
  Every event is signed from 0.3.8, but events after the last checkpoint
  (every 100 events by default) can be cut off the end without detection
  unless the service is running and has seen them.
- **A change to audit events already checked is found late.** While the
  service runs, it goes over the whole audit chain about once a minute, 5,000
  events every two seconds (about seven minutes for a million events). Someone
  who slows the reads down or makes them fail can stretch that before `/ready`
  answers 503: to about seven minutes on a small trail and about twenty for a
  million events. The failures are logged and counted meanwhile. Until
  that pass reaches a changed or deleted event, `GET /v1/audit` serves the
  database as it is. An event with a valid signature is always as the control
  plane wrote it.
- **A key broker that is told late, or not at all, keeps its key.** The control
  plane sends a revocation until the broker takes it, but someone who can write
  to the database can delete the message. The control plane then still knows,
  from its signed audit events, that the broker has not confirmed it, and
  warns after five minutes; it does not send the message again. It also holds
  a revocation back, with the same warning, when its address in the outbox was
  changed, when the asset no longer shows the key it was registered with, or
  when another active asset uses the same key, because a broker revokes every
  version of a key at once. In these cases an
  operator revokes the key in the broker's own state
  ([docs/deployment.md](docs/deployment.md)). At the first start of 0.3.8, and
  after recovering a backup from before it, the list of waiting revocations
  comes from the database as it stands.
- **While two active assets use the same key, revoking one of them does not
  revoke the key.** The control plane refuses the revoked asset at once, but its
  key stays in the broker until the other asset is revoked too. If the two use
  different versions of it, an operator can revoke the one version there. Give a replacement a key name of its own.
- **The control plane cannot tell who took a revocation.** It sends the message
  to the address the key broker's service account has when the asset is
  revoked, and any answer that is not an error counts as delivered. A broker
  does not sign its answer, and its public key is a database row too. Someone
  who can write to the database and changes that address before the revocation
  receives the message instead of the broker, and nothing is reported. When the
  account has no address at the revocation, the message goes to the first one it
  is given later, so the same holds for a change made after it. The control plane
  refuses the asset all the same. To be certain, check the key
  in the broker's own state.
- **For an asset registered before 0.3.8, the control plane knows its key from
  the database only.** The audit events of such an asset do not name the key.
  Someone who changes the key's name in the asset's row before the owner
  revokes it has the broker told about another key, and one who hides such an
  asset can have its key destroyed by a late revocation of an older asset with
  the same key. Nothing is reported. The same holds for an asset whose
  registration was lost in a recovery, when an older asset with the same key is
  revoked later. The control plane does notice when the key
  is missing from the row altogether, and when an asset registered without a key
  shows one.
- **A recovery that lost audit events cannot tell whether a revocation from
  before 0.3.8 was still waiting.** Only one signed event says so. When it is
  among the lost ones, `recover` names the asset, and an operator checks the key
  in the broker. It applies a revocation made from 0.3.8 on again, unless the
  database no longer holds the asset: then it names the asset too.
- **After a recovery that lost audit events, an operator has to finish the
  revocations that wait.** The lost events may include the registration of an
  asset that uses the same key now, so no waiting revocation is sent to a key
  broker any more, nor one that a later recovery applies again. `recover` names
  each one and `/ready` lists the warning.
- **A revocation that no audit event mentions is not sent to a key broker.** An
  asset that only its database row shows as revoked stays unusable, because the
  row may have been changed by someone else or its event lost. `recover` names
  such assets, and so does the log line `revocations_without_record`, about a
  minute after the row changed. `/ready` does not. A revocation made just before
  0.3.6 stopped, which its state anchor did not take over any more, counts as
  such a one too. An owner who did revoke one revokes it
  again, and the broker is told. When someone who could write to the database
  before the upgrade both planted an event and changed the row, the control
  plane takes the revocation for genuine. It sends nothing. If the asset has a
  key in a key broker, the log names it (`key_revocation_never_queued`) and
  `/ready` warns; for any other asset nothing says so.
- **A key broker can get a revocation twice when the service stops within
  seconds of the delivery** and someone cuts the newest event off and marks the
  message as undelivered. This does harm only if the key was replaced in the
  broker alone in the meantime.
- **Someone who owns the database tables can lift the time limits within one
  transaction.** Statements are limited to 30 seconds and waits for a lock to
  10. A trigger can lift both for the transaction it runs in, so that one
  operation takes as long as they choose, and others that need the same lock
  fail after ten seconds. `/ready` names the background work that this holds
  up after five minutes. They can also add a row to the outbox that raises
  `key_revocation_undelivered`. `resolve-revocation` does not know such a
  message; remove the row with SQL.
- **A valid signature does not say that the operation took effect.** It says
  that the control plane wrote the event. An event is signed inside the
  transaction of its operation, so someone who can both write to the database
  and copy the row out of a transaction that is then rolled back holds a
  signed event of an operation that did not happen. They cannot choose what
  it says. Such an event of a revocation does not keep the owner's next one
  from the key broker.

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
- **A `--state` restored from an older copy is detected only with a state
  anchor.** From 0.3.6, `aggregate join --state-anchor` (or
  `ENCOMPUTE_STATE_ANCHOR`) keeps the state's generation in an anchor the
  party controls: OpenBao or Vault KV-v2, or a file on another volume. Before
  it contacts the coordinator, a join refuses (ENC2202) a `--state` older than
  the anchor, a forked, missing or unanchored one where an anchor exists, and
  another party's. It does not detect the anchor restored together with the
  state (the same point as the control plane's anchor), a state restored to
  before the anchor was turned on and used without it, or changes made by
  whoever administers the anchor or can write `--state`. The first anchored
  join trusts the state it finds and prints its SHA-256. An anchor outage
  stops every join of that party (fail closed). The anchor is opt-in:
  without it, 0.3.6 behaves as 0.3.5 does, and 0.3.5 and earlier refuse an
  anchored state. How to turn it on and recover:
  [guide.md](docs/guide.md#state-anchor). Without an anchor, this holds as
  in 0.3.5: this is not fixed. While the coordinator keeps its ledger, a restored
  `--state` is safe: the coordinator refuses the round (ENC2201). If the
  ledgers are restored to the same point as the states (one backup of a
  whole single-host environment, or a coordinator rolling back to match an
  owner it knows restored, with enough colluding parties to meet the
  minimum), nothing detects it and spent budget is spent again; a test saw
  one party's input go into three releases on a budget of two. Keep
  `--state` out of restorable backups, or never restore it to an older
  copy, or use a state anchor.
- **Joins that share one `--state` run one at a time.** A join holds
  `STATE.lock` for its whole round; a second join waits at most
  `--lock-timeout` seconds (default 600), then fails without sending
  anything. A round that fails after the party's input was sent still costs
  budget (fail-closed), so a coordinator or a network that fails every
  round after the inputs can exhaust a budget without releasing anything.
  Pending charges are never dropped, and a refused receipt leaves its asset
  unresolved until the owner runs `encompute aggregate resolve` (0.3.6;
  `aggregate pending` lists what `--state` counts; ENC2202). The lock holds
  on one host, under one path, on a local disk; with a state anchor, a copy of
  the state on another host or path fails its compare-and-set before it sends
  anything. How to operate it, including the do-nots:
  [guide.md](docs/guide.md#secure-aggregation).

## Security model

- **No formal proof of the whole system.** The cryptographic building
  blocks (CKKS, BinFHE, BGV, Ed25519, HPKE, secure aggregation, the
  discrete Gaussian) have published analyses. Their composition in
  Encompute has none. The assurance suite tests 150 security invariants
  with positive, negative, adversarial and end-to-end evidence. A passing
  report means those invariants held for the tested cases. It does not
  prove the system secure. Client side channels and timing side channels of
  DP noise sampling are out of scope.
- **No independent audit.** Advisory GHSA-rm8x-939m-3fgp came from the
  maintainers' internal review, which was AI-assisted and is not an
  independent audit. A security review of 0.3.0-rc.3 has reported (earlier
  documents call it independent or external; that is kept as history and
  has not been re-verified). Its findings, those of a later review of their
  fixes (ENC-SF-2026-033 to 094) and the fixes are in
  [docs/security-findings.md](docs/security-findings.md); the remainders of
  partly fixed ones are listed here and in that page's "Open" list.
- **Evaluator trust.** The evaluator is trusted to be honest-but-curious.
  Malicious evaluators, malicious clients and colluding parties are out of
  scope for FHE execution. A receipt is a signed claim, not a proof: a
  dishonest evaluator can sign a wrong result and the receipt still
  verifies. Only verified execution rules this out. It is research only
  (the `vfhe-research` build; `u8`, `u16` and `bool` on BGV; the client
  redoes the whole computation), and there is no proof for CKKS or BinFHE
  programs. See the [support matrix](docs/support-matrix.md).
- **CKKS is not IND-CPA-D secure.** Never return decrypted CKKS results to
  the evaluator. Encompute adds no noise flooding. The same rule applies to
  exact programs, whose decryption failure probability is small but not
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
- **The evaluator sees program structure.** Operations, public constants and
  weights, shapes, declared input ranges, timing and ciphertext sizes are
  visible to it by design, and DP does not hide the model architecture, the
  number of rounds or the training configuration either. Encrypted model
  weights are not supported.
- **Trust reports judge authorization expiry at verification time.** An
  owner's authorization with an expiry verifies only while it has not
  expired, so a report on a job that ran while the authorization was valid
  fails once it has expired. A bundle carries no signed execution time to
  judge it against; evaluating validity at execution time is planned. An
  authorization without a purpose or policy applies to every purpose or
  policy, and authorizations name no project.
- **The client's secret key is unencrypted unless you ask for a passphrase.**
  `secret.key` is written with file mode 0600. Since 0.3.6 you can encrypt it
  at rest: `encompute keys generate --encrypt` for a new key, or
  `encompute keys encrypt DIR` for an existing one (Argon2id and
  ChaCha20-Poly1305). Unencrypted is still the default, and nothing changes
  for a key you leave alone. The passphrase is read from a file
  (`ENCOMPUTE_SECRET_KEY_PASSPHRASE_FILE`) or from
  `ENCOMPUTE_SECRET_KEY_PASSPHRASE`, never from an argument. This protects the
  file at rest: a stolen disk, a backup or a copied key directory. Encrypting
  an existing key in place does not remove earlier plaintext copies: backups,
  snapshots and the disk's free blocks can still hold the plaintext key. Use
  `encompute keys generate --encrypt` to avoid ever writing a plaintext copy. It does not
  protect a running client. Anyone who can read the process's environment, the
  passphrase file or the process's memory gets the key. A passphrase in the
  environment is visible to the process owner and to root. A weak passphrase
  can be guessed offline against a copy of the file, so use a long random
  one. 0.3.5 and older cannot read the encrypted file. Without a passphrase, protect the key with disk
  encryption or keep the key directory in a key store.
- **No FHE key rotation and no threshold decryption.** One client holds each
  secret key.

## Encrypted computation

- **Exact FHE is slow and its keys are large.** Every AND, OR and XOR on
  OpenFHE exact is a bootstrapped gate of 54 to 62 ms on one core (Apple M3
  Max). The eligibility rule of example 19 needs 381 gates: 31.1 s on one
  worker, 7.8 s on 8. About 525 MiB of BinFHE evaluation keys per client are
  generated in about 4.5 to 7 s and uploaded once per evaluator; ciphertexts
  are 4.4 KiB per bit (141 KiB for a `u32`). More in
  [docs/benchmarks.md](docs/benchmarks.md).
- **Exact programs support a fixed operation subset, one scheme per
  program.** Integers `u8`-`u64` and `i8`-`i64`, and `bool`: `+ - *`,
  comparisons, `& | ^ ~`, shifts, `//` and `%` by public constants,
  `select`, `minimum`, `maximum`, `lookup` with tables up to 256 entries,
  and `cast`. No division by a secret, no secret indexing or loops, no
  floating point. Exact values at the API are integers within ±2^53.
  Anything else is refused at compile time. Programs whose operations are all
  `u8`, `u16` or `bool` additions, subtractions, multiplications, constants
  and Boolean logic may run on BGV; one operation outside that subset keeps
  the whole program on BinFHE. Approximate (CKKS) and exact values cannot be
  mixed in one program, and BGV and BinFHE are never mixed within one
  program: split the computation.
- **CKKS has no bootstrapping and its results are approximate.** A
  program's multiplicative depth is bounded by the largest 128-bit parameter
  set (N = 2^16); deeper programs are refused (ENC1201). Results are
  approximate within the declared precision, and only for inputs within the
  declared ranges. The client checks ranges before encrypting; the
  evaluator cannot check them.

## Scale and deployment

- **Evaluators are single-node, and there is no high availability.** One job
  runs on one machine; `--workers N` and parallel gates use that machine's
  cores only. The control plane can schedule jobs across several
  evaluators, but there is no multi-machine execution of one job. The
  Compose deployment runs one control plane, one evaluator and one key
  broker. Migrations lock across control-plane replicas, but replicated
  control planes are not documented or tested. Replicas sharing one state
  anchor are not supported (a lost compare-and-set reloads and retries),
  and the whole anchor is rewritten on each update.
- **No TLS server; TLS clients for two connections only.** No Encompute
  service terminates TLS, the Compose deployment provides none, and the
  evaluator speaks plain HTTP. Terminate TLS in front of every service.
  Since 0.3.6 the control plane's PostgreSQL client and the key broker's
  OpenBao or Vault client speak TLS themselves (rustls with the ring
  provider, no OpenSSL). The control plane reads `sslmode`, `sslrootcert`,
  `sslcert` and `sslkey` from `ENCOMPUTE_DATABASE_URL`; without `sslmode`
  the connection stays plaintext, as before. The key broker reads
  `BAO_CACERT` (or `VAULT_CACERT`), `BAO_CLIENT_CERT` and `BAO_CLIENT_KEY`.
  Production mode still starts with a database connection that does not
  verify the server, but prints a start-up warning for anything weaker than
  `sslmode=verify-full`. Version 0.4 will refuse it unless
  `ENCOMPUTE_ALLOW_UNVERIFIED_DATABASE_TLS` or
  `ENCOMPUTE_ALLOW_PLAINTEXT_DATABASE` is set. What is tested: the database
  client against an in-process stand-in server (expired, wrong CA, wrong
  name, no TLS, client certificate) and, in CI, against a real PostgreSQL 16
  that requires TLS and a client certificate; the key broker's client
  against a stand-in HTTPS server. It is not tested against an OpenBao
  server that terminates TLS, and not against a managed PostgreSQL service.
- **The anchor's sets of ended jobs, withdrawn approvals, removed project
  memberships and removed roles grow without bound.** Every spend,
  cancellation, withdrawal and removal rewrites and re-signs the whole
  anchor. OpenBao's KV store refuses entries above its raft `max_entry_size`
  (1 MiB by default), which is roughly 25,000 to 30,000 ended jobs; past it
  anchor writes fail, and the control plane fails closed: privacy spends,
  cancellations and revocation acknowledgements stop. Watch the
  `encompute_anchor_bytes` gauge (the control plane also logs
  `anchor_size_warning` above 512 KiB) and raise `max_entry_size` before it
  is reached. The anchoring cost also grows with the deployment's age: each
  privacy spend re-verifies the whole ledger, and every revocation, disable,
  cancellation, withdrawal or removal rescans all the anchored-state tables.
  A hash-chained governance event log will replace these sets, and these
  costs, before general availability.
- **Tenant isolation has edges, and a job's sources are declarations.**
  Other tenants' resources are "not found", but registering an ID that is
  already taken fails with a conflict, and `create_user` answers 409 for an
  identity that is already registered. Identity providers are not bound per
  organization: any configured issuer's identity can be registered by any
  organization's admin, so an identity another organization will onboard can
  be registered first. The control plane never sees inputs, so it derives a
  job's sources from what its program declares (the purpose, and the
  registered assets its secret inputs are bound to by asset ID); the
  request's `source_assets` must list exactly those. The program's own
  `asset` declarations (owners, readers, purposes) are the submitter's text
  and are not compared with the registry; only the IDs are.
- **A co-tenant can block a victim's evaluation-key upload.** A client that
  knows another client's key tag (it is in every ciphertext) can upload keys
  under it first; the victim's upload is then refused until that entry is
  evicted. The victim never gets a wrong result.
- **The evaluator remembers spent upload grants in memory, on one node, and
  its upload grants are not bound to a client.** An upload grant is the
  job's grant. It admits one program upload and one key upload: a refused
  upload leaves it unspent, and a spent one is refused (409) until it
  expires. The evaluator forgets the spent ones when it restarts, so a
  grant can be spent again after a restart, until it expires (at most an
  hour). Several evaluator replicas behind one address would each keep
  their own memory: one grant could be spent once on each. Whoever holds
  the grant can use it; it does not name a client. Refusing grants issued
  before a restart, as 0.4 does, needs a new grant request to the control
  plane, which is a protocol change that 0.3 does not make.
- **Production mode still accepts plain secret environment variables.**
  `*_FILE` (a mounted secret) is preferred, but the plain variable (for
  example `ENCOMPUTE_DATABASE_URL`, `BAO_TOKEN`) is also accepted. Since
  0.3.6 the control plane prints one start-up warning for each plain secret
  variable in use, naming the variable and never its value, and a key
  broker using an OpenBao root key does the same for `BAO_TOKEN` or
  `VAULT_TOKEN`. If both the
  file and the plain variable are set, the file is used and the warning
  says the plain one is ignored. Version 0.4 will refuse plain secrets in
  production mode.
- **The evaluator's program table is bounded by count and idle time, and
  not by memory.** It holds at most `ENCOMPUTE_MAX_PROGRAMS` programs
  (default 256) and drops one unused for `ENCOMPUTE_PROGRAM_IDLE_SECS`
  (default 24 hours; 0 turns the age bound off). The least recently used
  program is evicted first; a program that is evicted is reported as not
  loaded, and the next job uploads it again with its own grant. A job
  whose program was evicted after the job uploaded it (its grant is
  spent) fails closed and is submitted again. The bound counts programs,
  not their size.
- **The CLI's SecAgg coordinator keeps an outbox only for what follows a
  release.** From 0.3.6 the coordinator writes the commits and the round's
  completion to `control-outbox.json` in its `--ledger` directory before
  the release, delivers them, and keeps what the control plane does not
  accept for the next start or `encompute aggregate flush`. A message the
  control plane refuses for good holds back every later one until it is
  removed with `aggregate flush --discard ID`. Each entry is bound to the
  coordinator's service key; removing or reordering whole entries is not
  detected. Under another service key the outbox reads as damaged, and no
  coordinator starts on that `--ledger`: run `encompute aggregate flush`
  until it is empty before changing the key. A coordinator that stops after
  it queued a round's messages and before the release (or whose release
  write fails) still has them delivered: the spend counts as committed, and
  the control plane records a round that released nothing. A
  coordinator without `--ledger` has no outbox and, as before, reports the
  failure. A reservation is still sent first and is never queued: if the
  control plane does not record it, nothing is released. Queued messages
  are not delivered until a coordinator starts or `flush` runs, so the
  control plane can lag until then. Queued messages of an earlier round may
  arrive after a later round's messages.
- **Evaluator machine profiles are self-reported, and the scheduler's gate
  estimate is a constant** (55 ms per gate for every evaluator, whatever its
  hardware). They steer scheduling estimates only, never a security
  decision.

## Attestation and TEEs

- **Only Google Confidential Space** (Intel TDX) is implemented, and the
  live GCP run has not been done yet: it is rehearsed locally and in CI with
  a simulated launcher and a test JWKS. No AWS Nitro, Azure, AMD SEV-SNP or
  GPU TEE provider exists.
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

- **Central DP.** The SecAgg coordinator sees the aggregate before noise and
  is trusted to add the noise, as far as its attestation (bound to the
  privacy policy) goes. A coordinator that is not attested is trusted
  outright. The control plane bounds privacy reservations but does not
  recompute them: a reservation whose declared sensitivity is below what its
  own noise implies is refused, but its noise multiplier and sampling rate
  are the coordinator's declaration. Secure aggregation does not guarantee a
  correct aggregate: a malicious coordinator can abort a round or report a
  wrong aggregate, though it cannot learn an honest party's input while it
  colludes with no more parties than the declared bound. Parties sign their
  messages; the coordinator's broadcasts are not signed.
- **The privacy unit is what the data owner declares.** Patient-level
  guarantees hold only if `unit_ids` really identify patients, and every
  record of a patient carries the same ID. Encompute checks consistency, not
  truth. Organization-level DP protects organizations, not individuals: a
  hospital's whole update is the unit; use patient-level DP-SGD
  (`privacy="strong-patient"`) to protect individual patients. A patient
  whose records k hospitals hold can move the aggregate up to k times the
  per-unit sensitivity (about k²ρ under zCDP), because Encompute cannot link
  units across parties: set budgets with this in mind, or de-duplicate
  patients across parties before training. A patient-level budget without
  DP-SGD pays for an organization's sensitivity (`2 × clip_norm`, so `strong`
  uses noise 12, not 6); see the [guide](docs/guide.md#differential-privacy).
- **Budgets cover releases through Encompute only,** and belong to an asset ID
  under one privacy policy, not to the records behind it. Anything an owner
  releases about the same data elsewhere is not in the ledger. A program that
  declares the same records under another asset ID, or under another privacy
  policy once every owner has started a new `--state`, opens a new budget;
  the losses add up (ε and δ sum), and Encompute does not track the total.
  Keep each party's `--state`: it holds every asset ID it has contributed to
  one ledger, and so to one policy. With a control plane
  (`--control-asset`), spends are also drawn from the registered asset's
  single budget, whatever the program's noise.

## Confidential AI

- **PyTorch runs in plaintext inside the TEE.** Fine-tuning is protected by
  attestation, secure aggregation and DP, not by FHE. The TEE protects data
  in use.
- **Training scope is narrow.** Hugging Face support is sequence
  classification with BERT and DistilBERT (tested end to end); everything
  else is refused (ENC2504), including decoder-only language models, remote
  code and pickled weights. Only LoRA is supported. A model package binds the
  major.minor versions of Transformers, PEFT and PyTorch it was imported
  with; other versions are refused (re-import the model to move). Only small
  models have been measured, on CPU; GPU, quantization and multi-GPU training
  are not supported. See the [support matrix](docs/support-matrix.md).
- **Local revocation checks are run by the beneficiary (ENC-SF-2026-074).**
  In local `finetune` runs, the checks for resume, inference and export read
  the model owner's trust bundle plus any owner-supplied bundles
  (`revocations=`); the model owner benefits from forgetting a revocation, so
  enforcement relies on owners revoking at their key brokers or control
  plane. A revocation of a parent asset that the trust report does not honour
  (signed by a non-owner, with an invalid signature, or revoking a single
  authorization) also refuses, so anyone whose bundle is passed in can stop
  the run until it is resolved.
- **The training image ships PyTorch 2.3 and Transformers 4.46, which have
  open CVEs.** They pass the release's vulnerability gate only through
  exceptions for the exact advisory, package and installed version, each with
  its analysis, controls and an expiry (`security/exceptions.toml`). They
  were checked again on 2026-12-11 and expire on 2027-03-29; the upgrade
  lands on `main` before then, and this branch stays on these versions, so a
  later release is needed before 2027-03-29. For the Transformers
  regular-expression CVE (CVE-2025-3263) Encompute's loaders refuse a model
  `config.json` with a `configuration_files` list or over 1 MiB; other code
  that loads an untrusted `config.json` with the library is not covered.

## Compatibility and upgrades

- **Every format reader accepts exactly one version, and migrations only go
  forward.** A compiler change can require recompiling `.encompute`
  artifacts, and clients and evaluators must run the same Encompute minor
  release. `encompute migrate` checks persistent artifacts and upgrades
  compiled models (format 2, 3 or 4 to 5) and aggregation `--state` files; it
  changes metadata only, never keys or signed objects, and does not yet cover
  TrainingSpecs, model packages, tensor files or broker state. Database
  migrations are forward only: to downgrade, restore a backup taken before
  the upgrade (there is no supported downgrade to 0.3.0). See
  [docs/compatibility.md](docs/compatibility.md).
- **Legacy service accounts with `security_admin` are accepted in 0.3.x** and
  warned about on every start; 0.4.0 will refuse them. See "Upgrading from
  0.3.0-rc.3 or earlier" in [docs/deployment.md](docs/deployment.md).

## Not built yet

- **Cloud KMS adapters.** Only OpenBao and Vault Transit are supported
  root-key providers. OpenBao 2.1.0 is tested in CI; Vault uses the same API
  but is not tested against Vault itself. There is no AWS, GCP or Azure KMS.
- **Kubernetes, Helm and a message-broker adapter.** HTTP delivery with an
  outbox is the only message transport.
- **Other TEE providers** and GPU TEEs (see [Attestation](#attestation-and-tees)).
- **Gaps listed above:** multi-machine execution and high availability
  ([scale](#scale-and-deployment)), CKKS bootstrapping
  ([encrypted computation](#encrypted-computation)), key rotation, threshold
  decryption and signed execution time in trust bundles
  ([security model](#security-model)), a key-tag-to-client binding for
  evaluation-key uploads, and a per-asset key broker binding for training
  jobs.
