# Encompute threat model

This is the authoritative threat model for Encompute. Every artifact also
carries a short form of it in `security.json`.

- Cryptographic mechanisms and parameters: [cryptography.md](cryptography.md).
- Message formats: [security-review/protocols.md](../security-review/protocols.md).
- The evidence behind each claim: the invariant catalog
  ([`crates/encompute-assurance/src/catalog.rs`](../crates/encompute-assurance/src/catalog.rs)),
  summarized in [assurance.md](assurance.md). "INV-nnn" below refers to it.
- How findings are handled: [security-findings.md](security-findings.md).

A claim here means: the mechanism is implemented in the cited code, and the
cited tests or invariants check it for the tested cases. It does not mean
Encompute is proven secure. There is no formal proof of Encompute as a
whole.

## 1. How to read this page

Section 2 shows the components and which ones are trusted. Section 3 lists
the assets. Section 4 takes one adversary at a time. For each one it lists:

- the assets protected against it;
- the components that must be trusted;
- the assumptions;
- the attacks that are prevented or detected, each with the enforcing code
  and the evidence;
- the attacks that are out of scope.

Sections 5 to 7 give conditions the deployment must uphold, what the
evaluator always learns, and what no part of Encompute covers.

## 2. Security boundaries

```text
 CLIENT SIDE (trusted by its owner)          UNTRUSTED NETWORK             EVALUATOR SIDE (untrusted for data)
 ┌──────────────────────────────┐   plain HTTP; TLS is the            ┌──────────────────────────────────┐
 │ Client (CLI / Python SDK)    │   deployment's job                  │ encompute-evaluator [U]          │
 │  secret key (secret.key)     │ ───── ENCM envelopes ──────────────▶│  evaluation keys only            │
 │  encrypt / decrypt           │   ciphertexts, eval keys, grant     │  never a secret key              │
 │  verify receipt, then decrypt│ ◀──── ciphertexts + signed ─────────│  signs receipts (Ed25519)        │
 │  [T]                         │       receipt (+ proof, research)   │        │                         │
 └──────────────────────────────┘                                     │        ▼                         │
                │ OIDC login                                          │  OpenFHE v1.5.1 [T: library]     │
                ▼                                                     │  CKKS · BinFHE · BGV             │
 ┌────────────────────────────────────────────────────┐   job grant   └──────────────────────────────────┘
 │ CONTROL PLANE  encompute-control [P]               │ ─(Ed25519)──▶        ▲ consent-to-start
 │  API v1 · OIDC users · service identities          │ ◀────────────────────┘ receipt
 │  policy · planner · jobs/scheduler · audit chain   │
 │  privacy ledgers · trust reports (rebuilt from     │ ◀── signed privacy events ───┐
 │  signed evidence on every request)                 │                              │
 └──────┬──────────────────────────┬──────────────────┘                              │
        │ SQL (TLS optional)       │ signed anchor                                   │
        ▼                          ▼                                                 │
 ┌──────────────────┐   ┌────────────────────────────┐   ┌──────────────────────────┴─────┐
 │ PostgreSQL [P]   │   │ State anchor [T: storage]  │   │ SecAgg coordinator [P]         │
 │ identities,roles,│   │ directory or OpenBao KV;   │   │ sees masked vectors and the    │
 │ jobs, ledgers,   │   │ audit root + ledger        │   │ sum; adds DP noise (central)   │
 │ audit, metadata  │   │ checkpoints, signed        │   │ parties sign every message     │
 └──────────────────┘   └────────────────────────────┘   └────────────────────────────────┘
                                                                   ▲ masked vectors, encrypted shares
 ┌────────────────────────┐    ┌────────────────────────────────┐  │
 │ Artifact store [U]     │    │ Parties / data owners [T: own] │──┘
 │ .encompute artifacts,  │    │ SecAgg participants, training  │
 │ sealed models, data,   │    │ workers (attested TEE [P])     │
 │ adapters, checkpoints, │    └───────────────┬────────────────┘
 │ ledgers, trust bundles │                    │ attestation evidence + challenge
 └────────────────────────┘                    ▼
                               ┌────────────────────────────────┐   wrap / unwrap KEK   ┌──────────────────────────┐
                               │ Key broker (per owner) [T:own] │ ────────────────────▶ │ KMS: OpenBao / Vault      │
                               │ wrapped asset keys; releases   │   Transit (https)     │ Transit root key [T: own] │
                               │ HPKE-sealed grants to attested │                       │ never exported            │
                               │ sessions only                  │                       └──────────────────────────┘
                               └────────────────────────────────┘

 [T] trusted   [P] partially trusted   [U] untrusted   [T: own] trusted only by its owner
```

| Component | Trust | Why |
|---|---|---|
| Client (CLI, Python SDK) | Trusted by its owner | It holds the secret key, encrypts, decrypts and verifies. Everything protects the client's data from others, not from the client. |
| OpenFHE v1.5.1 | Trusted (library) | Correct implementation of CKKS, BinFHE and BGV, and the hardness of RLWE/LWE at the chosen parameters. Encompute does not re-verify OpenFHE. |
| Evaluator | Untrusted for confidentiality; trusted for correctness unless a proof is required; trusted for availability | It never receives a secret key. Without an execution proof, a wrong result it signs is attributable but not detected. |
| Control plane | Partially trusted | Trusted for coordination and authorization decisions (who may act, which job exists). Not trusted for confidentiality (it holds no key, plaintext or ciphertext), for trust decisions (reports are rebuilt from signed evidence), or for which evaluator key a client accepts (clients pin receipt keys themselves, section 5). See 4.2 and 4.6 for what a compromised control plane can still do. |
| PostgreSQL | Partially trusted | Holds identities, roles, jobs, ledgers and the audit chain. Trusted for availability and for authorization state; rollback of privacy and audit state is detected against the anchor. |
| State anchor | Trusted storage | Must be outside the database attacker's reach. It holds a signed, monotonic counter with the audit root and ledger checkpoints. |
| Key broker | Trusted by its owner | Each owner runs its own. It decides key release against the owner's attestation policy. |
| KMS (OpenBao / Vault Transit) | Trusted by its owner | Holds the organization's root key, which never leaves it. |
| SecAgg coordinator | Partially trusted | Untrusted for inputs: it sees only masked vectors. Trusted to add DP noise (central DP) as far as its attestation goes, and for availability. Not trusted for the aggregate's correctness, which is not verified. |
| TEE and attestation service (Google Confidential Space) | Trusted | Hardware isolation of the workload and Google's attestation verifier and launcher. |
| Attested workload (training worker, attested evaluator) | Partially trusted | Trusted only when its attestation verifies against the owner's policy (approved image, spec, policy, TEE, TCB, no debug). |
| OIDC identity provider | Trusted | It authenticates people. The control plane verifies its tokens. |
| Network, message transport | Untrusted | It may read, drop, delay, duplicate, reorder or replay. |
| Artifact storage | Untrusted | It may read, replace, delete or roll back what it stores. |

## 3. Assets

| Asset | Where it lives |
|---|---|
| Plaintext inputs, intermediates and outputs of FHE programs | client only |
| FHE secret keys | client only (`secret.key`) |
| Asset keys (models, datasets) | key broker (wrapped); attested workloads (in memory) |
| Key-encryption keys and the customer root key | key broker (wrapped); KMS |
| Private model weights, training data, per-unit gradients, raw LoRA updates | owner machines; attested workloads; sealed at rest |
| Individual SecAgg contributions | the contributing party |
| Privacy budgets and spending | ledgers (files and control-plane database), anchored |
| Integrity of results and evidence | receipts, proofs, trust bundles, audit chain |
| Tenant data and metadata on the control plane | PostgreSQL |
| Service identity keys (Ed25519) | each service |

## 4. Adversaries

### 4.1 Malicious evaluator

The evaluator runs encrypted computation on another machine. Here it
deviates arbitrarily: it inspects everything, returns wrong results, signs
lies, replays, or sends malformed data.

**Protected assets:** plaintext inputs, intermediates and outputs; the
client's secret key; with a required proof (research), the correctness of
the result.

**Trusted components:** the client; OpenFHE and the hardness of its
parameters; for verified execution, the client's own re-execution.

**Assumptions:**

- Decrypted results are never returned to the evaluator (section 5).
- Inputs are within their declared ranges; the client checks this before
  encrypting.
- The client pins the right evaluator key. For a direct remote run:
  `--trust-evaluator`, or the key pinned in the key directory on first
  use. For a job a control plane schedules: the client's own pin set
  (section 5, condition 6).

**Prevented or detected:**

| Attack | Enforced by | Evidence |
|---|---|---|
| Decrypt inputs, intermediates or outputs | The evaluator never receives a secret key: the client runs key generation (`crates/encompute-openfhe-client/cpp/client.cc`, `binclient.cc`) and sends only evaluation keys; the evaluator binary contains no Encompute client crypto (`scripts/audit-evaluator-binary.sh`) | INV-010, INV-011 |
| Learn a branch outcome | Both branches of a `select` are computed; there is no data-dependent control flow in plans (`crates/encompute-exact/src/lower.rs`, `circuit.rs`) | INV-002, INV-166 |
| Feed a ciphertext of another kind, scheme, parameter set, program or key | Envelope checks before any OpenFHE call (`crates/encompute-protocol/src/lib.rs` `Envelope::check`; `crates/encompute-openfhe-exact/src/lib.rs` `open`, `OpenFheGates::load`) | INV-006, INV-008, INV-152, INV-153 |
| Run a ciphertext under another client's evaluation keys | Sessions use only keys registered with them; a ciphertext runs only under the key its envelope names (`crates/encompute-evaluator/src/session.rs`, `keycache.rs`); OpenFHE key tags are bound to the key material (4.3) | INV-171 |
| Return a wrong exact result that decrypts outside the output's proven range | The client compares every decrypted exact output with the interval range analysis proves for it, and refuses the result if it lies outside (`crates/encompute-runtime/src/client.rs`) | `exact_outputs_outside_their_proven_range_are_refused` |
| Replay or transfer a receipt to another request, output, program, policy or evaluator | The receipt signs commitments to the exact request and response bytes and the spec (`crates/encompute-verification/src/receipt.rs`, `verify.rs`); the client verifies before decrypting (`crates/encompute-runtime/src/client.rs`) | INV-020, INV-021 |
| Return a random, replayed, skipped, substituted or mutated result for a verified program | Re-execution proof on BGV: the client re-runs the computation and decrypts only on a byte-for-byte match (`crates/encompute-vfhe/src/lib.rs`, `crates/encompute-verification/src/proof.rs`) | INV-022 (research build) |
| Crash the client or evaluator with malformed input | Encompute's parsers are length-checked and never panic (`crates/encompute-protocol`, `crates/encompute-ir`) | INV-007 |
| Pick a cheaper backend that lacks a required proof | Verification requirements are checked before cost (`crates/encompute-planner/src/planner.rs`, `crates/encompute-evaluator/src/cost.rs`) | INV-169, INV-170 |

**Out of scope:**

- **A signed lie without a proof.** For CKKS and BinFHE programs, and for
  BGV programs without `verification="required"`, the evaluator can return
  a wrong result with a valid receipt. The receipt makes the claim
  attributable; it does not detect it. The client's range check catches
  only exact results outside their proven interval.
- A malformed ciphertext crafted to exploit OpenFHE's deserializer in the
  client when it loads the response. Envelopes are checked first, but
  OpenFHE's parsers are not fuzzed (see [cryptography.md](cryptography.md),
  section 4.2).
- Denial of service, and learning what section 6 lists.

### 4.2 Malicious cloud provider or operator

The operator controls the hosts, hypervisors and networks where evaluators,
coordinators, training workers and the control plane run. It can read
memory of non-TEE processes, change images, relay or alter traffic, and
restart services.

**Protected assets:** asset keys; plaintext models, datasets and gradients
inside attested workloads; FHE plaintexts (as for 4.1); individual SecAgg
contributions.

**Trusted components:** the TEE hardware; Google Confidential Space's
attestation verifier and launcher; the reviewed workload image (its digest
is the measurement); each owner's key broker and KMS.

**Assumptions:**

- Production brokers run in production mode and refuse development
  evidence and development key stores.
- Each attestation policy names the approved images, TEE types, minimum
  TCB and the approved execution spec and policy.
- The broker keys a workload trusts are fixed before attestation: in the
  training spec (`key_brokers`) or in the image (`/app/broker-keys`).

**Prevented or detected:**

| Attack | Enforced by | Evidence |
|---|---|---|
| Run an unapproved image, or the approved image under another spec or policy, and get a key | Attestation policy check (`crates/encompute-attestation/src/policy.rs` `AttestationPolicy::check`), re-run at release (`crates/encompute-keybroker/src/lib.rs` `release_key`) | INV-040, INV-120, INV-145 |
| Run a debug-enabled or out-of-date workload | `dbgstat` and TCB checks (`crates/encompute-attestation/src/gcp.rs`) | INV-043, INV-144 |
| Present development (mock) evidence to a production broker | Production mode refuses non-production evidence, development policies and development stores (`crates/encompute-keybroker/src/lib.rs`) | INV-043, INV-143 |
| Replay stale evidence or reuse a challenge | Single-use challenges, 300 s challenge lifetime, freshness checks (`crates/encompute-keybroker/src/lib.rs` `verify_attestation`; `crates/encompute-attestation/src/provider.rs` `check_freshness`) | INV-040, INV-146 |
| Read a released key while relaying it | The key is HPKE-sealed to a session key generated inside the TEE (`crates/encompute-attestation/src/grant.rs`) | INV-041 |
| Seal a key of the host's choosing to the workload (for example, substitute a training output key), by forging a grant or pointing the workload at another broker | The broker signs every grant (Ed25519 over the header, encapsulated key and ciphertext; the header names the signing key). The workload opens only grants whose signature verifies, and accepts only a signer bound into its attested identity: the training spec's `key_brokers` (broker ID to grant-signing key, part of the spec ID), or, for the FHE workload, `/app/broker-keys` in the measured image. The operator supplies only the broker's address. With any attester other than the development (mock) one, an unpinned broker is refused; all grants of one broker session must carry one signer (`grant.rs`; `crates/encompute-keybroker/src/workload.rs` `acquire_keys`; `crates/encompute-training/src/spec.rs`; `deploy/confidential-space/run-workload.sh`) | INV-182; `a_hardware_workload_refuses_an_unpinned_broker`, `grants_from_two_signers_in_one_session_are_refused`, `only_broker_keys_from_the_attested_identity_are_trusted`, `a_spec_binds_its_key_brokers` |
| Change a training job through its job descriptor (configuration, input adapter, plan, image) | The training configuration comes from the spec; values the descriptor repeats must equal it. The input adapter must be the spec's initial adapter (round 1) or the one the coordinator signed for the previous round. The plan must be the spec's and sample at its rate. The image digest in the worker's evidence comes from its own attestation. The descriptor sets only the round's seed, which the signed evidence records and which does not drive DP-SGD sampling, and the microbatch size, which does not change the result. The evidence commits to the input adapter, the configuration digest and the seed (`python/encompute/torch/cs_worker.py`, `worker.py`; `crates/encompute-training/src/worker.rs`) | `a_worker_trains_only_from_the_previous_recorded_adapter`, `worker_evidence_binds_its_spec_assets_and_attestation`, `test_the_descriptor_cannot_change_the_training`, `test_the_evidence_binds_what_the_worker_trained_from_and_with` |
| Name arbitrary code as the model factory, so the worker runs it after opening the data | The spec validator accepts only the factories the worker image ships (`encompute.torch.models:tiny_classifier`, or `encompute.torch.hf:from_config` with exactly the model package's own `config.json`), with schema-checked arguments, before any key is released. A worker whose own code digest differs from the spec's `code_digest` refuses before it attests (`crates/encompute-training/src/spec.rs` `Architecture`; `python/encompute/torch/worker.py` `check_code`) | `a_spec_names_only_an_allowlisted_factory`, `test_models_build_only_allowlisted_factories`, `test_the_worker_refuses_other_code_before_any_key` |
| Turn on test hooks (update canaries, failpoints) in a production worker | Test hooks are honoured only when the worker's own attestation is development (mock) evidence, whatever the environment says (`python/encompute/torch/worker.py` `development`) | `test_test_hooks_are_off_with_hardware_attestation` |
| Edit a key broker's state file to change what is released to whom (release policies, mode, organization, key versions, revocations) | The state is authenticated with an HMAC under a key derived from the KEK, and a production broker refuses a store that cannot authenticate it (4.8) | `an_edited_state_file_does_not_open`, `a_production_store_must_authenticate_state` |
| Learn an asset's release policy from a refused key request | A refusal tells the caller what its own evidence shows, never the expected spec, policies, artifact or minimum TCB; the full reason goes only to the broker's log (`crates/encompute-attestation/src/policy.rs` `public_denial`; `crates/encompute-keybroker/src/server.rs`) | `public_denials_withhold_expected_values`, `refusals_do_not_reveal_the_release_policy` |
| Substitute the evaluator key or session key in the evidence | Both are in the binding hash that is the token's nonce (`crates/encompute-attestation/src/binding.rs`) | INV-040 |
| Read an individual contribution while running the SecAgg coordinator | Masking (4.4) | INV-052 |
| Exfiltrate plaintext weights, records or gradients from the training workload | Sealed inputs and outputs, bound to spec and attestation (`crates/encompute-training/src/seal.rs`, `worker.rs`) | INV-147, INV-148 (tested deployment) |
| Read secret keys or plaintexts on an evaluator host | The evaluator holds no secret key (4.1) | INV-010, INV-011 |

**Out of scope:**

- Breaking the TEE hardware, side channels against a TEE, or a compromised
  attestation service.
- A workload image that is itself malicious but approved.
- Denial of service, including refusing to run or restarting services.
- Failing a training job: the operator can always withhold or alter its
  job descriptor so that the worker refuses.
- Local modes: `run --mode encrypted` without `--remote` runs client and
  evaluator in one process. Anyone who compromises that process sees both.

### 4.3 Malicious participant

A party in a collaboration: a SecAgg contributor, a data owner in a
training run, or a client of a shared evaluator. It deviates from the
protocol and may collude with other participants.

**Protected assets:** other parties' inputs and contributions; other
parties' privacy budgets; other clients' keys and results on a shared
evaluator.

**Trusted components:** the honest parties' own software; the aggregation
spec that fixes all party keys; for sampled DP-SGD rounds, the attested
worker.

**Assumptions:** colluding participants (with or without the coordinator)
stay within the declared `colluding` bound.

**Prevented or detected:**

| Attack | Enforced by | Evidence |
|---|---|---|
| Learn another party's input from the round | Pairwise and self masks; the threshold `t = max(minimum, ⌊(n + colluding)/2⌋ + 1)` (`crates/encompute-secagg/src/protocol.rs`, `round.rs`) | INV-052, INV-053 |
| Impersonate another party or alter its contribution | Every party message is signed and bound to the round and spec; contribution metadata is checked field by field (`crates/encompute-secagg/src/protocol.rs`, `round.rs`) | INV-050, INV-054 |
| Overflow the aggregate modulus to corrupt it | Quantization overflow is a compile error; clipping is reported (`crates/encompute-ir/src/confidentiality.rs` codec, `crates/encompute-analysis`) | INV-055 |
| Contribute outside the attested worker in a sampled DP-SGD round | Sampled rounds require attested contributors (`crates/encompute-secagg/src/round.rs`) | INV-130 |
| Spend more privacy than budgeted, or double-spend concurrently | Ledger reserve before release, locking, all-or-nothing (`crates/encompute-privacy/src/ledger.rs`, `release.rs`) | INV-063, INV-065, INV-069 |
| Use a program an asset owner did not approve | Owner-signed program authorizations in the trust graph (`crates/encompute-trust/src/authz.rs`, `report.rs`) | INV-102 |
| Declassify or misuse data against its policy | Compile-time policy checks (`crates/encompute-analysis/src/confidentiality.rs`) | INV-030, INV-031, INV-032, INV-033 |
| Run a ciphertext under another client's keys on a shared evaluator | Key-cache isolation (as in 4.1) | INV-171 |
| Replace another client's OpenFHE evaluation keys on a shared evaluator by uploading keys under its key tag | OpenFHE looks keys up by tag alone, in process-wide maps. The shim checks an upload completely before inserting anything, requires the keys inside to carry the tag they are sent under, and binds each loaded tag to the SHA-256 of its key material: an upload naming a tag already loaded from other bytes is refused. Keys registered under key ID K are exactly the material whose SHA-256 is K (`crates/encompute-openfhe/cpp/shim.cc` `load_evaluation_keys`; `crates/encompute-evaluator/src/keycache.rs`) | INV-171; `another_clients_keys_under_the_victims_tag_are_never_used` |
| Crash a shared evaluator with crafted BinFHE bootstrapping keys | The refresh and switching keys are checked against the vetted context (GINX method, dimensions, moduli) before any gate runs (`crates/encompute-openfhe/cpp/binfhe.cc` `bin_load_keys`) | `foreign_bootstrapping_keys_are_refused_before_any_gate` |
| Load a program onto a shared evaluator without a grant for it | With a control plane, the upload's grant must name the program before anything is compiled or loaded; a refused upload changes nothing (`crates/encompute-evaluator/src/server.rs`) | INV-176; `a_refused_program_upload_loads_nothing` |
| Learn which programs other tenants run, or whether their keys are registered | With a control plane, `/v1/info` lists only the program a presented grant names, and the key lookup needs a grant for the program (`server.rs`) | `with_a_control_plane_programs_and_keys_are_not_advertised` |
| Use assets approved for a project before the organization joined it | An asset approval covers the organizations that were active project members when the owner approved it; a later member needs a new approval (`crates/encompute-control/src/ops/assets.rs`; table `asset_approval_members`, migration 0003) | `a_late_joiner_inherits_no_asset_approval` |
| Add an organization to a project without its consent | The project owner's admins invite; the invited organization is a member only once its own admins accept. The answer to an invitation is the same whether or not the organization exists (`crates/encompute-control/src/ops/tenancy.rs`) | `membership_needs_the_invited_organizations_consent` |

**Out of scope:**

- Poisoning or biasing the aggregate: there is no input validation beyond
  clipping and range checks.
- Aborting a round by dropping out or sending bad shares (a round aborts;
  nothing is released).
- What the aggregate itself reveals without DP (for example, the sum and
  two known inputs give the third).
- Differencing across rounds when a party resubmits an unchanged vector to
  rounds with different participant sets.
- A client that encrypts out-of-range values: its own results are wrong;
  no other party's data is affected.
- A targeted denial of service on a shared evaluator: a client that knows
  another client's key tag (it is in every ciphertext) can upload its own
  keys under it first. The victim's upload is then refused until those
  keys are evicted. The victim's results are never computed under the
  wrong keys.
- Program-upload grants are reusable until they expire and are not bound
  to one client.

### 4.4 Malicious coordinator (secure aggregation)

The coordinator relays all round messages, chooses survivor sets, and
computes the aggregate. It may drop, forge, reorder or equivocate, and may
collude with participants up to the declared bound.

**Protected assets:** each honest party's contribution; each asset's
privacy budget (against over-spending and rollback).

**Trusted components:** the parties; the aggregation spec (the PKI); for
DP noise, the coordinator's attestation when the plan requires it.

**Assumptions:**

- At most `colluding` parties collude with the coordinator.
- Each party persists its round state (`--state`) so it never rejoins a
  failed round, and never restores it to an older copy. A `--state`
  restored from an older copy is safe while the coordinator keeps its
  ledger (the coordinator refuses the round, ENC2201). If the ledgers are
  restored to the same point (one backup of a whole single-host
  environment, or a coordinator rolling back to match, with enough
  colluding parties), nothing detects it and spent budget is spent again.
  Keep `--state` out of restorable backups. This is in every version with
  `aggregate join`. From 0.3.6 a party can anchor `--state` outside its own
  failure domain (`aggregate join --state-anchor`): the join then refuses an
  older, forked or other-party copy before it sends anything (ENC2202). The
  anchor is opt-in. It does not help if the anchor is restored together with
  the state, or against whoever administers the anchor or can write
  `--state` (INV-426 to INV-430).
- A budget belongs to an asset ID under one privacy policy, not to the
  records behind it. Owners keep their `--state`: it holds every asset ID
  they have contributed to one ledger, and so to one policy. A program that
  declares the same records under another asset ID, or under another
  policy once every owner has started a new `--state`, opens a new budget
  whose loss adds to the old one (ε and δ sum); Encompute does not track
  the total. The owners decide this, since each runs `aggregate join` with
  the program.

**Prevented or detected:**

| Attack | Enforced by | Evidence |
|---|---|---|
| Recover an honest party's input, alone or with up to `colluding` parties | Threshold rule, signed survivor-set consistency round, reveal only after t matching signatures, never both share kinds for one party (`crates/encompute-secagg/src/protocol.rs`) | INV-052, INV-053 |
| Equivocate on the survivor set (show different sets to different parties) | Parties require t signatures on the same set before revealing (`protocol.rs`, unmask round) | INV-052 (`equivocating_coordinator_learns_nothing`) |
| Rerun a round with other survivors to difference two aggregates | Parties refuse rounds not newer than the last they joined (`crates/encompute-secagg/src/round.rs`) | INV-054 |
| Release with too few contributors | Abort below the threshold and below `minimum` (`protocol.rs`, `round.rs`) | INV-051 |
| Release without noise, or with weaker noise, where DP is declared | The release path always samples noise; weaker mechanisms are not the approved spec (`crates/encompute-privacy/src/release.rs`) | INV-062 |
| Release a budgeted asset's aggregate exactly, with no ledger charge, by declaring the output sealed | A secure-aggregation aggregate is always a release: the protocol unmasks it to the coordinator, which writes it out. A plan with any privacy-budgeted contributor must add DP noise and charge the ledger, whatever the destination. Such a plan without `dp` does not compile, is not a valid aggregation spec, a budgeted party does not join its round, and the coordinator does not release it (`crates/encompute-analysis/src/confidentiality.rs`; `crates/encompute-secagg/src/round.rs`) | INV-062; `a_sealed_budgeted_aggregate_without_dp_is_not_a_valid_spec`, `a_budgeted_party_does_not_join_a_round_without_dp`, `a_sealed_budgeted_aggregate_without_dp_does_not_compile` |
| Release a budgeted asset without a control-plane reservation | With a control plane, every budgeted asset must map to its control-plane asset (`--control-asset`) and hold this round's local reservation before anything is sent or released. The control plane refuses a reservation whose declared sensitivity is below what its own noise and mechanism imply for the ledger's unit (ENC2204) (`crates/encompute-cli/src/aggregate.rs`; `crates/encompute-control/src/ops/assets.rs` `check_reservation`) | INV-186; `unmapped_budgeted_assets_release_nothing`, `a_control_plane_coordinator_needs_every_budgeted_mapping_before_the_round`, `a_reservation_cannot_under_declare_its_sensitivity` |
| Make a party rejoin a round by racing or crashing its state updates | The party's `--state` is updated under an exclusive lock, re-read, only ever raised, and replaced atomically (temporary file, fsync, rename). The last round joined is kept per aggregation spec (`crates/encompute-cli/src/aggregate.rs`) | `concurrent_state_updates_are_never_lost`, `state_is_monotonic_and_per_spec` |
| Rewrite, truncate or roll back a ledger | Hash-chained ledgers; owners holding a later checkpoint detect rollback (`crates/encompute-privacy/src/ledger.rs`). A ledger moved aside, reset or cut short between a round's opening and its release is detected: the join records a receipt only if its checkpoint advances past the one in `--state` and by a reservation and a commit past the ledger shown; otherwise it fails, keeps the round's charge counted and leaves the asset unresolved. A ledger *replaced* by another at least as long as the one shown (its receipt is then at least two entries past it) is not detected, equal-length replacements included, which are recorded, not detected: its receipt advances, so the join records it, and later rounds must extend the substitute. What is prevented is that it erases a charge to the owner's own asset: every round's charge stays pending in `--state` and is counted at each later join unless the ledger shown holds that round's own reservation with the same charge, so the owner's budget counts every round it sent input to, whatever ledger it is shown (`crates/encompute-cli/src/aggregate.rs`) (ENC-SF-2026-414). Residual: the party checks that the receipt's checkpoint advances, not that the new entries chain from the ledger shown, so the coordinator's ledger and the receipts' cumulative epsilon can then understate the spend, and only the owner's `--state` holds the full count | INV-066, INV-067, INV-206; `a_receipt_from_a_longer_substitute_ledger_leaves_every_round_counted`, `a_receipt_from_another_ledger_than_the_one_shown_is_refused_and_left_unresolved` |
| Fork a ledger (copy the ledger directory, serve a round on each copy at the same time) so that each copy, and each party's state, counts only one of the charges | A join holds the party's `--state` lock from reading the ledger checkpoints, through the round, until the new checkpoints are written: a second join with the same state waits and then refuses the copy that does not extend them (ENC2202). A ledger at a recorded sequence number with another root is refused as forked, and a round's checkpoints are recorded only by compare-and-set on the ones the join checked. A round's charge is written to `--state` just before the party's masked input is sent and is never dropped, so a round released on one copy and not counted on another still reduces the budget (`crates/encompute-cli/src/aggregate.rs`; `ledger.rs`) (GHSA-j974-rrjp-mqwq, ENC-SF-2026-414) | INV-206; `concurrent_joins_on_a_forked_ledger_never_release_an_uncounted_round`, `a_join_that_fails_after_contributing_leaves_its_charge_counted`, `a_receipt_from_another_ledger_than_the_one_shown_is_refused_and_left_unresolved`, `a_forked_checkpoint_is_refused_and_an_older_one_never_recorded`, `a_round_is_recorded_only_over_the_checkpoints_it_checked`, `a_forked_ledger_is_refused_and_named` |
| Forge a privacy receipt or aggregation receipt | Ed25519 signatures over every field (`release.rs`, `round.rs`) | INV-068, INV-054 |
| Run unattested where the plan requires an attested coordinator | Parties check the coordinator's attestation at join (`round.rs`) | INV-043 (`attested_coordinator_round`), INV-112 |

**Out of scope:**

- **Correctness of the aggregate.** The coordinator can release a wrong
  aggregate or abort. The aggregation receipt shows who contributed under
  which spec, not that the sum is right.
- **Seeing the sum before noise.** DP is central: the coordinator sees the
  unmasked sum and is trusted to add noise, as far as its attestation
  (bound to the privacy policy) goes.
- Coordinator broadcasts (key lists, survivor lists, unmask requests) are
  not signed by the coordinator. Protection rests on the party-signed
  contents.
- Timing side channels of noise sampling.
- **Exact control-plane charges.** The control plane does not hold the
  release's codec, so it bounds a reservation's charge instead of
  recomputing it. The reservation's `noise_multiplier` and
  `sampling_rate` are the coordinator's own declaration.

### 4.5 Compromised user account

An attacker holds a valid OIDC session (token) of a user in one
organization, with that user's roles.

**Protected assets:** other organizations' projects, assets, policies,
jobs, ledgers, trust reports, key references and audit records; keys held
by key brokers; FHE plaintexts.

**Trusted components:** the OIDC provider; the control plane's
authorization code; the key brokers; the clients' own verification.

**Assumptions:** tokens are short-lived; the organization's admins
disable the user (`POST /v1/organizations/{id}/users/{user}/disable`).

**Prevented or detected:**

| Attack | Enforced by | Evidence |
|---|---|---|
| Read or use another organization's resources without a collaboration grant | Membership and role checks on every route, SQL filters on organization IDs (`crates/encompute-control/src/authz.rs`, `ops/*.rs`) | INV-156 |
| Use a forged, expired, not-yet-valid, over-long, wrong-audience or wrong-issuer token, or an HMAC token against an OIDC issuer | Signature against the issuer's JWKS, issuer, audience, expiry, `nbf`, asymmetric algorithms only; `iat` is required and not in the future, and `exp - iat` is at most `ENCOMPUTE_MAX_TOKEN_LIFETIME_SECS` (default 86400) (`crates/encompute-control/src/authn.rs`) | INV-156 (`credentials_are_checked`), INV-164; `identity_tokens_have_bounded_lifetimes` |
| Use a development token in production | Refused in configuration, at start and per token (`config.rs`, `authn.rs`). `ENCOMPUTE_ENV` must be `production` or `development`; unset or any other value refuses to start | INV-164; `unset_or_misspelt_environment_refuses_to_start` |
| Approve its own policy, or meet four eyes alone with a second key | Four eyes: the approver is a different person holding `security_admin` in the project owner's organization; the author must be a person too. Service accounts cannot hold `security_admin`, propose or approve (`crates/encompute-control/src/ops/policies.rs`, `ops/tenancy.rs`) | `every_route_authenticates_authorizes_and_isolates`, `policy_four_eyes_are_two_people_of_the_projects_owner` |
| Keep a grant after it is withdrawn | Every grant has an audited API revocation, effective from the next request: disable a user (`POST /v1/organizations/{id}/users/{user}/disable`), remove a role (`POST /v1/organizations/{id}/memberships/remove`), remove a project member (`POST /v1/projects/{id}/members/remove`), withdraw an asset approval (`POST /v1/assets/{id}/approvals/withdraw`). Jobs not yet started that lose the grant fail (`crates/encompute-control/src/api.rs`, `ops/tenancy.rs`, `ops/assets.rs`) | `every_grant_can_be_withdrawn_through_the_api` |
| Register a key broker under another organization's broker ID, to receive its assets' revocations | An asset's key messages go to, and are accepted from, only a key broker owned by the platform or by the asset's organization (`ops/tenancy.rs`, `ops/assets.rs`, `ops/jobs.rs`) | `a_tenant_cannot_squat_another_organizations_key_broker` |
| Obtain an asset key | Key release depends on attestation, not on the control plane (`crates/encompute-keybroker`) | INV-041 |
| Make a job's trust report say trusted | Reports are rebuilt from signed evidence (`crates/encompute-control/src/ops/jobs.rs`) | INV-165 |
| Keep using a revoked asset | Revocation fails queued jobs, refuses new submissions and destroys broker keys | INV-161 |

**Out of scope:**

- Anything the account's roles allow. For example a `data_owner` can
  approve its own assets for projects and spend their budget; an
  `ml_developer` can submit jobs; an `organization_admin` can add users
  and service accounts.
- A compromised identity provider.
- **Issuers are not bound to organizations.** An organization admin can
  register an identity (issuer and subject) that another organization
  intends to onboard, and `create_user` answers a taken identity with a
  conflict, which tells the caller it exists.
- Token revocation before expiry. A disabled user is refused, but a valid
  token for an active user works until it expires. A signing key removed
  from the provider's JWKS stays trusted until the control plane refetches
  the key set, which it does only when a token names an unknown key (at
  most once a minute), or restarts.

### 4.6 Database attacker

The attacker can read and write the control plane's PostgreSQL database,
and restore old backups. It does not hold the control plane's signing key
or the state anchor.

**Protected assets:** privacy spending; the audit trail; the integrity of
trust decisions. Confidentiality of keys and data holds because the
database holds none.

**Trusted components:** the state anchor (outside the database); the
control plane's signing key; the signed evidence (receipts, grants,
commitments, plans); the key brokers.

**Assumptions:** the anchor is stored where this attacker cannot write it
(for example OpenBao KV). A directory anchor on the same host or volume
as the database, or backed up with it, gives no protection against a
rollback.

**Prevented or detected:**

| Attack | Enforced by | Evidence |
|---|---|---|
| Read keys, plaintext data, weights or input values | The database holds identifiers, digests and wrapped-key references only; audit records carry no payloads (`crates/encompute-control/src/audit.rs`) | INV-162 |
| Edit records so a job looks trusted | Trust reports are rebuilt from signed evidence and trusted keys on every request (`ops/jobs.rs`) | INV-165 |
| Restore an older database to undo privacy spending or audit events | Startup compares the database with the signed anchor and refuses a rollback until an operator freezes the affected ledgers (`crates/encompute-control/src/control.rs`, `anchor.rs`) | INV-159, INV-160 |
| Roll a ledger or the audit chain back while the service runs, so that the fork is later anchored | The anchor only records a ledger checkpoint or audit root that extends the anchored one. A spend on a ledger that no longer extends the anchor is refused at once (ENC2202, PRIVACY STATE ROLLBACK), and an audit checkpoint over a chain that does not extend the anchored root is refused (AUDIT STATE ROLLBACK); both raise `encompute_state_rollback_total` (`ops/assets.rs` `privacy_spend`, `control.rs` `checkpoint_audit`, `anchor.rs`) | INV-160, INV-162; `online_ledger_rollback_is_refused_and_never_anchored`, `online_audit_rollback_is_never_reanchored` |
| Erase a spend, or rewrite a new ledger's genesis, between the call's commit and its anchoring, so that the call is acknowledged and the state is forgotten (0.3.0 and the 0.3 candidates did not prevent this; fixed in 0.3.3, ENC-SF-2026-326, ENC-SF-2026-329) | The call takes the checkpoint of what it committed (the entry it appended, the entry a duplicate answer returns, or the hash of the new ledger's whole genesis, budget included). Under the anchor's lock the ledger must still extend that checkpoint, or the call fails with ENC2202 and is not acknowledged; what the anchor records is that checkpoint, not whatever the database shows. A client may see ENC2202 for a spend whose entry was erased, and retrying is correct. A creation whose genesis was rewritten also anchors the genesis it committed, so the rewritten ledger cannot be spent on (`control.rs` `anchor_committed`, `ops/assets.rs` `privacy_spend`) | INV-160; `spend_erased_in_the_window_is_not_acknowledged`, `duplicate_answer_erased_in_the_window_is_not_acknowledged`, `repeated_erase_in_the_window_does_not_defeat_the_cap`, `genesis_rewritten_in_the_window_is_not_acknowledged` |
| Unfreeze a frozen ledger, by a database update or by restoring a backup and running recovery again | Frozen ledgers are recorded in the anchor. A spend on one is refused (ENC2201) whatever the database says; startup refuses a database in which it is unfrozen (FREEZE STATE ROLLBACK); recovery freezes it again (`ops/assets.rs`, `control.rs`) | `a_frozen_ledger_stays_frozen_whatever_the_database_says` |
| Restore a database to undo a revocation, a disabled service account or user, a cancelled or failed job, a withdrawn asset approval, an organization leaving a project, or a removed role | These transitions are anchored before they are acknowledged. Startup refuses a database that undoes one (REVOCATION, SERVICE ACCOUNT, USER, JOB, APPROVAL, MEMBERSHIP or ROLE STATE ROLLBACK); recovery re-applies them (`anchor.rs`, `control.rs`). A role granted again after its removal is a new membership, never the anchored one | INV-178; `restore_and_recovery_keep_disables_and_cancellations`, `restore_and_recovery_keep_withdrawn_approvals`, `restore_and_recovery_keep_a_left_project_left`, `restore_and_recovery_keep_a_removed_role_removed` |
| Undo a revocation, disable, cancellation, withdrawal, project leave or role removal between the call's commit and its anchoring, so the call is acknowledged and the transition forgotten (0.3.0 and earlier 0.3.1 builds did not prevent this; fixed in 0.3.3, ENC-SF-2026-411) | The call anchors the IDs its own transaction wrote, then checks the database as at start-up over them; a transition the database no longer holds fails the call with ENC2202 and the alarm, and the anchor keeps it (`control.rs` `anchor_negatives`, one call per path in `ops/assets.rs`, `ops/tenancy.rs`, `ops/jobs.rs`) | INV-178; `crates/encompute-control/tests/anchor_negatives.rs` |
| Insert, or leave, a privacy ledger the anchor holds no genesis for (an unacknowledged creation, a row the writer inserted) with a budget of its own, so spends are accepted on it (0.3.0 and earlier 0.3.1 builds did not prevent this; fixed in 0.3.3, ENC-SF-2026-412) | A spend on a ledger the anchor holds no checkpoint for (and did not freeze) is refused with ENC2202 ("is not anchored"). The process that committed a creation whose anchoring failed anchors the checkpoint it computed on its next tick (after checking the database still holds it); otherwise the operator runs `encompute-control anchor-ledgers`, audited. `encompute_unanchored_ledgers` and a log line alarm at start-up and every tick (`control.rs` `anchor_unanchored`, `anchor_pending_genesis`, `ops/assets.rs` `privacy_spend`) | INV-160; `anchor_genesis.rs`, W15 |
| Revert a revocation, disable, cancellation, withdrawal, project leave or role removal the anchor already holds, while the service runs, to get the operation it denied (0.3.0 and earlier 0.3.1 builds did not prevent this: the check ran at start-up only; fixed in 0.3.3, ENC-SF-2026-413) | Before every request and on every tick, the database is checked against every anchored negative (`Control::enforce`); a mismatch raises the alarm and latches the control plane (ENC2202 on every request, `/ready` 503) until restart. The check is never skipped or throttled, and a check that cannot complete (a lock held past 5 s) fails the request. Window: no request skips the check; the transactional revalidation (`ops::revalidate`) narrows the gap between the check and the effect but does not close or bound it; see the limits below (`control.rs`, `api.rs`) | INV-178; `anchor_live.rs` |
| Make a key broker destroy a key for a revocation that a restore then forgets | A key broker receives an asset's revocation only after the anchor records it (`ops/delivery.rs`) | `broker_revocation_is_delivered_only_once_anchored` |
| Stop a waiting key revocation, or have an old one sent again to destroy a newer key | The signed audit events say which revocations wait and which were delivered, not the outbox. One missing from the outbox is reported after five minutes. One whose address there was changed is reported and not sent. One recorded as delivered, or that was not waiting at the upgrade, is not sent. One whose key another active asset uses is held back and reported. An asset shown as revoked without a signed event is revoked in full; an unsigned event from before 0.3.7 counts only when the state anchor held the revocation before signing began; what the background work later copies from the asset's row does not count (`revoked_unrecorded`). A signed event counts only with one that says what became of the key. When its row does not show the key it was registered with, or shows one for an asset registered without, no broker is told and the wait is reported. The events are anchored with the revocation, or in the next background round when that fails, also after a restart. When the events are lost, a recovery applies the revocation again, or names the asset if its row is gone, and leaves every waiting key to an operator, as does every later recovery. One that only a row showed is named and not sent (`ops/delivery.rs`, `control.rs` `recover`). Residual: a deleted message is reported, not sent again; the address is the one `service_accounts` had at the revocation (or the first it has later, if it had none), and the broker's answer is not signed, so a writer who changed that address first receives the message, which then counts as delivered. For an asset registered before 0.3.7, or whose registration a recovery lost, the key's name is known from its row only | INV-193; `a_revocation_taken_out_of_the_outbox_is_still_reported`, `a_planted_message_does_not_keep_a_revocation_back`, `a_delivered_revocation_is_not_sent_again`, `a_revocation_does_not_destroy_the_key_of_a_newer_asset`, `an_upgrade_sends_only_what_was_waiting`, `a_revocation_is_not_sent_to_another_address`, `a_revocation_without_an_address_waits_for_one`, `a_waiting_revocation_cut_off_while_stopped_stops_the_start`, `a_recovery_does_not_destroy_the_key_of_a_newer_asset`, `a_recovery_of_an_old_backup_names_what_waits`, `deliveries_that_hang_are_named`, `the_first_delivery_checks_the_address`, `a_revocation_without_an_address_is_not_given_one_by_its_row`, `a_changed_asset_does_not_keep_its_revocation_from_the_broker`, `an_asset_hidden_for_a_moment_keeps_its_key`, `a_checkpoint_missed_at_a_revocation_is_made_soon`, `an_asset_without_a_key_is_not_given_that_of_another`, `a_recovery_finds_a_revocation_whose_events_were_lost`, `a_recovery_names_old_revocations_it_cannot_judge`, `a_planted_old_event_does_not_stand_for_a_revocation`, `a_restart_does_not_forget_an_owed_checkpoint`, `a_replacement_registered_at_once_keeps_its_key`, `a_recovery_before_the_first_start_revokes_nothing_nobody_revoked`, `a_second_recovery_leaves_the_key_to_an_operator_too`, `an_asset_revoked_by_its_row_only_is_named` |
| Edit, delete or reorder audit events up to the last anchored checkpoint | Hash chain, signed checkpoints, anchored root (`audit.rs`) | INV-162 |
| Plant an audit event the control plane did not write, correctly chained, so that the next checkpoint signs and anchors it (0.3.6 and earlier did not prevent this; ENC-SF-2026-416) | The control plane signs each event with its own key over the service, position, previous hash and whole event. Start-up, checkpoints, the background tick and recovery refuse an unsigned or badly signed event after the anchored one, and never sign one to repair it. The anchor holds the position and hash of the last event written before events were signed, taken from the rows that were checked and asked for at every start (`audit.rs`, `control.rs`) | INV-162; `audit_forgery.rs` |
| Rewrite the audit events from before 0.3.7, or add to a restored backup of them, and have the operator's recovery accept it | Recovery accepts unsigned events only up to the anchored position and with the anchored hash, or when a signed checkpoint covers them, or when the operator names the backup's last event by position and hash (`control.rs` `unsigned_audit`) | INV-162; `a_recovery_refuses_a_rewritten_old_history`, `a_recovery_refuses_a_backup_filled_up_with_new_events` |
| Drop, remove or change audit events while the service runs | An operation whose event the database does not store fails. The process remembers every event it wrote until it has checked that the chain holds it, and goes over the whole chain again about once a minute. A mismatch raises the rollback alarm and stops checkpoints. `/ready` names suppressed events until the next start | INV-162; `suppressed_events_and_a_slow_check_are_named`, `an_operation_whose_event_is_dropped_does_not_happen`, `an_event_removed_before_any_check_is_noticed`, `an_event_kept_out_of_the_chain_by_a_view_is_noticed`, `checked_events_changed_while_running_are_found` |
| Silence the running checks: make an event unreadable, slow a query down, hold a lock | An unreadable event is a broken chain. The checks have time limits, a panic ends one task and not the thread, and a pass that fails to read a range waits there. `/ready` answers 503 when the checks make no progress for five minutes | INV-162; `an_unreadable_event_is_a_broken_chain`, `a_stuck_background_check_makes_the_service_not_ready`, `a_range_that_fails_to_read_does_not_count_as_checked` |
| Damage one event, or slow the audit query down, to stop the other background work or the requests | Each task runs by itself: with a damaged event jobs are still scheduled, revocations anchored and key brokers told. The chain is read under a time limit and without the anchor's lock. `/ready` answers 503 and names `audit_chain` | INV-162; `one_damaged_event_stops_nothing_but_the_checkpoints`, `a_slow_audit_query_does_not_block_requests`, `a_hanging_key_broker_does_not_hold_up_the_others` |
| Put checkpoints off, so that more of the newest events can be cut while the service is stopped | A checkpoint is due by the events the process checked or wrote, whatever the database says of its head. One that cannot be made for five minutes makes `/ready` answer 503 | INV-162; `checkpoints_cannot_be_stopped_quietly` |
| Destroy signatures, so that genuine events look forged and no backup can be recovered | The running pass and every start verify all signatures. Recovery keeps an event whose signature is gone only when the anchor or a signed checkpoint covers it, and marks it | INV-162; `a_destroyed_signature_is_noticed_and_does_not_block_recovery` |
| Cut or rewrite a restored backup before or while the operator recovers it | Recovery holds the chain's lock from its check to its first event, requires the event named with `--audit-head`, links its events only to the chain it checked, and checks all of it again before it writes the anchor | INV-162; `a_recovery_holds_the_chain_to_the_audit_head_it_is_given`, `a_history_rewritten_during_a_recovery_is_refused`, `a_chain_cut_during_a_recovery_is_refused` |
| Put text into an audit event that looks like another event on the operator's screen | `encompute audit list` escapes control characters and prints the signature's status before any database text | INV-162; `database_text_cannot_leave_its_place_in_an_audit_line` |

**Remaining limits:**

- **An erase after the anchor holds the entry** is detected at the next
  spend and at start (fails closed: the service refuses the ledger until an
  operator recovers). It denies service; it does not forget spending.
- **The anchor restored together with the database** forgets the spending
  since the backup (see the anchor assumption above).
- **Before 0.3.3** a database writer who changed the ledger in that window
  between a call's commit and its anchoring left the call acknowledged and
  the change unnoticed, in a deployment whose anchor the writer could not
  reach. Whether it was used against a deployment cannot be told from the
  audit trail alone, which still records the spend.
- **A ledger the anchor holds no genesis for refuses spends**
  (ENC-SF-2026-412, fixed in 0.3.3). Before 0.3.3 its genesis was accepted
  as the database showed it. Residuals: the operator step that anchors such
  a ledger trusts the database for it (the operator compares the genesis
  with the owner's records first; it is audited); the cap exists outside
  the database only once the anchor holds it. Nothing signed by the owner
  binds the cap in 0.3.
- **A transition reverted after the anchor holds it** (ENC-SF-2026-413,
  fixed in 0.3.3) is found by the next request or background tick and
  latches the control plane. What remains: a request already past its
  check when the writer reverts can finish (the operations that call `ops::revalidate`
  (see `docs/security-findings.md`, ENC-SF-2026-413, for the list and the exceptions) re-read their authority inside their own transaction after locking the rows,
  which narrows the gap between the check and the effect; it does not close
  it or bound how long a request can be held before its transaction takes
  its locks); the check runs on every request
  at every anchor size (about 18 ms at the 1 MiB anchor limit), and a
  writer's lock or a slow anchor write only delays the request, never
  skips the check; a transition
  whose own acknowledgement was refused in its window is tolerated until its
  retry commits it. The latch denies service by design: a writer who can
  revert a row can stop the control plane (it already could by deleting
  rows). The key broker's revocation message is a database row a writer can
  delete. 0.3.3 does not claim to eliminate rollback risk: the anchor
  restored together with the database, and compromise of the anchor's or
  the signing key's custody, remain out of scope.
- A creation whose genesis is rewritten in that window leaves the asset
  registered with a ledger the anchor refuses: no spend is accepted on it,
  and start-up refuses the database until an operator's recovery freezes it.
  Its name is taken, so the asset is registered again under another name.

**Out of scope:**

- Denial of service; hiding jobs from their owners.
- **Authorization changes by a database writer.** Roles, memberships,
  service accounts and approvals live in the database, and only their
  security-negative transitions (revocations, disables, frozen ledgers,
  cancelled and failed jobs, withdrawn approvals, removed project
  memberships, removed roles) are anchored. A database attacker can grant
  itself any role and act as the control plane would. It still cannot
  decrypt, release a key or forge a receipt.
- **More than one control-plane process per anchor.** Updates are
  compare-and-set, and a process that loses the race reloads and
  re-applies, but only one replica per anchor is supported. The anchor is
  rewritten whole on each update, and its sets of ended jobs, withdrawn approvals, removed project
  memberships and removed roles grow without bound.
- Removing the newest audit events, after the last anchored checkpoint (one
  every 100 events by default, `ENCOMPUTE_AUDIT_CHECKPOINT_EVERY`), while the
  service is stopped.
- Someone who owns the database tables can always hide data or stop the
  service: for example, show auditors fewer events than the control plane
  checks, or events without a valid signature changed, or plant a row after the
  newest audit event so that nothing more can be recorded. What they cannot do undetected is forge an audit event, or undo a
  confirmed revocation or spend, apart from the cases listed here.
- Audit events written before 0.3.7: they are not individually signed, and a
  checkpoint over them does not prove who wrote them.
- The audit event of an operation that was rolled back, copied out of its
  transaction by someone who controls the database: its signature is valid,
  because the control plane wrote it.
- Reading the database traffic: the control plane's PostgreSQL connection
  is plaintext unless `sslmode` is set in the connection string
  (`crates/encompute-control/src/pgtls.rs`). `sslmode=verify-full` with
  `sslrootcert` defeats an attacker on the network; any weaker setting
  does not, and production mode warns about it (0.4 will refuse it). Run an
  unverified database connection on a trusted network.

### 4.7 Message transport attacker

The attacker sits between services, or runs the message broker or a
proxy. It can read, drop, delay, duplicate, reorder and replay traffic.

**Protected assets:** integrity and authenticity of requests, messages,
grants and receipts; single application of security-sensitive effects;
FHE plaintexts; SecAgg shares.

**Trusted components:** the senders' and recipients' signing keys; the
pinned control-plane key on evaluators and brokers.

**Assumptions:** TLS runs in front of every service when confidentiality
of metadata, bearer tokens and ciphertexts in transit matters. The
services themselves speak plain HTTP (`tiny_http`), and so does the Compose
deployment.

**Prevented or detected:**

| Attack | Enforced by | Evidence |
|---|---|---|
| Forge or alter a service request | Ed25519 over method, path, sender, recipient, timestamp, nonce and body hash (`crates/encompute-verification/src/service.rs`) | INV-156 (`credentials_are_checked`) |
| Repeat a query parameter so that the signed request and the request the recipient acts on differ | The signature covers the sorted query, so every verifier refuses a request target that names a parameter twice, even when it was signed (`service.rs` `repeats_a_query_parameter`) | `signed_requests_bind_everything`, `duplicate_query_parameters_are_refused` |
| Replay a service request to the control plane | ±300 s window and a nonce store in PostgreSQL. A nonce is kept until the request could no longer be accepted, plus a margin (`max(now, timestamp) + 300 s + 60 s`), by the control plane's own clock (`crates/encompute-control/src/authn.rs`) | INV-156; `nonces_outlive_their_acceptance_window` |
| Duplicate, reorder or replay messages and job submissions | Signed messages with expiry; idempotent consumers; idempotency keys for jobs (`service.rs`, `ops/jobs.rs`, `ops/assets.rs`) | INV-158 |
| Forge a job grant, or reuse it for another evaluator or program | Signed by the pinned control-plane key; checks evaluator, program and expiry; the control plane starts a job only once (`service.rs` `JobGrant::verify`, `ops/jobs.rs`) | INV-163 |
| Alter ciphertexts or results in transit | Receipts bind the exact request and response bytes; the client verifies before decrypting | INV-020, INV-021 |
| Read or alter SecAgg shares | Shares are encrypted end to end between parties (ChaCha20-Poly1305) and every party message is signed (`crates/encompute-secagg`) | INV-050, INV-054 |
| Read a released key in transit | HPKE sealing to the attested session | INV-041 |

**Out of scope:**

- Confidentiality of anything sent over plain HTTP: bearer tokens,
  metadata, and ciphertexts (ciphertexts leak nothing about values, but
  their size and timing are visible).
- The key broker keeps its replay cache for control-plane messages in
  memory, so it is empty after a restart.
- The first contact with an evaluator when the client pins its key on first
  use (a direct remote run): an attacker on that first connection can get
  its own key pinned. Pass `--trust-evaluator` to avoid this. Jobs a
  control plane schedules never pin on first use (section 5).
- Dropping or delaying traffic.

### 4.8 Artifact storage attacker

The attacker controls where artifacts and state files are stored:
compiled `.encompute` artifacts, sealed models, datasets, adapters and
checkpoints, ledgers, trust bundles, receipts and model packages.

**Protected assets:** keys (never in artifacts); confidentiality of sealed
assets; integrity of what is loaded; privacy state.

**Trusted components:** the loaders' checks; the IDs bound elsewhere
(signed approvals, receipts, attestation policies, anchors).

**Assumptions:** the program text (`program.eir`) and the compiler version
are the root of an artifact's identity. Owners approve program IDs, and
attestation policies name artifact or code digests.

**Prevented or detected:**

| Attack | Enforced by | Evidence |
|---|---|---|
| Find keys in an artifact | Artifacts never contain key material (`crates/encompute-runtime/src/artifact.rs`) | INV-005 |
| Tamper with a plan, parameters or policy inside an artifact | The loader recompiles `program.eir` and requires every file to match byte for byte (`artifact.rs`) | INV-005, INV-033 |
| Replace the program itself | The program ID changes: owner approvals, receipts and attestation policies no longer match | INV-102, INV-040 |
| Read or alter sealed models, datasets, adapters or checkpoints | ChaCha20-Poly1305 sealing bound to project, asset and digest (`crates/encompute-training/src/seal.rs`) | INV-147 |
| Roll a checkpoint back, or swap another run's checkpoint | Checkpoints bind project, run, spec, policies and ledger positions (`crates/encompute-training/src/checkpoint.rs`) | INV-123 |
| Edit, truncate or roll back a ledger file | Hash chain and checkpoints (`crates/encompute-privacy/src/ledger.rs`) | INV-066, INV-067 |
| Edit a trust bundle | The report rebuilds the graph from the signed evidence (`crates/encompute-trust/src/report.rs`) | INV-101 |
| Swap files in a model package, or smuggle pickled or remote code | Content-addressed packages; only safetensors, configuration and tokenizer files (`python/encompute/torch/hf.py`, `crates/encompute-training/src/hf.rs`) | INV-136, INV-137, INV-138 |
| Edit a key broker's state file (`broker.json`): release policies, mode, organization, key versions, revocations | Every field is covered by an HMAC-SHA256 under a key derived from the KEK by HKDF-SHA256 (domain `encompute.broker-state.v1`; formula in [protocols.md](../security-review/protocols.md), section 6); each save raises `generation`. An edited file does not open. A state without a MAC (written by 0.3.0-rc.3 or earlier) opens only through the owner's explicit `encompute keys upgrade-state --confirm`; a production broker refuses a store that cannot authenticate state (`crates/encompute-keybroker/src/lib.rs`, `store.rs`, `root.rs`) | `an_edited_state_file_does_not_open`, `an_unauthenticated_state_needs_its_owner_to_upgrade_it`, `a_production_store_must_authenticate_state`, `owner_changes_are_reauthenticated_and_generations_advance` |

**Out of scope:**

- Deletion and availability.
- **Rolling a key broker's state back to an older authenticated copy.** A
  writer without the KEK can only stop the broker, or replace its state
  with an older copy the broker itself wrote. That copy still holds keys
  revoked since, so it undoes those revocations. Detecting it needs the
  generation anchored outside the file (in the KMS or the control plane),
  which is not built. Revocation does not rotate the KEK, so old state
  files and the unchanged KEK still yield revoked keys (no
  crypto-shredding). Keep broker backups access-controlled.
- Confidentiality of artifacts: program structure, public weights, shapes
  and declared ranges are not encrypted.
- The artifact manifest is an unkeyed SHA-256 list, not a signature. Its
  protection comes from the recompilation check and from the IDs bound
  elsewhere.
- `secret.key` on the client is not encrypted at rest unless the client
  asks for it: since 0.3.6, `encompute keys generate --encrypt` or `keys
  encrypt` seals it under a passphrase (Argon2id, ChaCha20-Poly1305). That
  protects a stolen disk or backup, not a running client or anyone who can
  read its passphrase (see [cryptography.md](cryptography.md), section 3).
  Storage of the client's key directory is the client's responsibility.

## 5. Conditions the deployment must uphold

1. **Decrypted results are never returned to the evaluator.** CKKS is not
   IND-CPA-D secure (Li and Micciancio, 2021): an evaluator that sees
   decryptions of ciphertexts it computed can recover the secret key.
   Encompute adds no noise flooding. The same rule applies to exact
   programs, where decryption failures are negligible but not zero.
2. **Inputs lie within their declared ranges.** The client checks this
   before encrypting (ENC1102). Approximations are fitted to the range and
   overflow proofs assume it.
3. **TLS in front of every service.** Evaluators, the control plane, key
   brokers and SecAgg coordinators speak plain HTTP. Since 0.3.6 two
   outgoing connections can use TLS themselves: the control plane's
   PostgreSQL client and the key broker's OpenBao or Vault client (and the
   state anchor's), with a private CA and client certificates.
4. **The state anchor lives outside the database's failure domain** and
   outside its backups.
5. **Production mode everywhere.** Development tokens, mock attestation,
   development key stores and development root keys are refused only in
   production mode (INV-164).
6. **Pin evaluator and coordinator keys out of band** (`--trust-evaluator`,
   `--coordinator-key`). For jobs a control plane schedules, every client
   that decrypts (CLI `encompute jobs run`, the Python SDK, the native SDK)
   checks the evaluator receipt key the control plane names against the
   client's own pin set: `--trust-evaluator KEY` (repeatable),
   `ENCOMPUTE_TRUSTED_EVALUATORS`, or `trusted_evaluators=` in the SDK. A
   key outside the set is refused before anything is sent to the
   evaluator (ENC2607); a set that is present but empty refuses every
   evaluator. With no pin at all the job is refused (ENC2605) unless the
   explicit development opt-out is given (`--allow-unpinned-evaluator`,
   `allow_unpinned_evaluator=True` or
   `ENCOMPUTE_ALLOW_UNPINNED_EVALUATOR=1`), which is itself honoured only
   under an explicit `ENCOMPUTE_ENV=development` and refused when it is
   unset or anything else (`crates/encompute-runtime/src/remote.rs`
   `trusted_evaluators`, `crates/encompute-cli/src/control.rs`,
   `python/encompute/client.py`).

## 6. What the evaluator always learns

- Program structure: operations and their order.
- Public constants: weights, polynomial coefficients.
- Input and output shapes, and declared input ranges.
- Timing and ciphertext sizes. They depend on the program and the declared
  ranges, not on input values.
- For exact programs, which scheme was chosen (BinFHE or BGV) and the
  circuit's size.

Values are never revealed, including the outcome of comparisons and
selections. Hiding the model itself (encrypted weights) is out of scope.

The evaluator binary statically links all of OpenFHE, including OpenFHE's
own key-generation and decryption routines. It contains no Encompute
key-generation, encryption or decryption code, and it never receives a
secret key, so it cannot decrypt.

What the evaluator holds:

- CKKS programs: the relinearization key and the rotation keys for the
  plan's rotations.
- BinFHE programs: the bootstrapping (refresh) key and the key-switching
  key.
- BGV programs: the relinearization (evaluation multiplication) key.

## 7. Not covered anywhere

- A formal proof of Encompute, or of the composition of its mechanisms.
- Side channels on the client, the evaluator, the sampler or OpenFHE.
- Malicious-evaluator integrity outside the research re-execution proof.
- FHE key rotation and threshold decryption.
- Output integrity of secure aggregation.
- Noise added by a coordinator that is not attested (central DP).
- Poisoning of training or aggregation.
- Denial of service.
- Full independence of the plan validator: it recomputes the program's
  semantics and applies its own floor of core requirements, but its
  exact-equality check still uses the planner's own derivation.
