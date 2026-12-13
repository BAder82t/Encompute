# Confidential cross-agency computation

> **Status: unreleased development on `main` (version `0.4.0-rc.1`; no
> `v0.4.*` tag or release exists). Its security remediation is still in
> progress. It has had no independent external security review and is not
> claimed production-ready.** It is
> not part of the stable 0.3 release (v0.3.3). Features, names and formats may still
> change before 0.4.0. Parts of this page describe designs that are not
> built; what is built on `main` is listed under "Status in
> 0.4.0-rc.1" below.

Encompute lets public institutions compute across organizational
boundaries without centralizing sensitive data. Each institution retains
ownership and key control, authorizes specific purposes, and receives
signed, auditable evidence of what was authorized, the execution claims
made, and what was released.

In short: compute across institutions without pooling sensitive records.

## Who this is for

Public bodies that need an answer depending on records several of them
hold, and that cannot, or should not, copy those records to one place. For
example:

- a benefits agency that needs to know whether an applicant meets a rule
  that depends on tax and residency records held elsewhere;
- regional health authorities that want joint weekly statistics without
  sending each other case-level data;
- several institutions that want to improve a shared model without any of
  them seeing the others' training data.

## Four collaboration patterns

| Pattern | What is computed | Mechanism | What is released |
|---|---|---|---|
| **1. Exact eligibility** | A rule over one person's records held by several institutions | Exact encrypted computation (OpenFHE Boolean circuits), with a declared record-linkage policy | A single yes/no, or a small bounded category, to the one authorized institution |
| **2. Encrypted statistics** | Totals, rates or distributions over several institutions' data | Encrypted arithmetic, with differential privacy applied before release | Noisy aggregates, within a privacy budget |
| **3. Multi-institution secure aggregation** | Sums of per-institution local results | Secure aggregation with a minimum number of contributors, plus differential privacy | Only the combined, noised result; no single contribution |
| **4. Confidential model collaboration** | Fine-tuning a shared model | Confidential fine-tuning, with each owner's keys at the owner's own key broker | A model adapter or update, as a derived artifact with its own release rules |

Patterns 2 and 3 need no new cryptography and are expected to be available
first. Pattern 1 needs record linkage and a multi-party key model that will
go through external cryptographic review before they ship. Pattern 4 builds
on the existing confidential fine-tuning.

## What each institution retains

- **Its data.** Records stay with the institution that holds them. Other
  parties receive ciphertexts, masked contributions or nothing, depending
  on the pattern. The released result is the only thing decrypted, and only
  for its authorized recipient.
- **Its keys.** Each institution's keys stay in its own key management
  system, released only by its own key broker. There is no shared project
  key and no central master key. The platform operator holds no key that
  protects data.
- **Its authorization.** Each institution signs, with a governance key it
  holds, exactly what it allows: which program may run over which version
  of its dataset, for which declared purpose, until when, with which
  approvals, and which result may be released to whom. Using its own data
  in a project needs such an authorization too.
- **Its approvals.** Authorizations need two distinct people in the
  institution. Automated service accounts never count as approvers.
- **Its revocation.** An institution can revoke an authorization or a
  dataset at any time, including locally at its own key broker if the
  control plane is unavailable. Revocation stops future use; it cannot
  recall results already released, and the evidence says so.
- **Its evidence.** Each institution can export a governance evidence
  bundle for a computation and verify it offline, using only public keys it
  has obtained itself. The bundle contains no source records.

## How a governed project works

1. Institutions create a *governed* project together. Each member's
   administrator accepts, and the members co-sign a project charter naming
   the members and any appointed auditor organization. A project's
   governance mode cannot be changed later.
2. The members agree on a **purpose**: its name, what may be computed, what
   may be released and to whom, where computation may run, and its validity
   period. Every institution whose data is used signs its acceptance.
3. Each data-owning institution signs an **authorization** for one dataset
   version, one program (or a fixed set of programs) and that purpose, with
   an end date. Two of its people approve it.
4. A job is planned. Planning fails if any authorization is missing,
   expired, for another purpose or program, or if no evaluator meets the
   declared placement rules.
5. Each institution's own software checks the job against its own
   authorization before encrypting anything. Its key broker releases a key
   only when it holds that institution's signed authorization **and** a
   short-lived, single-use ticket for the job.
6. The result is released only in the form and to the recipients every
   source authorized. It becomes a new asset with its own lineage and
   release rules.
7. Anyone holding the institutions' public keys can check the evidence:
   the execution claims made, over which versions, under which authorizations and
   approvals, where, and what was released.

Authorization windows are strict. Evidence from a computation that ran
inside its window stays valid after the window ends; it is judged at the
time the computation ran, not the time someone checks it.

## Roles

| Role | Holds | Never receives |
|---|---|---|
| Data-owning institution | Its own records and keys, its governance key | Other institutions' records or keys |
| Result recipient | The released result | The inputs |
| Evaluator operator (a separate organization) | Ciphertexts and the program | Any decryption key, any records |
| Platform (control-plane) operator | Metadata, schedules, tickets | Any key that protects data |
| Auditor organization | Read access to authorizations, evidence, lineage and privacy spending | The ability to run, approve, receive or change anything |

The auditor role is read-only and cannot be combined with any other role.

## Technical enforcement and legal authority

In short: technical enforcement is not legal authority.

Encompute enforces a declared technical policy. Each institution in a
project signs what may happen to its data: which program may run over which
dataset version, for which declared purpose, until when, with which
approvals, and which result may be released to whom. Encompute refuses any
computation, key release or export those signed declarations do not allow,
and it produces evidence anyone holding the institutions' public keys can
check.

Encompute does not decide whether any of this is lawful. It does not
determine:

- the lawful basis or statutory authority for a computation;
- whether a purpose is legitimate, necessary or proportionate;
- retention periods required by law or records schedules (it enforces the
  periods an institution declares);
- the rights of the people concerned, including access, correction,
  objection, notification and appeal;
- whether a decision requires human oversight, or whether a result may be
  used in a decision about a person;
- jurisdiction and cross-border rules (it enforces the regions and
  operators an institution declares).

A purpose name or legal reference recorded in Encompute is a label an
institution declared and signed. Encompute binds it to the computation and
shows it in reports; it does not check it against any law.

"CROSS-AGENCY REQUIREMENTS SATISFIED" means the computation matched what
the institutions technically authorized. It is not legal advice, a
compliance certification, or evidence that an authorization was lawful.
Evidence cannot show what an institution did outside Encompute, and a
released result cannot be recalled: revocation stops future use and lists
what was derived. "Ownership" in reports means control within Encompute
(keys, authorization, revocation), not legal title.

Each institution remains responsible for its own legal assessment and for
its use of data and results.

Every governance report ends with a one-line form of this boundary.

## Known limits of the design

- **Record linkage is pseudonymous, not anonymous.** Whoever holds a
  linkage key, or a linkage authority, can recompute the pseudonym of a
  person it can identify. An institution colluding with the evaluator
  operator can learn which of its subjects appear in another institution's
  records.
- **Recipient-held decryption relies on non-collusion.** If the recipient
  institution holds the decryption key, confidentiality of the inputs
  against it rests on the evaluator operator not colluding with it. Reports
  state this assumption wherever it applies.
- **Repeated queries can reveal values.** Limits on queries per person and
  per job, and the audit trail, bound this; they do not prevent it.
- **Declared locations are declarations.** A location declared by an
  operator is attributable, not proven. Only attested locations are
  checked cryptographically, and reports label which is which. Region is
  not jurisdiction: a region says where a machine is, not whose law
  reaches it, so constraints also name the operators they accept.
- **Released results cannot be recalled.**
- **A recipient-held decryption key rests on non-collusion.** (Planned for
  record-level exact computation; not built.) If one institution holds the
  key that decrypts a result, the confidentiality of the inputs against
  that institution depends on the evaluator's operator not colluding with
  it. The report is to say so wherever it applies; today its "Decryption
  control" row reads NOT EVIDENCED.
- **There is no threshold or multi-key decryption.** One holder decrypts a
  result. A stronger profile (an attested decryptor, or threshold keys) is
  research.
- **Differential privacy is central.** In aggregate mode the coordinator
  adds the noise and sees the exact sum first. Each institution's budget
  is accounted in its own scope and population, but nobody the
  institutions do not trust with the sum is guaranteed to add the noise.
- **Linkage is not built, and will not be anonymous.** When it is, whoever
  holds a linkage key can recompute the pseudonym of a person it can
  identify, and an institution colluding with the evaluator's operator can
  learn which of its people appear in another institution's records.
- **The attack suite tests single actors.** It shows each attack refused
  with its code and its trail; it does not show what a coalition of
  institutions learns together.

## Known limitations (unreleased)

Governed projects are unreleased development (version `0.4.0-rc.1` in the
source; no `v0.4.*` release exists). Their security remediation is still in
progress, they are not production-ready, and they have had no independent
security review. They have these limits. The limits of the released product
are in [known limitations](../KNOWN_LIMITATIONS.md).

### Revocation, retention and custodians

- **`source_revoked_at` is not erasure.** Revoking a source marks the
  derived results downstream and blocks their new use, derivation and
  export; it does not recall or delete anything already released. Copies
  recipients hold, and results exported before the revocation, stay where
  they are; the control plane records the later revocation and never claims
  otherwise. Only derived results recorded through `POST
  /v1/jobs/{id}/derived-assets` are marked; an asset registered with parents
  by other means is not (every governed use walks its ancestors all the
  same). Retention blocks use; it does not delete data. Once a dataset
  version's `delete_after` passes, Encompute expires it, blocks every
  further use of it and of what was derived from it, tells its key broker,
  and records all of it; deleting the data itself (and its key material,
  where the owner's KMS keeps it) is the owner's storage's job, and
  Encompute never claims it happened. Results released or exported before
  the deletion date stay where they are. Expiry runs in the background every
  few seconds, so a version may be expired a little after its deletion date;
  every check also compares the deletion date itself, so nothing uses it in
  between. `evidence_retention_until` is recorded and only ever extended,
  but nothing purges evidence yet: the control plane keeps all of it.
- **Export keys are the custodian's word.** The custodian's signed release
  record names each recipient's export key; neither the control plane nor
  the broker can check that the key belongs to that organization. A
  custodian that names a wrong key exports to whoever holds it. Replacing
  the control-plane key at a broker is the owner's word.
  `--replace-control-key` accepts whatever other key the operator types,
  recorded in the broker's state and printed as an audit line; the broker
  cannot check that the control plane's key really changed. The custodian is
  trusted for derived data it holds. The custodian runs the broker that
  holds a derived result's key. Its lineage checks defend against a
  compromised control plane and a careless custodian, not a malicious one,
  which holds the key material. The control plane attests lineage owners'
  keys and co-signs release records, so a compromised control plane and a
  malicious custodian together could fake a lineage owner's consent; neither
  can alone.
- **An owner's `max_releases` counts exports separately from key releases.**
  The control plane counts exports of results released under an
  authorization, and jobs reading them, through every derivation hop. Each
  key broker counts the releases and exports it makes itself: a lineage
  owner's authorization installed at a custodian's broker is counted there,
  separately from its own broker's count.
- **Lineage owners share their governance key with custodians.** A
  custodian's broker releases or exports a derived result's key only with an
  authorization of every organization whose data it derives from, verified
  under that organization's governance key, which the custodian's owner pins
  at its broker from the control plane's signed attestation of it
  (`encompute keys governance-key pin-lineage`), and each lineage owner must
  install its authorization there. A lineage owner's revocation reaches a
  custodian's broker from the control plane once anchored (deny-only), or
  directly as a signed revocation; the control plane stops issuing tickets
  at once. A rotated lineage owner's key is pinned again from a newer
  attestation; results bound under the old key ID are then neither released
  nor exported until the custodian has the control plane's co-signature
  re-issued (`POST /v1/assets/{id}/release-cosignature`) and re-binds the
  key (`encompute keys rebind-lineage`). A pinned lineage key is relied on
  only while its attestation is younger than the broker's maximum age (24
  hours by default): a key revoked at the control plane stays usable at a
  custodian's broker for up to that long unless the revocation is attested
  there sooner, and a broker whose owner does not re-attest stops releasing
  derived results after it.
- **No decryption tickets.** Tickets of kind `decrypt` are neither issued
  nor accepted; exports cover released results for now.

### What an output reveals

- **Boolean releases still leak through repeated questions.** A boolean-only
  output reveals one bit per job; a bounded category a few. Probing limits
  bound this channel, they do not eliminate it: an authorization whose
  ceiling admits boolean-only releases must set `max_executions` and
  `max_releases`, and one job releases at most `max_outputs_per_job`
  boolean-only outputs per source (one by default). Within those limits,
  well-chosen questions about the same records still add up. Statistics over
  records belong in the differential-privacy classes, which account for what
  repeated releases reveal. Output forms are what the compiler can show. A
  bounded category rests on the integer range analysis; a boolean on the
  output's type. Neither says what the bit means: owners approve the program
  itself. An evaluator operator separate from the owners can still cheat by
  one bit. Operator separation keeps the machines' operator from being a
  source owner or a decryptor; a malicious operator could return one bit of
  an input attribute in place of the expected Boolean. The output-width
  check and `max_releases` bound this; they do not prevent it. Verified
  execution would close it and is out of scope.

### People and roles

- **Four eyes assume one identity per person.** Quorums count distinct user
  identities (identity provider issuer and subject). If one person holds two
  identities, in one identity provider or two, the control plane counts two
  people. Giving each person one identity is an onboarding control of the
  organization's identity provider, outside Encompute. Four eyes means two
  principals, not two humans. Scope and population approvals compare
  principal IDs (like job approvals, and with the same assumption of one
  identity per person): one person holding two accounts passes. A
  superseding population gives a series a fresh cap by the owners'
  deliberate, four-eyed act; the old population's spending stays on record.
- **Role combinations with auditor are not yet removed everywhere.** Auditor
  separation is enforced in organizations taking part in governed projects.
  Elsewhere, and for combinations made before (bootstrap admins hold admin,
  operator and auditor in the platform organization), they remain; `GET
  /v1/security/legacy-service-admins` lists them (`auditor_combinations`)
  and a later migration removes them. Such an auditor stays read-only in
  governed projects.
- **Auditor organizations read no privacy ledgers yet.** A ledger is its
  asset owner's until privacy scopes give a project its own ledger.

### Residency and placement

- **Residency (placement) is only as good as its evidence.** A location an
  evaluator reports about itself is self-declared and never satisfies a
  production deployment; one a person who is a security admin of its
  operator declares is attributable, not proven (an operator can declare
  falsely or move the machine afterwards, and the declaration lapses after
  at most 366 days); only an attested zone is checked cryptographically, and
  today the control plane obtains none from an evaluator: the attested zone
  is the key broker's, taken from the Confidential Space token each time a
  workload asks for a key. Grants and job views record each location's
  evidence level, and a plan's text labels it "attested" or "declared". A
  key broker judges the zone only. It cannot see an operator or an evaluator
  ID, so a constraint that names only those is enforced by the control plane
  that issues the ticket, not by the broker; a compromised control plane
  could therefore send a ticket to an evaluator of an operator the owner
  excluded (never to a zone the owner excluded). Region is not jurisdiction.
  A region says where a machine is, not whose law reaches it; the legal
  assessment of a location stays with the owner, which is why constraints
  also name allowed operators. Placement covers the machines Encompute
  schedules. A governed job runs on an evaluator, never at a party. A TEE
  offer carries no attested location in a plan, so it never satisfies a
  constraint (the control plane plans no TEE yet). Plaintext at an
  institution's own premises, network routing, copies made outside Encompute
  and lawful access by the state that hosts a machine are not controlled.
  Ciphertexts copied to a prohibited place stay FHE-protected, which a
  stricter owner may still not accept. A TEE is never usable in a governed
  plan , even without a location rule: a TEE offer carries no attested
  location, and the control plane offers none today. Declared locations rest
  on an authenticated session of a security admin of the operator, not on a
  signature.
- **The locations table is compiled in and reviewed in the repository.**
  Version 1 covers Google Cloud, AWS and Azure regions and an organization's
  own premises by country. An unknown provider, region or zone is refused,
  never ignored; adding one is a code change, and a new table version makes
  every governed plan made with the old one invalid (plan again). Plans made
  before placement existed must also be made again.
- **The project's constraints are the control plane's unless an owner pins
  them.** An owner's signed authorization may pin the digest of the project
  constraints it accepts (`limits.project_placement_digest`); its broker
  then requires the binding to name it. Without a pin, a compromised control
  plane could drop them for that owner's keys (never the owner's own
  constraints, which the broker reads from the authorization).
- **A changed project constraint stops an owner-pinned job.** When the
  project's constraints change after an owner pinned their digest, a new job
  is refused with "the project's placement constraints changed since the
  owner pinned them; the owner must re-authorize" (ENC2710), and the owner's
  broker refuses likewise.
- **Running jobs are not re-checked.** Placement is judged at submission,
  scheduling, start and every release ticket; a job already running is not
  stopped when its evaluator moves or constraints tighten (its receipt
  records where it ran). Export and derived-result tickets carry no
  placement: an export is a release to a named recipient's key, not a
  placement.
- **Upgrading in-flight governed jobs.** Jobs planned before this release
  have no placement context and fail at their next scheduling or start
  (ENC2710); queued jobs fail at start. Plan and submit them again.
- **The client's own placement check is in the CLI.** `jobs run --placement`
  refuses before sending anything; the Python and native SDKs do not carry
  it yet.
- **Loosening a project's constraints needs every member to propose the same
  thing.** One member refusing, or gone, blocks it by design; a member
  removed from the project stops counting. Tightening is immediate and
  cannot be undone by one member.
- **`Objective::Minimize` orders by release rank, principals who learn
  plaintext and latency.** The bits a release carries are not told apart
  yet, and the planner does not itself refuse an output wider than a
  source's class: a governed submission does (ENC2709).

### Trust in the control plane and the key brokers

- **Operator separation assumes an honest control plane.** An evaluator's
  operator is the control plane's record of its service account; no
  signature of the operator binds an evaluator, its URL and its key to it,
  so a compromised control plane could misname one. The governance report
  says so wherever it reports operator separation or where an evaluator ran
  ("assuming an honest control plane"), and a test fails if it does not; it
  reads placement only from the grant the control plane signed, and shows
  the project's own constraints as unchecked, because the bundle carries
  only their digest. A compromised control plane can still deny and delay.
  It cannot release a key without an owner-signed authorization installed at
  the owner's broker, but it can withhold tickets and delay revocation
  messages. The owner's local revocation at its broker does not depend on
  it.
- **The ticket's anchor counter is carried but not yet checked** by brokers.
- **Governed releases are serialized** at a broker with a generation mark:
  each one waits for the compare-and-set in the organization's KMS. The
  generation mark needs a KMS write permission scoped to one KV-v2 path, in
  addition to Transit. Revoking an authorization offline, and binding a key
  to a source version, are operator acts on the broker.

### Privacy scopes and populations

- **A population's exhaustion is visible through failure text.** A project
  whose job fails with "population ... has spent" learns that other projects
  (or versions) used the series' budget, though not how or which. Totals of
  a scope are shared with the project's members by design. A scope's
  allocation shows its cap to every member. The event in the project's log
  names the purpose (by its ID), the privacy unit, epsilon and delta of the
  scope, and is read by every member organization and auditor of the
  project, by design: members see what the project may spend, never a
  population's spending or another organization's ledger.
- **Creating a population changes asset-ledger behaviour for its series.**
  Once an organization creates a population, a reservation against the
  per-asset ledger of any asset of that series is refused (ENC2719, also
  outside governed projects): a series is accounted by its population or by
  its assets' own ledgers, never both. Series without a population are
  unchanged.
- **Starting a job spends its privacy budget before its first key ticket.**
  Start reserves the job's release in its scopes and populations last, and a
  key ticket is asked for after it. If the evidence for the evaluator's
  location lapses, or the placement or a quorum changes, between the two,
  the ticket is refused and the job fails with the budget already spent.
  That errs toward spending too much, never too little; nothing refunds it.
- **A start can race the revocation of one of its sources.** Start locks the
  job and then its source rows; a revocation and a key ticket lock the
  source first and the job second, so two of them can deadlock. PostgreSQL
  aborts one, the control plane retries the transaction (up to three times;
  a start resets what it had done at each attempt) and the outcome is as if
  they had run one after the other. A caller that loses all three attempts
  sees an error and retries.
- **An evaluator's location events cost a scan.** Finding the governed
  projects that plan or run on an evaluator reads every plan's document, and
  each event is appended once per such project while the evaluator's row is
  locked. Fine for tens of projects and evaluators; a deployment with many
  more would want an index of the plans' admissible sets.

### Reports and bundles

- **A governed job's report cannot read SATISFIED yet.** The cross-agency
  report shows "Decryption control" as NOT EVIDENCED: who holds the key to a
  result is not recorded in signed evidence in this release (the key model
  is an open decision), and the report never claims one. The verdict is then
  "not fully evidenced" and `verify` exits 3 (`--allow-unchecked` accepts
  that). Rows for residency, record linkage and privacy scopes read NOT
  APPLICABLE only when the signed binding shows they are not declared, and
  NOT EVIDENCED when they are declared; the privacy row of a job whose
  program releases a differential-privacy aggregate is NOT EVIDENCED whether
  or not an authorization pins a scope, because the release is charged to a
  project's scope and the sources' populations and nothing in this release's
  evidence shows those ledgers. There is no separate project charter: the
  Project row shows each data owner's signed acceptance of the purpose.
- **A shared view's authorizations are cards.** The signed document of
  another organization names its approvers, so the shared bundle shows a
  card (approvers as pseudonyms). What rests on a card is UNCHECKED until
  its owner discloses the signed document. Per-job approvals are the control
  plane's own record, not signed, and are not counted.
- **Bundles are not signed by the control plane,** and carry no software
  provenance (release manifest, Sigstore bundle, evaluator image) yet; the
  report says so. A bundle holds at most 5,000 of the log events that
  concern its job, each proven against the checkpoint; a run that does not
  begin at the log's first event cannot show who joined before it, so the
  control plane's (unsigned) member list stays required to witness, never
  dropped. Only events of the project's own log are in the run: a user or
  service-account disable (organization or platform log) is not, which is
  why per-job approvals are not counted. The job's owners and its submitter
  must witness the checkpoint; recipients that are neither need not.
  `exported_at` is the time of the log state, not of the request. The
  plaintext guard is a heuristic.
- **The attack suite refuses single actors, not coalitions.**
  `scripts/governance-attacks.sh` shows each attack refused with its code
  and its trail. It does not show what an institution colluding with the
  evaluator's operator, or with another member, learns from what both can
  see; the entries above and the [threat model](threat-model.md) say what that is.
- **A request refused before any job is looked up leaves no audit event.** A
  person asking for a release ticket is refused (ENC2602) and appears in the
  request log; a refused ticket request by a job's own scheduled evaluator
  is audited (`release_ticket.denied`).

### Not built yet

- **Record linkage is not built, and when it is it will be pseudonymous, not
  anonymous.** The design (a proposal, with its open decisions and an
  external review scope) lets whoever holds a linkage key, or a linkage
  authority, recompute the pseudonym of any person it can identify, and lets
  an institution that colludes with the evaluator's operator learn which of
  its people appear in another institution's records. Until it is built and
  has been through external cryptographic review, nothing in Encompute links
  records across institutions, and the per-subject limits an authorization
  can carry (`max_subjects_per_job`, `max_evaluations_per_subject`) are not
  enforced.
- **A recipient-held decryption key would rest on non-collusion.** In the
  key model planned for record-level exact computation, the recipient
  institution holds the key that decrypts the result; confidentiality of the
  inputs against it then depends on the evaluator's operator not colluding
  with it, and the report is to say so wherever it applies. That model is
  not built. In this release who holds the key to a governed result is not
  recorded in signed evidence, and the report row "Decryption control" reads
  NOT EVIDENCED.
- **No threshold or multi-key decryption.** One holder decrypts a result;
  OpenFHE's threshold support is not used, and it is unverified for the
  BinFHE scheme that exact programs run on. A stronger profile (an attested
  decryptor, or threshold keys) is research.

### Declarations

- **Every governed use rests on the institutions' own declarations.**
  Encompute binds a computation to the dataset version an owner registered,
  by digest, and to the purpose it declared. It does not check that the data
  is true, that the purpose is lawful, or that the people it concerns were
  told (see [Technical enforcement and legal
  authority](#technical-enforcement-and-legal-authority)).

## Non-goals

Encompute will not be:

- a national citizen-data platform;
- a data lake;
- an identity registry or national identity system;
- a case-management system;
- a system that automates policy decisions;
- a legal authorization engine;
- a records-management system;
- a data-quality platform;
- a full data catalog;
- a user interface for every workflow.

## Status in 0.4.0-rc.1

Included in the unreleased 0.4 development version on `main` (not a release, not production-ready):

- **Phase 1, governed projects and owner-signed authorizations.**
  Governance keys, purposes, owner authorizations (with optional
  per-job four-eyes approval), immutable dataset versions, strict validity windows and
  non-retroactive revocation.
- **Phase 2, sovereign keys and two-part key release.** Each
  institution's key broker releases a key only when it holds that
  institution's signed authorization and a short-lived, single-use
  release ticket for the job; a ticket alone releases nothing. A compromised
  control plane cannot by itself forge an owner authorization or obtain a
  key for a purpose, program or release outside the signed authorization;
  it can still deny service. Governed projects always keep
  each source's key at a broker its own institution registered, never at
  a platform broker, and keys are bound to brokers one by one. The
  broker's own state cannot be rolled back to undo a revocation or reset
  a limit: it is guarded by a generation mark in the institution's key
  management system. The owner can revoke at its broker even when the
  control plane is down.

- **Phase 3, purpose, program and source enforcement (complete).**
  Everything below.

Jobs in governed projects run under their owners' authorizations: each
source's owner must have authorized the job's purpose, program and
releases, and validity is checked again at scheduling and start, strictly,
on the control plane's clock. A job that started inside its window may
finish after it.

An authorization may ask for per-job four eyes: a job under it waits
until enough distinct people of the owner (its approval rule, at least
two, never the job's submitter) approve that job, its spec and its
authorization set.

An institution can be appointed the project's auditor: it reads the
project, its purposes, the owners' signed authorizations, the jobs, their
trust reports and the project's audit events, and changes nothing. No
auditor, in any institution taking part, can act in the project, and an
auditor holds no other role there. Every institution that does not own a
record sees the same shared view of it: never where another institution's
data is stored or which key protects it, and approvers only as
pseudonyms.

Each output is released in a class the owners allowed (boolean,
aggregate, differentially private aggregate, derived artifact) and in a
form the compiler can show it takes. A released result can be recorded as
a derived dataset held by its recipient, which signs what it may be used
for; using or exporting it needs the consent of every institution whose
data it comes from, enforced again by the recipient's own key broker, and
a revocation upstream blocks it without claiming to recall anything. An
institution that rotates its governance key does not strand what was
derived from its data: the recipient has the binding re-issued under the
new key.

Each dataset version carries its owner's retention: a deletion date,
fixed at registration and only ever brought forward, until when the data
is kept, and until when the evidence about it is kept (only ever
extended). Once the deletion date passes nothing uses the version or
anything derived from it again, its key broker is told, and the evidence
stays verifiable. Deleting the data itself is the institution's own
storage's job.

**Phase 4, a governance log and verifiable audit (complete).**
Every security-negative transition and every privacy ledger checkpoint
is an event of one tamper-evident log, and the state anchor holds only
where it stands, so it stays a constant size however many assets,
revocations and spends there are. A governed project's own events are
readable by its members and auditors with proofs, members countersign
its checkpoints, and each owner signs the revocations it made, so an
evidence bundle cannot silently omit one.

**Phase 5, privacy scopes and aggregate mode (complete).**
Differential privacy in a governed project is charged to a scope, a share
of the population of the source's dataset series, so a new version or a
new project never resets the budget. The population's cap is the
authority: the owners allocate scopes with four eyes, a release must fit
in the scope and the population, and a project with no scope cannot spend.
A governed job that releases a differential-privacy aggregate reserves its
own release in every source's scope when it starts, and fails if a scope
or the population cannot pay for it. An aggregate states how many sources
one person may appear in (the sensitivity is multiplied by it) and the
strata it sums, and says that it links no records. Scopes and populations
are checkpointed in the governance log like any ledger, so a restored
older one is refused.

**Phase 8, the cross-agency report, `explain --governance` and the
evidence bundle (complete).** `encompute governance export` fetches a governed
job's bundle (one `<project>-<job>.encgov.json`: the trust graph, the
grant, the owners' authorizations, the signed release records and the
project's whole log with proofs, witnesses and revocation heads),
checks it before writing, and `encompute governance verify`, `report`
and `explain --governance` verify it offline against keys you pinned
yourself and say what it means in plain words. The bundle holds no
source records, is the same bytes for every member (another
organization's authorization appears as a card until its owner
discloses it), and any edit, omission or reordering fails. The report
shows "raw data centralized", "ownership retained" and "unauthorized
releases" only with signed backing, judges authorizations at the time
the job ran, and cannot yet read SATISFIED: who can decrypt a result is
not recorded in signed evidence yet, and record linkage is not evidenced
until it is built. Residency is shown only from the placement the control
plane signed into the grant and always "assuming an honest control plane".

**Phase 6, residency and operators (complete).** An institution's rules about
where its data may be handled and who may run the machines now decide
where a governed job runs. The project's own constraints (any member may
tighten them, loosening needs every member) and each institution's own
(in its signed authorization) combine so that adding a rule can only
narrow what is allowed, and a prohibited place always wins. A location
comes from a versioned table, never from whoever declares it. The
institution that runs an evaluator is named and kept apart from the
institutions that own a source or receive the result. The scheduler
places a job only where all of it holds, and checks again when the job
starts and when a key is asked for; a key broker also checks the cloud
zone its attestation names; a client can refuse to send anything to an
evaluator outside its own rules. A location an operator declares is
labelled "declared", one the cloud attested "attested", and production
never accepts a location the machine reported about itself. Evaluators
and brokers of an institution's own can be registered, and a plan can
prefer the way that releases least.

**Phase 9, assurance, attacks and examples (complete for what is built).**
`scripts/governance-attacks.sh` runs the governance attacks against the
real service and library and checks that each is refused with its ENC code
and leaves a trail (an audit event, an anchored log event or a refused
start, and no job, ticket, key release or budget). The assurance catalog
holds the governance invariants with their evidence; three checks judge
the strict validity window, the order of the release classes and the
narrowing of placement constraints against independent models. The record
linkage invariants are reserved and claim nothing.

Two examples run in `examples/run-all.sh quick` and are required by the
release check: [public health statistics](../examples/public-sector/public-health-statistics/)
(four regional authorities, secure aggregation with differential privacy,
a shared budget) and a [bounded signal](../examples/public-sector/fraud-signal/)
(a category released to one agency, never the value behind it; one source,
no linkage). The cross-agency eligibility example and the flagship
demonstration wait for record linkage.

Not yet built: record linkage, and with it record-level exact
computation across institutions. It goes through external cryptographic
review before it ships. No part of this work has been externally
reviewed. The limits of what exists are in [known
limitations](../KNOWN_LIMITATIONS.md).

## Design records

- [Governed projects and owner-signed authorizations](adr/0023-governed-projects.md)
- [Record linkage](adr/0024-record-linkage.md) (proposed; open decisions and
  the external review scope)
- [Sovereign keys and two-part key release](adr/0025-sovereign-keys.md)
- [Placement, operators and data minimization](adr/0026-placement-and-operators.md)
- [Cross-agency trust report and governance evidence bundle](adr/0027-governance-report-and-bundle.md)

Related: [threat model](threat-model.md), [known
limitations](../KNOWN_LIMITATIONS.md), [support matrix](support-matrix.md).
