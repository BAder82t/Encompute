# Control Plane API v1

The stable external contract of `encompute-control`. JSON over HTTPS
(terminate TLS in front of the service). The CLI (`encompute login`,
`projects`, `assets`, `jobs`, `trust report`, `audit list`) and the Python
SDK (`encompute.Client`) are clients of this API.

Only this contract is stable. Internal Rust types are not. A breaking change
goes to `/v2`; `/v1` keeps its meaning. API v1 is frozen for the 0.3
release: what that means, and the deprecation policy, are in
[api-stability.md](api-stability.md).

## Authentication

Every `/v1` route except `/v1/info` needs one of:

- `Authorization: Bearer <token>`: an OpenID Connect token from the
  organization's identity provider (RS256, ES256 or PS256). Its issuer and
  subject must be a registered, active user. The token must carry `iat`
  (not in the future) and live no longer than
  `ENCOMPUTE_MAX_TOKEN_LIFETIME_SECS` (`exp - iat`, default 86400 s);
  `nbf` is enforced when present.
- A service signature: the headers `Encompute-Sender`,
  `Encompute-Recipient`, `Encompute-Timestamp`, `Encompute-Nonce`,
  `Encompute-Bind` and `Encompute-Signature`. They carry an Ed25519
  signature over the method, the path with its canonical (sorted) query string, the SHA-256
  of the body, the sender and recipient, the timestamp (±300 s), a
  single-use nonce, and the bound IDs (`encompute_verification::service`).

Development tokens (issuer `encompute-development`) work only when the
control plane is not in production mode.

A request whose query string names a parameter twice is refused (400,
ENC1102) before authentication: a signature covers the query as sent, and
two readers could otherwise pick different values.

## Errors

Errors are JSON `{"code": "ENCnnnn", "message": "..."}`:

| HTTP | Codes |
|---|---|
| 400 | ENC1102 malformed request (including a repeated query parameter); ENC1604 receipt problems; ENC2204 a privacy reservation inconsistent with its own mechanism |
| 401 | ENC2601 unauthenticated (including a disabled user, and `/metrics` without the metrics token); ENC2607 bad service signature, replay |
| 403 | ENC2602 missing role |
| 404 | ENC2603 not found, including other tenants' resources |
| 409 | ENC2604 conflict (state, idempotency key, revoked asset); ENC2201 privacy budget exceeded, or ledger frozen |
| 422 | ENC2401 PLANNING FAILED; ENC2402 a plan that does not satisfy its program or the control plane's floor |
| 500 | ENC2605 insecure configuration; ENC2202 PRIVACY or AUDIT STATE ROLLBACK (the database no longer extends the state anchor) |

## Idempotency

`POST /v1/jobs` requires an `Idempotency-Key` header. The same key with the
same body returns the same job (200; 201 the first time). The same key with
another body is ENC2604. Privacy events are idempotent by their event ID, and
service messages by their message ID.

## Resources

### Service

| | |
|---|---|
| `GET /live`, `GET /ready` | health (no authentication). `/ready` answers 503 with `{"ready": false, "problems": [...]}`, and can list `warnings` with either status; [deployment.md](deployment.md#operations) lists the names |
| `GET /metrics` | Prometheus text format. With a metrics token configured (`ENCOMPUTE_METRICS_TOKEN_FILE`), only with `Authorization: Bearer <metrics token>`. Without one: open in development; in production refused (401, ENC2601) unless `ENCOMPUTE_METRICS_PUBLIC=true`. Expose it internally either way |
| `GET /v1/info` | `{service, api: "v1", public_key, production}`: pin `public_key` in evaluators and brokers |
| `GET /v1/whoami` | the caller, its organization and roles |

### Organizations and identities

| | |
|---|---|
| `POST /v1/organizations` | platform admins. `{id, display_name, admin?: {issuer, subject, email?}}` |
| `GET /v1/organizations/{id}` | members |
| `POST /v1/organizations/{id}/users` | organization admins. `{issuer, subject, email?, roles: [...]}` |
| `POST /v1/organizations/{id}/users/{user}/disable` | organization or security admins. Every request by the user is refused (ENC2601) from its next one. Anchored before the reply |
| `POST /v1/organizations/{id}/memberships/remove` | organization admins. `{principal, role?}`: removes that role of a user or service account in the organization, or all its roles there without `role`; effective from its next request. Each removed role is anchored as removed before the reply: a restored database that holds it again is refused at startup (ROLE STATE ROLLBACK) until `encompute-control recover` removes it again; a role granted again later is a new membership. Returns `{principal, organization, removed}` |
| `POST /v1/organizations/{id}/service-accounts` | organization admins; platform services in `platform`. `{id, kind, public_key, roles?, url?}`. Service accounts cannot hold `security_admin` (400); no other route grants it to them either. An organization's `keybroker` cannot take an ID that another organization's assets name as their broker (409, the same answer as a taken ID) |
| `POST /v1/organizations/{id}/service-accounts/{sa}/disable` | organization or security admins; in `platform`, also the platform's services. Anchored before the reply |
| `POST /v1/organizations/{id}/key-rotations` | organization or security admins. `{provider, key_ref, old_version, new_version}`: records a root-key rotation (`encompute keys rotate-root`) in the audit trail. The new version must be newer |

Roles: `organization_admin`, `security_admin`, `data_owner`, `model_owner`,
`ml_developer`, `auditor`, `operator`. Service kinds: `evaluator` and
`secagg` (platform services), `keybroker`, and `automation`. A `keybroker`
is either the platform's, serving any organization, or an organization's
own, serving only that organization's assets.

### Projects and policies

| | |
|---|---|
| `POST /v1/projects` | `{organization, name}` |
| `GET /v1/projects`, `GET /v1/projects/{id}` | the projects the caller's organizations are active members of, with their `members`, the organizations `invited` and not yet accepted, and `approved_assets`: only the approvals that cover the caller's organizations, or of the caller's own assets |
| `POST /v1/projects/{id}/members` | `{organization}`. The owner's admins invite: `status: invited`, the same answer whether or not the organization exists. The invited organization's admins accept with the same call, naming their own organization: `status: active`. An admin of both organizations adds it directly (`active`). An invited organization sees and does nothing in the project until it accepts |
| `POST /v1/projects/{id}/members/remove` | `{organization}`. The owner's admins, or the member's own admins (this also declines an invitation). The owner cannot leave (403). Removes the member's approvals in the project both ways (others' assets approved to it, its own assets approved to the project), recorded as withdrawn and anchored (a restored database that still holds them is refused at startup), and fails the project's jobs that have not started and that it submitted or that use its assets. The membership (or invitation) is anchored as removed too: a restored database that lists it again is refused at startup (MEMBERSHIP STATE ROLLBACK) until `encompute-control recover` removes it again; joining again is a new membership. Returns `failed_jobs`; anchored before the reply |
| `POST /v1/projects/{id}/policies` | security admins (people, not service accounts). A JSON policy document; stored with its digest, `proposed` |
| `POST /v1/policies/{id}/approve` | a security admin of the project owner's organization other than the author. Both are people: a service account neither proposes nor approves |

### Assets

| | |
|---|---|
| `POST /v1/assets` | `{organization, kind, name, digest, size_bytes?, media_type?, storage_uri?, policy?, parents?, key_ref?, privacy_budget?}`. Metadata only. With a `privacy_budget` the ledger's genesis is anchored before the reply; a genesis changed in between is refused with ENC2202 |
| `GET /v1/assets`, `GET /v1/assets/{id}` | owned, or approved for a project the caller takes part in. The owner's members see every field (and, on `GET /v1/assets/{id}`, its `approvals`). Other organizations see only `id`, `organization`, `kind`, `name`, `digest`, `status`, `lineage_root`, `parents` and `policy` reduced to `require_job_approval` (when the owner set it): never `key_ref`, `storage_uri`, `size_bytes`, `media_type` or the rest of the policy |
| `POST /v1/assets/{id}/approvals` | owners. `{project, purpose}`. Covers the organizations that are active project members now (returned as `members`); an organization that joins later needs a new approval. Approving again after a withdrawal makes a new approval (a new ID), never the withdrawn one |
| `POST /v1/assets/{id}/approvals/withdraw` | owners. `{project, purpose}`. Other members no longer see or use the asset for that purpose; their jobs using it there that have not started fail (returned as `failed_jobs`). The withdrawal is anchored before the reply: a restored database that still holds the approval is refused at startup (APPROVAL STATE ROLLBACK) until `encompute-control recover` withdraws it again |
| `POST /v1/assets/{id}/revoke` | owners and security admins. Fails jobs not yet running; anchored before the reply; the key broker is told once the revocation is anchored |
| `GET /v1/assets/{id}/lineage` | ancestors and descendants visible to the caller; others counted as `not_visible` |

`kind` is one of `dataset`, `model`, `adapter`, `checkpoint`, `program` or
`artifact`. `key_ref` is `{broker, provider, key_ref, key_version}` and
never contains key material. A `broker` that is registered must be a key
broker of the platform or of the asset's organization (409 otherwise). `privacy_budget` is
`{unit, epsilon, delta}`, with exact decimal strings.

### Plans and jobs

| | |
|---|---|
| `POST /v1/plans` | `{project, program}` (`.eir` text). The caller is authorized before the program is parsed or compiled. In production the plan is checked against the control plane's own floor (the compiler's facts for the program, production backends and attestation only, at least the standard profile), not only the context it declares. The planner chooses mechanisms from the deployment's registered backends; returns `{id, plan_id, program_id, spec_id, scheme, backend, profile, mechanisms, estimated_gates, estimated_single_core_ms}`. `estimated_gates` counts bootstrapped gates (exact programs; 0 for CKKS) |
| `POST /v1/jobs` | `{project, plan, purpose, source_assets, requested_output, policy?}` + `Idempotency-Key`. When the plan's program declares a purpose (`purpose "..."` on its `program` line), `purpose` must equal it (403 otherwise). A job that lists another organization's asset needs a program that declares its purpose, matching the owner's approval, and reads the asset by its registered ID. The job's sources are derived from its program: the registered assets its secret inputs are bound to (an `asset` declaration whose ID is the registered asset ID). `source_assets` must list exactly those assets, each once, for every job, the submitter's own data included, and must be empty when the program binds none: an asset it binds and the list leaves out, one listed that it does not bind (another registered version of a dataset included), or one listed twice is refused (403, audited as `job.denied`); a listed asset the caller cannot see is 404. The job records the derived set, which its lineage, revocation, audit and trust report follow |
| `GET /v1/jobs?project=`, `GET /v1/jobs/{id}` | state, transitions, and, only for the submitting organization, the actors' IDs (`initiated_by`, `transitions[].actor`: other viewers, the owners of its source assets, see another organization's user or service account as `organization/user` or `organization/service`; platform services by ID), the evaluator's URL (`evaluator_url`), its receipt key (`evaluator_receipt_key`) and the grant. Also `estimated_gates` (from the plan; 0 for plans made before estimates), `estimated_ms` (the scheduler's completion estimate on the chosen evaluator, its queue included) and `evaluator_parallel_gates` (the threads per job that evaluator advertised) |
| `POST /v1/jobs/{id}/approve` | owners of assets whose policy sets `require_job_approval`: a person (not a service account) of the asset's own organization with `data_owner`, `model_owner` or `organization_admin` there |
| `POST /v1/jobs/{id}/cancel` | anchored before the reply |
| `POST /v1/jobs/{id}/start` | the scheduled evaluator, before running |
| `POST /v1/jobs/{id}/receipt` | the scheduled evaluator. `{receipt, evaluation_ms?}` |
| `POST /v1/jobs/{id}/complete` | the submitting organization. `{receipt, request_commitment, output_commitment, key_id}` |
| `GET /v1/trust/{job}` | the trust report, rebuilt from the evidence: plan, spec, grant, receipt, source assets (the `source assets` check lists the assets the program binds in `sources`, and fails when the job's recorded sources differ from them); `verdict` is `SATISFIED` or `NOT SATISFIED` |

### Evaluators

| | |
|---|---|
| `POST /v1/evaluators` | the evaluator itself. `{id, url, receipt_key, backends, profiles, openfhe_version, capacity}`, and optionally a machine profile: `cpu_model`, `logical_cores`, `memory_bytes`, `benchmark_profile`, `max_parallel_gates` (threads per job). The machine profile is self-reported and used only for scheduling, never for a security decision. Registering again without it clears it. Registering again keeps an operator's `draining` status. Research backends are refused |
| `GET /v1/evaluators` | platform operators. Includes each machine profile (`null` where not sent) |
| `POST /v1/evaluators/{id}/status` | `{status}`: the evaluator (`ready`, `busy`, `unhealthy`), or operators (`draining`, `ready`) |

### Privacy

| | |
|---|---|
| `GET /v1/privacy/{asset}` | the owner's data owners, auditors, organization admins and security admins. Budget, spent epsilon and delta, entries, root, frozen |
| `GET /v1/privacy/{asset}/ledger` | auditors and data owners. The full hash-chained ledger |
| `POST /v1/privacy/{asset}/events` | the owner's data owners and operators, and SecAgg services the owner authorized for this asset. A privacy event (reserve or commit): race-safe, idempotent, anchored before the reply, and acknowledged only when the anchor holds the entry this call committed (or returned as a duplicate); a ledger changed in between is refused with ENC2202 and nothing is acknowledged, so the client retries. Refused: a reservation whose declared sensitivity is below what its own noise implies for the ledger's unit, or, in production, not drawn with `csprng` (ENC2204); a ledger that no longer extends the state anchor (ENC2202 PRIVACY STATE ROLLBACK); a ledger frozen in the anchor, whatever the database says (ENC2201); a ledger the anchor holds no checkpoint for (ENC2202, "is not anchored": see deployment.md) |
| `POST /v1/privacy/{asset}/spenders` | the owner's data owners and organization admins. `{service}`: authorizes an active SecAgg service to record privacy events for this asset |

### Security

| | |
|---|---|
| `GET /v1/security/legacy-service-admins` | organization admins, security admins and auditors, for their own organizations; platform operators, admins, security admins and auditors, for every organization. The service accounts that still hold `security_admin`, granted before 0.3.0 refused it: `{count, refused_from, service_accounts: [{organization, id, kind, status, created_at, last_activity, remove: {method, path, body}}]}`, by organization then ID. `created_at` and `last_activity` (the account's last audited action, or `null`) are UTC RFC 3339 times. `remove` is the `memberships/remove` call that takes the role away. They keep the role in 0.3.x but are never a policy's proposer or approver; 0.4.0 refuses them |

### Audit and messages

| | |
|---|---|
| `GET /v1/audit?organization=&after=&limit=` | auditors and admins of that organization. Each event has a `signature_status`: `valid`, `not_individually_signed` (written before 0.3.8), `signature_lost` (its signature was destroyed; a recovery kept the event because the state anchor or a signed checkpoint covers it) or `invalid` (the row is not one the control plane wrote as it stands). `valid` says who wrote the event, not that the operation took effect. `after` is a position from 0 |
| `POST /v1/audit/checkpoints` | platform operators. A signed checkpoint of the chain, anchored. Refused (ENC2202 AUDIT STATE ROLLBACK) when the chain does not extend the anchored checkpoint |
| `POST /v1/messages` | services. A signed message envelope: `job.completed`, `evaluator.heartbeat`, `privacy.event`, `secagg.round.completed` |
