# Encompute 0.3.7: release notes

A security patch for the control plane of the stable 0.3 line
(ENC-SF-2026-416). Someone who can write the control plane's database could
add false events to the audit trail, and the control plane then signed them.
They could also stop its background work, or hold up requests, without an
alarm. The changes were reviewed by the maintainers with AI assistance. This
is an internal review. No external review has been done.

**Unlike earlier 0.3.x patches, this one changes the database schema and the
state anchor.** 0.3.6 and earlier refuse both after the upgrade. Read
"Upgrading" first.

## Who should upgrade

Everyone who runs `encompute-control`, and everyone who reads its audit trail
with `encompute audit list`. If you use the CLI, the Python package or an
evaluator without a control plane, 0.3.7 fixes nothing for you.

## The problem

Audit events form a hash chain, and signed checkpoints anchor it outside the
database. Between checkpoints (every 100 events by default) the newest events
were protected only by a hash that needs no key. A database writer could add
an event with a correct hash. The next checkpoint, or the next start, accepted
it, signed over it and anchored it, and no alarm was raised. Auditors then
read it as a genuine event.

- The attacker needs write access to the control plane's PostgreSQL database.
  An API user cannot do this.
- No approval or key release is decided from audit events, so none could be
  obtained this way. The harm is a false record that carries the control
  plane's signature.
- An event that a checkpoint already covered, changed or removed, was refused
  at the next start before, and still is. 0.3.7 also notices it while the
  service runs.
- Affected: 0.3.0-rc.1 to 0.3.6. The attack was run against 0.3.6; the others
  were judged by reading their code.

Three other problems need the same access. All were run against 0.3.6;
earlier versions were not tested:

- **A damaged event stopped background work without an alarm.** With an audit
  event that could not be read, no new checkpoint was made. One with a missing
  value ended the background thread: no job was scheduled, and a message to a
  key broker that was down when a key was revoked was not sent again. `/ready`
  still answered 200. Requests were answered, revocations were still enforced
  and recorded in the state anchor, and a key broker that was up still got its
  message.
- **A slow query on the audit events blocked requests.** Someone who replaced
  the table with a slow view could make a request wait for as long as they
  chose (47 seconds in our test), with no alarm.
- **Database text could fake a line of `encompute audit list`.** The command
  printed control characters as they were, so a line break in a field could
  look like another event.

## What changed

- **Every audit event is signed when it is written,** by the control plane's
  own key, which the database never holds. The signature covers the service,
  the event's position, the previous event's hash and the whole event.
- **Unsigned or badly signed events are refused** after the anchored one: at
  start-up, at every checkpoint, by the background check (about every two
  seconds) and by `recover`. None of them signs an existing event to repair it.
- **Audit answers show it.** Each event of `GET /v1/audit` has a
  `signature_status`: `valid`, `not_individually_signed`, `signature_lost`
  (destroyed, and kept by an operator's recovery because the anchor or a signed
  checkpoint covers the event) or `invalid`. `encompute audit list` prints it
  in the first column, for every status but `valid`, and escapes control
  characters. Scripts that split its lines by column have to be adapted.
- **Missing and changed events are noticed while the service runs.** The
  process remembers every event it wrote until it has found it in the chain,
  and goes over the whole chain again about once a minute (longer for a large
  trail). An operation whose event the database does not store is refused.
- **One bad event no longer stops the other background work.** It counts as a
  changed event and raises the alarm. Jobs are still scheduled, revocations
  anchored and key brokers told; only the audit checkpoint waits, because the
  control plane does not sign over a chain it could not verify. A key broker
  that does not answer no longer holds up the messages to the others.
- **The chain is read under a time limit and without the lock that requests
  need.** With the same slow view, a request that writes waited at most five
  seconds in our test.
- **`/ready` answers 503 and names the problem,** for example
  `{"ready": false, "problems": ["audit_chain"]}`: at once for a broken chain,
  and after five minutes for background work, checks or checkpoints that make
  no progress. **If a load balancer uses `/ready`, it stops sending requests in
  those states**; [deployment.md](deployment.md#operations) says what to do.
  New metrics: `encompute_background_age_seconds`,
  `encompute_audit_check_age_seconds`,
  `encompute_audit_checkpoint_overdue_seconds` and
  `encompute_background_errors_total`.
- **The events from before the upgrade are fixed in the anchor,** by the
  position and hash of the last one. Recovery refuses a database in which they
  were changed.

## Upgrading

The full steps are in
[deployment.md](deployment.md#upgrading-from-036-to-037). In short:

1. Stop every control-plane process, then back up the database and the anchor
   together.
2. If you keep a copy of the audit trail outside the database, compare the
   newest events with it. The upgrade keeps every event it finds.
3. Start 0.3.7. It migrates the database, keeps every existing event as it
   is, and records in the anchor the position and hash of the last one without
   a signature. The next event, `audit.signing.started`, is the first signed
   one and names both. After that no unsigned event is accepted.
4. Compare that position and hash with the last event of the backup of step 1.
   If they differ, someone changed the database in between: restore the backup.
5. Upgrade each compiled artifact with `encompute migrate ARTIFACT --out DIR`,
   or recompile it: 0.3.7 refuses one compiled by 0.3.6 (`ENC1401`). Do it on
   every party that shares the artifact.

To go back to 0.3.6, restore the database and the anchor from the backup of
step 1, together. Everything recorded since then is lost.

`encompute-control recover` on a backup from before the upgrade may ask for
`--audit-head POSITION:HASH`. Read the two values from the backup itself:
[deployment.md](deployment.md#upgrading-from-036-to-037) says how.

## What still applies

- **0.3.7 cannot tell whether an event recorded before the upgrade was
  forged,** even if a signed checkpoint covers it. This includes the events
  after the last checkpoint. The upgrade does not sign them one by one. They
  are marked `not_individually_signed`.
- **The newest events can still be removed while the service is stopped,** if
  no checkpoint covers them yet. `ENCOMPUTE_AUDIT_CHECKPOINT_EVERY` sets how
  many events a checkpoint may wait for.
- **A change to an event already checked is found late:** when the next pass
  over the chain reaches it, about a minute for a small trail and about seven
  for a million events.
- **Someone who owns the database tables can always hide data or stop the
  service.** They can also hide an event, or show one from before the upgrade changed, in the query that
  serves auditors only, which raises no alarm. What they cannot do is add an event that passes
  as genuine.
- **A valid signature says that the control plane wrote the event,** not that
  its operation took effect.
- The other limits are in [KNOWN_LIMITATIONS.md](../KNOWN_LIMITATIONS.md).
