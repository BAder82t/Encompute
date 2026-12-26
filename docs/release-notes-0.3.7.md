# Encompute 0.3.7: release notes

A security patch for the control plane of the stable 0.3 line. It fixes three
ways in which someone who can write the control plane's database could
mislead those who rely on the audit trail (ENC-SF-2026-416). The main one:
they could add false events, and the control plane then signed them. The changes were reviewed by the maintainers with AI
assistance. This is an internal review. No external review has been done.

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
- No approval, key release or privacy budget is decided from audit events, so
  none could be obtained this way. The harm is a false record that carries the
  control plane's signature.
- An event that a checkpoint already covered, changed or removed, was refused
  at the next start before, and still is. 0.3.7 also notices it while the
  service runs.
- Affected: 0.3.0-rc.1 to 0.3.6. The attack was run against 0.3.6; the others
  were judged by reading their code.

Two smaller problems need the same access. Both were run against 0.3.6;
earlier versions were not tested:

- **A damaged event silenced the background check.** An audit event that could
  not be read stopped the check without an alarm. One with a missing value
  ended the background thread, and with it the scheduling of jobs, messages to
  key brokers and new checkpoints, while `/ready` still answered 200.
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
- **The background checks cannot be stopped quietly.** An event that cannot be
  read counts as a changed one and raises the alarm. The checks have time
  limits, a failing task no longer stops the others, and `/ready` answers 503
  when the background work or the audit checks have come to no result for five
  minutes. Two new metrics show their age:
  `encompute_background_age_seconds` and `encompute_audit_check_age_seconds`.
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
3. Start 0.3.7. It migrates the database and records in the anchor where the
   unsigned events end. After that no unsigned event is accepted.
4. Upgrade each compiled artifact with `encompute migrate ARTIFACT --out DIR`,
   or recompile it: 0.3.7 refuses one compiled by 0.3.6 (`ENC1401`). Do it on
   every party that shares the artifact.

To go back to 0.3.6, restore the database and the anchor from the backup of
step 1, together. Everything recorded since then is lost.

`encompute-control recover` on a backup from before the upgrade may ask for
`--audit-head POSITION:HASH`. Read the two values from the backup itself:
[deployment.md](deployment.md#upgrading-from-036-to-037) says how.

## What still applies

- **Events from before the upgrade cannot be authenticated.** Nothing in the
  database or the anchor shows whether one was planted earlier, even if a
  signed checkpoint covers it. They are marked `not_individually_signed`.
- **The newest events can still be removed while the service is stopped,** if
  no checkpoint covers them yet. `ENCOMPUTE_AUDIT_CHECKPOINT_EVERY` sets how
  many events a checkpoint may wait for.
- **A change to an event already checked is found late:** when the next pass
  over the chain reaches it, about a minute for a small trail and about seven
  for a million events.
- **Someone who owns the database tables can always hide data or stop the
  service.** They can also hide an event from the query that serves auditors
  only, which raises no alarm. What they cannot do is add an event that passes
  as genuine.
- **A valid signature says that the control plane wrote the event,** not that
  its operation took effect.
- The other limits are in [KNOWN_LIMITATIONS.md](../KNOWN_LIMITATIONS.md).
