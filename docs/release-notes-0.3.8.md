# Encompute 0.3.8: release notes

A security patch for the control plane and the key broker of the stable 0.3
line (ENC-SF-2026-416 to ENC-SF-2026-419). Someone who can write the control
plane's database could add false events to the audit trail, and the control
plane then signed them. They could also stop its background work, or hold up
requests, without an alarm, or trick an operator's recovery into having a key
destroyed. Separately, and without any attacker, a key broker
that was down for a few minutes never received a key revocation, and a key
revoked by hand while its broker ran became active again. The changes
were reviewed by the maintainers with AI assistance. This is an internal
review. No external review has been done.

**Unlike earlier 0.3.x patches, this one changes the database schema and the
state anchor.** 0.3.6 and earlier refuse both after the upgrade. Read
"Upgrading" first.

**There is no release 0.3.7.** Its tag exists, but its release build could not
finish, because two new tests were too slow on the build machines. 0.3.8 has the
same product code, apart from the version number and messages that name it. Do
not use anything built from the 0.3.7 tag, its container images included.

## Who should upgrade

Everyone who runs `encompute-control`, most urgently with a key broker, and
everyone who reads its audit trail with `encompute audit list`. Also everyone
who runs a key broker (`encompute keys serve`), with or without a control plane.
If you use the CLI, the Python package or an evaluator without either of them,
0.3.8 fixes nothing for you.

## Forged audit events (ENC-SF-2026-416)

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
  at the next start before, and still is. 0.3.8 also notices it while the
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

## Lost key revocations (ENC-SF-2026-417)

When an owner revokes an asset, the control plane tells its key broker to
destroy the key. If the broker was down, the control plane gave up after 100
attempts, about 200 seconds, and raised no alarm. Revoking again or restarting
did not send the message. The control plane itself refused the asset at once,
but the broker kept the key and still released it to a workload that met the
asset's release policy.

- Affected: 0.3.0-rc.1 to 0.3.6. This was run against 0.3.6; the others have
  the same limit in their code.
- To see whether it happened to you, run this on the control plane's database
  before the upgrade. Each row is a message that its recipient has not
  received:

  ```sql
  SELECT message_id, recipient, attempts, last_error
    FROM outbox WHERE delivered_at IS NULL;
  ```

- If the broker had no address in the control plane, or its service account was
  disabled, when the asset was revoked, there was no message, and 0.3.8 sends
  none either, because the key may have been replaced since. Each start
  names every one in the log line `key_revocation_never_queued`, and `/ready` warns
  until an operator has dealt with it.
  [deployment.md](deployment.md#upgrading-from-036-to-038) has a query that
  lists those assets before the upgrade. Ask the owner of each, and then revoke
  the key in the broker's own state, with the broker stopped.
- 0.3.8 also delivers the messages an earlier version gave up on. **If you
  have already revoked such a key by hand and replaced it, read step 3 of the
  upgrade first:** a broker revokes every version of a key at once.

## Key revocations nobody made (ENC-SF-2026-418)

Someone who can write to the control plane's database could mark an asset as
revoked and, a few seconds later, as active again. The state anchor had taken
the revocation over by then, so the next start was refused and named
`encompute-control recover`. When an operator ran it, the control plane sent the
asset's key broker a signed revocation, although no owner had asked for one. A
broker that takes it revokes every version of the key for good.

- The attacker needs write access to the control plane's PostgreSQL database.
  Nothing is sent unless an operator runs `recover`.
- Affected: 0.3.0-rc.4 to 0.3.6. This was run against 0.3.6 up to the message
  the broker is sent; the other versions, and what the broker does with it, were
  judged by reading their code.
- **Before you run `recover` on 0.3.6,** look at the assets it is about to
  revoke. If the audit trail has no `asset.revoked` event for one, ask its owner
  first.
- 0.3.8 keeps such an asset unusable and names it, but tells no key broker. An
  owner who did revoke it revokes it again. The same holds when `recover` is the
  first command of 0.3.8 that you run.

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
  in the first column, and escapes everything but plain ASCII characters. Scripts that split its lines by column have to be adapted.
- **Missing and changed events are noticed while the service runs.** The
  process remembers every event it wrote until it has found it in the chain,
  and goes over the whole chain again about once a minute (longer for a large
  trail). An operation whose event the database does not store is refused.
- **One bad event no longer stops the other background work.** It counts as a
  changed event and raises the alarm. Jobs are still scheduled, revocations
  anchored and key brokers told; only the audit checkpoint waits, because the
  control plane does not sign over a chain it could not verify. The exception
  is damage at the end of the chain; see "What still applies".
- **A key broker gets a revocation however long it was away.** A message is
  sent until the broker takes it, with pauses of up to a minute. A broker that
  does not answer, or a message that cannot be read, no longer holds up the
  others. After five minutes the control plane logs
  `key_revocation_undelivered`, also when someone deleted the message from the
  database, when the broker has no address, and when its service account was
  disabled. A message recorded as delivered is not sent again. One is
  held back for an operator to look at when another active asset uses its key,
  when its address in the database was changed, or when the asset no longer
  shows the key it was registered with. For assets registered from 0.3.8 on,
  the key is compared with the signed event of the registration; for older
  ones, only whether they had a key. A recovery that lost the event of a
  waiting revocation applies the revocation again, or names the asset if it was
  revoked before 0.3.8 or is no longer in the database. The key is then left to
  an operator, because the lost events may say that it was replaced.
  `encompute-control resolve-revocation` records that an operator dealt with
  one in the broker itself.
- **The `encompute keys` commands that change a broker's state refuse while the
  broker runs:** `protect`, `challenge`, `release`, `rotate`, `revoke`, `rewrap`
  and `upgrade-state`. Stop the broker, run the command, and start it again.
  Before, the command reported success, but the running broker did not notice
  the change and undid it with its next save, so **a key revoked that way became
  active again** (ENC-SF-2026-419, every 0.3 release before 0.3.8). The refusal needs 0.3.8 on both sides: a 0.3.8 command does not
  notice a running 0.3.6 broker. If you ever revoked a key by hand while its
  broker ran, restart the broker, then check the key's `revoked` field in the
  broker's state file. If it is `false`, stop the broker, revoke the key again
  and start the broker. Before the restart the field proves nothing. Scripts
  that change keys under a running broker have to be adapted.
- **Only one key broker can serve a state file.** 0.3.8 locks a file next to it
  (`broker.json.lock`), which has to belong to the user the broker runs as. A
  second broker waits ten seconds and then does not start.
  [deployment.md](deployment.md#keys-bring-your-own-key) has the details.
  `keys serve --stop-with-stdin` is new: the broker stops when its standard
  input ends. The fine-tuning functions of the Python SDK use it, so that a run
  that crashed leaves no broker behind and can be resumed. Within one program,
  results and threads that use the same run share its broker.
- **Revoking one of two active assets that use the same key no longer revokes
  the key.** A broker revokes every version of a key at once, so the message
  waits until the other asset is revoked too, or, if the two use different
  versions, an operator has dealt with it. Messages that wait do not hold up others.
  The control plane refuses the revoked asset at once, and the warning is raised
  after five minutes. 0.3.6 sent the message.
- **The chain is read under a time limit and without the lock that requests
  need.** With the same slow view, a request that writes waited at most five
  seconds in our test. An operation fails when it waits for a lock in the
  database for ten seconds, or when one of its statements takes 30. Someone who
  owns the tables can lift both limits within one operation.
- **A lost database connection is noticed after about a minute.** If a firewall
  or a crashed host drops a connection without closing it, the operation that
  waits on it fails then. Before, it could wait for more than two hours. The
  database ends a transaction that has been idle for a minute, so that it does
  not keep the locks of an operation whose connection was lost. The connection
  string can set other values, all in seconds: `keepalives_idle`,
  `keepalives_interval`, `keepalives_retries` (a number) and `tcp_user_timeout`.
  On Linux the last one decides, whatever the number of retries is.
- **`/ready` answers 503 and names the problem,** for example
  `{"ready": false, "problems": ["audit_chain"]}`: at once for a broken chain,
  and after five minutes for background work, checks or checkpoints that make
  no progress. **If a load balancer uses `/ready`, it stops sending requests in
  those states**; [deployment.md](deployment.md#operations) says what to do.
- **`/ready` can also list `warnings`, with status 200:** an undelivered
  revocation, message deliveries that hang, audit events the database did not
  store, a slow audit check, or one background task that keeps failing. Alert
  on them too.
- **Two control planes no longer write into the same temporary anchor file.** In
  0.3.6 the anchor file could become unreadable when an old process still ran
  while a new one started. Both have to be 0.3.8 for this, so stop every 0.3.6
  process before the upgrade. One at a time is still the only supported way to
  run them. An anchor kept in OpenBao is not affected.
- **A state anchor that cannot be written makes `/ready` answer 503** after five
  minutes: `state_anchor` while a revocation, another withdrawal or a new privacy
  ledger waits for it,
  `audit_checkpoint` when a checkpoint is due. 0.3.6 only logged it.
- New metrics: `encompute_background_age_seconds`,
  `encompute_audit_check_age_seconds`,
  `encompute_audit_checkpoint_overdue_seconds`,
  `encompute_undelivered_revocation_seconds` and
  `encompute_background_errors_total`.
- **The events from before the upgrade are fixed in the anchor,** by the
  position and hash of the last one. Recovery refuses a database in which they
  were changed.

## Upgrading

The full steps are in
[deployment.md](deployment.md#upgrading-from-036-to-038). In short:

1. Stop every control-plane process, then back up the database and the anchor
   together.
2. If you keep a copy of the audit trail outside the database, compare the
   newest events with it. The upgrade keeps every event it finds.
3. List the key revocations that never reached their broker, with the query
   under "Lost key revocations". The next step sends them. If you have already
   replaced one of those keys in its broker, mark its message as delivered
   first; [deployment.md](deployment.md#upgrading-from-036-to-038) says how.
   Do the same for a broker you no longer run.
4. Start 0.3.8. It migrates the database, keeps every existing event as it
   is, and records in the anchor the position and hash of the last one without
   a signature. The next event, `audit.signing.started`, is the first signed
   one and names both. After that no unsigned event is accepted.
5. Compare that position and hash with the last event of the backup of step 1.
   If they differ, someone changed the database in between: restore the backup.
   Nothing else shows this, so do not skip it. If the start also logs
   `revocations_without_record`, ask the owners of the assets it names whether
   they revoked them: no audit event says so, and no key broker is told. The same
   line can appear later, about a minute after a row was changed.
6. Upgrade every key broker (the `encompute` command) too, with the broker
   stopped. The fix for a key revoked by hand needs 0.3.8 in both the command and
   the running broker.
7. Upgrade each compiled artifact with `encompute migrate ARTIFACT --out DIR`,
   or recompile it: 0.3.8 refuses one compiled by 0.3.6 (`ENC1401`). Do it on
   every party that shares the artifact.

To go back to 0.3.6, restore the database and the anchor from the backup of
step 1, together. Everything recorded since then is lost.

`encompute-control recover` on a backup from before the upgrade may ask for
`--audit-head POSITION:HASH`. Read the two values from the backup itself:
[deployment.md](deployment.md#upgrading-from-036-to-038) says how.

## What still applies

- **0.3.8 cannot tell whether an event recorded before the upgrade was
  forged,** even if a signed checkpoint covers it. This includes the events
  after the last checkpoint. The upgrade does not sign them one by one. They
  are marked `not_individually_signed`.
- **The newest events can still be removed while the service is stopped,** if
  no checkpoint covers them yet. `ENCOMPUTE_AUDIT_CHECKPOINT_EVERY` sets how
  many events a checkpoint may wait for.
- **A change to an event already checked is found late:** when the next pass
  over the chain reaches it, about a minute for a small trail and about seven
  for a million events. Someone who makes the reads fail can stretch that to
  about seven and twenty minutes before `/ready` answers 503.
- **Damage at the end of the chain stops every operation that writes an
  event:** a row planted right after the newest event, or the newest event
  removed. Jobs are then not scheduled and a new revocation is refused, because
  neither can be recorded. The alarm is raised, and earlier revocations are
  still enforced and delivered.
- **Someone who owns the database tables can always hide data or stop the
  service.** They can also hide an event, or show one without a valid
  signature changed, in the query that serves auditors only, which raises no
  alarm. They cannot write an event that is shown as `valid`, but they can keep
  the signed event of an operation that was rolled back.
- **A key broker the control plane cannot reach keeps releasing the key** until
  the message arrives. Someone who can write the database can delete the
  message: that is reported, but it is not sent again. If they change the
  broker's registered address before the asset is revoked, the message goes
  there and counts as delivered, and nothing reports it. For a broker that had
  no address then, the same holds for the first address it is given. For an asset
  registered before 0.3.8, neither does anything report that the name of its key
  was changed in the database. To be certain, stop the broker, revoke
  the key in its own state with
  `encompute keys revoke --asset KEY --version N` and the options the broker
  runs with, and start it again. Always give the version:
  without it the command revokes the current one, which may be a replacement.
  [deployment.md](deployment.md) says where to find both values.
- **A valid signature says that the control plane wrote the event,** not that
  its operation took effect.
- The other limits are in [KNOWN_LIMITATIONS.md](../KNOWN_LIMITATIONS.md).
