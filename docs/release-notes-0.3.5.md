# Encompute 0.3.5: release notes

A security release for the stable 0.3 line. It fixes advisory
GHSA-j974-rrjp-mqwq (ENC-SF-2026-414, High, CVSS 7.1): a malicious
coordinator could get releases of a party's data that the party's `--state`
never counted, and so spend a privacy budget again. It changes the `aggregate
join` command and the code behind it, and nothing else. Dependencies, base
images, locks and the dependency exceptions (expiring 2027-03-29) are those
of 0.3.4. The fix and its review were done by the maintainers with AI
assistance; this is an internal review, not an independent audit.

## Who must upgrade

Every version with `encompute aggregate join` is affected: **0.3.0-rc.1 to
0.3.4** (rc.1 to rc.3 have the same join with no lock at all; by reading the
code). Upgrade if you run secure aggregation with differential privacy and
privacy budgets, as a party or as a coordinator. 0.3.5 supersedes 0.3.4.

The parties' `aggregate join` binary is what matters: a party that joins
with 0.3.4 is not protected, whatever the coordinator runs.

## What was wrong

The budget check of `aggregate join` depends on the ledger checkpoint in the
party's `--state`. Three things got around it:

- **Concurrent joins on a forked ledger.** The join checked the checkpoint
  under the state's lock, released the lock for the round, and recorded the
  new checkpoint afterwards. A coordinator that copied its ledger directory
  and served one round on each copy at the same time got both rounds
  released when the parties joined both with one `--state`. Repeated at every
  round, 25 releases of one party's data ran on a budget that affords 13
  (runs of the released 0.3.3 CLI). Two coordinator replicas restored from
  one backup cause the same without malice.
- **A receipt from another ledger than the one shown.** At release the
  coordinator charges whatever is in its ledger directory. With the ledger
  files moved aside after the offer, the release was charged to a fresh
  ledger, and the join accepted a receipt whose checkpoint was below its own
  and recorded nothing. This needs no timing and works at every round.
- **A join that failed after contributing** (a withheld receipt, a timeout,
  a killed process) recorded no charge, though the round may have released.

## What 0.3.5 does

- **One join at a time per `--state`.** A join holds the state's lock
  (`STATE.lock`) from reading the checkpoints until the new ones are
  written. A second join with the same `--state` waits, and says so on
  stderr, for at most `--lock-timeout` seconds (default 600); then it fails
  and has sent nothing. A copy of the ledger that does not extend the first
  round's checkpoint is refused with ENC2202 ("the ledger has N entries but
  M were already seen", or "the ledger is forked").
- **The charge is written before the input is sent.** Just before its
  masked input leaves, the join writes the round's charge to `--state`
  (`pending`) and never drops it. The budget check counts it unless the
  ledger shown holds that round's own reservation with the same charge.
- **A receipt is recorded only if it advances.** Each charged asset's
  checkpoint must advance past the one the join checked, by at least a
  reservation and a commit past the ledger shown, by compare-and-set.
  Otherwise the join fails with ENC2202, prints no success line, keeps the
  charge, and marks the asset unresolved in `--state`.

## Behaviour changes to plan for

- **Joins sharing one `--state` run one after the other.** The lock covers
  every aggregation spec, so a slow coordinator can make a party miss
  another coordinator's rounds for up to `--lock-timeout` seconds. Two
  honest rounds that overlap on one ledger directory no longer both run for
  such a party: the round whose ledger was shown before the party's other
  round released is refused (ENC2202). Run them one after the other.
- **A round that fails after the input was sent still costs budget.** Even
  an honest failure counts against the asset (fail-closed), so a coordinator
  or a network that fails every round after the inputs are sent can exhaust
  a budget without releasing anything. A round that fails before the input
  (keys, shares) costs nothing. A party dropped after its input stays among
  the round's contributors, its ledger is charged, and the round counts once;
  it is an over-count only if the round fails or is released without that
  input.
- **ENC2202 for a receipt that does not advance, or for a forked ledger.**
  Any later round in which one of the participant's assets is unresolved is
  refused before contributing, until the owner checks the ledger with the
  coordinator's operator and deletes the asset's entry under `unresolved` in
  `--state` ([errors.md](errors.md)). There is no command for this yet.
- **`--state` grows by one `pending` entry per round** joined past the
  owner's input (a few hundred bytes). Entries are never dropped; there is
  no command to drop one. Review them with `jq .pending STATE`.

## Recompiling

A compiled artifact (`.encompute`) records the version of Encompute that
compiled it. 0.3.5 refuses one compiled by 0.3.4 (`error[ENC1401]:
manifest.json differs from what this Encompute writes; recompile the
artifact`) until it is recompiled with `encompute compile`. This was checked
with the released 0.3.4 binaries and the 0.3.5 build. A receipt written by
0.3.4 verifies under 0.3.5 against the recompiled model. Recompile every
artifact after upgrading, on parties and coordinators alike.

## Mixing versions and going back

- 0.3.4 reads a 0.3.5 `--state` (it ignores `pending` and `unresolved`) but
  does not count the pending charges, and its next join rewrites the file
  without them. Do not go back to 0.3.4 or earlier with a `--state` that
  0.3.5 has written, or the charges are lost. This was run: a round with
  the released 0.3.4 CLI for one party, on a `--state` written by 0.3.5,
  released, and the file came back without its `pending` charge.
- A 0.3.5 party that joins a 0.3.4 coordinator works (a round with a 0.3.4
  coordinator and three 0.3.5 parties released): the protocol did not
  change. The party's protection is its own `--state`.
- No database schema, API, anchor or receipt format changed.

## What still applies

These limits remain, and are listed in
[KNOWN_LIMITATIONS.md](../KNOWN_LIMITATIONS.md) and in the advisory:

- **A substitute ledger at least as long as the one shown is recorded, not
  detected.** The party checks that the receipt's checkpoint advances, not
  that the new entries chain from the ledger it was shown, because the
  protocol does not send them. Later rounds must extend the substitute. Each
  owner's budget still counts every round it sent input to, but the
  coordinator's ledger and the receipts' cumulative epsilon then understate
  the spend; only the owners' `--state` files hold the full count.
- **A `--state` restored from an older copy.** Not new in 0.3.5 (every
  version with `aggregate join` has it) and not fixed. While the coordinator
  keeps its ledger, the coordinator refuses the round (ENC2201). If the
  ledgers are restored to the same point as the states (one backup of a
  whole single-host environment, or a coordinator rolling back to match with
  enough colluding parties), nothing detects it and spent budget is spent
  again; a test of the fix, not in the suite, measured one party's input in
  three releases on a budget of two. Keep `--state` out of restorable
  backups, or never restore it to an older copy. The threat model assumes
  each party keeps its `--state`.
- **The lock holds on one host, under one path, on a local disk.** Do not
  put `--state` on a network filesystem, reach it by another path, or delete
  `STATE.lock` while a join runs.
- **A party that discards its `--state`**, or never joined a round of the
  asset, has no checkpoint to compare. First use is trusted.
- **A budget belongs to an asset ID under one privacy policy**, not to the
  records behind it.
- The control plane's own enforcement was not part of this fix, and its
  database-backed tests are for the release gate.
- The residual limits of 0.3.3 and 0.3.4 still apply (see the
  [0.3.4 notes](release-notes-0.3.4.md)).

## Upgrade

[Upgrading from 0.3.4 to 0.3.5](deployment.md#upgrading-from-034-to-035).
From 0.3.3 or 0.3.0, install 0.3.5 and follow the steps for those versions
in the same page.

## The release wheels

- `encompute-0.3.5-cp311-abi3-macosx_11_0_arm64.whl` (macOS arm64);
- `encompute-0.3.5-cp311-abi3-manylinux_2_38_x86_64.whl` (Linux x86_64,
  built on Ubuntu 24.04; it needs glibc 2.38 or later).

These names follow the release workflow, which is unchanged since 0.3.4.

## Verifying

[verify-release.md](verify-release.md): use the tag `v0.3.5`. The image
digests are in the release's `images.txt` files.
