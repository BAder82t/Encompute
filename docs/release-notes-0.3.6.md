# Encompute 0.3.6: release notes

A patch release for the stable 0.3 line. Its main change is an opt-in
freshness anchor for the state that `encompute aggregate join` keeps. For a
party that turns it on, it closes the residual left open in 0.3.5: a
`--state` restored from an older copy. It also adds native TLS clients, an optional passphrase for
`secret.key`, a SecAgg coordinator outbox, `aggregate pending` and
`aggregate resolve`, bounded evaluator program tables, one-use upload grants,
and start-up warnings for secrets in plain environment variables. No
database schema or wire protocol changed; the CLI gains new commands and
options. The changes were reviewed by
the maintainers with AI assistance. This is an internal review. No external
review has been done.

## Who should upgrade

Everyone on 0.3.5 or earlier can upgrade. 0.3.6 supersedes 0.3.5 and gets
the security fixes of the 0.3 line.

- Parties that run secure aggregation with privacy budgets and keep their
  `--state` where a backup or a snapshot could restore it should turn on the
  state anchor.
- Operators of the control plane in production mode should read "Behaviour
  changes to plan for": the database connection and the plain secret
  variables now produce warnings.
- Versions 0.3.0-rc.1 to 0.3.4 still have the advisory
  GHSA-j974-rrjp-mqwq that 0.3.5 fixed.

## What changed

- **State anchor for `aggregate join` (opt-in).** `--state-anchor
  bao-kv:MOUNT` (OpenBao or Vault KV-v2, written with compare-and-set) or
  `--state-anchor file:PATH`, or `ENCOMPUTE_STATE_ANCHOR`. The state's
  generation is kept where a restored copy of `--state` does not reach it. A
  join refuses an older, forked, other-party or unanchored copy with
  `ENC2202` before anything is sent. A configuration error is `ENC2605`. For
  an OpenBao or Vault with a private CA, set `BAO_CACERT`, and for a client
  certificate `BAO_CLIENT_CERT` and `BAO_CLIENT_KEY`. The anchor is sticky:
  once a state is anchored, a join without its anchor is refused. How to
  turn it on and recover: [guide.md](guide.md#state-anchor).
- **`encompute aggregate pending` and `encompute aggregate resolve`.**
  `pending --state STATE` lists the pending charges and the unresolved
  assets and writes nothing. `resolve --state STATE --asset ASSET --party
  PARTY --key KEY` clears only that asset's unresolved entry, after the owner
  checked the ledger with the coordinator's operator, and keeps the pending
  charges. In 0.3.5 the entry had to be edited by hand.
- **SecAgg coordinator outbox.** The control-plane messages that follow a
  release (privacy commits, the round's completion) are written to
  `control-outbox.json` in the coordinator's `--ledger` directory before the
  release, then delivered; what is not delivered stays there, so a
  coordinator that stops or a control plane that is down loses none. If they
  cannot be written, nothing is released. They are delivered at the next
  `aggregate serve` start, or with `encompute aggregate flush --ledger DIR`
  (`--list` shows what waits; `--discard ID` removes one the control plane
  refuses for good). `flush` needs the coordinator's service key
  (`ENCOMPUTE_SERVICE_ID`, `ENCOMPUTE_SERVICE_KEY_FILE`). A reservation that
  gates a release stays synchronous and fails closed. Message IDs are derived
  under the coordinator's service key, so a resend is counted once and no
  other sender can compute an ID in advance; the control plane applies a
  privacy event through its ledger whatever its message ID.
- **Evaluator.** A job's grant admits one program upload and one key upload:
  a spent grant gets 409 Conflict, and a refused upload leaves it unspent.
  The program table is bounded by `ENCOMPUTE_MAX_PROGRAMS` (default 256) and
  `ENCOMPUTE_PROGRAM_IDLE_SECS` (default 86400; `0` means no age bound),
  least recently used first. An evicted program fails with "program not
  loaded" and is uploaded again. New metrics: `encompute_programs_loaded`,
  `encompute_programs_max`, `encompute_program_evictions_total`.
- **Native TLS clients.** The control plane's PostgreSQL connection honours
  `sslmode`, `sslrootcert`, `sslcert` and `sslkey` (rustls with the ring
  provider, no OpenSSL). The key broker's OpenBao or Vault client takes
  `BAO_CACERT` (or `VAULT_CACERT`) and `BAO_CLIENT_CERT` and
  `BAO_CLIENT_KEY`.
- **Optional passphrase for `secret.key`.** `encompute keys generate
  --encrypt` (or `--passphrase-file PATH`), `encompute keys encrypt PATH` and
  `encompute keys decrypt PATH`. The passphrase comes from
  `ENCOMPUTE_SECRET_KEY_PASSPHRASE_FILE` or `ENCOMPUTE_SECRET_KEY_PASSPHRASE`,
  never from a command-line value. Argon2id (64 MiB, 3 passes) derives the
  key and ChaCha20-Poly1305 seals the file. Unencrypted stays the default.
- **Start-up warnings for plain secrets.** In production mode the control
  plane prints one warning for each of `ENCOMPUTE_DATABASE_URL`,
  `ENCOMPUTE_ANCHOR_BAO_TOKEN` and `ENCOMPUTE_METRICS_TOKEN` that is set
  (production mode refuses `ENCOMPUTE_DEV_TOKEN_SECRET` outright, as
  before), and a key broker that uses an
  OpenBao root key does the same for `BAO_TOKEN` or `VAULT_TOKEN`. Each
  warning names the variable and never its value.
- **Wheels.** The Python wheels contain `LICENSE`, `LICENSING.md` and
  `THIRD_PARTY_NOTICES.md`. The notices cover the GNU OpenMP runtime
  (libgomp, GPL-3.0 with the GCC Runtime Library Exception 3.1) bundled in
  the Linux wheels. Its corresponding source is available on request.
- **Fix.** `encompute migrate` in 0.3.5 reported a real 0.3.5 party state as
  "not an Encompute artifact". 0.3.6 recognises 0.3.5 and anchored states and
  never rewrites them.
- **CI.** The anchor runs against OpenBao, and the database TLS tests run
  against a PostgreSQL that requires TLS and a client certificate.
- **New dependencies.** `argon2` (with `blake2` and `password-hash`),
  `tokio-postgres-rustls`, `tokio-rustls` and `x509-cert`. `rcgen` and
  `x509-parser` are used by tests only.
- **Assurance.** New entries INV-426 to INV-430, INV-440, INV-441, INV-450
  to INV-453, INV-460 to INV-462, INV-465 and INV-466
  ([assurance.md](assurance.md)).

## Behaviour changes to plan for

- **`sslmode=prefer` now uses TLS when the server offers it.** 0.3.5 always
  connected without TLS. `prefer` does not verify the server, so it gives
  protection against listening only. Use `verify-full` with `sslrootcert`.
- **An invalid `sslmode` is refused** when the connection string is read.
  The valid values are `disable`, `prefer`, `require`, `verify-ca` and
  `verify-full`.
- **A connection string whose `sslmode` cannot be read reliably is
  refused.** This happens when the driver finds an `sslmode` that Encompute's
  reader did not, for example an unencoded `?` in the password. Percent-encode
  reserved characters such as `? # @ /` in the password.
- **`sslrootcert=system` needs `sslmode=verify-full`**, as in libpq 16. With
  `require` or `verify-ca` it would accept any publicly certified host.
- **A TLS setting given twice is refused** (`sslmode`, `sslrootcert`,
  `sslcert`, `sslkey`), in the URL and the `key=value` form.
- **A database that accepts the connection and never answers** now ends the
  start-up with an error after about 20 s instead of hanging.
- **Production mode warns when the database connection is not
  `sslmode=verify-full`.** Version 0.4 will refuse it unless
  `ENCOMPUTE_ALLOW_UNVERIFIED_DATABASE_TLS` or
  `ENCOMPUTE_ALLOW_PLAINTEXT_DATABASE` is set. 0.3.6 does not read those two
  variables.
- **Version 0.4 will refuse plain secrets in production mode.** Move the
  variables named above to their `_FILE` forms now.
- **A spent upload grant gets 409.** Clients of 0.3.5 upload each kind once
  per job, so they are not affected.
- **An anchor outage stops the joins of an anchored party.** This fails
  closed on purpose.

## Recompiling

A compiled artifact (`.encompute`) records the version of Encompute that
compiled it, and 0.3.6 refuses one compiled by 0.3.5 (`ENC1401`). Upgrade
each artifact in one of two ways:

- `encompute migrate ARTIFACT --out DIR`, run with 0.3.6, writes
  `DIR/<name of ARTIFACT>` with its metadata regenerated and leaves the
  original unchanged. It does this only when the program, plan and
  parameters are byte-identical to what 0.3.6 compiles, so the keys made for
  the artifact still match. Otherwise it refuses: recompile and generate new
  keys.
- Compile the source again with `encompute compile`.

This was run against the released 0.3.5 binary. A 0.3.5 artifact was
refused with `ENC1401`. `migrate --out` upgraded it, and the upgraded copy
was byte-identical to a fresh 0.3.6 compile of the same source: only the
compiler version in `manifest.json` changed. 0.3.5 refuses the upgraded
copy, so upgrade together the parties, coordinators and evaluators that
share an artifact, and keep the 0.3.5 copy in case you go back.

## Mixing versions and going back

- **An anchored `--state` cannot go back.** It is written in a new format
  that 0.3.5 and 0.3.4 refuse with `ENC2102` before they send anything. This
  was checked against the released binaries. Without `--state-anchor`,
  0.3.6 reads and writes `--state` as 0.3.5 does. Only the anchor's
  custodian can reset an anchor, and a hand-edited file gives up the
  protection.
- **An encrypted `secret.key` cannot go back.** 0.3.5 and older stop with
  `ENC1601` and leave the file unchanged. Run `encompute keys decrypt` with
  0.3.6 first.
- **Before going back to 0.3.5 with a coordinator outbox,** run `encompute
  aggregate flush --ledger DIR`. 0.3.5 does not read `control-outbox.json`.
- **The wire protocol did not change.** A 0.3.6 party joins a 0.3.5
  coordinator and the reverse. The party's protection comes from its own
  `aggregate join`.
- No database schema, anchor or receipt format changed.

## What still applies

These limits remain, and are listed in
[KNOWN_LIMITATIONS.md](../KNOWN_LIMITATIONS.md):

- **A `--state` restored from an older copy is not detected without the
  anchor.** Without `--state-anchor`, 0.3.6 behaves as 0.3.5 does: safe while
  the coordinator keeps its ledger (`ENC2201`), undetected if the ledgers are
  restored to the same point as the states.
- **What the anchor does not detect.** The anchor restored together with the
  state; a state restored to before the anchor was turned on and used
  without it; changes by whoever administers the anchor or can write
  `--state` (a state one write ahead and chained to the anchor). The first
  anchored join trusts the state it finds and prints its SHA-256: check that
  it is your latest `--state`. With the anchor, a missing or discarded
  `--state` is refused until the anchor's custodian resets the anchor; without
  the anchor it starts over.
- **Upload grants are not bound to a client.** After an evaluator restart a
  spent grant can be used again until it expires (at most an hour). 0.4
  changes the protocol.
- **The evaluator's program bound counts programs, not their size.**
- **The scheduler's gate estimate is a constant.** Changing it needs a schema
  change, so it is not in a patch release.
- **No Encompute service terminates TLS.** Only the clients above speak TLS.
- **The `secret.key` passphrase protects the file at rest.** It does not
  protect a running client, and a weak passphrase can be guessed offline.
- **The coordinator outbox covers only messages after a release,** and needs
  `--ledger`. Queued messages of an earlier round may arrive after a later
  round's messages. The file's entries are each bound to the service key,
  but removing or reordering whole entries is not detected.
- The residual limits of 0.3.3 to 0.3.5 still apply (see the
  [0.3.5 notes](release-notes-0.3.5.md)).

## Upgrade

[Upgrading from 0.3.5 to 0.3.6](deployment.md#upgrading-from-035-to-036).
From 0.3.4, 0.3.3 or 0.3.0, install 0.3.6 and follow the steps for those
versions in the same page.

## The release wheels

- `encompute-0.3.6-cp311-abi3-macosx_11_0_arm64.whl` (macOS arm64);
- `encompute-0.3.6-cp311-abi3-manylinux_2_38_x86_64.whl` (Linux x86_64,
  built on Ubuntu 24.04; it needs glibc 2.38 or later).

These names follow the release workflow, which builds the wheels as 0.3.5
did and then adds the licence files to each wheel.
The wheels on PyPI are listed in the [README](../README.md#install).

## Verifying

[verify-release.md](verify-release.md): use the tag `v0.3.6`. The image
digests are in the release's `images.txt` files.
