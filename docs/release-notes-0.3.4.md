# Encompute 0.3.4: release notes

A narrow patch release for the stable 0.3 line. It contains dependency,
container image and CI updates, the re-checked dependency exceptions and
corrected documentation, and nothing else. Encompute's own security code is
not changed: the one change under `crates/*/src` adapts the control plane's
development-token code to the jsonwebtoken 12 API (see "Development tokens"
below); everything else there, including the anchor, the privacy accounting,
the key brokers and the governance checks, is the code of 0.3.3. No API,
artifact format, database schema or migration changes. A compiled artifact (`.encompute`) records the
version of Encompute that compiled it, so 0.3.4 refuses one compiled by 0.3.3 (`error[ENC1401]: manifest.json differs from what this Encompute writes; recompile the artifact`)
until it is recompiled with `encompute compile`. Receipts, the state anchor and development tokens written by
0.3.3 were checked to verify under 0.3.4. 0.3.3 and 0.3.0 are not modified: their tags, artifacts
and digests stay as published.

## Who should upgrade

0.3.4 is the current supported release and supersedes 0.3.3. Upgrade from
0.3.3 to get the dependency and base image fixes; there is no database
migration, but recompile your compiled artifacts (`.encompute`) with 0.3.4 (see
[Upgrading from 0.3.3 to 0.3.4](deployment.md#upgrading-from-033-to-034)).
From 0.3.0, follow
[Upgrading from 0.3.0 to 0.3.3](deployment.md#upgrading-from-030-to-033-security-upgrade)
and install 0.3.4 where it says 0.3.3: the steps, including the review of
every ledger's genesis before `anchor-ledgers`, are the same. 0.3.1 and 0.3.2
remain failed release attempts and must not be used.

## What changed

- **Rust dependencies.** `heapless` 0.9.4, `rustix` 1.1.6 and `tokio` 1.53.3
  (advisories rated unsound); `curve25519-dalek` 5.1.0, `serde_json` 1.0.157,
  `url` 2.5.9, `rustls-webpki` 0.103.17, `webpki-roots` 1.0.12 and `ctutils`
  0.4.9 for the advisories `cargo deny` reported; `ed25519-dalek` 3.0 in
  place of 2.2, and jsonwebtoken 12, which brings `p256`/`p384` 0.14 and
  `rsa` 0.10 (not affected by RUSTSEC-2023-0071, so that exception is gone).
  Yanked `ecdsa`, `pin-project-lite` and `serde` versions are replaced. The
  advisory IDs are in the [changelog](../CHANGELOG.md).
- **Development tokens.** With jsonwebtoken 12 an empty HMAC secret is
  refused. In development mode, an empty `ENCOMPUTE_DEV_TOKEN_SECRET` now
  makes signing and checking development tokens fail with an authentication
  error, where 0.3.3 used the empty key. Production mode refuses development
  tokens as before.
- **Container images.** The images use the current `debian:bookworm-slim`
  and `python:3.11.17-slim-bookworm` digests, and every runtime stage runs
  `apt-get upgrade`: Debian 12 is oldstable, and the fixed glibc,
  util-linux, PAM, zlib, zstd, apt and tzdata packages were only in
  `oldstable-security`. The 0.3.3 images do not have these updates.
- **Python locks.** The lock cutoff moves to 2026-12-10: `certifi`
  2026.11.20 (PYSEC-2026-4320), `filelock` 4.4.2 and patch releases of
  `charset-normalizer`, `idna`, `packaging`, `pyyaml` and `regex`.
- **Dependency exceptions.** Every entry in `security/exceptions.toml` was
  checked again. 42 are kept (3 critical, 21 high, 18 medium; 40
  `not_affected`, 2 `accepted_risk`), approved on 2026-12-11, and **all expire
  on 2027-03-29**. The training image stays on PyTorch 2.3.1 and Transformers
  4.46.3, which these exceptions cover. A later release is needed before
  2027-03-29: the release gate refuses expired exceptions.
- **CI and packaging.** The macOS jobs run on `macos-15`. A manual PyPI
  workflow (`pypi.yml`) and a `manylinux_2_28` Linux wheel build were added;
  they do not change the release's own artifacts.
- **Documentation.** The README is short and the full text is in
  [guide.md](guide.md). The security wording is corrected: advisory
  GHSA-rm8x-939m-3fgp came from the maintainers' internal review, which was
  AI-assisted and is not an independent audit; earlier documents that
  describe the review of 0.3.0-rc.3 as independent or external are kept as
  history and have not been re-verified.

## The release wheels

The release workflow builds two wheels, both for CPython 3.11 or later
(abi3):

- `encompute-0.3.4-cp311-abi3-macosx_11_0_arm64.whl` (macOS arm64);
- `encompute-0.3.4-cp311-abi3-manylinux_2_38_x86_64.whl` (Linux x86_64,
  built on Ubuntu 24.04; it needs glibc 2.38 or later).

## What still applies

0.3.4 does not change what 0.3.3 fixed or what it left open. The residual
limits of advisory
[GHSA-rm8x-939m-3fgp](https://github.com/BAder82t/Encompute/security/advisories/GHSA-rm8x-939m-3fgp)
(its "What 0.3.3 does not fix") apply to 0.3.4 unchanged, as do the
[0.3.3 notes](release-notes-0.3.3.md), the [0.3.0 notes](release-notes-0.3.0.md)
and [KNOWN_LIMITATIONS.md](../KNOWN_LIMITATIONS.md): the check-to-use gap,
the anchor restored with the database, no supported downgrade to 0.3.0, and
the review of ledger genesis before `anchor-ledgers`.

## Verifying

[verify-release.md](verify-release.md): use the tag `v0.3.4`. The image
digests are in the release's `images.txt` files.
