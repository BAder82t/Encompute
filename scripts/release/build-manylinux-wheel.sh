#!/usr/bin/env bash
# Build the Linux Python wheel inside the PyPA manylinux_2_28 image, so that it
# installs on glibc 2.28 and later (Ubuntu 20.04+, Debian 10+, RHEL 8+, Colab).
# A wheel built on the Ubuntu 24.04 runner is tagged manylinux_2_38 and installs
# on almost none of those.
#
#   scripts/release/build-manylinux-wheel.sh [--arch x86_64|aarch64] [--ref GITREF] [-o OUTDIR]
#   scripts/release/build-manylinux-wheel.sh --test WHEEL [--arch x86_64|aarch64]
#
# The build takes the source of GITREF (default HEAD) from `git archive`, never
# the working tree, compiles the pinned OpenFHE inside the container, and uses
# the same environment (scripts/release/env.sh) and the same hashed maturin as
# the release workflow. maturin fails the build if the wheel needs a symbol
# newer than manylinux_2_28.
#
# --test installs the wheel in two clean containers (the manylinux image
# itself, glibc 2.28, Python 3.12; and Debian 12, Python 3.11) and runs an
# encrypted CKKS evaluation and an exact program in each.
set -euo pipefail

# Images pinned by digest (quay.io/pypa, tag `latest` on the day they were pinned).
IMAGE_x86_64="quay.io/pypa/manylinux_2_28_x86_64@sha256:0f9ea13290d1f6b5c77cffbade29e127b0b1905a240afa4d79a18f5276c1a08d"
IMAGE_aarch64="quay.io/pypa/manylinux_2_28_aarch64@sha256:dfe4867a17a887bb249f5a293a001e063c4a2a28b063b1a3a6d72f479cada460"
TEST_IMAGE="python:3.11-slim-bookworm"
PY_TAG="cp311-cp311"

if [ "${1:-}" = "--inside" ]; then
  # ---- inside the manylinux container -------------------------------------
  mkdir -p /encompute && tar -xf /src.tar -C /encompute
  cd /encompute
  channel="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' rust-toolchain.toml)"
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs |
    sh -s -- -y --profile minimal --default-toolchain "$channel" >/dev/null
  export PATH="$HOME/.cargo/bin:$PATH"
  # The whole pinned toolchain now, components included. Left to the first
  # cargo call, rustup installs the components of rust-toolchain.toml while
  # maturin runs, and that install failed in CI ("detected conflict:
  # bin/cargo-fmt").
  rustup toolchain install
  ./scripts/install-openfhe.sh /opt/openfhe
  # OPENFHE_ROOT first: env.sh computes the OpenFHE path remap from it.
  export OPENFHE_ROOT=/opt/openfhe
  # shellcheck disable=SC1091
  . scripts/release/env.sh /encompute/target
  PY="/opt/python/$PY_TAG/bin/python"
  "$PY" -m venv .venv
  awk '/^maturin==/{p=1; print; next} p && /^[a-z]/{p=0} p' scripts/release/python/constraints.txt > /tmp/maturin.txt
  .venv/bin/pip install -q --require-hashes --no-deps -r /tmp/maturin.txt
  .venv/bin/maturin build --release --locked --features openfhe --auditwheel repair \
    --compatibility manylinux_2_28 -i "$PY" -m crates/encompute-py/Cargo.toml -o /out
  # LICENSE, LICENSING.md and THIRD_PARTY_NOTICES.md into dist-info/licenses
  # (the pinned maturin cannot); the check fails a wheel that lacks any.
  python3 scripts/release/add-wheel-licenses.py /out/*.whl
  chown -R "$HOST_UID:$HOST_GID" /out
  ls -l /out
  exit 0
fi

if [ "${1:-}" = "--smoke" ]; then
  # ---- inside a test container: install and run ---------------------------
  PYBIN="$2"
  "$PYBIN" -m venv /tmp/venv
  /tmp/venv/bin/pip install -q numpy /wheel/*.whl
  /tmp/venv/bin/python - <<'PY'
import platform
import numpy as np
import encompute
from encompute import secret, Tensor, u8, u16, u32

w, b = np.random.default_rng(0).normal(0, 0.3, 32), 0.1

@encompute.compile(precision=1e-3)
def score(x: secret[Tensor[32], -1.0:1.0]):
    return encompute.sigmoid(encompute.dot(w, x) + b)

@encompute.compile()
def approve(age: secret[u8, 0:120], income: secret[u32, 0:1_000_000],
            debt: secret[u32, 0:500_000], risk: secret[u16, 0:1000]):
    return (age >= 18) & (debt * 100 < income * 40) & (risk <= 650)

x = np.random.default_rng(1).uniform(-1, 1, 32)
clear, enc = float(score(x)), float(score(x, mode="encrypted"))
assert abs(clear - enc) < 1e-3, (clear, enc)
assert approve(35, 100_000, 20_000, 400, mode="mock") is True
print(f"SMOKE PASS  {platform.libc_ver()[1]}  python {platform.python_version()}  "
      f"clear {clear:.5f}  encrypted {enc:.5f}")
PY
  exit 0
fi

# ---- on the host ------------------------------------------------------------
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SELF="$ROOT/scripts/release/build-manylinux-wheel.sh"
ARCH=x86_64 REF=HEAD OUT="$ROOT/target/manylinux-wheels" TEST=""
while [ $# -gt 0 ]; do
  case "$1" in
    --arch) ARCH="$2"; shift 2 ;;
    --ref) REF="$2"; shift 2 ;;
    -o) OUT="$2"; shift 2 ;;
    --test) TEST="$2"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
case "$ARCH" in
  x86_64) IMAGE="$IMAGE_x86_64"; PLATFORM=linux/amd64 ;;
  aarch64) IMAGE="$IMAGE_aarch64"; PLATFORM=linux/arm64 ;;
  *) echo "unsupported --arch $ARCH (x86_64 or aarch64)" >&2; exit 2 ;;
esac

if [ -n "$TEST" ]; then
  [ -f "$TEST" ] || { echo "no such wheel: $TEST" >&2; exit 2; }
  WDIR="$(cd "$(dirname "$TEST")" && pwd)"
  TMPW="$(mktemp -d)"; trap 'rm -rf "$TMPW"' EXIT
  cp "$WDIR/$(basename "$TEST")" "$TMPW/"
  # glibc 2.28, a Python newer than the build's (the wheel is abi3).
  docker run --rm --platform "$PLATFORM" -v "$TMPW:/wheel:ro" -v "$SELF:/build.sh:ro" \
    "$IMAGE" bash /build.sh --smoke /opt/python/cp312-cp312/bin/python
  docker run --rm --platform "$PLATFORM" -v "$TMPW:/wheel:ro" -v "$SELF:/build.sh:ro" \
    "$TEST_IMAGE" bash /build.sh --smoke python
  exit 0
fi

mkdir -p "$OUT"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
git -C "$ROOT" archive --format=tar -o "$TMP/src.tar" "$REF"
EPOCH="$(git -C "$ROOT" log -1 --format=%ct "$REF")"
echo "building $(git -C "$ROOT" rev-parse "$REF") for $ARCH in $IMAGE"
docker run --rm --platform "$PLATFORM" \
  -e SOURCE_DATE_EPOCH="$EPOCH" -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" \
  -v "$TMP/src.tar:/src.tar:ro" -v "$SELF:/build.sh:ro" -v "$OUT:/out" \
  "$IMAGE" bash /build.sh --inside
ls -l "$OUT"
