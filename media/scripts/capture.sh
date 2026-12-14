#!/usr/bin/env bash
# Capture real Encompute runs for the animations.
#
# Every number an animation shows comes from a log this script writes. It
# installs the published release (not a development build), checks each file
# against the release's SHA256SUMS, runs the release's own examples, and
# writes the logs to recordings/v<version>/.
#
#   scripts/capture.sh                 # all captures
#   scripts/capture.sh flagship 16     # some of them
#
# Two-digit targets run the release's example of that number; names run
# source/capture_<name>.py. Examples 15-17 and the healthcare capture use
# PyTorch, which cannot share a process with OpenFHE on macOS (see the
# release's KNOWN_LIMITATIONS.md): run those with scripts/capture-linux.sh.
# Afterwards, scripts/extract.py and scripts/extract_architecture.py turn the
# logs and the source tarball into the JSON the scenes read.
#
# Environment:
#   ENCOMPUTE_VERSION   release to capture (default 0.3.5)
#   RELEASE_DIR         a folder that already holds the release files; they are
#                       still checked against SHA256SUMS
#   PYTHON_BASE         Python 3.11+ used to build the venv (default python3.12)
set -euo pipefail

VER="${ENCOMPUTE_VERSION:-0.3.5}"
MEDIA="$(cd "$(dirname "$0")/.." && pwd)"
CACHE="$MEDIA/.cache/v$VER-$(uname -s)-$(uname -m)"
REC="$MEDIA/recordings/v$VER"
URL="https://github.com/BAder82t/Encompute/releases/download/v$VER"
PY_BASE="${PYTHON_BASE:-python3.12}"

case "$(uname -s)-$(uname -m)" in
  Darwin-arm64) CLI="encompute-$VER-macos-arm64"; WHEEL="encompute-$VER-cp311-abi3-macosx_11_0_arm64.whl" ;;
  Linux-x86_64) CLI="encompute-$VER-linux-x86_64"; WHEEL="encompute-$VER-cp311-abi3-manylinux_2_38_x86_64.whl" ;;
  *) echo "no release build for $(uname -s)-$(uname -m)" >&2; exit 1 ;;
esac

mkdir -p "$CACHE/release" "$REC"

sha256_check() {
  if command -v sha256sum >/dev/null; then sha256sum -c -; else shasum -a 256 -c -; fi
}

fetch() {
  local f="$1"
  [ -s "$CACHE/release/$f" ] && return 0
  if [ -n "${RELEASE_DIR:-}" ] && [ -s "$RELEASE_DIR/$f" ]; then
    cp "$RELEASE_DIR/$f" "$CACHE/release/$f"
  else
    curl -fsSL -o "$CACHE/release/$f" "$URL/$f"
  fi
}

setup() {
  # SHA256SUMS always comes from the public release, never from RELEASE_DIR.
  curl -fsSL -o "$CACHE/release/SHA256SUMS" "$URL/SHA256SUMS"
  for f in "$WHEEL" "$CLI.tar.gz" "encompute-$VER-source.tar.gz"; do
    fetch "$f"
    (cd "$CACHE/release" && grep " $f\$" SHA256SUMS | sha256_check) >&2
  done
  if [ ! -x "$CACHE/$CLI/encompute" ]; then
    tar -xzf "$CACHE/release/$CLI.tar.gz" -C "$CACHE"
  fi
  if [ ! -d "$CACHE/encompute-$VER/examples" ]; then
    tar -xzf "$CACHE/release/encompute-$VER-source.tar.gz" -C "$CACHE" "encompute-$VER/examples"
  fi
  if [ ! -x "$CACHE/venv/bin/python" ]; then
    env -u CONDA_PREFIX "$PY_BASE" -m venv "$CACHE/venv"
    "$CACHE/venv/bin/pip" install -q --upgrade pip
    # As CI does: CPU-only PyTorch, and the Transformers/PEFT versions CI tests.
    "$CACHE/venv/bin/pip" install -q torch --index-url https://download.pytorch.org/whl/cpu
    "$CACHE/venv/bin/pip" install -q "encompute[huggingface] @ file://$CACHE/release/$WHEEL" numpy \
      "transformers==4.46.3" "peft==0.12.0"
  fi
}

# Header for every log: what ran, where, when.
header() {
  local py="$CACHE/venv/bin/python"
  echo "# capture: $1"
  echo "# encompute release: v$VER ($WHEEL, $CLI.tar.gz; sha256 checked against $URL/SHA256SUMS)"
  echo "# python sdk: $("$py" -c 'import encompute; print(encompute.__version__)' 2>/dev/null || echo unknown)"
  echo "# cli: $("$CACHE/$CLI/encompute" --version 2>/dev/null || echo unknown)"
  echo "# machine: $(uname -sm); $(sysctl -n machdep.cpu.brand_string 2>/dev/null || grep -m1 'model name' /proc/cpuinfo | cut -d: -f2); $( (sysctl -n hw.ncpu 2>/dev/null || nproc) ) cores"
  echo "# python: $("$py" -c 'import sys; print(sys.version.split()[0])')"
  echo "# torch: $("$py" -c 'import torch; print(torch.__version__)' 2>/dev/null || echo none)"
  echo "# started: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
}

run_example() {
  local name="$1" dir="$CACHE/encompute-$VER/examples/$1" log="$REC/example-$1.log" rc=0
  { header "examples/$name/run.sh"; echo; } > "$log"
  BIN="$CACHE/$CLI" PYTHON="$CACHE/venv/bin/python" EXAMPLES_MODE=standard \
    bash "$dir/run.sh" >> "$log" 2>&1 || rc=$?
  { echo; echo "# exit: $rc"; echo "# finished: $(date -u +%Y-%m-%dT%H:%M:%SZ)"; } >> "$log"
  redact "$log"
  echo "$name: exit $rc -> ${log#$MEDIA/}"
}

run_script() {
  local name="$1" script="$MEDIA/source/capture_$1.py" log="$REC/$1.log" rc=0
  { header "source/capture_$1.py"; echo; } > "$log"
  (cd "$CACHE" && env -u CONDA_PREFIX PATH="$CACHE/$CLI:$PATH" \
    "$CACHE/venv/bin/python" "$script" "$REC") >> "$log" 2>&1 || rc=$?
  { echo; echo "# exit: $rc"; echo "# finished: $(date -u +%Y-%m-%dT%H:%M:%SZ)"; } >> "$log"
  redact "$log"
  echo "$name: exit $rc -> ${log#$MEDIA/}"
}

# Logs are committed: show the capture folder as <media> and the home folder
# as ~, so no local user name ends up in the repository.
redact() {
  MEDIA_DIR="$MEDIA" perl -pi -e 's/\Q$ENV{MEDIA_DIR}\E/<media>/g; s/\Q$ENV{HOME}\E/~/g' "$1"
}

setup

targets=("$@")
[ ${#targets[@]} -eq 0 ] && targets=(flagship healthcare 01 03 04 06 08 09 10 11 12 14 15 16 17)
for t in "${targets[@]}"; do
  case "$t" in
    [0-9][0-9]) run_example "$(cd "$CACHE/encompute-$VER/examples" && ls -d "${t}"_* | head -1)" ;;
    *) run_script "$t" ;;
  esac
done
