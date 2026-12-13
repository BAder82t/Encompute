#!/usr/bin/env bash
# Run scripts/capture.sh inside a Linux x86_64 container (Ubuntu 24.04, the
# release wheel's minimum glibc). Use it for the training examples (15, 16,
# 17): on macOS the release wheel and PyTorch load two OpenMP runtimes in one
# process and abort (KNOWN_LIMITATIONS.md, "macOS loads two OpenMP runtimes").
#
#   scripts/capture-linux.sh 15 16 17
set -euo pipefail
MEDIA="$(cd "$(dirname "$0")/.." && pwd)"
docker run --rm --platform linux/amd64 -v "$MEDIA:/media" -w /media ubuntu:24.04 bash -c '
  set -e
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq >/dev/null
  apt-get install -y -qq python3.12 python3.12-venv curl ca-certificates libgomp1 >/dev/null
  PYTHON_BASE=python3.12 scripts/capture.sh "$@"
' bash "$@"
