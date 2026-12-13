#!/usr/bin/env bash
# Build one or more animations end to end.
#
#   scripts/build.sh flagship healthcare governance collaboration architecture brand
#   scripts/build.sh            # all six
#
# For each: automated QA (both formats), frames (both formats), MP4, WebM,
# GIF, square MP4, 2x poster PNGs, contact sheets in output/qa/, then the
# playback checks (scripts/check-outputs.py).
set -euo pipefail
MEDIA="$(cd "$(dirname "$0")/.." && pwd)"
cd "$MEDIA"
anims=("$@")
[ ${#anims[@]} -eq 0 ] && anims=(flagship healthcare governance collaboration architecture brand)

contact() {
  local anim="$1" fmt="$2" dir=".cache/frames/$1-$2" tiles=()
  local n; n="$(ls "$dir"/f*.png | wc -l | tr -d ' ')"
  for ((i = 0; i < n; i += 30)); do
    tiles+=(-label "$(printf 't=%.0fs' "$((i / 30))")" "$dir/$(printf 'f%05d.png' "$i")")
  done
  local geo="384x216+6+6"
  [ "$fmt" = square ] && geo="270x270+6+6"
  magick montage "${tiles[@]}" -tile 6x -geometry "$geo" -background "#1b1f2a" \
    -fill "#cbd5e1" -pointsize 14 "output/qa/$anim-$fmt-contact.png"
}

mkdir -p output/qa output/png
for a in "${anims[@]}"; do
  echo "== $a"
  node scripts/qa.mjs "$a" --format wide --step 0.25
  node scripts/qa.mjs "$a" --format square --step 0.25
  node scripts/render.mjs "$a" --format wide
  node scripts/render.mjs "$a" --format square
  node scripts/render.mjs "$a" --format wide --poster
  node scripts/render.mjs "$a" --format square --poster
  scripts/encode.sh "$a"
  contact "$a" wide
  contact "$a" square
done

# Playback checks on what was just built.
scripts/check-outputs.py "${anims[@]}"
