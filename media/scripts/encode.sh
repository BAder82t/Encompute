#!/usr/bin/env bash
# Encode rendered frames into the delivery formats.
#
#   scripts/encode.sh <anim>
#
# Reads .cache/frames/<anim>-wide (and -square if rendered) and writes:
#   output/mp4/<anim>.mp4          1920x1080, 30 fps, H.264 (LinkedIn, YouTube, website)
#   output/webm/<anim>.webm        1920x1080, 30 fps, VP9 (website autoplay)
#   output/gif/<anim>.gif          1200x675, README GIF, optimised palette
#   output/social/<anim>-square.mp4  1080x1080, 30 fps, H.264
#
# GIF_FPS (default 15), GIF_LOSSY (default 30) and GIF_COLORS (default 160)
# trade size for quality; the target is under 5 MB. GIF_ONLY=1 skips the videos.
set -euo pipefail

ANIM="$1"
MEDIA="$(cd "$(dirname "$0")/.." && pwd)"
F="$MEDIA/.cache/frames"
O="$MEDIA/output"
GIF_FPS="${GIF_FPS:-15}"
GIF_LOSSY="${GIF_LOSSY:-30}"
GIF_COLORS="${GIF_COLORS:-160}"
mkdir -p "$O/mp4" "$O/webm" "$O/gif" "$O/social"

ff() { ffmpeg -hide_banner -loglevel error -y "$@"; }

wide="$F/$ANIM-wide"
[ -f "$wide/meta.json" ] || { echo "render first: node scripts/render.mjs $ANIM" >&2; exit 1; }
fps="$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))['fps'])" "$wide/meta.json")"

if [ -z "${GIF_ONLY:-}" ]; then
ff -framerate "$fps" -i "$wide/f%05d.png" -c:v libx264 -preset slow -crf 16 -tune animation \
   -pix_fmt yuv420p -movflags +faststart "$O/mp4/$ANIM.mp4"

ff -framerate "$fps" -i "$wide/f%05d.png" -c:v libvpx-vp9 -crf 30 -b:v 0 -row-mt 1 \
   -deadline good -cpu-used 2 -pix_fmt yuv420p "$O/webm/$ANIM.webm"
fi

pal="$MEDIA/.cache/$ANIM-palette.png"
filt="fps=$GIF_FPS,scale=1200:-1:flags=lanczos"
ff -framerate "$fps" -i "$wide/f%05d.png" -vf "$filt,palettegen=max_colors=$GIF_COLORS:stats_mode=full" "$pal"
ff -framerate "$fps" -i "$wide/f%05d.png" -i "$pal" \
   -lavfi "${filt}[x];[x][1:v]paletteuse=dither=bayer:bayer_scale=4:diff_mode=rectangle" \
   -loop 0 "$MEDIA/.cache/$ANIM-raw.gif"
gifsicle -O3 --lossy="$GIF_LOSSY" "$MEDIA/.cache/$ANIM-raw.gif" -o "$O/gif/$ANIM.gif"

square="$F/$ANIM-square"
if [ -z "${GIF_ONLY:-}" ] && [ -f "$square/meta.json" ]; then
  ff -framerate "$fps" -i "$square/f%05d.png" -c:v libx264 -preset slow -crf 16 -tune animation \
     -pix_fmt yuv420p -movflags +faststart "$O/social/$ANIM-square.mp4"
fi

for f in "$O/mp4/$ANIM.mp4" "$O/webm/$ANIM.webm" "$O/gif/$ANIM.gif" "$O/social/$ANIM-square.mp4"; do
  [ -f "$f" ] || continue
  info="$(ffprobe -v error -select_streams v:0 -count_frames \
          -show_entries stream=codec_name,width,height,nb_read_frames -of csv=p=0 "$f")"
  printf '%-44s %8s  %s\n' "${f#$MEDIA/}" "$(du -h "$f" | cut -f1)" "$info"
done
