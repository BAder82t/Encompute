#!/usr/bin/env python3
"""Playback checks for the encoded animations.

For each animation found in output/: decode every file end to end (any decoder
error fails), check resolution, frame rate and frame count against the rendered
frames, check the GIF is under 5 MB and loops forever, and check each MP4 has
its index at the front (faststart) so it starts playing before it is fully
downloaded. Prints one line per file and exits 1 on any failure.

usage: scripts/check-outputs.py [anim ...]
"""

import json
import subprocess
import sys
from pathlib import Path

MEDIA = Path(__file__).resolve().parent.parent
OUT = MEDIA / "output"
FRAMES = MEDIA / ".cache" / "frames"
GIF_LIMIT = 5_000_000

failures = []


def probe(path: Path) -> dict:
    r = subprocess.run(
        ["ffprobe", "-v", "error", "-count_frames", "-select_streams", "v:0", "-show_entries",
         "stream=codec_name,width,height,r_frame_rate,nb_read_frames:format=duration",
         "-of", "json", str(path)],
        capture_output=True, text=True, check=True)
    d = json.loads(r.stdout)
    s = d["streams"][0]
    num, den = s["r_frame_rate"].split("/")
    return {"codec": s["codec_name"], "w": s["width"], "h": s["height"],
            "fps": float(num) / float(den), "frames": int(s["nb_read_frames"]),
            "duration": float(d["format"].get("duration", 0))}


def decodes(path: Path) -> str:
    r = subprocess.run(["ffmpeg", "-v", "error", "-i", str(path), "-f", "null", "-"],
                       capture_output=True, text=True)
    return r.stderr.strip()


def faststart(path: Path) -> bool:
    data = path.read_bytes()[:1 << 20]
    i, order = 0, []
    while i + 8 <= len(data):
        size = int.from_bytes(data[i:i + 4], "big")
        kind = data[i + 4:i + 8].decode("latin1")
        order.append(kind)
        if kind in ("moov", "mdat") or size < 8:
            break
        i += size
    return "moov" in order and (order.index("moov") < order.index("mdat") if "mdat" in order else True)


def gif_loops(path: Path) -> bool:
    r = subprocess.run(["gifsicle", "--info", str(path)], capture_output=True, text=True)
    return "loop forever" in r.stdout


def check(anim: str) -> None:
    meta_w = json.loads((FRAMES / f"{anim}-wide" / "meta.json").read_text())
    n_wide = len(list((FRAMES / f"{anim}-wide").glob("f*.png")))
    n_sq = len(list((FRAMES / f"{anim}-square").glob("f*.png")))
    want_s = n_wide / meta_w["fps"]
    files = [
        (OUT / "mp4" / f"{anim}.mp4", (1920, 1080), 30, n_wide),
        (OUT / "webm" / f"{anim}.webm", (1920, 1080), 30, n_wide),
        (OUT / "social" / f"{anim}-square.mp4", (1080, 1080), 30, n_sq),
        (OUT / "gif" / f"{anim}.gif", (1200, 675), None, None),
    ]
    for path, (w, h), fps, frames in files:
        problems = []
        if not path.exists():
            failures.append(f"{path.name}: missing")
            print(f"FAIL {path.relative_to(MEDIA)}: missing")
            continue
        p = probe(path)
        err = decodes(path)
        if err:
            problems.append(f"decode errors: {err.splitlines()[0]}")
        if (p["w"], p["h"]) != (w, h):
            problems.append(f"size {p['w']}x{p['h']}")
        if fps and abs(p["fps"] - fps) > 0.01:
            problems.append(f"fps {p['fps']}")
        if frames and p["frames"] != frames:
            problems.append(f"{p['frames']} frames, rendered {frames}")
        if path.suffix == ".mp4" and not faststart(path):
            problems.append("index not at the front")
        if path.suffix == ".gif":
            if path.stat().st_size >= GIF_LIMIT:
                problems.append(f"{path.stat().st_size} bytes, limit {GIF_LIMIT}")
            if not gif_loops(path):
                problems.append("does not loop forever")
            if abs(p["duration"] - want_s) > 0.25:
                problems.append(f"plays {p['duration']:.2f} s, scene is {want_s:.2f} s")
        size = path.stat().st_size / 1e6
        line = (f"{path.relative_to(MEDIA)}  {p['codec']} {p['w']}x{p['h']} {p['fps']:.0f} fps "
                f"{p['frames']} frames {p['duration']:.2f} s  {size:.2f} MB")
        if problems:
            failures.append(f"{path.name}: {'; '.join(problems)}")
            print(f"FAIL {line}  <- {'; '.join(problems)}")
        else:
            print(f"ok   {line}")
    for png in (OUT / "png" / f"{anim}-wide.png", OUT / "png" / f"{anim}-square.png"):
        if not png.exists():
            failures.append(f"{png.name}: missing")
            print(f"FAIL {png.relative_to(MEDIA)}: missing")


anims = sys.argv[1:] or sorted(p.stem for p in (OUT / "mp4").glob("*.mp4"))
for a in anims:
    check(a)
if failures:
    print(f"\n{len(failures)} problem(s)")
    sys.exit(1)
print(f"\nall {len(anims)} animation(s) passed")
