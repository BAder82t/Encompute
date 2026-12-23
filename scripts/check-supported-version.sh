#!/usr/bin/env bash
# Checks that every Markdown page that names the current or supported release
# names the one SECURITY.md marks "current supported release". History ("fixed
# in v0.3.3") is not checked: only statements about the current release are.
#
#   scripts/check-supported-version.sh                 the same pages as check-doc-links.sh
#   scripts/check-supported-version.sh FILE.md ...     only these files
set -euo pipefail
cd "$(dirname "$0")/.."
exec python3 - "$@" <<'PY'
import pathlib, re, sys

root = pathlib.Path.cwd()
rows = re.findall(r"^\| \[(\d+\.\d+\.\d+)\]\([^)]*\) \| \*\*current supported release\*\*",
                  (root / "SECURITY.md").read_text(encoding="utf-8"), re.M)
if len(rows) != 1:
    sys.exit(f"SECURITY.md must mark exactly one current supported release, found {rows}")
want = rows[0]

files = [pathlib.Path(a) for a in sys.argv[1:]] or sorted(
    set(root.glob("*.md")) | {p for d in ("docs", "examples", "deploy", "security-review")
                              for p in (root / d).rglob("*.md")})

V = r"v?(\d+\.\d+\.\d+(?:-rc\.\d+)?)(?![\w.-]*\d)"
PATTERNS = [re.compile(p, re.I) for p in (
    r"\b(?:current|supported|latest stable) release (?:is|was) " + V,
    V + r", the (?:current|supported|first supported) (?:supported )?release\b(?! containing)",
    r"\bsupported \d+\.\d+ release line \(" + V + r"\)",
    r"\bTAG=" + V,
)]

def plain(text):
    """Links to their text, no emphasis or quote marks, one space between words; same line count."""
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", text)
    return re.sub(r"[*`]|^>", "", text, flags=re.M)

bad = seen = 0
for f in files:
    text = plain(f.read_text(encoding="utf-8"))
    flat = re.sub(r"\s", " ", text)            # one character for one: offsets still give the line
    flat = re.sub(r" (?= )", "\0", flat)       # runs of spaces: mark the extra ones
    keep = [i for i, c in enumerate(flat) if c != "\0"]
    flat = flat.replace("\0", "")
    for p in PATTERNS:
        for m in p.finditer(flat):
            seen += 1
            if m.group(1) != want:
                bad += 1
                line = text.count("\n", 0, keep[m.start()]) + 1
                name = f.relative_to(root) if f.is_relative_to(root) else f
                print(f"{name}:{line}: \"{m.group(0)}\", but SECURITY.md supports {want}")
if not sys.argv[1:] and not seen:
    sys.exit("no page names the supported release: the patterns no longer match the pages")
print(f"{seen} statements of the supported release checked in {len(files)} files, {bad} wrong (supported: {want})")
sys.exit(1 if bad else 0)
PY
