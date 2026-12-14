#!/usr/bin/env python3
"""Read the architecture facts the architecture animation draws, from the
released source tarball, and write recordings/v<version>/architecture.json.

The tarball's SHA-256 must match the release's SHA256SUMS (downloaded from
the public release by scripts/capture.sh). The archive is read in memory;
nothing is extracted. Facts recorded:

  - every crate's direct internal dependencies ([dependencies] only), and
    which of them are optional (feature-gated);
  - the support matrix table in docs/guide.md;
  - the layout table in docs/guide.md (one line per crate).

usage: scripts/extract_architecture.py [release-dir] [version]
"""

import hashlib
import json
import re
import sys
import tarfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VER = sys.argv[2] if len(sys.argv) > 2 else "0.3.5"
REL = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / ".cache" / f"v{VER}-Darwin-arm64" / "release"
TARBALL = REL / f"encompute-{VER}-source.tar.gz"
SUMS = REL / "SHA256SUMS"
OUT = ROOT / "recordings" / f"v{VER}" / "architecture.json"


def die(msg: str) -> None:
    sys.exit(f"extract_architecture: {msg}")


def checksum() -> str:
    want = None
    for line in SUMS.read_text().splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].lstrip("*") == TARBALL.name:
            want = parts[0]
    if want is None:
        die(f"{TARBALL.name} is not listed in {SUMS}")
    got = hashlib.sha256(TARBALL.read_bytes()).hexdigest()
    if got != want:
        die(f"checksum mismatch for {TARBALL.name}: {got} != {want}")
    return got


def table(md: str, header: str) -> list[list[str]]:
    """Rows of the first Markdown table whose header row starts with `header`."""
    lines = md.splitlines()
    for i, line in enumerate(lines):
        if line.startswith(f"| {header} |"):
            rows = []
            for row in lines[i + 2:]:
                if not row.startswith("|"):
                    break
                rows.append([c.strip() for c in row.strip("|").split("|")])
            return rows
    die(f"no table with header '{header}' in docs/guide.md")
    return []


def main() -> None:
    sha = checksum()
    crates: dict[str, dict] = {}
    with tarfile.open(TARBALL, "r:gz") as tar:
        prefix = f"encompute-{VER}/"
        guide = None
        for m in tar.getmembers():
            if not m.isfile() or not m.name.startswith(prefix):
                continue
            rel = m.name[len(prefix):]
            hit = re.fullmatch(r"crates/encompute-([a-z0-9-]+)/Cargo\.toml", rel)
            if hit:
                doc = tomllib.loads(tar.extractfile(m).read().decode())
                deps = doc.get("dependencies", {})
                internal = sorted(k[len("encompute-"):] for k in deps if k.startswith("encompute-"))
                optional = sorted(
                    k[len("encompute-"):] for k, v in deps.items()
                    if k.startswith("encompute-") and isinstance(v, dict) and v.get("optional")
                )
                crates[hit.group(1)] = {"deps": internal, "optional": optional}
            elif rel == "docs/guide.md":
                guide = tar.extractfile(m).read().decode()
    if not crates:
        die("no crates found")
    if guide is None:
        die("docs/guide.md not found")

    status = {area: re.sub(r"\*\*", "", s) for area, s in table(guide, "Area")}
    layout = {}
    for path, role in table(guide, "Path"):
        for name in re.findall(r"`crates/encompute-([a-z0-9-]+)`", path):
            layout[name] = role
        if "`-openfhe-client`" in path:
            layout["openfhe-client"] = role
        if "`-tfhe-client`" in path:
            layout["tfhe-client"] = role

    facts = {
        "source": f"encompute-{VER}-source.tar.gz",
        "sha256": sha,
        "checked_against": f"https://github.com/BAder82t/Encompute/releases/download/v{VER}/SHA256SUMS",
        "crates": dict(sorted(crates.items())),
        "status": status,
        "layout": layout,
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(facts, indent=2, ensure_ascii=False) + "\n")
    print(f"wrote {OUT} ({len(crates)} crates, {len(status)} status rows)")


if __name__ == "__main__":
    main()
