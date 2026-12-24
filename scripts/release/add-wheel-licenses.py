#!/usr/bin/env python3
"""Put LICENSE, LICENSING.md and THIRD_PARTY_NOTICES.md into a wheel's
dist-info/licenses, and check that a wheel has them.

    scripts/release/add-wheel-licenses.py WHEEL...          add the files (idempotent)
    scripts/release/add-wheel-licenses.py --check WHEEL...  fail unless the wheel has them
    scripts/release/add-wheel-licenses.py --self-test       negative control for --check

Why a step after the build: the maturin pinned in constraints.txt (1.7.4) copies
only the files matching LICENSE*, COPYING*, NOTICE* and AUTHORS* of the project
root into the wheel. It reads `project.license-files` as the old PEP 639 table,
and ignores it; maturin 1.8 and later reject that table and read a list. No
spelling is valid for both, so the files are added here, after `maturin build`
and the auditwheel repair, whatever the maturin version.

The wheel is rewritten in place, deterministically: entries keep their order,
timestamps and compression, and the new entries take the timestamp of the
existing LICENSE entry, so builds with SOURCE_DATE_EPOCH stay byte-identical.
METADATA gets `License-File:` lines and RECORD the new hashes.

--check is the release gate: a wheel without THIRD_PARTY_NOTICES.md (or either
of the others), or whose copies differ from the repository files, fails. The
Linux wheels carry libgomp (GPL-3.0-or-later with the GCC Runtime Library
Exception) and every wheel links OpenFHE (BSD-2-Clause, whose notice binary
redistributions must reproduce), so the notices must travel with the wheel.
It also fails a wheel that bundles a shared library without a section of its
own in THIRD_PARTY_NOTICES.md (a `## ` heading that names it, as for libgomp).
"""
import base64
import hashlib
import os
import re
import shutil
import sys
import tempfile
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
FILES = ["LICENSE", "LICENSING.md", "THIRD_PARTY_NOTICES.md"]


def read_repo(root):
    out = {}
    for f in FILES:
        with open(os.path.join(root, f), "rb") as fh:
            data = fh.read()
        if not data.strip():
            raise SystemExit(f"{f} is empty in {root}")
        out[f] = data
    return out


def dist_info(names):
    dirs = {n.split("/", 1)[0] for n in names if n.split("/", 1)[0].endswith(".dist-info")}
    if len(dirs) != 1:
        raise SystemExit(f"expected exactly one .dist-info directory, found {sorted(dirs)}")
    return dirs.pop()


def record_line(path, data):
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
    return f"{path},sha256={digest},{len(data)}"


def add(wheel, files):
    with zipfile.ZipFile(wheel) as zin:
        infos = zin.infolist()
        di = dist_info([i.filename for i in infos])
        lic_dir = f"{di}/licenses/"
        have = {i.filename for i in infos}
        missing = [f for f in FILES if lic_dir + f not in have]
        base = next((i for i in infos if i.filename == lic_dir + "LICENSE"), None)
        if not missing:
            return False
        stamp = base.date_time if base else infos[0].date_time
        attr = base.external_attr if base else (0o644 << 16)
        new = {lic_dir + f: files[f] for f in missing}
        meta_name, rec_name = f"{di}/METADATA", f"{di}/RECORD"
        fd, tmp = tempfile.mkstemp(suffix=".whl", dir=os.path.dirname(os.path.abspath(wheel)))
        os.close(fd)
        try:
            with zipfile.ZipFile(tmp, "w") as zout:
                updated = {}
                for info in infos:
                    data = zin.read(info.filename)
                    if info.filename == meta_name:
                        text = data.decode("utf-8")
                        add_lines = "".join(f"License-File: {f}\n" for f in missing)
                        m = list(re.finditer(r"^License-File: .*\n", text, re.M))
                        if m:
                            at = m[-1].end()
                            text = text[:at] + add_lines + text[at:]
                        else:
                            head, sep, body = text.partition("\n\n")
                            text = head + "\n" + add_lines.rstrip("\n") + (sep + body if sep else "\n")
                        data = text.encode("utf-8")
                        updated[meta_name] = data
                    if info.filename == rec_name:
                        continue
                    zi = zipfile.ZipInfo(info.filename, info.date_time)
                    zi.compress_type, zi.external_attr = info.compress_type, info.external_attr
                    zi.create_system = info.create_system
                    zout.writestr(zi, data)
                    updated.setdefault(info.filename, data)
                for name, data in new.items():
                    zi = zipfile.ZipInfo(name, stamp)
                    zi.compress_type, zi.external_attr, zi.create_system = zipfile.ZIP_DEFLATED, attr, 3
                    zout.writestr(zi, data)
                    updated[name] = data
                old_rec = zin.read(rec_name).decode("utf-8").splitlines()
                rec = []
                for line in old_rec:
                    path = line.split(",", 1)[0]
                    if path == rec_name:
                        continue
                    rec.append(record_line(path, updated[path]) if path in (meta_name, *new) else line)
                for name, data in new.items():
                    rec.append(record_line(name, data))
                rec.append(f"{rec_name},,")
                zi = zipfile.ZipInfo(rec_name, infos[0].date_time)
                zi.compress_type, zi.external_attr = zipfile.ZIP_DEFLATED, (0o644 << 16)
                zi.create_system = 3
                zout.writestr(zi, "\n".join(rec) + "\n")
            os.replace(tmp, wheel)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
    return True


def bundled_libraries(names):
    """The shared libraries of a wheel that are not Encompute's own extension,
    by name: `encompute.libs/libgomp-cb35b7ff.so.1` is `libgomp`."""
    out = {}
    for n in names:
        base = os.path.basename(n)
        if not re.search(r"\.(so(\.[0-9]+)*|dylib|dll|pyd)$", base, re.I):
            continue
        if re.fullmatch(r"encompute/_native(\.[\w-]+)*\.(so|dylib|pyd)", n):
            continue
        # auditwheel and delvewheel add a content hash; then the version.
        stem = re.sub(r"-[0-9a-f]{8,}(?=\.)", "", base)
        stem = re.split(r"\.", stem, maxsplit=1)[0]
        out[n] = re.sub(r"-[0-9]+$", "", stem)
    return out


def check(wheel, files):
    """Problems of one wheel (empty list: it is fine)."""
    problems = []
    with zipfile.ZipFile(wheel) as z:
        names = z.namelist()
        try:
            di = dist_info(names)
        except SystemExit as e:
            return [str(e)]
        meta = z.read(f"{di}/METADATA").decode("utf-8", "replace")
        rec = z.read(f"{di}/RECORD").decode("utf-8", "replace")
        for f in FILES:
            name = f"{di}/licenses/{f}"
            if name not in names:
                problems.append(f"{os.path.basename(wheel)}: no {name}")
                continue
            data = z.read(name)
            if not data.strip():
                problems.append(f"{name} is empty")
            elif data != files[f]:
                problems.append(f"{name} differs from {f} of the repository")
            if f"License-File: {f}\n" not in meta:
                problems.append(f"METADATA has no License-File: {f}")
            if record_line(name, data) not in rec.splitlines():
                problems.append(f"RECORD has no matching line for {name}")
        headings = re.findall(r"^## .*$", files["THIRD_PARTY_NOTICES.md"].decode("utf-8"), re.M)
        for path, lib in bundled_libraries(names).items():
            if not any(re.search(rf"(?<![\w-]){re.escape(lib)}(?![\w-])", h) for h in headings):
                problems.append(f"{path}: THIRD_PARTY_NOTICES.md has no section for the bundled library {lib}")
    return problems


def self_test(files):
    """Negative control: a wheel without THIRD_PARTY_NOTICES.md must fail."""
    with tempfile.TemporaryDirectory() as d:
        w = os.path.join(d, "encompute-0.0.0-cp311-abi3-linux_x86_64.whl")
        di = "encompute-0.0.0.dist-info"
        with zipfile.ZipFile(w, "w") as z:
            z.writestr("encompute/__init__.py", "")
            z.writestr(f"{di}/METADATA", "Metadata-Version: 2.3\nName: encompute\nLicense-File: LICENSE\n\n")
            z.writestr(f"{di}/WHEEL", "Wheel-Version: 1.0\n")
            z.writestr(f"{di}/licenses/LICENSE", files["LICENSE"])
            z.writestr(f"{di}/RECORD", f"{record_line(f'{di}/licenses/LICENSE', files['LICENSE'])}\n{di}/RECORD,,\n")
        bad = check(w, files)
        if not any("THIRD_PARTY_NOTICES.md" in p for p in bad):
            print("self-test FAILED: a wheel without THIRD_PARTY_NOTICES.md passed the check", file=sys.stderr)
            return 1
        print(f"negative control: wheel without the notices fails ({len(bad)} problems), as it must")
        add(w, files)
        again = check(w, files)
        if again:
            print("self-test FAILED: a wheel after add does not pass:", *again, sep="\n  ", file=sys.stderr)
            return 1
        before = open(w, "rb").read()
        if add(w, files) or open(w, "rb").read() != before:
            print("self-test FAILED: add is not idempotent", file=sys.stderr)
            return 1
        # A notices file that is present but changed must fail as well.
        w2 = os.path.join(d, "changed.whl")
        with zipfile.ZipFile(w) as zi, zipfile.ZipFile(w2, "w") as zo:
            for i in zi.infolist():
                data = zi.read(i.filename)
                if i.filename.endswith("licenses/THIRD_PARTY_NOTICES.md"):
                    data = b"stale"
                zo.writestr(i, data)
        if not check(w2, files):
            print("self-test FAILED: a changed notices file passed", file=sys.stderr)
            return 1
        # A bundled library must have its own section in the notices.
        for lib, listed in (("libgomp-cb35b7ff.so.1", True), ("libunlisted-0123abcd.so.2", False)):
            w3 = os.path.join(d, "bundled.whl")
            shutil.copy(w, w3)
            with zipfile.ZipFile(w3, "a") as z:
                z.writestr(f"encompute.libs/{lib}", b"x")
            if (not check(w3, files)) != listed:
                print(f"self-test FAILED: wrong result for a wheel that bundles {lib}", file=sys.stderr)
                return 1
        print("positive control: a wheel after add passes; add is idempotent; a stale copy "
              "and an unlisted bundled library fail")
    return 0


def main(argv):
    root = os.environ.get("ENCOMPUTE_ROOT", ROOT)
    files = read_repo(root)
    if argv == ["--self-test"]:
        return self_test(files)
    do_check = bool(argv) and argv[0] == "--check"
    wheels = argv[1:] if do_check else argv
    if not wheels:
        print(__doc__, file=sys.stderr)
        return 2
    rc = 0
    for w in wheels:
        if not do_check:
            print(f"{w}: " + ("added the license files" if add(w, files) else "already has them"))
        problems = check(w, files)
        for p in problems:
            print(f"FAIL {p}", file=sys.stderr)
        rc |= bool(problems)
        if not problems:
            print(f"ok {os.path.basename(w)}: {', '.join(FILES)}")
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
