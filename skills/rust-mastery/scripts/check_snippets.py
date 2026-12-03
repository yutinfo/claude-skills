#!/usr/bin/env python3
"""Compile every ```rust code block in the skill's markdown files.

    check_snippets.py [--miri] [--keep]

Blocks tagged exactly `rust` must compile (edition 2024). Blocks tagged
`rust,ignore` are fragments and are skipped. A block with `fn main` becomes a
binary and is also *run*; other blocks are compiled as library modules.
With --miri, runnable blocks are executed under Miri as well.

Maintenance tool for this skill: run it after editing any reference so the
documentation cannot drift from what the compiler accepts.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FENCE = re.compile(r"^```(\S*)\s*$")


def blocks(path: str):
    tag, start, buf = None, 0, []
    with open(path, encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            m = FENCE.match(line.rstrip("\n"))
            if m and tag is None:
                tag, start, buf = m.group(1), n, []
            elif m and tag is not None:
                yield tag, start, "".join(buf)
                tag = None
            elif tag is not None:
                buf.append(line)


def main() -> int:
    use_miri = "--miri" in sys.argv
    keep = "--keep" in sys.argv
    work = tempfile.mkdtemp(prefix="snippets-")
    os.makedirs(os.path.join(work, "src", "bin"))
    mods, bins, origin = [], [], {}

    docs = [os.path.join(ROOT, "SKILL.md")]
    ref_dir = os.path.join(ROOT, "references")
    docs += sorted(os.path.join(ref_dir, f) for f in os.listdir(ref_dir) if f.endswith(".md"))

    skipped = 0
    for doc in docs:
        stem = re.sub(r"\W", "_", os.path.splitext(os.path.basename(doc))[0]).lower()
        for tag, line, code in blocks(doc):
            if tag != "rust":
                skipped += tag.startswith("rust")
                continue
            name = f"{stem}_l{line}"
            origin[name] = f"{os.path.relpath(doc, ROOT)}:{line}"
            if re.search(r"^\s*fn main\s*\(", code, re.M):
                bins.append(name)
                with open(os.path.join(work, "src", "bin", name + ".rs"), "w") as fh:
                    fh.write("#![allow(dead_code, unused)]\n" + code)
            else:
                mods.append(name)
                with open(os.path.join(work, "src", name + ".rs"), "w") as fh:
                    fh.write("#![allow(dead_code, unused)]\n" + code)

    with open(os.path.join(work, "src", "lib.rs"), "w") as fh:
        fh.write("".join(f"pub mod {m};\n" for m in mods))
    with open(os.path.join(work, "Cargo.toml"), "w") as fh:
        fh.write('[package]\nname = "snippets"\nversion = "0.0.0"\nedition = "2024"\n')

    print(f"{len(mods)} library block(s), {len(bins)} runnable block(s), {skipped} fragment(s) skipped")
    status = 0

    def run(cmd, label):
        nonlocal status
        proc = subprocess.run(cmd, cwd=work, capture_output=True, text=True)
        if proc.returncode != 0:
            status = 1
            out = proc.stderr + proc.stdout
            for name, where in origin.items():
                out = out.replace(f"src/bin/{name}.rs", where + " +").replace(f"src/{name}.rs", where + " +")
            print(f"FAIL {label}\n{out[-6000:]}")
        else:
            print(f"ok   {label}")
        return proc.returncode == 0

    if run(["cargo", "build", "--quiet", "--all-targets"], "compile all blocks"):
        for b in bins:
            run(["cargo", "run", "--quiet", "--bin", b], f"run  {origin[b]}")
            if use_miri:
                run(["cargo", "+nightly", "miri", "run", "--quiet", "--bin", b], f"miri {origin[b]}")

    if keep:
        print("kept:", work)
    else:
        shutil.rmtree(work, ignore_errors=True)
    return status


if __name__ == "__main__":
    sys.exit(main())
