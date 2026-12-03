#!/usr/bin/env python3
"""Inventory every use of `unsafe` in a Rust source tree, and flag the ones
that carry no written justification.

    unsafe_audit.py [path ...] [--json] [--all]

For each `unsafe { }` block, `unsafe fn`, `unsafe impl`, `unsafe trait`,
`unsafe extern` and `#[unsafe(..)]` attribute it reports file:line, the kind,
and whether a justification is present:

  * blocks and impls  -> a `// SAFETY:` comment on the lines directly above
                         (or on the same line)
  * unsafe fn / trait -> a `# Safety` section in the doc comment above

By default only undocumented sites are listed; `--all` lists everything.
Exit status is 1 when undocumented sites exist, so it can gate CI.

This is a line-based scanner, not a parser: it ignores `unsafe` inside
comments and string literals on a best-effort basis and can be fooled by
macros. Treat it as a way to scope a review, not as proof of coverage.
"""

from __future__ import annotations

import json
import os
import re
import sys

SKIP_DIRS = {"target", ".git", "node_modules", "vendor", ".cargo"}

UNSAFE_WORD = re.compile(r"\bunsafe\b")
# Order matters: each pattern removes what it matched before the next runs.
KINDS = [
    ("attr", re.compile(r"#!?\[\s*unsafe\s*\(")),
    # `unsafe fn(..)` / `unsafe extern "C" fn(..)` with no name is a function
    # *pointer type*, not a definition: nothing to document at that site.
    ("fnptr", re.compile(r"\bunsafe\s+(extern\s+(\"[^\"]*\"\s+)?)?fn\s*\(")),
    ("fn", re.compile(r"\bunsafe\s+(extern\s+(\"[^\"]*\"\s+)?)?fn\b")),
    ("extern", re.compile(r"\bunsafe\s+extern\b")),
    ("impl", re.compile(r"\bunsafe\s+impl\b")),
    ("trait", re.compile(r"\bunsafe\s+(auto\s+)?trait\b")),
    ("block", re.compile(r"\bunsafe\s*\{")),
]
TRAIT_IMPL = re.compile(r"\bimpl\b[^;{]*\bfor\b")
SAFETY_COMMENT = re.compile(r"//.*\bSAFETY\b", re.IGNORECASE)
SAFETY_DOC = re.compile(r"^\s*(///|//!|\*|/\*\*)\s*#+\s*Safety\b", re.IGNORECASE)


def strip_noise(line: str, in_block_comment: bool) -> tuple[str, bool]:
    """Blank out comments and string/char literals so `unsafe` inside them is
    not counted. Returns the cleaned line and the block-comment state."""
    out = []
    i, n = 0, len(line)
    while i < n:
        if in_block_comment:
            end = line.find("*/", i)
            if end == -1:
                return "".join(out), True
            i = end + 2
            in_block_comment = False
            continue
        two = line[i : i + 2]
        if two == "//":
            break
        if two == "/*":
            in_block_comment = True
            i += 2
            continue
        ch = line[i]
        if ch == '"':
            i += 1
            while i < n and line[i] != '"':
                i += 2 if line[i] == "\\" else 1
            i += 1
            out.append('""')
            continue
        if ch == "'" and i + 2 < n and (line[i + 2] == "'" or line[i + 1] == "\\"):
            close = line.find("'", i + 2)
            if close != -1 and close - i <= 12:
                i = close + 1
                out.append("' '")
                continue
        out.append(ch)
        i += 1
    return "".join(out), in_block_comment


def classify(code: str) -> list[str]:
    kinds = []
    rest = code
    for name, pat in KINDS:
        if pat.search(rest):
            kinds.append(name)
            rest = pat.sub(" ", rest)
    if not kinds and UNSAFE_WORD.search(code):
        kinds.append("other")  # e.g. `unsafe` alone before a `{` on the next line
    return kinds


def has_comment_above(lines: list[str], idx: int, pattern: re.Pattern, doc: bool) -> bool:
    """Look upward through the contiguous run of comments/attributes (and, for
    blocks, the start of the enclosing statement) for a justification."""
    if pattern.search(lines[idx]):
        return True
    budget = 40 if doc else 12
    j = idx - 1
    statement_lines = 0
    while j >= 0 and budget > 0:
        s = lines[j].strip()
        budget -= 1
        if pattern.search(lines[j]):
            return True
        if s.startswith(("//", "#[", "#![", "*", "/*")) or s == "":
            if s == "" and doc:
                return False
            j -= 1
            continue
        if doc:
            return False
        # A block may sit mid-statement (`let x = \n unsafe { .. }`, a match
        # arm, a chained call): allow a few lines of the same statement.
        statement_lines += 1
        if statement_lines > 3 or s.endswith((";", "}")):
            return False
        j -= 1
    return False


def scan_file(path: str) -> list[dict]:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            lines = fh.read().splitlines()
    except OSError as err:
        print(f"unsafe_audit: cannot read {path}: {err}", file=sys.stderr)
        return []
    sites = []
    in_block = False
    depth = 0
    trait_impl_depths: list[int] = []  # brace depth of each open `impl Trait for T {`
    pending_trait_impl = False
    for idx, raw in enumerate(lines):
        code, in_block = strip_noise(raw, in_block)
        in_trait_impl = bool(trait_impl_depths)
        if TRAIT_IMPL.search(code):
            pending_trait_impl = True
        for ch in code:
            if ch == "{":
                depth += 1
                if pending_trait_impl:
                    trait_impl_depths.append(depth)
                    pending_trait_impl = False
            elif ch == "}":
                if trait_impl_depths and trait_impl_depths[-1] == depth:
                    trait_impl_depths.pop()
                depth -= 1
            elif ch == ";":
                pending_trait_impl = False
        if not UNSAFE_WORD.search(code):
            continue
        for kind in classify(code):
            if kind == "fnptr":
                continue
            if kind == "fn" and in_trait_impl:
                # The contract belongs to the trait's declaration of this
                # method; the impl has nothing of its own to document.
                kind, documented, want = "fn (trait method)", True, ""
            elif kind in ("fn", "trait"):
                documented = has_comment_above(lines, idx, SAFETY_DOC, doc=True)
                want = "`# Safety` doc section"
            else:
                documented = has_comment_above(lines, idx, SAFETY_COMMENT, doc=False)
                want = "`// SAFETY:` comment"
            sites.append(
                {
                    "file": path,
                    "line": idx + 1,
                    "kind": kind,
                    "documented": documented,
                    "expects": want,
                    "text": raw.strip()[:120],
                }
            )
    return sites


def walk(paths: list[str]):
    for root in paths:
        if os.path.isfile(root):
            if root.endswith(".rs"):
                yield root
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            for name in sorted(filenames):
                if name.endswith(".rs"):
                    yield os.path.join(dirpath, name)


def main(argv: list[str]) -> int:
    as_json = "--json" in argv
    show_all = "--all" in argv
    paths = [a for a in argv if not a.startswith("--")] or ["."]

    sites = [s for f in walk(paths) for s in scan_file(f)]
    missing = [s for s in sites if not s["documented"]]

    if as_json:
        json.dump({"total": len(sites), "undocumented": len(missing), "sites": sites}, sys.stdout, indent=2)
        print()
        return 1 if missing else 0

    by_kind: dict[str, int] = {}
    for s in sites:
        by_kind[s["kind"]] = by_kind.get(s["kind"], 0) + 1
    files = len({s["file"] for s in sites})
    print(f"unsafe sites: {len(sites)} in {files} file(s)   " + "  ".join(f"{k}={v}" for k, v in sorted(by_kind.items())))
    print(f"undocumented: {len(missing)}")
    for s in sites if show_all else missing:
        mark = "ok     " if s["documented"] else "MISSING"
        print(f"  {mark} {s['file']}:{s['line']}  [{s['kind']}]  {s['text']}")
        if not s["documented"]:
            print(f"          expected a {s['expects']}")
    if not sites:
        print("no unsafe code found")
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
