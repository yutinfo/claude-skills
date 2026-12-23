#!/usr/bin/env python3
"""self_check.py - code-mastery step 5a: tripwires for mechanical mistakes.

Purpose
  Scan the files you changed for known-bad shapes (string-built SQL, shell
  calls, weak hashes, disabled TLS checks, calls without timeouts ...). Every
  finding carries a rule ID from SKILL.md (S1-S20, P1-P16) and the exact fix.
  It is a set of tripwires, not a static analyser: a clean run proves nothing
  about logic. Rules live in tripwires/*.py (contract: tripwires/README.md).

Usage
  python3 self_check.py [PATHS...] [--changed] [--base REF] [--all-lines]
                        [--rules LIST] [--lang LIST] [--strict]
                        [--include-tests] [--show-suppressed] [--json]
                        [--list-rules] [--self-test] [--pack NAME]
                        [--max-files N]

  PATHS            files or directories (default: the current directory)
  --changed        only files changed in the git working tree, and inside a
                   modified file only findings on added or changed lines
  --base REF       with --changed: compare against merge-base(REF, HEAD)
  --all-lines      with --changed: report every line of the changed files
  --rules LIST     only these canonical IDs or tripwire ids (comma separated)
  --lang LIST      only these language keys (comma separated)
  --pack NAME      only this rule pack (tripwires/NAME.py)
  --strict         exit 1 on any finding, not only on FIX findings
  --include-tests  count findings in test code
  --max-files N    scan at most N files (default 2000); a run also stops at
                   64 MB of text. What was left out is announced
  --show-suppressed  list suppressed findings
  --json           print one JSON object instead of text
  --list-rules     print every tripwire and exit
  --self-test      test the engine and every pack (with --pack: that pack only)

Suppress one finding with a comment on the same line, or alone on the line
above:   code-mastery: ignore[S1] reason of at least three characters

Exit codes
  0  ran; no FIX finding left (with --strict: no finding at all)
  1  ran; at least one FIX finding (with --strict: at least one finding)
  2  usage or I/O error: also a path you named that cannot be read (a file
     that cannot be read inside a directory you named is listed instead)

A tripwire that hangs or fails is stopped, named in a Note, and the others
still run.

Python 3.8+, standard library only. Reads files; never writes to, imports or
executes anything from the project it inspects.
"""
from __future__ import annotations

import argparse
import bisect
import io
import json
import os
import pickle
import re
import runpy
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import warnings

try:
    from re import _parser as _sre      # Python 3.11+
except ImportError:
    try:
        import sre_parse as _sre        # Python 3.8 - 3.10
    except ImportError:
        _sre = None                     # no regex lint; timing and the runtime guard remain

VERSION = 1
HERE = os.path.dirname(os.path.abspath(__file__))
PACK_DIR = os.path.join(HERE, "tripwires")

MAX_FILE_BYTES = 1024 * 1024
MAX_LINE_CHARS = 4000
MAX_AVG_LINE = 300
DEFAULT_MAX_FILES = 2000
MAX_TOTAL_BYTES = 64 * 1024 * 1024
PARALLEL_FILES = 200         # from this many files on, forked processes share the work
DEFAULT_MAX_PER_FILE = 10
DEFAULT_CALL_CHARS = 4000
REGEX_BUDGET = 0.25          # CPU seconds for one regex on one hostile line (self-test)
MATCHER_BUDGET = 0.5         # the same for a whole matcher (call extraction, check function)
HELPER_BUDGET = 1.0          # the same for a compiled regex a check function uses
PACK_SECONDS = 10.0          # CPU seconds a pack file may take to load
RULE_SECONDS = 3.0           # CPU seconds one tripwire may spend on one file
RULE_STRIKES = 3             # after so many timeouts a tripwire is switched off for the run
JSON_SKIPPED = 500           # entries of "skipped" in the JSON; the summary counts all of them
MESSAGE_MAX = 110
FIX_MAX = 160

SKIP_DIRS = frozenset("""
node_modules vendor target dist build out .git .hg .svn .venv venv env
__pycache__ .tox .mypy_cache .pytest_cache .ruff_cache .next .nuxt .svelte-kit
.turbo .cache Pods DerivedData .gradle .dart_tool .pub-cache _build deps
coverage .terraform .idea .vscode bower_components site-packages
""".split())

CANON = ["S%d" % i for i in range(1, 21)] + ["P%d" % i for i in range(1, 17)]
CANON_ORDER = dict((c, i) for i, c in enumerate(CANON))

# The 29 paths of SKILL.md's Reference map. A rule's "ref" must be one of them.
REFERENCE_PATHS = (
    "references/playbooks.md",
    "references/security.md",
    "references/auth-identity.md",
    "references/performance.md",
    "references/concurrency-resilience.md",
    "references/data-access.md",
    "references/api-design.md",
    "references/architecture.md",
    "references/architecture-layouts.md",
    "references/frameworks.md",
    "references/client-side.md",
    "references/llm-apps.md",
    "references/supply-chain-deploy.md",
    "references/verification.md",
    "references/review-checklist.md",
    "references/lang/rust.md",
    "references/lang/javascript-typescript.md",
    "references/lang/go.md",
    "references/lang/php.md",
    "references/lang/java.md",
    "references/lang/kotlin.md",
    "references/lang/python.md",
    "references/lang/ruby.md",
    "references/lang/csharp.md",
    "references/lang/swift.md",
    "references/lang/c-cpp.md",
    "references/lang/dart-flutter.md",
    "references/lang/elixir.md",
    "references/lang/shell.md",
)

# ---------------------------------------------------------------------------
# Runaway protection: a CPU-time guard, and a lint for exponential regexes
# ---------------------------------------------------------------------------

class _Deadline(BaseException):
    """Raised inside a runaway matcher. A BaseException, so that a broad
    "except Exception" in a check function cannot swallow it."""


class _Guard(object):
    """Stops a block of code after a number of CPU seconds, even inside a
    regex. CPU time, not wall time: a busy machine must not fail a good rule.
    Needs SIGVTALRM and the main thread; elsewhere (Windows, threads) it only
    measures, and the regex lint and the size caps are the defence."""

    def __init__(self):
        self.installed = 0
        self.enabled = False
        self.t0 = 0.0
        self.limit = None
        self.old = None

    def _fire(self, _sig, _frame):
        if self.limit is not None and time.process_time() - self.t0 > self.limit:
            self.limit = None
            raise _Deadline()

    def __enter__(self):
        self.installed += 1
        if self.installed == 1:
            try:
                self.old = signal.signal(signal.SIGVTALRM, self._fire)
                signal.setitimer(signal.ITIMER_VIRTUAL, 0.1, 0.1)
                self.enabled = True
            except (AttributeError, ValueError, OSError):
                self.enabled = False
        return self

    def __exit__(self, *exc):
        self.installed -= 1
        if self.installed == 0 and self.enabled:
            signal.setitimer(signal.ITIMER_VIRTUAL, 0)
            signal.signal(signal.SIGVTALRM, self.old or signal.SIG_DFL)
            self.enabled = False
        return False

    def restart(self):
        """In a forked child: timers are not inherited."""
        if self.enabled:
            signal.setitimer(signal.ITIMER_VIRTUAL, 0.1, 0.1)

    def run(self, seconds, fn, *args):
        """fn(*args), or _Deadline after so many CPU seconds. An inner call
        may shorten the time of an outer one, never extend it."""
        saved = (self.t0, self.limit)
        now = time.process_time()
        if saved[1] is not None:
            seconds = min(seconds, max(0.0, saved[1] - (now - saved[0])))
        self.t0, self.limit = now, seconds
        try:
            return fn(*args)
        finally:
            self.t0, self.limit = saved


_GUARD = _Guard()

_PROBE = [chr(i) for i in range(128)] + [u"\u00e9"]
_LINT_MIN_REPEAT = 15
_NESTED_HINT = re.compile(r"\)(?:[*+]|\{\d*,)")
_ONE_CHAR = ("LITERAL", "NOT_LITERAL", "ANY", "IN")
_REPEATS = ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT")
_WAYS = 8     # run lengths 0..7: enough to see """ """ against "" "" ""


def _char_matches(op, av, ch, flags):
    """Does a one-character regex item match ch?"""
    if op == "ANY":
        return ch != "\n" or bool(flags & re.S)
    cands = {ch, ch.lower(), ch.upper()} if flags & re.I else {ch}
    if op == "LITERAL":
        return any(ord(c) == av for c in cands if len(c) == 1)
    if op == "NOT_LITERAL":
        return not any(ord(c) == av for c in cands if len(c) == 1)
    neg = hit = False
    for o, a in av:
        o = str(o)
        if o == "NEGATE":
            neg = True
        elif o == "LITERAL":
            hit = hit or any(ord(c) == a for c in cands if len(c) == 1)
        elif o == "RANGE":
            hit = hit or any(a[0] <= ord(c) <= a[1] for c in cands if len(c) == 1)
        elif o == "CATEGORY":
            name = str(a)
            if name.endswith("DIGIT"):
                r = ch.isdigit()
            elif name.endswith("SPACE"):
                r = ch.isspace()
            else:
                r = ch.isalnum() or ch == "_"
            hit = hit or (not r if "_NOT_" in name else r)
    return hit != neg


def _sub_patterns(op, av):
    if op == "BRANCH":
        return list(av[1])
    if op == "SUBPATTERN":
        return [av[-1]]
    if op in _REPEATS:
        return [av[2]]
    if op in ("ASSERT", "ASSERT_NOT"):
        return [av[1]]
    if op == "ATOMIC_GROUP":
        return [av]
    if op == "GROUPREF_EXISTS":
        return [x for x in av[1:] if x is not None]
    return []


class _RegexLint(object):
    """Finds the classic exponential shapes: a repeated group that can match
    the same run of one character in more than one way, such as (a+)+,
    (\\w+\\s*)* or (?:\\\\.|[^"])*, followed by something that can fail."""

    def __init__(self, tree, flags):
        self.flags = tree.state.flags if hasattr(tree, "state") else flags
        self.memo = {}
        self.sets = {}
        self.found = None
        classes = {}
        self._collect(tree)
        for ch in _PROBE:
            key = tuple(ch in self.sets[k] for k in sorted(self.sets))
            classes.setdefault(key, []).append(ch)
        # one printable representative per class of characters the regex tells apart
        self.chars = [min(v, key=lambda c: (not c.isalnum(), not c.isprintable(), c)) for v in classes.values()]
        self.chars.sort(key=lambda c: (not c.isalnum(), not c.isprintable(), c))
        self._walk(tree, [])

    def _collect(self, seq):
        for item in seq:
            op, av = str(item[0]), item[1]
            if op in _ONE_CHAR:
                key = repr((op, av))
                if key not in self.sets:
                    self.sets[key] = frozenset(ch for ch in _PROBE if _char_matches(op, av, ch, self.flags))
            else:
                for sub in _sub_patterns(op, av):
                    self._collect(sub)

    def _ways(self, seq, ch):
        """How many ways seq matches a run of ch, by run length 0.._WAYS-1."""
        out = [1] + [0] * (_WAYS - 1)
        for item in seq:
            w = self._item(item, ch)
            out = [min(9, sum(out[i] * w[n - i] for i in range(n + 1))) for n in range(_WAYS)]
            if not any(out):
                break
        return out

    def _item(self, item, ch):
        op, av = str(item[0]), item[1]
        zero = [0] * _WAYS
        if op in _ONE_CHAR:
            return [0, 1] + zero[2:] if ch in self.sets[repr((op, av))] else zero
        key = (id(item), ch)
        if key in self.memo:
            return self.memo[key]
        one = [1] + zero[1:]
        if op == "SUBPATTERN":
            r = self._ways(av[-1], ch)
        elif op == "ATOMIC_GROUP":
            r = [min(1, n) for n in self._ways(av, ch)]
        elif op == "BRANCH":
            r = zero
            for sub in av[1]:
                r = [min(9, a + b) for a, b in zip(r, self._ways(sub, ch))]
        elif op in _REPEATS:
            body = self._ways(av[2], ch)
            lo = 0 if body[0] else av[0]
            step = [0] + body[1:]
            r = list(zero)
            power = one
            for k in range(min(int(av[1]), _WAYS - 1) + 1):
                if k >= lo:
                    r = [min(9, a + b) for a, b in zip(r, power)]
                power = [min(9, sum(power[i] * step[n - i] for i in range(n + 1))) for n in range(_WAYS)]
            if op == "POSSESSIVE_REPEAT":
                r = [min(1, n) for n in r]
        elif op == "ASSERT":
            r = one if any(self._ways(av[1], ch)) else zero
        elif op == "ASSERT_NOT":
            r = zero if any(self._ways(av[1], ch)) else one
        elif op == "AT":
            name = str(av)
            r = one if ("NON_BOUNDARY" in name or (ch == "\n" and "BOUNDARY" not in name)) else zero
        else:           # a back reference: unknown, assume it does not take part
            r = zero
        self.memo[key] = r
        return r

    def _walk(self, seq, tail):
        items = list(seq)
        for i, item in enumerate(items):
            op, av = str(item[0]), item[1]
            rest = items[i + 1:] + tail
            if op in _REPEATS and op != "POSSESSIVE_REPEAT" and int(av[1]) >= _LINT_MIN_REPEAT and rest:
                for ch in self.chars:
                    if sum(self._ways(av[2], ch)[1:]) >= 2 and not any(self._ways(rest, ch)):
                        self.found = self.found or ch
            for sub in _sub_patterns(op, av):
                self._walk(sub, rest)


def regex_risk(src, flags=0):
    """"" or why the regex can take exponential time. Cheap for regexes without
    a repeated group; a regex the linter cannot read passes."""
    if _sre is None or not _NESTED_HINT.search(src):
        return ""
    try:
        found = _RegexLint(_sre.parse(src, flags), flags).found
    except Exception:
        return ""
    if found is None:
        return ""
    return ("catastrophic backtracking: a repeated group can match a run of %r in more than one way, as in (a+)+ "
            "or (?:x|\\w+)*; make each repetition consume a separator, or exclude it from the inner class" % found)


# ---------------------------------------------------------------------------
# Languages
# ---------------------------------------------------------------------------

EXT_LANG = {
    ".py": "python", ".pyi": "python", ".pyw": "python",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".mts": "typescript", ".cts": "typescript", ".tsx": "typescript",
    ".vue": "vue", ".svelte": "svelte", ".go": "go", ".rs": "rust",
    ".php": "php", ".phtml": "php",
    ".rb": "ruby", ".rake": "ruby", ".erb": "erb",
    ".java": "java", ".kt": "kotlin", ".kts": "kotlin",
    ".cs": "csharp", ".cshtml": "razor", ".razor": "razor",
    ".swift": "swift", ".c": "c", ".h": "c",
    ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp", ".hpp": "cpp", ".hh": "cpp",
    ".dart": "dart", ".ex": "elixir", ".exs": "elixir",
    ".heex": "heex", ".eex": "heex", ".leex": "heex",
    ".sh": "shell", ".bash": "shell", ".zsh": "shell",
    ".sql": "sql", ".dockerfile": "dockerfile",
    ".yaml": "yaml", ".yml": "yaml", ".json": "json", ".toml": "toml",
    ".tf": "terraform", ".env": "env", ".xml": "xml", ".plist": "xml",
    ".html": "html", ".htm": "html", ".ejs": "html", ".hbs": "html",
    ".twig": "html", ".jinja": "html", ".j2": "html",
    ".ini": "ini", ".cfg": "ini", ".conf": "ini", ".properties": "ini",
    ".mk": "makefile", ".cmake": "makefile", ".gradle": "gradle",
}

NAME_LANG = {
    "dockerfile": "dockerfile", "containerfile": "dockerfile",
    "gemfile": "ruby", "rakefile": "ruby",
    "makefile": "makefile", "gnumakefile": "makefile",
    ".npmrc": "ini", ".pypirc": "ini", "pip.conf": "ini", ".env": "env",
    ".yarnrc": "ini", "cmakelists.txt": "makefile",
}
_REQUIREMENTS = re.compile(r"^(?:[\w.-]*[-_.])?(?:requirements|constraints)(?:[-_.][\w.-]*)?\.(?:txt|in)$")

_SHEBANG = (
    (re.compile(r"\b(?:ba|z|da|k|a)?sh\b"), "shell"),
    (re.compile(r"\bpython[0-9.]*\b"), "python"),
    (re.compile(r"\b(?:node|nodejs|deno|bun)\b"), "javascript"),
    (re.compile(r"\bruby\b"), "ruby"),
    (re.compile(r"\bphp\b"), "php"),
    (re.compile(r"\belixir\b"), "elixir"),
)

LANG_KEYS = tuple(sorted(set(EXT_LANG.values()) | set(NAME_LANG.values()))) + ("any",)

DEFAULT_SAMPLE = {
    "python": "sample.py", "javascript": "sample.js", "typescript": "sample.ts",
    "vue": "Sample.vue", "svelte": "Sample.svelte", "go": "sample.go",
    "rust": "sample.rs", "php": "sample.php", "ruby": "sample.rb",
    "erb": "sample.html.erb", "java": "Sample.java", "kotlin": "Sample.kt",
    "csharp": "Sample.cs", "razor": "Sample.cshtml", "swift": "Sample.swift",
    "c": "sample.c", "cpp": "sample.cpp", "dart": "sample.dart",
    "elixir": "sample.ex", "heex": "sample.html.heex", "shell": "sample.sh",
    "sql": "sample.sql", "dockerfile": "Dockerfile", "yaml": "sample.yaml",
    "json": "sample.json", "toml": "sample.toml", "terraform": "main.tf",
    "env": ".env", "xml": "sample.xml", "html": "sample.html",
    "ini": "sample.ini", "makefile": "Makefile", "gradle": "build.gradle",
    "any": "sample.txt",
}

BRACE_LANGS = frozenset("""
javascript typescript go rust java kotlin csharp swift c cpp dart gradle php
terraform json vue svelte razor
""".split())


def needs_head(name):
    """True when only a shebang can decide the language of this file name."""
    return detect_lang(name) is None


def detect_lang(name, head=None):
    """Language key for a base file name (and optional first line), or None."""
    low = name.lower()
    if low in NAME_LANG:
        return NAME_LANG[low]
    if low.startswith("dockerfile.") or low.startswith("containerfile."):
        return "dockerfile"
    if low.startswith(".env."):
        return "env"
    if _REQUIREMENTS.match(low):
        return "ini"          # "#" comments, one entry per line
    ext = os.path.splitext(low)[1]
    if ext in EXT_LANG:
        return EXT_LANG[ext]
    if head and head.startswith("#!"):
        line = head.split("\n", 1)[0]
        for rx, lang in _SHEBANG:
            if rx.search(line):
                return lang
    return None


# ---------------------------------------------------------------------------
# Skips: generated, minified, binary, test code
# ---------------------------------------------------------------------------

LOCKFILES = frozenset("""
package-lock.json npm-shrinkwrap.json yarn.lock pnpm-lock.yaml bun.lock
bun.lockb cargo.lock poetry.lock uv.lock pdm.lock pipfile.lock composer.lock
gemfile.lock go.sum pubspec.lock mix.lock package.resolved packages.lock.json
podfile.lock flake.lock gradle.lockfile deno.lock
""".split())

_GEN_NAME = re.compile(
    r"(?:\.min\.(?:js|mjs|css)|\.bundle\.js|\.map|\.snap|\.pb\.go|_pb2(?:_grpc)?\.pyi?"
    r"|\.g\.dart|\.freezed\.dart)$|\.generated\.", re.I)

_GEN_MARK = re.compile(
    r"Code generated .{0,120}DO NOT EDIT|@generated\b|\bDO NOT EDIT\b|\bGENERATED CODE\b"
    r"|\b(?:file|code|module|class|header|source|document|schema|types?)\b[^.\n]{0,40}\b(?:auto[- ]?|automatically )generated\b"
    r"|<auto-generated\b|^\W*(?:this (?:is|was) )?(?:auto[- ]?|automatically )generated (?:by|from|with|using|file|code|on|at)\b"
    r"|\bGenerated by (?:the protocol buffer compiler|protoc\b|swagger|openapi|grpc|ANTLR|sqlc|mockery|MockGen)",
    re.I)

BINARY_EXT = frozenset("""
.png .jpg .jpeg .gif .bmp .ico .webp .avif .tif .tiff .psd .heic .icns
.pdf .zip .gz .tgz .bz2 .xz .zst .7z .rar .tar .jar .war .ear .apk .aab .ipa
.exe .dll .so .dylib .a .o .obj .lib .class .pyc .pyo .pyd .wasm .node
.woff .woff2 .ttf .otf .eot .mp3 .mp4 .m4a .mov .avi .mkv .webm .wav .ogg .flac
.db .sqlite .sqlite3 .bin .dat .iso .dmg .pkg .deb .rpm .keystore .jks .p12 .pfx
.doc .docx .xls .xlsx .ppt .pptx .odt .parquet .npy .npz .pkl .pickle .pt .onnx
""".split())

# Key stores are binary, but their name alone is a finding when git would commit them.
KEYSTORE_EXT = frozenset([".keystore", ".jks", ".p12", ".pfx"])

# Copies of other people's browser libraries that live among the project's own files.
_VENDORED_PATH = re.compile(
    r"(?:^|/)(?:public|static|assets|wwwroot|webroot|htdocs|media)/(?:[^/]+/){0,8}?(?:plugins?|vendors?|third[-_]?party|bower)/"
    r"[^\n]*\.(?:js|mjs|css|html?)$"
    r"|(?:^|/)(?:jquery|bootstrap|popper|summernote|datatables|select2|moment|lodash|underscore|chart|d3|three|ckeditor|tinymce"
    r"|swagger-ui)(?:[.-](?:\d[\w.-]*|bundle|full|slim|core|ui))*\.js$", re.I)
_COMPILED_PATH = re.compile(r"(?:^|/)storage/framework/views/[^/]+\.php$|(?:^|/)storage/logs/|\.log$")

_TEST_SEG = frozenset("test tests __tests__ spec specs testdata fixtures mocks e2e __mocks__ __fixtures__ androidtest benches".split())
_TEST_NAME = re.compile(
    r"(?:_test\.(?:go|py|dart|exs|rb|c|cc|cpp|cxx)|_unittest\.(?:c|cc|cpp)|\.(?:test|spec)\.[cm]?[jt]sx?|_spec\.rb"
    r"|Tests?\.(?:java|kt|cs|php|swift)|(?:^|/)test_[^/]*\.py|(?:^|/)conftest\.py"
    r"|(?:^|/)tests\.(?:rs|py)|_tests\.rs|(?:^|/)examples/(?:[^/]+/)*[^/]+\.rs)$")


def is_test_path(rel):
    """True when the POSIX relative path names test code."""
    parts = rel.split("/")
    for seg in parts[:-1]:
        low = seg.lower()
        if low in _TEST_SEG or low.endswith(".tests") or low.endswith(".test"):
            return True
    return bool(_TEST_NAME.search(rel))


def skip_reason_for_name(name):
    """Reason to skip a file by its name alone, or None."""
    low = name.lower()
    if low in LOCKFILES or low.endswith(".lock"):
        return "lockfile"
    if _GEN_NAME.search(name):
        return "generated"
    if os.path.splitext(low)[1] in BINARY_EXT:
        return "binary"
    return None


def skip_reason_for_path(rel):
    """Reason to skip a file by its relative path, or None. Not asked for a
    file that was named on the command line."""
    if _COMPILED_PATH.search(rel):
        return "generated"
    if _VENDORED_PATH.search(rel):
        return "vendored-lib"
    return None


def skip_reason_for_text(text):
    """Reason to skip a decoded file by its content, or None."""
    head = text.split("\n", 5)[:5]
    for line in head:
        if _GEN_MARK.search(line):
            return "generated"
    if len(text) / float(max(1, len(text.splitlines()))) > MAX_AVG_LINE:
        return "minified"
    return None


# ---------------------------------------------------------------------------
# Lexers: comment spans and string-content spans, per syntax family.
# They never raise to the caller and never change the length of the text.
# ---------------------------------------------------------------------------

class _GiveUp(Exception):
    """The lexer spent its work budget (hostile or badly broken input)."""


class _Lex(object):
    __slots__ = ("t", "com", "st", "depth", "jump", "bad", "cost", "budget")

    def __init__(self, text):
        self.t = text
        self.com = []      # comment spans (start, end)
        self.st = []       # string content spans (start, end), quotes excluded
        self.depth = 0     # interpolation nesting
        self.jump = None   # (from, to): skip a heredoc body once the line ends
        self.bad = set()   # interpolated strings known not to close: (start, close, limit)
        # Work budget. A sane file needs less than one unit per character. Without it a
        # file full of unclosed openers costs exponential or quadratic time.
        self.cost = 0
        self.budget = 20000 + 2 * len(text)

    def charge(self, units):
        self.cost += units
        if self.cost > self.budget:
            raise _GiveUp()


_RX_CACHE = {}
_PAIR = {"(": ")", "[": "]", "{": "}", "<": ">"}


def _body_rx(close, multiline, esc, pre):
    key = (close, multiline, esc, pre)
    rx = _RX_CACHE.get(key)
    if rx is None:
        parts = list(pre)
        if esc:
            parts.append(r"\\[\s\S]")
        parts.append(re.escape(close))
        if not multiline:
            parts.append(r"\n")
        rx = re.compile("|".join(parts))
        _RX_CACHE[key] = rx
    return rx


def _plain(L, s, end, close, multiline=False, esc=True, limit=0, pre=()):
    """Scan a string body that starts at s. Return the index after the closing
    delimiter, or -1 when it does not close (the caller then treats it as code)."""
    t = L.t
    if limit and s + limit < end:
        end = s + limit
    rx = _body_rx(close, multiline, esc, pre)
    p = s
    while True:
        L.cost += 1
        m = rx.search(t, p, end)
        if m is None:
            L.charge(1 + ((end - s) >> 5))
            return -1
        g = m.group()
        if g == close:
            if m.start() > s:
                L.st.append((s, m.start()))
            return m.end()
        if g == "\n":
            L.charge(1 + ((m.start() - s) >> 5))
            return -1
        p = m.end()


_NAME_AFTER_DOLLAR = re.compile(r"[A-Za-z_]\w*")


def _interp(L, s, end, close, cfg, multiline, esc, spec):
    """Like _plain, but the string may hold interpolated code. spec is
    (openers, ignore): openers maps an opener text to its closing bracket."""
    openers, ignore = spec
    if L.depth > 30:
        return -1
    t = L.t
    pre = tuple(ignore) + tuple(re.escape(k) for k in sorted(openers, key=len, reverse=True))
    rx = _body_rx(close, True, esc, pre)
    lim = end
    if not multiline:
        nl = t.find("\n", s, end)
        if nl >= 0:
            lim = nl
    key = (s, close, lim)
    if key in L.bad:      # tried before: trying again at every nesting level is exponential
        return -1
    nc, ns, jump = len(L.com), len(L.st), L.jump
    seg = p = s
    while True:
        L.cost += 1
        m = rx.search(t, p, lim)
        if m is None:
            break
        g = m.group()
        if g == close:
            if m.start() > seg:
                L.st.append((seg, m.start()))
            return m.end()
        stop = openers.get(g)
        if stop == "":
            name = _NAME_AFTER_DOLLAR.match(t, m.end(), lim)
            p = m.end()
            if name is not None:
                if m.start() > seg:
                    L.st.append((seg, m.start()))
                p = seg = name.end()
            continue
        if stop is not None:
            if m.start() > seg:
                L.st.append((seg, m.start()))
            L.depth += 1
            r = _scan(L, m.end(), lim, cfg, stop)
            L.depth -= 1
            if r < 0:
                break
            p = seg = r
            continue
        p = m.end()
    del L.com[nc:]
    del L.st[ns:]
    L.jump = jump
    L.bad.add(key)
    L.charge(1 + ((lim - s) >> 5))
    return -1


def _str(L, s, end, close, cfg, multiline, esc, spec, limit=0):
    if spec is not None:
        r = _interp(L, s, end, close, cfg, multiline, esc, spec)
        if r >= 0:
            return r
    r = _plain(L, s, end, close, multiline, esc, limit)
    return r if r >= 0 else s


def _scan(L, pos, end, cfg, stop=None):
    """Scan code from pos. Without stop: to end, returns end (or the position
    after the config's exit token). With stop ("}" or ")"): returns the index
    after the unmatched closing bracket, or -1 when there is none."""
    t = L.t
    rx = cfg["rx"] if stop is None else cfg["rx" + stop]
    hs = cfg["h"]
    exit_group = cfg["exit"]
    depth = 0
    while pos < end:
        L.cost += 1
        if L.cost > L.budget:
            raise _GiveUp()
        m = rx.search(t, pos, end)
        j = L.jump
        if j is not None and j[0] < end and (m is None or m.start() >= j[0]):
            L.jump = None
            if j[1] > pos:
                pos = j[1]
            continue
        if m is None:
            break
        k = m.lastgroup
        if k == "o_":
            depth += 1
            pos = m.end()
            continue
        if k == "c_":
            if depth == 0:
                return m.end()
            depth -= 1
            pos = m.end()
            continue
        if k == exit_group:
            return m.end()
        np = hs[k](L, m, end, cfg)
        pos = np if np > m.start() else m.end()
    return -1 if stop is not None else end


# -- token handlers ---------------------------------------------------------

def _h_skip(L, m, end, cfg):
    return m.end()


def _h_line(L, m, end, cfg):
    s = m.start()
    e = L.t.find("\n", s, end)
    if e < 0:
        e = end
    L.com.append((s, e))
    return e


def _h_line_php(L, m, end, cfg):
    s = m.start()
    e = L.t.find("\n", s, end)
    if e < 0:
        e = end
    c = L.t.find("?>", s, e)
    if c >= 0:
        e = c
    L.com.append((s, e))
    return e


def _h_block(L, m, end, cfg):
    e = L.t.find("*/", m.end(), end)
    if e < 0:
        L.charge(1 + ((end - m.end()) >> 6))
        return m.end()
    L.com.append((m.start(), e + 2))
    return e + 2


_NEST = re.compile(r"/\*|\*/")


def _h_block_nested(L, m, end, cfg):
    t = L.t
    depth = 1
    p = m.end()
    while True:
        L.cost += 1
        x = _NEST.search(t, p, end)
        if x is None:
            L.charge(1 + ((end - m.end()) >> 5))
            return m.end()
        p = x.end()
        if x.group() == "/*":
            depth += 1
        else:
            depth -= 1
            if depth == 0:
                L.com.append((m.start(), p))
                return p


def _h_chr(L, m, end, cfg):
    if m.end() - m.start() > 2:
        L.st.append((m.start() + 1, m.end() - 1))
    return m.end()


def _mk_str(multiline=False, esc=True, spec=None, limit=0):
    def handler(L, m, end, cfg):
        return _str(L, m.end(), end, m.group(), cfg, multiline, esc, spec, limit)
    return handler


_I_DOLLAR = ({"${": "}"}, ())
_I_NAMED = ({"${": "}", "$": ""}, ())     # Dart, Kotlin: "$name" is code too
_I_HASH = ({"#{": "}"}, ())
_I_BRACE = ({"{": "}"}, (r"\{\{", r"\}\}"))
_I_CSVERB = ({"{": "}"}, ('""', r"\{\{", r"\}\}"))
_I_SWIFT = ({"\\(": ")"}, ())
_I_SHELL = ({"$(": ")"}, ())
_I_PHP = ({"{$": "}"}, ())

_PY_PREFIX = "rRbBuUfFtT"


def _h_py(L, m, end, cfg):
    t = L.t
    q = m.group()
    s = m.start()
    j = s
    while j > 0 and s - j < 3 and t[j - 1] in _PY_PREFIX:
        j -= 1
    prefix = t[j:s].lower()
    if j > 0 and (t[j - 1].isalnum() or t[j - 1] == "_"):
        prefix = ""
    spec = _I_BRACE if ("f" in prefix or "t" in prefix) else None
    return _str(L, m.end(), end, q, cfg, len(q) == 3, True, spec)


def _h_cppraw(L, m, end, cfg):
    tok = m.group()
    delim = tok[tok.index('"') + 1:-1]
    r = _plain(L, m.end(), end, ")" + delim + '"', True, False)
    return r if r >= 0 else m.end()


def _h_rsraw(L, m, end, cfg):
    r = _plain(L, m.end(), end, '"' + "#" * m.group().count("#"), True, False)
    return r if r >= 0 else m.end()


def _h_csraw(L, m, end, cfg):
    dollars = m.group().count("$")
    spec = ({"{" * dollars: "}"}, ()) if dollars else None
    return _str(L, m.end(), end, m.group().lstrip("$"), cfg, True, False, spec)


def _h_csverb(L, m, end, cfg):
    if "$" in m.group():
        r = _interp(L, m.end(), end, '"', cfg, True, False, _I_CSVERB)
        if r >= 0:
            return r
    r = _plain(L, m.end(), end, '"', True, False, 0, ('""',))
    return r if r >= 0 else m.end()


def _h_csint(L, m, end, cfg):
    return _str(L, m.end(), end, '"', cfg, False, True, _I_BRACE)


def _h_swraw(L, m, end, cfg):
    tok = m.group()
    n = tok.count("#")
    q = tok[n:]
    spec = ({"\\" + "#" * n + "(": ")"}, ())
    return _str(L, m.end(), end, q + "#" * n, cfg, len(q) == 3, False, spec)


def _h_draw(L, m, end, cfg):
    q = m.group()[1:]
    r = _plain(L, m.end(), end, q, len(q) == 3, False)
    return r if r >= 0 else m.end()


def _h_ansi(L, m, end, cfg):
    r = _plain(L, m.end(), end, "'", True, True)
    return r if r >= 0 else m.end()


def _delimited(L, s, end, opener, limit):
    """Body of a %-literal or sigil that starts at s. Returns the index after
    the closing delimiter, or -1."""
    t = L.t
    lim = min(end, s + limit) if limit else end
    closer = _PAIR.get(opener)
    if closer is None:
        return _plain(L, s, lim, opener, True, True)
    key = ("pair", opener)
    rx = _RX_CACHE.get(key)
    if rx is None:
        rx = re.compile(r"\\[\s\S]|" + re.escape(opener) + "|" + re.escape(closer))
        _RX_CACHE[key] = rx
    depth = 1
    p = s
    while True:
        L.cost += 1
        x = rx.search(t, p, lim)
        if x is None:
            L.charge(1 + ((lim - s) >> 5))
            return -1
        g = x.group()
        p = x.end()
        if g == opener:
            depth += 1
        elif g == closer:
            depth -= 1
            if depth == 0:
                if x.start() > s:
                    L.st.append((s, x.start()))
                return p


def _h_rbpct(L, m, end, cfg):
    r = _delimited(L, m.end(), end, m.group()[-1], 4000)
    return r if r >= 0 else m.end()


def _h_exsig(L, m, end, cfg):
    tok = m.group()
    i = 1
    while i < len(tok) and tok[i].isalpha():
        i += 1
    delim = tok[i:]
    if tok[1].islower() and tok[1] != "w":     # ~s, ~c, ~r interpolate; a sigil does not nest
        r = _interp(L, m.end(), end, _PAIR.get(delim, delim), cfg, True, True, _I_HASH)
        if r >= 0:
            return r
    if len(delim) == 3:
        r = _plain(L, m.end(), end, delim, True, True)
    else:
        r = _delimited(L, m.end(), end, delim, 4000)
    return r if r >= 0 else m.end()


def _h_rbbegin(L, m, end, cfg):
    e = L.t.find("\n=end", m.end(), end)
    if e < 0:
        return m.end()
    e2 = L.t.find("\n", e + 1, end)
    if e2 < 0:
        e2 = end
    L.com.append((m.start(), e2))
    return e2


def _hd_end(L, tag, flex, pos, end, tail=r"$"):
    """Match object of the terminator line of a heredoc body that starts at
    pos, or None. tail: what may follow the tag ("$": nothing)."""
    rx = re.compile((r"^[ \t]*" if flex else r"^") + re.escape(tag) + tail, re.M)
    x = rx.search(L.t, pos, end)
    if x is None:
        L.charge(50 + ((end - pos) >> 5))
    return x


def _h_heredoc(L, m, end, cfg):
    """Shell / Ruby heredoc: the body starts on the next line, so the rest of
    this line is still code. The body becomes one string span."""
    body = m.group()[2:]
    flex = False
    if body[:1] in ("-", "~"):
        flex = True
        body = body[1:]
    tag = body.strip(" \t\\'\"`")
    t = L.t
    if not tag:
        return m.end()
    e = t.find("\n", m.end(), end)
    if e < 0:
        return m.end()
    # a second heredoc on the same line: its body follows the first one
    body_at = e + 1 if L.jump is None else min(L.jump[1] + 1, end)
    x = _hd_end(L, tag, flex, body_at, end)
    if x is None:
        return m.end()
    if x.start() > body_at:
        L.st.append((body_at, x.start()))
    L.jump = (e, x.end())
    return m.end()


def _h_blockhd(L, m, end, cfg):
    """PHP / Terraform heredoc: the opener ends its line. In PHP the closing tag
    may be followed by the rest of the statement: "SQL, [$id]);"."""
    tag = m.group().lstrip("<-~ \t").strip(" \t\n'\"")
    if not tag:
        return m.end()
    x = _hd_end(L, tag, True, m.end(), end, r"(?!\w)")
    if x is None:
        return m.end()
    if x.start() > m.end():
        L.st.append((m.end(), x.start()))
    return x.end()


_RE_BODY = re.compile(r"\\.|\[(?:\\.|[^\]\\\n])*\]|/|\n")
_JS_RE_AFTER = frozenset("(,=:[!&|?{};+-*%~^")
_JS_RE_WORDS = frozenset("return typeof case in of delete void throw new do else yield await instanceof".split())
_RB_RE_AFTER = frozenset("(,=~!|&[{;:?")
_RB_RE_WORDS = frozenset("if unless when while until and or not return puts print case elsif then do".split())


def _regex_body(L, m, end, multiline=0):
    """multiline: how many characters a body that spans lines may have."""
    t = L.t
    p = m.end()
    if multiline:
        end = min(end, p + multiline)
    while True:
        x = _RE_BODY.search(t, p, end)
        if x is not None and multiline and x.group() == "\n":
            p = x.end()
            continue
        if x is None or x.group() == "\n":
            L.charge(1 + ((p - m.end()) >> 2))
            return m.end()
        p = x.end()
        if x.group() == "/":
            break
    if p - 1 > m.end():
        L.st.append((m.end(), p - 1))
    return p


def _prev_word(t, j):
    k = j
    while k >= 0 and (t[k].isalnum() or t[k] in "_$"):
        k -= 1
    return t[k + 1:j + 1]


def _h_jsre(L, m, end, cfg):
    t = L.t
    s = m.start()
    if t[s + 1:s + 2] == ">":
        return m.end()
    j = s - 1
    while j >= 0 and t[j] in " \t\r\n":
        j -= 1
    ok = j < 0
    if not ok:
        c = t[j]
        if c in "+-" and t[j - 1:j] == c:
            ok = False       # i++ / 2
        elif c == "}" and "\n" not in t[j:s]:
            ok = False       # {a} / {b} in JSX text, or an object divided
        elif c in _JS_RE_AFTER:
            ok = True
        elif c == ">":
            ok = j > 0 and t[j - 1] == "="
        elif c.isalnum() or c in "_$":
            ok = _prev_word(t, j) in _JS_RE_WORDS
    return _regex_body(L, m, end) if ok else m.end()


def _h_rbre(L, m, end, cfg):
    t = L.t
    s = m.start()
    nxt = t[s + 1:s + 2]
    j = s - 1
    while j >= 0 and t[j] in " \t":
        j -= 1
    ok = j < 0 or t[j] == "\n"
    if not ok:
        c = t[j]
        if c in _RB_RE_AFTER:
            r = _regex_body(L, m, end, 2000)   # /.../x may span lines
            return r if t.count("\n", s, r) == 0 or t[r:r + 3].lstrip("imosun")[:1] != t[r:r + 1] else m.end()
        elif c.isalnum() or c == "_":
            ok = _prev_word(t, j) in _RB_RE_WORDS or (j < s - 1 and nxt not in (" ", "=", ""))
    return _regex_body(L, m, end) if ok else m.end()


def _h_jsdq(L, m, end, cfg):
    s = m.end()
    r = _plain(L, s, end, '"')
    if r < 0 and L.t[s - 2:s - 1] == "=" and L.t[s - 3:s - 2].isalnum():
        r = _plain(L, s, end, '"', True, False, 2000)   # className="..." over several lines (JSX)
    return r if r >= 0 else s


# -- per-language token tables ---------------------------------------------

def _cfg(tokens, stop_tokens=None, exit_group=None):
    def build(toks, extra):
        src = "|".join("(?P<%s>%s)" % (name, pat) for name, pat, _h in toks)
        return re.compile(src + extra, re.M)
    st = tokens if stop_tokens is None else stop_tokens
    return {
        "rx": build(tokens, ""),
        "rx}": build(st, r"|(?P<o_>\{)|(?P<c_>\})"),
        "rx)": build(st, r"|(?P<o_>\()|(?P<c_>\))"),
        "h": dict((name, h) for name, _pat, h in tokens),
        "exit": exit_group,
    }


_T_LC = ("lc", r"//", _h_line)
_T_BC = ("bc", r"/\*", _h_block)
_T_BCN = ("bc", r"/\*", _h_block_nested)
_T_HC = ("hc", r"#", _h_line)
_T_HCW = ("hc", r"(?<!\S)#", _h_line)
_T_DQ = ("dq", r'"', _mk_str())
_T_SQ = ("sq", r"'", _mk_str())
_T_SQRAW = ("sq", r"'", _mk_str(False, False))
_T_CHR = ("chr", r"'(?:\\[^\n]{1,9}?|[^'\\\n])'", _h_chr)

_C_TOKENS = [
    _T_LC, _T_BC,
    ("craw", r'(?<![A-Za-z0-9_])(?:u8|[uUL])?R"[^()\\\s"]{0,16}\(', _h_cppraw),
    _T_DQ, _T_CHR,
]
_JS_TOKENS = [
    ("lc", r"(?<!http:)(?<!https:)//", _h_line),   # a URL in JSX text is not a comment
    _T_BC,
    ("tpl", r"`", _mk_str(True, True, _I_DOLLAR)),
    ("dq", r'"', _h_jsdq), _T_SQ,
    ("re", r"/", _h_jsre),
]
_PY_STR = ("pys", r"\"\"\"|'''|\"|'", _h_py)
_RB_TOKENS = [
    ("rbb", r"^=begin\b", _h_rbbegin),
    _T_HC,
    ("hd", r"<<(?:[~-](?:'\w+'|\"\w+\"|`\w+`|[A-Za-z_]\w*)|'[A-Z_]\w*'|\"[A-Z_]\w*\"|`[A-Z_]\w*`|[A-Z_][A-Z0-9_]*)", _h_heredoc),
    ("pct", r"(?<![\w)\]])%[qQwWiIrxs][(\[{<|!/]|(?:(?<=[(\[{,=])|(?<=[(\[{,=] ))%[(\[{|]", _h_rbpct),
    ("chq", r"(?<![\w)\]}])\?['\"#`/](?!\w)|\$['\"`/](?!\w)", _h_skip),
    ("dq", r'"|`', _mk_str(True, True, _I_HASH)),
    ("sq", r"'", _mk_str(True, True, None, 4000)),
    ("re", r"/", _h_rbre),
]
_SH_TOKENS = [
    ("esc", r"\\[\s\S]", _h_skip),
    ("hc", r"(?<![^\s;])#", _h_line),
    ("hd", r"(?<!<)<<(?!<)-?[ \t]*(?:'[^'\n]{1,80}'|\"[^\"\n]{1,80}\"|\\?[A-Za-z_]\w*)", _h_heredoc),
    ("ansi", r"\$'", _h_ansi),
    ("dq", r'"', _mk_str(True, True, _I_SHELL)),
    ("sq", r"'", _mk_str(True, False)),
]
_EX_TOKENS = [
    _T_HC,
    ("exsig", r"~[a-zA-Z]{1,3}(?:\"\"\"|'''|[\"'/|(\[{<])", _h_exsig),
    ("chq", r"(?<![\w?!])\?\\?[\"'#]", _h_skip),
    ("tq", r"\"\"\"|'''", _mk_str(True, True, _I_HASH)),
    ("dq", r'"', _mk_str(True, True, _I_HASH)),
    _T_SQ,
]

_CFG = {
    "c": _cfg(_C_TOKENS),
    "java": _cfg([_T_LC, _T_BC, ("tq", r'"""', _mk_str(True)), _T_DQ, _T_CHR]),
    "kotlin": _cfg([
        _T_LC, _T_BCN,
        ("tq", r'"""', _mk_str(True, False, _I_NAMED)),
        ("dq", r'"', _mk_str(False, True, _I_NAMED)),
        _T_CHR,
    ]),
    "csharp": _cfg([
        _T_LC, _T_BC,
        ("csraw", r'\$*"""+', _h_csraw),
        ("csverb", r'(?:\$@|@\$|@)"', _h_csverb),
        ("csint", r'\$"', _h_csint),
        _T_DQ, _T_CHR,
    ]),
    "swift": _cfg([
        _T_LC, _T_BCN,
        ("swraw", r'#+"(?:"")?', _h_swraw),
        ("tq", r'"""', _mk_str(True, True, _I_SWIFT)),
        ("dq", r'"', _mk_str(False, True, _I_SWIFT)),
    ]),
    "go": _cfg([_T_LC, _T_BC, ("bt", r"`", _mk_str(True, False)), _T_DQ, _T_CHR]),
    "rust": _cfg([
        _T_LC, _T_BCN,
        ("rsraw", r'(?<![A-Za-z0-9_])[bc]?r#*"', _h_rsraw),
        ("dq", r'"', _mk_str(True, True)),
        ("chr", r"'(?:\\(?:[nrt\\0'\"]|x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]{1,8}\})|[^\\'\n])'", _h_chr),
    ]),
    "javascript": _cfg(_JS_TOKENS),
    "dart": _cfg([
        _T_LC, _T_BCN,
        ("draw", r"(?<![A-Za-z0-9_])r(?:'''|\"\"\"|'|\")", _h_draw),
        ("tq", r"'''|\"\"\"", _mk_str(True, True, _I_NAMED)),
        ("dq", r"\"|'", _mk_str(False, True, _I_NAMED)),
    ]),
    "gradle": _cfg([
        _T_LC, _T_BC,
        ("tq", r"'''|\"\"\"", _mk_str(True, True)),
        ("dq", r'"', _mk_str(False, True, _I_DOLLAR)),
        _T_SQ,
    ]),
    "php": _cfg([
        ("lc", r"//|#(?!\[)", _h_line_php),
        _T_BC,
        ("hd", r"<<<[ \t]*(?:'[A-Za-z_]\w*'|\"[A-Za-z_]\w*\"|[A-Za-z_]\w*)[ \t]*\n", _h_blockhd),
        ("dq", r'"', _mk_str(True, True, _I_PHP)),
        ("sq", r"'", _mk_str(True, True)),
        ("close", r"\?>", _h_skip),
    ], None, "close"),
    "sql": _cfg([("lc", r"--|^[ \t]*#(?=[ \t!#-]|$)", _h_line), _T_BC,        # "# text": MySQL; "#tmp": T-SQL
                 ("esq", r"(?<![\w$])[eE]'", _h_ansi),
                 ("sq", r"'", _mk_str(True, False)), ("dq", r'"', _mk_str(True, False))]),
    # inside an f-string field "#" is a comment only after white space: {n:#x} is a format spec
    "python": _cfg([_T_HC, _PY_STR], [_T_HCW, _PY_STR]),
    "ruby": _cfg(_RB_TOKENS, [tok for tok in _RB_TOKENS if tok[0] not in ("hc", "rbb", "hd")]),
    "shell": _cfg(_SH_TOKENS, [tok for tok in _SH_TOKENS if tok[0] != "hc"]),
    "elixir": _cfg(_EX_TOKENS, _EX_TOKENS[1:]),
    "yaml": _cfg([
        _T_HCW,
        ("dq", r'(?<![A-Za-z0-9])"', _mk_str(True, True, None, 2000)),
        ("sq", r"(?<![A-Za-z0-9])'", _mk_str(True, False, None, 2000)),
    ]),
    "toml": _cfg([
        _T_HC,
        ("tq", r'"""', _mk_str(True, True)),
        ("tqs", r"'''", _mk_str(True, False)),
        _T_DQ, _T_SQRAW,
    ]),
    "dockerfile": _cfg([("hc", r"^[ \t]*#", _h_line), _T_DQ, _T_SQRAW]),
    "makefile": _cfg([_T_HCW, _T_DQ, _T_SQRAW]),
    "ini": _cfg([("hc", r"(?<!\S)#|^[ \t]*;", _h_line), _T_DQ, _T_SQRAW]),
    "env": _cfg([_T_HCW, ("dq", r'"', _mk_str(True, True, None, 8000)), _T_SQRAW]),
    "terraform": _cfg([
        _T_HC, _T_LC, _T_BC,
        ("hd", r"<<[-~]?[A-Za-z_]\w*[ \t]*\n", _h_blockhd),
        ("dq", r'"', _mk_str(False, True, _I_DOLLAR)),
    ]),
    "json": _cfg([_T_LC, _T_BC, _T_DQ]),
}
_CFG["cpp"] = _CFG["c"]
_CFG["typescript"] = _CFG["javascript"]

# -- markup (HTML comments, embedded script / style / template code) ---------

_MK_CLOSE = {
    "<!--": "-->", "{#": "#}", "{{!--": "--}}", "{{!": "}}", "{{--": "--}}",
    "<%#": "%>", "<%!--": "--%>", "@*": "*@",
}
_MK_SCRIPT = r"(?P<script><script\b[^>]*>)|(?P<style><style\b[^>]*>)"
_MK_SRC = {
    "xml": r"(?P<com><!--)",
    "html": r"(?P<com><!--|\{#|\{\{!--|\{\{!|<%#)|" + _MK_SCRIPT + r"|(?P<ecode><%[=_-]?)",
    "vue": r"(?P<com><!--)|" + _MK_SCRIPT,
    "svelte": r"(?P<com><!--)|" + _MK_SCRIPT,
    "erb": r"(?P<com><!--|<%#)|" + _MK_SCRIPT + r"|(?P<ecode><%[=-]?)",
    "heex": r"(?P<com><!--|<%!--|<%#)|" + _MK_SCRIPT + r"|(?P<ecode><%=?)",
    "razor": r"(?P<com><!--|@\*)|" + _MK_SCRIPT + r"|(?P<rcode>@(?:code|functions)?[ \t\r\n]{0,4}\{)",
    "phphtml": r"(?P<com><!--|\{\{--)|" + _MK_SCRIPT,
}
_MK_ATTR = r"|(?P<attr>(?<![\w:.@#-])[@:#\w][\w:.@#-]*[ \t]*=[ \t]*[\"'])"
_MK_RX = dict((k, re.compile(v + _MK_ATTR, re.I)) for k, v in _MK_SRC.items())
_MK_EMBED = {"html": "javascript", "erb": "ruby", "heex": "elixir"}
_SCRIPT_END = re.compile(r"</script", re.I)
_STYLE_END = re.compile(r"</style", re.I)
_NOT_JS = re.compile(r"type\s*=\s*[\"']?(?:text/(?:x-)?(?:template|handlebars|html)|application/(?:ld\+)?json|x-tmpl)", re.I)


# Template code inside a quoted attribute stays visible in every view:
# href="<%= raw(x) %>", href="{{ x|safe }}", href="@Html.Raw(x)".
_ATTR_CLOSE = {"<%": "%>", "{{": "}}", "{%": "%}", "{!!": "!!}", "{": "}"}
_ATTR_RX = {
    "html": re.compile(r"[\"']|<%|\{\{|\{%"), "erb": re.compile(r"[\"']|<%"), "heex": re.compile(r"[\"']|<%"),
    "phphtml": re.compile(r"[\"']|\{\{|\{!!"), "svelte": re.compile(r"[\"']|\{"),
}
_ATTR_PLAIN = re.compile(r"[\"']")
_ATTR_LIMIT = 20000


def _attr_value(L, lang, s, end, quote):
    """Blank the literal parts of an attribute value that starts at s. Return
    the index after its closing quote, or -1 when it does not close."""
    t = L.t
    lim = min(end, s + _ATTR_LIMIT)
    rx = _ATTR_RX.get(lang, _ATTR_PLAIN)
    parts = []
    code = []
    pos = seg = s
    while True:
        m = rx.search(t, pos, lim)
        if m is None:
            L.charge(1 + ((lim - s) >> 5))
            return -1
        g = m.group()
        if g == quote:
            parts.append((seg, m.start()))
            break
        pos = m.end()
        close = _ATTR_CLOSE.get(g)
        if close is None:
            continue
        e = t.find(close, pos, lim)
        if e < 0:
            L.charge(1 + ((lim - pos) >> 6))
            continue
        parts.append((seg, m.start()))
        if g == "<%":
            if t[pos:pos + 1] == "#":
                L.com.append((m.start(), e + 2))
            else:
                code.append((pos, e))
        pos = seg = e + len(close)
    if lang == "razor" and "@" in t[s:m.start()]:
        return m.end()
    L.st.extend(parts)
    for a, b in code:
        _scan(L, a, b, _CFG[_MK_EMBED[lang]])
        L.jump = None
    return m.end()


def _lex_markup(L, lang, pos=0, end=None):
    t = L.t
    if end is None:
        end = len(t)
    rx = _MK_RX[lang]
    while pos < end:
        L.charge(1)
        m = rx.search(t, pos, end)
        if m is None:
            break
        k = m.lastgroup
        if k == "attr":
            token = m.group()
            if lang in ("vue", "svelte") and token.startswith((":", "@", "#", "v-")):
                e = t.find(token[-1], m.end(), min(end, m.end() + _ATTR_LIMIT))
                if e >= 0:
                    _scan(L, m.end(), e, _CFG["javascript"])
                    L.jump = None
                    e += 1
            else:
                e = _attr_value(L, lang, m.end(), end, token[-1])
            pos = e if e > 0 else m.end()
        elif k == "com":
            close = _MK_CLOSE[m.group().lower()]
            e = t.find(close, m.end(), end)
            if e < 0:
                L.charge(1 + ((end - m.end()) >> 6))
                pos = m.end()
            else:
                L.com.append((m.start(), e + len(close)))
                pos = e + len(close)
        elif k == "script":
            x = _SCRIPT_END.search(t, m.end(), end)
            e = x.start() if x else end
            if not _NOT_JS.search(m.group()):
                _scan(L, m.end(), e, _CFG["javascript"])
                L.jump = None
            pos = max(e, m.end())
        elif k == "style":
            x = _STYLE_END.search(t, m.end(), end)
            e = x.start() if x else end
            p = m.end()
            while True:
                a = t.find("/*", p, e)
                if a < 0:
                    break
                b = t.find("*/", a + 2, e)
                if b < 0:
                    break
                L.com.append((a, b + 2))
                p = b + 2
            pos = max(e, m.end())
        elif k == "ecode":
            e = t.find("%>", m.end(), end)
            if e < 0:
                L.charge(1 + ((end - m.end()) >> 6))
                pos = m.end()
            else:
                _scan(L, m.end(), e, _CFG[_MK_EMBED[lang]])
                L.jump = None
                pos = e + 2
        else:  # rcode
            r = _scan(L, m.end(), end, _CFG["csharp"], "}")
            L.jump = None
            pos = r if r > 0 else m.end()


_PHP_OPEN = re.compile(r"<\?(?:php\b|=|(?!xml))", re.I)


def _lex_php(L):
    t = L.t
    n = len(t)
    pos = 0
    while pos < n:
        m = _PHP_OPEN.search(t, pos)
        stop = m.start() if m else n
        if stop > pos:
            _lex_markup(L, "phphtml", pos, stop)
        if m is None:
            break
        pos = max(_scan(L, m.end(), n, _CFG["php"]), m.end())
        L.jump = None


def _merge(spans):
    spans = sorted(s for s in spans if s[1] > s[0])
    out = []
    for s, e in spans:
        if out and s <= out[-1][1]:
            if e > out[-1][1]:
                out[-1] = (out[-1][0], e)
        else:
            out.append((s, e))
    return out


_NON_NL = re.compile(r"[^\n]")


def _blank(text, spans):
    if not spans:
        return text
    out = []
    pos = 0
    for s, e in spans:
        out.append(text[pos:s])
        out.append(_NON_NL.sub(" ", text[s:e]))
        pos = e
    out.append(text[pos:])
    return "".join(out)


def lex(text, lang, strict=False, notes=None):
    """Return (comment_spans, string_spans) for text; both sorted and merged.
    Unknown language, any internal error or an exhausted work budget: no spans
    (everything is code) and a reason appended to notes.
    strict=True lets an internal error propagate (used by the self-test)."""
    L = _Lex(text)
    try:
        if lang == "php":
            _lex_php(L)
        elif lang in _MK_RX:
            _lex_markup(L, lang)
        elif lang in _CFG:
            _scan(L, 0, len(text), _CFG[lang])
    except _GiveUp:
        if notes is not None:
            notes.append("too many unclosed strings or comments: comments and strings were read as code")
        return [], []
    except Exception as exc:
        if strict:
            raise
        if notes is not None:
            notes.append("lexer error (%s): comments and strings were read as code" % type(exc).__name__)
        return [], []
    com = _merge(L.com)
    st = _merge(L.st)
    return com, st


def make_views(text, lang, notes=None):
    """Return (code, nostr, comment_spans, string_spans). All views have the
    length and the line breaks of text."""
    com, st = lex(text, lang, False, notes)
    code = _blank(text, com)
    nostr = _blank(code, st)
    if len(code) != len(text) or len(nostr) != len(text):
        return text, text, [], []
    return code, nostr, com, st


# ---------------------------------------------------------------------------
# File context: what a rule (and a check function) sees
# ---------------------------------------------------------------------------

_BRACKETS = re.compile(r"[()\[\]{}]")
_BRACES = re.compile(r"[{}]")
_BLOCK_TOKENS = re.compile(r"[()\[\]{};]")
_BLANK_RUN = re.compile(r"\s{300}")
_LEAD_CLOSERS = re.compile(r"[ \t]*(?:[})\]][ \t,)\]}]*)?")
# What stands before the "{" of a callback passed as an argument.
_OPENS_BLOCK = re.compile(
    r"(?:=>|->|\)|\||\b(?:async|async\*|sync\*|move|unsafe|do|try|else|delegate)"
    r"|\|[ \t]*->[^(){};|]{1,60}|\)[ \t]*(?::|->|use\b)[^(){};]{1,80}|\bfunc[ \t]*\([^()]{0,120}\)[ \t]*[\w.*\[\]]{1,60})\s*\Z")
_LAMBDA_LANGS = frozenset(["kotlin", "swift", "gradle"])   # "{" inside parentheses is always a closure
_DEF_GUARD = re.compile(
    r"(?:^|[^\w.])(?:def|function|func|fn|fun|sub|proc|macro|defp|defmacro|defmacrop|void)[ \t]+[\w.:]*$"
    r"|\bfunc[ \t]*\([^()]*\)[ \t]*$")
_GO_HEAD = re.compile(r"[ \t]*(?:\}[ \t]*else[ \t]+)?(?:for|if|switch|select)\b")
_GO_ONE_LINE = re.compile(r"\{[^{}]*\}[ \t]*\Z")
_BODILESS_HEAD = re.compile(r"\b(?:fun|func)\b[^\n(]{0,200}\(")
_NEXT_DECL = re.compile(
    r"\n[ \t]*(?:@\w+[ \t]+|(?:public|private|internal|protected|open|override|abstract|suspend|inline|final|static|data"
    r"|sealed|operator|mutating|fileprivate|actual|expect)[ \t]+){0,6}(?:fun|func|class|object|interface|struct|enum|protocol"
    r"|extension|val|var|let|init)\b")
_USER_RX = {}


def _user_rx(src, flags=0):
    key = (src, flags)
    rx = _USER_RX.get(key)
    if rx is None:
        rx = re.compile(src, flags)
        _USER_RX[key] = rx
    return rx


def _indent(line):
    exp = line.expandtabs(8)
    return len(exp) - len(exp.lstrip(" "))


class FileCtx(object):
    """One scanned file. Public: path, rel, lang, text, lines, code,
    code_lines, nostr, nostr_lines, tracked, calls(), call_spans(),
    grep(), block_after(), has(), may_match(), line_of()."""

    def __init__(self, path, rel, lang, text, tracked=None):
        self.tracked = tracked      # does git hold (or would "git add" take) this file? None: unknown
        self.path = path
        self.rel = rel
        self.lang = lang
        self.text = text
        self.notes = []
        code, nostr, com, st = make_views(text, lang, self.notes)
        self.code = code
        self.nostr = nostr
        self._com = com
        self._st = st
        self.lines = text.split("\n")
        self.code_lines = code.split("\n")
        self.nostr_lines = nostr.split("\n")
        starts = [0]
        for ln in self.lines[:-1]:
            starts.append(starts[-1] + len(ln) + 1)
        self._starts = starts
        self._pair_map = None
        self._brace_map = None
        self._cont = None
        self._seen = {}
        self._lean = {}
        self._lower = {}

    # -- views --------------------------------------------------------------
    def view(self, name):
        if name == "nostr":
            return self.nostr
        if name == "raw":
            return self.text
        return self.code

    def view_lines(self, name):
        if name == "nostr":
            return self.nostr_lines
        if name == "raw":
            return self.lines
        return self.code_lines

    # -- helpers for rules --------------------------------------------------
    def line_of(self, offset):
        """1-based line number of a character offset (same in every view)."""
        if offset < 0:
            offset = 0
        return bisect.bisect_right(self._starts, offset)

    def has(self, regex, view="code"):
        """True when regex matches anywhere in the chosen view."""
        rx = _user_rx(regex, re.M)
        return _may_match(rx, self, view) and rx.search(self._lean_view(view)) is not None

    def calls(self, callee_regex, view="code"):
        """Yield (line, callee_text, args_text) for every call whose text just
        before "(" matches callee_regex. Arguments are balanced across lines;
        brackets inside strings and comments do not count."""
        rx = _user_rx("(?:%s)[ \\t]*\\(" % callee_regex, re.M)
        if not _may_match(rx, self, "nostr"):
            return
        src = self.view(view)
        for cs, op, cl in self._call_sites(rx, DEFAULT_CALL_CHARS):
            yield self.line_of(cs), self.nostr[cs:op].rstrip(), src[op + 1:cl]

    def call_spans(self, callee_regex):
        """Yield (start, open, close) for the same calls: offsets, valid in every
        view, of the callee, of "(" and of ")". What follows the call starts at
        close + 1."""
        rx = _user_rx("(?:%s)[ \\t]*\\(" % callee_regex, re.M)
        if _may_match(rx, self, "nostr"):
            for span in self._call_sites(rx, DEFAULT_CALL_CHARS):
                yield span

    def may_match(self, rx, view="code"):
        """False when the compiled regex certainly matches nowhere in the view
        (a cheap test on its fixed strings). Ask before a loop over the lines."""
        return _may_match(rx, self, view)

    def grep(self, rx, view="code"):
        """Yield (line, match) for every line of the view that the compiled regex
        matches. Fast on files that lack its fixed strings."""
        if _may_match(rx, self, view):
            for i, ln in enumerate(self.view_lines(view)):
                m = rx.search(ln)
                if m is not None:
                    yield i + 1, m

    def _search_code(self, rx):
        """rx.search(self.code) is not None, remembered: many rules of a pack
        share the same requires / excludes."""
        key = (rx.pattern, rx.flags)
        hit = self._seen.get(key)
        if hit is None:
            hit = self._seen[key] = _may_match(rx, self, "code") and rx.search(self._lean_view("code")) is not None
        return hit

    def _folded(self, name):
        text = self._lower.get(name)
        if text is None:
            text = self.view(name).lower()
            if not text.isascii():
                text = text.replace(u"\u017f", "s").replace(u"\u212a", "k").replace(u"\u0307", "")
            self._lower[name] = text
        return text

    def _lean_view(self, name):
        """The view without long blank stretches, for questions that need no
        position. A blanked comment block is thousands of spaces, and "^\\s*"
        is quadratic on them."""
        lean = self._lean.get(name)
        if lean is None:
            lean = self.view(name)
            if _BLANK_RUN.search(lean):
                out = []
                for ln in lean.split("\n"):
                    if ln.strip():
                        cut = ln.rstrip()
                        out.append(cut if len(ln) - len(cut) < 2 else cut + " ")
                    elif out and out[-1]:
                        out.append("")
                lean = "\n".join(out)
            self._lean[name] = lean
        return lean

    def _call_sites(self, rx, max_chars):
        """Yield (callee start, offset of "(", offset of ")")."""
        nostr = self.nostr
        for m in rx.finditer(nostr):
            cs = m.start()
            op = m.end() - 1
            ls = self._starts[self.line_of(cs) - 1]
            if _DEF_GUARD.search(nostr[ls:cs]):
                continue
            close = self._pairs().get(op)
            if close is None or close - op > max_chars + 1:
                continue
            yield cs, op, close

    def _in_comment(self, offset):
        com = self._com
        i = bisect.bisect_right(com, (offset, len(self.text) + 1)) - 1
        return i >= 0 and com[i][0] <= offset < com[i][1]

    def _pairs(self):
        """{offset of an opening bracket: offset of its closing bracket}, built
        once per file. A wrong closer voids every bracket still open."""
        if self._pair_map is None:
            pairs = {}
            stack = []
            for m in _BRACKETS.finditer(self.nostr):
                token = m.group()
                if token in "([{":
                    stack.append((m.start(), _PAIR[token]))
                elif stack and stack[-1][1] == token:
                    pairs[stack.pop()[0]] = m.start()
                else:
                    del stack[:]
            self._pair_map = pairs
        return self._pair_map

    def _braces(self):
        """The same for "{" alone: unbalanced "(" (a shell case) do not matter."""
        if self._brace_map is None:
            pairs = {}
            stack = []
            for m in _BRACES.finditer(self.nostr):
                if m.group() == "{":
                    stack.append(m.start())
                elif stack:
                    pairs[stack.pop()] = m.start()
            self._brace_map = pairs
        return self._brace_map

    def _continuation_lines(self):
        """Lines that begin inside a multi-line string, and in Python inside
        brackets (their indentation is not code indentation)."""
        if self._cont is None:
            cont = set()
            spans = list(self._st)
            if self.lang == "python":
                spans.extend(self._pairs().items())
            done = 0
            for s, e in sorted(spans):
                a = max(self.line_of(s), done)
                b = self.line_of(e)
                if b > a:
                    cont.update(range(a + 1, b + 1))
                    done = b
            self._cont = cont
        return self._cont

    def block_after(self, line):
        """(first, last) line of the block that opens at or after `line`, or
        None. Brace languages: the lines of "{" and its matching "}".
        Other languages: the first and last line indented deeper than `line`
        (Python: after the header's closing colon)."""
        n = len(self.nostr_lines)
        if not isinstance(line, int) or line < 1 or line > n:
            return None
        if self.lang in BRACE_LANGS:
            return self._brace_block(line)
        return self._indent_block(line)

    def _brace_block(self, line):
        t = self.nostr
        start = self._starts[line - 1]
        # "} else {", "}).catch((e) => {": the closers belong to the block before
        start += len(_LEAD_CLOSERS.match(self.nostr_lines[line - 1]).group())
        last = min(len(self._starts) - 1, line + 38)     # a parameter list may span many lines
        limit = self._starts[last] + len(self.nostr_lines[last])
        paren = 0
        head = self.nostr_lines[line - 1]
        if self.lang == "go" and _GO_HEAD.match(head):
            return self._go_block(line)
        bodiless = self.lang in ("kotlin", "swift") and _BODILESS_HEAD.search(head) is not None
        closed = None              # offset after the parameter list
        for m in _BLOCK_TOKENS.finditer(t, start, limit):
            c = m.group()
            if bodiless and paren == 0 and c in "({" and closed is not None and _NEXT_DECL.search(t, closed, m.start()):
                return None        # "fun f() = g()": the next "{" belongs to the next declaration
            if c in "([":
                paren += 1
            elif c in ")]":
                paren -= 1
                if paren < 0:
                    return None
                if paren == 0:
                    closed = m.end()
            elif c == "{":
                opener = m.start()
                if paren > 0 and not _OPENS_BLOCK.search(t, max(start, opener - 200), opener) \
                        and self.lang not in _LAMBDA_LANGS:
                    # A default dictionary is an expression; a callback still opens a block.
                    continue
                closer = self._braces().get(opener)
                if closer is None:
                    return None
                return self.line_of(opener), self.line_of(closer)
            elif paren == 0:   # ";" or "}" before any "{": no block here
                return None
        return None

    def _go_block(self, line):
        """Go for / if / switch: the header may hold ";" and composite literals.
        gofmt and the compiler put the "{" of the block at the end of a line."""
        n = len(self.nostr_lines)
        for j in range(line, min(n, line + 12) + 1):
            ln = self.nostr_lines[j - 1].rstrip()
            if ln.endswith("{"):
                opener = self._starts[j - 1] + len(ln) - 1
                closer = self._braces().get(opener)
                return None if closer is None else (j, self.line_of(closer))
            m = _GO_ONE_LINE.search(ln)
            if m is not None:
                return j, j
        return None

    def _indent_block(self, line):
        lines = self.nostr_lines
        n = len(lines)
        if not lines[line - 1].strip():
            return None
        base = _indent(lines[line - 1])
        header_end = line
        if self.lang == "python":
            depth = 0
            j = line
            while True:
                s = lines[j - 1]
                depth += s.count("(") + s.count("[") + s.count("{")
                depth -= s.count(")") + s.count("]") + s.count("}")
                if depth <= 0 and not s.rstrip().endswith("\\"):
                    break
                j += 1
                if j > n or j > line + 80:
                    return None
            if not self.code_lines[j - 1].rstrip().endswith(":"):
                return None
            header_end = j
        cont = self._continuation_lines()
        first = None
        last = None
        j = header_end + 1
        while j <= n:
            s = lines[j - 1]
            if j in cont:
                if first is not None:
                    last = j       # the end of a statement that began in the block
                j += 1
                continue
            if not s.strip():
                j += 1
                continue
            if _indent(s) <= base:
                break
            if first is None:
                first = j
            last = j
            j += 1
        if first is None:
            return None
        return first, last


# ---------------------------------------------------------------------------
# Shell code inside Dockerfiles and GitHub workflow files
# ---------------------------------------------------------------------------

EMBED_LANGS = frozenset(["dockerfile", "yaml"])
_WORKFLOW_PATH = re.compile(r"(?:^|/)\.github/(?:workflows|actions)/.*\.ya?ml$|(?:^|/)action\.ya?ml$")
_RUN_LINE = re.compile(r"^[ \t]*(?:ONBUILD[ \t]+)?RUN[ \t]+((?:--[\w-]+(?:=\S*)?[ \t]+)*)", re.I)
_RUN_HEREDOC = re.compile(r"<<-?[ \t]*[\"']?(\w+)[\"']?")
_YAML_RUN = re.compile(r"^([ \t]*(?:-[ \t]+)?)run[ \t]*:[ \t]*")
_YAML_BLOCK = re.compile(r"[|>][+-]?\d?[+-]?[ \t]*(?:#.*)?$")
_YAML_SHELL = re.compile(r"^[ \t]*(?:-[ \t]+)?shell[ \t]*:[ \t]*[\"']?(?!bash|sh\b|zsh)\w")
_GH_EXPR = re.compile(r"\$\{\{[^\n]{0,400}?\}\}")


def _docker_shell(lines):
    """{0-based line: text} of the shell code of every RUN instruction."""
    out = {}
    n = len(lines)
    i = 0
    while i < n:
        m = _RUN_LINE.match(lines[i])
        if m is None or lines[i][m.end():].lstrip().startswith("["):
            i += 1
            continue
        body = " " * m.end() + lines[i][m.end():]
        here = _RUN_HEREDOC.search(body)
        if here is not None:
            alone = not body[:here.start()].strip()       # RUN <<EOF: the body is the script
            if not alone:
                out[i] = body
            i += 1
            while i < n and lines[i].strip() != here.group(1):
                out[i] = lines[i]
                i += 1
            if not alone and i < n:
                out[i] = lines[i]
            i += 1
            continue
        out[i] = body
        while i < n - 1 and (lines[i].rstrip().endswith("\\") or lines[i].lstrip().startswith("#")
                             or (not lines[i].strip() and i in out and out[i].endswith("\\"))):
            i += 1
            ln = lines[i]
            if ln.lstrip().startswith("#") or not ln.strip():      # Docker drops these inside a RUN
                ln = " " * max(0, len(ln) - 1) + ("\\" if ln else "")
            out[i] = ln
        i += 1
    return out


def _workflow_shell(lines):
    """{0-based line: text} of the shell code of every "run:" key."""
    out = {}
    n = len(lines)
    i = 0
    while i < n:
        m = _YAML_RUN.match(lines[i])
        if m is None:
            i += 1
            continue
        key = len(m.group(1))
        lo = i
        while lo > 0 and (not lines[lo].strip() or _indent(lines[lo]) >= key):
            prev = lines[lo - 1]
            if prev.strip() and _indent(prev) < key and not (
                    prev.lstrip().startswith("- ") and len(prev) - len(prev.lstrip()[1:].lstrip()) == key):
                break
            lo -= 1
        rest = lines[i][m.end():]
        found = {}
        j = i + 1
        if _YAML_BLOCK.match(rest):
            while j < n and (not lines[j].strip() or _indent(lines[j]) > key):
                found[j] = lines[j]
                j += 1
        elif rest.strip():
            if rest[:1] in "\"'" and rest.rstrip()[-1:] == rest[0] and len(rest.rstrip()) > 1:
                rest = " " + rest.rstrip()[1:-1]
            found[i] = " " * m.end() + rest
        hi = j
        while hi < n and (not lines[hi].strip() or _indent(lines[hi]) >= key) and not (
                _indent(lines[hi]) < key or lines[hi][:key].strip()):
            hi += 1
        if not any(_YAML_SHELL.match(ln) for k, ln in enumerate(lines[lo:hi], lo) if k not in found):
            out.update(found)
        i = max(j, i + 1)
    return out


def embedded_shell(ctx):
    """A FileCtx of language shell with the lines and columns of ctx, blank
    outside its shell code; None when there is none."""
    if ctx.lang == "dockerfile":
        found = _docker_shell(ctx.lines)
    elif ctx.lang == "yaml" and _WORKFLOW_PATH.search(ctx.rel):
        found = _workflow_shell(ctx.lines)
    else:
        return None
    if not found:
        return None
    text = "\n".join(_GH_EXPR.sub(lambda m: "x" * len(m.group()), found[i]) if i in found else ""
                     for i in range(len(ctx.lines)))
    return FileCtx(ctx.path, ctx.rel, "shell", text, ctx.tracked)


# ---------------------------------------------------------------------------
# Rule packs: loading and validation
# ---------------------------------------------------------------------------

RULE_FIELDS = frozenset("""
id rule level langs paths pattern multiline call check view flags requires
excludes unless unless_near in_tests max_per_file mask_excerpt message fix ref
bad good sample_name embedded
""".split())
CALL_FIELDS = frozenset(["callee", "args_match", "args_missing", "max_chars"])
MATCHERS = ("pattern", "multiline", "call", "check")
_ID_RX = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)+$")


def _whole_text_rx(src, flags):
    """The per-line regex compiled to run over a whole view, or None when that
    could miss a line or be slow. It only has to find a superset of the lines:
    the per-line regex decides. Refused: \\A and \\Z, a negative assertion that
    can see a line break (it would look into the next line), and an unbounded
    class that crosses lines (quadratic on a large file)."""
    if _sre is None:
        return None
    try:
        tree = _sre.parse(src, flags)
        flags = tree.state.flags if hasattr(tree, "state") else flags
        if not _line_safe(tree, flags, False):
            return None
        return re.compile(src, flags | re.M)
    except Exception:
        return None


def _literals(seq):
    """Sets of strings: every match of seq contains a member of each set.
    "in" on a string is some fifty times faster than a regex search."""
    found = []
    run = ""
    for item in list(seq) + [("END", None)]:
        op, av = str(item[0]), item[1]
        if op == "LITERAL":
            run += chr(av)
            continue
        if len(run) >= 2:
            found.append(frozenset([run]))
        run = ""
        if op == "SUBPATTERN" and not av[1]:
            found.extend(_literals(av[-1]))
        elif op in _REPEATS and int(av[0]) >= 1:
            found.extend(_literals(av[2]))
        elif op == "BRANCH":
            each = [_literals(b) for b in av[1]]
            if all(each):
                got = frozenset().union(*[max(sets, key=_selective) for sets in each])
                if len(got) <= 40:
                    found.append(got)
    return found


def _selective(words):
    """Sort key: how much a set of alternative strings narrows a search."""
    return min(len(w) for w in words), -len(words)


_LITERAL_CACHE = {}


def _may_match(rx, ctx, view):
    """False when rx certainly matches nowhere in that view of the file."""
    plan = _LITERAL_CACHE.get(rx)
    if plan is None:
        sets = []
        if _sre is not None:
            try:
                sets = _literals(_sre.parse(rx.pattern, rx.flags & ~re.U & ~re.DEBUG))
            except Exception:
                sets = []
        fold = bool(rx.flags & re.I)
        if fold:
            # "\u017f" and "\u212a" also match s and k when case is ignored
            sets = [frozenset(w.lower() for w in g) for g in sets if all(w.isascii() for w in g)]
        sets = sorted(set(sets), key=_selective, reverse=True)[:4]
        plan = _LITERAL_CACHE[rx] = [sorted(g) for g in sets], fold
    sets, fold = plan
    if not sets:
        return True
    text = ctx._folded(view) if fold else ctx.view(view)
    for words in sets:
        for w in words:
            if w in text:
                break
        else:
            return False
    return True


def _line_safe(seq, flags, negated):
    for item in seq:
        op, av = str(item[0]), item[1]
        if op in _ONE_CHAR:
            if negated and _char_matches(op, av, "\n", flags):
                return False
        elif op == "AT":
            if "STRING" in str(av):
                return False
        elif op in _REPEATS:
            if int(av[1]) > 1000 and len(av[2]) == 1:
                sub, val = str(av[2][0][0]), av[2][0][1]
                if (sub in _ONE_CHAR and _char_matches(sub, val, "\n", flags)
                        and any(_char_matches(sub, val, c, flags) for c in "a(")):
                    return False
            if not _line_safe(av[2], flags, negated):
                return False
        elif op not in ("GROUPREF", "BRANCH", "SUBPATTERN", "ASSERT", "ASSERT_NOT"):
            return False
        else:
            for sub in _sub_patterns(op, av):
                if not _line_safe(sub, flags, negated or op == "ASSERT_NOT"):
                    return False
    return True


class Rule(object):
    """A validated tripwire."""

    def __init__(self):
        self.id = ""
        self.rule = ""
        self.level = "check"
        self.langs = frozenset()
        self.any = False
        self.paths_rx = None
        self.kind = ""
        self.rx = None
        self.whole_rx = False    # built on first use: see _whole_text_rx
        self.callee_rx = None
        self.args_match_rx = None
        self.args_missing_rx = None
        self.max_chars = DEFAULT_CALL_CHARS
        self.check = None
        self.view = "code"
        self.requires_rx = None
        self.excludes_rx = None
        self.unless_rx = None
        self.near_rx = None
        self.near_n = 0
        self.in_tests = False
        self.max_per_file = DEFAULT_MAX_PER_FILE
        self.mask = False
        self.message = ""
        self.fix = ""
        self.ref = ""
        self.bad = []
        self.good = []
        self.names = {"bad": [], "good": []}    # file name of each sample
        self.embedded = False   # a shell rule that also reads Dockerfile RUN lines and workflow run blocks
        self.sample_name = ""
        self.pack = ""
        self.pack_order = 0
        self.index = 0
        self.regexes = []   # (field, compiled) for the timing test


def _sample_path_ok(name):
    return (isinstance(name, str) and bool(name) and not os.path.isabs(name) and "\\" not in name
            and ".." not in name.split("/") and not name.endswith("/"))


def build_rule(d, pack, pack_file, index, pack_order):
    """Validate one rule dict. Return (Rule or None, [error, ...])."""
    errs = []
    rid = d.get("id") if isinstance(d, dict) else None
    label = "%s: rule %s" % (pack_file, rid if isinstance(rid, str) and rid else "#%d" % (index + 1))

    def bad(field, msg):
        errs.append("%s: field '%s': %s" % (label, field, msg))

    if not isinstance(d, dict):
        return None, ["%s: is %s, expected a dict" % (label, type(d).__name__)]
    for k in sorted((k for k in d if k not in RULE_FIELDS), key=str):
        bad(k, "unknown field (known: %s)" % ", ".join(sorted(RULE_FIELDS)))
    r = Rule()
    r.pack = pack
    r.pack_order = pack_order
    r.index = index

    def text_field(name, limit=0, required=True):
        v = d.get(name)
        if v is None:
            if required:
                bad(name, "missing")
            return ""
        if not isinstance(v, str) or not v.strip():
            bad(name, "must be a non-empty string")
            return ""
        if "\n" in v:
            bad(name, "must be one line")
        if limit and len(v) > limit:
            bad(name, "is %d characters, limit %d" % (len(v), limit))
        return v

    r.id = text_field("id")
    if r.id and not _ID_RX.match(r.id):
        bad("id", "must be a lowercase slug with a language prefix, like 'py-sql-fstring' (got %r)" % r.id)
    r.rule = text_field("rule")
    if r.rule and r.rule not in CANON_ORDER:
        bad("rule", "must be one of S1..S20, P1..P16 (got %r)" % r.rule)
    r.level = d.get("level")
    if r.level not in ("fix", "check"):
        bad("level", "must be 'fix' or 'check' (got %r)" % (r.level,))
    langs = d.get("langs")
    if not isinstance(langs, (list, tuple)) or not langs:
        bad("langs", "must be a non-empty list of language keys")
        langs = []
    for lg in langs:
        if lg not in LANG_KEYS:
            bad("langs", "unknown language key %r (known: %s)" % (lg, ", ".join(LANG_KEYS)))
    r.langs = frozenset(lg for lg in langs if isinstance(lg, str))
    r.any = "any" in r.langs

    flags_s = d.get("flags", "")
    if flags_s not in ("", "i"):
        bad("flags", "must be '' or 'i' (got %r)" % (flags_s,))
        flags_s = ""
    flags = re.I if flags_s == "i" else 0

    def rx_field(holder, name, extra=0, wrap=None, label_name=None):
        src = holder.get(name)
        shown = label_name or name
        if name not in holder:
            return None
        if not isinstance(src, str) or not src:
            bad(shown, "must be a non-empty regex string")
            return None
        try:
            rx = re.compile(wrap % src if wrap else src, flags | extra)
        except (re.error, OverflowError, RecursionError) as exc:
            bad(shown, "regex does not compile: %s" % exc)
            return None
        risk = regex_risk(rx.pattern, rx.flags)
        if risk:
            bad(shown, risk)
            return None
        r.regexes.append((shown, rx))
        return rx

    r.view = d.get("view", "code")
    if r.view not in ("code", "nostr", "raw"):
        bad("view", "must be 'code', 'nostr' or 'raw' (got %r)" % (r.view,))
        r.view = "code"

    present = [k for k in MATCHERS if k in d]
    if len(present) != 1:
        bad("pattern", "exactly one of pattern, multiline, call, check is required (found: %s)"
            % (", ".join(present) or "none"))
    else:
        r.kind = present[0]
        if r.kind == "pattern":
            r.rx = rx_field(d, "pattern")
        elif r.kind == "multiline":
            r.rx = rx_field(d, "multiline", re.M)
        elif r.kind == "call":
            c = d.get("call")
            if not isinstance(c, dict):
                bad("call", "must be a dict with 'callee'")
            else:
                for k in sorted((k for k in c if k not in CALL_FIELDS), key=str):
                    bad("call." + str(k), "unknown field (known: %s)" % ", ".join(sorted(CALL_FIELDS)))
                if "callee" not in c:
                    bad("call.callee", "missing")
                r.callee_rx = rx_field(c, "callee", re.M, "(?:%s)[ \\t]*\\(", "call.callee")
                r.args_match_rx = rx_field(c, "args_match", re.M, None, "call.args_match")
                r.args_missing_rx = rx_field(c, "args_missing", re.M, None, "call.args_missing")
                mc = c.get("max_chars", DEFAULT_CALL_CHARS)
                if not isinstance(mc, int) or isinstance(mc, bool) or not 1 <= mc <= 20000:
                    bad("call.max_chars", "must be an integer from 1 to 20000")
                else:
                    r.max_chars = mc
        else:
            if not callable(d.get("check")):
                bad("check", "must be a function check(ctx) that yields (line, message_or_None)")
            r.check = d.get("check")

    r.paths_rx = rx_field(d, "paths")
    r.requires_rx = rx_field(d, "requires", re.M)
    r.excludes_rx = rx_field(d, "excludes", re.M)
    r.unless_rx = rx_field(d, "unless", re.M)
    near = d.get("unless_near")
    if near is not None:
        ok = (isinstance(near, (list, tuple)) and len(near) == 2 and isinstance(near[0], str)
              and isinstance(near[1], int) and not isinstance(near[1], bool) and 0 <= near[1] <= 200)
        if not ok:
            bad("unless_near", "must be a pair (regex, n) with n from 0 to 200")
        else:
            r.near_rx = rx_field({"unless_near": near[0]}, "unless_near", re.M)
            r.near_n = near[1]

    for name in ("in_tests", "mask_excerpt", "embedded"):
        if name in d and not isinstance(d[name], bool):
            bad(name, "must be True or False")
    r.in_tests = d.get("in_tests") is True
    r.mask = d.get("mask_excerpt") is True
    r.embedded = d.get("embedded") is True
    if r.embedded and "shell" not in r.langs:
        bad("embedded", "is for shell rules: they then also read Dockerfile RUN lines and workflow run blocks")
    mpf = d.get("max_per_file", DEFAULT_MAX_PER_FILE)
    if not isinstance(mpf, int) or isinstance(mpf, bool) or not 1 <= mpf <= 1000:
        bad("max_per_file", "must be an integer from 1 to 1000")
    else:
        r.max_per_file = mpf

    r.message = text_field("message", MESSAGE_MAX)
    r.fix = text_field("fix", FIX_MAX)
    r.ref = text_field("ref")
    if r.ref and r.ref not in REFERENCE_PATHS:
        bad("ref", "must be one of the 29 paths of SKILL.md's Reference map (got %r)" % r.ref)

    for name in ("bad", "good"):
        v = d.get(name)
        if not isinstance(v, (list, tuple)) or len(v) < 2:
            bad(name, "needs at least two code samples (found %d)"
                % (len(v) if isinstance(v, (list, tuple)) else 0))
            v = []
        texts = []
        for i, s in enumerate(v):
            sample_file = None
            if isinstance(s, (list, tuple)) and len(s) == 2:
                sample_file, s = s
                if not _sample_path_ok(sample_file):
                    bad(name, "sample %d: the file name must be a relative POSIX path without '..'" % (i + 1))
                    continue
            if not isinstance(s, str) or not s.strip():
                bad(name, "sample %d must be a non-empty string, or a pair (file name, text)" % (i + 1))
                continue
            texts.append(s)
            r.names[name].append(sample_file)
        setattr(r, name, texts)

    sn = d.get("sample_name")
    if sn is not None:
        if not _sample_path_ok(sn):
            bad("sample_name", "must be a relative POSIX file path without '..'")
            sn = None
    if sn is None:
        specific = [lg for lg in langs if isinstance(lg, str) and lg != "any" and lg in DEFAULT_SAMPLE]
        sn = DEFAULT_SAMPLE[specific[0]] if specific else DEFAULT_SAMPLE["any"]
    r.sample_name = sn
    for kind in ("bad", "good"):
        r.names[kind] = [n or sn for n in r.names[kind]]
    if r.langs and not r.any and all(lg in LANG_KEYS for lg in r.langs):
        got = detect_lang(os.path.basename(sn), None)
        if got not in r.langs:
            bad("sample_name", "%r is detected as %s, which is not in langs; set sample_name" % (sn, got))
    if r.paths_rx is not None and not r.paths_rx.search(sn):
        bad("sample_name", "%r does not match 'paths'; set sample_name to a path that does" % sn)
    if errs:
        return None, errs
    return r, []


def list_packs(pack_dir):
    try:
        names = sorted(os.listdir(pack_dir))
    except OSError:
        return []
    return [n[:-3] for n in names if n.endswith(".py") and not n.startswith(("_", "."))]


def load_packs(pack_dir, only=None):
    """Load tripwires/*.py with runpy (the directory is never put on sys.path).
    Return (rules, errors, pack_names)."""
    rules = []
    errors = []
    names = list_packs(pack_dir)
    if only is not None:
        names = [n for n in names if n in only]
    seen = {}
    for order, name in enumerate(names):
        shown = "tripwires/%s.py" % name
        path = os.path.join(pack_dir, name + ".py")
        try:
            with _GUARD:
                ns = _GUARD.run(PACK_SECONDS, runpy.run_path, path, None, "code_mastery_tripwires_" + name)
        except KeyboardInterrupt:
            raise
        except _Deadline:
            errors.append("%s: failed to load: still running after %g CPU seconds" % (shown, PACK_SECONDS))
            continue
        except BaseException as exc:
            where = ""
            tb = getattr(exc, "__traceback__", None)
            while tb is not None:
                if tb.tb_frame.f_code.co_filename == path:
                    where = " (line %d)" % tb.tb_lineno
                tb = tb.tb_next
            if isinstance(exc, SyntaxError) and exc.lineno:
                where = " (line %d)" % exc.lineno
            errors.append("%s: failed to load%s: %s: %s" % (shown, where, type(exc).__name__, exc))
            continue
        raw = ns.get("RULES")
        if not isinstance(raw, list):
            errors.append("%s: must define RULES as a list of dicts" % shown)
            continue
        for i, d in enumerate(raw):
            rule, errs = build_rule(d, name, shown, i, order)
            if rule is not None and rule.id in seen:
                errs = ["%s: rule %s: field 'id': duplicate, already defined in %s" % (shown, rule.id, seen[rule.id])]
                rule = None
            errors.extend(errs)
            if rule is not None:
                seen[rule.id] = shown
                rules.append(rule)
    return rules, errors, names


# ---------------------------------------------------------------------------
# Applying rules to one file
# ---------------------------------------------------------------------------

class Finding(object):
    __slots__ = ("path", "rel", "line", "end_line", "col", "rule", "message",
                 "in_test", "counted", "excerpt", "reason")

    def as_dict(self):
        r = self.rule
        d = {
            "path": self.path, "line": self.line, "col": self.col, "rule": r.rule,
            "id": r.id, "level": r.level, "message": self.message, "fix": r.fix,
            "ref": r.ref, "in_test": self.in_test, "excerpt": self.excerpt,
        }
        if self.reason is not None:
            d["reason"] = self.reason
        return d


def rule_applies(rule, ctx):
    if not rule.any and ctx.lang not in rule.langs:
        return False
    if rule.paths_rx is not None and not rule.paths_rx.search(ctx.rel):
        return False
    if rule.requires_rx is not None and not ctx._search_code(rule.requires_rx):
        return False
    if rule.excludes_rx is not None and ctx._search_code(rule.excludes_rx):
        return False
    return True


def _apply(rule, ctx):
    return rule_hits(rule, ctx) if rule_applies(rule, ctx) else ()


def _candidate_lines(rule, ctx, text, lines):
    """0-based indexes of the lines a per-line rule has to look at."""
    if rule.whole_rx is False:
        rule.whole_rx = _whole_text_rx(rule.rx.pattern, rule.rx.flags & (re.I | re.S))
    whole = rule.whole_rx
    if whole is None:
        return range(len(lines))
    lean = ctx._lean_view(rule.view)
    if lean is not text:
        return range(len(lines)) if whole.search(lean) is not None else ()
    out = []
    starts = ctx._starts
    pos = 0
    while True:
        m = whole.search(text, pos)
        if m is None:
            return out
        i = ctx.line_of(m.start()) - 1
        out.append(i)
        if i + 1 >= len(starts):
            return out
        pos = starts[i + 1]


def rule_hits(rule, ctx):
    """Return [(line, end_line, col, message_or_None)] for one rule on one file.
    line 0 means a file-level finding."""
    text = ctx.view(rule.view)
    lines = ctx.view_lines(rule.view)
    unless = rule.unless_rx
    hits = []
    if rule.kind == "pattern" or rule.kind == "multiline":
        if not _may_match(rule.rx, ctx, rule.view):
            return hits
    elif rule.kind == "call" and not _may_match(rule.callee_rx, ctx, "nostr"):
        return hits
    if rule.kind == "pattern":
        rx = rule.rx
        for i in _candidate_lines(rule, ctx, text, lines):
            ln = lines[i]
            m = rx.search(ln)
            if m is None:
                continue
            if unless is not None and unless.search(ln):
                continue
            hits.append((i + 1, i + 1, m.start() + 1, None))
    elif rule.kind == "multiline":
        lean = ctx._lean_view(rule.view)
        if lean is not text and rule.rx.search(lean) is None:
            return hits
        for m in rule.rx.finditer(text):
            if m.end() == m.start():
                continue
            if unless is not None and unless.search(m.group(0)):
                continue
            l1 = ctx.line_of(m.start())
            hits.append((l1, ctx.line_of(m.end() - 1), m.start() - ctx._starts[l1 - 1] + 1, None))
    elif rule.kind == "call":
        am = rule.args_match_rx
        an = rule.args_missing_rx
        for cs, op, cl in ctx._call_sites(rule.callee_rx, rule.max_chars):
            args = text[op + 1:cl]
            if am is not None and am.search(args) is None:
                continue
            if an is not None and an.search(args) is not None:
                continue
            if unless is not None and unless.search(text[cs:cl + 1]):
                continue
            l1 = ctx.line_of(cs)
            hits.append((l1, ctx.line_of(cl), cs - ctx._starts[l1 - 1] + 1, None))
    else:
        n = len(lines)
        for item in rule.check(ctx) or ():
            if not isinstance(item, (tuple, list)) or len(item) != 2:
                raise ValueError("check must yield (line, message_or_None), got %r" % (item,))
            line, msg = item
            if line is None:
                line = 0
            if not isinstance(line, int) or isinstance(line, bool) or line < 0 or line > n:
                raise ValueError("check yielded line %r; the file has %d lines" % (line, n))
            if msg is not None and not isinstance(msg, str):
                raise ValueError("check yielded a message that is not a string: %r" % (msg,))
            if line and unless is not None and unless.search(lines[line - 1]):
                continue
            hits.append((line, line, 0, msg))
    if rule.near_rx is not None and hits:
        near = rule.near_rx
        lines = ctx.code_lines   # context filters always read the code view
        n = len(lines)
        kept = []
        for h in hits:
            if h[0] == 0:
                kept.append(h)
                continue
            lo = max(1, h[0] - rule.near_n)
            hi = min(n, h[1] + rule.near_n)
            if any(near.search(lines[j - 1]) for j in range(lo, hi + 1)):
                continue
            kept.append(h)
        hits = kept
    return hits


_SUPPRESS = re.compile(r"code-mastery:[ \t]*ignore\[([^\]\n]*)\]([^\n]*)")
_COMMENT_TAIL = re.compile(r"(?:\*/|-->|--%>|%>|--\}\}|#\}|\*@|\}\})\s*$")


def parse_suppressions(ctx):
    """Return {line: [(ids, reason, valid, alone)]}. A suppression is valid when
    it sits in a comment and gives a reason of three or more non-space
    characters. ids are lower-cased canonical or tripwire ids."""
    out = {}
    if "code-mastery:" not in ctx.text:
        return out
    has_lexer = ctx.lang == "php" or ctx.lang in _MK_RX or ctx.lang in _CFG
    if not has_lexer:
        return out  # no known comment syntax: do not trust arbitrary text
    for m in _SUPPRESS.finditer(ctx.text):
        if not ctx._in_comment(m.start()):
            continue
        line = ctx.line_of(m.start())
        ids = frozenset(x.strip().lower() for x in m.group(1).split(",") if x.strip())
        comment_index = bisect.bisect_right(ctx._com, (m.start(), len(ctx.text) + 1)) - 1
        comment_end = ctx._com[comment_index][1]
        reason = ctx.text[m.start(2):min(m.end(2), comment_end)]
        while True:
            cut = _COMMENT_TAIL.sub("", reason)
            if cut == reason:
                break
            reason = cut
        reason = reason.strip().lstrip(":-\u2013\u2014 \t").strip()
        valid = bool(ids) and len(re.sub(r"\s", "", reason)) >= 3
        # JSX, Svelte and Razor wrap a comment in braces: {/* ... */}
        alone = not ctx.code_lines[line - 1].strip(" \t{}")
        out.setdefault(line, []).append((ids, reason, valid, alone))
    return out


def _suppression_for(f, supp):
    keys = (f.rule.rule.lower(), f.rule.id.lower())
    for line, need_alone in ((f.line, False), (f.line - 1, True)):
        for ids, reason, valid, alone in supp.get(line, ()):
            if valid and (alone or not need_alone) and (keys[0] in ids or keys[1] in ids):
                return reason
    return None


def _overlaps(ranges, a, b):
    for s, e in ranges:
        if s <= b and e >= a:
            return True
    return False


class FileResult(object):
    def __init__(self):
        self.findings = []     # reported, after every filter
        self.suppressed = []
        self.invalid = []      # (line, text) suppressions without a reason
        self.notes = []
        self.tied = []         # dropped only because another tripwire of the same rule and level hit the line


def _one_line(text, limit=200):
    """text on one line without control characters, for the report."""
    text = " ".join(text.split())
    return text if len(text) <= limit else text[:limit - 3] + "..."


_SECRETISH = re.compile(
    r"(?i)((?:pass(?:word|wd|phrase)?|pwd|secret|token|api[-_]?key|access[-_]?key|private[-_]?key|credential|authorization|bearer)"
    r"[\w.\"'\]-]{0,40}[ \t]*(?::=|=>|[:=,(]|[ \t])[ \t]*[\"'`]?(?:(?:bearer|basic|token)[ \t]+)?)([^\s\"'`$(){}<>,;]{6,})")
_URL_LOGIN = re.compile(r"(://[^\s:/@\"']{0,80}:)[^\s@\"']{1,200}(?=@)")
_TOKENISH = re.compile(r"(?<![\w/+.-])(?=[A-Za-z0-9_+/=-]*\d)(?=[A-Za-z0-9_+/=-]*[A-Za-z])[A-Za-z0-9_+/=-]{24,}")


def _excerpt(line, rule):
    """The matched line for --json, without anything that looks like a secret."""
    if rule.mask or rule.rule == "S11" or "PRIVATE KEY" in line:
        return "[masked]"
    text = line.strip()[:400]
    text = _URL_LOGIN.sub(r"\1[masked]", text)
    text = _SECRETISH.sub(lambda m: m.group() if m.group(2).isalpha() and m.group(2).islower() or "." in m.group(2)
                          else m.group(1) + "[masked]", text)
    return _TOKENISH.sub("[masked]", text)[:160]


def scan_ctx(ctx, rules, changed=None, include_tests=False, strikes=None):
    """Run rules over one file. changed: None for every line, else a list of
    (first, last) changed line ranges. strikes: {tripwire id: failures so far},
    shared by the files of one run; a tripwire that fails or runs away on
    RULE_STRIKES files is switched off for the rest."""
    res = FileResult()
    if strikes is None:
        strikes = {}
    in_test = is_test_path(ctx.rel)
    raw = []
    todo = [(rule, ctx) for rule in rules if rule.any or ctx.lang in rule.langs]
    if ctx.lang in EMBED_LANGS and any(rule.embedded for rule in rules):
        inner = embedded_shell(ctx)
        if inner is not None:
            todo.extend((rule, inner) for rule in rules if rule.embedded)
    outer = ctx
    for rule, ctx in todo:
        if strikes.get(rule.id, 0) >= RULE_STRIKES:
            continue
        why = None
        try:
            hits = _GUARD.run(RULE_SECONDS, _apply, rule, ctx)
        except _Deadline:
            why = "stopped after %g CPU seconds" % RULE_SECONDS
        except Exception as exc:
            why = "%s: %s" % (type(exc).__name__, exc)
        if why is not None:
            strikes[rule.id] = strikes.get(rule.id, 0) + 1
            res.notes.append("tripwire %s (tripwires/%s.py) failed on %s: %s%s" % (
                rule.id, rule.pack, ctx.path, _one_line(why),
                "; it is switched off for the rest of this run" if strikes[rule.id] >= RULE_STRIKES else ""))
            continue
        seen_lines = set()
        for line, end_line, col, msg in hits:
            if line in seen_lines:
                continue
            if changed is not None:
                if line == 0:
                    if not changed:
                        continue
                elif not _overlaps(changed, line, end_line):
                    continue
            seen_lines.add(line)
            f = Finding()
            f.path = ctx.path
            f.rel = ctx.rel
            f.line = line
            f.end_line = end_line
            f.col = col
            f.rule = rule
            f.message = _one_line(msg) if msg else rule.message
            f.in_test = in_test
            f.counted = (not in_test) or rule.in_tests or include_tests
            f.reason = None
            f.excerpt = _excerpt(ctx.lines[line - 1], rule) if line else ""
            raw.append(f)
    ctx = outer

    # one finding per (line, canonical rule): specific pack over "any", fix over check
    groups = {}
    for f in raw:
        groups.setdefault((f.line, f.rule.rule), []).append(f)
    kept = []
    for key in sorted(groups, key=lambda k: (k[0], CANON_ORDER[k[1]])):
        g = groups[key]
        if len(g) > 1 and key[0] > 0:
            g = [f for f in g if not f.rule.any] or g
            g = [f for f in g if f.rule.level == "fix"] or g
            g.sort(key=lambda f: (f.rule.pack_order, f.rule.index))
            res.tied.extend(g[1:])
            g = g[:1]
        kept.extend(g)

    supp = parse_suppressions(ctx)
    for line in sorted(supp):
        for ids, reason, valid, alone in supp[line]:
            if not valid and (changed is None or _overlaps(changed, line, line)):
                res.invalid.append((line, "ignore[%s]" % ",".join(sorted(ids))))
    per_rule = {}
    dropped = {}
    for f in kept:
        reason = _suppression_for(f, supp) if supp else None
        if reason is not None:
            f.reason = reason
            res.suppressed.append(f)
            continue
        n = per_rule.get(f.rule.id, 0) + 1
        per_rule[f.rule.id] = n
        if n > f.rule.max_per_file:
            dropped[f.rule.id] = dropped.get(f.rule.id, 0) + 1
            continue
        res.findings.append(f)
    for rid in sorted(dropped):
        res.notes.append("%s: %d more %s hits not listed (max_per_file reached)"
                         % (ctx.path, dropped[rid], rid))
    return res


# ---------------------------------------------------------------------------
# Finding the files
# ---------------------------------------------------------------------------

class UsageError(Exception):
    """Usage or I/O problem: exit code 2 with a one-line message."""


class Options(object):
    def __init__(self, **kw):
        self.paths = []
        self.changed = False
        self.base = None
        self.all_lines = False
        self.langs = None
        self.strict = False
        self.include_tests = False
        self.show_suppressed = False
        self.max_files = DEFAULT_MAX_FILES
        self.cwd = None
        self.rel_base = None
        self.tracked = None       # self-test: treat every file as held by git
        self.__dict__.update(kw)


class Report(object):
    def __init__(self):
        self.scanned = 0
        self.bytes = 0
        self.lang_counts = {}
        self.other_files = 0      # text files with no language key (only "any" rules ran)
        self.findings = []
        self.suppressed = []
        self.tied = []            # lost a same-line, same-rule, same-level tie
        self.invalid = []         # (path, line, text)
        self.skipped = []         # (path, reason)
        self.notes = []
        self.unsupported = 0
        self.not_scanned_cap = 0
        self.tripwires = 0
        self.pack_errors = []
        self.scope = None
        self.exit_code = 0
        self.named = set()        # files named on the command line: failing to read one is an error


_ROOT_CACHE = {}


def find_repo_root(d):
    """Nearest ancestor of d (or d) that holds a .git entry, or None."""
    seen = []
    root = None
    while True:
        if d in _ROOT_CACHE:
            root = _ROOT_CACHE[d]
            break
        seen.append(d)
        if os.path.lexists(os.path.join(d, ".git")):
            root = d
            break
        parent = os.path.dirname(d)
        if parent == d:
            break
        d = parent
    for s in seen:
        _ROOT_CACHE[s] = root
    return root


# Files that mark the top of a project, for trees without git. Rules that
# narrow themselves with "paths" need ".github/workflows/ci.yml", not "ci.yml".
_PROJECT_MARKS = (
    ".hg", ".svn", ".github", "package.json", "pyproject.toml", "setup.py", "manage.py", "requirements.txt", "go.mod",
    "Cargo.toml", "composer.json", "Gemfile", "pom.xml", "build.gradle", "build.gradle.kts", "settings.gradle",
    "settings.gradle.kts", "pubspec.yaml", "mix.exs", "Package.swift", "CMakeLists.txt",
)
_MARK_CACHE = {}


def find_project_dir(d):
    """Nearest ancestor of d (or d) that holds a project file, or None. The
    home directory and the file-system root never count."""
    home = os.path.expanduser("~")
    seen = []
    top = None
    while True:
        if d in _MARK_CACHE:
            top = _MARK_CACHE[d]
            break
        parent = os.path.dirname(d)
        if parent == d or d == home:
            break
        seen.append(d)
        if any(os.path.lexists(os.path.join(d, n)) for n in _PROJECT_MARKS):
            top = d
            break
        d = parent
    for x in seen:
        _MARK_CACHE[x] = top
    return top


def _rel_base(root, start, cwd):
    """Directory that relative paths (test detection, "paths") start from: the
    git root, else cwd when root is below it (or the project above cwd), else
    the project directory above root, else the directory of root."""
    repo = find_repo_root(start)
    if repo:
        return repo
    project = find_project_dir(start)
    if _under(root, cwd):
        return project if project and _under(cwd, project) else cwd
    return project or start


def _under(path, root):
    return path == root or path.startswith(root.rstrip(os.sep) + os.sep)


_REAL_CACHE = {}


def _real(d):
    r = _REAL_CACHE.get(d)
    if r is None:
        r = _REAL_CACHE[d] = os.path.realpath(d)
    return r


_CONTROL = re.compile(u"[\x00-\x1f\x7f-\x9f\u2028\u2029]")


def _display(abs_path, cwd):
    """Path for the report: relative to cwd when below it, on one line."""
    shown = abs_path
    if _under(abs_path, cwd):
        shown = os.path.relpath(abs_path, cwd)
    else:
        d, name = os.path.split(abs_path)
        a, c = os.path.join(_real(d), name), _real(cwd)
        if _under(a, c):
            shown = os.path.relpath(a, c)
    return _CONTROL.sub(lambda m: "\\x%02x" % ord(m.group()), shown)


def _posix_rel(abs_path, base):
    try:
        rel = os.path.relpath(abs_path, base)
    except ValueError:
        rel = os.path.basename(abs_path)
    return rel.replace(os.sep, "/")


def collect_normal(opts, cwd, rep):
    """Return [(abs_path, rel_base)] for PATHS, walking directories in sorted
    order, never following directory symlinks, skipping vendored directories."""
    out = []
    seen = set()
    for p in (opts.paths or ["."]):
        root = os.path.abspath(os.path.join(cwd, p))
        if not os.path.lexists(root):
            raise UsageError("no such file or directory: %s" % p)
        is_dir = os.path.isdir(root)
        start = root if is_dir else os.path.dirname(root)
        base = opts.rel_base or _rel_base(root, start, cwd)
        # "." is always scanned, whatever its directory is called ("build", "env")
        named = os.path.basename(p.rstrip("/" + os.sep)) not in ("", ".", "..")
        if is_dir and os.path.islink(root):
            rep.skipped.append((_display(root, cwd), "symlink-dir"))
            rep.notes.append("%s is a symlink to a directory and was NOT scanned: pass its real path, %s"
                             % (_display(root, cwd), _display(os.path.realpath(root), cwd)))
            continue
        if is_dir and named and os.path.basename(root) in SKIP_DIRS:
            rep.skipped.append((_display(root, cwd), "vendored-dir"))
            rep.notes.append("%s is a vendored or generated directory and was NOT scanned: pass its files, or run "
                             "from inside it" % _display(root, cwd))
            continue
        if not is_dir:
            rep.named.add(_display(root, cwd))
            if root not in seen:
                seen.add(root)
                out.append((root, base))
            continue

        def on_error(exc, _rep=rep, _cwd=cwd, _root=root):
            shown = _display(getattr(exc, "filename", None) or "?", _cwd)
            _rep.skipped.append((shown, "unreadable-dir"))
            if shown == _display(_root, _cwd):
                _rep.named.add(shown)

        for dirpath, dirnames, filenames in os.walk(root, topdown=True, onerror=on_error, followlinks=False):
            keep = []
            for d in sorted(dirnames):
                full = os.path.join(dirpath, d)
                if d in SKIP_DIRS:
                    rep.skipped.append((_display(full, cwd), "vendored-dir"))
                elif d == ".worktrees" or (d == "worktrees" and os.path.basename(dirpath) == ".claude"):
                    # other checkouts of the same repository: their findings are copies
                    rep.skipped.append((_display(full, cwd), "worktree-dir"))
                    rep.notes.append("%s holds other git worktrees and was NOT scanned: pass one by path to scan it"
                                     % _display(full, cwd))
                elif os.path.islink(full):
                    rep.skipped.append((_display(full, cwd), "symlink-dir"))
                else:
                    keep.append(d)
            dirnames[:] = keep
            for f in sorted(filenames):
                full = os.path.join(dirpath, f)
                if full not in seen:
                    seen.add(full)
                    out.append((full, base))
    return out


# -- git: --changed ---------------------------------------------------------

def _git(repo, args, stdin=None, timeout=60):
    env = dict(os.environ)
    # set inside git hooks; they would point -C at the wrong repository
    for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_PREFIX", "GIT_INDEX_FILE", "GIT_LITERAL_PATHSPECS"):
        env.pop(name, None)
    env.update({"GIT_OPTIONAL_LOCKS": "0", "LC_ALL": "C", "GIT_TERMINAL_PROMPT": "0"})
    cmd = ["git", "-c", "core.quotepath=off", "-c", "core.fsmonitor=false",
           "-c", "diff.relative=false", "-C", repo] + list(args)
    try:
        p = subprocess.run(cmd, input=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           env=env, timeout=timeout)
    except (OSError, subprocess.SubprocessError) as exc:
        raise UsageError("git failed: %s" % exc)
    # surrogateescape: a file name that is not UTF-8 must still open
    return p.returncode, p.stdout.decode("utf-8", "surrogateescape"), p.stderr.decode("utf-8", "replace")


_HUNK = re.compile(r"^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_OCTAL = re.compile(r"\\([0-7]{3})|\\(.)")
_C_ESC = {"n": "\n", "t": "\t", "\\": "\\", '"': '"', "r": "\r", "a": "\a", "b": "\b", "f": "\f", "v": "\v"}


def _unquote_git_path(p):
    if len(p) >= 2 and p.startswith('"') and p.endswith('"'):
        raw = bytearray()
        body = p[1:-1]
        pos = 0
        for m in _OCTAL.finditer(body):
            raw.extend(body[pos:m.start()].encode("utf-8", "surrogateescape"))
            if m.group(1):
                raw.append(int(m.group(1), 8))
            else:
                raw.extend(_C_ESC.get(m.group(2), m.group(2)).encode("utf-8", "surrogateescape"))
            pos = m.end()
        raw.extend(body[pos:].encode("utf-8", "surrogateescape"))
        return raw.decode("utf-8", "surrogateescape")
    return p


def parse_unified_diff(text):
    """Map each new-side path of a unified diff to its added / changed line
    ranges: {path: [(first, last), ...]}. Made for "git diff -U0"; context
    lines are not counted as changed. A file git calls binary (an attribute
    such as "*.py -diff") counts as changed on every line."""
    out = {}
    cur = None
    old_left = new_left = 0
    new_line = 0
    for line in text.split("\n"):
        if old_left > 0 or new_left > 0:
            c = line[:1]
            if c == "-":
                old_left -= 1
                continue
            if c == "+":
                new_left -= 1
                if cur is not None:
                    if cur and cur[-1][1] == new_line - 1:
                        cur[-1] = (cur[-1][0], new_line)
                    else:
                        cur.append((new_line, new_line))
                new_line += 1
                continue
            if c == " " or not line:      # "": diff.suppressBlankEmpty
                old_left -= 1
                new_left -= 1
                new_line += 1
                continue
            if c == "\\":
                continue
            old_left = new_left = 0
        if line.startswith("+++ "):
            p = line[4:]
            if p.endswith("\t"):
                p = p[:-1]
            p = _unquote_git_path(p)
            if p == "/dev/null":
                cur = None
            else:
                if p.startswith("b/"):
                    p = p[2:]
                cur = out.setdefault(p, [])
        elif line.startswith("diff --git "):
            cur = None
        elif line.startswith("@@"):
            m = _HUNK.match(line)
            if m is None:
                continue
            old_left = int(m.group(1)) if m.group(1) is not None else 1
            new_line = int(m.group(2))
            new_left = int(m.group(3)) if m.group(3) is not None else 1
        elif line.startswith("Binary files ") and line.endswith(" differ"):
            p = _unquote_git_path(line[len("Binary files "):-len(" differ")].split(" and ")[-1])
            if p.startswith("b/"):
                out[p[2:]] = [(1, MAX_FILE_BYTES + 1)]
    return out


def collect_changed(opts, cwd, rep):
    """Return ([(abs_path, rel_base)], {abs_path: None | [(first, last)]})."""
    if shutil.which("git") is None:
        raise UsageError("git is not installed: pass files or directories instead")
    repos = {}
    for p in (opts.paths or ["."]):
        target = os.path.abspath(os.path.join(cwd, p))
        if not os.path.lexists(target):
            raise UsageError("no such file or directory: %s" % p)
        d = target if os.path.isdir(target) else os.path.dirname(target)
        rc, out, err = _git(d, ["rev-parse", "--show-toplevel"])
        top = out[:-1] if out.endswith("\n") else out
        if rc != 0 or not top:
            if "dubious ownership" in err:
                raise UsageError("git refuses this repository (dubious ownership): pass files or directories instead")
            raise UsageError("not a git repository: pass files or directories instead")
        root = os.path.realpath(top)
        repos.setdefault(root, []).append(os.path.realpath(target))
    cands = []
    changed = {}
    scopes = []
    elsewhere = 0
    for root in sorted(repos):
        if opts.base:
            if opts.base.startswith("-"):
                raise UsageError("--base needs a branch, tag or commit, not %s" % opts.base)
            rc, out, err = _git(root, ["merge-base", opts.base, "HEAD"])
            if rc != 0 or not out.strip():
                first = (err.strip().split("\n") or [""])[0]
                raise UsageError("cannot find the merge base of %s and HEAD%s"
                                 % (opts.base, ": " + first if first else ""))
            base = out.strip()
            scopes.append("merge-base of %s and HEAD" % opts.base)
        else:
            rc, out, _err = _git(root, ["rev-parse", "-q", "--verify", "HEAD^{commit}"])
            if rc == 0 and out.strip():
                base = out.strip()
            else:   # no commit yet: compare against the empty tree
                rc, out, _err = _git(root, ["hash-object", "-t", "tree", "--stdin"], stdin=b"")
                base = out.strip()
            scopes.append("HEAD")
        common = ["--no-ext-diff", "--ignore-submodules", "-M"]
        rc, out, err = _git(root, ["diff", "--name-status", "-z"] + common + [base, "--"])
        if rc != 0:
            raise UsageError("git diff failed: %s" % (err.strip().split("\n") or [""])[0])
        status = {}
        parts = out.split("\0")
        i = 0
        while i < len(parts) and parts[i]:
            code = parts[i][:1]
            if code in ("R", "C"):
                if i + 2 < len(parts):
                    status[parts[i + 2]] = code
                i += 3
            else:
                if i + 1 < len(parts):
                    status[parts[i + 1]] = code
                i += 2
        rc, out, err = _git(root, ["ls-files", "--others", "--exclude-standard", "-z"])
        if rc != 0:
            raise UsageError("git ls-files failed: %s" % (err.strip().split("\n") or [""])[0])
        for name in out.split("\0"):
            if name:
                status[name] = "?"
        ranges = {}
        if not opts.all_lines and any(c in ("M", "R", "C", "T") for c in status.values()):
            rc, out, err = _git(root, ["diff", "-U0", "--inter-hunk-context=0", "--no-color", "--no-textconv",
                                       "--src-prefix=a/", "--dst-prefix=b/"] + common + [base, "--"])
            if rc != 0:
                raise UsageError("git diff failed: %s" % (err.strip().split("\n") or [""])[0])
            ranges = parse_unified_diff(out)
        for name in sorted(status):
            code = status[name]
            if code == "D":
                continue
            full = os.path.join(root, name.replace("/", os.sep))
            if not any(_under(full, t) for t in repos[root]):
                elsewhere += 0 if opts.paths else 1
                continue
            if not os.path.isfile(full):
                if name.endswith("/"):
                    rep.skipped.append((_display(full.rstrip(os.sep), cwd), "nested-repo-dir"))
                    rep.notes.append("%s is a git repository of its own and was NOT scanned: run --changed inside it"
                                     % _display(full.rstrip(os.sep), cwd))
                elif os.path.lexists(full):
                    rep.skipped.append((_display(full, cwd), "unreadable"))
                continue
            if any(seg in SKIP_DIRS for seg in name.split("/")[:-1]):
                rep.skipped.append((_display(full, cwd), "vendored-dir"))
                continue
            cands.append((full, opts.rel_base or root))
            if opts.all_lines or code in ("A", "?", "U"):   # U: a merge conflict
                changed[full] = None
            else:
                changed[full] = ranges.get(name, [])
    what = "every line of the files changed" if opts.all_lines else "lines changed"
    rep.scope = "%s against %s (%d changed file%s)" % (
        what, ", ".join(sorted(set(scopes))), len(cands), "" if len(cands) == 1 else "s")
    if elsewhere:
        rep.notes.append("NOT scanned: %s outside the current directory. Run from the root of the repository."
                         % _plural(elsewhere, "changed file"))
    return cands, changed


# ---------------------------------------------------------------------------
# The scan
# ---------------------------------------------------------------------------

def read_head(path):
    try:
        if not stat.S_ISREG(os.stat(path).st_mode):
            return None
        with open(path, "rb") as fh:
            data = fh.read(200)
    except OSError:
        return None
    if b"\0" in data:
        return None
    return data.decode("utf-8", "replace")


def read_text(path, notes=None):
    """Return (text, None) or (None, skip_reason). Text is decoded as UTF-8 with
    replacement, newlines normalised, over-long lines cut to MAX_LINE_CHARS."""
    try:
        st = os.stat(path)
        if not stat.S_ISREG(st.st_mode):
            return None, "not-a-regular-file"
        if st.st_size > MAX_FILE_BYTES:
            return None, "too-large"
        with open(path, "rb") as fh:
            data = fh.read(MAX_FILE_BYTES + 1)
    except OSError:
        return None, "unreadable"
    if len(data) > MAX_FILE_BYTES:
        return None, "too-large"
    if b"\0" in data:
        return None, "binary"
    text = data.decode("utf-8", "replace")
    if text.startswith("\ufeff"):
        text = text[1:]
    if "\r" in text:
        text = text.replace("\r\n", "\n")
        # a stray CR is not a line break for git or an editor; alone it is (classic Mac files)
        text = text.replace("\r", " " if "\n" in text else "\n")
    reason = skip_reason_for_text(text)
    if reason:
        return None, reason
    if len(text) > MAX_LINE_CHARS:
        lines = text.split("\n")
        if max(len(ln) for ln in lines) > MAX_LINE_CHARS:
            if notes is not None:
                notes.append("%s: %d lines truncated to %d characters before matching"
                             % (path, sum(len(ln) > MAX_LINE_CHARS for ln in lines), MAX_LINE_CHARS))
            text = "\n".join(ln[:MAX_LINE_CHARS] for ln in lines)
    return text, None


_IO_REASONS = ("unreadable", "unreadable-dir", "not-a-regular-file")


def run_scan(opts, rules, pack_errors=()):
    """Scan according to opts with the given rules. Returns a Report."""
    with _GUARD:
        return _run_scan(opts, rules, pack_errors)


class _Job(object):
    """One file that passed every filter, ready to be scanned."""
    __slots__ = ("disp", "rel", "lang", "text", "ranges", "tracked")


def _scan_job(job, by_lang, include_tests, strikes):
    """(findings, suppressed, tied, invalid, notes) of one file."""
    ctx = FileCtx(job.disp, job.rel, job.lang, job.text, job.tracked)
    notes = ["%s: %s" % (job.disp, note) for note in ctx.notes]
    res = scan_ctx(ctx, by_lang[job.lang], job.ranges, include_tests, strikes)
    return res.findings, res.suppressed, res.tied, [(job.disp, ln, what) for ln, what in res.invalid], notes + res.notes


def _pack_findings(items, index):
    return [(index[f.rule.id],) + tuple(getattr(f, k) for k in _PLAIN_FIELDS) for f in items]


def _unpack_findings(rows, rules):
    out = []
    for row in rows:
        f = Finding()
        f.rule = rules[row[0]]
        for k, v in zip(_PLAIN_FIELDS, row[1:]):
            setattr(f, k, v)
        out.append(f)
    return out


_PLAIN_FIELDS = tuple(k for k in Finding.__slots__ if k != "rule")


def _scan_parallel(jobs, by_lang, rules, include_tests, workers):
    """{job index: result}, computed by forked children: child k takes every
    workers-th job. A child that dies leaves its jobs out; the caller scans them."""
    index = dict((r.id, i) for i, r in enumerate(rules))
    children = []
    for k in range(workers):
        try:
            rfd, wfd = os.pipe()
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)   # a system library's own thread; the child runs only Python
                pid = os.fork()
        except OSError:
            break
        if pid == 0:
            code = 1
            try:
                os.close(rfd)
                for other, _pid in children:
                    os.close(other)
                _GUARD.restart()
                strikes = {}
                rows = []
                for i in range(k, len(jobs), workers):
                    found, supp, tied, invalid, notes = _scan_job(jobs[i], by_lang, include_tests, strikes)
                    rows.append((i, _pack_findings(found, index), _pack_findings(supp, index),
                                 _pack_findings(tied, index), invalid, notes))
                with os.fdopen(wfd, "wb") as fh:
                    fh.write(pickle.dumps(rows, 2))
                code = 0
            finally:
                os._exit(code)
        os.close(wfd)
        children.append((rfd, pid))
    out = {}
    for rfd, pid in children:
        with os.fdopen(rfd, "rb") as fh:
            data = fh.read()
        while True:
            try:
                _pid, status = os.waitpid(pid, 0)
                break
            except InterruptedError:
                continue
        if status != 0:
            continue
        for i, found, supp, tied, invalid, notes in pickle.loads(data):
            out[i] = (_unpack_findings(found, rules), _unpack_findings(supp, rules), _unpack_findings(tied, rules),
                      invalid, notes)
    return out


def _workers(jobs):
    """How many processes to use: one for a small run, or where fork is missing."""
    if len(jobs) < PARALLEL_FILES or not hasattr(os, "fork") or threading.active_count() > 1:
        return 1
    return max(1, min(8, os.cpu_count() or 1, len(jobs) // (PARALLEL_FILES // 4)))


def _tracked_names(repo):
    """Relative paths that git holds, or that "git add" would take."""
    names = _TRACKED_CACHE.get(repo)
    if names is None:
        names = frozenset()
        if shutil.which("git") is not None:
            try:
                rc, out, _err = _git(repo, ["ls-files", "--cached", "--others", "--exclude-standard", "-z"], timeout=20)
                names = frozenset(out.split("\0")) if rc == 0 else names
            except UsageError:
                pass
        _TRACKED_CACHE[repo] = names
    return names


_TRACKED_CACHE = {}


def _tracked(abs_path):
    """True / False: would this file end up in the git repository? None: no git."""
    repo = find_repo_root(os.path.dirname(abs_path))
    names = _tracked_names(repo) if repo else None
    return _posix_rel(abs_path, repo) in names if names else None


def _run_scan(opts, rules, pack_errors):
    cwd = opts.cwd or os.getcwd()
    rep = Report()
    rep.pack_errors = list(pack_errors)
    any_rules = any(r.any for r in rules)
    if opts.changed:
        cands, changed = collect_changed(opts, cwd, rep)
    else:
        cands = collect_normal(opts, cwd, rep)
        changed = None
    by_lang = {}
    jobs = []
    for abs_path, base in cands:
        name = os.path.basename(abs_path)
        disp = _display(abs_path, cwd)
        rel = _posix_rel(abs_path, base)
        keystore = os.path.splitext(name)[1].lower() in KEYSTORE_EXT
        reason = None if keystore else skip_reason_for_name(name)
        if reason is None and disp not in rep.named:
            reason = skip_reason_for_path(rel)
        if reason:
            rep.skipped.append((disp, reason))
            continue
        full = rep.scanned >= opts.max_files or rep.bytes >= MAX_TOTAL_BYTES
        head = read_head(abs_path) if needs_head(name) and not full else None
        lang = detect_lang(name, head)
        if lang is None and not any_rules:
            rep.unsupported += 1
            continue
        if opts.langs is not None and "any" not in opts.langs and lang not in opts.langs:
            rep.unsupported += 1
            continue
        if full:
            rep.not_scanned_cap += 1
            rep.skipped.append((disp, "file-cap" if rep.scanned >= opts.max_files else "byte-cap"))
            continue
        try:
            size = os.stat(abs_path).st_size
        except OSError:
            rep.skipped.append((disp, "unreadable"))
            continue
        if keystore:
            size = 0                      # its name is looked at, never its content
        elif size <= MAX_FILE_BYTES and rep.bytes + size > MAX_TOTAL_BYTES:
            rep.not_scanned_cap += 1
            rep.skipped.append((disp, "byte-cap"))
            continue
        read_notes = []
        text, reason = ("", None) if keystore else read_text(abs_path, read_notes)
        rep.notes.extend(note.replace(abs_path, disp, 1) for note in read_notes)
        if text is None:
            rep.skipped.append((disp, reason))
            continue
        rep.scanned += 1
        rep.bytes += size  # raw bytes, before decoding and line truncation
        if lang is None:
            rep.other_files += 1
        else:
            rep.lang_counts[lang] = rep.lang_counts.get(lang, 0) + 1
        if lang not in by_lang:
            by_lang[lang] = [r for r in rules if r.any or lang in r.langs or (r.embedded and lang in EMBED_LANGS)]
        job = _Job()
        job.disp, job.rel, job.lang, job.text = disp, rel, lang, text
        job.ranges = changed.get(abs_path) if changed is not None else None
        job.tracked = opts.tracked
        if opts.tracked is None and (keystore or lang == "env"):
            job.tracked = _tracked(abs_path)
        jobs.append(job)

    workers = _workers(jobs)
    done = _scan_parallel(jobs, by_lang, rules, opts.include_tests, workers) if workers > 1 else {}
    strikes = {}
    for i, job in enumerate(jobs):
        res = done.pop(i, None) or _scan_job(job, by_lang, opts.include_tests, strikes)
        rep.findings.extend(res[0])
        rep.suppressed.extend(res[1])
        rep.tied.extend(res[2])
        rep.invalid.extend(res[3])
        rep.notes.extend(res[4])
    applied = set()
    for lang, rs in by_lang.items():
        applied.update(r.id for r in rs if r.any or lang in r.langs or lang == "dockerfile")
    rep.tripwires = len(applied)
    if rep.not_scanned_cap:
        if rep.scanned >= opts.max_files:
            why = "file cap reached (--max-files %d)" % opts.max_files
        else:
            why = "byte cap reached (%d MB of text)" % (MAX_TOTAL_BYTES // (1024 * 1024))
        rep.notes.append("%s: %d more files were NOT scanned. Pass fewer PATHS (or raise --max-files for the file cap)."
                         % (why, rep.not_scanned_cap))

    def order(f):
        return (f.path, f.line, CANON_ORDER[f.rule.rule], f.rule.id)

    rep.findings.sort(key=order)
    rep.suppressed.sort(key=order)
    rep.invalid.sort()
    rep.skipped.sort()
    counted = [f for f in rep.findings if f.counted]
    n_fix = sum(1 for f in counted if f.rule.level == "fix")
    rep.exit_code = 1 if (n_fix or (opts.strict and counted)) else 0
    # An unreadable file met on the way is listed, not fatal. One that was asked for is an I/O error.
    if any(reason in _IO_REASONS and path in rep.named for path, reason in rep.skipped):
        rep.exit_code = 2
    return rep


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

LAST_LINE = ("Tripwires catch known-bad shapes only. A clean run is not proof: authorization, "
             "races and limits are checked by the gate in SKILL.md step 5.")


def _langs_in_order(rep):
    return [k for k, _v in sorted(rep.lang_counts.items(), key=lambda kv: (-kv[1], kv[0]))]


def _plural(n, word):
    return "%d %s%s" % (n, word, "" if n == 1 else "s")


def _where(f):
    return "%s:%d" % (f.path, f.line) if f.line else f.path


def _by_rule(findings):
    counts = {}
    for f in findings:
        counts[f.rule.rule] = counts.get(f.rule.rule, 0) + 1
    return [(c, counts[c]) for c in CANON if c in counts]


def _skip_counts(rep):
    files = [r for _p, r in rep.skipped if not r.endswith("-dir")]
    counts = {}
    for r in files:
        counts[r] = counts.get(r, 0) + 1
    return len(files), sorted(counts.items())


def format_text(rep, opts):
    out = []
    head = "code-mastery self-check: %s scanned, %s applied" % (
        _plural(rep.scanned, "file"), _plural(rep.tripwires, "tripwire"))
    langs = _langs_in_order(rep)
    if langs:
        head += " (%s)" % ", ".join(langs)
    out.append(head)
    if rep.scope:
        out.append("Scope: %s" % rep.scope)
    out.append("")
    if rep.pack_errors:
        out.append("PACK ERRORS (%d): these tripwires were not loaded" % len(rep.pack_errors))
        for e in rep.pack_errors:
            out.append("  " + e)
    counted = [f for f in rep.findings if f.counted]
    fixes = [f for f in counted if f.rule.level == "fix"]
    checks = [f for f in counted if f.rule.level == "check"]
    tests = [f for f in rep.findings if not f.counted]

    def block(items):
        for f in items:
            out.append("  %s  [%s] %s: %s" % (_where(f), f.rule.rule, f.rule.id, f.message))
            out.append("      fix: %s" % f.rule.fix)
            out.append("      see: %s" % f.rule.ref)

    if not rep.lang_counts:
        if opts.changed and rep.scanned == 0 and not rep.unsupported and not rep.skipped:
            out.append("No changed file to scan: the working tree matches the base.")
        else:
            out.append("No file of a supported language was scanned.")
    if not fixes and not checks and rep.scanned:
        out.append("No tripwire fired.")
    if fixes:
        out.append("FIX (%d): near-certain defects. Fix each one." % len(fixes))
        block(fixes)
    if checks:
        out.append("CHECK (%d): suspicious shapes. Confirm each one: fix it, or say in your report why it is safe."
                   % len(checks))
        block(checks)
    if tests:
        out.append("IN TESTS (%d): not counted" % len(tests))
        for f in tests:
            out.append("  %s  [%s] %s: %s" % (_where(f), f.rule.rule, f.rule.id, f.message))
    if opts.show_suppressed and rep.suppressed:
        out.append("SUPPRESSED (%d): not counted" % len(rep.suppressed))
        for f in rep.suppressed:
            out.append("  %s  [%s] %s: %s" % (_where(f), f.rule.rule, f.rule.id, f.message))
            out.append("      reason: %s" % f.reason)
    if rep.invalid:
        out.append("INVALID SUPPRESSIONS (%d): no reason given, so nothing is suppressed. "
                   "Write the reason after the bracket." % len(rep.invalid))
        for path, line, what in rep.invalid:
            out.append("  %s:%d  code-mastery: %s" % (path, line, what))
    io_skips = [(p, r) for p, r in rep.skipped if r in _IO_REASONS]
    for path, reason in io_skips:
        out.append("I/O error: %s (%s)" % (path, reason))
    for note in rep.notes:
        out.append("Note: " + note)
    by_rule = _by_rule(counted)
    summary = "Summary: FIX %d, CHECK %d" % (len(fixes), len(checks))
    if by_rule:
        summary += " (%s)" % ", ".join("%s x%d" % kv for kv in by_rule)
    n_skip, reasons = _skip_counts(rep)
    summary += ". Suppressed %d. Skipped %s" % (len(rep.suppressed), _plural(n_skip, "file"))
    if reasons:
        summary += " (%s)" % ", ".join("%s %d" % kv for kv in reasons)
    out.append(summary + ".")
    out.append(LAST_LINE)
    return "\n".join(out) + "\n"


def format_json(rep, opts):
    counted = [f for f in rep.findings if f.counted]
    n_skip, reasons = _skip_counts(rep)
    obj = {
        "version": VERSION,
        "scanned": rep.scanned,
        "tripwires": rep.tripwires,
        "languages": _langs_in_order(rep),
        "findings": [f.as_dict() for f in rep.findings],
        "suppressed": [f.as_dict() for f in rep.suppressed],
        "skipped": [{"path": p, "reason": r} for p, r in rep.skipped[:JSON_SKIPPED]],
        "summary": {
            "fix": sum(1 for f in counted if f.rule.level == "fix"),
            "check": sum(1 for f in counted if f.rule.level == "check"),
            "in_tests": sum(1 for f in rep.findings if not f.counted),
            "by_rule": dict(_by_rule(counted)),
            "suppressed": len(rep.suppressed),
            "skipped_files": n_skip,
            "skipped_by_reason": dict(reasons),
            "skipped_not_listed": max(0, len(rep.skipped) - JSON_SKIPPED),
            "not_scanned_cap": rep.not_scanned_cap,
            "unsupported_files": rep.unsupported,
            "scope": rep.scope,
            "exit_code": rep.exit_code,
        },
        "invalid_suppressions": [{"path": p, "line": ln, "text": w} for p, ln, w in rep.invalid],
        "notes": list(rep.notes),
        "pack_errors": list(rep.pack_errors),
    }
    return json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def format_rule_list(rules):
    def key(r):
        return (sorted(r.langs)[0], CANON_ORDER[r.rule], r.id)
    rows = sorted(rules, key=key)
    w = max([len(r.id) for r in rows] or [2])
    out = []
    for r in rows:
        out.append("%-*s  %-3s  %-5s  %s  %s" % (w, r.id, r.rule, r.level, ",".join(sorted(r.langs)), r.message))
    out.append("%s in %s" % (_plural(len(rows), "tripwire"), _plural(len(set(r.pack for r in rows)), "pack")))
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------------------
# Self-test
# ---------------------------------------------------------------------------

class _Tally(object):
    def __init__(self, out):
        self.out = out
        self.passed = 0
        self.failed = 0

    def ok(self, cond, name, detail=""):
        if cond:
            self.passed += 1
        else:
            self.failed += 1
            self.out.write("FAIL %s%s\n" % (name, ": " + detail if detail else ""))
        return bool(cond)

    def note(self, text):
        self.out.write(text + "\n")


_HOSTILE_CHARS = 4000        # one hostile line (longer lines are cut before matching)
_HOSTILE_FILE = 60000        # one hostile file
_FILE_BUDGET = 1.0           # CPU seconds for one tripwire on one hostile file
_LADDER = (12, 16, 20, 24, 28, 32, 64, 256, 1000)   # first rungs where no guard can stop a runaway
_ADVERSARIAL = (
    ("a run of one character", "a"),
    ("a run of spaces", " "),
    ("a run of opening parentheses", "("),
    ("a run of double quotes", '"'),
    ("a run of single quotes", "'"),
    ("a run of 'a,' pairs", "a,"),
    ("a run of 'a ' words", "a "),
    ("a run of '{' and '='", "{="),
    ("a run of backslashes", "\\"),
    ("a run of digits", "0"),
    ("a run of 'a.' pairs", "a."),
    ("a run of '-'", "-"),
)
_PADS = (("letters", "a"), ("spaces", " "), ("words", "a "), ("quotes", '"'), ("pairs", "a,"), ("parentheses", "("))


def _near_misses(rx, samples):
    """Hostile units for one regex, built from what it matches in the bad
    samples: a repeated almost-match, and prefixes of it followed by padding.
    A unit is (label, prefix, repeated text)."""
    for sample in samples:
        m = rx.search(sample)
        if m is None or len(m.group(0)) < 3:
            continue
        text = m.group(0).replace("\n", " ")
        units = [("a line that almost matches, repeated", "", text[:-1])]
        for part in (len(text) // 2, len(text) - 1):
            for name, pad in _PADS:
                units.append(("an almost-match followed by %s" % name, text[:part], pad))
        return units
    return []


def _stretch(prefix, unit, n):
    return (prefix + unit * (n // len(unit) + 1))[:n]


def _cpu(fn, limit):
    """CPU seconds of fn(), or None when it was stopped at the limit. A slow
    first run is repeated: on a busy machine the best of three counts."""
    best = None
    for _i in range(3):
        t0 = time.process_time()
        try:
            _GUARD.run(1.0 + limit, fn)
        except _Deadline:
            return best
        dt = time.process_time() - t0
        best = dt if best is None else min(best, dt)
        if best <= limit:
            break
    return best


def _time_regex(rx, units, limit=REGEX_BUDGET):
    """Return "" when rx stays inside the budget on every input, else a reason."""
    def run(text):
        for _m in rx.finditer(text):
            pass

    sizes = (_HOSTILE_CHARS,) if _GUARD.enabled else _LADDER + (_HOSTILE_CHARS,)
    for label, prefix, unit in units:
        for n in sizes:
            text = _stretch(prefix, unit, n) + "\x01"   # an end that no regex can match
            dt = _cpu(lambda: run(text), limit)
            if dt is None:
                return "no answer within %.2f s on %d characters of %s" % (1.0 + limit, n, label)
            if dt > limit:
                return "%.2f s on %d characters of %s (limit %.2f s)" % (dt, n, label, limit)
    return ""


def _time_rule(rule, shared):
    """Run the whole matcher (call extraction, check function) on hostile files.
    shared: {(language, text): FileCtx}, so that a pack lexes the common ones once."""
    lang = sorted(lg for lg in rule.langs if lg != "any")
    lang = lang[0] if lang else None
    flat = " ".join(rule.bad[0].split())
    sample = _sample_text(rule.bad[0])
    units = [(label, "", unit) for label, unit in _ADVERSARIAL]
    common = len(units) * 2
    units.append(("a bad sample repeated on one line", "", flat + " "))
    units.append(("a bad sample cut short", "", flat[:max(1, len(flat) - 2)] + " "))
    files = []
    for label, prefix, unit in units:
        line = _stretch(prefix, unit, _HOSTILE_CHARS)
        files.append((label, line + "\n", MATCHER_BUDGET))
        files.append((label + ", on many lines", (line[:200] + "\n") * 20, MATCHER_BUDGET))
    files.append(("a large file that repeats a bad sample", sample * (_HOSTILE_FILE // len(sample) + 1), _FILE_BUDGET))
    files.append(("a long blank stretch (a blanked comment block)", (" " * 79 + "\n") * (_HOSTILE_FILE // 80), _FILE_BUDGET))
    files.append(("a large file of ordinary lines", "value = name(first, second)  \n" * (_HOSTILE_FILE // 30), _FILE_BUDGET))
    for i, (label, text, limit) in enumerate(files):
        ctx = shared.get((lang, text))
        if ctx is None:
            ctx = FileCtx("timing", "timing", lang, text)
            if i < common or i >= len(files) - 2:
                shared[(lang, text)] = ctx
        try:
            dt = _cpu(lambda: rule_hits(rule, ctx), limit)
        except Exception as exc:
            return "raised %s: %s on %s" % (type(exc).__name__, _one_line(str(exc)), label)
        if dt is None:
            return "no answer within %.2f s on %d characters: %s" % (1.0 + limit, len(text), label)
        if dt > limit:
            return "%.2f s on %d characters: %s (limit %.2f s)" % (dt, len(text), label, limit)
    return ""


def _module_regexes(path):
    """(name, compiled regex) of a pack's module level: what its check functions use."""
    try:
        ns = runpy.run_path(path, run_name="code_mastery_tripwires_selftest")
    except Exception:
        return []
    out = []
    for name in sorted(k for k in ns if not k.startswith("__")):
        v = ns[name]
        group = v.values() if isinstance(v, dict) else v if isinstance(v, (list, tuple)) else [v]
        for item in group:
            for rx in item if isinstance(item, tuple) else (item,):
                if hasattr(rx, "finditer") and isinstance(getattr(rx, "pattern", None), str):
                    out.append((name, rx))
    return out


def _sample_text(src):
    import textwrap
    text = textwrap.dedent(src).lstrip("\n")
    return text if text.endswith("\n") else text + "\n"


def _explain_miss(rule, rules, path, rel_dir):
    """Why a bad sample produced no finding (for the error message)."""
    text, reason = read_text(path)
    if text is None:
        return "the sample file was skipped (%s)" % reason
    name = os.path.basename(path)
    lang = detect_lang(name, text[:200] if needs_head(name) else None)
    ctx = FileCtx(path, _posix_rel(path, rel_dir), lang, text)
    if not rule.any and lang not in rule.langs:
        return "the sample file %r is language %s, not in langs" % (rule.sample_name, lang)
    if rule.paths_rx is not None and not rule.paths_rx.search(ctx.rel):
        return "'paths' does not match %r" % ctx.rel
    if rule.requires_rx is not None and not rule.requires_rx.search(ctx.code):
        return "'requires' does not match the sample"
    if rule.excludes_rx is not None and rule.excludes_rx.search(ctx.code):
        return "'excludes' matches the sample"
    try:
        hits = _GUARD.run(RULE_SECONDS, rule_hits, rule, ctx)
    except _Deadline:
        return "the matcher ran for more than %g CPU seconds" % RULE_SECONDS
    except Exception as exc:
        return "the matcher raised %s: %s" % (type(exc).__name__, _one_line(str(exc)))
    if not hits:
        saved = (rule.unless_rx, rule.near_rx)
        rule.unless_rx = rule.near_rx = None
        try:
            loose = _GUARD.run(RULE_SECONDS, rule_hits, rule, ctx)
        except (_Deadline, Exception):
            loose = []
        rule.unless_rx, rule.near_rx = saved
        if loose:
            return "the matcher hit line %d, but 'unless' or 'unless_near' dropped it" % loose[0][0]
        return "the %s matcher did not match in the %r view" % (rule.kind, rule.view)
    res = scan_ctx(ctx, rules, None, True)
    line = hits[0][0]
    for f in res.findings:
        if f.line == line and f.rule.rule == rule.rule and f.rule.id != rule.id:
            return ("it matched line %d, but %s (same line, same rule %s) won: fix beats check, a "
                    "language pack beats 'any'. Use a sample only this tripwire matches" % (line, f.rule.id, rule.rule))
    if any(f.rule.id == rule.id for f in res.suppressed):
        return "it matched line %d, but a code-mastery: ignore comment in the sample suppressed it" % line
    return "it matched line %d, but the finding was filtered out" % line


def _pack_tests(t, pack_dir, name, tmp):
    shown = "tripwires/%s.py" % name
    rules, errors, _names = load_packs(pack_dir, set([name]))
    if not os.path.isfile(os.path.join(pack_dir, name + ".py")):
        t.ok(False, shown, "no such pack file")
        return
    for e in errors:
        t.ok(False, e)
    if not errors:
        t.ok(True, shown + " loads")
    t.ok(bool(rules) or bool(errors), shown, "defines no valid rule")
    base_units = [(label, "", unit) for label, unit in _ADVERSARIAL]
    timed = {}
    shared = {}

    def regex_time(rx, samples, limit=REGEX_BUDGET):
        """The same regex under several rules (a shared "requires") is timed once."""
        key = (rx.pattern, rx.flags)
        if key not in timed:
            try:
                units = _GUARD.run(1.0, _near_misses, rx, samples)
                timed[key] = _time_regex(rx, base_units + units, limit)
            except _Deadline:
                timed[key] = "no answer within 1 s on the bad samples"
        return timed[key]

    stuck = set()    # ids of rules that ran away: they must not slow down the samples of the others
    for rule in rules:
        label = "%s: rule %s" % (shown, rule.id)
        t.ok(True, label + ": schema")
        runaway = False    # one timeout is proof enough: do not wait for it again on every sample
        for kind, samples in (("bad", rule.bad), ("good", rule.good)):
            for i, src in enumerate(samples):
                if runaway:
                    break
                d = os.path.join(tmp, "packs", name, rule.id, "%s%d" % (kind, i + 1))
                path = os.path.join(d, rule.names[kind][i].replace("/", os.sep))
                os.makedirs(os.path.dirname(path))
                with io.open(path, "w", encoding="utf-8", newline="\n") as fh:
                    fh.write(_sample_text(src))
                opts = Options(paths=[path], cwd=d, rel_base=d, include_tests=True, max_files=5, tracked=True)
                try:
                    rep = run_scan(opts, [r for r in rules if r is rule or r.id not in stuck])
                except Exception as exc:
                    t.ok(False, "%s: %s sample %d" % (label, kind, i + 1),
                         "the scan raised %s: %s" % (type(exc).__name__, exc))
                    continue
                stuck.update(r.id for r in rules
                             if any("tripwire %s " % r.id in n and "stopped after" in n for n in rep.notes))
                got = [f for f in rep.findings + rep.tied if f.rule.id == rule.id]
                crashed = [n for n in rep.notes if ("tripwire %s " % rule.id) in n]
                if crashed:
                    t.ok(False, "%s: %s sample %d" % (label, kind, i + 1), crashed[0])
                    runaway = rule.id in stuck
                elif kind == "bad":
                    t.ok(bool(got), "%s: bad sample %d" % (label, i + 1),
                         "expected a %s finding, got none: %s" % (rule.id, _explain_miss(rule, rules, path, d))
                         if not got else "")
                else:
                    t.ok(not got, "%s: good sample %d" % (label, i + 1),
                         "expected no %s finding, got one at line %d: %s"
                         % (rule.id, got[0].line, got[0].excerpt) if got else "")
        if runaway:
            continue
        for field, rx in rule.regexes:
            why = regex_time(rx, rule.bad)
            t.ok(not why, "%s: field '%s': regex timing" % (label, field), why)
        why = _time_rule(rule, shared)
        t.ok(not why, "%s: %s matcher timing" % (label, rule.kind), why)
    samples = [src for rule in rules for src in rule.bad]
    done = set(rx for rule in rules for _field, rx in rule.regexes)
    for rx_name, rx in _module_regexes(os.path.join(pack_dir, name + ".py")):
        if rx in done:
            continue
        done.add(rx)
        # a helper may be used with .match() only: allow more time than for a rule's own regex
        why = regex_risk(rx.pattern, rx.flags) or regex_time(rx, samples, HELPER_BUDGET)
        t.ok(not why, "%s: module regex %s: timing" % (shown, rx_name), why)


_VIEW_CASES = (
    # (language, text): CMTn must vanish from code and nostr; STRn must stay in
    # code and vanish from nostr; IDn must stay in every view.
    ("python", 'ID1 = "http://x//STR1#STR2"  # CMT1\nID2 = f"STR3 {ID3["STR4"]} STR5 {ID4!r:>{ID5}}"  # CMT2\n'
               'ID6 = rb"""STR6 # STR7 \\"\n""" + ID7  # CMT3\nID8 = \'STR8 # STR9\'\n'
               'ID9 = f"""STR10 {(\n # CMT4\n ID10)} STR11"""\n'),
    ("javascript", 'const ID1 = "http://x//STR1"; // CMT1\n'
                   'const ID2 = `STR2 ${ID3 ? `STR3 ${ID4}` : "STR4}"} STR5 // STR6`; /* CMT2 */\n'
                   'const ID5 = /"STR7[/]\\//.test(ID6); // CMT3\nconst ID7 = ID8 / ID9; // CMT4\n'),
    ("typescript", "const ID1: string = 'STR1 /* STR2 */'; /* CMT1\n CMT2 */ let ID2 = `STR3 ${ID3 + {a: 'STR4'}.a}`;\n"),
    ("go", 'var ID1 = `STR1 // "STR2"` // CMT1\nvar ID2 = \'"\' + "http://STR3" /* CMT2 */\n'),
    ("rust", '/* CMT1 /* CMT2 */ CMT3 */ let ID1 = r#"STR1 "STR2" // STR3"#; // CMT4\n'
             "fn ID2<'a>(ID3: &'a str) -> char { '\"' } // CMT5\nlet ID4 = \"STR4\n// STR5\"; // CMT6\n"),
    ("java", 'String ID1 = """\n  STR1 // STR2 "STR3"\n  """; // CMT1\nchar ID2 = \'"\'; String ID3 = "http://STR4"; /* CMT2 */\n'),
    ("kotlin", '/* CMT1 /* CMT2 */ CMT3 */ val ID1 = """STR1 "STR2" // STR3 ${ID2["STR4"]}""" // CMT4\n'
               'val ID3 = "${ID4["STR5"]} // STR6" // CMT5\n'),
    ("csharp", 'var ID1 = @"C:\\STR1\\"; // CMT1\nvar ID2 = $"{ID3["STR2"]} //STR3 {{STR4}}"; // CMT2\n'
               'var ID4 = """STR5 "STR6" // STR7"""; /* CMT3 */ char ID5 = \'"\';\n'
               'var ID6 = $$"""STR8 {{ID7 + "STR9"}} STR10"""; // CMT4\n'),
    ("swift", 'let ID1 = "\\(ID2 + "STR1") // STR2" // CMT1\nlet ID3 = #"STR3 "STR4" // STR5"# /* CMT2 /* CMT3 */ CMT4 */\n'
              'let ID4 = #"STR6 \\#(ID5 + "STR7") STR8"# // CMT5\n'),
    ("c", 'const char *ID1 = "http://STR1"; // CMT1\nchar ID2 = \'"\'; /* CMT2 */ int ID3 = 1;\n'),
    ("cpp", 'auto ID1 = R"x(STR1 " // STR2)x"; // CMT1\nauto ID2 = 1\'000; /* CMT2 */\n'),
    ("dart", "var ID1 = r'STR1 \\'; // CMT1\nvar ID2 = '''STR2\n// STR3 ${ID3['STR4']}'''; /* CMT2 /* CMT3 */ */\n"),
    ("php", '<?php $ID1 = "http://STR1 {$ID2["STR2"]}"; # CMT1\n// CMT2 ?> <b>ID3</b> <!-- CMT3 -->\n'
            '<?php $ID4 = <<<EOT\n  STR3\'s // STR4\n  EOT;\n$ID5 = \'STR5 # STR6\'; /* CMT4 */\n'),
    ("ruby", 'ID1 = "STR1#{ID2["STR2"]}STR3 # STR4" # CMT1\nID3 = <<~SQL.strip # CMT2\n  STR5\'s # STR6\nSQL\n'
             'ID4 = %w[STR7 STR8\'s] # CMT3\nID5 = ID6 =~ /STR9\'s#/ # CMT4\n=begin\nCMT5\n=end\nID7 = 1\n'),
    ("shell", 'echo "STR1 # STR2" # CMT1\nID1=${#ID2[@]}\nID3="$(cd "$(dirname "$0")" && pwd)" # CMT2\n'
              'cat <<EOF | grep ID4 # CMT3\nSTR3\'s # STR4\nEOF\necho ID5 \'STR5 # STR6\' # CMT4\n'),
    ("elixir", 'ID1 = """\nSTR1 # STR2\n"""\nID2 = "STR3 #{ID3["STR4"]} # STR5" # CMT1\nID4 = ~r/STR6#STR7/ # CMT2\n'),
    ("sql", "SELECT 'STR1--STR2', ID1 -- CMT1\n/* CMT2 */ FROM ID2 WHERE ID3 = 'it''s';\n"
            'SELECT "STR3--STR4" FROM ID4; -- CMT3\n'),
    ("yaml", "ID1: \"STR1 # STR2\" # CMT1\nID2: don't # CMT2\nID3: 'STR3 # STR4'\n"),
    ("toml", 'ID1 = "STR1 # STR2" # CMT1\nID2 = \'\'\'STR3 # STR4\n\'\'\' # CMT2\n'),
    ("dockerfile", '# CMT1\nRUN echo "# STR1" && ID1\n  # CMT2\n'),
    ("makefile", 'ID1 := "STR1 # STR2" # CMT1\n\t@echo ID2 # CMT2\n'),
    ("ini", '; CMT1\n# CMT2\nID1 = "STR1"\n'),
    ("env", '# CMT1\nID1="STR1 # STR2"\nID2=ID3#ID4\n'),
    ("terraform", 'ID1 = "STR1 # ${ID2["STR2"]} //STR3" # CMT1\nID3 = 1 // CMT2\nID4 = 2 /* CMT3 */\n'),
    ("json", '{"STR1": "http://STR2", /* CMT1 */ "STR3": 1} // CMT2\n'),
    ("gradle", "ID1 'STR1 // STR2' // CMT1\nID2 \"STR3 ${ID3} /* STR4 */\" /* CMT2 */\n"),
    ("xml", '<ID1 ID2="STR1 <!-- STR2 -->"><!-- CMT1 --></ID1>\n'),
    ("html", '<!-- CMT1 --><script>var ID1 = "http://STR1"; // CMT2\n</script><p ID2="//STR2">ID3</p>{# CMT3 #}\n'),
    ("vue", '<template><!-- CMT1 --><a :href="ID1">ID2</a></template>\n'
            '<script setup lang="ts">const ID3 = "//STR1"; // CMT2\n</script>\n'),
    ("svelte", '<script>let ID1 = `STR1 ${ID2}`; // CMT1\n</script>\n{#if ID3}<!-- CMT2 -->{/if}\n'),
    ("erb", '<%# CMT1 %><%= ID1 "STR1#STR2", ID2 # CMT2 %><!-- CMT3 -->\n'),
    ("heex", '<%!-- CMT1 --%><%= ID1("STR1 # STR2") %><!-- CMT2 -->\n'),
    ("razor", '@* CMT1 *@<p>@ID1</p>\n@code {\n  string ID2 = "// STR1"; // CMT2\n}\n<!-- CMT3 -->\n'),
)

# The cases that an earlier version of the lexer got wrong, or nearly: same markers.
_HARD_VIEW_CASES = (
    ("python",
        'x = f"{n:#x} {ID1}" + "STR1" # CMT1\n'
        'y = f"""{n:#06x} STR2 # STR3\n'
        '{ID2}""" # CMT2\n'),
    ("python",
        'if a and \\\n'
        '  "STR1#" :  # CMT1\n'
        '  r"\\d\\"STR2" ; ID1\n'),
    ("python",
        'x = Rb\'STR1"\' + ID1; y=u"STR2\'"; f\'{a["STR3"]!r:>10}STR4 {{STR5}}\' # CMT1 "\n'
        'ID2'),
    ("python",
        'x = """STR1 "STR2" \'\'\'STR3""" # CMT1\n'
        'z = "" "STR4" # CMT2\n'
        'ID1 = """ID5'),
    ("javascript",
        'a = `STR1 ${ID1.map(x => `STR2 ${x ? "STR3}" : \'STR4`\'} STR5`).join("STR6")} STR7 // STR8`; // CMT1\n'
        'ID2'),
    ("javascript",
        'a = b / c; d = /[/"\'`]STR1/g.exec(ID1); // CMT1\n'
        'return /STR2"/ // CMT2\n'
        'i++ / ID2 / 3; "STR3"\n'),
    ("javascript",
        '<a href="http://STR1" b={ID1}>http://ID2/x</a> {/* CMT1 */}\n'
        '<p>ID3 {a} / {b} ID4</p>\n'),
    ("javascript",
        'x = "STR1\\\n'
        'STR2" // CMT1\n'
        'y = "ID1\n'
        "z = 'STR3' // CMT2\n"),
    ("go",
        'a := `STR1 \\` + "STR2`" // CMT1\n'
        "b := '\\'' // CMT2\n"
        'c := \'"\' /* CMT3 " */ + ID1\n'),
    ("rust",
        'let a = br##"STR1 "# STR2"##; // CMT1\n'
        'fn f<\'a, \'b: \'a>(x: &\'a str, c: char) { if c == \'\\\'\' || c == \'"\' { ID1 } } // CMT2\n'
        'let s = b"STR3\\""; let r#type = ID2; \'outer: loop {} /* CMT3 /* CMT4 */ */ let u=\'\\u{1F600}\';ID3'),
    ("java",
        'String a = "STR1\\"//STR2"; // CMT1\n'
        'char c = \'\\u0027\'; char d=\'\\\\\'; /* CMT2 " */ ID1\n'
        ' String t = """\n'
        ' STR3 \\""" STR4 // STR5""" + ID2; // CMT3\n'),
    ("kotlin",
        'val a = """STR1 "${ID1.map { "STR2${it}" }}" STR3 \\""" // CMT1\n'
        'val b = "STR4 $x" /* CMT2 /* CMT3 */ CMT4 */; val c = \'"\'; ID2\n'),
    ("csharp",
        'var a = @"STR1 ""STR2"" \\"; // CMT1\n'
        'var b = $@"STR3 {ID1} ""STR4"" \\"; // CMT2\n'
        'var c = @$"STR5 {ID2}\\";\n'
        'var d = $"""STR6 {ID3} "STR7" """; // CMT3\n'
        'var e = """"STR8 """ STR9""""; // CMT4\n'
        "var f='\\'';ID4\n"
        'var g = $"{ID5:N2} {(ID6 ? "STR10" : "STR11")}"; // CMT5\n'),
    ("swift",
        'let a = """\n'
        ' STR1 "STR2" \\(ID1 ? "STR3" : "STR4") // STR5\n'
        ' """ // CMT1\n'
        'let b = ##"STR6 "# \\##(ID2)"## /* CMT2 /* CMT3 */ */\n'
        'let c = "\\(f("STR7)"))STR8"; ID3'),
    ("cpp",
        'auto a = R"(STR1 ) STR2")"; // CMT1\n'
        'auto b = u8R"xx(STR3 )x" STR4)xx"; /* CMT2 */ char c = L\'"\'; int d = 1\'000\'000; ID1 // CMT3\n'
        '#include "STR5"\n'),
    ("dart",
        'var a = "STR1 ${ID1["STR2"]} $x"; // CMT1\n'
        'var b = """STR3 " ${ID2} \'\'\' """; /// CMT2\n'
        'var c = r"STR4\\"; ID3\n'),
    ("php",
        '<b class="STR1">ID1\'s</b><?php echo <<<\'SQL\'\n'
        "STR2's # STR3\n"
        'SQL; ID2(<<<"HTML"\n'
        "  STR4's {$a}\n"
        '  HTML, [$ID3], "STR5"); // CMT1 ?><i>ID4 # ID5</i>\n'
        '<?= $x["STR6"] ?? \'STR7\' /* CMT2 */ ?>\n'
        '<?php #[ID6]\n'
        ' # CMT3\n'
        '$ID7 = "STR8 \\" {$b[\'STR9\']} // STR10";'),
    ("ruby",
        'a = "STR1 #{ID1 ? "STR2" : \'STR3\'}" # CMT1\n'
        'foo(<<~A, <<~B) # CMT2\n'
        " STR4's\n"
        'A\n'
        ' STR5"s # STR6\n'
        'B\n'
        'ID2 = /STR7#STR8/ ; b = %q(STR9 (STR10)) # CMT3\n'
        "$x = $' # CMT4\n"
        'ID3 <<~eos\n'
        " STR11's\n"
        'eos\n'
        'ID4'),
    ("shell",
        'x="$(cat <<\'EOF\'\n'
        'STR1\'s "STR2" (STR3\n'
        'EOF\n'
        ')" # CMT1\n'
        "ID1 $'STR4\\'STR5' ${#ID2} a#ID3 # CMT2\n"
        'cat <<-"E-1" >x; echo ID4 # CMT3\n'
        '\tSTR6 # STR7\n'
        '\tE-1\n'
        'echo $((1<<3)) \\# ID5 "STR8 \\" # STR9" # CMT4\n'),
    ("shell",
        'cat <<A <<B # CMT1\n'
        "STR1's\n"
        'A\n'
        'STR2"s\n'
        'B\n'
        'ID1 <<< "STR3" # CMT2\n'
        "for i in a; do echo 'STR4\n"
        "# STR5'; done; # CMT3\n"),
    ("yaml",
        'a: "STR1 # STR2" # CMT1\n'
        'b: 5" ID1 # CMT2\n'
        "c: 'it''s STR3 # STR4'\n"
        'url: http://x#ID2\n'
        'd: ID3 "STR5" # CMT3\n'),
    ("sql",
        'SELECT \'STR1 -- STR2\' /* CMT1 \' */, "STR3" , ID1 -- CMT2 \' x\n'
        'FROM ID2 -- CMT3'),
    ("toml",
        'a = """STR1 "STR2" # STR3""" # CMT1\n'
        "b = 'STR4\\' # CMT2\n"
        'c = "STR5\\"#STR6" # CMT3\n'
        '[ID1]\n'),
    ("terraform",
        'a = "STR1 ${lookup(ID1, "STR2")} # STR3" # CMT1\n'
        'b = <<-EOT\n'
        " STR4's # STR5\n"
        ' EOT\n'
        'ID2 = 1 // CMT2\n'),
    ("erb",
        '<a href="<%= ID1("STR1") %>" title="STR2 <%# CMT1 %>">ID2\'s</a><!-- CMT2 --> <% ID3 %>\n'),
    ("html",
        '<a href="STR1/{{ ID1|safe }}/STR2" x="{% ID2 %}">ID3</a><% ID4("STR3") // CMT1\n'
        ' %><script type="text/template">ID5</script>\n'),
    ("svelte",
        '<a href="STR1/{ID1}">{@html ID2}</a>\n'),
    ("razor",
        '<a href="@Html.Raw(ID1)" class="STR1">@Html.Raw(ID2)</a>\n'
        '@{ var ID3 = "STR2//"; // CMT1\n'
        '}\n'),
    ("vue",
        '<a :href="ID1 + \'STR1\'" @click="ID2(\'STR2\')" v-html="ID3" class="STR3">{{ ID4 }}</a>\n'),
    ("dockerfile",
        'FROM x # ID1\n'
        '# CMT1\n'
        'RUN echo \'STR1\' "STR2 # STR3" && \\\n'
        '  # CMT2\n'
        '  ID2\n'),
    ("env",
        'A="STR1\n'
        'STR2" # CMT1\n'
        "B='STR3#'\n"
        'C=http://x/#ID1\n'),
    ("gradle",
        'a "STR1://STR2" // CMT1\n'
        "b '''STR3 // 'STR4' ''' /* CMT2 */ ID1\n"),
    ("elixir",
        'a = ~S(STR1 # STR2) <> "STR3 #{ID1 <> "STR4"}" # CMT1\n'
        'b = ~s"""\n'
        'STR5 "STR6" # \n'
        '""" # CMT2\n'
        'c = ?" ; ID2 # CMT3\n'
        "d = 'STR7' # CMT4\n"),
    ("heex",
        '<a href="<%= ID1("STR1") %>">{ID2}</a><%!-- CMT1 --%><% # CMT2\n'
        ' %>\n'),
    ("json",
        '{"a": "STR1\\"//STR2", "b": [1] /* CMT1 */} // CMT2'),
)

_GARBAGE = (
    '"', "'", "`", '"""', "'''", "/*", "*/", "//", "#", "<!--", "-->", "${", "#{", "\\(", "{", "}", "(", ")",
    "<<EOF", "<<~SQL", "<<<EOT", "<%", "%>", "<script>", "</script>", "<style>", "@{", "@code {", "<?php", "?>",
    "r#\"", "R\"x(", "$\"", "@\"", "f\"{", "%w[", "~s(", "/", "\\", "=begin", "$(", "\n", " ", "a", "?'",
)


def _test_views(t):
    for lang, text in _VIEW_CASES + _HARD_VIEW_CASES:
        try:
            com, st = lex(text, lang, True)
            code, nostr, _c, _s = make_views(text, lang)
        except Exception as exc:
            t.ok(False, "views %s" % lang, "lexer raised %s: %s" % (type(exc).__name__, exc))
            continue
        aligned = (len(code) == len(text) == len(nostr)
                   and [i for i, c in enumerate(code) if c == "\n"] == [i for i, c in enumerate(text) if c == "\n"]
                   and nostr.count("\n") == text.count("\n"))
        t.ok(aligned, "views %s: alignment" % lang)
        problems = []
        for word in sorted(set(re.findall(r"\b(?:CMT|STR|ID)\d+\b", text))):
            in_code = re.search(r"\b%s\b" % word, code) is not None
            in_nostr = re.search(r"\b%s\b" % word, nostr) is not None
            want = {"CMT": (False, False), "STR": (True, False), "ID": (True, True)}[word.rstrip("0123456789")]
            if (in_code, in_nostr) != want:
                problems.append("%s code=%s nostr=%s" % (word, in_code, in_nostr))
        t.ok(not problems, "views %s: comments and strings" % lang, "; ".join(problems))
    # hostile fragments: no exception, no lost alignment, in any language
    rng = 12345
    bad = []
    for lang in sorted(set(LANG_KEYS) - set(["any"])):
        for k in range(60):
            parts = []
            for _i in range(12):
                rng = (rng * 1103515245 + 12345) % (2 ** 31)
                parts.append(_GARBAGE[rng % len(_GARBAGE)])
            text = "".join(parts)
            try:
                lex(text, lang, True)
                code, nostr, _c, _s = make_views(text, lang)
                if len(code) != len(text) or len(nostr) != len(text) or code.count("\n") != text.count("\n"):
                    bad.append("%s: alignment lost on %r" % (lang, text))
            except Exception as exc:
                bad.append("%s: %s on %r" % (lang, type(exc).__name__, text))
    t.ok(not bad, "views: hostile fragments in every language", "; ".join(bad[:3]))
    t.ok(make_views("x = 1 # c\n", None)[0] == "x = 1 # c\n", "views: unknown language is all code")


_MINI_PACK = r'''
RULES = [
    {
        "id": "mini-bad-call", "rule": "S1", "level": "fix", "langs": ["python", "c"],
        "pattern": r"\bBADCALL\(",
        "message": "BADCALL used", "fix": "use GOODCALL", "ref": "references/security.md",
        "bad": ["BADCALL(1)\n", "x = BADCALL(2)\n"], "good": ["GOODCALL(1)\n", "# BADCALL(1)\n"],
    },
    {
        "id": "mini-same-line", "rule": "S1", "level": "check", "langs": ["python"],
        "pattern": r"BADCALL\(|DUPONLY",
        "message": "check-level twin", "fix": "nothing", "ref": "references/security.md",
        "bad": ["DUPONLY\n", "y = DUPONLY\n"], "good": ["z = 1\n", "# DUPONLY\n"],
    },
    {
        "id": "mini-no-timeout", "rule": "P11", "level": "check", "langs": ["python"],
        "call": {"callee": r"\bSUS", "args_missing": r"\btimeout\s*="},
        "message": "SUS without timeout", "fix": "pass timeout=", "ref": "references/performance.md",
        "bad": ["SUS(a)\n", "SUS(a,\n    b)\n"], "good": ["SUS(a, timeout=3)\n", "SUS(a,\n    timeout=3)\n"],
    },
    {
        "id": "mini-any-mark", "rule": "S11", "level": "fix", "langs": ["any"],
        "pattern": r"SECRETMARK", "mask_excerpt": True,
        "message": "marker found", "fix": "remove it", "ref": "references/security.md",
        "bad": ["SECRETMARK\n", "a SECRETMARK b\n"], "good": ["nothing\n", "secretmark\n"],
    },
]
'''

_BAD_PACK = r'''
RULES = [
    {
        "id": "bad-no-fix", "rule": "S99", "level": "fix", "langs": ["python", "klingon"],
        "pattern": r"(", "message": "m", "ref": "references/nope.md", "colour": "red",
        "bad": ["x\n"], "good": ["y\n", "z\n"],
    },
]
'''


def _mini_rules(tmp):
    d = os.path.join(tmp, "minipacks")
    if not os.path.isdir(d):
        os.makedirs(d)
        with io.open(os.path.join(d, "mini.py"), "w", encoding="utf-8") as fh:
            fh.write(_MINI_PACK)
    return d


def _write(path, text):
    d = os.path.dirname(path)
    if not os.path.isdir(d):
        os.makedirs(d)
    mode = "wb" if isinstance(text, bytes) else "w"
    if mode == "wb":
        with open(path, "wb") as fh:
            fh.write(text)
    else:
        with io.open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)


def _run_cli(args, pack_dir, cwd):
    out = io.StringIO()
    err = io.StringIO()
    code = main(args, out, err, pack_dir, cwd)
    return code, out.getvalue(), err.getvalue()


def _test_units(t, tmp):
    packs = _mini_rules(tmp)
    rules, errors, _names = load_packs(packs)
    t.ok(not errors and len(rules) == 4, "loader: the built-in mini pack loads", "; ".join(errors))

    # suppression
    src = ("x = BADCALL(1)  # code-mastery: ignore[S1] value is a constant\n"
           "# code-mastery: ignore[mini-bad-call, P11]: reviewed in the pull request\n"
           "y = BADCALL(2)\n"
           "z = BADCALL(3)  # code-mastery: ignore[S1]\n"
           "s = 'code-mastery: ignore[S1] inside a string'; BADCALL(4)\n"
           "w = 1  # code-mastery: ignore[S1] on another line\n"
           "BADCALL(5)\n"
           "BADCALL(6)  # code-mastery: ignore[P11] wrong rule id here\n")
    res = scan_ctx(FileCtx("s.py", "s.py", "python", src), rules)
    t.ok(sorted(f.line for f in res.suppressed) == [1, 3], "suppression: same line and line above",
         "suppressed lines %r" % sorted(f.line for f in res.suppressed))
    t.ok(sorted(f.line for f in res.findings) == [4, 5, 7, 8], "suppression: no reason, string, wrong line, wrong id",
         "finding lines %r" % sorted(f.line for f in res.findings))
    t.ok([ln for ln, _w in res.invalid] == [4], "suppression: a missing reason is reported", repr(res.invalid))
    t.ok(res.suppressed and res.suppressed[0].reason == "value is a constant", "suppression: reason text")
    csrc = "BADCALL(1); /* code-mastery: ignore[S1] legacy shim */\n// code-mastery: ignore[S1] reviewed\nBADCALL(2);\n"
    res = scan_ctx(FileCtx("s.c", "s.c", "c", csrc), rules)
    t.ok(len(res.suppressed) == 2 and not res.findings, "suppression: block and line comments in C")

    # dedup: fix beats check on the same line and rule
    res = scan_ctx(FileCtx("d.py", "d.py", "python", "BADCALL(1)\nDUPONLY\n"), rules)
    t.ok([(f.line, f.rule.id) for f in res.findings] == [(1, "mini-bad-call"), (2, "mini-same-line")],
         "dedup: fix beats check on one line", repr([(f.line, f.rule.id) for f in res.findings]))
    res = scan_ctx(FileCtx("t.txt", "t.txt", None, "SECRETMARK\n"), rules)
    t.ok(len(res.findings) == 1 and res.findings[0].excerpt == "[masked]", "any rules run on other text; mask_excerpt")

    # unified diff
    diff = ("diff --git a/a.py b/a.py\nindex 1..2 100644\n--- a/a.py\n+++ b/a.py\n@@ -3,0 +4,2 @@ def f():\n+x\n+++ b/trap.py\n"
            "@@ -10 +12 @@\n-old\n+new\n@@ -20,2 +21,0 @@\n-gone\n-gone\n"
            "diff --git a/old name.py b/new name.py\nsimilarity index 80%\nrename from old name.py\nrename to new name.py\n"
            "--- a/old name.py\t\n+++ b/new name.py\t\n@@ -1 +1 @@\n-a\n+b\n\\ No newline at end of file\n"
            "diff --git a/n.py b/n.py\nnew file mode 100644\n--- /dev/null\n+++ b/n.py\n@@ -0,0 +1,3 @@\n+1\n+2\n+3\n"
            "diff --git a/d.py b/d.py\ndeleted file mode 100644\n--- a/d.py\n+++ /dev/null\n@@ -1 +0,0 @@\n-x\n"
            'diff --git "a/q\\303\\251.py" "b/q\\303\\251.py"\n--- "a/q\\303\\251.py"\n+++ "b/q\\303\\251.py"\n@@ -5 +5,2 @@\n-a\n+b\n+c\n')
    got = parse_unified_diff(diff)
    want = {"a.py": [(4, 5), (12, 12)], "new name.py": [(1, 1)], "n.py": [(1, 3)], u"q\u00e9.py": [(5, 6)]}
    t.ok(got == want, "diff parser: hunks, rename, new, deleted, quoted path", repr(got))

    # call extraction
    src = ('foo(a, (b, c), "x)(", [1, {2: 3}])  # foo(9)\n'
           "bar(\n    1,\n    key='v)',\n)\n"
           "def foo(x):\n    return obj.foo (x)\n"
           "foo(unclosed\n")
    ctx = FileCtx("c.py", "c.py", "python", src)
    got = list(ctx.calls(r"\bfoo"))
    t.ok(got == [(1, "foo", 'a, (b, c), "x)(", [1, {2: 3}]'), (7, "foo", "x")],
         "calls: nested brackets, brackets in strings, definitions skipped", repr(got))
    got = list(ctx.calls(r"\bbar"))
    t.ok(got == [(2, "bar", "\n    1,\n    key='v)',\n")], "calls: arguments across lines", repr(got))
    got = list(ctx.calls(r"\bbar", "nostr"))
    t.ok(got == [(2, "bar", "\n    1,\n    key='  ',\n")], "calls: nostr view of the arguments", repr(got))
    t.ok(ctx.has(r"^def foo") and not ctx.has(r"foo\(9\)") and ctx.has(r"foo\(9\)", "raw"), "has: views")
    t.ok(ctx.line_of(src.index("bar(")) == 2 and ctx.line_of(0) == 1, "line_of")

    # blocks
    src = ("def f(a,\n      b):\n    x = 1\n    s = \"\"\"\ntext at column 0\n\"\"\"\n\n    return x\ny = 2\n"
           "for i in y: pass\nif y:\n    z = 1\n")
    ctx = FileCtx("b.py", "b.py", "python", src)
    t.ok(ctx.block_after(1) == (3, 8), "block_after: Python def with a multi-line header and string",
         repr(ctx.block_after(1)))
    t.ok(ctx.block_after(9) is None and ctx.block_after(10) is None and ctx.block_after(11) == (12, 12)
         and ctx.block_after(99) is None, "block_after: Python statements without a block")
    src = ("function f(a) {\n  if (a) { return '}'; }\n  return 2;\n}\nconst z = 1;\n"
           "items.forEach((x) =>\n{\n  g(x);\n});\n")
    ctx = FileCtx("b.js", "b.js", "javascript", src)
    t.ok(ctx.block_after(1) == (1, 4) and ctx.block_after(2) == (2, 2) and ctx.block_after(5) is None
         and ctx.block_after(6) == (7, 9), "block_after: braces",
         repr([ctx.block_after(n) for n in (1, 2, 5, 6)]))
    ctx = FileCtx("b.rb", "b.rb", "ruby", "def f\n  a.each do |x|\n    g(x)\n  end\nend\nh\n")
    t.ok(ctx.block_after(1) == (2, 4) and ctx.block_after(2) == (3, 3) and ctx.block_after(6) is None,
         "block_after: indentation in an end-delimited language")

    # paths
    cases = (
        ("tests/test_orders.py", True), ("app/orders.py", False), ("src/test/java/A.java", True),
        ("pkg/orders_test.go", True), ("web/a.test.ts", True), ("web/a.spec.tsx", True), ("app/test_x.py", True),
        ("conftest.py", True), ("spec/models/user_spec.rb", True), ("src/OrderTest.java", True),
        ("src/OrderTests.cs", True), ("src/OrderTest.kt", True), ("lib/a_test.dart", True),
        ("lib/a_test.exs", True), ("app/contest.py", False), ("app/latest/api.py", False),
        ("src/Contest.java", False), ("My.Tests/Api.cs", True), ("app/__tests__/a.js", True),
        ("fixtures/data.json", True), ("app/attestation.go", False), ("e2e/login.ts", True),
    )
    wrong = [p for p, want in cases if is_test_path(p) != want]
    t.ok(not wrong, "test-path detection", "wrong for %r" % wrong)
    cases = (
        ("app.min.js", "generated"), ("vendor.bundle.js", "generated"), ("a.js.map", "generated"),
        ("yarn.lock", "lockfile"), ("Cargo.lock", "lockfile"), ("x.snap", "generated"), ("api.pb.go", "generated"),
        ("api_pb2.py", "generated"), ("m.g.dart", "generated"), ("m.freezed.dart", "generated"),
        ("Api.generated.cs", "generated"), ("logo.png", "binary"), ("app.py", None), ("main.go", None),
    )
    wrong = [n for n, want in cases if skip_reason_for_name(n) != want]
    t.ok(not wrong, "generated-file detection by name", "wrong for %r" % wrong)
    t.ok(skip_reason_for_text("// Code generated by protoc-gen-go. DO NOT EDIT.\npackage x\n") == "generated"
         and skip_reason_for_text("/**\n * @generated SignedSource<<x>>\n */\n") == "generated"
         and skip_reason_for_text("x = 1\n" * 10) is None
         and skip_reason_for_text("a\nb\nc\nd\ne\n# @generated\n") is None
         and skip_reason_for_text("x" * 6000 + "\n") == "minified"
         and skip_reason_for_text("KEY=" + "x" * 900 + "\n") == "minified",
         "generated-file detection by content")
    cases = (
        ("a.py", "python"), ("a.mjs", "javascript"), ("a.tsx", "typescript"), ("A.vue", "vue"), ("a.svelte", "svelte"),
        ("a.go", "go"), ("a.rs", "rust"), ("a.blade.php", "php"), ("a.phtml", "php"), ("Gemfile", "ruby"),
        ("x.rake", "ruby"), ("a.html.erb", "erb"), ("A.java", "java"), ("a.kts", "kotlin"), ("a.cs", "csharp"),
        ("a.cshtml", "razor"), ("a.razor", "razor"), ("a.swift", "swift"), ("a.h", "c"), ("a.hpp", "cpp"),
        ("a.dart", "dart"), ("a.exs", "elixir"), ("a.heex", "heex"), ("a.zsh", "shell"), ("a.sql", "sql"),
        ("Dockerfile", "dockerfile"), ("Dockerfile.dev", "dockerfile"), ("api.dockerfile", "dockerfile"),
        ("Containerfile", "dockerfile"), ("a.yml", "yaml"), ("a.json", "json"), ("Cargo.toml", "toml"),
        ("main.tf", "terraform"), (".env", "env"), (".env.production", "env"), ("Info.plist", "xml"),
        ("a.j2", "html"), ("a.properties", "ini"), (".npmrc", "ini"), ("pip.conf", "ini"), ("Makefile", "makefile"),
        ("build.gradle", "gradle"), ("README.md", None), ("LICENSE", None),
    )
    wrong = [n for n, want in cases if detect_lang(n) != want]
    t.ok(not wrong, "language detection by name", "wrong for %r" % wrong)
    t.ok(detect_lang("deploy", "#!/usr/bin/env bash\n") == "shell" and detect_lang("run", "#!/bin/sh\n") == "shell"
         and detect_lang("tool", "#!/usr/bin/env python3\n") == "python" and detect_lang("x", "hello\n") is None,
         "language detection by shebang")
    t.ok(len(REFERENCE_PATHS) == 29 and len(set(REFERENCE_PATHS)) == 29 and len(CANON) == 36,
         "constants: 29 reference paths, 36 rule IDs")


def _test_loader(t, tmp):
    d = os.path.join(tmp, "badpacks")
    _write(os.path.join(d, "broken.py"), "RULES = [\n")
    _write(os.path.join(d, "norules.py"), "X = 1\n")
    _write(os.path.join(d, "badrule.py"), _BAD_PACK)
    _write(os.path.join(d, "dup_a.py"), _MINI_PACK)
    _write(os.path.join(d, "dup_b.py"), _MINI_PACK)
    rules, errors, _names = load_packs(d)
    joined = "\n".join(errors)
    t.ok("tripwires/broken.py: failed to load (line " in joined and "SyntaxError" in joined,
         "loader: a pack with a syntax error is reported with its line", joined)
    t.ok("tripwires/norules.py: must define RULES" in joined, "loader: a pack without RULES is reported")
    need = ["rule bad-no-fix: field 'fix': missing", "field 'rule': must be one of S1..S20",
            "field 'langs': unknown language key 'klingon'", "field 'pattern': regex does not compile",
            "field 'ref': must be one of the 29 paths", "field 'colour': unknown field",
            "field 'bad': needs at least two code samples"]
    missing = [n for n in need if n not in joined]
    t.ok(not missing, "loader: every invalid field is named", "not reported: %r" % missing)
    t.ok("tripwires/dup_b.py: rule mini-bad-call: field 'id': duplicate, already defined in tripwires/dup_a.py"
         in joined, "loader: duplicate ids across packs are reported")
    t.ok(sorted(set(r.pack for r in rules)) == ["dup_a"], "loader: invalid rules and packs are skipped")
    code, out, _err = _run_cli([tmp, "--pack", "broken"], d, tmp)
    t.ok(code == 0 and "PACK ERRORS (1)" in out and "tripwires/broken.py: failed to load" in out,
         "loader: a broken pack is reported in a normal scan", out)
    buf = io.StringIO()
    t.ok(self_test(buf, d, "badrule") == 1 and "field 'fix': missing" in buf.getvalue(),
         "self-test: an invalid rule is a failure", buf.getvalue())
    slow = ('RULES = [{"id": "slow-regex", "rule": "S1", "level": "fix", "langs": ["python"],\n'
            ' "pattern": r"(a+)+$", "message": "m", "fix": "f", "ref": "references/security.md",\n'
            ' "bad": ["aaa\\n", "a\\n"], "good": ["b\\n", "c\\n"]},\n'
            ' {"id": "wrong-samples", "rule": "S1", "level": "fix", "langs": ["python"],\n'
            ' "pattern": r"XYZ", "message": "m", "fix": "f", "ref": "references/security.md",\n'
            ' "bad": ["XYZ\\n", "nothing\\n"], "good": ["b\\n", "XYZ\\n"]}]\n')
    d2 = os.path.join(tmp, "slowpacks")
    _write(os.path.join(d2, "slow.py"), slow)
    buf = io.StringIO()
    code = self_test(buf, d2, "slow")
    text = buf.getvalue()
    t.ok(code == 1 and "rule slow-regex: field 'pattern': catastrophic backtracking" in text,
         "self-test: a catastrophic regex is a failure", text)
    t.ok("rule wrong-samples: bad sample 2: expected a wrong-samples finding, got none" in text
         and "rule wrong-samples: good sample 2: expected no wrong-samples finding, got one at line 1" in text,
         "self-test: wrong samples are named with their index", text)


def _test_cli(t, tmp):
    packs = _mini_rules(tmp)
    proj = os.path.join(tmp, "proj")
    _write(os.path.join(proj, "app", "a.py"), "x = 1\nBADCALL(1)\nSUS(x)\nSUS(x, timeout=2)\n")
    _write(os.path.join(proj, "app", "ok.py"), "x = 1\n")
    _write(os.path.join(proj, "tests", "test_a.py"), "BADCALL(1)\n")
    _write(os.path.join(proj, "node_modules", "m", "x.py"), "BADCALL(1)\n")
    _write(os.path.join(proj, "gen.py"), "# Code generated by tool. DO NOT EDIT.\nBADCALL(1)\n")
    _write(os.path.join(proj, "big.min.js"), "BADCALL(1)\n")
    _write(os.path.join(proj, "nul.py"), b"BADCALL(1)\n\x00\x01")
    _write(os.path.join(proj, "latin.py"), b"# caf\xe9\nBADCALL(1)\n")
    _write(os.path.join(proj, "notes.txt"), "SECRETMARK here\n")
    _write(os.path.join(proj, "long.py"), "y = 1\n" * 200 + "z = '" + "q" * 5000 + "'; BADCALL(1)\n")
    try:
        os.symlink(proj, os.path.join(proj, "app", "loop"))
    except (OSError, NotImplementedError, AttributeError):
        pass
    code, out, err = _run_cli(["proj"], packs, tmp)
    lines = out.split("\n")
    t.ok(code == 1, "cli: exit 1 when a FIX finding remains", "exit %d, stderr %r" % (code, err))
    t.ok(lines[0] == "code-mastery self-check: 6 files scanned, 4 tripwires applied (python)" and lines[1] == "",
         "cli: header line", lines[0])
    want = ["FIX (3): near-certain defects. Fix each one.",
            "  proj/app/a.py:2  [S1] mini-bad-call: BADCALL used",
            "      fix: use GOODCALL",
            "      see: references/security.md",
            "  proj/latin.py:2  [S1] mini-bad-call: BADCALL used",
            "  proj/notes.txt:1  [S11] mini-any-mark: marker found",
            "CHECK (1): suspicious shapes. Confirm each one: fix it, or say in your report why it is safe.",
            "  proj/app/a.py:3  [P11] mini-no-timeout: SUS without timeout",
            "IN TESTS (1): not counted",
            "  proj/tests/test_a.py:1  [S1] mini-bad-call: BADCALL used",
            "Summary: FIX 3, CHECK 1 (S1 x2, S11 x1, P11 x1). Suppressed 0. Skipped 3 files (binary 1, generated 2).",
            LAST_LINE]
    missing = [w for w in want if w not in lines]
    t.ok(not missing, "cli: text output shape", "missing lines %r in:\n%s" % (missing, out))
    t.ok(lines[-2] == LAST_LINE and lines[-3].startswith("Summary: "), "cli: the last two lines")
    t.ok("[S1] mini-bad-call: BADCALL used" not in "\n".join(ln for ln in lines if "long.py:" in ln)
         and "lines truncated to 4000 characters" in out and "node_modules" not in out and "loop" not in out,
         "cli: truncation is announced; vendored directories and symlink loops stay quiet")
    code, out, _err = _run_cli(["proj", "--json"], packs, tmp)
    try:
        obj = json.loads(out)
    except ValueError:
        obj = {}
    keys = ["version", "scanned", "tripwires", "languages", "findings", "suppressed", "skipped", "summary"]
    t.ok(all(k in obj for k in keys), "cli: --json keys", repr(sorted(obj)))
    f0 = (obj.get("findings") or [{}])[0]
    fkeys = ["path", "line", "col", "rule", "id", "level", "message", "fix", "ref", "in_test", "excerpt"]
    t.ok(all(k in f0 for k in fkeys) and f0.get("path") == "proj/app/a.py" and f0.get("line") == 2
         and f0.get("col") == 1 and f0.get("excerpt") == "BADCALL(1)", "cli: --json finding fields", repr(f0))
    reasons = sorted((s["path"], s["reason"]) for s in obj.get("skipped", []))
    t.ok(("proj/gen.py", "generated") in reasons and ("proj/big.min.js", "generated") in reasons
         and ("proj/nul.py", "binary") in reasons and ("proj/node_modules", "vendored-dir") in reasons,
         "cli: --json lists every skipped file with its reason", repr(reasons))
    t.ok([f["excerpt"] for f in obj.get("findings", []) if f["id"] == "mini-any-mark"] == ["[masked]"],
         "cli: mask_excerpt hides the matched text")
    code, out, _err = _run_cli(["proj/app/ok.py"], packs, tmp)
    t.ok(code == 0 and "\nNo tripwire fired.\nSummary: FIX 0, CHECK 0. Suppressed 0. Skipped 0 files.\n" in out,
         "cli: a clean run", out)
    code, out, _err = _run_cli(["proj", "--rules", "P11"], packs, tmp)
    t.ok(code == 0 and "CHECK (1)" in out and "FIX (" not in out, "cli: --rules by canonical ID; CHECK alone exits 0", out)
    code, out, _err = _run_cli(["proj", "--rules", "mini-no-timeout", "--strict"], packs, tmp)
    t.ok(code == 1, "cli: --strict exits 1 on a CHECK finding")
    code, out, _err = _run_cli(["proj/tests", "--include-tests"], packs, tmp)
    t.ok(code == 1 and "IN TESTS" not in out and "FIX (1)" in out, "cli: --include-tests counts test code", out)
    code, out, _err = _run_cli(["proj/tests"], packs, tmp)
    t.ok(code == 0 and "IN TESTS (1): not counted" in out and "No tripwire fired." in out,
         "cli: findings in tests do not change the exit code", out)
    code, out, _err = _run_cli(["proj", "--lang", "javascript"], packs, tmp)
    t.ok(code == 0 and "No file of a supported language was scanned." in out, "cli: --lang with no such file", out)
    code, out, _err = _run_cli(["proj", "--max-files", "1"], packs, tmp)
    t.ok("file cap reached (--max-files 1)" in out and "NOT scanned" in out, "cli: a cap is announced", out)
    code, out, _err = _run_cli(["--list-rules"], packs, tmp)
    t.ok(code == 0 and out.split("\n")[0].split() == ["mini-any-mark", "S11", "fix", "any", "marker", "found"]
         and out.strip().endswith("4 tripwires in 1 pack"), "cli: --list-rules", out)
    code, out, err = _run_cli(["no/such/path"], packs, tmp)
    t.ok(code == 2 and out == "" and err == "self_check: no such file or directory: no/such/path\n",
         "cli: a missing path exits 2 with one line", repr(err))
    code, out, err = _run_cli(["proj", "--pack", "nosuch"], packs, tmp)
    t.ok(code == 2 and "no such pack" in err, "cli: an unknown pack exits 2", repr(err))
    code, out, err = _run_cli(["proj", "--rules", "S99"], packs, tmp)
    t.ok(code == 2 and "unknown rule" in err, "cli: an unknown rule id exits 2", repr(err))
    _write(os.path.join(proj, "app", "sup.py"), "BADCALL(1)  # code-mastery: ignore[S1] demo value only\n")
    code, out, _err = _run_cli(["proj/app/sup.py", "--show-suppressed"], packs, tmp)
    t.ok(code == 0 and "SUPPRESSED (1): not counted" in out and "      reason: demo value only" in out
         and "Suppressed 1." in out, "cli: --show-suppressed", out)


def _test_git(t, tmp):
    if shutil.which("git") is None:
        t.note("SKIP --changed flow: git is not installed")
        return
    packs = _mini_rules(tmp)
    repo = os.path.join(tmp, "repo")
    empty = os.path.join(tmp, "empty-template")
    os.makedirs(repo)
    os.makedirs(empty)
    env = dict(os.environ)
    env.update({"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0",
                "LC_ALL": "C", "GIT_TEMPLATE_DIR": empty})

    def git(*args):
        cmd = ["git", "-c", "user.name=selftest", "-c", "user.email=selftest@example.invalid",
               "-c", "commit.gpgsign=false", "-c", "core.hooksPath=" + empty, "-c", "core.autocrlf=false"]
        p = subprocess.run(cmd + list(args), cwd=repo, env=env, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, timeout=60)
        if p.returncode != 0:
            raise RuntimeError("git %s: %s" % (" ".join(args), p.stdout.decode("utf-8", "replace").strip()))

    def changed(*args):
        code, out, err = _run_cli(["--changed", "--json"] + list(args), packs, repo)
        try:
            obj = json.loads(out)
        except ValueError:
            return code, [], err
        return code, sorted("%s:%d" % (f["path"], f["line"]) for f in obj["findings"]), err

    try:
        if find_repo_root(tmp) is None:
            code, out, err = _run_cli(["--changed"], packs, tmp)
            t.ok(code == 2 and err == "self_check: not a git repository: pass files or directories instead\n",
                 "--changed outside a git repository exits 2", repr(err))
        git("init", "-q")
        _write(os.path.join(repo, "new.py"), "BADCALL(0)\n")
        os.makedirs(os.path.join(repo, "inner"))
        code, out, err = _run_cli(["--changed"], packs, os.path.join(repo, "inner"))
        t.ok("Note: NOT scanned: 1 changed file outside the current directory" in out,
             "--changed in a subdirectory announces the changed files outside it", out)
        code, got, err = changed()
        t.ok(got == ["new.py:1"], "--changed in a repository without commits", "%r %r" % (got, err))
        os.remove(os.path.join(repo, "new.py"))
        _write(os.path.join(repo, ".gitignore"), "ignored.py\n")
        _write(os.path.join(repo, "a.py"), "x = 1\nBADCALL(1)\ny = 2\n")
        _write(os.path.join(repo, "b.py"), "BADCALL(1)\nw = 1\n")
        _write(os.path.join(repo, "c.py"), "k = 1\nBADCALL(1)\nm = 2\nn = 3\no = 4\n")
        _write(os.path.join(repo, "d.py"), "BADCALL(1)\n")
        _write(os.path.join(repo, "sub", "g.py"), "BADCALL(1)\n")
        _write(os.path.join(repo, "multi.py"), "SUS(\n    a,\n    timeout=1,\n)\nSUS(\n    b,\n    timeout=1,\n)\n")
        git("add", "-A")
        git("commit", "-q", "-m", "one")
        git("tag", "base0")
        code, got, err = changed()
        t.ok(code == 0 and got == [], "--changed on a clean tree finds nothing", "%r %r" % (got, err))
        _write(os.path.join(repo, "a.py"), "x = 1\nBADCALL(1)\ny = 2\nBADCALL(2)\n")             # unstaged
        _write(os.path.join(repo, "b.py"), "z = 0\nBADCALL(1)\nw = 1\nBADCALL(3)\n")             # staged
        git("add", "b.py")
        git("mv", "c.py", "c2.py")                                                               # renamed
        _write(os.path.join(repo, "c2.py"), "k = 1\nBADCALL(1)\nm = 2\nn = 3\no = 4\nBADCALL(9)\n")
        os.remove(os.path.join(repo, "d.py"))                                                    # deleted
        _write(os.path.join(repo, "e.py"), "BADCALL(5)\n")                                       # untracked
        _write(os.path.join(repo, "f.py"), "q = 1\nBADCALL(6)\n")                                # staged, new
        git("add", "f.py")
        _write(os.path.join(repo, "ignored.py"), "BADCALL(7)\n")                                 # ignored
        _write(os.path.join(repo, "multi.py"), "SUS(\n    a,\n    timeout=1,\n)\nSUS(\n    b,\n    retries=1,\n)\n")
        code, got, err = changed()
        want = ["a.py:4", "b.py:4", "c2.py:6", "e.py:1", "f.py:2", "multi.py:5"]
        t.ok(code == 1 and got == want, "--changed: staged, unstaged, untracked, renamed, deleted, ignored",
             "got %r, want %r %s" % (got, want, err))
        code, got, err = changed("--all-lines")
        want = ["a.py:2", "a.py:4", "b.py:2", "b.py:4", "c2.py:2", "c2.py:6", "e.py:1", "f.py:2", "multi.py:5"]
        t.ok(got == want, "--changed --all-lines reports every line of the changed files", "got %r" % got)
        code, got, err = changed("a.py", "sub")
        t.ok(got == ["a.py:4"], "--changed with PATHS keeps the changed files under them", "got %r" % got)
        code, out, err = _run_cli(["--changed"], packs, repo)
        t.ok("Scope: lines changed against HEAD (6 changed files)" in out, "--changed prints its scope", out)
        git("add", "-A")
        git("commit", "-q", "-m", "two")
        _write(os.path.join(repo, "sub", "g.py"), "BADCALL(1)\nBADCALL(8)\n")
        code, got, err = changed()
        t.ok(got == ["sub/g.py:2"], "--changed compares against HEAD", "got %r" % got)
        code, got, err = changed("--base", "base0")
        want = ["a.py:4", "b.py:4", "c2.py:6", "e.py:1", "f.py:2", "multi.py:5", "sub/g.py:2"]
        t.ok(got == want, "--changed --base REF compares against the merge base", "got %r %s" % (got, err))
        code, got, err = changed("--base", "no-such-ref")
        t.ok(code == 2 and "merge base" in err, "--base with an unknown ref exits 2", repr(err))
        # a user's git settings, attributes and environment must not change the answer
        git("add", "-A")
        git("commit", "-q", "-m", "three")
        _write(os.path.join(repo, ".gitattributes"), "attr.py -diff\n")
        _write(os.path.join(repo, "attr.py"), "x = 1\n")
        _write(os.path.join(repo, "ctx.py"), "a = 1\nBADCALL(1)\nb = 1\n")
        _write(os.path.join(repo, "tab\tname.py"), "x = 1\n")
        git("add", "-A")
        git("commit", "-q", "-m", "four")
        git("config", "diff.interHunkContext", "5")
        git("config", "diff.noprefix", "true")
        _write(os.path.join(repo, "attr.py"), "x = 1\nBADCALL(2)\n")
        _write(os.path.join(repo, "ctx.py"), "a = 2\nBADCALL(1)\nb = 2\n")
        _write(os.path.join(repo, "tab\tname.py"), "x = 1\nBADCALL(2)\n")
        saved = os.environ.get("GIT_DIR")
        os.environ["GIT_DIR"] = empty
        try:
            code, got, err = changed()
        finally:
            del os.environ["GIT_DIR"]
            if saved is not None:
                os.environ["GIT_DIR"] = saved
        want = ["attr.py:2", "tab\\x09name.py:2"]
        t.ok(got == want, "--changed: -diff attribute, interHunkContext, noprefix, odd names, GIT_DIR",
             "got %r, want %r %s" % (got, want, err))
        git("checkout", "-q", "--", ".")
        nested = os.path.join(repo, "nested")
        os.makedirs(nested)
        git("init", "-q", nested)
        _write(os.path.join(nested, "n.py"), "BADCALL(1)\n")
        code, out, err = _run_cli(["--changed"], packs, repo)
        t.ok("nested is a git repository of its own" in out, "--changed: a nested repository is announced", out + err)
        shutil.rmtree(nested, ignore_errors=True)
        _write(os.path.join(repo, "sub", "g.py"), "BADCALL(1)\nBADCALL(8)\nBADCALL(9)\n")
        code, out, err = _run_cli(["--base=-x", "--changed"], packs, repo)
        t.ok(code == 2 and not out, "--base: a value that looks like an option is refused", repr((code, out)))
        code, out, err = _run_cli(["--changed", "--json"], packs, os.path.join(repo, "sub"))
        t.ok('"path": "g.py"' in out, "--changed from a subdirectory prints paths relative to it", out[:300])
    except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
        t.ok(False, "--changed flow", "could not drive git: %s" % exc)


def _test_contract(t, tmp):
    """Regressions for pack authors and hostile filesystem inputs."""
    packs = _mini_rules(tmp)
    rules, _errors, _names = load_packs(packs)
    base = runpy.run_path(os.path.join(packs, "mini.py"))["RULES"][0]
    for field in ("pattern", "multiline", "paths", "requires", "excludes", "unless"):
        d = dict(base)
        if field == "multiline":
            del d["pattern"]
        d[field] = None
        r, errors = build_rule(d, "mini", "tripwires/mini.py", 0, 0)
        t.ok(r is None and any("field '%s'" % field in e for e in errors),
             "schema: explicit None is rejected for " + field, repr(errors))
    d = dict(base)
    d.pop("pattern")
    d["call"] = {"callee": None, "args_match": None, 1: "unknown", "other": 0}
    d.update({1: "unknown", "other": 0})
    r, errors = build_rule(d, "mini", "tripwires/mini.py", 0, 0)
    t.ok(r is None and all(any("field '%s'" % f in e for e in errors)
                          for f in ("call.callee", "call.args_match", "call.1", "1")),
         "schema: malformed dict keys and call regexes do not crash", repr(errors))
    d = dict(base, unless_near=(r"SAFE", 0))
    r, errors = build_rule(d, "mini", "tripwires/mini.py", 0, 0)
    ctx = FileCtx("a.py", "a.py", "python", "BADCALL(1) # comment\nBADCALL(SAFE)\n")
    t.ok(not errors and [f.line for f in scan_ctx(ctx, [r]).findings] == [1],
         "filters: unless_near accepts zero for the current line")
    d = dict(base, paths=r"^app/", requires=r"\bENABLE\b", excludes=r"\bDISABLE\b", unless=r"\bSAFE\b")
    d["sample_name"] = "app/a.py"
    r, errors = build_rule(d, "mini", "tripwires/mini.py", 0, 0)
    ctx = FileCtx("app/a.py", "app/a.py", "python", "ENABLE\nBADCALL(SAFE)\nBADCALL(2)\n")
    t.ok(not errors and [f.line for f in scan_ctx(ctx, [r]).findings] == [3],
         "filters: paths, requires and unless")
    ctx = FileCtx("app/a.py", "app/a.py", "python", "ENABLE\nDISABLE\nBADCALL(2)\n")
    t.ok(not scan_ctx(ctx, [r]).findings, "filters: excludes skips the file")
    ctx = FileCtx("notes.txt", "notes.txt", None,
                  "SECRETMARK code-mastery: ignore[S11] this is not a comment\n")
    t.ok(not scan_ctx(ctx, rules).suppressed, "suppression: unknown syntax cannot suppress plain text")
    ctx = FileCtx("a.c", "a.c", "c", "BADCALL(1); /* code-mastery: ignore[S1] */ BADCALL(2);\n")
    res = scan_ctx(ctx, rules)
    t.ok(res.invalid and not res.suppressed, "suppression: code after the comment is not a reason")
    specific, _ = build_rule(dict(base, id="mini-specific", rule="S11", level="check"),
                             "mini", "tripwires/mini.py", 0, 0)
    ctx = FileCtx("a.py", "a.py", "python", "BADCALL(SECRETMARK)\n")
    got = scan_ctx(ctx, [rules[3], specific]).findings
    t.ok([f.rule.id for f in got] == ["mini-specific"], "dedup: language-specific CHECK beats universal FIX")
    limited, _ = build_rule(dict(base, max_per_file=1), "mini", "tripwires/mini.py", 0, 0)
    ctx = FileCtx("a.py", "a.py", "python", "BADCALL(1)\nBADCALL(2)\nBADCALL(3)\n")
    res = scan_ctx(ctx, [limited])
    t.ok(len(res.findings) == 1 and any("2 more" in n for n in res.notes),
         "cap: omitted findings are announced")
    d = dict(base)
    d.pop("pattern")
    d["check"] = lambda ctx: [(None, None)]
    file_rule, _ = build_rule(d, "mini", "tripwires/mini.py", 0, 0)
    t.ok(len(scan_ctx(ctx, [file_rule], [(2, 2)]).findings) == 1
         and not scan_ctx(ctx, [file_rule], []).findings, "changed: file-level findings require a changed line")
    ctx = FileCtx("a.py", "a.py", "python", "foo([)])\nfoo((ok), [1])\n")
    t.ok(list(ctx.calls(r"foo")) == [(2, "foo", "(ok), [1]")], "calls: mismatched brackets are not balanced")
    ctx = FileCtx("a.js", "a.js", "javascript", "function f(x = {a: 1}) {\n  run(x);\n}\n")
    t.ok(ctx.block_after(1) == (1, 3), "blocks: dictionary defaults do not open the function body")

    proj = os.path.join(tmp, "contract")
    _write(os.path.join(proj, "deploy.txt"), "#!/usr/bin/env bash\nSECRETMARK\n")
    code, out, err = _run_cli(["contract/deploy.txt", "--json"], packs, tmp)
    obj = json.loads(out)
    t.ok(code == 1 and obj["languages"] == ["shell"], "language: shebang on an unknown extension", err)
    code, out, err = _run_cli(["contract", "--lang", "any", "--json"], packs, tmp)
    t.ok(code == 1 and json.loads(out)["tripwires"] == 1, "language: --lang any selects universal rules", err)
    _write(os.path.join(proj, "late_nul.py"), b"x=1\n" * 2500 + b"\0BADCALL(1)")
    t.ok(read_text(os.path.join(proj, "late_nul.py"))[1] == "binary", "binary: NUL beyond the first 8192 bytes")
    _write(os.path.join(proj, "large.py"), b"x" * (MAX_FILE_BYTES + 1))
    t.ok(read_text(os.path.join(proj, "large.py"))[1] == "too-large", "cap: files above 1 MB are skipped")
    t.ok(skip_reason_for_text("a" * 2500 + "\nb\nc\nd\n# @generated\n") == "generated",
         "generated: fifth-line marker beyond the first 2000 characters")
    _write(os.path.join(proj, "a.py"), "BADCALL(1)\n")
    _write(os.path.join(proj, "b.py"), "BADCALL(2)\n")
    code, out, err = _run_cli(["contract/a.py", "contract/b.py", "--max-files", "1", "--json"], packs, tmp)
    obj = json.loads(out)
    t.ok(obj["scanned"] == 1 and {"path": "contract/b.py", "reason": "file-cap"} in obj["skipped"],
         "cap: every omitted file is listed in JSON", err)
    global MAX_TOTAL_BYTES
    old_cap = MAX_TOTAL_BYTES
    try:
        MAX_TOTAL_BYTES = 12
        code, out, err = _run_cli(["contract/a.py", "contract/b.py", "--json"], packs, tmp)
        obj = json.loads(out)
        t.ok(obj["scanned"] == 1 and obj["skipped"] == [{"path": "contract/b.py", "reason": "byte-cap"}]
             and obj["summary"]["not_scanned_cap"] == 1, "cap: total bytes never exceed the limit", err)
    finally:
        MAX_TOTAL_BYTES = old_cap
    try:
        os.symlink(proj, os.path.join(proj, "loop"))
        code, out, err = _run_cli(["contract/loop", "--json"], packs, tmp)
        obj = json.loads(out)
        t.ok(obj["scanned"] == 0 and obj["skipped"][0]["reason"] == "symlink-dir",
             "filesystem: explicit directory symlinks are never followed", err)
        os.symlink(os.path.join(proj, "missing-target"), os.path.join(proj, "dangling.py"))
        code, out, err = _run_cli(["contract/dangling.py", "--json"], packs, tmp)
        t.ok(code == 2 and json.loads(out)["skipped"][0]["reason"] == "unreadable",
             "filesystem: failed file reads return I/O exit 2", err)
    except (OSError, NotImplementedError, AttributeError) as exc:
        t.ok(False, "filesystem: symlink regressions", str(exc))


_BLOCK_CASES = (
    # (language, text, {line: expected block_after(line)})
    ("javascript", "if (a) {\n x;\n} else {\n y;\n}\np.then(x => {\n a\n}).catch((e) => {\n b;\n});\n"
                   "foo({a: 1});\nfoo({\n a: 1,\n});\n",
     {1: (1, 3), 3: (3, 5), 6: (6, 8), 8: (8, 10), 11: None, 12: None}),
    ("go", "g.Go(func() error {\n return x\n})\ngo func(a map[string]int) {\n}()\nfunc F(\n"
           + "".join(" a%d int,\n" % _i for _i in range(20)) + ") (int, error) {\n return 1\n}\n",
     {1: (1, 3), 4: (4, 5), 6: (27, 29)}),
    ("rust", "spawn(async move {\n x\n});\nv.map(|x| {\n y\n});\nlet s = f(S { a: 1 });\n",
     {1: (1, 3), 4: (4, 6), 7: None}),
    ("typescript", "app.get('/', async (req): Promise<void> => {\n x\n});\n"
                   "function f({a, b}: P, c = '}'): number {\n return 1; }\n", {1: (1, 3), 4: (4, 5)}),
    ("php", "<?php\n$x->each(function ($a) use ($b): int {\n return 1;\n});\n", {2: (2, 4)}),
    ("kotlin", "run({\n x\n})\nlist.forEach { y }\n", {1: (1, 3), 4: (4, 4)}),
    ("java", "void f(int a)\n    throws X\n{\n  a();\n}\n", {1: (3, 5)}),
    ("python", "if a and \\\n   b:\n    x = g(\n  1,\n2)\n    y = \"\"\"\nq\n\"\"\"\n\n# c\n\tz\nw = 1\n"
               "try: pass\nexcept E:\n\n  # c\n  pass", {1: (3, 11), 13: None, 14: (17, 17)}),
)


def _test_regressions(t, tmp):
    """One test for every defect that was found and fixed in this engine."""
    packs = _mini_rules(tmp)
    rules, _errors, _names = load_packs(packs)
    base = runpy.run_path(os.path.join(packs, "mini.py"))["RULES"][0]

    # --- nothing may hang ---
    slow = []
    for lang in sorted(set(LANG_KEYS) - set(["any"])):
        for unit in ('"#{', '"${', '"$(', '"\\(', '$"{', "`${", 'f"{', "/", '"', "<<E\n", "{{", 'a="{{', "("):
            text = (unit * 20000)[:20000]
            t0 = time.process_time()
            code, nostr, _c, _s = make_views(text, lang)
            if time.process_time() - t0 > 1.0 or not len(code) == len(text) == len(nostr):
                slow.append("%s %r" % (lang, unit))
    t.ok(not slow, "lexer: nested or unclosed openers stay linear", "; ".join(slow[:5]))
    for src in (r"(a+)+$", r"(?:x|\w+)*y", r"(\s*\w*)*;", r"(?:\"\"\"|\"\")+x"):
        t.ok(bool(regex_risk(src)), "lint: %s is refused" % src)
    for src in (r"(?:\w+\s*,\s*)*\w+", r"(?:[^,()]|\([^()]*\)){1,300}", r"(?:\w+\.)*\w+", r"\s*(?:ab)+\s*$"):
        t.ok(not regex_risk(src), "lint: %s is accepted" % src, regex_risk(src))
    if _GUARD.enabled:
        def spin(_ctx):
            while True:
                pass
        d = dict(base, id="mini-spin")
        del d["pattern"]
        d["check"] = spin
        r, _e = build_rule(d, "mini", "tripwires/mini.py", 0, 0)
        ctx = FileCtx("a.py", "a.py", "python", "BADCALL(1)\n")
        global RULE_SECONDS, PACK_SECONDS
        saved = RULE_SECONDS, PACK_SECONDS
        try:
            RULE_SECONDS = PACK_SECONDS = 0.3
            strikes = {}
            notes = []
            for _i in range(RULE_STRIKES + 1):
                res = scan_ctx(ctx, [r] + list(rules), None, False, strikes)
                notes.append([n for n in res.notes if "mini-spin" in n])
                t.ok(len(res.findings) == 1, "guard: the other tripwires still run")
            t.ok(all("stopped after" in n[0] for n in notes[:-1]) and not notes[-1],
                 "guard: a runaway tripwire is stopped, named, then switched off", repr(notes))
            loop = os.path.join(tmp, "looppack")
            _write(os.path.join(loop, "loop.py"), "while True:\n    pass\n")
            got = load_packs(loop)
            t.ok(not got[0] and "still running after" in "".join(got[1]), "guard: a pack that never loads", repr(got[1]))
        finally:
            RULE_SECONDS, PACK_SECONDS = saved

    # --- blocks and calls ---
    for lang, text, want in _BLOCK_CASES:
        ctx = FileCtx("x", "x", lang, text)
        got = dict((ln, ctx.block_after(ln)) for ln in want)
        t.ok(got == want, "blocks: %s torture" % lang, "got %r, want %r" % (got, want))
    ctx = FileCtx("x", "x", "python", "foo(a, # )\n " + "b,\n" * 20 + ")\nfoo(\")\", (1, [2]))\nfoo(open, [1)\n"
                  "requests\\\n  .get(u)\nfoo(foo(1), 2)\nfoo(/*")
    got = [(ln, len(args)) for ln, _c, args in ctx.calls(r"foo")]
    t.ok(got[:2] == [(1, 68), (23, 13)] and [g[0] for g in got[2:]] == [27, 27],
         "calls: comments, strings, twenty lines, nesting, unclosed", repr(got))
    t.ok([c[0] for c in ctx.calls(r"\.get")] == [26], "calls: a callee after a line continuation")

    # --- fast paths must agree with the plain per-line search ---
    text = ("x = 1\n" + " " * 900 + "\nBADCALL(1)\ny\nBADCALL(2)  BADCALL(3)\n" + (" " * 79 + "\n") * 40 + "BADCALL(4)\n")
    for pattern in (r"BADCALL\(", r"^BADCALL\(\d\)$", r"^\s*BADCALL", r"badcall|SUS", r"(?<!\s)BADCALL", r"BADCALL\(1\)(?!\s)",
                    r"BADCALL[^x]*$", r"\bBADCALL\b\s*\("):
        r, errors = build_rule(dict(base, pattern=pattern, flags="i"), "mini", "tripwires/mini.py", 0, 0)
        ctx = FileCtx("a.py", "a.py", "python", text)
        want = [i + 1 for i, ln in enumerate(ctx.code_lines) if re.search(pattern, ln, re.I)]
        got = [h[0] for h in rule_hits(r, ctx)] if r is not None else errors
        t.ok(got == want, "matching: %s finds the same lines as a line-by-line search" % pattern, "%r %r" % (got, want))

    # --- suppression ---
    for label, text, want in (
            ("several ids", "BADCALL(1)  # code-mastery: ignore[P11, S1 ,S4] fixed host\n", (0, 1, 0)),
            ("a two-letter reason", "BADCALL(1)  # code-mastery: ignore[S1] ok\n", (1, 0, 1)),
            ("dashes are not a reason", "BADCALL(1)  # code-mastery: ignore[S1] --\n", (1, 0, 1)),
            ("the marker in a string", "BADCALL('# code-mastery: ignore[S1] fixed host')\n", (1, 0, 0)),
            ("a comment behind other code above", "x = 1  # code-mastery: ignore[S1] fixed host\nBADCALL(1)\n", (1, 0, 0))):
        res = scan_ctx(FileCtx("a.py", "a.py", "python", text), rules)
        got = (len(res.findings), len(res.suppressed), len(res.invalid))
        t.ok(got == want, "suppression: " + label, "got %r, want %r" % (got, want))
    js, _e = build_rule(dict(base, langs=["javascript"]), "mini", "tripwires/mini.py", 0, 0)
    res = scan_ctx(FileCtx("a.jsx", "a.jsx", "javascript",
                           "const A = () => (<p>\n {/* code-mastery: ignore[S1] fixed host */}\n {BADCALL(1)}\n</p>);\n"), [js])
    t.ok(len(res.suppressed) == 1, "suppression: a JSX comment alone on the line above")

    # --- the changed-line filter comes before the "one per line" and count caps ---
    limited, _e = build_rule(dict(base, max_per_file=1), "mini", "tripwires/mini.py", 0, 0)
    ctx = FileCtx("a.py", "a.py", "python", "BADCALL(1)\nBADCALL(2)\nBADCALL(3)\n")
    t.ok([f.line for f in scan_ctx(ctx, [limited], [(3, 3)]).findings] == [3],
         "changed: findings on unchanged lines do not use up max_per_file")

    # --- diffs ---
    t.ok(parse_unified_diff("diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1,3 +1,4 @@\n a\n+b\n c\n d\n") == {"x": [(2, 2)]},
         "diff: context lines are not changed lines",
         repr(parse_unified_diff("diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1,3 +1,4 @@\n a\n+b\n c\n d\n")))

    # --- files ---
    proj = os.path.join(tmp, "regress")
    _write(os.path.join(proj, "cr.py"), b"a = 1\rb = 2\nBADCALL(1)\n")
    _write(os.path.join(proj, "mac.py"), b"a = 1\rBADCALL(1)\r")
    _write(os.path.join(proj, "crlf.py"), b"\xef\xbb\xbfa = 1\r\nBADCALL(1)")
    code, out, err = _run_cli(["regress", "--json"], packs, tmp)
    got = sorted((f["path"], f["line"]) for f in json.loads(out)["findings"])
    t.ok(got == [("regress/cr.py", 2), ("regress/crlf.py", 2), ("regress/mac.py", 2)],
         "files: a stray CR does not shift line numbers; CRLF, BOM and classic Mac", repr(got))
    t.ok("\n" not in _display(os.path.join(tmp, "a\nb\x1b[31m.py"), tmp), "files: control characters in a path are escaped")
    t.ok(skip_reason_for_text("# This parser reads generated files\nx = 1\n") is None,
         "generated: prose that mentions generated files is not a marker")
    other = os.path.join(tmp, "elsewhere", "proj2")
    _write(os.path.join(other, "pyproject.toml"), "")
    _write(os.path.join(other, "tests", "helper.py"), "BADCALL(1)\n")
    code, out, err = _run_cli([os.path.join(other, "tests", "helper.py")], packs, proj)
    t.ok(code == 0 and "IN TESTS (1)" in out, "files: test code outside the current directory is still test code", out)
    _write(os.path.join(tmp, "build", "a.py"), "BADCALL(1)\n")
    code, out, err = _run_cli(["build"], packs, tmp)
    t.ok("Note: build is a vendored" in out, "files: a skipped directory named on the command line is announced", out)
    code, out, err = _run_cli([], packs, os.path.join(tmp, "build"))
    t.ok(code == 1 and "a.py:1" in out, "files: the current directory is scanned whatever its name is", out)
    try:
        os.symlink(os.path.join(proj, "gone"), os.path.join(proj, "dead.py"))
        code, out, err = _run_cli(["regress"], packs, tmp)
        t.ok(code == 1 and "I/O error: regress/dead.py (unreadable)" in out,
             "files: an unreadable file met on the way is listed; the exit code still tells about findings", out)
        os.remove(os.path.join(proj, "dead.py"))
    except (OSError, NotImplementedError, AttributeError):
        pass


_SHELL_PACK = r'''
def owner(ctx):
    if ctx.tracked is not False and "debug" not in ctx.rel:
        yield 0, None

def spans(ctx):
    for start, opened, closed in ctx.call_spans(r"\\bsend"):
        if ctx.code[opened] == "(" and ctx.code[closed] == ")" and "\\n" in ctx.code[start:closed]:
            yield ctx.line_of(start), None

BASE = {"level": "fix", "message": "m", "fix": "f", "ref": "references/security.md"}
RULES = [
    dict(BASE, id="emb-pipe", rule="S17", langs=["shell"], embedded=True, pattern=r"\\bcurl\\b[^\\n]{0,80}\\|\\s{0,3}sh\\b",
         bad=["curl x | sh\\n", ("Dockerfile", "FROM a\\nRUN curl x | sh\\n")], good=["curl x\\n", ("k8s/a.yml", "run: curl x | sh\\n")]),
    dict(BASE, id="emb-store", rule="S11", langs=["any"], paths=r"\\.jks$", check=owner, sample_name="s.jks",
         bad=[("a.jks", "x\\n"), ("b/b.jks", "x\\n")], good=[("debug.jks", "x\\n"), ("debug2.jks", "x\\n")]),
    dict(BASE, id="emb-span", rule="S2", langs=["python"], check=spans,
         bad=["send(1,\\n  2)\\n", "send(\\n)\\n"], good=["send(1)\\n", "x = 1\\n"]),
]
'''


def _test_integration(t, tmp):
    """Embedded shell, git-aware rules, helpers, parallel runs, excerpts, skipped copies."""
    packs = os.path.join(tmp, "embpacks")
    _write(os.path.join(packs, "emb.py"), _SHELL_PACK.replace("\\\\", "\\"))
    rules, errors, _names = load_packs(packs)
    t.ok(len(rules) == 3 and not errors, "embedded, call_spans and tracked rules load", repr(errors))

    proj = os.path.join(tmp, "embproj")
    _write(os.path.join(proj, "Dockerfile"),
           "FROM a\n# RUN curl x | sh\nRUN set -e; \\\n    curl x | sh\nRUN <<EOF\nls\ncurl y | sh\nEOF\nCMD [\"curl x | sh\"]\n")
    _write(os.path.join(proj, ".github", "workflows", "ci.yml"),
           "jobs:\n  a:\n    steps:\n      - run: curl x | sh\n      - run: |\n          ls\n          curl y | sh\n"
           "      - shell: python\n        run: |\n          curl z | sh\n      - name: curl x | sh\n")
    _write(os.path.join(proj, "deploy.yml"), "run: curl x | sh\n")

    def got(args, where=proj):
        code, out, err = _run_cli(["--json"] + args, packs, where)
        try:
            return ["%s:%d" % (f["path"], f["line"]) for f in json.loads(out)["findings"]]
        except ValueError:
            return [err]
    want = [".github/workflows/ci.yml:4", ".github/workflows/ci.yml:7", "Dockerfile:4", "Dockerfile:7"]
    t.ok(got([]) == want, "embedded: shell rules see RUN lines and workflow run blocks, with true line numbers", repr(got([])))
    t.ok(got(["--lang", "dockerfile"]) == want[2:], "embedded: --lang dockerfile keeps them", repr(got(["--lang", "dockerfile"])))

    if shutil.which("git") is not None and find_repo_root(tmp) is None:
        repo = os.path.join(tmp, "storerepo")
        for name in ("kept.jks", "ignored.jks"):
            _write(os.path.join(repo, name), b"\x00\x01")
        _write(os.path.join(repo, ".gitignore"), "ignored.jks\n")
        subprocess.run(["git", "init", "-q", repo], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
        t.ok(got([], repo) == ["kept.jks:0"], "tracked: a file that git ignores is not reported", repr(got([], repo)))

    ctx = FileCtx("a.py", "a.py", "python", "send(1,\n  2)\nx = 'send(3)'\n")
    spans = [(ctx.line_of(a), ctx.code[a:c + 1]) for a, _b, c in ctx.call_spans(r"\bsend")]
    t.ok(spans == [(1, "send(1,\n  2)")], "call_spans: offsets of the whole call", repr(spans))
    t.ok([ln for ln, _m in ctx.grep(re.compile(r"send"), "raw")] == [1, 3], "grep: line and match")
    t.ok(ctx.may_match(re.compile(r"send")) and not ctx.may_match(re.compile(r"\bmissing_word\b")), "may_match: literal gate")

    def block(lang, text, line=1):
        return FileCtx("a", "a", lang, text).block_after(line)
    t.ok(block("go", "for i := 0; i < 3; i++ {\n  f()\n}\n") == (2, 2) or block("go", "for i := 0; i < 3; i++ {\n  f()\n}\n") == (1, 3),
         "block_after: Go three-clause loop", repr(block("go", "for i := 0; i < 3; i++ {\n  f()\n}\n")))
    t.ok(block("kotlin", "fun a(x: Int): Int\nfun b() {\n  c()\n}\n") is None, "block_after: a Kotlin function without a body")
    paths = [p for p in ("src/foo_test.cc", "a/__mocks__/x.js", "app/src/androidTest/A.kt", "src/tests.rs", "examples/a.rs",
                         "lib/foo_unittest.cc") if not is_test_path(p)]
    t.ok(not paths, "test paths of C, Rust and Android", repr(paths))
    wrong = [(p, w) for p, w in (("public/plugins/x/a.js", "vendored-lib"), ("web/static/js/jquery-3.7.1.js", "vendored-lib"),
                                 ("storage/framework/views/ab.php", "generated"), ("storage/logs/a.txt", "generated"),
                                 ("src/plugins/a.js", None), ("src/chart_view.js", None), ("static/js/app.js", None))
             if skip_reason_for_path(p) != w]
    t.ok(not wrong, "vendored libraries, compiled views and logs are skipped by path", repr(wrong))
    tree = os.path.join(tmp, "wt")
    _write(os.path.join(tree, ".claude", "worktrees", "x", "run.sh"), "curl x | sh\n")
    code, out, _err = _run_cli([], packs, tree)
    t.ok(code == 0 and ".claude/worktrees holds other git worktrees" in out, "worktree copies are left out and announced", out)
    t.ok(got([".claude/worktrees/x"], tree) == [".claude/worktrees/x/run.sh:1"], "a worktree named on the command line is scanned")

    nostr = [make_views(text, lang)[1] for lang, text in (
        ("dart", "a('x $NAME1 y');\n"), ("kotlin", 'a("x $NAME1 y")\n'), ("elixir", '~s(a #{NAME1} b)\n'),
        ("sql", "SELECT E'a\\'b', NAME1;\n"))]
    t.ok(all("NAME1" in v for v in nostr), "lexer: names inside Dart, Kotlin, Elixir and SQL strings stay visible", repr(nostr))

    rule = next(r for r in rules if r.id == "emb-pipe")
    value = "hunter2" + "Zq81x"
    lines = ("password = '%s'" % value, "curl -u a:%s http://b" % value, "psql postgres://u:%s@h/db" % value,
             "Authorization: Bearer %s" % value, 'x("%s")' % (value * 3))
    leaks = [ln for ln in lines if value in _excerpt(ln, rule) and "-u a:" not in ln]
    t.ok(not leaks and "$user_id" in _excerpt('q("SELECT $user_id")', rule), "excerpts: secret-like values are redacted", repr(leaks))

    many = os.path.join(tmp, "many")
    for i in range(PARALLEL_FILES + 20):
        _write(os.path.join(many, "d%d" % (i % 7), "f%03d.sh" % i), "ls\n" + ("curl x | sh\n" if i % 9 == 0 else ""))
    first = _run_cli(["--json"], packs, many)
    global JSON_SKIPPED
    kept = JSON_SKIPPED
    try:
        JSON_SKIPPED = 5
        obj = json.loads(_run_cli(["--json", "--max-files", "1"], packs, many)[1])
    finally:
        JSON_SKIPPED = kept
    t.ok(len(obj["skipped"]) == 5 and obj["summary"]["skipped_not_listed"] == PARALLEL_FILES + 14
         and obj["summary"]["not_scanned_cap"] == PARALLEL_FILES + 19, "json: a long skipped list is cut and counted")
    global _workers
    saved = _workers
    try:
        _workers = lambda jobs: 1
        second = _run_cli(["--json"], packs, many)
    finally:
        _workers = saved
    t.ok(first[0] == second[0] == 1 and first[1] == second[1], "a parallel run and a sequential run print the same report")


def self_test(out, pack_dir, only_pack=None):
    """Engine unit tests plus, for every pack: load, schema, samples, regex timing."""
    t = _Tally(out)
    tmp = tempfile.mkdtemp(prefix="code-mastery-self-check-")
    _GUARD.__enter__()
    try:
        if only_pack:
            names = [n.strip() for n in only_pack.split(",") if n.strip()]
        else:
            names = list_packs(pack_dir)
            _test_views(t)
            _test_units(t, tmp)
            _test_loader(t, tmp)
            _test_cli(t, tmp)
            _test_git(t, tmp)
            _test_contract(t, tmp)
            _test_regressions(t, tmp)
            _test_integration(t, tmp)
        for name in names:
            _pack_tests(t, pack_dir, name, tmp)
        if not only_pack and names:
            _rules, errors, _n = load_packs(pack_dir)
            dups = [e for e in errors if "duplicate, already defined" in e]
            for e in dups:
                t.ok(False, e)
            if not dups:
                t.ok(True, "tripwire ids are unique across packs")
    finally:
        _GUARD.__exit__()
        shutil.rmtree(tmp, ignore_errors=True)
    out.write("self-test: %d passed, %d failed\n" % (t.passed, t.failed))
    return 0 if t.failed == 0 else 1


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------

def _csv(value):
    return [x.strip() for x in (value or "").split(",") if x.strip()]


def build_parser():
    p = argparse.ArgumentParser(
        prog="self_check.py",
        description="code-mastery step 5a: tripwires for mechanical security and performance mistakes.",
        epilog="Exit codes: 0 = no FIX finding (with --strict: no finding), 1 = findings, 2 = usage or I/O error. "
               "Suppress one finding with a comment: code-mastery: ignore[S1] reason")
    p.add_argument("paths", nargs="*", metavar="PATHS", help="files or directories (default: current directory)")
    p.add_argument("--changed", action="store_true",
                   help="scan only files changed in the git working tree; report only changed lines")
    p.add_argument("--base", metavar="REF", help="with --changed: compare against merge-base(REF, HEAD)")
    p.add_argument("--all-lines", action="store_true", help="with --changed: report every line of the changed files")
    p.add_argument("--rules", metavar="LIST", help="only these canonical IDs (S1, P11) or tripwire ids")
    p.add_argument("--lang", metavar="LIST", help="only these language keys")
    p.add_argument("--strict", action="store_true", help="exit 1 on any finding, not only FIX")
    p.add_argument("--include-tests", action="store_true", help="count findings in test code")
    p.add_argument("--show-suppressed", action="store_true", help="list suppressed findings")
    p.add_argument("--json", action="store_true", help="print one JSON object")
    p.add_argument("--list-rules", action="store_true", help="print every tripwire and exit")
    p.add_argument("--self-test", action="store_true", help="test the engine and the packs")
    p.add_argument("--pack", metavar="NAME", help="only this rule pack (file name without .py)")
    p.add_argument("--max-files", metavar="N", type=int, default=DEFAULT_MAX_FILES,
                   help="scan at most N files (default %d); a run also stops at %d MB of text"
                   % (DEFAULT_MAX_FILES, MAX_TOTAL_BYTES // (1024 * 1024)))
    return p


def main(argv=None, out=None, err=None, pack_dir=None, cwd=None):
    out = out or sys.stdout
    err = err or sys.stderr
    pack_dir = pack_dir or PACK_DIR
    args = build_parser().parse_args(argv)
    if args.self_test:
        return self_test(out, pack_dir, args.pack)
    try:
        only = None
        if args.pack:
            only = set(_csv(args.pack))
            have = list_packs(pack_dir)
            for name in sorted(only):
                if name not in have:
                    raise UsageError("no such pack: tripwires/%s.py (available: %s)"
                                     % (name, ", ".join(have) or "none"))
        rules, errors, names = load_packs(pack_dir, only)
        if not names:
            errors.append("tripwires/: no rule pack found in %s" % pack_dir)
        if args.rules:
            wanted = set()
            ids = dict((r.id.lower(), r.id) for r in rules)
            for item in _csv(args.rules):
                if item.upper() in CANON_ORDER:
                    wanted.add(item.upper())
                elif item.lower() in ids:
                    wanted.add(ids[item.lower()])
                else:
                    raise UsageError("unknown rule or tripwire id: %s (see --list-rules)" % item)
            rules = [r for r in rules if r.rule in wanted or r.id in wanted]
        langs = None
        if args.lang:
            langs = set(_csv(args.lang))
            for lg in sorted(langs):
                if lg not in LANG_KEYS:
                    raise UsageError("unknown language key: %s (known: %s)"
                                     % (lg, ", ".join(LANG_KEYS)))
            rules = [r for r in rules if r.any or (r.langs & langs) or (r.embedded and langs & EMBED_LANGS)]
        if args.list_rules:
            out.write(format_rule_list(rules))
            for e in errors:
                out.write("pack error: %s\n" % e)
            return 0
        if args.max_files < 1:
            raise UsageError("--max-files must be 1 or more")
        opts = Options(paths=list(args.paths), changed=bool(args.changed or args.base), base=args.base,
                       all_lines=args.all_lines, langs=langs, strict=args.strict,
                       include_tests=args.include_tests, show_suppressed=args.show_suppressed,
                       max_files=args.max_files, cwd=cwd)
        rep = run_scan(opts, rules, errors)
    except UsageError as exc:
        err.write("self_check: %s\n" % exc)
        return 2
    try:
        out.write(format_json(rep, opts) if args.json else format_text(rep, opts))
        out.flush()
    except OSError:       # the reader closed the pipe ("| head")
        return rep.exit_code
    return rep.exit_code


def _entry():
    """Command-line entry: never a traceback for an odd terminal or a closed pipe."""
    for stream in (sys.stdout, sys.stderr):
        try:      # a path that is not valid UTF-8, or a console that is not
            stream.reconfigure(errors="backslashreplace")
        except (AttributeError, ValueError, OSError):
            pass
    code = 2
    try:
        code = main()
        sys.stdout.flush()
    except KeyboardInterrupt:
        sys.stderr.write("self_check: interrupted\n")
    except OSError:
        pass
    try:
        sys.stdout.flush()
    except OSError:       # keep the interpreter from reporting the closed pipe at exit
        os.dup2(os.open(os.devnull, os.O_WRONLY), 1)
    sys.exit(code)


if __name__ == "__main__":
    _entry()
