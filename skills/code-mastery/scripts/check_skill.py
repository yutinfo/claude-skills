#!/usr/bin/env python3
"""Lint the code-mastery skill itself: structure, links, rule IDs, limits.

Purpose
    A maintenance tool. It reads SKILL.md, MAINTAINING.md, README.md,
    references/**/*.md and scripts/**/*.md and reports what breaks the rules
    in MAINTAINING.md. It never opens a file under evals/ (it only lists that
    directory) and it writes nothing.

Usage
    python3 check_skill.py [SKILL_DIR] [--strict] [--json] [--self-test]

    SKILL_DIR   the skill folder (default: the parent of this scripts folder)
    --strict    warnings also make the exit code 1
    --json      machine-readable report on stdout
    --self-test build a miniature skill in a temp directory, break it in
                every way the checks describe, and verify each finding

Output
    One line per finding, sorted by file and line:
        path:line: ERROR code: message
        path:line: WARN code: message
    then a line about path mentions, then one summary line.

Finding codes
    fm-start fm-key fm-name fm-name-format fm-description body-length
    rule-missing rule-duplicate rule-name rule-id
    path-missing link-missing link-anchor
    fence-unclosed comment-unclosed fence-tag fence-lang table-cells non-latin
    not-utf8 vague
    heading-duplicate ref-unlisted ref-missing length-max length-min
    toc-missing lang-h1 lang-baseline lang-checked-date lang-section-missing
    lang-section-order lang-extra-section lang-name-mismatch lang-security-table
    lang-performance-table lang-checklist-count topic-h1 topic-read-when
    topic-checklist block-long bad-without-good script-missing script-syntax
    script-header evals-structure stray-file file-unreadable cap

    stray-file: .DS_Store, __pycache__, editor backups, logs, build output. They
    are shipped with the skill when the folder is copied; delete them.

Exit codes
    0  ran; no ERROR (and, with --strict, no WARN)
    1  ran; at least one ERROR (or one WARN with --strict)
    2  usage or I/O error (SKILL_DIR missing, no SKILL.md)
"""

from __future__ import annotations

import argparse
import fnmatch
import html
import io
import json
import os
import re
import shutil
import stat
import sys
import tempfile
import time
import unicodedata
import warnings
from urllib.parse import unquote

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_SKILL = os.path.dirname(SCRIPT_DIR)

SKIP_DIRS = frozenset(
    """node_modules vendor target dist build out .git .hg .svn .venv venv env
    __pycache__ .tox .mypy_cache .pytest_cache .ruff_cache .next .nuxt
    .svelte-kit .turbo .cache Pods DerivedData .gradle .dart_tool .pub-cache
    _build deps coverage .terraform .idea .vscode bower_components
    site-packages evals""".split()
)
MAX_FILES = 500  # Markdown files read in one run
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_EVAL_DIRS = 500
MAX_ENTRIES = 20000  # directory entries looked at when searching for stray files

# Files and folders that no one meant to ship with the skill.
STRAY_FILES = (
    ".DS_Store", "._*", "Thumbs.db", "desktop.ini", "*.pyc", "*.pyo", "*.swp", "*.swo", "*~",
    "*.orig", "*.rej", "*.bak", "*.tmp", "*.log", "nohup.out", ".coverage", "*.profraw")
STRAY_DIRS = SKIP_DIRS - frozenset(["evals", ".git", ".hg", ".svn"])
# An eval case may hold a fixture project with its own vendor/ or build/ folder.
STRAY_DIRS_IN_EVALS = frozenset(
    "__pycache__ node_modules .pytest_cache .mypy_cache .ruff_cache .venv".split())

ERROR, WARN = "ERROR", "WARN"

FRONTMATTER_KEYS = frozenset(
    ["name", "description", "license", "allowed-tools", "metadata", "compatibility"]
)
S_MAX, P_MAX = 20, 16
PERCENTILES = frozenset(["P50", "P75", "P90", "P95", "P99"])

BASE_TAGS = frozenset(
    """python ts tsx js jsx go rust php java kotlin ruby csharp swift c cpp dart
    elixir bash sh sql yaml json toml text markdown html xml dockerfile hcl ini
    diff erb heex blade twig graphql proto nginx properties groovy make cmake
    powershell""".split()
)

VAGUE = [
    ("consider", re.compile(r"\bconsider\b", re.I)),
    ("where appropriate", re.compile(r"\bwhere\s+appropriate\b", re.I)),
    ("when appropriate", re.compile(r"\bwhen\s+appropriate\b", re.I)),
    ("as appropriate", re.compile(r"\bas\s+appropriate\b", re.I)),
    ("as needed", re.compile(r"(?<!\bfar )\bas\s+needed\b", re.I)),
    ("if necessary", re.compile(r"\bif\s+necessary\b", re.I)),
    ("might want to", re.compile(r"\bmight\s+want\s+to\b", re.I)),
    ("should probably", re.compile(r"\bshould\s+probably\b", re.I)),
    ("etc.", re.compile(r"\betc\.", re.I)),
]

LANG_MIN, LANG_MAX = 320, 460
TOPIC_MIN, TOPIC_MAX = 250, 460
PLAYBOOKS_MAX = 540
TOC_OVER = 150  # a reference file longer than this needs a table of contents
TOC_WINDOW = 40
TOC_LINKS = 4
READ_WHEN_WINDOW = 12
BLOCK_MAX = 45
CHECKLIST_MIN, CHECKLIST_MAX = 10, 12
REQUIRED_SCRIPTS = ("detect_stack.py", "self_check.py", "check_skill.py", "check_snippets.py")

LANG_SECTIONS = [
    ("Orient", lambda t: t == "orient"),
    ("Security rules in <X>", lambda t: t.startswith("security rules in ")),
    ("Performance rules in <X>", lambda t: t.startswith("performance rules in ")),
    ("Concurrency model", lambda t: t == "concurrency model"),
    ("Errors and resources", lambda t: t == "errors and resources"),
    ("Frameworks and architecture fit", lambda t: t == "frameworks and architecture fit"),
    ("Verify", lambda t: t == "verify"),
    ("Checklist", lambda t: t == "checklist"),
]
FRAMEWORKS_SLOT = 5
SHELL_ALTERNATIVE = "structure and tooling"

# ---------------------------------------------------------------------------
# Markdown model
# ---------------------------------------------------------------------------

# An opening fence may sit inside block quotes and list items, also on the line
# of the list marker itself ("- ```python"). check_snippets.py has the same rules.
FENCE_RE = re.compile(
    r"^(?P<indent>(?:[ \t>]|(?:[-*+]|\d{1,9}[.)])[ \t])*)(?P<fence>`{3,}|~{3,})(?P<info>.*)$"
)
FENCE_CLOSE_RE = re.compile(r"^(?P<indent>[ \t>]*)(?P<fence>`{3,}|~{3,})[ \t]*$")
COMMENT_OPEN_RE = re.compile(r"^ {0,3}<!--")
SETEXT_RE = re.compile(r"^ {0,3}(=+|-+)[ \t]*$")
HEADING_RE = re.compile(r"^ {0,3}(#{1,6})(?:[ \t]+(.*?))?(?:[ \t]+#+)?[ \t]*$")
DELIM_ROW_RE = re.compile(r"^\|?[ \t]*:?-+:?[ \t]*(\|[ \t]*:?-+:?[ \t]*)*\|?$")
LIST_ITEM_RE = re.compile(r"^(?:[-*+]|\d+[.)])[ \t]+")
CONTAINER_RE = re.compile(r"^[ \t]*(?:>[ \t]?)*[ \t]*")
BLOCK_START_RE = re.compile(r"^(#{1,6}[ \t]|>|```|~~~|(?:[-*+]|\d+[.)])[ \t]|<)")
# Only the "](target)" part: the link text may start on the line before.
INLINE_LINK_RE = re.compile(
    r"\]\(\s*(<[^>]*>|[^()\s]*(?:\([^()\s]*\)[^()\s]*)*)(?:\s+(?:\"[^\"]*\"|'[^']*'))?\s*\)")
REF_DEF_RE = re.compile(r"^ {0,3}\[(?!\^)([^\]]+)\]:[ \t]*(<[^>]*>|\S+)")  # "[^1]:" is a footnote
ANCHOR_ATTR_RE = re.compile(r"<[a-zA-Z][^<>]{0,300}?\b(?:id|name)\s*=\s*[\"']([^\"']+)[\"']")
RULE_ID_RE = re.compile(r"(?<![A-Za-z0-9_])([SP])(\d{1,2})(?![A-Za-z0-9_])")
RULE_ROW_RE = re.compile(r"^\|[ \t]*([SP])(\d{1,2})[ \t]*\|(.*)$")
PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:references|scripts)/"
    r"(?:[A-Za-z0-9_.<>*@+\-/]|\{[^{}\s]{0,200}\}){0,200}\.(?:md|py)(?![A-Za-z0-9_/-])"
)
# What may stand directly before it: "<skill>/", "$DIR/", "app/", "**".
PATH_PREFIX_RE = re.compile(r"(?:[A-Za-z0-9_.<>$~@+*\-/]|\{[^{}\s]{0,200}\}){0,200}\Z")
PATH_ANCHOR_RE = re.compile(r"#([A-Za-z0-9_-]+)")
BARE_MD_RE = re.compile(r"^[\s`*_]*([A-Za-z0-9_.+-]+\.md)[\s`*_]*$")
# "BAD:", "GOOD:", and the qualified forms "GOOD (PostgreSQL):", "BAD (legacy):"
BAD_RE = re.compile(r"\bBAD(?:[ \t]*\([^)\n]*\))?[ \t]*:")
GOOD_RE = re.compile(r"\bGOOD(?:[ \t]*\([^)\n]*\))?[ \t]*:")
QUOTED_RE = re.compile(u"\"[^\"\n]{0,200}\"|\u201c[^\u201d\n]{0,200}\u201d")
TOC_LINE_RE = re.compile(r"^[\s*_#>-]*(table of )?contents\b", re.I)
CHECKED_RE = re.compile(r"\bchecked\s+20\d\d-(0[1-9]|1[0-2])\b", re.I)
TREE_CHARS = (u"\u251c", u"\u2514", u"\u2502")
TREE_ENTRY_RE = re.compile(r"^[\w.@+\-\[\]()*<>{}/]+$")
TREE_COMMENT_RE = re.compile(r"\s+(#|//|<-|--|\u2190|\u2192|\u2014).*$")


class Fence(object):
    __slots__ = ("open", "close", "info", "tag", "body", "inner")

    def __init__(self, open_line, info):
        self.open = open_line  # 1-based line of the opening fence
        self.close = None  # 1-based line of the closing fence, None when unclosed
        self.info = info
        self.tag = info.split()[0] if info.split() else ""
        self.body = []
        self.inner = None  # line of another opening fence found inside the block


class Table(object):
    __slots__ = ("line", "header", "rows", "delim_cells")

    def __init__(self, line, header, delim_cells):
        self.line = line  # 1-based line of the header row
        self.header = header  # list of cell strings
        self.delim_cells = delim_cells
        self.rows = []  # [(line, cells)]


class Doc(object):
    def __init__(self, rel, text):
        self.rel = rel
        self.text = text
        self.lines = [ln.rstrip("\r") for ln in text.split("\n")]
        if self.lines and self.lines[-1] == "":
            self.lines.pop()
        self.nlines = len(self.lines)
        self.fm_end = 0  # number of frontmatter lines, including both "---"
        self.fm_closed = True
        self._frontmatter()
        self.fences = []
        self.fence_of = [None] * self.nlines  # per line: the Fence it is in
        self.comment = [False] * self.nlines  # per line: inside an HTML comment block
        self.comment_open = None  # line of an HTML comment that never ends
        self._fences()
        self.headings = []  # (line, level, plain text, slug)
        self.anchors = set()
        self._headings()
        self.tables = []
        self.table_lines = set()  # 0-based indexes of every line of a table
        self._tables()
        self.masked = [""] * self.nlines  # prose lines without their code spans
        self._mask()

    # -- structure ----------------------------------------------------------

    def _frontmatter(self):
        if not self.lines or self.lines[0].strip() != "---":
            return
        for i in range(1, self.nlines):
            if self.lines[i].strip() == "---":
                self.fm_end = i + 1
                return
        self.fm_closed = False

    def _fences(self):
        i = self.fm_end
        while i < self.nlines:
            if COMMENT_OPEN_RE.match(self.lines[i]):
                # a fence, heading or table inside <!-- ... --> is not rendered
                j = i
                while j < self.nlines and "-->" not in self.lines[j][4 if j == i else 0:]:
                    self.comment[j] = True
                    j += 1
                if j < self.nlines:
                    self.comment[j] = True
                else:
                    self.comment_open = i + 1
                i = j + 1
                continue
            m = FENCE_RE.match(self.lines[i])
            if not m or (m.group("fence")[0] == "`" and "`" in m.group("info")):
                i += 1
                continue
            fence, indent = m.group("fence"), m.group("indent")
            f = Fence(i + 1, m.group("info").strip())
            self.fence_of[i] = f
            j = i + 1
            while j < self.nlines:
                line = self.lines[j]
                if ">" in indent and not line.lstrip().startswith(">"):
                    j -= 1  # the block quote ended, and the open block with it
                    break
                self.fence_of[j] = f
                if closes_fence(line, fence, indent):
                    f.close = j + 1
                    break
                m2 = FENCE_RE.match(line) if f.inner is None else None
                if (m2 and m2.group("fence").startswith(fence) and m2.group("info").split()
                        and m2.group("info").split()[0].split(",")[0].lower() in BASE_TAGS
                        and fence_width(m2.group("indent")) <= fence_width(indent) + 3):
                    f.inner = j + 1
                f.body.append(line)
                j += 1
            self.fences.append(f)
            i = j + 1

    def is_prose(self, idx):
        """True for a line outside the frontmatter, fenced blocks and HTML comments."""
        return idx >= self.fm_end and self.fence_of[idx] is None and not self.comment[idx]

    def _headings(self):
        seen = {}
        for i in range(self.fm_end, self.nlines):
            if not self.is_prose(i):
                continue
            line = self.lines[i]
            for m in ANCHOR_ATTR_RE.finditer(line):
                self.anchors.add(m.group(1))
            m = HEADING_RE.match(line)
            lineno = i + 1
            if m:
                level, raw = len(m.group(1)), m.group(2) or ""
            elif SETEXT_RE.match(line) and self._paragraph_line(i - 1):
                # "Title" underlined with === or ---: the whole paragraph is the heading
                k = i - 1
                while self._paragraph_line(k - 1):
                    k -= 1
                level = 1 if "=" in line else 2
                raw, lineno = " ".join(ln.strip() for ln in self.lines[k:i]), k + 1
            else:
                continue
            text = plain_text(raw)
            base = slug_base(text)
            n = seen.get(base, 0)
            seen[base] = n + 1
            slug = base if n == 0 else "%s-%d" % (base, n)
            self.headings.append((lineno, level, text, slug))
            self.anchors.add(slug)

    def _paragraph_line(self, i):
        if i < self.fm_end or not self.is_prose(i):
            return False
        line = self.lines[i]
        return bool(line.strip()) and not line.startswith(("    ", "\t")) \
            and not BLOCK_START_RE.match(line.lstrip()) and not line.lstrip().startswith("|") \
            and not SETEXT_RE.match(line)

    def _tables(self):
        i = self.fm_end + 1
        while i < self.nlines:
            if not (self.is_prose(i) and self.is_prose(i - 1)):
                i += 1
                continue
            delim = strip_container(self.lines[i])
            head = strip_container(self.lines[i - 1])
            if not ("-" in delim and DELIM_ROW_RE.match(delim) and "|" in head
                    and ("|" in delim)):
                i += 1
                continue
            table = Table(i, split_cells(head), len(split_cells(delim)))
            j = i + 1
            while j < self.nlines and self.is_prose(j):
                row = strip_container(self.lines[j])
                if not row.strip() or BLOCK_START_RE.match(row):
                    break
                table.rows.append((j + 1, split_cells(row)))
                j += 1
            self.tables.append(table)
            self.table_lines.update(range(i - 1, j))
            i = j

    def _mask(self):
        """Blank out code spans. A span may continue on the next line of its paragraph."""
        i = self.fm_end
        while i < self.nlines:
            if not self.is_prose(i):
                i += 1
                continue
            j = i + 1
            if i not in self.table_lines and not HEADING_RE.match(self.lines[i]):
                while (j < self.nlines and self.is_prose(j) and self.lines[j].strip()
                       and j not in self.table_lines
                       and not BLOCK_START_RE.match(self.lines[j].lstrip())):
                    j += 1
            self.masked[i:j] = mask_code_spans("\n".join(self.lines[i:j])).split("\n")
            i = j

    def section(self, heading_index):
        """(first_line, last_line), 1-based inclusive, of the section a heading opens."""
        line, level = self.headings[heading_index][0], self.headings[heading_index][1]
        end = self.nlines
        for h in self.headings[heading_index + 1:]:
            if h[1] <= level:
                end = h[0] - 1
                break
        return line, end


def fence_width(indent):
    """Columns between the last block-quote marker and the fence."""
    return len(indent.rsplit(">", 1)[-1].expandtabs(4))


def closes_fence(line, fence, indent):
    """True when line closes the block that `indent + fence` opened.

    The closing fence uses the same character, is at least as long, has no
    info string, sits in the same block quote and is indented by at most three
    more columns; a deeper one is content.
    """
    m = FENCE_CLOSE_RE.match(line)
    return bool(m and m.group("fence").startswith(fence)
                and m.group("indent").count(">") == indent.count(">")
                and fence_width(m.group("indent")) <= fence_width(indent) + 3)


def strip_container(line):
    """Drop leading indentation and block-quote markers."""
    return line[CONTAINER_RE.match(line).end():]


def split_cells(row):
    """Cells of a table row the way GitHub splits it.

    A pipe splits a cell even inside a code span; only a pipe with a backslash
    directly before it is literal (also after two backslashes: GitHub's scanner
    takes the longest match). One leading and one trailing pipe are not cells.
    """
    s = row.strip()
    if s.startswith("|"):
        s = s[1:]
    cells, cur, i = [], [], 0
    while i < len(s):
        c = s[i]
        if c == "\\" and s.startswith("|", i + 1):
            cur.append(s[i:i + 2])
            i += 2
            continue
        if c == "|":
            cells.append("".join(cur))
            cur = []
        else:
            cur.append(c)
        i += 1
    last = "".join(cur)
    if last.strip() or not cells:
        cells.append(last)
    return cells


def mask_code_spans(line):
    """Replace inline code spans with spaces (same length, newlines kept)."""
    out = []
    for text, is_code in code_span_parts(line):
        out.append(re.sub(r"[^\n]", " ", text) if is_code else text)
    return "".join(out)


def code_span_parts(line):
    """Split into [(text, is_code)]; a code part includes its backticks."""
    parts, out, i, n = [], [], 0, len(line)
    while i < n:
        if line[i] == "\\" and line.startswith("`", i + 1):
            out.append(line[i:i + 2])  # an escaped backtick opens nothing
            i += 2
            continue
        if line[i] != "`":
            out.append(line[i])
            i += 1
            continue
        j = i
        while j < n and line[j] == "`":
            j += 1
        run = j - i
        k = j
        close = -1
        while k < n:
            if line[k] == "`":
                e = k
                while e < n and line[e] == "`":
                    e += 1
                if e - k == run:
                    close = e
                    break
                k = e
            else:
                k += 1
        if close < 0:
            out.append(line[i:j])
            i = j
        else:
            parts.append(("".join(out), False))
            parts.append((line[i:close], True))
            out = []
            i = close
    parts.append(("".join(out), False))
    return parts


def plain_text(md):
    """Heading or cell text without inline Markdown. Code spans are kept literally."""
    codes, out = [], []
    for text, is_code in code_span_parts(md):
        if is_code:
            codes.append(text.strip("`").strip())
            text = u"\ue000%d\ue001" % (len(codes) - 1)
        out.append(text)
    s = "".join(out)
    s = re.sub(r"!\[([^\[\]]*)\]\([^()]{0,500}\)", r"\1", s)
    s = re.sub(r"\[((?:[^\[\]]|\[[^\[\]]*\])*)\]\([^()]{0,500}\)", r"\1", s)
    s = re.sub(r"\[([^\]]+)\]\[[^\]]*\]", r"\1", s)
    s = re.sub(r"<[A-Za-z/][^<>]*>", "", s)
    s = s.replace("**", "").replace("~~", "")
    s = re.sub(r"(?<![A-Za-z0-9*])\*([^*\s][^*]*?)\*(?![A-Za-z0-9*])", r"\1", s)
    s = s.replace("*", "") if s.count("*") % 2 == 0 and "*" in s else s
    s = re.sub(r"(?<![A-Za-z0-9_])_+([^_]+?)_+(?![A-Za-z0-9_])", r"\1", s)
    s = html.unescape(s.replace("\\", ""))
    s = re.sub(u"\ue000(\\d+)\ue001", lambda m: codes[int(m.group(1))], s)
    return s.strip()


def slug_base(text):
    """GitHub heading slug before duplicate numbering.

    Lower-case; drop everything that is not a letter, mark, digit, underscore,
    hyphen or space; each space becomes one hyphen (runs are not collapsed, so
    "A - B" with an em dash gives "a--b").
    """
    out = []
    for ch in text.strip().lower():
        if ch in "- ":
            out.append("-" if ch == " " else ch)
            continue
        cat = unicodedata.category(ch)
        if cat[0] in "LM" or cat in ("Nd", "Nl", "Pc"):
            out.append(ch)
    return "".join(out)


def foreign_script(ch):
    """Script name of a non-Latin letter or digit, or None."""
    if ord(ch) < 0x250 or 0x2100 <= ord(ch) <= 0x214F:  # Latin; letterlike symbols
        return None
    cat = unicodedata.category(ch)
    if cat[0] not in "LM" and cat != "Nd":
        return None
    name = unicodedata.name(ch, "")
    if not name or name.startswith(("LATIN", "COMBINING", "MODIFIER", "FULLWIDTH LATIN", "FULLWIDTH DIGIT",
                                    "VARIATION", "ZERO WIDTH", "SUPERSCRIPT", "SUBSCRIPT",
                                    "DOUBLE-STRUCK", "SCRIPT ", "MATHEMATICAL")):
        return None
    return name.split(" ")[0].capitalize()


# ---------------------------------------------------------------------------
# The linter
# ---------------------------------------------------------------------------


class UsageError(Exception):
    pass


class Linter(object):
    def __init__(self, skill_dir):
        self.root = os.path.abspath(skill_dir)
        self.name = os.path.basename(self.root.rstrip(os.sep))
        self.findings = []  # (rel, line, level, code, message)
        self.docs = {}  # rel -> Doc
        self.order = []  # rels in report order
        self.mentions_checked = 0
        self.mentions_skipped = 0
        self.files_read = 0
        self.listings = {}  # folder -> set of entry names

    def add(self, rel, line, level, code, message):
        self.findings.append((rel, int(line or 1), level, code, message))

    # -- reading ------------------------------------------------------------

    def read(self, rel):
        path = os.path.join(self.root, rel.replace("/", os.sep))
        try:
            st = os.stat(path)
            if not stat.S_ISREG(st.st_mode):
                return None, "not a regular file"
            if st.st_size > MAX_FILE_BYTES:
                return None, "larger than %d bytes" % MAX_FILE_BYTES
            with open(path, "rb") as fh:
                raw = fh.read(MAX_FILE_BYTES + 1)
        except OSError as exc:
            return None, "unreadable (%s)" % (exc.strerror or exc.__class__.__name__)
        if b"\x00" in raw:
            return None, "binary file"
        return raw.decode("utf-8", errors="replace"), None

    def walk_error(self, exc):
        rel = os.path.relpath(getattr(exc, "filename", None) or self.root, self.root)
        self.add(rel.replace(os.sep, "/"), 1, ERROR, "file-unreadable",
                 "cannot list the directory (%s)" % (exc.strerror or exc.__class__.__name__))

    def exists(self, full):
        """os.path.exists, but the spelling must match in upper and lower case.

        macOS and Windows find 'API-design.md' for api-design.md; Linux does not.
        """
        if not os.path.exists(full):
            return False
        rel = os.path.relpath(full, self.root)
        folder = self.root
        for part in rel.split(os.sep):
            if part in ("", ".", ".."):
                if part == "..":
                    return True  # outside the skill: existence is all we can ask
                continue
            if folder not in self.listings:
                try:
                    names = os.listdir(folder)
                except OSError:
                    return True
                self.listings[folder] = set(unicodedata.normalize("NFC", n) for n in names)
            if unicodedata.normalize("NFC", part) not in self.listings[folder]:
                return False
            folder = os.path.join(folder, part)
        return True

    def walk(self, sub, suffixes):
        """Sorted relative paths under root/sub. Directory symlinks are not followed."""
        base = os.path.join(self.root, sub)
        found = []
        if not os.path.isdir(base):
            return found
        for dirpath, dirnames, filenames in os.walk(base, onerror=self.walk_error,
                                                    followlinks=False):
            dirnames[:] = sorted(
                d for d in dirnames
                if d not in SKIP_DIRS and not d.startswith(".")
                and not os.path.islink(os.path.join(dirpath, d)))
            for name in sorted(filenames):
                if name.startswith("."):
                    continue
                if suffixes and not name.lower().endswith(suffixes):
                    continue
                rel = os.path.relpath(os.path.join(dirpath, name), self.root)
                found.append(rel.replace(os.sep, "/"))
        return found

    def load(self):
        rels = [r for r in ("SKILL.md", "MAINTAINING.md", "README.md")
                if os.path.isfile(os.path.join(self.root, r))]
        rels += self.walk("references", (".md",))
        rels += self.walk("scripts", (".md",))
        if len(rels) > MAX_FILES:
            self.add("SKILL.md", 1, WARN, "cap",
                     "file cap hit: %d Markdown files beyond the first %d were not read"
                     % (len(rels) - MAX_FILES, MAX_FILES))
            rels = rels[:MAX_FILES]
        for rel in rels:
            text, reason = self.read(rel)
            if text is None:
                self.add(rel, 1, ERROR, "file-unreadable", "not read: %s" % reason)
                continue
            self.docs[rel] = Doc(rel, text)
            self.order.append(rel)
            if u"\ufffd" in text:
                self.add(rel, text[:text.index(u"\ufffd")].count("\n") + 1, WARN, "not-utf8",
                         "a byte here is not valid UTF-8 (or is U+FFFD, the replacement character)")
        self.files_read = len(self.order)

    # -- 1. frontmatter -----------------------------------------------------

    def check_frontmatter(self):
        doc = self.docs["SKILL.md"]
        rel = "SKILL.md"
        if doc.fm_end == 0:
            why = "the frontmatter is never closed by a second '---' line" if not doc.fm_closed \
                else "the file does not start with a '---' frontmatter line"
            self.add(rel, 1, ERROR, "fm-start", why)
            return
        keys = {}  # key -> (line, value, continuation line count)
        last = None
        for i in range(1, doc.fm_end - 1):
            line = doc.lines[i]
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            m = re.match(r"^([A-Za-z0-9_-]+)[ \t]*:(.*)$", line)
            if m and not line[0].isspace():
                last = m.group(1)
                if last in keys:
                    self.add(rel, i + 1, ERROR, "fm-key", "frontmatter key '%s' appears twice" % last)
                keys[last] = [i + 1, m.group(2).strip(), 0]
                if last not in FRONTMATTER_KEYS:
                    self.add(rel, i + 1, ERROR, "fm-key",
                             "frontmatter key '%s' is not allowed (allowed: %s)"
                             % (last, ", ".join(sorted(FRONTMATTER_KEYS))))
            elif last is not None:
                keys[last][2] += 1
            else:
                self.add(rel, i + 1, ERROR, "fm-key", "frontmatter line is not 'key: value'")
        # name
        if "name" not in keys:
            self.add(rel, 1, ERROR, "fm-name", "frontmatter has no 'name'")
        else:
            line, value, _ = keys["name"]
            value = unquote_yaml(value)
            if value != self.name:
                self.add(rel, line, ERROR, "fm-name",
                         "name '%s' is not the directory name '%s'" % (value, self.name))
            if not re.match(r"^[a-z0-9]+(-[a-z0-9]+)*$", value):
                self.add(rel, line, ERROR, "fm-name-format",
                         "name '%s' is not kebab-case (lower-case letters, digits, single hyphens)"
                         % value)
            elif len(value) > 64:
                self.add(rel, line, ERROR, "fm-name-format",
                         "name has %d characters; the limit is 64" % len(value))
        # description
        if "description" not in keys:
            self.add(rel, 1, ERROR, "fm-description", "frontmatter has no 'description'")
        else:
            line, value, cont = keys["description"]
            if cont or value in ("", "|", ">", "|-", ">-", "|+", ">+"):
                self.add(rel, line, ERROR, "fm-description",
                         "description must be a single line (no block scalar, no continuation lines)")
            else:
                quoted = value[0] in "\"'"
                if quoted and (len(value) < 2 or value[-1] != value[0]):
                    self.add(rel, line, ERROR, "fm-description",
                             "description opens a quote that is not closed at the end of the line")
                elif not quoted and (re.search(r":(\s|$)|\s#", value)
                                     or value[0] in "[]{}&*!|>%@`#,"):
                    self.add(rel, line, ERROR, "fm-description",
                             "description is not a valid plain YAML value (': ', ' #' or a special "
                             "first character): put it in quotes")
                value = unquote_yaml(value)
                if len(value) > 1024:
                    self.add(rel, line, ERROR, "fm-description",
                             "description has %d characters; the limit is 1024" % len(value))
                if "<" in value or ">" in value:
                    self.add(rel, line, ERROR, "fm-description",
                             "description contains an angle bracket ('<' or '>')")
        body = doc.nlines - doc.fm_end
        if body >= 500:
            self.add(rel, doc.fm_end + 1, ERROR, "body-length",
                     "body has %d lines; it must have fewer than 500" % body)

    # -- 2. canonical rules -------------------------------------------------

    def check_rules(self):
        doc = self.docs["SKILL.md"]
        rows = {}  # "S1" -> [line, ...]
        last_line = 1
        for i in range(doc.fm_end, doc.nlines):
            if not doc.is_prose(i):
                continue
            m = RULE_ROW_RE.match(strip_container(doc.lines[i]))
            if not m:
                continue
            rid = m.group(1) + str(int(m.group(2)))
            rows.setdefault(rid, []).append(i + 1)
            last_line = i + 1
            cells = split_cells(doc.lines[i])
            name_cell = cells[1].strip() if len(cells) > 1 else ""
            if not re.match(r"^\*\*[^*]+\*\*", name_cell):
                self.add("SKILL.md", i + 1, ERROR, "rule-name",
                         "rule %s has no bold name at the start of its second cell" % rid)
        wanted = ["S%d" % n for n in range(1, S_MAX + 1)] + ["P%d" % n for n in range(1, P_MAX + 1)]
        for rid in wanted:
            lines = rows.get(rid, [])
            if not lines:
                self.add("SKILL.md", last_line, ERROR, "rule-missing",
                         "no table row for rule %s (expected rows S1-S%d and P1-P%d)"
                         % (rid, S_MAX, P_MAX))
            for extra in lines[1:]:
                self.add("SKILL.md", extra, ERROR, "rule-duplicate",
                         "rule %s already has a row at line %d" % (rid, lines[0]))

    # -- 3. every Markdown file --------------------------------------------

    def check_markdown(self, doc):
        rel = doc.rel
        exempt_script = os.path.basename(rel) == "README.md"
        description_lines = set()  # the description key and its continuation lines
        if rel == "SKILL.md":
            inside = False
            for i in range(1, max(doc.fm_end - 1, 1)):
                text = doc.lines[i]
                if re.match(r"^description[ \t]*:", text):
                    inside = True
                elif inside and text.strip() and not text[0].isspace():
                    inside = False
                if inside:
                    description_lines.add(i)
        for i, line in enumerate(doc.lines):
            lineno = i + 1
            fence = doc.fence_of[i]
            prose = doc.is_prose(i)
            masked = doc.masked[i]
            # 3a path mentions
            if "references/" in line or "scripts/" in line:
                self.check_paths(doc, lineno, line, fence)
            # 3b links
            if prose and ("](" in masked or REF_DEF_RE.match(masked)):
                self.check_links(doc, lineno, masked)
            # 3c rule IDs
            if "S" in line or "P" in line:
                seen = set()
                for m in RULE_ID_RE.finditer(line):
                    token = m.group(0)
                    if token in seen or token in PERCENTILES:
                        continue
                    seen.add(token)
                    num = int(m.group(2))
                    top = S_MAX if m.group(1) == "S" else P_MAX
                    if num < 1 or num > top or (len(m.group(2)) == 2 and m.group(2)[0] == "0"):
                        self.add(rel, lineno, ERROR, "rule-id",
                                 "'%s' is not a rule ID (valid: S1-S%d, P1-P%d)"
                                 % (token, S_MAX, P_MAX))
            # 3f scripts other than Latin
            if not exempt_script and i not in description_lines:
                self.check_script(doc, lineno, line)
            # 3g vague wording
            if prose and rel != "MAINTAINING.md" and i >= doc.fm_end:
                # a phrase inside double quotes is being quoted, not used
                unquoted = QUOTED_RE.sub(lambda m: " " * len(m.group(0)), masked)
                for phrase, rx in VAGUE:
                    if rx.search(unquoted):
                        self.add(rel, lineno, WARN, "vague",
                                 "vague wording '%s': state the observable condition instead" % phrase)
        # 3d fences
        for k, f in enumerate(doc.fences):
            if f.close is None:
                self.add(rel, f.open, ERROR, "fence-unclosed",
                         "fenced block opened here is never closed")
            elif f.inner is not None:
                self.add(rel, f.open, ERROR, "fence-unclosed",
                         "fenced block opened here contains another opening fence at line %d: close "
                         "this block first, or open it with a longer fence" % f.inner)
            if not f.tag:
                self.add(rel, f.open, ERROR, "fence-tag",
                         "opening fence has no language tag (use 'text' for plain text)")
            else:
                base = f.tag[:-len(",ignore")] if f.tag.endswith(",ignore") else f.tag
                if base not in BASE_TAGS:
                    self.add(rel, f.open, WARN, "fence-lang",
                             "fence tag '%s' is not in the known set" % f.tag)
            # 9 code examples
            if len(f.body) > BLOCK_MAX:
                self.add(rel, f.open, WARN, "block-long",
                         "fenced block has %d lines; the limit is %d" % (len(f.body), BLOCK_MAX))
            text = "\n".join(f.body)
            if BAD_RE.search(text) and not GOOD_RE.search(text):
                nxt = doc.fences[k + 1] if k + 1 < len(doc.fences) else None
                if nxt is None or not GOOD_RE.search("\n".join(nxt.body)):
                    self.add(rel, f.open, WARN, "bad-without-good",
                             "block has a 'BAD:' marker but neither it nor the next block has 'GOOD:'")
        if doc.comment_open is not None:
            self.add(rel, doc.comment_open, ERROR, "comment-unclosed",
                     "HTML comment opened here is never closed: the rest of the file is hidden")
        # 3e tables
        previous = None
        for i, line in enumerate(doc.lines):
            if i in doc.table_lines or not doc.is_prose(i):
                continue
            row = strip_container(line)
            if row.startswith("|") and len(split_cells(row)) > 1:
                if previous != i - 1:
                    self.add(rel, i + 1, ERROR, "table-cells",
                             "row belongs to no table: there is no header row with a '|---|' row "
                             "directly above it, so GitHub shows it as plain text")
                previous = i
        for t in doc.tables:
            want = len(t.header)
            if t.delim_cells != want:
                self.add(rel, t.line, ERROR, "table-cells",
                         "header row has %d cells but the delimiter row has %d: "
                         "GitHub will not render a table" % (want, t.delim_cells))
                continue
            for lineno, cells in t.rows:
                if len(cells) != want:
                    hint = ""
                    if "|" in mask_code_spans(doc.lines[lineno - 1]).replace("\\|", "") \
                            and "`" in doc.lines[lineno - 1] \
                            and mask_code_spans(doc.lines[lineno - 1]).replace("\\|", "").count("|") \
                            < doc.lines[lineno - 1].replace("\\|", "").count("|"):
                        hint = " (a '|' inside a code span splits the cell; write it as '\\|')"
                    self.add(rel, lineno, ERROR, "table-cells",
                             "row has %d cells, expected %d%s" % (len(cells), want, hint))
        # 3h duplicate headings
        first = {}
        for lineno, level, text, slug in doc.headings:
            base = slug_base(text)
            if base in first:
                self.add(rel, lineno, WARN, "heading-duplicate",
                         "heading '%s' repeats the heading at line %d: its anchor is ambiguous"
                         % (text, first[base]))
            else:
                first[base] = lineno

    def check_script(self, doc, lineno, line):
        hits = []
        for col, ch in enumerate(line):
            if ord(ch) < 0x250:
                continue
            script = foreign_script(ch)
            if script is None:
                continue
            if script == "Greek":
                before = line[col - 1] if col else " "
                after = line[col + 1] if col + 1 < len(line) else " "
                if foreign_script(before) != "Greek" and foreign_script(after) != "Greek":
                    continue  # a lone Greek letter is a symbol, not text
            hits.append((col, ch, script))
        if hits:
            col, ch, script = hits[0]
            self.add(doc.rel, lineno, ERROR, "non-latin",
                     "%d %s character(s), first U+%04X at column %d: only SKILL.md's "
                     "description and README.md may hold non-Latin text"
                     % (len(hits), script, ord(ch), col + 1))

    # 3a
    def classify_mention(self, token):
        """Return the skill-relative path a token names, or None when the
        token is a path inside some other tree (app/scripts/x.py)."""
        parts = token.split("/")
        bare = parts[0].lstrip("*~<+@-")  # "**references/x.md**", "<references/x.md>"
        if bare in ("references", "scripts"):
            parts[0] = bare
        idx = None
        for k, seg in enumerate(parts):
            if seg in ("references", "scripts"):
                idx = k
                break
        if idx is None:
            return None
        prefix = [p for p in parts[:idx] if p not in ("", ".")]
        if prefix:
            tail = prefix[-1]
            placeholder = bool(re.match(r"^(<[^<>]+>|\{[^{}]+\}|\$\{?[A-Za-z_][A-Za-z0-9_]*\}?)$", tail))
            if not (tail == self.name or (placeholder and len(prefix) == 1)):
                return None
        return "/".join(parts[idx:])

    def check_paths(self, doc, lineno, line, fence):
        for m in PATH_RE.finditer(line):
            before = path_prefix(line, m)
            path = self.classify_mention(before + m.group(0))
            if path is None:
                continue
            if fence is not None and self.is_foreign_tree(fence):
                # only a tree entry is exempt, not a path in the comment beside it and
                # not a path spelled from this skill's own folder
                comment = TREE_COMMENT_RE.search(line)
                own = before.strip("./*")
                if not own and not (comment and comment.start() < m.start()):
                    self.mentions_skipped += 1
                    continue
            self.mentions_checked += 1
            for one in expand_braces(path):
                if not self.path_exists(one):
                    what = "pattern matches no file" if re.search(r"[<>{}*]", one) \
                        else "no such file"
                    self.add(doc.rel, lineno, ERROR, "path-missing",
                             "'%s': %s in the skill" % (one, what))
            anchor = PATH_ANCHOR_RE.match(line, m.end())
            in_link = line[:m.start() - len(before)].endswith("](")  # see check_links
            if anchor and not in_link and path.endswith(".md"):
                target = self.doc_for(os.path.join(self.root, path.replace("/", os.sep)))
                if target is not None and anchor.group(1) not in target.anchors:
                    self.add(doc.rel, lineno, ERROR, "link-anchor",
                             "anchor '#%s' matches no heading in %s" % (anchor.group(1), path))

    def path_exists(self, path):
        if ".." in path.split("/"):
            return False
        if re.search(r"[<>{}*]", path):
            pattern = re.sub(r"<[^<>]*>|\{[^{}]*\}", "*", path)
            if re.search(r"[<>{}]", pattern):
                return False
            for rel in self.all_files():
                if fnmatch.fnmatchcase(rel, pattern):
                    return True
            return False
        full = os.path.join(self.root, path.replace("/", os.sep))
        return os.path.isfile(full) and self.exists(full)

    def all_files(self):
        if not hasattr(self, "_all_files"):
            self._all_files = self.walk("references", None) + self.walk("scripts", None)
        return self._all_files

    def is_foreign_tree(self, fence):
        """A fenced block that draws the folder tree of another project."""
        if not hasattr(self, "_tree_cache"):
            self._tree_cache = {}
        key = id(fence)
        if key not in self._tree_cache:
            self._tree_cache[key] = self._is_foreign_tree(fence)
        return self._tree_cache[key]

    def _is_foreign_tree(self, fence):
        lines = [ln for ln in fence.body if ln.strip()]
        if len(lines) < 2:
            return False
        if any("SKILL.md" in ln for ln in lines):
            return False  # this skill's own layout: its paths must exist
        if any(ch in ln for ln in lines for ch in TREE_CHARS):
            return True
        if fence.tag not in ("text", "txt", "plaintext", ""):
            return False
        entries = dirs = indented = 0
        for ln in lines:
            body = TREE_COMMENT_RE.sub("", ln.rstrip())
            body = re.sub(r"^[\s|`+\\-]*", "", body)
            tokens = body.split()
            if tokens and len(tokens) <= 3 and all(TREE_ENTRY_RE.match(t) for t in tokens):
                entries += 1
                if tokens[0].endswith("/"):
                    dirs += 1
                if ln[:1] in " \t":
                    indented += 1
        return entries * 10 >= len(lines) * 7 and dirs >= 2 and indented >= 1

    # 3b
    def check_links(self, doc, lineno, masked):
        targets = [m.group(1) for m in INLINE_LINK_RE.finditer(masked)]
        m = REF_DEF_RE.match(masked)
        if m:
            targets.append(m.group(2))
        for target in targets:
            target = target.strip()
            if target.startswith("<") and target.endswith(">"):
                target = target[1:-1].strip()
            if not target or re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", target) or target.startswith("//"):
                continue
            path, _, anchor = target.partition("#")
            path = unquote(path.split("?")[0])
            anchor = unquote(anchor)
            if not path:
                target_doc = doc
            else:
                base = self.root if path.startswith("/") else os.path.dirname(
                    os.path.join(self.root, doc.rel.replace("/", os.sep)))
                full = os.path.normpath(os.path.join(base, path.lstrip("/").replace("/", os.sep)))
                if not self.exists(full):
                    self.add(doc.rel, lineno, ERROR, "link-missing",
                             "link target '%s' does not exist" % path)
                    continue
                if not anchor:
                    continue
                target_doc = self.doc_for(full)
                if target_doc is None:
                    continue
            if anchor and anchor not in target_doc.anchors:
                near = [a for a in sorted(target_doc.anchors) if a.lower() == anchor.lower()
                        or a.replace("-", "") == anchor.lower().replace("-", "")]
                hint = " (did you mean '#%s'?)" % near[0] if near else ""
                where = "this file" if target_doc is doc else target_doc.rel
                self.add(doc.rel, lineno, ERROR, "link-anchor",
                         "anchor '#%s' matches no heading in %s%s" % (anchor, where, hint))

    def doc_for(self, full):
        try:
            rel = os.path.relpath(full, self.root).replace(os.sep, "/")
        except ValueError:
            return None
        if rel in self.docs:
            return self.docs[rel]
        if rel.startswith("..") or not rel.lower().endswith(".md"):
            return None
        if rel.split("/")[0] == "evals":
            return None  # never opened
        text, _ = self.read(rel)
        if text is None:
            return None
        self.docs[rel] = Doc(rel, text)  # read for anchors only, not linted
        return self.docs[rel]

    # -- 4. reference map ---------------------------------------------------

    def check_reference_map(self):
        doc = self.docs["SKILL.md"]
        named = set()
        for i, line in enumerate(doc.lines):
            if "references/" not in line and ".md" not in line:
                continue
            cells = split_cells(line) if line.lstrip().startswith("|") else [line]
            for cell in cells:
                current_dir = None
                for item in cell.split(u"\u00b7"):
                    full = None
                    for m in PATH_RE.finditer(item):
                        path = self.classify_mention(path_prefix(item, m) + m.group(0))
                        if path and path.startswith("references/") and not re.search(r"[<>{}*]", path):
                            full = path
                            named.add(path)
                    if full:
                        current_dir = full.rsplit("/", 1)[0]
                        continue
                    m = BARE_MD_RE.match(item)
                    if m and current_dir and u"\u00b7" in cell:
                        path = current_dir + "/" + m.group(1)
                        named.add(path)
                        if not self.path_exists(path):
                            self.add("SKILL.md", i + 1, ERROR, "ref-missing",
                                     "'%s' is named in the reference list but does not exist" % path)
        for rel in self.walk("references", None):
            if rel not in named and not is_stray(rel.rsplit("/", 1)[-1]):
                self.add(rel, 1, ERROR, "ref-unlisted",
                         "file is not named in SKILL.md (add it to the reference map)")

    # -- 5-8. reference files ----------------------------------------------

    def check_reference(self, doc):
        rel = doc.rel
        is_lang = rel.startswith("references/lang/")
        if is_lang:
            low, high, kind = LANG_MIN, LANG_MAX, "a language file"
        elif rel == "references/playbooks.md":
            low, high, kind = TOPIC_MIN, PLAYBOOKS_MAX, "playbooks.md"
        else:
            low, high, kind = TOPIC_MIN, TOPIC_MAX, "a reference file"
        if doc.nlines > high:
            self.add(rel, high + 1, ERROR, "length-max",
                     "%d lines; the maximum for %s is %d" % (doc.nlines, kind, high))
        elif doc.nlines < low:
            self.add(rel, 1, WARN, "length-min",
                     "%d lines; the minimum for %s is %d" % (doc.nlines, kind, low))
        if doc.nlines > TOC_OVER:
            has_heading = any("contents" in h[2].lower() and h[0] <= TOC_WINDOW
                              for h in doc.headings)
            links = 0
            for i in range(min(TOC_WINDOW, doc.nlines)):
                if not doc.is_prose(i):
                    continue
                links += len(re.findall(r"\]\(#[^)\s]+\)", mask_code_spans(doc.lines[i])))
                if TOC_LINE_RE.match(doc.lines[i]):
                    has_heading = True  # a "**Contents:** A · B · C" line is a heading in effect
            if not has_heading and links < TOC_LINKS:
                self.add(rel, 1, ERROR, "toc-missing",
                         "no table of contents: add a heading (or a line that starts with) "
                         "'Contents', or at least %d in-file anchor links in the first %d lines"
                         % (TOC_LINKS, TOC_WINDOW))
        if is_lang:
            self.check_language_file(doc)
        elif rel.count("/") == 1:
            self.check_topic_file(doc)

    def check_language_file(self, doc):
        rel = doc.rel
        h1 = [h for h in doc.headings if h[1] == 1]
        if not h1:
            self.add(rel, 1, ERROR, "lang-h1", "no H1 heading")
        elif not h1[0][2].rstrip(" .").lower().endswith("secure and fast"):
            self.add(rel, h1[0][0], ERROR, "lang-h1",
                     "H1 '%s' does not end with 'secure and fast'" % h1[0][2])
        shell = os.path.basename(rel) == "shell.md"
        slots = {}  # slot -> index into doc.headings (first occurrence)
        highest = -1
        first_template_line = None
        for idx, (lineno, level, text, _) in enumerate(doc.headings):
            if level != 2:
                continue
            t = text.lower().strip()
            slot = None
            for k, (_, test) in enumerate(LANG_SECTIONS):
                if test(t):
                    slot = k
                    break
            if slot is None and shell and t == SHELL_ALTERNATIVE:
                slot = FRAMEWORKS_SLOT
            if slot is None:
                if first_template_line is None and ("contents" in t or t == "baseline"):
                    continue
                self.add(rel, lineno, WARN, "lang-extra-section",
                         "H2 '%s' is not part of the language file template" % text)
                continue
            if first_template_line is None:
                first_template_line = lineno
            if slot in slots:
                other = doc.headings[slots[slot]]
                if slug_base(other[2]) != slug_base(text):  # else: heading-duplicate
                    self.add(rel, lineno, WARN, "lang-extra-section",
                             "H2 '%s' repeats the template section at line %d" % (text, other[0]))
                continue
            slots[slot] = idx
            if slot < highest:
                self.add(rel, lineno, ERROR, "lang-section-order",
                         "section '%s' is out of order; the template order is: %s"
                         % (text, " > ".join(n for n, _ in LANG_SECTIONS)))
            highest = max(highest, slot)
        for k, (name, _) in enumerate(LANG_SECTIONS):
            if k not in slots:
                if k == FRAMEWORKS_SLOT and shell:
                    name += "' or 'Structure and tooling"
                self.add(rel, 1, ERROR, "lang-section-missing", "no H2 section '%s'" % name)
        if 1 in slots and 2 in slots:
            named = [doc.headings[slots[k]] for k in (1, 2)]
            langs = [h[2].lower().split(" rules in ", 1)[1].strip() for h in named]
            if langs[0] != langs[1]:
                self.add(rel, named[1][0], WARN, "lang-name-mismatch",
                         "'%s' and '%s' name different languages" % (named[0][2], named[1][2]))
        # baseline table and checked date, before the first template section
        start = h1[0][0] if h1 else 1
        end = (first_template_line - 1) if first_template_line else doc.nlines
        region = doc.lines[start - 1:end]
        tables = [t for t in doc.tables if start <= t.line <= end]
        ok = False
        for t in tables:
            last = t.rows[-1][0] if t.rows else t.line + 1
            if re.search(r"\bbaseline\b", "\n".join(doc.lines[start - 1:last]), re.I):
                ok = True
                break
        if not ok:
            self.add(rel, start, ERROR, "lang-baseline",
                     "no Baseline table before the first template section (a table preceded by "
                     "or containing the word 'Baseline')")
        if not CHECKED_RE.search("\n".join(region)):
            self.add(rel, start, ERROR, "lang-checked-date",
                     "no 'checked 20YY-MM' date before the first template section")
        self.check_rule_table(doc, slots.get(1), "S", ["id", "use", "never"], "lang-security-table",
                              "Security rules")
        self.check_rule_table(doc, slots.get(2), "P", ["id", "do", "avoid"],
                              "lang-performance-table", "Performance rules")
        if 7 in slots:
            first, last = doc.section(slots[7])
            items = 0
            for i in range(first, last):
                if doc.is_prose(i) and LIST_ITEM_RE.match(doc.lines[i]):
                    items += 1
            if not (CHECKLIST_MIN <= items <= CHECKLIST_MAX):
                self.add(rel, first, WARN, "lang-checklist-count",
                         "checklist has %d items; the template asks for %d to %d"
                         % (items, CHECKLIST_MIN, CHECKLIST_MAX))

    def check_rule_table(self, doc, heading_index, letter, header, code, label):
        if heading_index is None:
            return  # the missing section is already reported
        first, last = doc.section(heading_index)
        shown = " | ".join(h.upper() if h == "id" else h.capitalize() for h in header)
        for t in doc.tables:
            if not (first <= t.line <= last):
                continue
            if [plain_text(c).lower() for c in t.header] != header:
                continue
            for lineno, cells in t.rows:
                cell = plain_text(cells[0]) if cells else ""
                if not re.match(r"^%s\d{1,2}\b" % letter, cell):
                    self.add(doc.rel, lineno, ERROR, code,
                             "row of the %s table does not start with %s rule ID"
                             % (shown, "an S" if letter == "S" else "a P"))
            if not t.rows:
                self.add(doc.rel, t.line, ERROR, code, "the %s table has no rows" % shown)
            return
        self.add(doc.rel, first, ERROR, code,
                 "no table with the header %s under '%s'" % (shown, label))

    def check_topic_file(self, doc):
        rel = doc.rel
        if not any(h[1] == 1 for h in doc.headings):
            self.add(rel, 1, ERROR, "topic-h1", "no H1 heading")
        head = "\n".join(plain_text(ln) for ln in doc.lines[:READ_WHEN_WINDOW])
        if not re.search(r"\bread\s+this\s+when", head, re.I):
            self.add(rel, 1, ERROR, "topic-read-when",
                     "the words 'Read this when' do not appear in the first %d lines"
                     % READ_WHEN_WINDOW)
        h2 = [h for h in doc.headings if h[1] == 2]
        if not h2 or h2[-1][2].strip().lower() != "checklist":
            line = h2[-1][0] if h2 else 1
            self.add(rel, line, ERROR, "topic-checklist",
                     "the last H2 must be 'Checklist'%s"
                     % ((" (it is '%s')" % h2[-1][2]) if h2 else " (the file has no H2)"))

    # -- 10. scripts --------------------------------------------------------

    def check_scripts(self):
        for name in REQUIRED_SCRIPTS:
            if not os.path.isfile(os.path.join(self.root, "scripts", name)):
                self.add("scripts/" + name, 1, ERROR, "script-missing", "required script is missing")
        for rel in self.walk("scripts", (".py",)):
            text, reason = self.read(rel)
            if text is None:
                self.add(rel, 1, ERROR, "script-syntax", "not read: %s" % reason)
                continue
            if text.startswith(u"\ufeff"):
                text = text[1:]  # Python accepts a byte-order mark in a file, compile() does not
            try:
                # compile() only: nothing is executed and no .pyc is written
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")  # a SyntaxWarning is not a finding
                    tree = compile(text, rel, "exec", flags=0x400, dont_inherit=True)  # AST only
                    compile(tree, rel, "exec", dont_inherit=True)
            except SyntaxError as exc:
                self.add(rel, exc.lineno or 1, ERROR, "script-syntax",
                         "does not compile: %s" % (exc.msg or "syntax error"))
                continue
            except (ValueError, RecursionError, MemoryError) as exc:
                self.add(rel, 1, ERROR, "script-syntax", "does not compile: %s" % exc)
                continue
            if rel.count("/") != 1:
                continue
            missing = []
            lines = text.split("\n")
            if not lines[0].startswith("#!/usr/bin/env python3"):
                missing.append("a '#!/usr/bin/env python3' first line")
            body = getattr(tree, "body", [])
            doc_ok = bool(body) and body[0].__class__.__name__ == "Expr" and isinstance(
                getattr(getattr(body[0], "value", None), "value", None), str)
            if not doc_ok:
                missing.append("a module docstring")
            if not re.search(r"(?m)^from __future__ import annotations\b", text):
                missing.append("'from __future__ import annotations'")
            if missing:
                self.add(rel, 1, WARN, "script-header", "script lacks " + ", ".join(missing))

    # -- 11. evals (structure only; no file under evals/ is opened) ---------

    def check_evals(self):
        base = os.path.join(self.root, "evals")
        if not os.path.isdir(base):
            return
        try:
            names = sorted(os.listdir(base))
        except OSError as exc:
            self.add("evals", 1, WARN, "evals-structure", "cannot list evals/: %s" % exc.strerror)
            return
        dirs = [n for n in names if not n.startswith(".")
                and os.path.isdir(os.path.join(base, n))
                and not os.path.islink(os.path.join(base, n))]
        if len(dirs) > MAX_EVAL_DIRS:
            self.add("evals", 1, WARN, "cap", "eval cap hit: %d directories beyond the first %d "
                     "were not checked" % (len(dirs) - MAX_EVAL_DIRS, MAX_EVAL_DIRS))
            dirs = dirs[:MAX_EVAL_DIRS]
        for name in dirs:
            case = os.path.join(base, name)
            missing = []
            for required in ("prompt.md", "case.yaml"):
                if not os.path.isfile(os.path.join(case, required)):
                    missing.append(required)
            graders = os.path.join(case, "graders")
            try:
                entries = [e for e in os.listdir(graders) if not e.startswith(".")] \
                    if os.path.isdir(graders) else None
            except OSError:
                entries = None
            if entries is None:
                missing.append("graders/")
            elif not entries:
                missing.append("a file in graders/")
            if missing:
                self.add("evals/" + name, 1, WARN, "evals-structure",
                         "eval case lacks " + ", ".join(missing))

    # -- stray files (names only; nothing is opened) --------------------------

    def check_stray(self):
        entries = 0
        for dirpath, dirnames, filenames in os.walk(self.root, followlinks=False):
            rel_dir = os.path.relpath(dirpath, self.root).replace(os.sep, "/")
            prefix = "" if rel_dir == "." else rel_dir + "/"
            in_evals = prefix.startswith("evals/")
            keep = []
            for d in sorted(dirnames):
                if d in (STRAY_DIRS_IN_EVALS if in_evals else STRAY_DIRS):
                    self.add(prefix + d, 1, WARN, "stray-file",
                             "generated folder inside the skill: delete it")
                elif d not in (".git", ".hg", ".svn"):
                    keep.append(d)
            dirnames[:] = keep
            for name in sorted(filenames):
                if is_stray(name):
                    self.add(prefix + name, 1, WARN, "stray-file",
                             "stray file inside the skill: delete it")
            entries += len(dirnames) + len(filenames)
            if entries > MAX_ENTRIES:
                self.add("SKILL.md", 1, WARN, "cap", "stray-file search stopped after %d entries"
                         % MAX_ENTRIES)
                break

    # -- driver -------------------------------------------------------------

    def run(self):
        self.load()
        if "SKILL.md" in self.docs:
            self.check_frontmatter()
            self.check_rules()
            self.check_reference_map()
        for rel in list(self.order):
            doc = self.docs[rel]
            self.check_markdown(doc)
            if rel.startswith("references/"):
                self.check_reference(doc)
        self.check_scripts()
        self.check_evals()
        self.check_stray()
        rank = dict((rel, i) for i, rel in enumerate(self.order))

        def key(f):
            rel = f[0]
            group = 0 if rel in rank else (1 if rel.startswith("references/") else
                                           2 if rel.startswith("scripts/") else 3)
            return (group, rank.get(rel, 0), rel, f[1], f[3], f[4])

        self.findings = sorted(set(self.findings), key=key)
        return self.findings


def path_prefix(line, m):
    """The path characters directly before a PATH_RE match (at most 300)."""
    start = max(0, m.start() - 300)
    text = line[start:m.start()]
    cut = max([text.rfind(c) for c in " \t`\"'(),;:[]|"])
    return PATH_PREFIX_RE.search(text[cut + 1:]).group(0)


def is_stray(name):
    return any(fnmatch.fnmatchcase(name, pat) for pat in STRAY_FILES)


def expand_braces(path):
    """'a/{b,c}.md' -> ['a/b.md', 'a/c.md']; '{language}' is a placeholder and stays."""
    m = re.search(r"\{([^{}]*,[^{}]*)\}", path)
    if not m or path.count("{") > 4:
        return [path]
    out = []
    for item in m.group(1).split(","):
        out += expand_braces(path[:m.start()] + item.strip() + path[m.end():])
    return out


def unquote_yaml(value):
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def lint(skill_dir):
    if not os.path.isdir(skill_dir):
        raise UsageError("not a directory: %s" % skill_dir)
    if not os.path.isfile(os.path.join(skill_dir, "SKILL.md")):
        raise UsageError("no SKILL.md in %s" % skill_dir)
    linter = Linter(skill_dir)
    linter.run()
    return linter


def summary_line(linter):
    errors = sum(1 for f in linter.findings if f[2] == ERROR)
    warns = sum(1 for f in linter.findings if f[2] == WARN)
    return "check_skill: %d errors, %d warnings in %d files" % (errors, warns, linter.files_read)


def render_text(linter, out):
    out.write("skill: %s\n" % linter.root)
    for rel, line, level, code, message in linter.findings:
        out.write("%s:%d: %s %s: %s\n" % (rel, line, level, code, message))
    out.write("path mentions: %d checked, %d skipped (inside tree listings of other projects)\n"
              % (linter.mentions_checked, linter.mentions_skipped))
    out.write(summary_line(linter) + "\n")


def render_json(linter, out):
    doc = {
        "skill": linter.root,
        "findings": [
            {"path": rel, "line": line, "level": level, "code": code, "message": message}
            for rel, line, level, code, message in linter.findings
        ],
        "summary": {
            "errors": sum(1 for f in linter.findings if f[2] == ERROR),
            "warnings": sum(1 for f in linter.findings if f[2] == WARN),
            "files": linter.files_read,
            "path_mentions_checked": linter.mentions_checked,
            "path_mentions_skipped": linter.mentions_skipped,
        },
    }
    out.write(json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=True) + "\n")


def build_parser():
    p = argparse.ArgumentParser(
        prog="check_skill.py",
        description="Lint the skill: frontmatter, rule table, links, rule IDs, fences, tables, "
                    "reference map, length limits, file templates, scripts, evals layout.",
        epilog="Exit codes: 0 no ERROR, 1 an ERROR (or a WARN with --strict), 2 usage or I/O error.")
    p.add_argument("skill_dir", nargs="?", default=DEFAULT_SKILL, metavar="SKILL_DIR",
                   help="skill folder (default: the parent of this scripts folder)")
    p.add_argument("--strict", action="store_true", help="warnings also exit 1")
    p.add_argument("--json", action="store_true", help="JSON report")
    p.add_argument("--self-test", action="store_true", help="test this tool and exit")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):  # a terminal that cannot show a character
        sys.stdout.reconfigure(errors="backslashreplace")
    if args.self_test:
        return self_test()
    try:
        linter = lint(args.skill_dir)
    except UsageError as exc:
        sys.stderr.write("check_skill: %s\n" % exc)
        return 2
    except OSError as exc:
        sys.stderr.write("check_skill: I/O error: %s\n" % exc)
        return 2
    try:
        (render_json if args.json else render_text)(linter, sys.stdout)
        sys.stdout.flush()
    except BrokenPipeError:  # "| head" closed the pipe; the exit code still counts
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
    errors = any(f[2] == ERROR for f in linter.findings)
    warns = any(f[2] == WARN for f in linter.findings)
    return 1 if errors or (args.strict and warns) else 0


# ---------------------------------------------------------------------------
# Self-test: a miniature skill, broken one way at a time
# ---------------------------------------------------------------------------

THAI = u"\u0e40\u0e02\u0e35\u0e22\u0e19\u0e42\u0e04\u0e49\u0e14"  # "write code" in Thai
FENCE = "`" * 3
STUB = '#!/usr/bin/env python3\n"""Stub used by the self-test."""\n\nfrom __future__ import annotations\n'


def mini_skill_md(name):
    rows = []
    for n in range(1, S_MAX + 1):
        rows.append("| S%d | **Security rule %d.** Text of the rule. |" % (n, n))
    prows = []
    for n in range(1, P_MAX + 1):
        prows.append("| P%d | **Performance rule %d.** Text of the rule. |" % (n, n))
    return "\n".join([
        "---",
        "name: " + name,
        "description: A miniature skill for the self-test. Also triggers on Thai requests "
        "such as \"" + THAI + "\".",
        "---",
        "",
        "# Mini skill",
        "",
        "Run this first:",
        "",
        FENCE + "bash",
        "python3 <skill>/scripts/detect_stack.py <project-dir>",
        FENCE,
        "",
        "Always read `references/lang/<language>.md`. Rules are S1-S20 and P1-P16; a P95 or p99",
        "latency figure is not a rule ID.",
        "",
        "**Security**",
        "",
        "| ID | Rule |",
        "|---|---|",
        "| | *Input and output* |",
    ] + rows + [
        "",
        "**Performance**",
        "",
        "| ID | Rule |",
        "|---|---|",
    ] + prows + [
        "",
        "## Reference map",
        "",
        "| File | Read when |",
        "|---|---|",
        "| `references/topic.md` | The code does a thing |",
        u"| `references/lang/go.md` \u00b7 `shell.md` | Always, for the language being written |",
        "",
    ])


def mini_topic_md(title="Topic", lines=260):
    head = [
        "# %s \u2014 a thing done well" % title,
        "",
        "**Read this when** the code does a thing.",
        "It covers S1 and P6. See [the Go file](lang/go.md#s1--sql-built-from-strings) and",
        "`references/lang/go.md`.",
        "",
        "## Contents",
        "",
        "- [First rule](#first-rule) \u00b7 [Second rule](#second-rule) \u00b7 [Checklist](#checklist)",
        "",
        "## First rule",
        "",
        "Bound every read. A reason follows in one clause.",
        "",
        FENCE + "python",
        "# BAD: the whole table is loaded",
        "rows = load_all()",
        FENCE,
        "",
        FENCE + "python",
        "# GOOD: one bounded page",
        "rows = load(limit=50)",
        FENCE,
        "",
        "| Need | Use |",
        "|---|---|",
        "| either flag | `--a \\| --b` |",
        "| a fragment | a `rust,ignore` block |",
        "",
        FENCE + "rust,ignore",
        "Some(x) => x,",
        FENCE,
        "",
        "## Second rule",
        "",
    ]
    tail = [
        "",
        "## Checklist",
        "",
        "- Every read is bounded.",
        "- Every query is parameterized.",
    ]
    filler = ["- Detail %d: call `api_%d()` with a limit of %d." % (n, n, n * 10)
              for n in range(1, lines - len(head) - len(tail) + 1)]
    return "\n".join(head + filler + tail) + "\n"


def mini_lang_md(language="Go", lines=330, frameworks="Frameworks and architecture fit"):
    slug = language.lower()
    toc = (u"Contents: [Orient](#orient) \u00b7 [Security rules in {0}](#security-rules-in-{1}) "
           u"\u00b7 [Performance rules in {0}](#performance-rules-in-{1}) \u00b7 "
           u"[Concurrency model](#concurrency-model) \u00b7 [Checklist](#checklist)").format(language, slug)
    head = [
        "# %s \u2014 secure and fast" % language,
        "",
        "Read this whenever the code is %s." % language,
        "It maps the rules to exact APIs.",
        "",
        toc,
        "",
        "**Baseline** (checked 2026-12)",
        "",
        "| Item | Current |",
        "|---|---|",
        "| Releases | 1.27 |",
        "",
        "The project's manifest decides; this table only tells you what is current.",
        "",
        "## Orient",
        "",
        "- `go.mod` pins the version.",
        "",
        "## Security rules in %s" % language,
        "",
        "| ID | Use | Never |",
        "|---|---|---|",
        "| S1 | `db.QueryContext(ctx, q, id)` | SQL built from strings |",
        "| S7, S8 | the session middleware | a hand-written check |",
        "",
        "### S1 \u2014 SQL built from strings",
        "",
        "Placeholders carry values.",
        "",
        "## Performance rules in %s" % language,
        "",
        "| ID | Do | Avoid |",
        "|---|---|---|",
        "| P6 | one batched query | a query per row |",
        "",
        "## Concurrency model",
        "",
    ]
    tail = [
        "",
        "## Errors and resources",
        "",
        "Wrap errors with context.",
        "",
        "## %s" % frameworks,
        "",
        "Pick the standard library first.",
        "",
        "## Verify",
        "",
        "Run the tests.",
        "",
        "## Checklist",
        "",
    ] + ["- Checklist statement %d holds." % n for n in range(1, 12)]
    filler = ["- Note %d: `sync.Pool` item %d is reset before reuse." % (n, n)
              for n in range(1, lines - len(head) - len(tail) + 1)]
    return "\n".join(head + filler + tail) + "\n"


def write(root, rel, text):
    path = os.path.join(root, rel.replace("/", os.sep))
    folder = os.path.dirname(path)
    if not os.path.isdir(folder):
        os.makedirs(folder)
    with io.open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def read_text(root, rel):
    with io.open(os.path.join(root, rel.replace("/", os.sep)), encoding="utf-8") as fh:
        return fh.read()


def build_mini(parent, name="mini-skill"):
    root = os.path.join(parent, name)
    write(root, "SKILL.md", mini_skill_md(name))
    write(root, "MAINTAINING.md",
          "# Maintaining\n\nNever write \"consider\", \"as needed\" or \"etc.\" in a reference.\n")
    write(root, "README.md", u"# %s\n\n%s\n" % (name, THAI))
    write(root, "references/topic.md", mini_topic_md())
    write(root, "references/lang/go.md", mini_lang_md("Go"))
    write(root, "references/lang/shell.md", mini_lang_md("Shell", frameworks="Structure and tooling"))
    for script in REQUIRED_SCRIPTS:
        write(root, "scripts/" + script, STUB)
    write(root, "evals/case-one/prompt.md", "never opened\n")
    write(root, "evals/case-one/case.yaml", "never: opened\n")
    write(root, "evals/case-one/graders/check.py", "never opened\n")
    return root


def self_test():
    passed, failed = [0], [0]

    def check(cond, label, detail=""):
        if cond:
            passed[0] += 1
        else:
            failed[0] += 1
            print("FAILED %s %s" % (label, detail))

    def codes(root):
        linter = lint(root)
        return sorted(f[3] for f in linter.findings), linter

    def sub(rel, old, new, count=1):
        def apply(root):
            text = read_text(root, rel)
            assert old in text, "self-test fixture lacks %r in %s" % (old, rel)
            write(root, rel, text.replace(old, new, count))
        return apply

    def append(rel, extra):
        return lambda root: write(root, rel, read_text(root, rel) + extra)

    def before(rel, marker, extra):
        return sub(rel, marker, extra + marker)

    def remove(rel):
        return lambda root: os.remove(os.path.join(root, rel.replace("/", os.sep)))

    def put(rel, text):
        return lambda root: write(root, rel, text)

    def both(*fns):
        def apply(root):
            for fn in fns:
                fn(root)
        return apply

    T, G, S = "references/topic.md", "references/lang/go.md", "SKILL.md"
    CL = "\n## Checklist\n"
    long_block = FENCE + "text\n" + "".join("line %d\n" % n for n in range(46)) + FENCE + "\n"
    tree_other = (FENCE + "text\napp/\n  scripts/seed.py      # loads fixtures\n  src/\n    main.py\n"
                  "docs/\n" + FENCE + "\n")
    tree_note = (FENCE + "text\napp/\n  scripts/seed.py  # see references/nope.md\n  src/\n    main.py\n"
                 "docs/\n" + FENCE + "\n")
    tree_own = (FENCE + "text\nmini-skill/\n  SKILL.md\n  scripts/nope.py\n  references/\n" + FENCE + "\n")

    # (label, mutation, expected finding codes)
    cases = [
        ("fm-start", sub(S, "---\nname:", "name:"), ["fm-start", "non-latin"]),
        ("fm-key", sub(S, "name: mini-skill\n", "name: mini-skill\nversion: 1\n"), ["fm-key"]),
        ("fm-name", sub(S, "name: mini-skill", "name: other-skill"), ["fm-name"]),
        ("fm-description missing", sub(S, "description: A", "summary: A"),
         ["fm-description", "fm-key", "non-latin"]),
        ("fm-description multi-line", sub(S, "description: A", "description: >\n  A"),
         ["fm-description"]),
        ("fm-description too long", sub(S, "description: A", "description: " + "long " * 210 + "A"),
         ["fm-description"]),
        ("fm-description angle bracket", sub(S, "description: A", "description: A <b>"),
         ["fm-description"]),
        ("body-length", append(S, "\n" + "".join("Filler line %d.\n" % n for n in range(450))),
         ["body-length"]),
        ("rule-missing", sub(S, "| S7 | **Security rule 7.** Text of the rule. |\n", ""),
         ["rule-missing"]),
        ("rule-duplicate", sub(S, "| P3 |", "| P3 | **Again.** Twice. |\n| P3 |"), ["rule-duplicate"]),
        ("rule-name", sub(S, "| S4 | **Security rule 4.**", "| S4 | Security rule 4."), ["rule-name"]),
        ("rule-id", before(T, CL, "See S21, P17 and S0; S20 and P16 are fine, P99 is a percentile.\n"),
         ["rule-id", "rule-id", "rule-id"]),
        ("path-missing prose", before(T, CL, "See `references/nope.md` and scripts/nope.py.\n"),
         ["path-missing", "path-missing"]),
        ("path-missing pattern", before(T, CL, "See `references/nope/<language>.md`.\n"),
         ["path-missing"]),
        ("path-missing in SKILL.md", sub(S, "| `references/topic.md` | The",
                                         "| `references/gone.md` | Gone |\n| `references/topic.md` | The"),
         ["path-missing"]),
        ("path in own tree", before(T, CL, tree_own), ["path-missing"]),
        ("link-missing", before(T, CL, "See [the file](missing.md).\n"), ["link-missing"]),
        ("link-anchor same file", before(T, CL, "See [this](#no-such-heading).\n"), ["link-anchor"]),
        ("link-anchor other file", before(T, CL, "See [that](lang/go.md#verify-it).\n"), ["link-anchor"]),
        ("fence-unclosed", append(T, "\n" + FENCE + "python\nx = 1\n"), ["fence-unclosed"]),
        ("fence-tag", before(T, CL, FENCE + "\nplain\n" + FENCE + "\n"), ["fence-tag"]),
        ("fence-lang", before(T, CL, FENCE + "mermaid\ngraph TD\n" + FENCE + "\n"), ["fence-lang"]),
        ("table-cells extra", sub(T, "| either flag |", "| extra | cell | here |\n| either flag |"),
         ["table-cells"]),
        ("table-cells code-span pipe", sub(T, "`--a \\| --b`", "`--a | --b`"), ["table-cells"]),
        ("table-cells delimiter", sub(T, "| Need | Use |\n|---|---|", "| Need | Use |\n|---|---|---|"),
         ["table-cells"]),
        ("non-latin", before(T, CL, u"Thai text %s here.\n" % THAI), ["non-latin"]),
        ("vague", before(T, CL, "Consider a cache where appropriate, etc.\n"),
         ["vague", "vague", "vague"]),
        ("heading-duplicate", before(T, CL, "\n## First rule\n\nAgain.\n"), ["heading-duplicate"]),
        ("ref-unlisted", put("references/extra.md", mini_topic_md("Extra")), ["ref-unlisted"]),
        ("ref-missing", sub(S, u"`shell.md`", u"`shell.md` \u00b7 `nope.md`"), ["ref-missing"]),
        ("length-max language", put(G, mini_lang_md("Go", lines=461)), ["length-max"]),
        ("length-max topic", put(T, mini_topic_md(lines=461)), ["length-max"]),
        ("length-min topic", put(T, mini_topic_md(lines=249)), ["length-min"]),
        ("length-min language", put(G, mini_lang_md("Go", lines=319)), ["length-min"]),
        ("length-max playbooks", both(
            put("references/playbooks.md", mini_topic_md("Playbooks", lines=541)),
            sub(S, "| `references/topic.md` | The", "| `references/playbooks.md` | A |\n| `references/topic.md` | The")),
         ["length-max"]),
        ("toc-missing topic", sub(T, "## Contents\n\n- [First rule](#first-rule) \u00b7 [Second rule](#second-rule) \u00b7 [Checklist](#checklist)\n", "Three parts follow.\n"),
         ["toc-missing"]),
        ("toc-missing language", both(sub(G, "Contents: [Orient](#orient)", "Parts: Orient"),
                                      sub(G, "[Checklist](#checklist)", "Checklist")),
         ["toc-missing"]),
        ("lang-h1", sub(G, "# Go \u2014 secure and fast", "# Go"), ["lang-h1"]),
        ("lang-baseline word", sub(G, "**Baseline** (checked", "**Versions** (checked"), ["lang-baseline"]),
        ("lang-baseline table", sub(G, "| Item | Current |\n|---|---|\n| Releases | 1.27 |\n", "Releases: 1.27\n"),
         ["lang-baseline"]),
        ("lang-checked-date", sub(G, "(checked 2026-12)", "(checked recently)"), ["lang-checked-date"]),
        ("lang-section-missing", sub(G, "## Errors and resources\n", "Errors and resources.\n"),
         ["lang-section-missing"]),
        ("lang-section-order", both(
            sub(G, "## Errors and resources", "## TEMP"),
            sub(G, "## Frameworks and architecture fit", "## Errors and resources"),
            sub(G, "## TEMP", "## Frameworks and architecture fit")),
         ["lang-section-order"]),
        ("lang-extra-section", sub(G, "\n## Verify\n", "\n## Notes\n\nA note.\n\n## Verify\n"),
         ["lang-extra-section"]),
        ("lang alt heading only in shell.md", sub(G, "## Frameworks and architecture fit", "## Structure and tooling"),
         ["lang-extra-section", "lang-section-missing"]),
        ("lang-security-table header", sub(G, "| ID | Use | Never |", "| ID | Use | Avoid |"),
         ["lang-security-table"]),
        ("lang-security-table row", sub(G, "| S7, S8 | the session", "| Sessions | the session"),
         ["lang-security-table"]),
        ("lang-performance-table header", sub(G, "| ID | Do | Avoid |", "| Rule | Do | Avoid |"),
         ["lang-performance-table"]),
        ("lang-performance-table row", sub(G, "| P6 | one batched", "| S6 | one batched"),
         ["lang-performance-table"]),
        ("lang-checklist-count low", sub(G, "- Checklist statement 10 holds.\n- Checklist statement 11 holds.\n", ""),
         ["lang-checklist-count"]),
        ("lang-checklist-count high", append(G, "- Extra 12.\n- Extra 13.\n"), ["lang-checklist-count"]),
        ("topic-h1", sub(T, "# Topic \u2014 a thing done well", "Topic, a thing done well"), ["topic-h1"]),
        ("topic-read-when", sub(T, "**Read this when**", "**Open this if**"), ["topic-read-when"]),
        ("topic-checklist", append(T, "\n## Appendix\n\nMore.\n"), ["topic-checklist"]),
        ("block-long", before(T, CL, long_block), ["block-long"]),
        ("bad-without-good", sub(T, "# GOOD: one bounded page", "# one bounded page"),
         ["bad-without-good"]),
        ("qualified GOOD marker is accepted",
         sub(T, "# GOOD: one bounded page", "# GOOD (PostgreSQL): one bounded page"), []),
        ("a quoted vague phrase is not a finding",
         before(T, CL, "Never write \"consider improving this\" in a review.\n"), []),
        ("a bold Contents line is a table of contents",
         sub(T, "## Contents\n", "**Contents:** three parts.\n"), []),
        ("superscripts and lone Greek letters are symbols",
         before(T, CL, u"Cost is O(n\u00b2) or 2\u207f; latency is 5 \u03bcs; \u0394 is a delta.\n"), []),
        ("script-missing", remove("scripts/self_check.py"), ["script-missing"]),
        ("script-syntax", put("scripts/self_check.py", STUB + "def broken(:\n    pass\n"),
         ["script-syntax"]),
        ("script-header", put("scripts/self_check.py", '"""Doc."""\nx = 1\n'), ["script-header"]),
        ("evals-structure file", remove("evals/case-one/case.yaml"), ["evals-structure"]),
        ("evals-structure graders", remove("evals/case-one/graders/check.py"), ["evals-structure"]),
        # regressions: defects this tool once missed or reported wrongly
        ("unclosed fence hidden by the next fence",
         before(T, CL, FENCE + "python\nx = 1\n\nText.\n\n" + FENCE + "js\nlet y;\n" + FENCE + "\n"),
         ["fence-unclosed"]),
        ("a deeper indented fence is content",
         before(T, CL, FENCE + "python\nx = 1\n    " + FENCE + "\ny = 2\n" + FENCE + "\n"), []),
        ("fence on a list marker line",
         before(T, CL, "- " + FENCE + "bash\n  ls\n  " + FENCE + "\n\n## Next\n"), []),
        ("fence in a block quote",
         before(T, CL, "> " + FENCE + "bash\n> ls\n> " + FENCE + "\n"), []),
        ("fence left open in a block quote",
         before(T, CL, "> " + FENCE + "bash\n> ls\n\nText.\n"), ["fence-unclosed"]),
        ("tilde fence", before(T, CL, "~~~text\n" + FENCE + "\n~~~\n"), []),
        ("a longer fence may hold shorter ones",
         before(T, CL, "`" + FENCE + "markdown\n" + FENCE + "python\nx\n" + FENCE + "\n`" + FENCE + "\n"), []),
        ("HTML comment is not rendered",
         before(T, CL, "<!--\n## Hidden\n" + FENCE + "\n| a | b |\n-->\n\nConsider <!-- x --> it.\n"),
         ["vague"]),
        ("anchor to a heading in a comment",
         before(T, CL, "<!--\n## Hidden\n-->\n\nSee [it](#hidden).\n"), ["link-anchor"]),
        ("comment-unclosed", append(T, "\n<!-- draft\n"), ["comment-unclosed"]),
        ("bold path mention", before(T, CL, "See **references/nope.md** and <scripts/nope.py>.\n"),
         ["path-missing", "path-missing"]),
        ("brace list of paths", before(T, CL, "See `references/{topic,nope}.md`.\n"), ["path-missing"]),
        ("path in the wrong case", before(T, CL, "See `references/Topic.md`.\n"), ["path-missing"]),
        ("link in the wrong case", before(T, CL, "See [it](Topic.md).\n"), ["link-missing"]),
        ("anchor after a path mention",
         before(T, CL, "See `references/lang/go.md#verify` and `references/lang/go.md#nope`.\n"),
         ["link-anchor"]),
        ("link text on two lines", before(T, CL, "See [the long\ntitle](missing.md).\n"), ["link-missing"]),
        ("a footnote is not a link", before(T, CL, "Text.[^1]\n\n[^1]: Missing pieces.\n"), []),
        ("code span on two lines", before(T, CL, "Use `a\nb` and `consider`.\n"), []),
        ("setext heading", before(T, CL, "Set up\n---\n\nSee [it](#set-up).\n"), []),
        ("code in a heading keeps its text",
         before(T, CL, "## `Vec<T>` and `__init__` &amp; more\n\nSee [it](#vect-and-__init__--more).\n"), []),
        ("table row outside a table",
         sub(T, "| a fragment |", "\n| a fragment |"), ["table-cells"]),
        ("'as far as needed' is an extent, not a condition",
         before(T, CL, "The reader reads as far as needed. Retry as needed.\n"), ["vague"]),
        ("P10 to P16 and percentiles", before(T, CL, "P16, P50, P75, P90, P95, P99, P999, p99, p50.\n"), []),
        ("Thai digits", before(T, CL, u"Item \u0e51.\n"), ["non-latin"]),
        ("letterlike symbols", before(T, CL, u"\u2139 \u2122 \u2192 \u2026\n"), []),
        ("a late 'contents' heading is no table of contents",
         both(sub(T, "## Contents\n\n- [First rule](#first-rule) \u00b7 [Second rule](#second-rule) \u00b7 [Checklist](#checklist)\n", "Parts.\n"),
              before(T, CL, "\n## File contents\n\nText.\n")), ["toc-missing"]),
        ("lang section repeated under another name",
         before(G, "\n## Verify\n", "\n## Security rules in Rust\n\nText.\n"), ["lang-extra-section"]),
        ("lang-name-mismatch", both(sub(G, "## Performance rules in Go", "## Performance rules in Rust"),
                                    sub(G, "(#performance-rules-in-go)", "(#performance-rules-in-rust)")),
         ["lang-name-mismatch"]),
        ("fm-description invalid YAML", sub(S, "description: A", "description: Note: a"), ["fm-description"]),
        ("fm-description open quote", sub(S, "description: A", "description: \"A"), ["fm-description"]),
        ("not-utf8", before(T, CL, u"Bad \ufffd byte.\n"), ["not-utf8"]),
        ("stray files", both(put(".DS_Store", "x"), put("references/a.md~", "x"), put("run.log", "x"),
                             put("scripts/__pycache__/x.pyc", "x"), put("evals/.DS_Store", "x")),
         ["stray-file"] * 5),
        ("script with a byte-order mark or a SyntaxWarning",
         put("scripts/self_check.py", u"\ufeff" + STUB + "x = '\\d'\n"), []),
        ("CRLF line endings", lambda root: write(root, T, read_text(root, T).replace("\n", "\r\n")), []),
        ("no newline at the end", lambda root: write(root, T, read_text(root, T).rstrip("\n")), []),
        ("empty reference file", put(T, ""),
         ["length-min", "topic-checklist", "topic-h1", "topic-read-when"]),
    ]

    tmp = tempfile.mkdtemp(prefix="check-skill-selftest-")
    try:
        clean = build_mini(os.path.join(tmp, "clean"))
        got, linter = codes(clean)
        check(got == [], "clean skill has no finding",
              "\n".join("%s:%d: %s %s: %s" % f for f in linter.findings))
        check(linter.mentions_checked >= 5 and linter.mentions_skipped == 0,
              "clean skill: path mentions counted",
              "%d checked" % linter.mentions_checked)
        check(linter.files_read == 6, "clean skill: six Markdown files read",
              str(linter.files_read))

        for n, (label, mutate, want) in enumerate(cases):
            root = build_mini(os.path.join(tmp, "case%02d" % n))
            mutate(root)
            got, linter = codes(root)
            check(got == sorted(want), label,
                  "wanted %s, got:\n  %s" % (sorted(want), "\n  ".join(
                      "%s:%d: %s %s: %s" % f for f in linter.findings) or "(nothing)"))

        # levels: ERROR vs WARN
        warn_codes = set(["not-utf8", "stray-file", "lang-name-mismatch", "fence-lang", "vague", "heading-duplicate", "length-min",
                          "lang-extra-section", "lang-checklist-count", "block-long",
                          "bad-without-good", "script-header", "evals-structure"])
        root = build_mini(os.path.join(tmp, "levels"))
        for label, mutate, want in cases:
            if label in ("vague", "fence-lang", "rule-id", "link-missing", "block-long"):
                mutate(root)
        _, linter = codes(root)
        check(all((f[3] in warn_codes) == (f[2] == WARN) for f in linter.findings) and linter.findings,
              "levels: warnings are WARN, the rest ERROR")
        paths = [f[0] for f in linter.findings]
        check(all(paths[i] == paths[i - 1] or paths[i] not in paths[:i] for i in range(1, len(paths))),
              "findings of one file are adjacent")

        # tree listing of another project: mention skipped and counted
        root = build_mini(os.path.join(tmp, "tree"))
        before(T, CL, tree_other)(root)
        got, linter = codes(root)
        check(got == [] and linter.mentions_skipped == 1, "foreign tree listing is exempt and counted",
              "%s skipped=%d" % (got, linter.mentions_skipped))

        root = build_mini(os.path.join(tmp, "tree-note"))
        before(T, CL, tree_note)(root)
        got, linter = codes(root)
        check(got == ["path-missing"] and linter.mentions_skipped == 1,
              "a comment in a foreign tree is not exempt", "%s skipped=%d" % (got, linter.mentions_skipped))

        # non-kebab and over-long names (directory renamed to match)
        for label, name in (("fm-name-format kebab", "Mini_Skill"),
                            ("fm-name-format length", "a" + "-skill" * 11)):
            root = build_mini(os.path.join(tmp, "n" + str(len(name))), name)
            got, _ = codes(root)
            check(got == ["fm-name-format"], label, str(got))

        # playbooks.md may have 540 lines
        root = build_mini(os.path.join(tmp, "playbooks"))
        write(root, "references/playbooks.md", mini_topic_md("Playbooks", lines=540))
        sub(S, "| `references/topic.md` | The",
            "| `references/playbooks.md` | A |\n| `references/topic.md` | The")(root)
        got, _ = codes(root)
        check(got == [], "playbooks.md with 540 lines is accepted", str(got))

        # command line: exit codes, --strict, --json, text format
        def cli(argv):
            buf, old = io.StringIO(), sys.stdout
            sys.stdout = buf
            try:
                code = main(argv)
            finally:
                sys.stdout = old
            return code, buf.getvalue()

        code, text = cli([clean])
        check(code == 0 and text.strip().splitlines()[-1] == "check_skill: 0 errors, 0 warnings in 6 files",
              "clean skill exits 0", "%s %s" % (code, text.strip().splitlines()[-1:]))
        root = build_mini(os.path.join(tmp, "warn"))
        before(T, CL, "Consider this.\n")(root)
        code, text = cli([root])
        check(code == 0 and re.search(r"^references/topic\.md:\d+: WARN vague: ", text, re.M),
              "a warning exits 0 and prints path:line: WARN code: message", text)
        code, _ = cli([root, "--strict"])
        check(code == 1, "--strict makes a warning exit 1", str(code))
        root = build_mini(os.path.join(tmp, "err"))
        before(T, CL, "See S21.\n")(root)
        code, text = cli([root, "--json"])
        try:
            doc = json.loads(text)
            ok = code == 1 and doc["summary"]["errors"] == 1 and doc["findings"][0]["code"] == "rule-id"
        except ValueError:
            ok = False
        check(ok, "an error exits 1; --json is valid JSON", text[:200])
        old_err, sys.stderr = sys.stderr, io.StringIO()
        try:
            code_missing, _ = cli([os.path.join(tmp, "no-such-dir")])
            os.makedirs(os.path.join(tmp, "empty"))
            code_empty, _ = cli([os.path.join(tmp, "empty")])
        finally:
            sys.stderr = old_err
        check(code_missing == 2 and code_empty == 2, "missing directory or SKILL.md exits 2",
              "%s %s" % (code_missing, code_empty))

        # odd input: binary reference, invalid UTF-8, symlink loop, evals never opened
        root = build_mini(os.path.join(tmp, "odd"))
        with open(os.path.join(root, "references", "blob.md"), "wb") as fh:
            fh.write(b"\x00\x01 binary")
        with open(os.path.join(root, "scripts", "notes.md"), "wb") as fh:
            fh.write(b"# Notes\n\ncaf\xe9 and `scripts/detect_stack.py`.\n")
        try:
            os.symlink(root, os.path.join(root, "references", "loop"))
        except (OSError, NotImplementedError):
            pass
        os.chmod(os.path.join(root, "evals", "case-one", "prompt.md"), 0)
        got, linter = codes(root)
        check(got == ["file-unreadable", "not-utf8", "ref-unlisted"], "odd input is reported, not fatal", str(got))

        # hostile input must not make a regular expression run for minutes
        root = build_mini(os.path.join(tmp, "slow"))
        for n, unit in enumerate(("<a ", "[a](", "references/", "references/{a,", "> ")):
            write(root, "scripts/slow%d.md" % n, "# %s\n\n%s\n" % (unit * 2000, unit * 20000))
        start = time.time()
        codes(root)
        check(time.time() - start < 20, "hostile lines are linted in seconds",
              "%.1f s" % (time.time() - start))

        # unit checks: slugs, cells, code spans
        slugs = [
            (u"Go \u2014 secure and fast", "go--secure-and-fast"),
            (u"S1 \u2014 SQL built from strings", "s1--sql-built-from-strings"),
            ("`code` & **bold** [link](x.md)", "code--bold-link"),
            ("12. Baseline and checklist", "12-baseline-and-checklist"),
            ("HTTP / REST, GraphQL: limits_and caps", "http--rest-graphql-limits_and-caps"),
            (u"O(n\u00b2) loops", "on-loops"),
        ]
        for text, want in slugs:
            check(slug_base(plain_text(text)) == want, "slug of %r" % text,
                  slug_base(plain_text(text)))
        d = Doc("x.md", "# A\n\n## Same\n\n## Same\n\n" + FENCE + "text\n## Not a heading\n" + FENCE + "\n")
        check([h[3] for h in d.headings] == ["a", "same", "same-1"], "duplicate slugs are numbered",
              str([h[3] for h in d.headings]))
        cells = [
            ("| a | b |", 2), ("a | b", 2), ("| `x | y` | b |", 3), ("| `x \\| y` | b |", 2),
            ("| a | |", 2), ("| a \\\\| b |", 1), ("| a \\x | b |", 2), ("|a|b|c", 3), ("| a |", 1),
        ]
        for row, want in cells:
            check(len(split_cells(row)) == want, "cells of %r" % row, str(split_cells(row)))
        check(mask_code_spans("a `b|c` d ``e`f`` g") == "a " + " " * 5 + " d " + " " * 7 + " g",
              "code spans are masked",
              repr(mask_code_spans("a `b|c` d ``e`f`` g")))
        check(foreign_script(u"\u0e01") == "Thai" and foreign_script(u"\u2192") is None
              and foreign_script(u"\u00e9") is None and foreign_script(u"\u2014") is None,
              "script detection")
    finally:
        try:
            os.chmod(os.path.join(tmp, "odd", "mini-skill", "evals", "case-one", "prompt.md"), 0o600)
        except OSError:
            pass
        shutil.rmtree(tmp, ignore_errors=True)
    print("self-test: %d passed, %d failed" % (passed[0], failed[0]))
    return 0 if failed[0] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
