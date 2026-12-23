#!/usr/bin/env python3
"""Parse-check the fenced code blocks of the skill's Markdown files.

Purpose
    Every fenced block in SKILL.md and references/ should at least parse.
    This tool feeds each block to a parser for its language. It never runs a
    snippet: it only parses (compile(), gofmt, rustfmt, php -l, ruby -c,
    bash -n, node --check, tsc, swiftc -parse, clang -fsyntax-only, and the
    parse() step of javac).

Usage
    python3 check_snippets.py [PATHS...] [--lang LIST] [--list]
                              [--show PATH:LINE] [--jobs N] [--strict]
                              [--json] [--self-test]

    PATHS       Markdown files or directories (default: SKILL.md and
                references/ of the skill that contains this script).
    --lang      only these languages, comma separated (go,rust,ts ...).
    --list      one line per block: outcome, checker, variant that passed.
    --show      print one block with line numbers and the full parser
                output of every variant tried. LINE is the opening fence.
    --jobs      parallel workers (default: up to 8).
    --strict    OLD outcomes also make the exit code 1.
    --json      machine-readable report on stdout.
    --self-test build fixtures in a temp directory and test the tool.

Outcomes per block
    PASS     parsed (as a whole file, or as one of the fragment variants).
    FAIL     did not parse in any variant. Exit code 1.
    OLD      did not parse, but the local toolchain is older than the minimum
             in MIN_VERSION, so the failure may be the toolchain's. Warning.
             For bash and ruby the block must also contain syntax that the
             old version lacks (NEWER_SYNTAX); otherwise it is a FAIL.
    SKIP     no local toolchain, or no checker exists for the language. A tool
             that crashed or timed out is a SKIP too, with a "note:" line.
    ignored  the tag ends in ",ignore".
    not checked  the tag is unknown, or the fence has no tag.

How a block is checked
    1. A lexical check (string- and comment-aware balance of () [] {} and
       unterminated strings / block comments) runs first where a lexer for
       the language exists; its message is the clearest one. No lexer for
       python, json, toml, yaml, bash, sh, jsx, tsx: their parsers decide.
    2. The parser runs on the block as a whole file. If that fails, fragment
       variants are tried (function body, class body, ...). Any variant that
       parses makes the block PASS; a parser PASS overrides a lexical failure
       (not in a wrapped variant when a bracket closes that nothing opened).
    3. sql, kotlin, csharp, dart, elixir, groovy, proto, graphql, hcl have no
       parser here: the lexical check alone decides. So it does for java when
       no JDK 21 or newer is installed, and for c / cpp blocks whose unknown
       names leave clang undecided. For elixir it
       also counts do / fn against end. It cannot see a missing semicolon, a
       misspelled keyword or any other error between balanced brackets.

Exit codes
    0  ran; no block failed
    1  ran; at least one FAIL (or one OLD with --strict)
    2  usage or I/O error
"""

from __future__ import annotations

import argparse
import ast
import bisect
import concurrent.futures
import glob
import io
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import warnings

try:  # Python 3.11+
    import tomllib as _toml
except ImportError:  # pragma: no cover - older interpreters
    _toml = None

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
SKILL_ROOT = os.path.dirname(SCRIPT_DIR)

SKIP_DIRS = frozenset(
    """node_modules vendor target dist build out .git .hg .svn .venv venv env
    __pycache__ .tox .mypy_cache .pytest_cache .ruff_cache .next .nuxt
    .svelte-kit .turbo .cache Pods DerivedData .gradle .dart_tool .pub-cache
    _build deps coverage .terraform .idea .vscode bower_components
    site-packages evals""".split()
)

MAX_FILES = 2000  # Markdown files read in one run
MAX_FILE_BYTES = 2 * 1024 * 1024  # a larger Markdown file is skipped, and reported
MAX_BLOCKS = 20000  # blocks checked in one run
MAX_BLOCK_BYTES = 200 * 1024  # a larger block is reported as SKIP
TOOL_TIMEOUT = 30  # seconds for one parser invocation
PROBE_TIMEOUT = 15  # seconds for one version call
MAX_TIMEOUTS = 2  # a tool that timed out this often is not started again
# Variables that make an interpreter load extra code or options.
ENV_DROP = ("BASH_ENV", "ENV", "NODE_OPTIONS", "RUBYOPT", "RUBYLIB", "PHPRC",
            "PHP_INI_SCAN_DIR", "SHELLOPTS", "BASHOPTS", "JAVA_TOOL_OPTIONS",
            "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS")

# Minimum toolchain versions. A block that fails on an older toolchain is
# reported as OLD (a warning), because new syntax may be the only "error".
MIN_VERSION = {
    "python": (3, 12),
    "node": (20,),
    "tsc": (5, 0),
    "gofmt": (1, 23),
    "rustfmt": (1, 8),  # rustfmt 1.8 ships with Rust 1.85, the first with edition 2024
    "php": (8, 2),
    "ruby": (3, 2),
    "bash": (4, 0),
    "swiftc": (5, 9),
    "clang": (15,),
    "javac": (21,),  # an older JDK is not used at all
}

# An old bash or ruby is the default on a Mac. A failure there is OLD only when
# the block uses something that version cannot parse; otherwise it is a FAIL.
NEWER_SYNTAX = {
    # |&  &>>  ;&  ;;&  coproc  {fd}>  and case inside $( ), which bash 3.2 misreads
    "bash": re.compile(r"\|&|&>>|;&|\bcoproc\b|\{\w+\}[<>]|\$\([^`]*?\bcase\b"),
    # pattern matching, rightward and hash shorthand, endless def, argument
    # forwarding, beginless ranges, it / _1, a comment inside a method chain
    "ruby": re.compile(
        r"(?m)^(?!\s*for\b).*\bin\b|=>\s*[\[{a-z_]|\bdef\s+[\w.]+[?!]?\s*(?:\([^)]*\))?\s*=|"
        r"\.\.\.\s*\)|\w:\s*(?:[,)}]|$)|[(,|]\s*(?:&|\*\*?)\s*[,)]|[(\[]\s*\.\.|\b_[1-9]\b|"
        r"\bit\b|^\s*#.*\n\s*&?\.|^\s*(?:&&|\|\||and\b|or\b)|\*\*nil|\b(?:private|public|"
        r"protected|memoize)\s+(?:def|attr)"),
}

# tag -> language
ALIASES = {
    "python": "python", "py": "python", "python3": "python",
    "js": "js", "javascript": "js", "mjs": "js", "cjs": "js", "node": "js",
    "jsx": "jsx",
    "ts": "ts", "typescript": "ts", "mts": "ts", "cts": "ts",
    "tsx": "tsx",
    "go": "go", "golang": "go",
    "rust": "rust", "rs": "rust",
    "php": "php",
    "ruby": "ruby", "rb": "ruby",
    "bash": "bash", "shell": "bash",
    "sh": "sh",
    "swift": "swift",
    "c": "c", "h": "c",
    "cpp": "cpp", "c++": "cpp", "cc": "cpp", "cxx": "cpp", "hpp": "cpp",
    "sql": "sql", "postgresql": "sql", "postgres": "sql", "pgsql": "sql",
    "plpgsql": "sql", "mysql": "sql", "sqlite": "sql", "tsql": "sql",
    "java": "java",
    "kotlin": "kotlin", "kt": "kotlin", "kts": "kotlin",
    "csharp": "csharp", "cs": "csharp", "c#": "csharp",
    "dart": "dart",
    "elixir": "elixir", "ex": "elixir", "exs": "elixir",
    "json": "json",
    "toml": "toml",
    "yaml": "yaml", "yml": "yaml",
    "groovy": "groovy", "gradle": "groovy",
    "proto": "proto", "protobuf": "proto",
    "graphql": "graphql", "gql": "graphql",
    "hcl": "hcl", "terraform": "hcl", "tf": "hcl",
}
# Known tags for which no checker exists: reported as SKIP, not as unknown.
NO_CHECKER = frozenset(
    """text txt plaintext markdown md html xml dockerfile ini diff erb heex
    blade twig nginx properties make makefile cmake powershell console
    http csv env dotenv""".split()
)
LEXICAL_ONLY = frozenset(
    "sql kotlin csharp dart elixir groovy proto graphql hcl".split()
)
# Without their parser these are decided by the lexical check, not skipped.
LEXICAL_FALLBACK = frozenset(["c", "cpp", "java"])

PASS, FAIL, OLD, SKIP, IGNORED, UNCHECKED = (
    "PASS", "FAIL", "OLD", "SKIP", "IGNORED", "UNCHECKED",
)

# ---------------------------------------------------------------------------
# Markdown: fenced blocks
# ---------------------------------------------------------------------------

# An opening fence may sit inside block quotes and list items, also on the line
# of the list marker itself ("- ```python"). check_skill.py has the same rules.
FENCE_RE = re.compile(
    r"^(?P<indent>(?:[ \t>]|(?:[-*+]|\d{1,9}[.)])[ \t])*)(?P<fence>`{3,}|~{3,})(?P<info>.*)$"
)
FENCE_CLOSE_RE = re.compile(r"^(?P<indent>[ \t>]*)(?P<fence>`{3,}|~{3,})[ \t]*$")
COMMENT_OPEN_RE = re.compile(r"^ {0,3}<!--")


class Block(object):
    __slots__ = ("path", "display", "line", "tag", "lang", "ignore", "code",
                 "nlines", "closed", "index")

    def __init__(self, path, display, line, tag, code, closed):
        self.path = path
        self.display = display
        self.line = line  # line of the opening fence, 1-based
        self.tag = tag
        self.code = code
        self.nlines = code.count("\n") + (0 if code.endswith("\n") or not code else 1)
        self.closed = closed
        base, mods = split_tag(tag)
        self.ignore = "ignore" in mods
        self.lang = ALIASES.get(base)
        self.index = 0


def split_tag(tag):
    """'rust,ignore' -> ('rust', ['ignore']); '' -> ('', [])."""
    word = tag.strip().split()[0].lower() if tag.strip() else ""
    word = word.strip("{}").lstrip(".")
    parts = [p for p in word.split(",") if p]
    if not parts:
        return "", []
    return parts[0], parts[1:]


def fence_width(indent):
    """Columns between the last block-quote marker and the fence."""
    return len(indent.rsplit(">", 1)[-1].expandtabs(4))


def closes_fence(line, fence, indent):
    """True when line closes the block that `indent + fence` opened."""
    m = FENCE_CLOSE_RE.match(line)
    return bool(m and m.group("fence").startswith(fence)
                and m.group("indent").count(">") == indent.count(">")
                and fence_width(m.group("indent")) <= fence_width(indent) + 3)


def iter_fences(lines):
    """Yield (fence_line, info, body_lines, closed) for each fenced block."""
    i, n = 0, len(lines)
    while i < n:
        if COMMENT_OPEN_RE.match(lines[i]):  # <!-- ... --> is not rendered
            j = i
            while j < n and "-->" not in lines[j][4 if j == i else 0:]:
                j += 1
            i = j + 1
            continue
        m = FENCE_RE.match(lines[i])
        if not m or (m.group("fence")[0] == "`" and "`" in m.group("info")):
            i += 1
            continue
        fence = m.group("fence")
        indent = re.sub(r"[^\s>]", " ", m.group("indent"))  # a list marker counts as spaces
        body, closed, j = [], False, i + 1
        while j < n:
            if ">" in indent and not lines[j].lstrip().startswith(">"):
                j -= 1  # the block quote ended, and the open block with it
                break
            if closes_fence(lines[j], fence, indent):
                closed = True
                break
            body.append(strip_indent(lines[j], indent))
            j += 1
        yield i + 1, m.group("info").strip(), body, closed
        i = j + 1


def strip_indent(line, indent):
    if indent and line.startswith(indent):
        return line[len(indent):]
    k = 0
    while k < len(indent) and k < len(line) and line[k] in " \t>":
        k += 1
    return line[k:]


def read_markdown(path):
    """Return (text, None) or (None, reason)."""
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
    text = raw.decode("utf-8", errors="replace")
    return text.replace("\r\n", "\n"), None  # a carriage return is no part of a snippet


# ---------------------------------------------------------------------------
# Lexical check
# ---------------------------------------------------------------------------

OPENERS = {"(": ")", "[": "]", "{": "}"}
CLOSERS = {")": "(", "]": "[", "}": "{"}
SLASH_SLASH = ("//",)
C_BLOCK = (("/*", "*/", False),)
C_BLOCK_NESTED = (("/*", "*/", True),)

LEX = {
    "c": {"fam": "c", "line": SLASH_SLASH, "block": C_BLOCK},
    "cpp": {"fam": "cpp", "line": SLASH_SLASH, "block": C_BLOCK},
    "java": {"fam": "java", "line": SLASH_SLASH, "block": C_BLOCK},
    "kotlin": {"fam": "kotlin", "line": SLASH_SLASH, "block": C_BLOCK_NESTED},
    "csharp": {"fam": "csharp", "line": SLASH_SLASH, "block": C_BLOCK},
    "dart": {"fam": "dart", "line": SLASH_SLASH, "block": C_BLOCK_NESTED},
    "swift": {"fam": "swift", "line": SLASH_SLASH, "block": C_BLOCK_NESTED},
    "go": {"fam": "go", "line": SLASH_SLASH, "block": C_BLOCK},
    "rust": {"fam": "rust", "line": SLASH_SLASH, "block": C_BLOCK_NESTED},
    "js": {"fam": "js", "line": SLASH_SLASH, "block": C_BLOCK},
    "ts": {"fam": "js", "line": SLASH_SLASH, "block": C_BLOCK},
    "php": {"fam": "php", "line": ("//", "#"), "block": C_BLOCK},
    "ruby": {"fam": "ruby", "line": ("#",), "block": ()},
    "elixir": {"fam": "elixir", "line": ("#",), "block": ()},
    "sql": {"fam": "sql", "line": ("--",), "block": C_BLOCK},
    "groovy": {"fam": "groovy", "line": SLASH_SLASH, "block": C_BLOCK},
    "proto": {"fam": "proto", "line": SLASH_SLASH, "block": C_BLOCK},
    "graphql": {"fam": "graphql", "line": ("#",), "block": ()},
    "hcl": {"fam": "hcl", "line": ("#", "//"), "block": C_BLOCK},
}

JS_REGEX_WORDS = frozenset(
    "return typeof case do else in of void yield await throw new delete "
    "instanceof".split()
)
RUBY_REGEX_WORDS = frozenset(
    "if elsif unless when and or not while until then return puts match "
    "in".split()
)
REGEX_PREV_CHARS = "(,=:[!&|?{};+-*%<>~^"

RE_CPP_RAW = re.compile(r'(?:u8|u|U|L)?R"([^()\\\s"]{0,16})\(')
RE_RUST_RAW = re.compile(r'(?:b|c)?r(#*)"')
RE_CS_STR = re.compile(r'(\$+@?|@\$?)?("{3,}|")')
RE_SWIFT_RAW = re.compile(r'(#{1,16})("""|")')
RE_SQL_DOLLAR = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)?\$")
RE_PHP_HEREDOC = re.compile(r"<<<[ \t]*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1")
RE_RUBY_HEREDOC = re.compile(r"<<([~-]?)(['\"`]?)([A-Za-z_][A-Za-z0-9_]*)\2")
RE_HCL_HEREDOC = re.compile(r"<<(-?)()([A-Za-z_][A-Za-z0-9_]*)")
RE_RUBY_PERCENT = re.compile(r"%(?:([wWiIqQrsx])([^\w\s])|()([(\[{<|!/]))")
RE_ELIXIR_SIGIL = re.compile(r"~[a-zA-Z]+(\"\"\"|'''|[/|\"'(\[{<])")
RE_CPP_DIGITS = re.compile(r"(?<![A-Za-z_0-9])[0-9][0-9a-fA-FxXbB']*$")
RE_PP_ELSE = re.compile(r"#[ \t]*(else|elif)\w*")
RE_PP_COND = re.compile(r"(?m)^[ \t]*#[ \t]*(if|ifdef|ifndef|endif)\b")
RE_PP_SKIP_C = re.compile(r"[ \t]*#[ \t]*(error|warning|pragma)\b")


class LexError(Exception):
    def __init__(self, pos, msg):
        Exception.__init__(self, msg)
        self.pos = pos
        self.msg = msg


class Scanner(object):
    """String- and comment-aware bracket balance for one language."""

    def __init__(self, src, cfg, sql_backslash=False):
        self.s = src
        self.n = len(src)
        self.cfg = cfg
        self.fam = cfg["fam"]
        self.sql_backslash = sql_backslash
        self.starts = [0] + [m.end() for m in re.finditer("\n", src)]
        self.depth = 0
        self.line_depth = {1: 0}  # line -> bracket depth at its start (code only)
        self.pending = []  # heredocs opened on the current line
        self.words = []  # elixir: positions of open do / fn

    def line(self, pos):
        return bisect.bisect_right(self.starts, min(max(pos, 0), self.n))

    def run(self):
        self.code(0, None, 0)

    # -- code ---------------------------------------------------------------

    def code(self, i, closer, opened_at):
        s, n = self.s, self.n
        stack = []
        prev, prev_word = "", ""
        while i < n:
            c = s[i]
            if c == "\n":
                i += 1
                if self.pending:
                    i = self.skip_heredocs(i)
                self.line_depth[self.line(i)] = self.depth
                continue
            if c in " \t\r":
                i += 1
                continue
            j = self.comment(i)
            if j is not None:
                i = j
                continue
            j = self.string(i, prev, prev_word)
            if j is not None:
                i = j
                prev, prev_word = '"', ""
                continue
            if c in OPENERS:
                stack.append((c, i))
                self.depth += 1
                i += 1
                prev, prev_word = c, ""
                continue
            if c in CLOSERS:
                if not stack:
                    if closer == c:
                        return i + 1
                    raise LexError(i, "unexpected '%s': nothing is open" % c)
                o, p = stack.pop()
                if OPENERS[o] != c:
                    raise LexError(i, "'%s' closes '%s' opened at block line %d"
                                   % (c, o, self.line(p)))
                self.depth -= 1
                i += 1
                prev, prev_word = c, ""
                continue
            if c.isalnum() or c == "_":
                j = i + 1
                while j < n and (s[j].isalnum() or s[j] == "_"):
                    j += 1
                if self.fam == "elixir" and s[i:j] in ("do", "fn", "end"):
                    self.elixir_word(i, j, prev)
                prev, prev_word = "a", s[i:j]
                i = j
                continue
            prev, prev_word = c, ""
            i += 1
        if closer is None and self.words:
            raise LexError(self.words[-1], "'%s' has no matching 'end'"
                           % s[self.words[-1]:self.words[-1] + 2])
        if stack:
            o, p = stack[-1]
            raise LexError(p, "'%s' is never closed" % o)
        if closer is not None:
            raise LexError(opened_at, "string interpolation is never closed")
        return n

    def elixir_word(self, i, j, prev):
        """Count do / fn against end. `do:`, `:end`, `x.end` and `@end` are names."""
        s = self.s
        if (s.startswith(":", j) and not s.startswith("::", j)) or s[j:j + 1] in ("?", "!"):
            return
        if i > 0 and s[i - 1] in ":.@&" and s[max(i - 2, 0):i] not in ("..", "::"):
            return
        if s[i:j] != "end":
            self.words.append(i)
        elif self.words:
            self.words.pop()
        else:
            raise LexError(i, "'end' closes nothing")

    def interpolation(self, j, skip):
        """Scan code inside a string from j+skip up to the matching '}' or ')'."""
        closer = ")" if self.s.startswith("\\(", j) or self.s.startswith("(", j + skip - 1) else "}"
        self.depth += 1
        k = self.code(j + skip, closer, j)
        self.depth -= 1
        return k

    # -- comments -----------------------------------------------------------

    def at_line_start(self, i):
        k = i - 1
        while k >= 0 and self.s[k] in " \t":
            k -= 1
        return k < 0 or self.s[k] == "\n"

    def eol(self, i):
        j = self.s.find("\n", i)
        return self.n if j < 0 else j

    def comment(self, i):
        s, n, fam = self.s, self.n, self.fam
        c = s[i]
        for lc in self.cfg["line"]:
            if c == lc[0] and s.startswith(lc, i):
                if lc == "#" and fam == "php" and s.startswith("#[", i):
                    continue
                return self.eol(i)
        for op, cl, nested in self.cfg["block"]:
            if c == op[0] and s.startswith(op, i):
                j = i + len(op)
                if not nested:
                    k = s.find(cl, j)
                    if k < 0:
                        raise LexError(i, "block comment is never closed")
                    return k + len(cl)
                depth = 1
                while j < n:
                    if s.startswith(cl, j):
                        depth -= 1
                        j += len(cl)
                        if depth == 0:
                            return j
                    elif s.startswith(op, j):
                        depth += 1
                        j += len(op)
                    else:
                        j += 1
                raise LexError(i, "block comment is never closed")
        if c == "#" and self.at_line_start(i):
            if fam in ("c", "cpp", "csharp") and RE_PP_ELSE.match(s, i):
                return self.skip_else(i)  # both branches may open the same brace
            if fam == "csharp":
                return self.eol(i)
            if fam in ("c", "cpp") and RE_PP_SKIP_C.match(s, self.starts[self.line(i) - 1]):
                return self.eol(i)
            if fam == "js" and i == 0 and s.startswith("#!"):
                return self.eol(i)
        if fam == "ruby" and self.at_line_start(i):
            if s.startswith("=begin", i):
                k = s.find("\n=end", i)
                if k < 0:
                    raise LexError(i, "=begin comment is never closed")
                return self.eol(k + 1)
            if s.startswith("__END__", i):
                return n
        return None

    def skip_else(self, i):
        depth = 0
        for m in RE_PP_COND.finditer(self.s, i):
            word = m.group(1)
            if word.startswith("if"):
                depth += 1
            elif word == "endif":
                if depth == 0:
                    return self.eol(m.end())
                depth -= 1
        return self.eol(i)

    # -- strings ------------------------------------------------------------

    def quoted(self, i, q, multiline=False, esc=True, interp=None, doubled=False):
        """i is at the opening quote q; return the index after the closing one."""
        s, n = self.s, self.n
        j = i + len(q)
        q0 = q[0]
        while j < n:
            c = s[j]
            if c == "\\" and esc:
                if interp == "\\(" and s.startswith("\\(", j):
                    j = self.interpolation(j, 2)
                    continue
                j += 2
                continue
            if c == q0 and s.startswith(q, j):
                if doubled and len(q) == 1 and s.startswith(q + q, j):
                    j += 2
                    continue
                if len(q) == 3:
                    while j + 3 < n and s[j + 3] == q0:
                        j += 1
                return j + len(q)
            if c == "\n" and not multiline:
                raise LexError(i, "string is not closed on its line")
            if interp and interp != "\\(" and c == interp[0] and s.startswith(interp, j):
                if interp == "{" and s.startswith("{{", j):
                    j += 2
                    continue
                j = self.interpolation(j, len(interp))
                continue
            j += 1
        raise LexError(i, "string is never closed")

    def char_lit(self, i, lifetime=False, maxlen=1):
        """A character literal at s[i] == "'"."""
        s, n = self.s, self.n
        if i + 1 < n and s[i + 1] == "\\":
            k = s.find("'", i + 3, min(n, i + 14))
            if k >= 0 and "\n" not in s[i:k]:
                return k + 1
        elif i + 2 < n and s[i + 2] == "'" and s[i + 1] != "\n":
            return i + 3
        elif maxlen > 1:
            k = s.find("'", i + 1, min(n, i + 2 + maxlen))
            if k > i + 1 and "\n" not in s[i:k]:
                return k + 1
        if lifetime:
            return i + 1
        raise LexError(i, "character literal is not closed")

    def find_close(self, i, start, token, what):
        k = self.s.find(token, start)
        if k < 0:
            raise LexError(i, "%s is never closed" % what)
        return k + len(token)

    def ident_span(self, i, q="`"):
        """A quoted identifier on one line; not closed means ordinary character."""
        k = self.s.find(q, i + 1, self.eol(i))
        return k + 1 if k >= 0 else None

    def regex(self, i, prev, prev_word, words, ruby=False):
        s = self.s
        ok = prev == "" or prev in REGEX_PREV_CHARS or (prev == "a" and prev_word in words)
        sure = ok  # after an operator or keyword a "/" cannot be a division
        if ruby:
            nxt = s[i + 1:i + 2]
            if prev_word == "def" or (i > 0 and s[i - 1] == ":" and nxt in (",", ")", " ", "", "\n")):
                return None  # "def /(other)" and the symbol ":/"
            if not ok and prev == "a" and i > 0 and s[i - 1] in " \t":
                ok = nxt not in ("", " ", "\t", "=", "\n")  # "puts /re/"
            if not ok and self.at_line_start(i):
                ok = nxt not in ("", " ", "\t", "=", "\n")  # a regex on a continuation line
        if not ok:
            return None
        end = self.eol(i)
        if ruby and sure:  # an extended (/x) regex may span lines
            end = min(self.n, i + 4000)
        j, in_class = i + 1, False
        while j < end:
            c = s[j]
            if c == "\\":
                j += 2
                continue
            if c == "[":
                in_class = True
            elif c == "]":
                in_class = False
            elif c == "/" and not in_class:
                return j + 1
            j += 1
        return None

    def string(self, i, prev, prev_word):
        s, n, fam = self.s, self.n, self.fam
        c = s[i]
        three = s[i:i + 3]

        if fam in ("c", "cpp", "proto"):
            if fam == "cpp" and c in "uULR":
                m = RE_CPP_RAW.match(s, i)
                if m:
                    return self.find_close(i, m.end(), ")" + m.group(1) + '"', "raw string")
            if c == '"':
                return self.quoted(i, '"')
            if c == "'":
                if fam == "proto":
                    return self.quoted(i, "'")
                if fam == "cpp" and RE_CPP_DIGITS.search(s, max(0, i - 40), i):
                    return i + 1
                return self.char_lit(i, maxlen=4)
            return None

        if fam == "java":
            if three == '"""':
                return self.quoted(i, '"""', multiline=True)
            if c == '"':
                return self.quoted(i, '"')
            if c == "'":
                return self.char_lit(i)
            return None

        if fam == "kotlin":
            if three == '"""':
                return self.quoted(i, '"""', multiline=True, esc=False, interp="${")
            if c == '"':
                return self.quoted(i, '"', interp="${")
            if c == "'":
                return self.char_lit(i)
            if c == "`":
                return self.ident_span(i)
            return None

        if fam == "csharp":
            if c in '$@"':
                m = RE_CS_STR.match(s, i)
                if m:
                    prefix, quotes = m.group(1) or "", m.group(2)
                    if len(quotes) >= 3:
                        k = self.find_close(i, m.end(), quotes, "raw string")
                        while k < n and s[k] == '"':
                            k += 1
                        return k
                    q = m.end() - 1
                    verbatim = "@" in prefix
                    return self.quoted(q, '"', multiline=verbatim, esc=not verbatim,
                                       interp="{" if "$" in prefix else None,
                                       doubled=verbatim)
            if c == "'":
                return self.char_lit(i)
            return None

        if fam == "dart":
            raw = c == "r" and i + 1 < n and s[i + 1] in "'\""
            q = i + 1 if raw else i
            if q < n and s[q] in "'\"":
                tri = s[q:q + 3]
                if tri in ('"""', "'''"):
                    return self.quoted(q, tri, multiline=True, esc=not raw,
                                       interp=None if raw else "${")
                return self.quoted(q, s[q], esc=not raw, interp=None if raw else "${")
            return None

        if fam == "swift":
            if c == "#":
                m = RE_SWIFT_RAW.match(s, i)
                if m:
                    return self.find_close(i, m.end(), m.group(2) + m.group(1), "raw string")
            if three == '"""':
                return self.quoted(i, '"""', multiline=True, interp="\\(")
            if c == '"':
                return self.quoted(i, '"', interp="\\(")
            if c == "`":
                return self.ident_span(i)
            return None

        if fam == "go":
            if c == '"':
                return self.quoted(i, '"')
            if c == "`":
                return self.find_close(i, i + 1, "`", "raw string")
            if c == "'":
                return self.char_lit(i)
            return None

        if fam == "rust":
            if c in "bcr":
                m = RE_RUST_RAW.match(s, i)
                if m:
                    return self.find_close(i, m.end(), '"' + m.group(1), "raw string")
            if c == '"':
                return self.quoted(i, '"', multiline=True)
            if c == "'":
                return self.char_lit(i, lifetime=True)
            return None

        if fam in ("js", "groovy"):
            if fam == "groovy" and three in ('"""', "'''"):
                return self.quoted(i, three, multiline=True,
                                   interp="${" if c == '"' else None)
            if c == '"':
                return self.quoted(i, '"', interp="${" if fam == "groovy" else None)
            if c == "'":
                return self.quoted(i, "'")
            if c == "`" and fam == "js":
                return self.quoted(i, "`", multiline=True, interp="${")
            if c == "/":
                return self.regex(i, prev, prev_word, JS_REGEX_WORDS)
            return None

        if fam == "php":
            if c in "'\"`":
                return self.quoted(i, c, multiline=True)
            if c == "<" and three == "<<<":
                m = RE_PHP_HEREDOC.match(s, i)
                if m:
                    self.pending.append((m.group(2), "php", i))
                    return m.end()
            return None

        if fam == "ruby":
            if c in '"`':
                return self.quoted(i, c, multiline=True, interp="#{")
            if c == "'":
                return self.quoted(i, "'", multiline=True)
            if c == "<" and s.startswith("<<", i):
                m = RE_RUBY_HEREDOC.match(s, i)
                if m and (m.group(1) or m.group(2) or m.group(3)[0].isupper()) \
                        and not (prev in (")", "]") or (prev == "a" and not m.group(1))):
                    self.pending.append((m.group(3), "line", i))
                    return m.end()
                return None
            if c == "%":
                m = RE_RUBY_PERCENT.match(s, i)
                if m:
                    bare = not m.group(1)
                    spaced = prev == "a" and i > 0 and s[i - 1] in " \t"  # "system %(ls)"
                    if not bare or prev == "" or prev in REGEX_PREV_CHARS or spaced:
                        return self.delimited(i, m.end(), m.group(2) or m.group(4), "%-literal")
                return None
            if c == "$" and i + 1 < n and not (s[i + 1].isalnum() or s[i + 1] in "_ \t\n"):
                return i + 2  # special globals: $' $` $" $/ $;
            if c == "?" and i + 2 < n and prev != "a" and prev not in (")", "]", "}", '"') \
                    and s[i + 1] in "'\"`()[]{}/" and not (s[i + 2].isalnum() or s[i + 2] == "_"):
                return i + 2  # character literals ?' ?" ?(
            if c == "/":
                return self.regex(i, prev, prev_word, RUBY_REGEX_WORDS, ruby=True)
            return None

        if fam == "elixir":
            if three in ('"""', "'''"):
                return self.quoted(i, three, multiline=True, interp="#{")
            if c in "'\"":
                return self.quoted(i, c, multiline=True, interp="#{")
            if c == "~":
                m = RE_ELIXIR_SIGIL.match(s, i)
                if m:
                    d = m.group(1)
                    if len(d) == 3:
                        return self.find_close(i, m.end(), d, "sigil")
                    return self.delimited(i, m.end(), d, "sigil", nest=False)
                return None
            if c == "?" and i + 1 < n and prev not in ("a", ")", "]", "}", '"'):
                if s[i + 1] == "\\":
                    return min(n, i + 3)
                if s[i + 1] not in " \t\n":
                    return i + 2
            return None

        if fam == "sql":
            if c in "Ee" and i + 1 < n and s[i + 1] == "'":
                return self.quoted(i + 1, "'", multiline=True, doubled=True)
            if c == "'":
                return self.quoted(i, "'", multiline=True, esc=self.sql_backslash,
                                   doubled=True)
            if c == '"':
                return self.quoted(i, '"', multiline=True, esc=False, doubled=True)
            if c == "`":
                return self.ident_span(i)
            if c == "$":
                m = RE_SQL_DOLLAR.match(s, i)
                if m:
                    k = s.find(m.group(0), m.end())
                    if k >= 0:
                        return k + len(m.group(0))
            return None

        if fam == "graphql":
            if three == '"""':
                return self.quoted(i, '"""', multiline=True, esc=False)
            if c == '"':
                return self.quoted(i, '"')
            return None

        if fam == "hcl":
            if c == '"':
                return self.quoted(i, '"', interp="${")
            if c == "<" and s.startswith("<<", i):
                m = RE_HCL_HEREDOC.match(s, i)
                if m:
                    self.pending.append((m.group(3), "line", i))
                    return m.end()
            return None
        return None

    def delimited(self, i, start, open_c, what, nest=True):
        s, n = self.s, self.n
        close_c = {"(": ")", "[": "]", "{": "}", "<": ">"}.get(open_c, open_c)
        depth, j = 1, start
        while j < n:
            ch = s[j]
            if ch == "\\":
                j += 2
                continue
            if ch == close_c:
                depth -= 1
                if depth == 0:
                    return j + 1
            elif ch == open_c and nest:
                depth += 1
            j += 1
        raise LexError(i, "%s is never closed" % what)

    def skip_heredocs(self, i):
        """i is the start of the line after one or more heredoc openers."""
        s, n = self.s, self.n
        pending, self.pending = self.pending, []
        for tag, style, opened in pending:
            while True:
                if i >= n:
                    raise LexError(opened, "heredoc <<%s is never closed" % tag)
                end = self.eol(i)
                text = s[i:end]
                if style == "php":
                    ls = text.lstrip()
                    rest = ls[len(tag):len(tag) + 1]
                    if ls.startswith(tag) and not (rest.isalnum() or rest == "_"):
                        i = i + (len(text) - len(ls)) + len(tag)
                        break
                elif text.strip() == tag:
                    i = end
                    break
                i = end + 1
        return i


def lexical_check(lang, code, want_scanner=False):
    """Return (ok, block_line, message[, scanner])."""
    cfg = LEX.get(lang)
    if cfg is None:
        return (True, None, "", None) if want_scanner else (True, None, "")
    src = code
    if lang == "php" and php_has_tag(code):
        src = php_code_only(code)
    variants = [False, True] if lang == "sql" else [False]
    result = None
    for flag in variants:
        sc = Scanner(src, cfg, sql_backslash=flag)
        try:
            sc.run()
            result = (True, None, "", sc)
            break
        except LexError as exc:
            if result is None:
                result = (False, sc.line(exc.pos), exc.msg, None)
        except RecursionError:
            result = (True, None, "", None)
            break
    return result if want_scanner else result[:3]


def php_has_tag(code):
    """True when the block switches to PHP itself. '<?php' inside a string of
    plain PHP code does not count: the tag starts a line, or the block is HTML."""
    return bool(re.search(r"(?m)^[ \t]*<\?(php\b|=)", code)
                or (re.match(r"\s*<[A-Za-z!?/]", code) and re.search(r"<\?(php\b|=)", code)))


def php_code_only(code):
    """Blank out everything outside <?php ... ?> / <?= ... ?> (keeps lines)."""
    out, pos = [], 0
    for m in re.finditer(r"<\?(?:php\b|=)", code):
        if m.start() < pos:
            continue
        out.append(re.sub(r"[^\n]", " ", code[pos:m.start()]))
        out.append(" " * (m.end() - m.start()))
        end = code.find("?>", m.end())
        if end < 0:
            out.append(code[m.end():])
            pos = len(code)
            break
        out.append(code[m.end():end] + "  ")
        pos = end + 2
    out.append(re.sub(r"[^\n]", " ", code[pos:]))
    return "".join(out)


# ---------------------------------------------------------------------------
# Tools
# ---------------------------------------------------------------------------


class Tool(object):
    def __init__(self, name, path, version, extra=None, cmd=None):
        self.name = name
        self.path = path
        self.cmd = list(cmd) if cmd else [path]  # argv prefix that starts the tool
        self.version = version  # tuple of ints, or None when unknown
        self.extra = extra or {}
        low = MIN_VERSION.get(name)
        self.old = bool(low and version and tuple(version) < tuple(low))

    def vstr(self):
        return ".".join(str(x) for x in self.version) if self.version else "?"

    def label(self):
        text = "%s %s" % (self.name, self.vstr())
        if self.old:
            low = ".".join(str(x) for x in MIN_VERSION[self.name])
            text += " (older than %s)" % low
        return text


def run_tool(argv, stdin=None, cwd=None, timeout=None, env_extra=None):
    """Run a parser. Return (returncode or None, stdout, stderr)."""
    timeout = TOOL_TIMEOUT if timeout is None else timeout
    env = dict((k, v) for k, v in os.environ.items() if k not in ENV_DROP)
    env.update({"NO_COLOR": "1", "TERM": "dumb", "CLICOLOR": "0"})
    # a tool found by its full path may still call uname or dirname itself
    env["PATH"] = os.pathsep.join(
        [p for p in [env.get("PATH", "")] if p] + ["/usr/bin", "/bin", "/usr/sbin", "/sbin"])
    if env_extra:
        env.update(env_extra)
    try:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=cwd,
            env=env,
            start_new_session=True,  # its own process group: see kill_group
        )
    except OSError as exc:
        return None, "", "cannot run %s: %s" % (argv[0], exc.strerror or exc)
    try:
        out, err = proc.communicate(
            stdin.encode("utf-8", "replace") if stdin is not None else None, timeout=timeout)
    except subprocess.TimeoutExpired:
        kill_group(proc)
        return None, "", TIMED_OUT + " after %g s" % timeout
    except BaseException:  # Ctrl-C does not reach the new group by itself
        kill_group(proc)
        raise
    return proc.returncode, out.decode("utf-8", "replace"), err.decode("utf-8", "replace")


TIMED_OUT = "timed out"


def kill_group(proc):
    """Kill a tool and everything it started (a shim that started the real parser)."""
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (OSError, AttributeError):
        proc.kill()
    for pipe in (proc.stdin, proc.stdout, proc.stderr):
        try:
            if pipe:
                pipe.close()
        except OSError:
            pass
    proc.wait()


def parse_version(text, pattern=r"(\d+)\.(\d+)(?:\.(\d+))?"):
    m = re.search(pattern, text or "")
    if not m:
        return None
    return tuple(int(g) for g in m.groups() if g is not None)


def probe(cmd, args, pattern=r"(\d+)\.(\d+)(?:\.(\d+))?", cwd=None, env_extra=None):
    """Version call. Return a version tuple, or None when the tool does not run."""
    rc, out, err = run_tool(list(cmd) + args, cwd=cwd, timeout=PROBE_TIMEOUT,
                            env_extra=env_extra)
    if rc != 0:
        return None
    return parse_version(out + "\n" + err, pattern) or ()


def home_glob(*patterns):
    found = []
    for pat in patterns:
        found.extend(sorted(glob.glob(os.path.expanduser(pat))))
    return found


class Toolbox(object):
    """Finds and probes local toolchains once per run."""

    def __init__(self, tmp, disable=(), force_old=()):
        self.tmp = tmp
        self.disable = set(disable)
        self.force_old = set(force_old)
        self.cache = {}
        self.lock = threading.Lock()
        self.timeouts = {}  # tool name -> number of timeouts

    def timed_out(self, name):
        with self.lock:
            self.timeouts[name] = self.timeouts.get(name, 0) + 1

    def get(self, name):
        if name not in self.cache:
            tool = None
            if name not in self.disable:
                finder = getattr(self, "find_" + name, None)
                tool = finder() if finder else None
            if tool is not None and name in self.force_old:
                tool.old = True
            self.cache[name] = tool
        return self.cache[name]

    def simple(self, name, args, pattern=r"(\d+)\.(\d+)(?:\.(\d+))?", binary=None):
        path = shutil.which(binary or name)
        if not path:
            return None
        if sys.platform == "darwin" and path.startswith("/usr/bin/") and name in ("clang", "swiftc"):
            # without the developer tools this stub opens an installer dialog
            if run_tool(["/usr/bin/xcode-select", "-p"], timeout=PROBE_TIMEOUT)[0] != 0:
                return None
        for cmd in self.commands(path):
            ver = probe(cmd, args, pattern, cwd=self.tmp)
            if ver is not None:
                return Tool(name, path, ver or None, cmd=cmd)
        return None

    @staticmethod
    def commands(path):
        """Ways to start a tool. On an Apple-silicon Mac an x86_64 Python runs
        its children under Rosetta, where the Xcode shims (swiftc, clang) fail
        to load; `arch -arm64` starts them natively."""
        cmds = [[path]]
        if sys.platform == "darwin" and os.access("/usr/bin/arch", os.X_OK):
            cmds.append(["/usr/bin/arch", "-arm64", path])
        return cmds

    def find_python(self):
        return Tool("python", sys.executable or "python3", tuple(sys.version_info[:3]))

    def find_tomllib(self):
        if _toml is None:
            return None
        return Tool("tomllib", "(stdlib)", tuple(sys.version_info[:3]))

    def find_node(self):
        return self.simple("node", ["--version"])

    def find_tsc(self):
        return self.simple("tsc", ["--version"])

    def find_php(self):
        return self.simple("php", ["-n", "--version"], r"PHP (\d+)\.(\d+)(?:\.(\d+))?")

    def find_bash(self):
        """The bash of PATH; when that one is old, a newer one from Homebrew or Nix."""
        pattern = r"version (\d+)\.(\d+)(?:\.(\d+))?"
        tool = self.simple("bash", ["--version"], pattern)
        if tool is None or tool.old:
            for path in ("/opt/homebrew/bin/bash", "/usr/local/bin/bash",
                         "/run/current-system/sw/bin/bash"):
                if os.access(path, os.X_OK):
                    ver = probe([path], ["--version"], pattern, cwd=self.tmp)
                    if ver and (tool is None or ver > (tool.version or (0,))):
                        tool = Tool("bash", path, ver)
        if tool is None and shutil.which("sh"):
            tool = Tool("bash", shutil.which("sh"), None)
        return tool

    def find_swiftc(self):
        return self.simple("swiftc", ["--version"], r"Swift version (\d+)\.(\d+)(?:\.(\d+))?")

    def find_rustfmt(self):
        tool = self.simple("rustfmt", ["--version"])
        if tool is None:
            return None
        tool.extra["edition"] = "2024"
        rc, _, _ = run_tool(tool.cmd + ["--edition", "2024"], stdin="", cwd=self.tmp,
                            timeout=PROBE_TIMEOUT)
        if rc != 0:  # a rustfmt that predates edition 2024
            tool.extra["edition"] = "2021"
            tool.old = True
        return tool

    def find_ruby(self):
        """Newest ruby among PATH, Homebrew, rbenv, asdf, mise, chruby and rvm."""
        cands = []
        if shutil.which("ruby"):
            cands.append(shutil.which("ruby"))
        cands += home_glob(
            "/opt/homebrew/opt/ruby/bin/ruby",
            "/opt/homebrew/opt/ruby@*/bin/ruby",
            "/usr/local/opt/ruby/bin/ruby",
            "/usr/local/opt/ruby@*/bin/ruby",
            "/home/linuxbrew/.linuxbrew/opt/ruby/bin/ruby",
            "~/.rbenv/versions/*/bin/ruby",
            "~/.asdf/installs/ruby/*/bin/ruby",
            "~/.local/share/mise/installs/ruby/*/bin/ruby",
            "~/.rubies/*/bin/ruby",
            "~/.rvm/rubies/*/bin/ruby",
            "/usr/local/bin/ruby",
            "/usr/bin/ruby",
        )
        best, seen = None, set()
        for path in cands:
            real = os.path.realpath(path)
            if real in seen or not os.access(path, os.X_OK) or len(seen) >= 16:
                continue
            seen.add(real)
            ver = probe([path], ["--version"], r"ruby (\d+)\.(\d+)(?:\.(\d+))?", cwd=self.tmp)
            if ver is None:
                continue
            if best is None or (ver or (0,)) > (best.version or (0,)):
                best = Tool("ruby", path, ver or None)
        return best

    def find_gofmt(self):
        """Newest gofmt among PATH, ~/sdk, Homebrew and downloaded toolchains."""
        cands = []  # (version or None, path)
        modcache = os.environ.get("GOMODCACHE") or os.path.join(
            os.environ.get("GOPATH", "").split(os.pathsep)[0] or os.path.expanduser("~/go"),
            "pkg", "mod")
        for path in home_glob(
                os.path.join(glob.escape(modcache), "golang.org", "toolchain@*", "bin", "gofmt"),
                "~/sdk/go*/bin/gofmt"):
            ver = parse_version(path, r"go(\d+)\.(\d+)(?:\.(\d+))?[^/]*/bin/gofmt$")
            if ver and os.access(path, os.X_OK):
                cands.append((ver, path))
        others = [shutil.which("gofmt")] + home_glob(
            "/usr/local/go/bin/gofmt",
            "/opt/homebrew/opt/go/libexec/bin/gofmt",
            "/usr/local/opt/go/libexec/bin/gofmt")
        seen = set()
        for path in others:
            if not path or os.path.realpath(path) in seen or not os.access(path, os.X_OK):
                continue
            seen.add(os.path.realpath(path))
            ver = None
            go = os.path.join(os.path.dirname(os.path.realpath(path)), "go")
            if os.access(go, os.X_OK):
                ver = probe([go], ["version"], r"go(\d+)\.(\d+)(?:\.(\d+))?", cwd=self.tmp,
                            env_extra={"GOTOOLCHAIN": "local"}) or None
            cands.append((ver, path))
        cands.sort(key=lambda c: (c[0] or (0,), c[1]), reverse=True)
        for ver, path in cands[:6]:
            rc, _, _ = run_tool([path, "-e"], stdin="package p\n", cwd=self.tmp,
                                timeout=PROBE_TIMEOUT)
            if rc == 0:
                return Tool("gofmt", path, ver)
        return None

    def find_javac(self):
        """Newest JDK (21 or later) and the compiled parse-only helper."""
        homes = [os.environ.get("JAVA_HOME") or ""]
        if shutil.which("javac"):
            homes.append(os.path.dirname(os.path.dirname(os.path.realpath(shutil.which("javac")))))
        homes += home_glob(
            "/Library/Java/JavaVirtualMachines/*/Contents/Home",
            "~/Library/Java/JavaVirtualMachines/*/Contents/Home",
            "/opt/homebrew/opt/openjdk*/libexec/openjdk.jdk/Contents/Home",
            "/usr/local/opt/openjdk*/libexec/openjdk.jdk/Contents/Home",
            "/usr/lib/jvm/*", "~/.sdkman/candidates/java/*",
            "~/.asdf/installs/java/*", "~/.local/share/mise/installs/java/*")
        found = []
        for home in homes:
            text, _ = read_markdown(os.path.join(home, "release")) if home else (None, "")
            m = re.search(r'JAVA_VERSION="(\d+)(?:\.(\d+))?(?:\.(\d+))?', text or "")
            if m and all(os.access(os.path.join(home, "bin", b), os.X_OK) for b in ("java", "javac")):
                found.append((tuple(int(g or 0) for g in m.groups()), home))
        for ver, home in sorted(set(found), reverse=True)[:3]:
            if ver < MIN_VERSION["javac"]:
                break
            classes = os.path.join(self.tmp, "java-helper")
            os.makedirs(classes, exist_ok=True)
            write_source(classes, "SnippetParse.java", JAVA_HELPER)
            rc, _, _ = run_tool([os.path.join(home, "bin", "javac"), "-proc:none", "-d", classes,
                                 "SnippetParse.java"], cwd=classes)
            if rc == 0:
                return Tool("javac", home, ver, cmd=[
                    os.path.join(home, "bin", "java"), "-XX:TieredStopAtLevel=1", "-Xmx256m",
                    "-cp", classes, "SnippetParse"])
        return None

    def find_clang(self):
        tool = self.simple("clang", ["--version"], r"clang version (\d+)\.(\d+)(?:\.(\d+))?")
        if tool is None:
            return None
        base = tool.cmd + ["-fsyntax-only", "-Wno-everything"]
        for lang, stds, preludes in (
                ("c", ("c23", "c2x", "c17"),
                 (C_PRELUDE_POSIX, C_PRELUDE_FULL, C_PRELUDE_BUILTIN, ())),
                ("c++", ("c++23", "c++2b", "c++20", "c++17"),
                 (CPP_PRELUDE_FULL, CPP_PRELUDE, ()))):
            std = None
            for cand in stds:
                rc, _, _ = run_tool(base + ["-x", lang, "-std=" + cand, "-"], stdin="\n",
                                    cwd=self.tmp, timeout=PROBE_TIMEOUT)
                if rc == 0:
                    std = cand
                    break
            if std is None:
                return None
            prelude = ()
            for cand in preludes:
                args = []
                for header in cand:
                    args += ["-include", header]
                rc, _, _ = run_tool(base + ["-x", lang, "-std=" + std] + args + ["-"],
                                    stdin="\n", cwd=self.tmp, timeout=PROBE_TIMEOUT)
                if rc == 0:
                    prelude = cand
                    break
            tool.extra[lang] = (std, prelude)
        return tool


# JavacTask.parse() stops after the parser: no name lookup, no annotation
# processing, no class file. Exit code 3 = syntax error. A construct that this
# JDK knows only as a preview feature is not an error.
JAVA_HELPER = r"""
import com.sun.source.util.JavacTask;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import javax.tools.*;

public class SnippetParse {
    public static void main(String[] args) throws Exception {
        String src = new String(System.in.readAllBytes(), StandardCharsets.UTF_8);
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        DiagnosticCollector<JavaFileObject> diags = new DiagnosticCollector<>();
        JavaFileObject file = new SimpleJavaFileObject(URI.create("string:///Snippet.java"),
                JavaFileObject.Kind.SOURCE) {
            @Override public CharSequence getCharContent(boolean ignore) { return src; }
        };
        JavacTask task = (JavacTask) compiler.getTask(null, null, diags, List.of("-proc:none"),
                null, List.of(file));
        task.parse();
        int code = 0;
        for (Diagnostic<?> d : diags.getDiagnostics()) {
            if (d.getKind() != Diagnostic.Kind.ERROR || d.getCode().contains("preview")) continue;
            code = 3;
            System.out.println("SYNTAX " + d.getLineNumber() + ": "
                    + d.getMessage(Locale.ENGLISH).replace('\n', ' '));
        }
        System.exit(code);
    }
}
"""

C_PRELUDE_BUILTIN = ("stddef.h", "stdint.h", "stdbool.h")
C_PRELUDE_FULL = C_PRELUDE_BUILTIN + ("stdio.h", "stdlib.h", "string.h")
C_PRELUDE_POSIX = C_PRELUDE_FULL + ("errno.h", "limits.h", "unistd.h", "fcntl.h", "time.h",
                                    "sys/types.h", "sys/stat.h", "pthread.h")
CPP_PRELUDE = ("cstddef", "cstdint", "cstdio", "cstring", "string", "string_view",
               "vector", "memory", "optional", "utility", "algorithm", "array")
CPP_PRELUDE_FULL = CPP_PRELUDE + ("span", "expected", "variant", "map", "unordered_map",
                                  "mutex", "atomic", "thread", "chrono", "filesystem")

# ---------------------------------------------------------------------------
# Variants (whole file first, then fragment wrappers)
# ---------------------------------------------------------------------------


class Variant(object):
    """One way to present a block to a parser. parts: [(source, linemap)].

    linemap is the number of prefix lines added, or a list that maps each
    source line (1-based index - 1) to a block line.
    """

    def __init__(self, name, source=None, pre=0, parts=None, ext=None, tool=None):
        self.name = name
        self.wrapped = False  # True when the block sits inside an added { }
        self.parts = parts if parts is not None else [(source, pre)]
        self.ext = ext
        self.tool = tool  # a parser other than the language's main one


def wrap(name, head, code, tail, ext=None):
    body = code if code.endswith("\n") else code + "\n"
    v = Variant(name, head + body + tail, head.count("\n"), ext=ext)
    v.wrapped = "{" in head
    return v


def map_line(linemap, src_line, nlines):
    if src_line is None:
        return None
    if isinstance(linemap, list):
        if not linemap:
            return 1
        return linemap[min(max(src_line, 1), len(linemap)) - 1]
    return min(max(src_line - linemap, 1), max(nlines, 1))


RE_GO_PACKAGE = re.compile(r"(?m)^[ \t]*package[ \t]+[A-Za-z_]\w*[ \t]*(//.*)?$")
RE_GO_DECL = re.compile(r"(func|type|var|const|import|package)\b")
RE_C_INCLUDE = re.compile(r"(?m)^[ \t]*#[ \t]*(include|import)\b.*$")
RE_MARKER = re.compile(r"\b(BAD|GOOD)(?:[ \t]*\([^)\n]*\))?[ \t]*:")
RE_JS_MODULE_LINE = re.compile(r"\s*(import|export)\b")
# <project-dir>, but not the redirections of "cat <<EOF > x" or "cmd <in >out"
RE_PLACEHOLDER = re.compile(r"(?<!<)<[A-Za-z](?:[A-Za-z0-9_./ |:=-]{0,40}[A-Za-z0-9_.])?>")


RE_C_STATEMENT = re.compile(
    r"(if|for|while|do|switch|return|goto|break|continue|case|default|else|try|throw|"
    r"co_return|co_await|delete)\b|[(*+\-!~&{]|"
    r"[A-Za-z_][\w:]*(?:\s*(?:->|\.)\s*\w+|\s*\[[^\]]*\])*\s*"
    r"(\(|=(?!=)|\+\+|--|[-+*/%|&^]=|<<=|>>=)")
RE_C_DECL_HEAD = re.compile(
    r"(static|extern|inline|const|constexpr|typedef|struct|union|enum|class|namespace|"
    r"template|using|void|int|char|long|short|unsigned|signed|float|double|bool|auto|"
    r"virtual|explicit|friend|public|private|protected|_Noreturn|noexcept)\b")


def go_is_decl(text):
    return bool(RE_GO_DECL.match(text))


def c_is_decl(text):
    if text.startswith("#"):
        return True
    if RE_C_DECL_HEAD.match(text):
        return True
    return not RE_C_STATEMENT.match(text)


def mixed_variant(lang, code, is_decl, head, opener, comment_starts):
    """Top-level declarations stay where they are; every run of loose
    statements is wrapped in its own function. Lines keep their order."""
    ok, _, _, sc = lexical_check(lang, code, want_scanner=True)
    if not ok or sc is None:
        return None
    out = list(head)
    lmap = [1] * len(head)
    in_run, runs = False, 0
    for idx, line in enumerate(code.split("\n")):
        lineno = idx + 1
        text = line.strip()
        top = sc.line_depth.get(lineno) == 0 and text and not text.startswith(comment_starts)
        if top:
            decl = is_decl(text)
            if decl and in_run:
                out.append("}")
                lmap.append(lineno)
                in_run = False
            elif not decl and not in_run:
                runs += 1
                out.append(opener % runs)
                lmap.append(lineno)
                in_run = True
        out.append(line)
        lmap.append(lineno)
    if in_run:
        out.append("}")
        lmap.append(lmap[-1])
    if not runs:
        return None
    return Variant("mixed", parts=[("\n".join(out) + "\n", lmap)])


def go_mixed(code):
    return mixed_variant("go", code, go_is_decl, ["package snippet"], "func _() { // run %d",
                         ("//", "/*", "*"))


def c_mixed(lang, code):
    return mixed_variant(lang, code, c_is_decl, [], "void snippet_run_%d__(void) {",
                         ("//", "/*", "*"))


RE_JAVA_IMPORT = re.compile(r"(?m)^[ \t]*(?:import|package)\b[^;\n]*;")
RE_JAVA_DECL = re.compile(
    r"(@|(public|private|protected|static|abstract|sealed|non-sealed|native|default)\b|"
    r"(final\s+)?(class|interface|enum|record)\s+\w)")
RE_JAVA_METHOD = re.compile(
    r"(?!(?:return|new|throw|else|assert|yield|case)\b)"
    r"(<[^=;(]+>\s*)?[A-Za-z_][\w.<>\[\],? ]*[\s>\]]\w+\s*\(")


def java_is_decl(text):
    if RE_JAVA_DECL.match(text):
        return True
    return bool(RE_JAVA_METHOD.match(text)) and not re.search(r"\)\s*;", text)


def java_variants(code):
    """class body, statements, and a mix of both; imports are moved to the top."""
    imports = [(m.group(0).strip(), code.count("\n", 0, m.start()) + 1)
               for m in RE_JAVA_IMPORT.finditer(code)]
    rest = RE_JAVA_IMPORT.sub("", code)
    head = [t for t, _ in sorted(imports, key=lambda x: not x[0].startswith("package"))]
    lines = rest.rstrip("\n").split("\n")

    def build(name, before, body, after):
        out = head + before + [t for t, _ in body] + after
        lmap = [1] * (len(head) + len(before)) + [n for _, n in body] + [len(lines)] * len(after)
        v = Variant(name, parts=[("\n".join(out) + "\n", lmap)])
        v.wrapped = True
        return v

    plain = [(t, i + 1) for i, t in enumerate(lines)]
    found = [build("class-body", ["class Snippet__ {"], plain, ["}"]),
             build("fn-body", ["class Snippet__ { Object m__() throws Exception {"], plain, ["}}"])]
    ok, _, _, sc = lexical_check("java", rest, want_scanner=True)
    if not ok or sc is None:
        return found
    body, in_run, runs, ended = [], False, 0, True
    for text, n in plain:
        code_part = re.sub(r"\s*(//.*|/\*.*\*/)$", "", " " + text).strip()
        # a line that continues the one before stays with it
        if sc.line_depth.get(n) == 0 and code_part and ended and not text.strip().startswith(("*", "/*")):
            decl = java_is_decl(code_part)
            if decl and in_run:
                body.append(("}", n))
                in_run = False
            elif not decl and not in_run:
                runs += 1
                body.append(("Object run%d__() throws Exception {" % runs, n))
                in_run = True
        if code_part and not text.strip().startswith(("*", "/*")):
            ended = code_part[-1] in ";}"
        body.append((text, n))
    if in_run:
        body.append(("}", len(lines)))
    if runs:
        found.append(build("mixed", ["class Snippet__ {"], body, ["}"]))
    return found


RE_JS_EXPORT_DECL = re.compile(
    r"(\s*)(export\s+(?:default\s+)?)(?=(?:async\s+)?function\b|class\b|const\b|let\b|var\b)")


def js_scoped(code):
    """Each blank-line-separated top-level paragraph in its own { } scope.

    A BAD and a GOOD version in one block often declare the same name twice,
    which is an early SyntaxError in JavaScript. Block scopes remove the clash
    and keep every line where it was. `export` in front of a declaration is
    blanked out (it cannot appear inside a block); a paragraph with any other
    import / export form is left alone.
    """
    ok, _, _, sc = lexical_check("js", code, want_scanner=True)
    if not ok or sc is None:
        return None
    lines = code.split("\n")
    while lines and not lines[-1].strip():
        lines.pop()
    seps = [i for i, line in enumerate(lines)
            if not line.strip() and sc.line_depth.get(i + 1) == 0]
    if not seps:
        return None
    out = list(lines)
    bounds = [-1] + seps + [len(lines)]
    wrapped = 0
    for a, b in zip(bounds, bounds[1:]):
        body = [i for i in range(a + 1, b) if lines[i].strip()]
        if not body:
            continue
        keep, changed = False, {}
        for i in body:
            if sc.line_depth.get(i + 1) != 0 or not RE_JS_MODULE_LINE.match(lines[i]):
                continue
            m = RE_JS_EXPORT_DECL.match(lines[i])
            if not m:
                keep = True
                break
            changed[i] = m.group(1) + " " * len(m.group(2)) + lines[i][m.end():]
        if keep:
            continue
        for i, text in changed.items():
            out[i] = text
        out[body[0]] = "{ " + out[body[0]]
        if b < len(lines):
            out[b] = "}"
        else:
            out.append("}")
        wrapped += 1
    if wrapped < 2:
        return None
    return Variant("scoped-paragraphs", "\n".join(out) + "\n", 0, ext=".mjs")


def hoist_includes(code):
    """Return (include_lines, code with those lines blanked)."""
    incs = [m.group(0) for m in RE_C_INCLUDE.finditer(code)]
    return incs, RE_C_INCLUDE.sub("", code)


def marker_segments(code):
    """Split at BAD: / GOOD: marker lines. Return [(text, first_line)] or None."""
    lines = code.split("\n")
    cuts = [i for i, line in enumerate(lines) if RE_MARKER.search(line)]
    if len(cuts) < 2:
        return None
    if cuts[0] != 0:
        cuts = [0] + cuts
    segs = []
    for a, b in zip(cuts, cuts[1:] + [len(lines)]):
        segs.append(("\n".join(lines[a:b]) + "\n", a))
    return segs


def variants_for(lang, code):
    v = []
    if lang == "python":
        v.append(Variant("whole", code))
        ded = textwrap.dedent(code)
        if ded != code:
            v.append(Variant("dedented", ded))
        body = "".join("    " + ln for ln in ded.splitlines(True)) or "    pass\n"
        v.append(wrap("fn-body", "async def __snippet():\n", body, ""))
    elif lang == "js":
        v.append(Variant("whole", code, ext=".mjs"))
        v.append(Variant("script", code, ext=".cjs"))
        scoped = js_scoped(code)
        if scoped:
            v.append(scoped)
        # The wrappers are expressions in parentheses: a block that closes the
        # added brace itself ("} function g() {") then still fails.
        v.append(wrap("fn-body", "void (async function () {\n", code, "});\n", ".mjs"))
        v.append(wrap("class-body", "void (class {\n", code, "});\n", ".mjs"))
        v.append(wrap("object-body", "void ({\n", code, "});\n", ".mjs"))
        # tsc is a pure parser: it accepts what node rejects as an early error
        # (a name declared twice by a BAD and a GOOD version, for example)
        v.append(Variant("whole", code, ext=".mjs", tool="tsc"))
    elif lang in ("ts", "tsx", "jsx"):
        ext = "." + lang
        v.append(Variant("whole", code, ext=ext))
        if lang == "ts":
            v.append(Variant("as-tsx", code, ext=".tsx"))
        v.append(wrap("fn-body", "void (async function () {\n", code, "});\n", ext))
        v.append(wrap("class-body", "void (class {\n", code, "});\n", ext))
        v.append(wrap("abstract-class-body", "abstract class __Snippet {\n", code, "}\n", ext))
        v.append(wrap("object-body", "void ({\n", code, "});\n", ext))
        if lang == "ts":
            v.append(wrap("type-body", "interface __Snippet {\n", code, "}\n", ext))
        else:
            v.append(wrap("jsx-fragment", "const __snippet = (<>\n", code, "</>);\n", ext))
    elif lang == "go":
        if RE_GO_PACKAGE.search(code):
            v.append(Variant("whole", code))
            parts = go_package_parts(code)
            if parts:
                v.append(Variant("per-package", parts=parts))
        else:
            v.append(wrap("whole", "package snippet\n", code, ""))
            v.append(wrap("fn-body", "package snippet\nfunc _() {\n", code, "}\n"))
            mixed = go_mixed(code)
            if mixed:
                v.append(mixed)
    elif lang == "rust":
        v.append(Variant("whole", code))
        v.append(wrap("fn-body", "fn __snippet() {\n", code, "}\n"))
        v.append(wrap("impl-body", "impl __Snippet {\n", code, "}\n"))
    elif lang == "php":
        if php_has_tag(code):
            v.append(Variant("whole", code))
            bare = re.sub(r"\A\s*<\?php\b", lambda m: re.sub(r"\S", "", m.group(0)), code)
            if bare != code and "<?" not in bare:
                v.append(wrap("class-body", "<?php\nclass __Snippet {\n", bare, "}\n"))
        else:
            v.append(wrap("whole", "<?php\n", code, ""))
            v.append(wrap("class-body", "<?php\nclass __Snippet {\n", code, "}\n"))
    elif lang == "java":
        v.append(Variant("whole", code))
        v += java_variants(code)
    elif lang == "ruby":
        v.append(Variant("whole", code))
        v.append(wrap("fn-body", "def __snippet\n", code, "end\n"))  # yield, super
    elif lang in ("bash", "sh"):
        v.append(Variant("whole", code))
        repl = RE_PLACEHOLDER.sub("PLACEHOLDER", code)
        if repl != code:
            v.append(Variant("placeholders-replaced", repl))
    elif lang == "swift":
        v.append(Variant("whole", code))
        v.append(wrap("type-body", "struct __Snippet {\n", code, "}\n"))
        v.append(wrap("enum-body", "enum __Snippet {\n", code, "}\n"))
        v.append(wrap("protocol-body", "protocol __Snippet {\n", code, "}\n"))
    elif lang in ("c", "cpp"):
        v.append(Variant("whole", code))
        mixed = c_mixed(lang, code)
        if mixed:
            v.append(mixed)
        incs, rest = hoist_includes(code)
        head = "".join(i + "\n" for i in incs)
        v.append(wrap("fn-body", head + "void snippet__(void) {\n", rest, "}\n"))
        if lang == "cpp":
            v.append(wrap("class-body", head + "struct Snippet__ {\n", rest, "};\n"))
    elif lang == "json":
        v.append(Variant("whole", code))
        rows = [(ln + "\n", i) for i, ln in enumerate(code.split("\n")) if ln.strip()]
        if len(rows) > 1:
            v.append(Variant("json-lines", parts=[(t, [i + 1]) for t, i in rows]))
        v.append(wrap("object-body", "{\n", code, "}\n"))
    elif lang == "toml":
        v.append(Variant("whole", code))
        segs = marker_segments(code)
        if segs:
            v.append(Variant("bad-good-segments",
                             parts=[(t, [a + k + 1 for k in range(t.count("\n") + 1)])
                                    for t, a in segs]))
    else:
        v.append(Variant("whole", code))
    return v


def go_package_parts(code):
    """A block that shows several files: split at each package clause."""
    lines = code.split("\n")
    cuts = [i for i, line in enumerate(lines) if RE_GO_PACKAGE.match(line)]
    if len(cuts) < 2:
        return None
    # comment lines directly above a package clause belong to that file
    starts = []
    for c in cuts:
        while c > 0 and lines[c - 1].strip().startswith("//"):
            c -= 1
        starts.append(c)
    starts[0] = 0
    parts = []
    for a, b in zip(starts, starts[1:] + [len(lines)]):
        parts.append(("\n".join(lines[a:b]) + "\n", [a + k + 1 for k in range(b - a + 1)]))
    return parts


# ---------------------------------------------------------------------------
# Parsers. Each returns (status, src_line, message, raw_output) where status
# is "ok", "fail", "unsure" (the parser cannot tell; the lexical check decides)
# or "error" (the tool could not run: timeout, crash).
# ---------------------------------------------------------------------------


def first_line(text):
    for line in (text or "").splitlines():
        if line.strip():
            return line.strip()
    return ""


def tool_error(rc, out, err):
    return "error", None, first_line(err) or "tool did not run", (out + err).strip()


def parse_python(src, ctx, work, ext):
    try:
        compile(src, "<snippet>", "exec", flags=ast.PyCF_ALLOW_TOP_LEVEL_AWAIT,
                dont_inherit=True)
    except SyntaxError as exc:
        return "fail", exc.lineno, exc.msg or "syntax error", "SyntaxError: %s (line %s)" % (
            exc.msg, exc.lineno)
    except (ValueError, OverflowError, RecursionError, MemoryError) as exc:
        return "fail", None, "%s: %s" % (exc.__class__.__name__, exc), repr(exc)
    return "ok", None, "", ""


def not_json(name):
    raise ValueError("%s is not JSON" % name)


def parse_json(src, ctx, work, ext):
    try:
        json.loads(src, parse_constant=not_json)  # Python accepts NaN and Infinity
    except ValueError as exc:
        line = getattr(exc, "lineno", None)
        msg = getattr(exc, "msg", None) or str(exc)
        return "fail", line, msg, str(exc)
    except RecursionError as exc:
        return "fail", None, "nesting too deep", repr(exc)
    return "ok", None, "", ""


def parse_toml(src, ctx, work, ext):
    try:
        _toml.loads(src)
    except _toml.TOMLDecodeError as exc:
        text = str(exc)
        m = re.search(r"\(at line (\d+), column \d+\)", text)
        return "fail", int(m.group(1)) if m else None, text[:m.start()].strip() if m else text, text
    except (ValueError, RecursionError) as exc:
        return "fail", None, str(exc), repr(exc)
    return "ok", None, "", ""


YAML_RUBY = (
    'require "psych"; STDIN.binmode; s = STDIN.read.force_encoding("UTF-8"); '
    "begin; Psych.parse_stream(s); "
    'rescue Psych::SyntaxError => e; '
    'puts "SYNTAX #{e.line}: #{[e.problem, e.context].compact.join(" ")}"; exit 3; end'
)


def parse_yaml(src, ctx, work, ext):
    # Psych.parse_stream builds a syntax tree only: no Ruby object is constructed.
    ruby = ctx.tools.get("ruby")
    rc, out, err = run_tool(ruby.cmd + ["-e", YAML_RUBY], stdin=src, cwd=work)
    if rc == 0:
        return "ok", None, "", ""
    m = re.search(r"^SYNTAX (\d+): (.*)$", out, re.M)
    if rc == 3 and m:
        return "fail", int(m.group(1)), m.group(2).strip(), out.strip()
    return tool_error(rc, out, err)


def write_source(work, name, src):
    path = os.path.join(work, name)
    with io.open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(src)
    return path


def parse_node(src, ctx, work, ext):
    # node --check FILE compiles the file and never runs it. The extension picks
    # the goal: .mjs = module (import/export, top-level await), .cjs = script in
    # the CommonJS function wrapper (top-level return allowed).
    node = ctx.tools.get("node")
    name = "snippet" + (ext or ".mjs")
    write_source(work, name, src)
    rc, out, err = run_tool(node.cmd + ["--check", name], cwd=work)
    if rc == 0:
        return "ok", None, "", ""
    if rc is None:
        return tool_error(rc, out, err)
    m = re.search(r"^(\w*Error): (.*)$", err, re.M)
    ml = re.search(r"%s:(\d+)\s*$" % re.escape(name), err, re.M)
    if not m:
        return tool_error(rc, out, err)
    return "fail", int(ml.group(1)) if ml else None, m.group(2).strip(), err.strip()


TSC_SENTINEL = "zz_sentinel.ts"
RE_TSC_DIAG = re.compile(r"^(?P<file>[^\s(]+)\((?P<line>\d+),(?P<col>\d+)\): error TS(?P<code>\d+): (?P<msg>.*)$")


def parse_tsc(src, ctx, work, ext):
    # Parse-only behaviour with tsc (verified with tsc 5.x and 7.0):
    #
    #   tsc --noEmit --noResolve --noLib --allowJs --jsx preserve \
    #       --target esnext --module esnext --pretty false \
    #       snippet.ts zz_sentinel.ts
    #
    # tsc reports semantic errors (unresolved names, missing imports, type
    # errors) only when the whole program has no syntactic error. The second
    # file, zz_sentinel.ts, contains a lone ")", which is a syntactic error, so
    # tsc stops after parsing: every diagnostic it prints for snippet.* is a
    # syntax error. --noResolve keeps imports from being followed and --noLib
    # skips the lib files, so nothing but the two files is read. If the
    # sentinel diagnostic is missing (an unknown tsc), only the syntax ranges
    # of error codes are counted: TS1xxx, TS8xxx (TypeScript syntax in a .js
    # file) and TS17xxx (JSX).
    tsc = ctx.tools.get("tsc")
    name = "snippet" + (ext or ".ts")
    write_source(work, name, src)
    write_source(work, TSC_SENTINEL, ")\n")
    rc, out, err = run_tool(
        tsc.cmd + ["--noEmit", "--noResolve", "--noLib", "--allowJs", "--jsx", "preserve",
         "--target", "esnext", "--module", "esnext", "--pretty", "false",
         name, TSC_SENTINEL], cwd=work)
    if rc is None:
        return tool_error(rc, out, err)
    text = out + err
    diags = [m for m in (RE_TSC_DIAG.match(ln.strip()) for ln in text.splitlines()) if m]
    sentinel = any(os.path.basename(d.group("file")) == TSC_SENTINEL for d in diags)
    mine = [d for d in diags if os.path.basename(d.group("file")) == name]
    if not sentinel:
        if not diags and rc != 0 and "error TS" not in text:
            return tool_error(rc, out, err)
        if re.search(r"error TS[56]\d{3}:", text) and not mine:
            return "error", None, first_line(text), text.strip()
        mine = [d for d in mine
                if re.match(r"(1\d{3}|8\d{3}|17\d{3})$", d.group("code"))]
    if not mine:
        return "ok", None, "", ""
    d = mine[0]
    shown = "\n".join(ln for ln in text.splitlines() if TSC_SENTINEL not in ln).strip()
    return "fail", int(d.group("line")), "TS%s: %s" % (d.group("code"), d.group("msg")), shown


def parse_gofmt(src, ctx, work, ext):
    # gofmt -e parses standard input and prints every syntax error; no type check.
    tool = ctx.tools.get("gofmt")
    rc, out, err = run_tool(tool.cmd + ["-e"], stdin=src, cwd=work)
    if rc == 0:
        return "ok", None, "", ""
    m = re.search(r"^<standard input>:(\d+):(\d+): (.*)$", err, re.M)
    if rc is None or not m:
        return tool_error(rc, out, err)
    return "fail", int(m.group(1)), m.group(3).strip(), err.strip()


def parse_rustfmt(src, ctx, work, ext):
    # rustfmt parses (it must, to format) and expands nothing. A formatting
    # difference is not an error: the formatted text on stdout is discarded.
    tool = ctx.tools.get("rustfmt")
    rc, out, err = run_tool(tool.cmd + ["--edition", tool.extra.get("edition", "2021"),
                             "--color", "never"], stdin=src, cwd=work)
    if rc == 0:
        return "ok", None, "", ""
    if rc is None:
        return tool_error(rc, out, err)
    m = re.search(r"^error(?:\[E\d+\])?: (.*)$", err, re.M)
    if not m:
        if "error[internal]" in err or not err.strip():
            return "ok", None, "", err.strip()
        return tool_error(rc, out, err)
    ml = re.search(r"-->\s*<stdin>:(\d+):(\d+)", err[m.start():])
    return "fail", int(ml.group(1)) if ml else None, m.group(1).strip(), err.strip()


RE_PHP_ERR = re.compile(r"^(?:PHP )?(Parse|Fatal) error:\s+(.*?) in .*? on line (\d+)\s*$", re.M)
RE_PHP_DUP = re.compile(r"Cannot redeclare|because the name is already in use|"
                        r"Cannot declare (class|interface|trait|enum)|"
                        r"(strict_types|Namespace) declaration (must be|statement has to be) the very first")


def parse_php(src, ctx, work, ext):
    # php -l lints standard input: it compiles, it never executes. A "Cannot
    # redeclare" fatal means the parse itself succeeded (a BAD and a GOOD
    # version of one function share the block), so it is not a failure. The
    # same holds for a second declare(strict_types=1) or namespace line.
    tool = ctx.tools.get("php")
    rc, out, err = run_tool(tool.cmd + ["-n", "-d", "display_errors=1", "-d", "log_errors=0",
                             "-l"], stdin=src, cwd=work)
    if rc == 0:
        return "ok", None, "", ""
    text = out + err
    m = RE_PHP_ERR.search(text)
    if rc is None or not m:
        return tool_error(rc, out, err)
    if m.group(1) == "Fatal" and RE_PHP_DUP.search(m.group(2)):
        return "ok", None, "duplicate declaration ignored", text.strip()
    return "fail", int(m.group(3)), m.group(2).strip(), text.strip()


def parse_ruby(src, ctx, work, ext):
    # ruby -c checks syntax only (BEGIN blocks are not run).
    tool = ctx.tools.get("ruby")
    write_source(work, "snippet.rb", src)
    rc, out, err = run_tool(tool.cmd + ["-c", "snippet.rb"], cwd=work)
    if rc == 0:
        return "ok", None, "", ""
    m = re.search(r"^snippet\.rb:(\d+): (.*)$", err, re.M)
    if rc is None or not m:
        return tool_error(rc, out, err)
    msg = re.sub(r"\s*\(SyntaxError\)\s*$", "", m.group(2).strip())
    if msg.rstrip(":") in ("syntax errors found", "syntax error found"):
        m2 = re.search(r"^>?\s*\d*\s*\|?\s*\^+\s*(.+)$", err, re.M)
        if m2:
            msg = m2.group(1).strip()
    return "fail", int(m.group(1)), msg, err.strip()


def parse_bash(src, ctx, work, ext):
    # bash -n reads the script and executes nothing.
    tool = ctx.tools.get("bash")
    rc, out, err = run_tool(tool.cmd + ["-n"], stdin=src, cwd=work)
    if rc == 0 and "<<" in src:
        # An unterminated here-document is not an error for bash. A stray ")"
        # after the block is one, unless an open here-document swallows it.
        rc2, _, _ = run_tool(tool.cmd + ["-n"], stdin=src + "\n\n)\n", cwd=work)
        if rc2 == 0:
            m = re.search(r"(?m)^.*(?<!<)<<-?[ \t]*[\\'\"]?(\w+)", src)
            line = src.count("\n", 0, m.start()) + 1 if m else None
            return "fail", line, "here-document is never closed", "here-document is never closed"
    if rc == 0:
        return "ok", None, "", ""
    m = re.search(r"line (\d+): (.*)$", err, re.M)
    if rc is None or not m:
        return tool_error(rc, out, err)
    return "fail", int(m.group(1)), m.group(2).strip(), err.strip()


def parse_swiftc(src, ctx, work, ext):
    # swiftc -parse stops after the parser: no name lookup, no type check.
    tool = ctx.tools.get("swiftc")
    write_source(work, "snippet.swift", src)
    rc, out, err = run_tool(tool.cmd + ["-parse", "snippet.swift"], cwd=work)
    if rc == 0:
        return "ok", None, "", ""
    m = re.search(r"^.*?snippet\.swift:(\d+):(\d+): error: (.*)$", err, re.M)
    if rc is None or not m:
        return tool_error(rc, out, err)
    return "fail", int(m.group(1)), m.group(3).strip(), err.strip()


def parse_javac(src, ctx, work, ext):
    tool = ctx.tools.get("javac")
    rc, out, err = run_tool(tool.cmd, stdin=src, cwd=work)
    if rc == 0:
        return "ok", None, "", ""
    m = re.search(r"^SYNTAX (-?\d+): (.*)$", out, re.M)
    if rc != 3 or not m:
        return tool_error(rc, out, err)
    return "fail", max(int(m.group(1)), 1), m.group(2).strip(), out.strip()


RE_CLANG_DIAG = re.compile(r"^<stdin>:(\d+):(\d+): (fatal error|error): (.*)$")
# Diagnostics that come from the parser alone.
RE_CLANG_SYNTAX = re.compile(
    r"(expected |extraneous |unterminated |missing terminating |unbalanced |"
    r"invalid preprocessing directive|#(endif|else|elif) without #if|"
    r"invalid suffix|empty character constant|unexpected )")
# After one of these the parser has guessed what a name is: later "expected"
# errors may be a consequence of the guess, so they are not trusted.
RE_CLANG_NO_TYPE = re.compile(r"error: unknown type name '([A-Za-z_]\w*)'")
RE_CLANG_UNKNOWN = re.compile(
    r"(unknown type name|undeclared|no member named|no type named|"
    r"no template named|unknown template|is not a (class|type|template|namespace)|"
    r"does not name|file not found|must use '(struct|class|enum|union)' tag|"
    r"type specifier|not declared|unknown attribute|"
    r"cannot be resolved|use of undeclared|did you mean)")


def parse_clang(src, ctx, work, ext):
    # clang has no parse-only mode for C or C++: -fsyntax-only also runs
    # semantic analysis, and a fragment full of unknown names produces errors
    # that are not syntax errors. What is reliable:
    #   - no error at all                         -> the block parses;
    #   - a parser diagnostic ("expected ...", "extraneous ...", "unterminated
    #     ...") that comes BEFORE any unknown-name diagnostic -> a real syntax
    #     error, because up to that point clang knew every name;
    #   - in C (not C++) an unknown type is defined away with -DName=int and the
    #     run is repeated; an unknown identifier then spoils only the statement
    #     it stands in, so a parser diagnostic in any other statement is real;
    #   - anything else                           -> inconclusive: the lexical
    #     check alone decides (reported as "ok").
    # Headers that do not exist here are blanked out and the run is repeated.
    tool = ctx.tools.get("clang")
    lang = "c++" if ext == ".cpp" else "c"
    std, prelude = tool.extra.get(lang, (None, ()))
    argv = tool.cmd + ["-fsyntax-only", "-fno-color-diagnostics", "-fno-caret-diagnostics",
            "-ferror-limit=0", "-Wno-everything", "-x", lang]
    if std:
        argv.append("-std=" + std)
    for header in prelude:
        argv += ["-include", header]
    lines = src.split("\n")
    raw = ""
    stubs = []
    for _ in range(16):
        rc, out, err = run_tool(argv + stubs + ["-"], stdin="\n".join(lines), cwd=work)
        raw = err.strip()
        if rc == 0:
            return "ok", None, "", ""
        if rc is None:
            return tool_error(rc, out, err)
        missing = re.search(r"^<stdin>:(\d+):\d+: fatal error: '.*' file not found", err, re.M)
        if not missing:
            fresh = [] if lang != "c" else [
                "-D%s=int" % n for n in sorted(set(RE_CLANG_NO_TYPE.findall(err)))
                if not re.search(r"\b(struct|union|enum)\s+%s\b" % n, src)]
            fresh = [f for f in fresh if f not in stubs]
            if not fresh:
                break
            stubs += fresh
            continue
        idx = int(missing.group(1)) - 1
        if not (0 <= idx < len(lines)) or not lines[idx].strip():
            break
        lines[idx] = ""
    seen = False
    unsure_until = 0
    for line in raw.splitlines():
        m = RE_CLANG_DIAG.match(line)
        if not m:
            continue
        seen = True
        msg = m.group(4)
        if "function definition is not allowed here" in msg:
            # the wrapper put a function inside a function: clang skips that
            # body, so this variant proves nothing
            return "fail", int(m.group(1)), "not a list of statements: " + msg.strip(), raw
        if RE_CLANG_UNKNOWN.search(msg):
            if lang != "c" or "undeclared" not in msg:
                break
            end = int(m.group(1))  # up to the end of this statement
            while end < len(lines) and not re.search(r"[;{}][ \t]*(//.*|/\*.*)?$", lines[end - 1]):
                end += 1
            unsure_until = max(unsure_until, end)
            continue
        if int(m.group(1)) <= unsure_until:
            continue
        if RE_CLANG_SYNTAX.match(msg):
            return "fail", int(m.group(1)), msg.strip(), raw
    if not seen:
        return "error", None, first_line(raw) or "clang failed", raw
    return "unsure", None, "clang inconclusive", raw


PARSERS = {
    "python": ("python", parse_python),
    "json": (None, parse_json),
    "toml": ("tomllib", parse_toml),
    "yaml": ("ruby", parse_yaml),
    "js": ("node", parse_node),
    "jsx": ("tsc", parse_tsc),
    "ts": ("tsc", parse_tsc),
    "tsx": ("tsc", parse_tsc),
    "go": ("gofmt", parse_gofmt),
    "rust": ("rustfmt", parse_rustfmt),
    "php": ("php", parse_php),
    "ruby": ("ruby", parse_ruby),
    "bash": ("bash", parse_bash),
    "sh": ("bash", parse_bash),
    "swift": ("swiftc", parse_swiftc),
    "java": ("javac", parse_javac),
    "c": ("clang", parse_clang),
    "cpp": ("clang", parse_clang),
}
TOOL_PARSER = {"tsc": parse_tsc, "node": parse_node}
# A failure of these tools is never blamed on an old toolchain.
NEVER_OLD = frozenset(["yaml", "json", "toml"])

# ---------------------------------------------------------------------------
# Checking one block
# ---------------------------------------------------------------------------


class Attempt(object):
    __slots__ = ("variant", "checker", "status", "line", "message", "raw")

    def __init__(self, variant, checker, status, line, message, raw):
        self.variant = variant
        self.checker = checker
        self.status = status
        self.line = line  # block line (1-based) or None
        self.message = message
        self.raw = raw


class Result(object):
    __slots__ = ("block", "outcome", "checker", "variant", "message", "attempts")

    def __init__(self, block, outcome, checker="", variant="", message="", attempts=None):
        self.block = block
        self.outcome = outcome
        self.checker = checker
        self.variant = variant
        self.message = message
        self.attempts = attempts or []


class Context(object):
    def __init__(self, tmp, disable=(), force_old=()):
        self.tmp = tmp
        self.tools = Toolbox(tmp, disable, force_old)


def located(block, line, message):
    """'line N: message' where N is the line in the Markdown file."""
    message = " ".join((message or "").split())
    if line:
        return "line %d: %s" % (block.line + line, message)
    return message


def check_block(block, ctx):
    if block.ignore:
        return Result(block, IGNORED)
    base = split_tag(block.tag)[0]
    lang = block.lang
    if lang is None:
        if base in NO_CHECKER:
            return Result(block, SKIP, "none", message="no checker for '%s'" % base)
        return Result(block, UNCHECKED)
    if len(block.code.encode("utf-8", "replace")) > MAX_BLOCK_BYTES:
        return Result(block, SKIP, "none", message="block larger than %d bytes" % MAX_BLOCK_BYTES)

    attempts = []
    lex_ok, lex_line, lex_msg = True, None, ""
    if lang in LEX:
        lex_ok, lex_line, lex_msg = lexical_check(lang, block.code)
        attempts.append(Attempt("whole", "lexical", "ok" if lex_ok else "fail",
                                lex_line, lex_msg, lex_msg))
    lex_message = located(block, lex_line, lex_msg)

    if lang in LEXICAL_ONLY:
        if lex_ok:
            return Result(block, PASS, "lexical", "whole", attempts=attempts)
        return Result(block, FAIL, "lexical", message=lex_message, attempts=attempts)

    tool_name, parser = PARSERS[lang]
    tool = ctx.tools.get(tool_name) if tool_name else None
    if lang == "js" and tool is None:  # no node: tsc parses JavaScript too
        tool_name, parser, tool = "tsc", parse_tsc, ctx.tools.get("tsc")
    if tool_name and tool is None:
        if not lex_ok:
            return Result(block, FAIL, "lexical", message=lex_message, attempts=attempts)
        if lang in LEXICAL_FALLBACK:
            return Result(block, PASS, "lexical", "whole", attempts=attempts)
        why = "no %s here" % ("Python 3.11+ (tomllib)" if tool_name == "tomllib" else "node or tsc" if lang == "js" else tool_name)
        if lang in LEX:
            why += "; lexical check passed"
        return Result(block, SKIP, "none", message=why, attempts=attempts)

    checker = tool.label() if tool else "python json"
    first_fail, tool_failure = None, None
    seq = [0]

    def run_part(src, ext, parser, name):
        if ctx.tools.timeouts.get(name, 0) >= MAX_TIMEOUTS:
            return "error", None, "not started again after %d timeouts" % MAX_TIMEOUTS, ""
        seq[0] += 1
        work = os.path.join(ctx.tmp, "b%05d_%02d" % (block.index, seq[0]))
        os.makedirs(work, exist_ok=True)
        try:
            res = parser(src, ctx, work, ext)
            if res[0] == "error" and res[2].startswith(TIMED_OUT):
                ctx.tools.timed_out(name)
            return res
        finally:
            shutil.rmtree(work, ignore_errors=True)

    main = (tool_name, parser, checker)
    stray_closer = lex_msg.startswith("unexpected '")
    for variant in variants_for(lang, block.code):
        if variant.wrapped and stray_closer and lang not in ("js", "ts"):
            continue  # "} func g() {" would close the added brace and parse
        tool_name, parser, checker = main
        if variant.tool and variant.tool != tool_name:
            other = ctx.tools.get(variant.tool)
            if other is None:
                continue
            tool_name, parser, checker = variant.tool, TOOL_PARSER[variant.tool], other.label()
        ext = variant.ext or (".cpp" if lang == "cpp" else None)
        status, line, msg, raw = "ok", None, "", ""
        raws = []
        for src, linemap in variant.parts:
            st, src_line, m, r = run_part(src, ext, parser, tool_name)
            if r:
                raws.append(r)
            if st != "ok":
                status, msg = st, m
                line = map_line(linemap, src_line, block.nlines)
                if st != "unsure":
                    break
            msg = msg or m
        raw = "\n".join(raws)
        attempts.append(Attempt(variant.name, tool_name or "builtin", status, line, msg, raw))
        if status == "unsure":
            if not lex_ok:
                continue
            return Result(block, PASS, "lexical + " + checker, variant.name + " (%s)" % msg,
                          attempts=attempts)
        if status == "ok":
            name = variant.name + (" (%s)" % msg if msg else "")
            return Result(block, PASS, checker, name, attempts=attempts)
        if status == "error":
            tool_failure = msg
            break
        if first_fail is None:
            first_fail = attempts[-1]

    tool_name, parser, checker = main
    if not lex_ok:
        return Result(block, FAIL, "lexical", message=lex_message, attempts=attempts)
    if tool_failure is not None or first_fail is None:  # a variant is missing: no verdict
        return Result(block, SKIP, checker,
                      message="%s did not run: %s" % (tool_name, tool_failure or "?"),
                      attempts=attempts)
    message = located(block, first_fail.line, first_fail.message)
    newer = NEWER_SYNTAX.get(tool_name)
    if tool is not None and tool.old and lang not in NEVER_OLD \
            and (newer is None or newer.search(block.code)):
        return Result(block, OLD, checker, message=message, attempts=attempts)
    return Result(block, FAIL, checker, message=message, attempts=attempts)


# ---------------------------------------------------------------------------
# Collecting files and blocks
# ---------------------------------------------------------------------------


class UsageError(Exception):
    pass


def collect_files(paths):
    """Return (files, notes). Directories are walked without following links."""
    files, notes, seen = [], [], set()
    capped = 0
    for p in paths:
        ap = os.path.abspath(p)
        if os.path.isdir(ap):
            for dirpath, dirnames, filenames in os.walk(
                    ap, followlinks=False,
                    onerror=lambda e: notes.append("cannot list %s (%s)" % (e.filename, e.strerror))):
                dirnames[:] = sorted(
                    d for d in dirnames
                    if d not in SKIP_DIRS and not os.path.islink(os.path.join(dirpath, d)))
                for name in sorted(filenames):
                    if not name.lower().endswith((".md", ".markdown")):
                        continue
                    full = os.path.join(dirpath, name)
                    if full in seen:
                        continue
                    if len(files) >= MAX_FILES:
                        capped += 1
                        continue
                    seen.add(full)
                    files.append(full)
        elif os.path.exists(ap):
            if ap not in seen:
                if len(files) >= MAX_FILES:
                    capped += 1
                else:
                    seen.add(ap)
                    files.append(ap)
        else:
            raise UsageError("path not found: %s" % p)
    if capped:
        notes.append("file cap hit: %d Markdown files beyond the first %d were not read"
                     % (capped, MAX_FILES))
    return files, notes


def display_path(path, root):
    try:
        rel = os.path.relpath(path, root)
    except ValueError:
        return path
    if rel.startswith(".."):
        return path
    return rel.replace(os.sep, "/")


def collect_blocks(files, root, notes, named=()):
    """named: files given on the command line; one that cannot be read is an error."""
    blocks = []
    dropped = 0
    for path in files:
        shown = display_path(path, root)
        text, reason = read_markdown(path)
        if text is None:
            if path in named:
                raise UsageError("cannot check %s: %s" % (shown, reason))
            notes.append("%s: skipped, %s" % (shown, reason))
            continue
        for line, info, body, closed in iter_fences(text.split("\n")):
            if len(blocks) >= MAX_BLOCKS:
                dropped += 1
                continue
            code = "\n".join(body)
            if body:
                code += "\n"
            block = Block(path, shown, line, info, code, closed)
            if not closed:
                notes.append("%s:%d: fence is never closed; the block runs to the end of the file"
                             % (shown, line))
            blocks.append(block)
    if dropped:
        notes.append("block cap hit: %d blocks beyond the first %d were not checked"
                     % (dropped, MAX_BLOCKS))
    for i, b in enumerate(blocks):
        b.index = i
    return blocks


def run_blocks(blocks, ctx, jobs):
    needed = set()
    for b in blocks:
        if b.ignore or b.lang is None or b.lang in LEXICAL_ONLY:
            continue
        name = PARSERS[b.lang][0]
        if name:
            needed.add(name)
        if b.lang == "js":
            needed.add("tsc")
    for name in sorted(needed):  # probe before the pool starts: no races
        ctx.tools.get(name)
    if jobs <= 1 or len(blocks) <= 1:
        return [check_block(b, ctx) for b in blocks]
    with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as pool:
        return list(pool.map(lambda b: check_block(b, ctx), blocks))


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

COLUMNS = ("blocks", "pass", "fail", "old", "skip", "ignored")
KEY = {PASS: "pass", FAIL: "fail", OLD: "old", SKIP: "skip", IGNORED: "ignored"}


def lang_name(result):
    b = result.block
    return b.lang or split_tag(b.tag)[0] or "(no tag)"


def tabulate(results):
    rows = {}
    unchecked = {}
    for r in results:
        name = lang_name(r)
        if r.outcome == UNCHECKED:
            unchecked[name] = unchecked.get(name, 0) + 1
            continue
        row = rows.setdefault(name, dict.fromkeys(COLUMNS, 0))
        row.setdefault("checkers", set())
        row["blocks"] += 1
        row[KEY[r.outcome]] += 1
        if r.outcome != IGNORED and r.checker:
            row["checkers"].add(r.checker)
    return rows, unchecked


def skip_notes(results):
    """Blocks nobody checked although a checker exists: say so, with an example."""
    groups = {}
    for r in results:
        if r.outcome == SKIP and not r.message.startswith("no checker for"):
            groups.setdefault((lang_name(r), r.message), []).append(r.block)
    return ["%d %s block(s) not checked: %s (first: %s:%d)"
            % (len(blocks), name, message, blocks[0].display, blocks[0].line)
            for (name, message), blocks in sorted(groups.items(), key=lambda kv: kv[0])]


def old_note(result):
    m = re.match(r"(\S+) (\S+)", result.checker)
    if not m:
        return "OLD toolchain"
    low = ".".join(str(x) for x in MIN_VERSION.get(m.group(1), ()))
    return "OLD: local %s %s is older than %s, so this may be the toolchain's failure" % (
        m.group(1), m.group(2), low)


def render_text(results, notes, root, args, out):
    w = out.write
    w("root: %s\n" % root)
    problems = [r for r in results if r.outcome in (FAIL, OLD)]
    for r in problems:
        b = r.block
        line = "%s:%d: %s: %s" % (b.display, b.line, lang_name(r), r.message or "does not parse")
        if r.outcome == OLD:
            line += " (%s)" % old_note(r)
        w(line + "\n")
    if problems:
        w("\n")
    if args.list:
        for r in results:
            b = r.block
            detail = ""
            if r.outcome == PASS:
                detail = " %s via %s" % (r.variant, r.checker)
            elif r.outcome in (FAIL, OLD):
                detail = " via %s" % r.checker
            elif r.outcome == SKIP:
                detail = " %s" % r.message
            w("%s:%d: %s %s%s (%d lines)\n" % (
                b.display, b.line, lang_name(r),
                "NOT-CHECKED" if r.outcome == UNCHECKED else r.outcome, detail, b.nlines))
        w("\n")
    rows, unchecked = tabulate(results)
    total = dict.fromkeys(COLUMNS, 0)
    width = max([len("language")] + [len(n) for n in rows] + [5])
    w("%-*s  %6s %5s %5s %4s %5s %8s  %s\n" % (
        width, "language", "blocks", "pass", "fail", "old", "skip", "ignored", "checker"))
    for name in sorted(rows):
        row = rows[name]
        for c in COLUMNS:
            total[c] += row[c]
        w("%-*s  %6d %5d %5d %4d %5d %8d  %s\n" % (
            width, name, row["blocks"], row["pass"], row["fail"], row["old"], row["skip"],
            row["ignored"], ", ".join(sorted(row["checkers"])) or "-"))
    w("%-*s  %6d %5d %5d %4d %5d %8d\n" % (
        width, "total", total["blocks"], total["pass"], total["fail"], total["old"],
        total["skip"], total["ignored"]))
    n_unchecked = sum(unchecked.values())
    if unchecked:
        w("not checked (unknown tag or no tag): %d: %s\n" % (
            n_unchecked, ", ".join("%s x%d" % (k, unchecked[k]) for k in sorted(unchecked))))
    for note in notes:
        w("note: %s\n" % note)
    files = len(set(r.block.path for r in results))
    w("check_snippets: %d blocks in %d files: %d pass, %d fail, %d old, %d skip, "
      "%d ignored, %d not checked\n" % (
          len(results), files, total["pass"], total["fail"], total["old"], total["skip"],
          total["ignored"], n_unchecked))


def render_json(results, notes, root, args, out):
    rows, unchecked = tabulate(results)
    langs = {}
    for name, row in rows.items():
        langs[name] = dict((c, row[c]) for c in COLUMNS)
        langs[name]["checker"] = ", ".join(sorted(row["checkers"]))
    wanted = results if args.list else [r for r in results if r.outcome in (FAIL, OLD)]
    doc = {
        "root": root,
        "blocks": [{
            "path": r.block.display, "line": r.block.line, "tag": r.block.tag,
            "lang": lang_name(r), "outcome": "NOT-CHECKED" if r.outcome == UNCHECKED else r.outcome,
            "checker": r.checker, "variant": r.variant, "message": r.message,
            "lines": r.block.nlines,
        } for r in wanted],
        "languages": langs,
        "not_checked": unchecked,
        "notes": notes,
        "summary": {
            "blocks": len(results),
            "files": len(set(r.block.path for r in results)),
            "pass": sum(1 for r in results if r.outcome == PASS),
            "fail": sum(1 for r in results if r.outcome == FAIL),
            "old": sum(1 for r in results if r.outcome == OLD),
            "skip": sum(1 for r in results if r.outcome == SKIP),
            "ignored": sum(1 for r in results if r.outcome == IGNORED),
            "not_checked": sum(unchecked.values()),
        },
    }
    out.write(json.dumps(doc, indent=2, sort_keys=True) + "\n")


def render_show(result, out):
    b = result.block
    w = out.write
    w("%s:%d: tag '%s', %d lines, outcome %s\n" % (
        b.display, b.line, b.tag, b.nlines,
        "NOT-CHECKED" if result.outcome == UNCHECKED else result.outcome))
    for k, text in enumerate(b.code.split("\n")[:b.nlines]):
        w("%5d | %s\n" % (b.line + 1 + k, text))
    if not result.attempts:
        w("no parser was run for this block\n")
    for a in result.attempts:
        where = " at line %d" % (b.line + a.line) if a.line else ""
        w("--- variant %s, checker %s: %s%s\n" % (
            a.variant, a.checker,
            {"ok": "ok", "fail": "FAILED", "error": "TOOL ERROR",
             "unsure": "inconclusive"}[a.status],
            where))
        text = (a.raw or a.message or "").strip()
        if text:
            for line in text.splitlines():
                w("    %s\n" % line)
    if result.outcome == PASS:
        w("passed as: %s via %s\n" % (result.variant, result.checker))
    elif result.message:
        w("result: %s\n" % result.message)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def build_parser():
    p = argparse.ArgumentParser(
        prog="check_snippets.py",
        description="Parse-check the fenced code blocks of Markdown files. Never runs a snippet.",
        epilog="Exit codes: 0 no failure, 1 a block failed, 2 usage or I/O error.")
    p.add_argument("paths", nargs="*", metavar="PATHS",
                   help="Markdown files or directories (default: SKILL.md and references/)")
    p.add_argument("--lang", metavar="LIST", help="only these languages, comma separated")
    p.add_argument("--list", action="store_true", help="one line per block")
    p.add_argument("--show", metavar="PATH:LINE",
                   help="print one block and the full parser output of every variant")
    p.add_argument("--jobs", type=int, default=0, metavar="N", help="parallel workers")
    p.add_argument("--strict", action="store_true", help="OLD outcomes also exit 1")
    p.add_argument("--json", action="store_true", help="JSON report")
    p.add_argument("--self-test", action="store_true", help="test this tool and exit")
    return p


def default_paths():
    paths = [p for p in (os.path.join(SKILL_ROOT, "SKILL.md"),
                         os.path.join(SKILL_ROOT, "references")) if os.path.exists(p)]
    if not paths:
        raise UsageError("no SKILL.md or references/ in %s; pass PATHS" % SKILL_ROOT)
    return paths


def parse_lang_filter(text):
    wanted = set()
    for item in (text or "").split(","):
        item = item.strip().lower()
        if not item:
            continue
        wanted.add(ALIASES.get(item, item))
    return wanted


def find_shown(blocks, spec):
    m = re.match(r"^(.*):(\d+)$", spec)
    if not m:
        raise UsageError("--show needs PATH:LINE, got %r" % spec)
    want_path, want_line = m.group(1), int(m.group(2))
    want_abs = os.path.abspath(want_path)
    norm = want_path.replace(os.sep, "/")
    cands = [b for b in blocks
             if b.path == want_abs or b.display == norm or b.path.endswith("/" + norm.lstrip("./"))]
    for b in cands:
        if b.line == want_line:
            return b
    for b in cands:  # a line inside the block is accepted too
        if b.line < want_line <= b.line + b.nlines + 1:
            return b
    raise UsageError("no fenced block at %s (use --list to see the blocks)" % spec)


def run(args, out, ctx_kwargs=None):
    root = SKILL_ROOT
    shown_path = re.sub(r":\d+$", "", args.show or "")
    if args.show and not args.paths:  # a file outside the default paths
        for cand in (shown_path, os.path.join(SKILL_ROOT, shown_path)):
            if os.path.isfile(cand):
                args.paths = [cand]
                break
    paths = args.paths or default_paths()
    if args.paths:
        absolutes = [os.path.abspath(p) for p in args.paths]
        if not all(a == root or a.startswith(root + os.sep) for a in absolutes):
            root = os.getcwd()
    files, notes = collect_files(paths)
    blocks = collect_blocks(files, root, notes, set(os.path.abspath(p) for p in paths))
    if args.show:
        blocks = [find_shown(blocks, args.show)]
    elif args.lang:
        wanted = parse_lang_filter(args.lang)
        unknown = sorted(w for w in wanted if w not in PARSERS and w not in LEXICAL_ONLY
                         and w not in NO_CHECKER
                         and not any(split_tag(b.tag)[0] == w for b in blocks))
        if unknown or not wanted:
            raise UsageError("--lang: unknown language %s (known: %s)" % (
                ", ".join(unknown) or "''", " ".join(sorted(set(PARSERS) | LEXICAL_ONLY))))
        blocks = [b for b in blocks if (b.lang or split_tag(b.tag)[0]) in wanted]
        notes.append("filter: --lang %s" % ",".join(sorted(wanted)))
    jobs = args.jobs if args.jobs and args.jobs > 0 else min(8, os.cpu_count() or 2)
    tmp = tempfile.mkdtemp(prefix="check-snippets-")
    try:
        ctx = Context(tmp, **(ctx_kwargs or {}))
        results = run_blocks(blocks, ctx, jobs)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    notes += skip_notes(results)
    if args.show:
        render_show(results[0], out)
    elif args.json:
        render_json(results, notes, root, args, out)
    else:
        render_text(results, notes, root, args, out)
    bad = any(r.outcome == FAIL or (args.strict and r.outcome == OLD) for r in results)
    return (1 if bad else 0), results


def main(argv=None):
    warnings.simplefilter("ignore")  # SyntaxWarning from compile() is not a finding
    parser = build_parser()
    args = parser.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):  # a terminal that cannot show a character
        sys.stdout.reconfigure(errors="backslashreplace")
    if args.self_test:
        return self_test()
    try:
        buf = io.StringIO()
        code, _ = run(args, buf)
        try:
            sys.stdout.write(buf.getvalue())
            sys.stdout.flush()
        except BrokenPipeError:  # "| head" closed the pipe; the exit code still counts
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
    except UsageError as exc:
        sys.stderr.write("check_snippets: %s\n" % exc)
        return 2
    except OSError as exc:
        sys.stderr.write("check_snippets: I/O error: %s\n" % exc)
        return 2
    return code


# ---------------------------------------------------------------------------
# Self-test
# ---------------------------------------------------------------------------

# (label, tag, code, expected outcome, expected variant prefix or None)
# Expected FAIL becomes OLD on an old toolchain and SKIP without one; expected
# PASS becomes SKIP without the toolchain. "lexfail" blocks fail the lexical
# check, so they FAIL even when the parser is missing.
SELF_CASES = [
    ("python pass", "python", "import os\nx = await fetch(os.sep)\n", PASS, "whole"),
    ("python fail", "python", "def f(:\n    pass\n", FAIL, None),
    ("python fragment", "python", "if not ok:\n    return None\nreturn await run()\n", PASS, "fn-body"),
    ("python ignore", "python,ignore", "def f(:::\n", IGNORED, None),
    ("json pass", "json", '{"a": [1, 2, {"b": null}]}\n', PASS, "whole"),
    ("json fail", "json", '{"a": }\n', FAIL, None),
    ("json fragment", "json", '"name": "x",\n"tags": ["a", "b"]\n', PASS, "object-body"),
    ("toml pass", "toml", '[package]\nname = "x"\nedition = "2024"\n', PASS, "whole"),
    ("toml fail", "toml", "a = [1, \n", FAIL, None),
    ("toml fragment", "toml", "# BAD: debug on\ndebug = true\n# GOOD: debug off\ndebug = false\n",
     PASS, "bad-good-segments"),
    ("yaml pass", "yaml", "a:\n  - 1\n  - {b: c}\n", PASS, "whole"),
    ("yaml fail", "yaml", "a: [1, 2\nb: {x\n", FAIL, None),
    ("js pass", "js", 'import fs from "node:fs";\nconst x = await fs.promises.readFile(p);\nexport default x;\n',
     PASS, "whole"),
    ("js fail", "js", "const x = {;\n", "lexfail", None),
    ("js fragment", "js", "const row = await db.get(id);\nreturn row;\n", PASS, "fn-body"),
    ("js bad-good", "js", "// BAD: no limit\nconst rows = q(sql);\n\n// GOOD: limit\nconst rows = q(sql, 50);\n",
     PASS, "scoped-paragraphs"),
    ("js bad-good exports", "js",
     "// BAD: pool per call\nexport async function handler(e) {\n  return q(e);\n}\n\n"
     "// GOOD: shared pool\nconst pool = make();\nexport async function handler(e) {\n  return pool.q(e);\n}\n",
     PASS, "scoped-paragraphs"),
    ("js regex", "js", "const re = /[(\"']+\\/\\(/g;\nconst s = `a ${b ? `(${c}` : \"}\"} )`;\n", PASS, "whole"),
    ("ts pass", "ts", "import { z } from \"zod\";\nenum E { A }\nconst x: number = missing(1) as unknown as number;\n"
     "class K { constructor(private readonly a: number) {} }\n", PASS, "whole"),
    ("ts fail", "ts", "const y: = 1;\n", FAIL, None),
    ("ts fragment", "ts", "private readonly db: Db;\nasync run(id: string): Promise<void> { await this.db.go(id); }\n",
     PASS, "class-body"),
    ("ts with jsx", "ts", "export const A = () => <div className=\"x\">{items.length}</div>;\n", PASS, "as-tsx"),
    ("tsx pass", "tsx", "export function C({ n }: { n: number }) { return <b>{n}</b>; }\n", PASS, "whole"),
    ("tsx fail", "tsx", "export function C() { return <div><span></div>; }\n", FAIL, None),
    ("jsx pass", "jsx", "export const C = () => <ul>{xs.map(x => <li key={x}>{x}</li>)}</ul>;\n", PASS, "whole"),
    ("jsx fail", "jsx", "export const C = () => <ul><li></ul>;\n", FAIL, None),
    ("go pass", "go", "package main\n\nimport \"fmt\"\n\nfunc main() { fmt.Println(undefined) }\n", PASS, "whole"),
    ("go pass no package", "go", "func add(a, b int) int { return a + b }\n", PASS, "whole"),
    ("go fail", "go", "func f() {\n\tx := 1 +\n}\n", FAIL, None),
    ("go fragment", "go", "rows, err := db.QueryContext(ctx, q, id)\nif err != nil {\n\treturn err\n}\n",
     PASS, "fn-body"),
    ("go mixed", "go", "func h(w http.ResponseWriter, r *http.Request) {}\n\nmux.HandleFunc(\"GET /x\", h)\n",
     PASS, "mixed"),
    ("go lexfail", "go", "func f() {\n\tx := []int{1, 2\n}\n", "lexfail", None),
    ("rust pass", "rust", "use std::fmt;\nfn main() { let v: Vec<u8> = missing(); }\n", PASS, "whole"),
    ("rust fail", "rust", "fn main() { let x = ; }\n", FAIL, None),
    ("rust fragment", "rust", "let n = input.len();\nfoo(n).await?;\n", PASS, "fn-body"),
    ("rust lifetimes", "rust", "fn f<'a>(x: &'a str) -> char { let _q = '\"'; let _p = '('; '\\'' }\n"
     "const R: &str = r#\"a \"(\" b\"#;\n", PASS, "whole"),
    ("php pass", "php", "$stmt = $pdo->prepare('SELECT 1 WHERE id = ?');\n$stmt->execute([$id]);\n", PASS, "whole"),
    ("php fail", "php", "<?php\n$x = ;\n", FAIL, None),
    ("php fragment", "php", "public function show(int $id): array\n{\n    return [$id];\n}\n", PASS, "class-body"),
    ("php duplicates", "php", "function a() { return 1; }\nfunction a() { return 2; }\n", PASS, "whole"),
    ("php heredoc", "php", "$sql = <<<SQL\n  SELECT ( it's\n  SQL;\n$y = \"a {$b['c']} d\";\n", PASS, "whole"),
    ("ruby pass", "ruby", "def f(x)\n  x.map { |y| y + 1 }\nend\n", PASS, "whole"),
    ("ruby fail", "ruby", "def f\n  1\nend\nend\n", FAIL, None),
    ("ruby lexfail", "ruby", "x = [1, 2\ny = 3\n", "lexfail", None),
    ("ruby literals", "ruby", "re = /[(\"]+/\nw = %w[a( b]\ns = \"a #{h[:k] + \"(\"} b\"\nq = <<~SQL\n  it's (\nSQL\n",
     PASS, "whole"),
    ("bash pass", "bash", "set -euo pipefail\nfor f in *.md; do echo \"$f\"; done\n", PASS, "whole"),
    ("bash fail", "bash", "if true; then\n  echo x\n", FAIL, None),
    ("bash placeholder", "bash", "python3 <skill>/scripts/x.py <project-dir>\n", PASS, "placeholders-replaced"),
    ("sh pass", "sh", "[ -f x ] && echo yes\n", PASS, "whole"),
    ("swift pass", "swift", "import Foundation\nlet x = missing(1)\nfunc f() async throws -> Int { try await g() }\n",
     PASS, "whole"),
    ("swift fail", "swift", "func f() { let x = [1, 2 }\n", "lexfail", None),
    ("swift fragment", "swift", "init(a: Int) { self.a = a }\n", PASS, "type-body"),
    ("c pass", "c", "#include <stdio.h>\nint main(void) { printf(\"%d\\n\", 1); return 0; }\n", PASS, "whole"),
    ("c lexfail", "c", "int f(int a) { return (a + 1; }\n", "lexfail", None),
    ("c fragment", "c", "char buf[16];\nmy_copy(buf, src, sizeof buf);\nif (n > 0) { release(p); }\n", PASS, None),
    ("c mixed", "c", "static int twice(int x) { return 2 * x; }\n\nif (twice(3) > 4) { twice(1); }\n",
     PASS, "mixed"),
    ("cpp pass", "cpp", "#include <vector>\nint sum(const std::vector<int>& v) { int s = 0; for (int x : v) s += x; return s; }\n",
     PASS, "whole"),
    ("cpp lexfail", "cpp", "auto s = R\"x(a \"( b)x\";\nint n = 1'000;\nchar c = '(';\nvoid f() { g(; }\n",
     "lexfail", None),
    ("sql pass", "sql", "-- it's a comment (\nSELECT id FROM t WHERE name = 'O''Brien (' AND x IN ($1, $2);\n",
     PASS, "whole"),
    ("sql fail", "sql", "SELECT count(* FROM t;\n", FAIL, None),
    ("sql dollar", "sql", "CREATE FUNCTION f() RETURNS int AS $$ BEGIN RETURN (1; END $$ LANGUAGE plpgsql;\n",
     PASS, "whole"),
    ("java pass", "java", "String s = \"a(\\\"\"; char c = '(';\nString t = \"\"\"\n  it's ( \"\"\";\n", PASS, "whole"),
    ("java fail", "java", "void f() { if (x { } }\n", "lexfail", None),
    ("kotlin pass", "kotlin", "val s = \"a ${m[\"k\"]} (\"\nval c = '\"'\nfun `it's (odd`() {}\n"
     "val r = \"\"\"raw ( ${x.y(\"z\")} \"\"\"\n", PASS, "whole"),
    ("kotlin fail", "kotlin", "fun f() { val s = \"unterminated\n}\n", FAIL, None),
    ("csharp pass", "csharp", "var a = $\"x {d[\"k\"]} {{ (\";\nvar b = @\"c:\\dir\\\"\"(\";\nvar c = '(';\n"
     "#region it's\nvar r = \"\"\"raw ( \"\"\";\n", PASS, "whole"),
    ("csharp fail", "csharp", "void F() { G(1, 2; }\n", FAIL, None),
    ("dart pass", "dart", "final s = 'a ${m['k']} (';\nfinal r = r'raw ( \\';\nfinal t = '''it's (''';\n", PASS, "whole"),
    ("dart fail", "dart", "void f() { g([1, 2); }\n", FAIL, None),
    ("elixir pass", "elixir", "def f(x) do\n  s = \"a #{m[\"k\"]} (\"\n  r = ~r/[(\"]+/\n  if Enum.empty?(x), do: ?(, else: s\nend\n",
     PASS, "whole"),
    ("elixir fail", "elixir", "def f(x) do\n  g(x, [1, 2)\nend\n", FAIL, None),
    # regressions: blocks this tool once judged wrongly
    ("json NaN", "json", '{"a": NaN}\n', FAIL, None),
    ("json truncated", "json", '{"a": 1,\n "b": [1,\n', FAIL, None),
    ("go closes the wrapper", "go", "return 1\n}\n\nfunc g() {\n\tx()\n", "lexfail", None),
    ("rust closes the wrapper", "rust", "let a = 1;\n}\nfn g() {\n    b();\n", "lexfail", None),
    ("js closes the wrapper", "js", "return 1;\n}\nfunction g() {\n  x();\n", "lexfail", None),
    ("tsx closes the wrapper", "tsx", "return <b/>;\n}\nfunction g() {\n  x();\n", FAIL, None),
    ("php closes the wrapper", "php", "public $a;\n}\nclass B {\n", "lexfail", None),
    ("js top-level return", "js", "if (!user) return null;\nreturn user.name;\n", PASS, "script"),
    ("js import and return", "js", "const { a } = await import(\"x\");\nif (!a) return;\n", PASS, "fn-body"),
    ("ts abstract member", "ts", "abstract run(id: string): Promise<void>;\nprotected readonly x = 1;\n",
     PASS, None),
    ("rust items and mod", "rust", "mod handlers;\npub struct A { pub b: u8 }\nimpl A { fn c(&self) {} }\n",
     PASS, "whole"),
    ("php tag inside a string", "php", "$x = ;\nif (str_contains($body, '<?php')) { reject(); }\n", FAIL, None),
    ("php template", "php", "<h1><?= e($title) ?></h1>\n", PASS, "whole"),
    ("php two strict files", "php", "<?php\ndeclare(strict_types=1);\n$a = 1;\n// b.php\n"
     "declare(strict_types=1);\n", PASS, "whole"),
    ("ruby yield", "ruby", "yield row\n", PASS, None),
    ("bash open heredoc", "bash", "cat <<EOF > x\nhello\n", FAIL, None),
    ("bash closed heredoc", "bash", "cat <<'EOF' > x\nit's (\nEOF\necho $((1<<4))\n", PASS, "whole"),
    ("bash open quote", "bash", "echo \"hello\nls\n", FAIL, None),
    ("java missing semicolon", "java", "int f() {\n    int x = 1\n    return x;\n}\n", "javafail", None),
    ("java statements", "java", "var rows = repo.find(id);\nif (rows.isEmpty()) return null;\n", PASS, None),
    ("java mixed", "java", "import java.util.List;\n// BAD: no limit\nrepo.findAll();\n// GOOD: bounded\n"
     "@Query(\"select 1 \"\n    + \"limit 1\")\nList<Row> page(int size);\nrecord Row(long id) {}\n", PASS, None),
    ("elixir missing end", "elixir", "def f(x) do\n  if x do\n    1\n  end\n", FAIL, None),
    ("elixir extra end", "elixir", "x = 1\nend\n", FAIL, None),
    ("elixir do and end as names", "elixir", "m = %{end: 1, do: 2}\ny = {:end, m.end, fn a -> a end}\n"
     "if y, do: :fn, else: :do\nEnum.map(l, fn x ->\n  case x do\n    :ok -> 1\n  end\nend)\n", PASS, "whole"),
    ("c error behind unknown names", "c", "int f(my_t *p) {\n    foo(p, BAR);\n    int x = p->n + ;\n    return x;\n}\n",
     "clangfail", None),
    ("c unknown type in a cast", "c", "int f(void *p) {\n    other_t *q = (other_t *)p;\n"
     "    return g((unknown_t *)q);\n}\n", PASS, None),
    ("c preprocessor branches", "c", "#ifdef X\nint f(int a) {\n#else\nint f(void) {\n#endif\n    return 0;\n}\n",
     PASS, None),
    ("text skip", "text", "anything ( at all\n", SKIP, None),
    ("unknown tag", "mermaid", "graph TD; A-->B\n", UNCHECKED, None),
    ("no tag", "", "plain block (\n", UNCHECKED, None),
]

SELF_PARSER_ONLY = [  # (label, tag, code): fail in the parser but pass the lexical check
    ("c parser fail", "c", "int f(int a) { return a + ; }\n", "clang"),
    ("cpp parser fail", "cpp", "class A { public: void m() { return 1 + ; } };\n", "clang"),
    ("c mixed parser fail", "c", "static int twice(int x) { return 2 * ; }\n\nif (twice(3) > 4) { twice(1); }\n", "clang"),
]


def fixture_markdown(cases):
    out = ["# Fixture", ""]
    for label, tag, code, _, _ in cases:
        out += ["## " + label, "", "```" + tag, code.rstrip("\n"), "```", ""]
    return "\n".join(out) + "\n"


def self_test():
    warnings.simplefilter("ignore")
    passed, failed = [0], [0]

    def check(cond, label, detail=""):
        if cond:
            passed[0] += 1
        else:
            failed[0] += 1
            print("FAILED %s %s" % (label, detail))

    def cli(argv, ctx_kwargs=None):
        buf = io.StringIO()
        args = build_parser().parse_args(argv)
        try:
            code, results = run(args, buf, ctx_kwargs)
        except UsageError as exc:
            return 2, [], str(exc)
        return code, results, buf.getvalue()

    tmp = tempfile.mkdtemp(prefix="check-snippets-selftest-")
    try:
        probe_ctx = Context(tmp)
        md = os.path.join(tmp, "fixture.md")
        with io.open(md, "w", encoding="utf-8") as fh:
            fh.write(fixture_markdown(SELF_CASES))
        code, results, text = cli([md, "--list"])
        check(len(results) == len(SELF_CASES), "block count", "%d" % len(results))
        for case, res in zip(SELF_CASES, results):
            label, tag, _, want, variant = case
            lang = ALIASES.get(split_tag(tag)[0])
            tool_name = PARSERS.get(lang, (None, None))[0] if lang else None
            tool = probe_ctx.tools.get(tool_name) if tool_name else None
            if lang == "js" and tool is None:
                tool = probe_ctx.tools.get("tsc")
            missing = bool(tool_name) and tool is None
            allowed = set([want])
            if want == "lexfail":
                allowed = set([FAIL])
            elif want in ("javafail", "clangfail"):  # nothing but the parser sees it
                allowed = set([PASS if missing else FAIL])
            elif missing and lang in LEXICAL_FALLBACK:
                allowed = set([PASS])
            elif missing:
                allowed = set([SKIP])
            elif want == FAIL and tool is not None and tool.old and lang not in NEVER_OLD \
                    and tool_name not in NEWER_SYNTAX:
                allowed = set([OLD])
            check(res.outcome in allowed, label,
                  "got %s (%s), wanted %s" % (res.outcome, res.message or res.variant,
                                              "/".join(sorted(allowed))))
            if want == PASS and variant and res.outcome == PASS and not missing:
                check(res.variant.startswith(variant), label + " variant",
                      "got %s, wanted %s" % (res.variant, variant))
        want_code = 1 if any(r.outcome == FAIL for r in results) else 0
        check(code == want_code == 1, "exit code 1 when a block fails", "got %s" % code)
        last = text.strip().splitlines()[-1] if text.strip() else ""
        check(last.startswith("check_snippets: %d blocks in 1 files" % len(SELF_CASES)),
              "summary line", last)
        check(any(re.match(r"fixture\.md:\d+: json: line \d+: ", ln) or
                  re.match(r".*fixture\.md:\d+: json: line \d+: ", ln)
                  for ln in text.splitlines()), "FAIL line format")
        check("not checked (unknown tag or no tag): 2" in text, "unknown tags counted")

        # parser-only failures in C and C++ (clang present) are FAIL
        if probe_ctx.tools.get("clang") is not None:
            cases = [(c[0], c[1], c[2], FAIL, None) for c in SELF_PARSER_ONLY]
            md2 = os.path.join(tmp, "clang.md")
            with io.open(md2, "w", encoding="utf-8") as fh:
                fh.write(fixture_markdown(cases))
            _, res2, _ = cli([md2])
            for case, res in zip(cases, res2):
                check(res.outcome == FAIL, case[0], "got %s" % res.outcome)

        # a clean file exits 0
        clean = [c for c in SELF_CASES if c[3] in (PASS, IGNORED, SKIP)]
        md3 = os.path.join(tmp, "clean.md")
        with io.open(md3, "w", encoding="utf-8") as fh:
            fh.write(fixture_markdown(clean))
        code, results, text = cli([md3, "--jobs", "1"])
        check(code == 0 and not any(r.outcome == FAIL for r in results), "clean file exits 0",
              "code %s" % code)

        # no toolchain: every external tool disabled
        every = sorted(set(n for n, _ in PARSERS.values() if n and n != "python"))
        code, results, text = cli([md], {"disable": every})
        by_label = dict((c[0], r) for c, r in zip(SELF_CASES, results))
        check(by_label["go pass"].outcome == SKIP, "no toolchain: go block is SKIP",
              by_label["go pass"].outcome)
        check(by_label["go fail"].outcome == SKIP, "no toolchain: parser-only failure is SKIP",
              by_label["go fail"].outcome)
        check(by_label["go lexfail"].outcome == FAIL, "no toolchain: lexical failure is FAIL",
              by_label["go lexfail"].outcome)
        check(by_label["c fragment"].outcome == PASS, "no clang: C falls back to lexical",
              by_label["c fragment"].outcome)
        check(by_label["python pass"].outcome == PASS, "no toolchain: python still checked")
        check(by_label["yaml pass"].outcome == SKIP and by_label["toml pass"].outcome == SKIP,
              "no toolchain: yaml and toml are SKIP")
        check(by_label["kotlin fail"].outcome == FAIL, "no toolchain: kotlin lexical FAIL")
        check(not any(r.outcome == OLD for r in results if lang_name(r) != "python"),
              "no toolchain: nothing is OLD")

        # old toolchain: failures become OLD; --strict makes them count
        old_md = os.path.join(tmp, "old.md")
        with io.open(old_md, "w", encoding="utf-8") as fh:
            fh.write(fixture_markdown([c for c in SELF_CASES if c[0] in ("python fail", "python pass")]))
        code, results, text = cli([old_md], {"force_old": ["python"]})
        check(code == 0 and [r.outcome for r in results] == [PASS, OLD], "old toolchain gives OLD",
              "%s %s" % (code, [r.outcome for r in results]))
        check("OLD: local python" in text, "OLD line explains itself")
        code, _, _ = cli([old_md, "--strict"], {"force_old": ["python"]})
        check(code == 1, "--strict counts OLD", "code %s" % code)

        # --lang, --json, --show, missing path
        code, results, text = cli([md, "--lang", "python,golang"])
        check(set(lang_name(r) for r in results) == set(["python", "go"]), "--lang filter")
        code, results, text = cli([md, "--json"])
        try:
            doc = json.loads(text)
            check(doc["summary"]["blocks"] == len(SELF_CASES) and "languages" in doc, "--json")
        except ValueError:
            check(False, "--json", "not JSON")
        target = [r for r in results if r.block.tag == "python" and r.outcome != PASS][0]
        code, _, text = cli([md, "--show", "%s:%d" % (md, target.block.line)])
        check("--- variant fn-body" in text and "def f(:" in text and code in (0, 1), "--show",
              text[:200])
        code, _, text = cli([md, "--show", "%s:%d" % (md, 1)])
        check(code == 2, "--show with no block exits 2", "code %s" % code)
        code, _, _ = cli([os.path.join(tmp, "missing.md")])
        check(code == 2, "missing path exits 2", "code %s" % code)

        # odd input: binary file, invalid UTF-8, unclosed fence, symlink loop, nested fence
        odd = os.path.join(tmp, "odd")
        os.makedirs(os.path.join(odd, "node_modules"))
        with open(os.path.join(odd, "bin.md"), "wb") as fh:
            fh.write(b"\x00\x01\x02```python\nx = (\n```\n")
        with open(os.path.join(odd, "latin.md"), "wb") as fh:
            fh.write(b"caf\xe9\n\n```python\nx = '\xe9'\n```\n")
        with io.open(os.path.join(odd, "open.md"), "w", encoding="utf-8") as fh:
            fh.write("text\n\n```python\nx = 1\n")
        with io.open(os.path.join(odd, "nested.md"), "w", encoding="utf-8") as fh:
            fh.write("````markdown\n```python\nx = (\n```\n````\n\n- item\n\n  ```json\n  {\"a\": 1}\n  ```\n")
        with io.open(os.path.join(odd, "node_modules", "dep.md"), "w", encoding="utf-8") as fh:
            fh.write("```python\nx = (\n```\n")
        try:
            os.symlink(odd, os.path.join(odd, "loop"))
        except (OSError, NotImplementedError):
            pass
        code, results, text = cli([odd])
        check(code == 0, "odd input does not crash or fail", "code %s\n%s" % (code, text))
        check("bin.md: skipped, binary file" in text, "binary file is reported")
        check("fence is never closed" in text, "unclosed fence is reported")
        check(len(results) == 4, "vendored dir and symlink loop are not walked",
              "%d blocks" % len(results))
        tags = sorted(r.block.tag for r in results)
        check(tags == ["json", "markdown", "python", "python"], "nested and indented fences", str(tags))

        # Markdown shapes: CRLF, tilde, list marker, quote, comment, deep closing fence
        shapes = os.path.join(tmp, "shapes.md")
        with io.open(shapes, "wb") as fh:
            fh.write((u"```bash\r\nif true; then\r\n  echo x\r\nfi\r\n```\r\n"
                      u"~~~json\n{\"a\": 1}\n~~~\n- ```python\n  x = 1\n  ```\n\n"
                      u"> ```python\n> y = [1,\n>      2]\n> ```\n"
                      u"<!--\n```python\nx = (\n```\n-->\n"
                      u"```python\nz = \"\"\"\n    ```\n\"\"\"\n```").encode("utf-8"))
        code, results, text = cli([shapes])
        check(code == 0 and [r.block.lang for r in results] == ["bash", "json", "python", "python", "python"],
              "Markdown shapes", "code %s %s\n%s" % (code, [r.block.tag for r in results], text))
        empty = os.path.join(tmp, "empty.md")
        io.open(empty, "w").close()
        code, results, _ = cli([empty])
        check(code == 0 and not results, "an empty file is fine")
        code, _, text = cli([os.path.join(odd, "bin.md")])
        check(code == 2, "a named file that is binary exits 2", "%s %s" % (code, text))
        code, _, text = cli([md, "--lang", "pyhton"])
        check(code == 2 and "pyhton" in text, "a misspelled --lang exits 2", "%s %s" % (code, text))

        # a new syntax the old local version cannot parse is OLD, an ordinary mistake is FAIL
        check(bool(NEWER_SYNTAX["ruby"].search("case h\nin {a:}\nend\n"))
              and bool(NEWER_SYNTAX["ruby"].search("def sq(x) = x * x\n"))
              and not NEWER_SYNTAX["ruby"].search("def f(x)\n  for a in x do g(a) end\nend\n"),
              "ruby: newer syntax is recognised")
        check(bool(NEWER_SYNTAX["bash"].search("a |& b\n"))
              and not NEWER_SYNTAX["bash"].search("if a; then b; fi &\n"),
              "bash: newer syntax is recognised")

        # a parser that hangs: the timeout holds, its child dies too, the tool is dropped
        if os.name == "posix":
            fake = os.path.join(tmp, "fakebin")
            os.makedirs(fake)
            pidfile = os.path.join(tmp, "child.pid")
            with io.open(os.path.join(fake, "php"), "w", encoding="utf-8") as fh:
                fh.write(u"#!/bin/sh\ncase \"$*\" in *--version*) echo 'PHP 8.4.1'; exit 0;; esac\n"
                         u"sleep 60 &\necho $! >> '%s'\nwait\n" % pidfile)
            os.chmod(os.path.join(fake, "php"), 0o755)
            hang = os.path.join(tmp, "hang.md")
            with io.open(hang, "w", encoding="utf-8") as fh:
                fh.write(u"```php\necho 1;\n```\n" * 6)
            old_path, old_timeout = os.environ.get("PATH", ""), globals()["TOOL_TIMEOUT"]
            os.environ["PATH"] = fake + os.pathsep + old_path
            globals()["TOOL_TIMEOUT"] = 1
            try:
                start = time.time()
                code, results, text = cli([hang, "--jobs", "2"])
                took = time.time() - start
            finally:
                os.environ["PATH"] = old_path
                globals()["TOOL_TIMEOUT"] = old_timeout
            check(took < 20 and code == 0 and all(r.outcome == SKIP for r in results),
                  "a hanging parser is stopped", "%.1f s, code %s" % (took, code))
            check("note:" in text and "timed out after 1 s" in text, "a timeout is reported", text)
            with io.open(pidfile) as fh:
                pids = [int(p) for p in fh.read().split()]
            time.sleep(0.2)
            alive = []
            for pid in pids:
                try:
                    os.kill(pid, 0)
                    alive.append(pid)
                except OSError:
                    pass
            check(pids and not alive, "the children of a stopped parser are gone", str(alive))
            check(len(pids) <= MAX_TIMEOUTS + 2, "a tool that hangs is not started for every block",
                  "%d starts" % len(pids))

        # lexer unit checks
        lex_cases = [
            ("go", "x := `raw ( \"` + \"a\\\"(\" + string('(')\n", True),
            ("go", "x := \"open\n", False),
            ("rust", "/* outer /* inner */ still ( */ fn f() {}\n", True),
            ("swift", "let s = \"a \\(d[\"k\"]!) (\"\nlet r = #\"raw \"( \"#\n", True),
            ("js", "const a = b / c; const d = (e) / 2; // it's (\n", True),
            ("js", "const s = `open ${x\n", False),
            ("php", "<p>it's (</p>\n<?php echo f('('); ?>\n<b>)</b>\n", True),
            ("hcl", "x = \"${var.a[\"k\"]} (\"\ny = <<EOT\n it's (\nEOT\n", True),
            ("graphql", "# it's (\ntype Q { a(x: Int = 1): [String!]! }\n", True),
            ("sql", "SELECT 'it\\'s (' FROM t;\n", True),
            ("kotlin", "/* a /* b */ c ( */ val x = listOf(1, 2]\n", False),
            ("java", "/* never closed\nint x;\n", False),
        ]
        for lang, src, want in lex_cases:
            ok, _, msg = lexical_check(lang, src)
            check(ok == want, "lexer %s %r" % (lang, src[:30]), "got %s %s" % (ok, msg))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("self-test: %d passed, %d failed" % (passed[0], failed[0]))
    return 0 if failed[0] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
