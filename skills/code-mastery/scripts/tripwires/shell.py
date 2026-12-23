#!/usr/bin/env python3
"""Shell tripwires for self_check.py (language key: shell).

Contract: scripts/tripwires/README.md.
Test this pack alone:
  python3 scripts/self_check.py --self-test --pack shell
Exit codes (through the engine): 0 = clean, 1 = FIX findings, 2 = usage / I/O error.

Most rules read commands, not lines: _script(ctx) walks the code view once and
returns every simple command with its words, expansions, redirections, pipeline
and loops, also inside $(...), `...`, <(...) and over continuation lines.
"""
from __future__ import annotations

import re

REF = "references/lang/shell.md"

# ---------------------------------------------------------------------------
# A small shell reader. Tolerant: what it cannot decide it reads as words.
# ---------------------------------------------------------------------------

_PLAIN = re.compile(r"[^\s;&|()<>'\"`$\\]+")
_NAME = re.compile(r"[A-Za-z_]\w*|[0-9@*#?$!-]")
_SQ_ANSI = re.compile(r"'(?:[^'\\]|\\[\s\S])*'")
_HEREDOC = re.compile(r"<<(-?)[ \t]*(\\?)(?:'([^'\n]{1,80})'|\"([^\"\n]{1,80})\"|([A-Za-z_][\w.-]*))")
_REDIR = re.compile(r"<<<|<>|<&|>>|>&|>\||[<>]")
_CASE_PAT = re.compile(r"\s*(?=\S)(?!esac\b)\(?(?:[^()'\"\\;]|\\[\s\S]|'[^'\n]*'|\"[^\"\n]*\"){0,120}\)")
_ESAC = re.compile(r"\s*esac\b")
_IN_DQ = re.compile(r"[\"$`\\]")
_IN_BRACE = re.compile(r"['\"$`\\}]")
_IN_ARITH = re.compile(r"[()$`\\]")
_ASSIGN = re.compile(r"^[A-Za-z_]\w*(?:\[[^\]\n]{0,80}\])?\+?=")
_KEYWORDS = frozenset("if then elif else fi while until do done { } ! time esac".split())
_MAX_LOOPS = 40


class _Word(object):
    """raw text, offset, and exps: (offset, end, quoted, kind, raw) of every
    expansion that stands directly in the word; kind is var, cmd or arith."""
    __slots__ = ("start", "end", "raw", "exps", "lit")

    def __init__(self, start):
        self.start = start
        self.end = start
        self.raw = ""
        self.exps = []
        self.lit = ""


class _Loop(object):
    __slots__ = ("kind", "start", "words", "arith", "in_body", "cmds", "feed", "bg", "end")

    def __init__(self, kind, start, feed):
        self.kind = kind
        self.start = start
        self.words = []
        self.arith = ""
        self.in_body = False
        self.cmds = []      # (command, stands in the body)
        self.feed = feed    # the command that is piped into the loop
        self.bg = []        # offsets of "&" in the body
        self.end = None


class _Cmd(object):
    __slots__ = ("words", "redirs", "sep", "prev", "loops", "fn", "sub", "cond",
                 "heredocs", "start", "end", "next", "parent", "arr", "_argv", "chk")

    def __init__(self, start):
        self.words = []
        self.redirs = []    # (operator, word)
        self.sep = ""
        self.prev = None    # the command piped into this one
        self.next = None    # the command this one is piped into
        self.loops = ()
        self.fn = False     # inside a function body
        self.sub = False    # inside $(...) or `...`
        self.cond = False   # the condition of if / while
        self.heredocs = []  # (expands, body start, body end)
        self.start = start
        self.end = start
        self.parent = None  # the command whose word holds this substitution
        self.arr = False
        self._argv = None
        self.chk = False    # joined to another command by && or ||


class _Frame(object):
    __slots__ = ("kind", "cmd", "word", "loops", "fn", "sub", "cond", "cases", "casepat",
                 "last", "redir", "pending", "braces", "fnext", "dbl", "parent", "at",
                 "brace", "arith", "chain")

    def __init__(self, kind, at, up=None):
        self.kind = kind
        self.at = at
        self.cmd = None
        self.word = None
        self.loops = up.loops if up else ()
        self.fn = (up.fn or any(up.braces)) if up else False
        self.sub = (up.sub if up else False) or kind in ("$(", "`")
        self.cond = up.cond if up and kind == "(" else False
        self.parent = up.cmd if up else None
        self.cases = 0
        self.casepat = False
        self.last = None
        self.redir = None
        self.pending = []
        self.braces = []
        self.fnext = False
        self.dbl = False
        self.brace = 0
        self.arith = 0
        self.chain = False


_QUOTES = re.compile(r"[\"'\\]+")
_BLANKS = re.compile(r"[ \t\r]+")


class _Reader(object):
    def __init__(self, text):
        self.t = text
        self.cmds = []
        self.loops = []
        self.lost_heredocs = 0
        self.stack = []      # [kind, start, depth]; kind Q (quotes), B (brace), A (arithmetic), L (a frame)
        self.f = _Frame("top", 0)
        self.frames = [self.f]
        self.stack.append(["L", 0, 0])
        self.run()

    # -- words and commands -------------------------------------------------
    def begin(self, at):
        f = self.f
        if f.word is None:
            f.word = _Word(at)
            if f.cmd is None:
                self.open_cmd(at)
        return f.word

    def open_cmd(self, at):
        f = self.f
        c = _Cmd(at)
        c.loops = f.loops
        c.fn = f.fn or any(f.braces)
        c.sub = f.sub
        c.cond = f.cond
        c.parent = f.parent
        c.arr = f.kind == "arr"
        if f.last is not None and f.last.sep == "|":
            c.prev = f.last
            f.last.next = c
        c.chk = f.chain
        f.cmd = c

    def end_word(self, at):
        f = self.f
        w = f.word
        if w is None:
            return
        f.word = None
        w.end = at
        w.raw = self.t[w.start:at]
        w.lit = _QUOTES.sub("", w.raw) if _QUOTES.search(w.raw) and len(w.raw) < 4000 else w.raw
        c = f.cmd
        if f.redir is not None:
            c.redirs.append((f.redir, w))
            f.redir = None
            return
        raw = w.raw
        if f.dbl:
            c.words.append(w)
            if raw == "]]":
                f.dbl = False
            return
        if f.kind == "arr":
            c.words.append(w)
            return
        if not c.words and not c.redirs:
            if raw in _KEYWORDS:
                self.keyword(raw, w, at)
                return
            if raw in ("for", "select", "case"):
                c.words.append(w)
                if raw != "case":
                    self.push_loop("for", w.start)
                    c.loops = f.loops
                    if f.loops:
                        f.loops[-1].words = c.words
                return
            if raw == "[[":
                f.dbl = True
        elif len(c.words) == 2 and raw == "in" and c.words[0].raw == "case":
            f.cases += 1
            c.words.append(w)
            self.finish(at, ";")
            f.casepat = True
            return
        elif raw == "{" and c.words[0].raw == "function":
            f.cmd = None
            f.braces.append(True)
            return
        c.words.append(w)

    def push_loop(self, kind, at):
        f = self.f
        if len(f.loops) >= _MAX_LOOPS:
            return
        feed = f.cmd.prev if f.cmd is not None else None
        lp = _Loop(kind, at, feed)
        self.loops.append(lp)
        f.loops = f.loops + (lp,)

    def keyword(self, raw, w, at):
        f = self.f
        if raw in ("while", "until"):
            self.push_loop(raw, w.start)
            f.cond = True
        elif raw in ("if", "elif"):
            f.cond = True
        elif raw == "then":
            f.cond = False
        elif raw == "do":
            f.cond = False
            if f.loops:
                f.loops[-1].in_body = True
        elif raw == "{":
            f.braces.append(f.fnext)
            f.fnext = False
        prev = f.cmd.prev
        chk = f.cmd.chk
        f.cmd = None
        if raw in ("done", "fi", "esac", "}"):
            if raw == "done" and f.loops:
                f.loops[-1].end = at
                f.loops = f.loops[:-1]
            elif raw == "}" and f.braces:
                f.braces.pop()
            elif raw == "esac" and f.cases:
                f.cases -= 1
                f.casepat = False
            self.closer(w)
        else:
            f.chain = chk
        if f.cmd is None and prev is not None and raw not in ("then", "do", "else"):
            f.last = prev

    def closer(self, w):
        """A pseudo command for done, fi, } and ): it can carry redirections, "|" and "&"."""
        self.open_cmd(w.start)
        self.f.cmd.words.append(w)

    def finish(self, at, sep):
        """End the command at an operator."""
        f = self.f
        self.end_word(at)
        c = f.cmd
        f.redir = None
        f.dbl = False
        if c is None:
            if sep not in ("\n",):
                f.chain = False
            return None
        f.cmd = None
        c.end = at
        c.sep = sep
        f.chain = sep in ("&&", "||")
        f.last = c
        if f.kind != "arr" and (c.words or c.redirs or c.heredocs):
            self.cmds.append(c)
            for lp in c.loops:
                if len(lp.cmds) < 4000:
                    lp.cmds.append((c, lp.in_body))
            if sep == "&":
                for lp in c.loops:
                    if lp.in_body:
                        lp.bg.append(at)
        return c

    # -- frames ---------------------------------------------------------------
    def push(self, kind, at):
        fr = _Frame(kind, at, self.f)
        self.frames.append(fr)
        self.f = fr
        self.stack.append(["L", at, 0])

    def pop(self, at, end):
        """Close the frame whose closer stands at `at`; `end` is behind it."""
        self.finish(at, ")")
        fr = self.frames.pop()
        self.stack.pop()
        self.f = self.frames[-1]
        if fr.kind in ("$(", "`"):
            self.expansion(fr.at, end, "cmd")
        elif fr.kind == "(":
            w = _Word(at)
            w.end = end
            w.raw = w.lit = ")"
            self.closer(w)

    def expansion(self, start, end, kind):
        f = self.f
        if f.word is None or f.brace or f.arith:
            return
        q = self.stack[-1][0] == "Q"
        f.word.exps.append((start, end, q, kind, self.t[start:end]))

    def dollar(self, i):
        """An expansion or a plain "$" at i. Return the next offset."""
        t = self.t
        nxt = t[i + 1:i + 2]
        self.begin(i)
        if nxt == "(":
            if t.startswith("$((", i):
                self.stack.append(["A", i, 0])
                self.f.arith += 1
                return i + 3
            self.push("$(", i)
            return i + 2
        if nxt == "{":
            self.stack.append(["B", i, 0])
            self.f.brace += 1
            return i + 2
        if nxt == "'" and self.stack[-1][0] == "L":
            m = _SQ_ANSI.match(t, i + 1)
            return m.end() if m else i + 2
        m = _NAME.match(t, i + 1)
        if m is None:
            return i + 1
        self.expansion(i, m.end(), "var")
        return m.end()

    def backtick(self, i):
        for k in range(len(self.stack) - 1, 0, -1):
            if self.stack[k][0] == "L":
                if self.f.kind == "`":
                    del self.stack[k + 1:]
                    self.f.brace = self.f.arith = 0
                    self.pop(i, i + 1)
                    return i + 1
                break
        self.begin(i)
        self.push("`", i)
        return i + 1

    def heredocs(self, i):
        """Read the bodies that start behind the newline at i. Return the next offset."""
        f = self.f
        t = self.t
        pos = i + 1
        for cmd, dash, expands, tag in f.pending:
            end = pos
            found = False
            while end < len(t) and self.lost_heredocs < 8:
                e = t.find("\n", end)
                if e < 0:
                    e = len(t)
                ln = t[end:e]
                if (ln.lstrip("\t") if dash else ln).rstrip() == tag or ln.strip() == tag:
                    found = True
                    break
                end = e + 1
            if not found:
                self.lost_heredocs += 1
                break
            cmd.heredocs.append((expands, pos, end))
            pos = min(e + 1, len(t))
        f.pending = []
        return pos

    # -- the walk ---------------------------------------------------------------
    def run(self):
        t = self.t
        n = len(t)
        i = 0
        plain = _PLAIN.match
        while i < n:
            top = self.stack[-1]
            k = top[0]
            if k == "L":
                f = self.f
                if not f.casepat:            # the common case: blanks and plain words
                    if t[i] in " \t\r":
                        if f.word is not None:
                            self.end_word(i)
                        i = _BLANKS.match(t, i).end()
                        if i >= n:
                            break
                    m = plain(t, i)
                    if m is not None:
                        if f.word is None:
                            self.begin(i)
                        i = m.end()
                        continue
                i = self.step(i, n)
                continue
            rx = _IN_DQ if k == "Q" else _IN_BRACE if k == "B" else _IN_ARITH
            m = rx.search(t, i)
            if m is None:
                # never closed: go on as plain text after the opener's line
                e = t.find("\n", i)
                self.stack.pop()
                self.f.brace -= k == "B"
                self.f.arith -= k == "A"
                i = n if e < 0 else e
                continue
            i = m.start()
            ch = t[i]
            if ch == "\\":
                i += 2
            elif ch == "$":
                i = self.dollar(i)
            elif ch == "`":
                i = self.backtick(i)
            elif k == "Q":
                self.stack.pop()
                i += 1
            elif k == "B":
                if ch == "}":
                    self.stack.pop()
                    self.f.brace -= 1
                    self.expansion(top[1], i + 1, "var")
                    i += 1
                elif ch == '"':
                    self.stack.append(["Q", i, 0])
                    i += 1
                else:
                    inside = len(self.stack) > 1 and self.stack[-2][0] == "Q"
                    e = -1 if inside else t.find("'", i + 1)
                    i = i + 1 if e < 0 else e + 1
            elif ch == "(":
                top[2] += 1
                i += 1
            elif top[2] > 0:
                top[2] -= 1
                i += 1
            else:
                e = i + 2 if t.startswith("))", i) else i + 1
                self.stack.pop()
                self.f.arith -= 1
                if t.startswith("$((", top[1]):
                    self.expansion(top[1], e, "arith")
                i = e
        while len(self.frames) > 1:
            self.finish(n, "")
            self.frames.pop()
            self.f = self.frames[-1]
        self.finish(n, "")

    def step(self, i, n):
        t = self.t
        f = self.f
        ch = t[i]
        if f.casepat:
            m = _ESAC.match(t, i)
            if m is None:
                m = _CASE_PAT.match(t, i)
                f.casepat = False
                return m.end() if m else i
            f.casepat = False
            return m.end() - 4
        if ch in " \t\r":
            self.end_word(i)
            return i + 1
        m = _PLAIN.match(t, i)
        if m is not None:
            self.begin(i)
            return m.end()
        if ch == "\\":
            if t[i + 1:i + 2] == "\n":
                self.end_word(i)
                return i + 2
            self.begin(i)
            return min(i + 2, n)
        if ch == "'":
            self.begin(i)
            e = t.find("'", i + 1)
            return i + 1 if e < 0 else e + 1
        if ch == '"':
            self.begin(i)
            self.stack.append(["Q", i, 0])
            return i + 1
        if ch == "$":
            return self.dollar(i)
        if ch == "`":
            return self.backtick(i)
        if ch == "\n":
            if f.kind == "arr" or f.dbl:
                self.end_word(i)
                return i + 1
            self.finish(i, "\n")
            return self.heredocs(i) if f.pending else i + 1
        if ch in "<>":
            return self.redirect(i)
        if ch == "(":
            return self.paren(i)
        if f.dbl and ch != ";":
            self.end_word(i)
            f.word = _Word(i)
            e = i + 2 if t.startswith(("&&", "||"), i) else i + 1
            self.end_word(e)
            return e
        if ch == ")":
            if f.kind in ("$(", "(", "<(", "arr"):
                self.pop(i, i + 1)
            else:
                self.finish(i, ")")
            return i + 1
        if ch == ";":
            self.finish(i, ";")
            if t.startswith((";;", ";&"), i):
                f.casepat = f.cases > 0
                return i + (3 if t.startswith(";;&", i) else 2)
            return i + 1
        if ch == "&":
            if t.startswith("&&", i):
                self.finish(i, "&&")
                return i + 2
            if t.startswith("&>", i):
                self.end_word(i)
                return self.redirect(i + 1)
            self.finish(i, "&")
            return i + 1
        if t.startswith("||", i):          # ch == "|"
            self.finish(i, "||")
            return i + 2
        self.finish(i, "|")
        return i + (2 if t.startswith("|&", i) else 1)

    def redirect(self, i):
        t = self.t
        f = self.f
        if f.dbl:
            self.end_word(i)
            f.word = _Word(i)
            self.end_word(i + 1)
            return i + 1
        if t.startswith(("<(", ">("), i):
            self.begin(i)
            self.push("<(", i)
            return i + 2
        w = f.word
        if w is not None and (t[w.start:i].isdigit() or t[w.start:i].startswith("{")):
            f.word = None                    # 2>file, {fd}>file
        else:
            self.end_word(i)
        if f.cmd is None:
            self.open_cmd(i)
        m = None if t.startswith("<<<", i) else _HEREDOC.match(t, i)
        if m is not None:
            tag = m.group(3) or m.group(4) or m.group(5)
            f.pending.append((f.cmd, bool(m.group(1)), bool(m.group(5)) and not m.group(2), tag))
            return m.end()
        m = _REDIR.match(t, i)
        f.redir = m.group()
        return m.end()

    def paren(self, i):
        t = self.t
        f = self.f
        if f.dbl:
            self.end_word(i)
            f.word = _Word(i)
            self.end_word(i + 1)
            return i + 1
        w = f.word
        if w is not None:
            prev = t[i - 1]
            if prev in "=!@?*+" or t[w.start:i].endswith("="):
                self.push("arr", i)
                return i + 1
            if t[i + 1:i + 40].lstrip(" \t").startswith(")"):
                f.word = None
                f.cmd = None
                f.fnext = True
                return t.index(")", i) + 1
            self.push("arr", i)
            return i + 1
        c = f.cmd
        if c is not None and c.words and t[i + 1:i + 40].lstrip(" \t").startswith(")") and len(c.words) <= 2:
            f.cmd = None
            f.fnext = True
            return t.index(")", i) + 1
        if t.startswith("((", i):
            if c is None:
                self.open_cmd(i)
                f.cmd.words.append(_Word(i))
                f.cmd.words[0].raw = f.cmd.words[0].lit = "(("
            elif c.words and c.words[0].raw == "for" and f.loops:
                e = t.find("\n", i)
                f.loops[-1].arith = t[i:e if 0 <= e < i + 300 else i + 300]
            self.stack.append(["A", i, 0])
            f.arith += 1
            return i + 2
        self.push("(", i)
        if f.fnext:
            f.fnext = False
            self.f.fn = True
        return i + 1


class _Script(object):
    """The commands of a file, plus the questions that several rules ask."""

    def __init__(self, ctx):
        self.t = ctx.code
        r = _Reader(ctx.code)
        self.cmds = sorted(r.cmds, key=lambda c: c.start)
        self.loops = r.loops
        self.line_of = ctx.line_of
        head = ctx.lines[0] if ctx.lines else ""
        self.shebang = head if head.startswith("#!") else ""
        self.errexit = bool(_ERREXIT.search(ctx.code) or _SHEBANG_E.match(self.shebang))
        self.nounset = bool(_NOUNSET.search(ctx.code))
        self.bash = bool(_BASHY.search(self.shebang)) or ctx.rel.endswith((".bash", ".zsh"))
        self.by_name = {}
        for c in self.cmds:
            self.by_name.setdefault(_argv(c)[0], []).append(c)
        self._assigned = None
        self.memo = {}

    def named(self, *names):
        """Commands with one of these names, in file order."""
        out = []
        for n in names:
            out.extend(self.by_name.get(n, ()))
        return sorted(out, key=lambda c: c.start) if len(names) > 1 else out

    def assigned(self):
        """{variable: [value words]} of plain assignments; for loops give the raw list."""
        if self._assigned is None:
            d = self._assigned = {}
            for c in self.cmds:
                for w in c.words:
                    m = _ASSIGN.match(w.raw)
                    if m is None:
                        if w.raw in _DECLARE or w.raw[:1] == "-":
                            continue
                        break
                    d.setdefault(re.match(r"\w+", w.raw).group(), []).append(w)
            for lp in self.loops:
                if len(lp.words) > 3:
                    d.setdefault(lp.words[1].raw, []).append(lp.words[3])
        return self._assigned

    def constant(self, name):
        """Every value the script gives this variable is a literal, a number or a date."""
        values = self.assigned().get(name)
        if not values or name.isdigit():
            return False
        return all((not w.exps and "`" not in w.raw and not w.raw.endswith("=")) or _NUMBER_OR_DATE.match(w.raw)
                   for w in values) and not re.search(r"\bread\b[^\n]{0,80}\b%s\b" % re.escape(name), self.t)


_NUMBER_OR_DATE = re.compile(r"^\w+=\"?(?:\$\(\(.*\)\)|\$\(date\b[^()]*\)|`date\b[^`]*`)\"?$", re.S)
_DECLARE = frozenset("export local declare readonly typeset".split())
_ERREXIT = re.compile(r"(?:^|[;|&({])[ \t]*set[ \t]+(?:[-+]\w+[ \t]+){0,4}(?:-[a-zA-Z]*e[a-zA-Z]*\b|-[a-zA-Z]*o[ \t]+errexit\b)", re.M)
_NOUNSET = re.compile(r"(?:^|[;|&({])[ \t]*set[ \t]+(?:-\w+[ \t]+){0,4}(?:-[a-zA-Z]*u[a-zA-Z]*\b|-o[ \t]+nounset\b)", re.M)
_SHEBANG_E = re.compile(r"^#!.{0,200}sh[ \t]+-[a-zA-Z]*e")
_BASHY = re.compile(r"\b(?:bash|zsh|ksh)\b")


def _script(ctx):
    """One parse per file, shared by all rules."""
    s = ctx.__dict__.get("_shell_script")
    if s is None:
        s = ctx._shell_script = _Script(ctx)
    return s


_WRAP_ARGS = {
    "sudo": frozenset("-u -g -C -h -p -r -t -U -T -D -R --user --group".split()),
    "doas": frozenset(["-u", "-C"]),
    "env": frozenset(["-u", "-C"]),
    "nice": frozenset(["-n"]),
    "ionice": frozenset(["-c", "-n", "-p"]),
    "stdbuf": frozenset(["-i", "-o", "-e"]),
    "timeout": frozenset(["-k", "-s", "--signal", "--kill-after"]),
    "gtimeout": frozenset(["-k", "-s", "--signal", "--kill-after"]),
    "exec": frozenset(["-a"]),
}
_WRAPPERS = frozenset(list(_WRAP_ARGS) + ["command", "builtin", "nohup", "setsid", "noglob", "caffeinate", "gosu", "su-exec"])


def _base(w):
    """Command name of a word: no quotes, no directory."""
    return w.lit.rsplit("/", 1)[-1] if "$" not in w.raw or "/" in w.raw else w.raw


def _argv(c):
    """(name, words from the name on, names of the wrappers in front)."""
    if c._argv is not None:
        return c._argv
    words = c.words
    n = len(words)
    i = 0
    wraps = []
    while i < n:
        w = words[i]
        if _ASSIGN.match(w.raw):
            i += 1
            continue
        name = _base(w)
        if name not in _WRAPPERS or i + 1 >= n or words[i + 1].raw in ("-v", "-V"):
            break                       # "command -v curl" asks for curl, it does not run it
        wraps.append(name)
        takes = _WRAP_ARGS.get(name, ())
        i += 1
        while i < n and words[i].raw[:1] == "-":
            i += 2 if words[i].raw in takes else 1
        if name in ("timeout", "gtimeout", "gosu", "su-exec"):
            i += 1
    c._argv = (_base(words[i]), words[i:], wraps) if i < n else ("", [], wraps)
    return c._argv


_CARRIERS = frozenset("docker podman nerdctl kubectl oc docker-compose xargs parallel find watch flock ssh vagrant heroku chroot".split())


def _cli(c, names):
    """Words from the first command called one of `names`, also when docker exec,
    kubectl exec, xargs, find -exec ... start it. [] when there is none."""
    name, words, _wraps = _argv(c)
    if name in names:
        return words
    if name in _CARRIERS:
        for i in range(1, len(words)):
            if _base(words[i]) in names:
                return words[i:]
    return []


def _clis(s, names):
    for c in s.cmds:
        words = _cli(c, names)
        if words:
            yield c, words


_HARMLESS = re.compile(r"^\$(?:[#?$!-]|\{#[^}]*\}|\{[^}]*@Q\}|\((?:printf|jq|openssl)\b[^)]*(?:%q|@sh|@json|-e?nc?\b|--arg)|\{[^}:]*(?::?\+)[^$}]*\})")


def _data(w):
    """Expansions of a word that carry data: no $?, $#, ${#x}, $((...)), ${x@Q}, ${x:+text}."""
    return [e for e in w.exps if e[3] != "arith" and not _HARMLESS.match(e[4])]


def _only_var(w):
    """True for "$x" or $x with nothing around it."""
    return len(w.exps) == 1 and w.raw.strip('"') == w.exps[0][4]


_VAR_NAME = re.compile(r"\$\{?!?([A-Za-z_]\w*|[0-9@*])")


def _name(exp):
    m = _VAR_NAME.match(exp[4])
    return m.group(1) if m and exp[3] == "var" else ""


# ---------------------------------------------------------------------------
# S1: data that becomes program text
# ---------------------------------------------------------------------------

_DOWNLOAD = re.compile(r"\b(?:curl|wget)\b")
_LOCAL_URL = re.compile(r"\b(?:localhost|127\.0\.0\.1|0\.0\.0\.0|host\.docker\.internal)\b|\[::1\]|file://")
_QUOTED_FOR_SHELL = re.compile(r"%q|--parseopt|--sq\b|@Q\}|@sh\b|\bgetopt\b|shlex|--shell-escape|shell_?quote|shell_?escape")
_INIT_TOOLS = re.compile(
    r"\b(?:shellenv|hook|init|activate|completions?|env|dircolors|ssh-agent|direnv|starship|zoxide|fixuid"
    r"|LOCALE|export-credentials|docker-env|machine-env|printenv|locale|gpgconf|configure-shell|dump-?env)\b")
_DYNAMIC_NAME = re.compile(
    r"^[\"']?(?:(?:export|local|declare|readonly|typeset)[ \t]+[\"']?)?\w{0,60}\$\{?\w{1,60}\}?\w{0,60}(?:\+?=|[ \t]*\(\))|^[\"']?unset[ \t]+\$\{?\w{1,60}\}?[\"']?$")


_SINGLE = re.compile(r"'[^'\n]{0,400}'")


def _eval_kind(s, c):
    """"text" (data runs as code), "name" (only a variable name is dynamic),
    "output" (the output of a command that got data) or None."""
    words = _argv(c)[1][1:]
    exps = [e for w in words for e in _data(w) if not s.constant(_name(e))]
    if not exps:
        return None
    raw = s.t[words[0].start:words[-1].end]
    if _QUOTED_FOR_SHELL.search(raw) or _DOWNLOAD.search(raw):
        return None                              # downloads: sh-curl-pipe-shell
    if words[0].lit == "set" and _QUOTED_FOR_SHELL.search(s.t):
        return None                              # eval set -- "$parsed" after getopt
    if all(e[3] == "cmd" for e in exps):
        if not any("$" in _SINGLE.sub("", e[4][1:]) for e in exps) or _INIT_TOOLS.search(raw):
            return None                          # eval "$(ssh-agent -s)", eval "$(brew shellenv)"
        return "output"
    left = raw
    m = _DYNAMIC_NAME.match(left)
    if m:
        left = left[m.end():]
    left = re.sub(r"\\\$\\?\{?\w{0,60}\$\{?\w{1,60}\}?", "", left[:3000])
    if re.search(r"(?<!\\)[$`]", left):
        return "text"
    return "name"


def eval_text(ctx):
    """S1: eval of text that contains data."""
    s = _script(ctx)
    for c in s.named("eval"):
        if _eval_kind(s, c) == "text":
            yield s.line_of(_argv(c)[1][0].start), None


def eval_indirect(ctx):
    """S1: eval with a dynamic variable name (Bash has printf -v and ${!name}), or on built output."""
    s = _script(ctx)
    for c in s.named("eval"):
        kind = _eval_kind(s, c)
        line = s.line_of(_argv(c)[1][0].start) if kind else 0
        if kind == "name" and s.bash:
            yield line, None
        elif kind == "output":
            yield line, "eval runs the output of a command that receives a variable: that output becomes shell code"


def _text_data(s, w):
    """Expansions of a word that can hold arbitrary text."""
    return [e for e in _data(w) if not s.constant(_name(e)) and "<<'" not in e[4] and not _NUMBERS.search(_name(e))]


_NUMBERS = re.compile(r"(?:^|_)(?:port|pid|uid|gid|n|i|num|count|timeout|seconds|version)$", re.I)
_SHELLS = frozenset("sh bash zsh dash ksh ash".split())
_DASH_C = re.compile(r"^-[a-zA-Z]*c$")
_SSH_TAKES = frozenset("-B -b -c -D -E -e -F -I -i -J -L -l -m -O -o -p -Q -R -S -W -w".split())


def _ssh_command(words):
    """The words after the host."""
    i = 1
    host = False
    while i < len(words):
        raw = words[i].raw
        if raw[:1] == "-" and len(raw) > 1:
            i += 2 if raw in _SSH_TAKES else 1
            continue
        if host:
            return words[i:]
        host = True
        i += 1
    return []


def nested_shell_var(ctx):
    """S1: a variable expanded into the text of a second shell."""
    s = _script(ctx)
    for c in s.cmds:
        name, words, _w = _argv(c)
        if name == "ssh":
            rest = _ssh_command(words)
            if len(rest) == 1 and _only_var(rest[0]):
                continue                        # ssh "$host" "$prepared_command"
            if rest and rest[0].raw.strip('"') in ("$@", "$*", "${@}"):
                continue
            for w in rest:
                if _text_data(s, w) and not re.match(r'^"?\$\{\w+\[[@*]\]\}"?$', w.raw):
                    yield s.line_of(w.start), "Variable expanded into an ssh command: the remote shell parses its value again"
                    break
            continue
        if name == "su":
            for i in range(1, len(words) - 1):
                if words[i].raw in ("-c", "--command") and _text_data(s, words[i + 1]):
                    yield s.line_of(words[i + 1].start), None
                    break
            continue
        sub = _cli(c, _SHELLS)
        for i in range(1, len(sub) - 1):
            if _DASH_C.match(sub[i].raw):
                text = sub[i + 1]
                if _DOWNLOAD.search(text.raw) and text.raw.startswith(('"$(', "$(", '"`')):
                    break                       # sh-curl-pipe-shell
                if name in ("find", "xargs", "parallel") and "{}" in text.raw:
                    yield s.line_of(text.start), "A file name replaces {} inside sh -c text: a name with $(...) or ; runs as code"
                elif _text_data(s, text):
                    yield s.line_of(text.start), None
                break
            if sub[i].raw[:1] != "-":
                break


_AWKS = frozenset("awk gawk mawk nawk".split())
_SEDS = frozenset("sed gsed".split())
_AWK_TAKES = frozenset("-F -v -f -E -i -l -W --field-separator --assign --file --include --load".split())
_CONSTANT_LIKE = re.compile(
    r"(?:^|_)(?:n|i|j|num|line_?(?:no|num|number)?|lines?|start|end|first|last|from|to|count|limit|offset|idx|index|width|len|length"
    r"|size|port|pid|uid|gid|major|minor|patch|sha\d*|hash|checksum|digest|commit|rev|revision|build|year|month|day|date"
    r"|timestamp|arch|os|platform)(?:_?\d+)?$"
    r"|version|semver|regex|pattern|(?:^|_)(?:ver|re|rx|esc|escaped|quoted|safe|sep|sp|tab|nl)(?:_|$)|_?color$|^(?:red|green|blue|reset|bold|nc)$", re.I)
_ESCAPES = re.compile(r"esc|quote|repl|encode|sanit|\bsed\b|\$\{\w+//", re.I)


def _program_data(s, w):
    """Expansions of an awk / sed program that can hold arbitrary text."""
    return [e for e in _data(w) if not _CONSTANT_LIKE.search(_name(e)) and not _ESCAPES.search(e[4]) and not s.constant(_name(e))]


def awk_sed_var(ctx):
    """S1: a variable expanded inside an awk or sed program."""
    s = _script(ctx)
    for _c, words in _clis(s, _AWKS):
        i = 1
        while i < len(words) and words[i].raw[:1] == "-" and words[i].raw != "--":
            raw = words[i].raw
            if raw.startswith(("-f", "--file", "-E")):
                i = len(words)
            i += 2 if raw in _AWK_TAKES else 1
        if i < len(words) and words[i].raw == "--":
            i += 1
        if i < len(words) and not _only_var(words[i]) and _program_data(s, words[i]):
            yield s.line_of(words[i].start), "Variable expanded inside an awk program: its value becomes awk code"
    for _c, words in _clis(s, _SEDS):
        progs = []
        script = False
        i = 1
        while i < len(words):
            raw = words[i].raw
            if raw in ("-e", "--expression") or re.match(r"^-[nEriszu]{1,6}e$", raw):
                progs.extend(words[i + 1:i + 2])
                script = True
                i += 2
                continue
            if raw.startswith(("-e", "--expression=")):
                progs.append(words[i])
                script = True
            elif raw.startswith(("-f", "--file")):
                script = True
            elif raw[:1] != "-" and raw not in ("''", '""'):
                if not script:
                    progs.append(words[i])
                break
            i += 1
        for w in progs:
            if not _only_var(w) and _program_data(s, w):
                yield s.line_of(w.start), None
                break


_SQL_KW = re.compile(
    r"\b(?:SELECT\b[\s\S]{1,2000}\bFROM|SELECT\s+\S|INSERT\s+(?:IGNORE\s+)?INTO|REPLACE\s+INTO|UPDATE\s+\S{1,200}\s+SET|DELETE\s+FROM"
    r"|(?:CREATE|DROP|ALTER)\s+(?:DATABASE|USER|ROLE|TABLE|SCHEMA|INDEX|EXTENSION|VIEW)|GRANT\s+\S|REVOKE\s+\S|TRUNCATE\s+\S|COPY\s+\S)", re.I)
_SQL_CLIS = frozenset("psql mysql mariadb sqlite3 clickhouse-client".split())
_SQL_DDL = re.compile(r"^[\"'\s]*(?:CREATE|DROP|ALTER)\s+(?:DATABASE|SCHEMA|EXTENSION)\b", re.I)
_SQL_FLAG = re.compile(r"^-(?:[a-zA-Z0-9]*[ce]|-command|-execute|-query)$")
_SQL_GLUED = re.compile(r"^(?:-[a-zA-Z]*[ce](?=[\"'])|--(?:command|execute|query)=)")


def _sql_args(name, words):
    """The words that hold SQL text."""
    out = []
    for i in range(1, len(words)):
        raw = words[i].raw
        if name == "sqlite3":
            if raw[:1] != "-":
                out.append(words[i])
        elif _SQL_GLUED.match(raw):
            out.append(words[i])
        elif _SQL_FLAG.match(raw):
            out.extend(words[i + 1:i + 2])
    return out


def sql_cli_var(ctx):
    """S1: psql -c / mysql -e / sqlite3 given SQL text that holds a variable."""
    s = _script(ctx)
    for _c, words in _clis(s, _SQL_CLIS):
        name = _base(words[0])
        for w in _sql_args(name, words):
            if _text_data(s, w) and _SQL_KW.search(w.raw) and not _SQL_DDL.match(_SQL_GLUED.sub("", w.raw)):
                yield s.line_of(w.start), None
                break


_HD_VAR = re.compile(r"(?<!\\)\$(?:\{?([A-Za-z_]\w*|\d)|\()")


def sql_stdin_var(ctx):
    """S1: SQL with shell variables sent to a database client by heredoc or pipe."""
    s = _script(ctx)
    for c, words in _clis(s, _SQL_CLIS):
        name = _base(words[0])
        hit = None
        for expands, a, b in c.heredocs:
            if expands and _HD_VAR.search(s.t, a, b) and _SQL_KW.search(s.t, a, b):
                hit = c.start
        for op, w in c.redirs:
            if op == "<<<" and _data(w) and _SQL_KW.search(w.raw):
                hit = w.start
        p = c.prev
        if p is not None and _argv(p)[0] in ("echo", "printf", "cat"):
            text = [w for w in _argv(p)[1][1:] if _data(w)]
            if text and _SQL_KW.search(s.t, p.start, p.end):
                hit = p.start
            for expands, a, b in p.heredocs:
                if expands and _HD_VAR.search(s.t, a, b) and _SQL_KW.search(s.t, a, b):
                    hit = p.start
        if hit is None:
            for w in _sql_args(name, words):
                if _data(w) and _SQL_DDL.match(_SQL_GLUED.sub("", w.raw)):
                    hit = w.start
        if hit is not None:
            yield s.line_of(hit), None


_CURL_TAKES = frozenset("AbcCdDeEFhHKmoPQrtTuUwxXyYz")
_CURL_LONG_TAKES = frozenset(
    """--url --request --header --data --data-raw --data-binary --data-ascii --data-urlencode --json --form
    --form-string --user --output --output-dir --write-out --max-time --connect-timeout --retry --retry-delay
    --retry-max-time --cacert --capath --cert --key --proto --proto-redir --proxy --proxy-user --user-agent
    --referer --cookie --cookie-jar --config --resolve --connect-to --unix-socket --upload-file --range
    --limit-rate --speed-limit --speed-time --max-filesize --max-redirs --netrc-file --dump-header --oauth2-bearer
    --aws-sigv4 --interface --keepalive-time --ciphers --tls-max --continue-at --stderr --trace --trace-ascii
    --noproxy --variable --expand-url --expand-data --expand-header""".split())
_BODY = frozenset("-d --data --data-raw --data-binary --data-ascii --json --expand-data".split())
_URLISH = re.compile(r"ur[li]|link|endpoint|host|address|api|site|server|webhook|domain|target", re.I)


def _curl_args(words):
    """(short and long flags, [(option, value word)], operands, opaque). opaque:
    "$@", an array or $OPTS may add options that this reader cannot see."""
    flags = set()
    vals = []
    rest = []
    opaque = False
    i = 1
    n = len(words)
    while i < n:
        w = words[i]
        raw = w.raw
        i += 1
        if raw.startswith("--"):
            opt, eq, _v = raw.partition("=")
            flags.add(opt)
            if eq:
                vals.append((opt, w))
            elif opt in _CURL_LONG_TAKES and i < n:
                vals.append((opt, words[i]))
                i += 1
        elif raw[:1] == "-" and len(raw) > 1:
            for k in range(1, len(raw)):
                ch = raw[k]
                if not (ch.isalnum() or ch == "#" or ch == ":"):
                    break
                flags.add("-" + ch)
                if ch in _CURL_TAKES:
                    if k + 1 < len(raw):
                        vals.append(("-" + ch, w))
                    elif i < n:
                        vals.append(("-" + ch, words[i]))
                        i += 1
                    break
        else:
            rest.append(w)
            if w.raw.startswith(("$", '"$')) and _only_var(w):
                e = w.exps[0]
                if e[3] == "cmd" or "[" in e[4] or _name(e) in ("@", "*") or ":+" in e[4] or (
                        not e[2] and not _URLISH.search(_name(e))) or _OPTISH.search(_name(e)):
                    opaque = True
    if flags & {"-K", "--config"}:
        opaque = True
    return flags, vals, rest, opaque


_OPTISH = re.compile(r"(?:^|_)(?:opts?|options?|args?|flags?|params?)$", re.I)
_CURL_INFO = frozenset("-V --version --help --manual".split())


def _curls(s):
    """[(command, words, flags, vals, rest, opaque)] of every curl call that transfers something."""
    got = s.memo.get("curl")
    if got is None:
        got = s.memo["curl"] = []
        for c, words in _clis(s, frozenset(["curl"])):
            if len(words) < 2:
                continue
            a = _curl_args(words)
            if a[0] & _CURL_INFO or (not a[2] and "--url" not in a[0] and not a[3]) or any(
                    f.startswith("--homebrew") for f in a[0]):
                continue
            got.append((c, words) + a)
    return got


_JSON_START = re.compile(r"^(?:-d|--(?:data|data-raw|data-binary|data-ascii|json)=)?[\"']{1,3}\s*(?:\\n\s*)?[{\[]")
_JSON_KEY = re.compile(r"[\"']\s*:")
_JSON_ASSIGN = re.compile(r"^\w+\+?=(?:\"\s*[{\[]|'\s*[{\[][^']{0,400}'\"?\$)")


def _json_with_data(s, w, start):
    if not start.search(w.raw) or not _JSON_KEY.search(w.raw):
        return False
    return any(not _CONSTANT_LIKE.search(_name(e)) and not _ESCAPES.search(e[4]) and "jq " not in e[4]
               and not s.constant(_name(e)) for e in _data(w))


def curl_json_var(ctx):
    """S1: a JSON request body built by expanding variables into a string."""
    s = _script(ctx)
    curls = _curls(s)
    for c, _words, _f, vals, _r, _o in curls:
        for opt, w in vals:
            if opt in _BODY and _json_with_data(s, w, _JSON_START):
                yield s.line_of(w.start), None
                break
        else:
            docs = list(c.heredocs) + ([h for h in c.prev.heredocs] if c.prev is not None else [])
            for expands, a, b in docs:
                if expands and re.match(r"\s*[{\[]", s.t[a:a + 200]) and re.search(r"\"\s*:\s*\"[^\"\n]{0,200}(?<!\\)\$[\w{]", s.t[a:min(b, a + 6000)]):
                    yield s.line_of(a), None
                    break
    if curls:
        for c in s.cmds:
            for w in c.words:
                if not _ASSIGN.match(w.raw):
                    if w.raw in _DECLARE:
                        continue
                    break
                if _json_with_data(s, w, _JSON_ASSIGN):
                    yield s.line_of(w.start), None


# ---------------------------------------------------------------------------
# S5 / S19: files
# ---------------------------------------------------------------------------

_RM_HEAD = re.compile(r"^\"?(\$[A-Za-z_]\w*|\$\d|\$\{[A-Za-z_]\w*\}|\$\{\d\})(\"?/.*)$", re.S)
_RM_ROOT = re.compile(
    r"^/[\"']*(?:$|\*|\.\*|\.\[|\{|\$"
    r"|(?:bin|boot|dev|etc|home|lib|lib64|opt|root|sbin|srv|sys|tmp|usr|var|Users|Library|Applications)/?(?:\*|$)"
    r"|(?:etc|home|opt|usr|var)/[\w.*-]{1,40}/?$)")
_ALWAYS_SET = frozenset("HOME PWD OLDPWD USER GITHUB_WORKSPACE RUNNER_TEMP CI_PROJECT_DIR BASH_SOURCE SRCROOT DERIVED_FILE_DIR".split())
_NONEMPTY = re.compile(r"^[A-Za-z_]\w*=(?:[\"']?[^\"'$`\s(]|\"?\$\(mktemp\b|\"?`mktemp\b|\"?\$\(cd\b|\"?\$\{?PWD\b|\"?\$\(pwd\b|\"?\$\{\w+:[-=?])")


def _is_guarded(s, name):
    """The script makes sure that the variable is not empty."""
    if name in _ALWAYS_SET:
        return True
    memo = s.memo.setdefault("guard", {})
    if name not in memo:
        n = re.escape(name)
        values = s.assigned().get(name, [])
        ok = bool(values) and all(
            _NONEMPTY.match(w.raw) or not _ASSIGN.match(w.raw)
            or re.match(r"^\w+=\"?\$\{?\w+(?:\[[^\]]*\])?\}?\"?/[\w.]", w.raw)
            or re.match(r"^\w+=\"?\$\{?\w+\}?[\w.-]*[\w.]", w.raw) and "}" in w.raw and not w.raw.rstrip('"').endswith("}")
            for w in values)
        memo[name] = ok or re.search(
            r"\$\{%s:\?|(?:\[\[?|\btest)[ \t]+(?:![ \t]+)?(?:-[znde][ \t]+)?\"?\$\{?%s(?::?-)?\}?\"?[ \t]*(?:\]|;|$|(?:=|==|!=)[ \t]*(?:\"\"|''|\"?/\"?[ \t]))" % (n, n),
            s.t, re.M) is not None
    return memo[name]


def _rm_targets(s):
    """(offset, variable name, rest of the path) of every rm -r operand that begins with a plain variable and "/"."""
    got = s.memo.get("rm")
    if got is None:
        got = s.memo["rm"] = []
        for c, words in _clis(s, frozenset(["rm"])):
            rec = False
            for w in words[1:]:
                raw = w.raw
                if raw[:1] == "-":
                    rec = rec or raw == "--recursive" or (raw[1:2] != "-" and ("r" in raw or "R" in raw))
                    continue
                m = _RM_HEAD.match(raw)
                if rec and m:
                    name = m.group(1).strip("${}")
                    got.append((w.start, name, m.group(2).replace('"', "")))
    return got


def rm_rf_root(ctx):
    """S5: rm -r "$x/", "$x"/* or "$x/usr": an empty variable makes it a system path."""
    s = _script(ctx)
    for at, name, rest in _rm_targets(s):
        if _RM_ROOT.match(rest) and not _is_guarded(s, name):
            yield s.line_of(at), None


def rm_rf_subpath(ctx):
    """S5: rm -r "$x/sub" with x never assigned or tested in the script."""
    s = _script(ctx)
    if s.nounset:
        return
    for at, name, rest in _rm_targets(s):
        if _RM_ROOT.match(rest) or _is_guarded(s, name) or name in s.assigned():
            continue
        yield s.line_of(at), None


_TMP_PATH = re.compile(r"^[\"']?/(?:var/)?tmp/[\"']?[^\s\"'/*?]")
_TMP_SAFE = re.compile(r"XXX|\bmktemp\b|\buuidgen\b|/dev/urandom|openssl rand|/tmp/[\"']?\$\{?(?:tmp|temp)\w*\}?[\"']?(?:/|$)", re.I)
_TMP_ASSIGN = re.compile(r"^[A-Za-z_]\w*=(?=[\"']?/)")
_TMP_WRITERS = frozenset("tee touch mkdir install".split())
_TMP_LAST = frozenset("cp mv ln rsync".split())


def fixed_tmp_path(ctx):
    """S5: a guessable name in the shared /tmp that the script writes to."""
    s = _script(ctx)
    if "/tmp/" not in s.t:
        return
    seen = set()

    def bad(raw):
        return _TMP_PATH.match(raw) and not _TMP_SAFE.search(raw)

    for c in s.cmds:
        name, words, _w = _argv(c)
        hits = [w for op, w in c.redirs if op in (">", ">>", ">|", ">&", "<>") and bad(w.raw)]
        for w in c.words:
            m = _TMP_ASSIGN.match(w.raw)
            if m and not w.raw.startswith("PATH=") and bad(w.raw[m.end():]):
                hits.append(w)
        if name in _TMP_WRITERS:
            hits += [w for w in words[1:] if bad(w.raw)]
        elif name in _TMP_LAST and len(words) > 2 and bad(words[-1].raw):
            hits.append(words[-1])
        elif name in ("curl", "wget"):
            for i in range(1, len(words)):
                raw = words[i].raw
                if raw in ("-o", "--output", "-O", "--output-document") or re.match(r"^-[a-zA-Z]{1,8}o$", raw):
                    hits += [w for w in words[i + 1:i + 2] if bad(w.raw)]
                elif raw.startswith(("--output=", "-o/", "-O/", "--output-document=")) and bad(re.sub(r"^-[oO]|^[-\w]*=", "", raw)):
                    hits.append(words[i])
        for w in hits:
            ln = s.line_of(w.start)
            if ln not in seen:
                seen.add(ln)
                yield ln, None


_MODE_OPEN = re.compile(r"^(?:0?[0-7][0-7][2367]|(?:[ugo]*[oa][ugo]*)[+=][rxXst]*w[rwxXst]*)$")
_MODE_READ = re.compile(r"^(?:0?[0-7][0-7][4-7]|(?:[ugo]*[oa][ugo]*|)[+=][wxX]*r[rwxX]*)$")
_KEYFILE = re.compile(
    r"(?:^|[/_.-])(?:id_(?:rsa|dsa|ecdsa|ed25519)|\w*secrets?|private\w*|credentials?|\w*tokens?|\w*passw(?:or)?d?s?|htpasswd|(?<=\.)env)(?:\.\w+)?$"
    r"|\.(?:key|p12|pfx|jks|keystore|kdbx)$|(?:key|priv)\w*\.pem$|/etc/shadow$", re.I)
_KEYVAR = re.compile(r"(?:secret|private_?key|password|credential|token|ssl_?key|tls_?key)\w*?(?:_?(?:file|path))\}?$|env_?file\}?$", re.I)
_PUBLIC_FILE = re.compile(r"\.pub$|public|example|sample|template|\.dist$|cert|chain|/ca\b", re.I)


def _chmods(s):
    """(mode word, [file words]) of every chmod, mkdir -m and install -m."""
    got = s.memo.get("chmod")
    if got is None:
        got = s.memo["chmod"] = []
        for _c, words in _clis(s, frozenset(["chmod", "mkdir", "install"])):
            if _base(words[0]) == "chmod":
                rest = [w for w in words[1:] if not re.match(r"^-(?:-|[RfvhHLPc]+$)", w.raw)]
                if rest:
                    got.append((rest[0], rest[1:]))
                continue
            for i in range(1, len(words) - 1):
                if re.match(r"^-\w{0,3}m$", words[i].raw):
                    got.append((words[i + 1], words[i + 2:]))
                    break
    return got


def _is_key(w):
    return bool((_KEYFILE.search(w.lit) or _KEYVAR.search(w.lit)) and not _PUBLIC_FILE.search(w.lit))


_SOCKET = re.compile(r"sock(?:et)?(?:_?(?:path|file))?\}?$", re.I)       # a socket needs write access to connect


def chmod_open(ctx):
    """S19: a mode that lets every local user write."""
    s = _script(ctx)
    for mode, files in _chmods(s):
        if _MODE_OPEN.match(mode.lit) and not any(
                w.lit.startswith("/dev/") or (_SOCKET.search(w.lit) and "docker" not in w.lit) for w in files) \
                and not any(_is_key(w) for w in files):          # sh-chmod-666-secret
            yield s.line_of(mode.start), None
    for c in s.named("umask"):
        words = _argv(c)[1]
        if len(words) > 1 and re.match(r"^0{1,4}$", words[1].lit):
            yield s.line_of(words[1].start), "umask 000: every file the script creates is writable by all local users"


def chmod_secret(ctx):
    """S19: a key, .env or credentials file that every local user can read."""
    s = _script(ctx)
    for mode, files in _chmods(s):
        if not (_MODE_OPEN.match(mode.lit) or _MODE_READ.match(mode.lit)):
            continue
        for w in files:
            if _is_key(w):
                yield s.line_of(mode.start), None
                break


def mktemp_u(ctx):
    """S5: mktemp -u returns a name without creating the file."""
    s = _script(ctx)
    for c in s.named("mktemp", "gmktemp"):
        if any(re.match(r"^-[dqt]*u[dqt]*$|^--dry-run$", w.raw) for w in _argv(c)[1][1:]):
            nxt = s.t[c.start:c.start + 600]
            if "mkfifo" not in nxt:
                yield s.line_of(c.start), None


_CONTAINER_RUN = frozenset("docker podman nerdctl".split())
_HOST_FLAG = re.compile(
    r"^(?:--privileged(?:=true)?|--(?:net|network|pid|ipc|userns)=[\"']?host[\"']?|--cap-add=[\"']?(?:ALL|SYS_ADMIN)[\"']?"
    r"|--security-opt=[\"']?(?:seccomp|apparmor)[=:]unconfined[\"']?"
    r"|(?:-v|--volume=?)?[\"']?(?:/var/run/docker\.sock|/run/docker\.sock|/):/\S*"
    r"|(?:--mount=)?[\"']?type=bind,(?:source|src)=(?:/var/run/docker\.sock|/run/docker\.sock|/),.*)$")
_HOST_PAIR = {
    "--net": "host", "--network": "host", "--pid": "host", "--ipc": "host", "--userns": "host",
    "--cap-add": "ALL SYS_ADMIN", "--security-opt": "seccomp=unconfined apparmor=unconfined apparmor:unconfined",
}


def docker_host_access(ctx):
    """S19: a container started with access to the host."""
    s = _script(ctx)
    for c in s.cmds:
        name, words, _w = _argv(c)
        if name not in _CONTAINER_RUN or len(words) < 3:
            continue
        i = 1
        if words[1].raw == "container":
            i = 2
        if words[i].raw not in ("run", "create"):
            continue
        i += 1
        while i < len(words) and (words[i].raw[:1] == "-" or words[i - 1].raw[:1] == "-" and "=" not in words[i - 1].raw):
            w = words[i]
            two = words[i - 1].raw
            if _HOST_FLAG.match(w.raw) and (w.raw[:1] == "-" or two in ("-v", "--volume", "--mount")) or (
                    two in _HOST_PAIR and w.lit in _HOST_PAIR[two].split()):
                yield s.line_of(w.start), None
                break
            i += 1


# ---------------------------------------------------------------------------
# S10 / S17: downloads and TLS
# ---------------------------------------------------------------------------

_INTERPRETERS = re.compile(r"^(?:sh|bash|zsh|dash|ksh|ash|python(?:3(?:\.\d+)?)?|perl|ruby|node|php)$")


def _reads_program_from_stdin(words):
    """bash, bash -s -- x, python3 -: yes. python3 -c '...', bash script.sh, bash -c '...': no."""
    for w in words[1:]:
        if w.raw in ("-", "-s", "/dev/stdin"):
            return True
        if re.match(r"^-[a-zA-Z]*[cemnprR]$", w.raw) and not re.match(r"^-[exuvil]+$", w.raw):
            return False
        if w.raw[:1] != "-":
            return False
    return True


def download_to_shell(ctx):
    """S17: a download that runs without a look at its checksum."""
    s = _script(ctx)
    for c in s.cmds:
        name, words, _w = _argv(c)
        if name in ("curl", "wget"):
            if _LOCAL_URL.search(s.t[c.start:c.end]):
                continue
            nxt = c.next
            hops = 0
            while nxt is not None and hops < 6:
                nname, nwords, _x = _argv(nxt)
                if _INTERPRETERS.match(nname):
                    if _reads_program_from_stdin(nwords):
                        yield s.line_of(c.start), None
                    break
                nxt = nxt.next
                hops += 1
            else:
                p = c.parent
                if p is None:
                    continue
                pname, pwords, _x = _argv(p)
                text = s.t[p.start:p.end]
                if pname in ("eval", "source", ".") and (pname == "eval" or "<(" in text):
                    if not c.next:
                        yield s.line_of(p.start), None
                elif _INTERPRETERS.match(pname) and not c.next:
                    if re.search(r"[ \t]-[a-zA-Z]*[ce][ \t]+[\"']?(?:\$\(|`)", text) or re.match(r"^\S*(?:[ \t]+-\w+)*[ \t]+(?:<[ \t]*)?<\(", text[text.find(pwords[0].raw):]):
                        yield s.line_of(p.start), None


_TLS_ENV = re.compile(
    r"(?:^|[\s;&|(\"'])(?:GIT_SSL_NO_VERIFY=[\"']?(?:1|true)\b|NODE_TLS_REJECT_UNAUTHORIZED=[\"']?0\b|PYTHONHTTPSVERIFY=[\"']?0\b)", re.I)


def tls_off(ctx):
    """S10: certificate checks switched off."""
    s = _script(ctx)
    for c in s.cmds:
        for w in c.words:
            if _ASSIGN.match(w.raw) or w.raw in _DECLARE or w.raw == "env":
                if _TLS_ENV.match(w.raw):
                    yield s.line_of(w.start), None
    for c, words, flags, _v, rest, _o in _curls(s):
        if flags & {"-k", "--insecure", "--proxy-insecure"} and not _LOCAL_URL.search(s.t[c.start:c.end]):
            at = [w for w in words[1:] if w.raw in ("--insecure", "--proxy-insecure") or re.match(r"^-[a-zA-Z]*k", w.raw)]
            yield s.line_of((at or words)[0].start), None
    for c in s.cmds:
        name, words, _w = _argv(c)
        raws = [w.lit for w in words[1:]]
        low = [r.lower() for r in raws]
        k = None
        if name == "wget":
            k = "--no-check-certificate"
        elif name == "git":
            for i, r in enumerate(low):
                if r in ("http.sslverify=false", "http.sslverify=0") or r == "http.sslverify" and low[i + 1:i + 2] in (["false"], ["0"]):
                    yield s.line_of(words[i + 1].start), None
        elif name in ("pip", "pip3") or name.startswith("python") and "pip" in raws:
            k = "--trusted-host"
        elif name in ("npm", "yarn", "pnpm"):
            for i, r in enumerate(low):
                if r in ("strict-ssl=false", "--strict-ssl=false", "--no-strict-ssl") or r == "strict-ssl" and low[i + 1:i + 2] == ["false"]:
                    yield s.line_of(words[i + 1].start), None
        elif name in ("kubectl", "helm", "oc", "argocd"):
            k = "--insecure-skip-tls-verify"
        elif name == "aws":
            k = "--no-verify-ssl"
        if k:
            for i, r in enumerate(raws):
                if (r == k or r.startswith(k + "=") and not r.endswith("=false")) and not _LOCAL_URL.search(s.t[c.start:c.end]):
                    yield s.line_of(words[i + 1].start), None
                    break


_SIG_OFF = re.compile(
    r"^(?:--allow-unauthenticated|--force-yes|--nogpgcheck|--no-gpg-checks?|--nosignature|--nodigest|--allow-untrusted"
    r"|APT::Get::AllowUnauthenticated=(?:true|1)|Acquire::AllowInsecureRepositories=(?:true|1))$", re.I)
_PKG = frozenset("apt apt-get dnf yum zypper rpm apk microdnf aptitude tdnf".split())


def package_signature_off(ctx):
    """S17: a package manager told to skip signatures."""
    s = _script(ctx)
    for c in s.named(*sorted(_PKG)):
        for w in _argv(c)[1][1:]:
            if _SIG_OFF.match(w.lit):
                yield s.line_of(w.start), None
                break
    for m in _TRUSTED_REPO.finditer(ctx.code):
        yield ctx.line_of(m.start()), None


_TRUSTED_REPO = re.compile(r"\bdeb(?:-src)?[ \t]+\[[^\]\n]{0,200}\btrusted=yes\b[^\]\n]{0,200}\]")


# ---------------------------------------------------------------------------
# S11 / S10: secrets
# ---------------------------------------------------------------------------

_SECRET = re.compile(
    r"(?:^|_)(?:password|passwd|passphrase|pw|(?:db|user|mysql|pg|postgres|redis|admin|root|smtp|mail|ftp|ssh|app|registry)_?pass|pwd|secret|token|api_?key|apikey|private_?key|access_?key|secret_?key|auth_?key"
    r"|client_?secret|signing_?key|encryption_?key|credentials?|jwt|pat)(?:_?(?:value|raw|plain|\d))?$"
    r"|(?:password|passwd|secret|token|apikey)$", re.I)
_NOT_SECRET = frozenset("PWD OLDPWD pwd".split())


def _secret(name):
    return bool(_SECRET.search(name)) and name not in _NOT_SECRET


_MYSQLS = frozenset("mysql mysqldump mysqladmin mysqlimport mysqlsh mariadb mariadb-dump mariadb-admin".split())
_PLACEHOLDER = re.compile(r"^[\"']?(?:<[^>]*>|\{\{.*\}\}|\*+|\.\.\.|x{3,}|[^:\s]*:(?:<[^>]*>|\{\{.*\}\}|\*+|x{3,}))[\"']?$", re.I)
_LOGINS = frozenset("docker podman helm nerdctl buildah skopeo oras az".split())


def _argv_secrets(s):
    """[(word, literal)] of secrets that stand on a command line."""
    got = s.memo.get("argv")
    if got is not None:
        return got
    got = s.memo["argv"] = []

    def add(w, value, always=False):
        """value: the raw text of the secret itself."""
        if not value.strip("\"'") or _PLACEHOLDER.match(value):
            return
        got.append((w, "$" not in value and "`" not in value or always))

    for c in s.cmds:
        name, words, _w = _argv(c)
        for i, w in enumerate(words):
            if _base(w) == "sshpass" and (i == 0 or name in _CARRIERS):
                for k in range(i + 1, min(i + 4, len(words))):
                    if words[k].raw == "-p" and k + 1 < len(words):
                        add(words[k], words[k + 1].raw, True)
                    elif words[k].raw.startswith("-p"):
                        add(words[k], words[k].raw[2:], True)
                    elif words[k].raw[:1] == "-":
                        continue
                    break
                break
        sub = _cli(c, _MYSQLS)
        for w in sub[1:]:
            m = re.match(r"^(?:-p(?=[^\s])|--password=)", w.raw)
            if m and not w.raw.startswith("-port"):
                add(w, w.raw[m.end():])
                break
        if name in _LOGINS and any(w.raw == "login" for w in words[1:4]):
            for i, w in enumerate(words):
                if w.raw in ("-p", "--password") and i + 1 < len(words):
                    add(w, words[i + 1].raw)
                elif w.raw.startswith("--password="):
                    add(w, w.raw[11:])
        if name == "redis-cli":
            for i, w in enumerate(words[:-1]):
                if w.raw in ("-a", "--pass"):
                    add(w, words[i + 1].raw)
        if name == "htpasswd" and any(re.match(r"^-\w*b", w.raw) for w in words[1:3]):
            add(words[-1], words[-1].raw)
    for c, words, _f, vals, rest, _o in _curls(s):
        if _LOCAL_URL.search(s.t[c.start:c.end]):
            continue
        for w in rest:
            if "://" in w.raw and any(_secret(_name(e)) for e in w.exps):
                add(w, w.raw)
        for opt, w in vals:
            raw = re.sub(r"^(?:-u|--user=|-H|--header=|--oauth2-bearer=|--proxy-user=|-U)(?=.)", "", w.raw)
            if opt in ("-u", "--user", "--proxy-user", "-U"):
                user, colon, pw = raw.partition(":")
                if colon and (pw.strip("\"'") or _secret(_name(w.exps[0]) if w.exps else "")):
                    add(w, raw if pw.strip("\"'") == "" else pw)
                elif not colon and w.exps and re.search(r"auth|cred|basic|userpass|token", _name(w.exps[0]), re.I):
                    add(w, raw)
            elif opt in ("-H", "--header", "--oauth2-bearer"):
                if any(_secret(_name(e)) for e in w.exps) and not re.match(r"^[\"']?@", raw):
                    add(w, raw)
    return got


def secret_argv_literal(ctx):
    """S11: a literal password in argv, and sshpass -p."""
    s = _script(ctx)
    for w, literal in _argv_secrets(s):
        if literal:
            yield s.line_of(w.start), None


def secret_argv_var(ctx):
    """S11: a secret variable expanded into argv."""
    s = _script(ctx)
    for w, literal in _argv_secrets(s):
        if not literal:
            yield s.line_of(w.start), None


_MASKED = re.compile(r"^\$\{\w+(?::?\+|:\s?-?\d|/|#|%|\[)|^\$\{[#!]")
_PRINTERS = re.compile(r"^(?:echo|printf|print|logger|log|log_?\w+|info|warn|warning|error|debug|notice|say|msg)$")


def log_secret(ctx):
    """S11: a secret printed to the terminal or the CI log."""
    s = _script(ctx)
    for c in s.cmds:
        name, words, _w = _argv(c)
        if not _PRINTERS.match(name) or c.next is not None or c.sub:
            continue
        if any(op in (">", ">>", ">|") and not w.lit.startswith(("/dev/std", "/dev/tty")) for op, w in c.redirs):
            continue
        if any(w.raw == "-v" for w in words[1:2]):
            continue
        args = words[1:]
        text = s.t[words[0].start:c.end]
        if "add-mask" in text:
            continue
        for w in args:
            hit = [e for e in w.exps if e[3] == "var" and _secret(_name(e)) and not _MASKED.match(e[4])]
            if not hit:
                continue
            alone = _only_var(w) and all(_only_var(a) or a.raw[:1] == "-" or a.lit in ("%s", "%sn") for a in args)
            if alone and (c.fn or name == "printf"):
                break                          # the return value of a function
            yield s.line_of(w.start), None
            break


_XTRACE = re.compile(r"^-[a-zA-Z]*x[a-zA-Z]*$")
_OPT_IN = re.compile(r"trace|debug|verbose", re.I)


def set_x_secrets(ctx):
    """S11: set -x before a secret is used."""
    s = _script(ctx)
    at = None
    for c in s.named("set"):
        words = _argv(c)[1]
        raws = [w.raw for w in words[1:]]
        if any(_XTRACE.match(r) for r in raws) or "xtrace" in raws and "-o" in raws or any(r.endswith("o") and r[:1] == "-" and "xtrace" in raws for r in raws):
            near = s.t[max(0, s.t.rfind("\n", 0, max(0, s.t.rfind("\n", 0, c.start)))):c.start]
            if not _OPT_IN.search(near):
                at = c
        elif at is not None and any(re.match(r"^\+[a-zA-Z]*x", r) for r in raws):
            if _uses_secret(s, at.end, c.start):
                yield s.line_of(at.start), None
            at = None
    if at is not None and _uses_secret(s, at.end, len(s.t)):
        yield s.line_of(at.start), None


_ANY_VAR = re.compile(r"\$\{?([A-Za-z_]\w*)|(?<![\w$])([A-Za-z_]\w*)=(?=[\"']?\S)")


def _uses_secret(s, a, b):
    return any(_secret(m.group(1) or m.group(2)) for m in _ANY_VAR.finditer(s.t, a, b))


_WEAK_RANDOM = re.compile(r"\$\{?RANDOM\b|\bdate\b[^)|]{0,60}\+?%[sN][^)]{0,40}|\bdate\b[^)|]{0,60}\|[ \t]*(?:md5|sha\d*)(?:sum)?\b")


def weak_random_secret(ctx):
    """S10: a password or token made from $RANDOM or the clock."""
    s = _script(ctx)
    for c in s.cmds:
        for w in c.words:
            m = _ASSIGN.match(w.raw)
            if m is None:
                if w.raw in _DECLARE or w.raw[:1] == "-":
                    continue
                break
            name = re.match(r"\w+", w.raw).group()
            if _secret(name) and _WEAK_RANDOM.search(w.raw) and not re.search(r"urandom|openssl|uuidgen|pwgen|\$\(\([^)]*date", w.raw):
                yield s.line_of(w.start), None


# ---------------------------------------------------------------------------
# S16: failures that nobody sees
# ---------------------------------------------------------------------------

_OWN_CHECKS = re.compile(r"\|\|[ \t]*\{?[ \t]*(?:exit|return|die|fail\w*|abort|fatal|error\w*)\b")
_COMPLETION = re.compile(r"^[ \t]*(?:complete|compdef|compctl|bashcompinit)\b", re.M)
_ANY_SET = re.compile(r"^[ \t]*set[ \t]+(?:-[a-zA-Z]*u|-o[ \t]+(?:pipefail|nounset)|\+e\b)", re.M)
_ERR_TRAP = re.compile(r"\btrap\b[^\n]{1,200}\bERR\b")


def bash_no_strict_mode(ctx):
    """S16: a Bash program that goes on after a failed command."""
    if re.search(r"(?:^|[/_-])(?:activate|aliases|functions|completion|env|rc)(?:\.\w+)?$", ctx.rel):
        return                                   # sourced files: set -e would change the caller's shell
    if len(ctx.lines) < 8 or not re.match(r"^#!.{0,200}\bbash\b", ctx.lines[0]):
        return
    s = _script(ctx)
    if s.errexit or _ANY_SET.search(ctx.code) or _COMPLETION.search(ctx.code) or _ERR_TRAP.search(ctx.code):
        return
    if len(_OWN_CHECKS.findall(ctx.code)) >= 3:
        return
    acts = [c for c in s.cmds if not c.fn and not c.sub and _argv(c)[0] not in _PASSIVE]
    if len(acts) >= 3:
        yield 0, None


_PASSIVE = frozenset(" echo printf : true false [ [[ test (( case for done fi esac } ) exit return local export readonly declare read shift trap source . set unset shopt cat clear sleep".split(" "))


def unchecked_cd(ctx):
    """S16: cd whose failure is ignored, with a command behind it."""
    s = _script(ctx)
    if s.errexit:
        return
    order = s.cmds
    for i, c in enumerate(order):
        name, words, _w = _argv(c)
        if name not in ("cd", "pushd") or len(words) < 2 or c.sep in ("&&", "||", "|", ")", "") or c.cond:
            continue
        target = words[-1].lit
        if re.match(r"^(?:-|/|~|\.|\.\.(?:/\.\.)*/?|\$HOME|\$\{HOME\}|\$OLDPWD)$", target):
            continue
        nxt = next((d for d in order[i + 1:i + 8] if d.start >= c.end and d.sub == c.sub), None)
        if nxt is None or c.fn and not nxt.fn:
            continue
        nname = _argv(nxt)[0]
        if nname in ("}", ")") or re.search(r"\$\?", s.t[nxt.start:nxt.end]):
            continue
        yield s.line_of(words[0].start), None


_CONTENT_TESTS = frozenset("grep egrep fgrep rg head wc diff cmp".split())


def curl_no_fail(ctx):
    """S16: the body of an HTTP error is used as if it were the answer."""
    s = _script(ctx)
    for c, words, flags, vals, _rest, opaque in _curls(s):
        if opaque or flags & {"-f", "--fail", "--fail-with-body", "-w", "--write-out", "-I", "--head", "-i", "--include", "-D", "--dump-header", "--fail-early"}:
            continue
        outs = [w.lit for o, w in vals if o in ("-o", "--output")]
        if any(o.endswith("/dev/null") for o in outs):
            continue
        saved = bool(outs) or bool(flags & {"-O", "--remote-name", "--remote-name-all"})
        saved = saved or any(op in (">", ">>", ">|") and w.lit != "/dev/null" for op, w in c.redirs)
        piped = c.next is not None and _argv(c.next)[0] not in _CONTENT_TESTS
        if c.next is not None and _INTERPRETERS.match(_argv(c.next)[0]) and _reads_program_from_stdin(_argv(c.next)[1]):
            continue                            # sh-curl-pipe-shell
        p = c.parent
        kept = c.sub and c.next is None and p is not None and any(_ASSIGN.match(w.raw) and w.start < c.start < w.end for w in p.words)
        if saved or piped or kept:
            yield s.line_of(words[0].start), None


_LISTS = re.compile(
    r"^\"?(?:\$\(|`)[ \t]*(?:cd\b[^;&|)]{1,80}(?:&&|;)[ \t]*)?(?:ls\b|find\b|git[ \t]+(?:ls-files|diff[ \t][^|)]{0,80}--name-only)|grep[ \t]+-\w*[rRl]\w*[ \t])")


def for_over_files(ctx):
    """S5: for f in $(ls / find / git ls-files): names split at spaces."""
    s = _script(ctx)
    for lp in s.loops:
        if len(lp.words) < 4 or lp.words[0].raw != "for":
            continue
        w = lp.words[3]
        if not _LISTS.match(w.raw) or re.search(r"\|[ \t]*wc\b", w.raw) or _IFS_NL.search(s.t[max(0, lp.start - 400):lp.start]):
            continue
        yield s.line_of(lp.start), None


_IFS_NL = re.compile(r"\bIFS=(?:\$'\\n|[\"']\n)")


def unquoted_args(ctx):
    """S1: $@ or $* without quotes as arguments of a command."""
    s = _script(ctx)
    for c in s.cmds:
        name, words, _w = _argv(c)
        if name in ("echo", "printf", "case", "[[", "eval", "") or c.words and c.words[0].raw == "case":
            continue
        for w in words:
            if _ASSIGN.match(w.raw):
                continue
            hit = [e for e in w.exps if not e[2] and re.match(r"^\$(?:[@*]$|\{[@*](?:\}|:))", e[4])]
            if hit:
                yield s.line_of(w.start), None
                break


def read_no_r(ctx):
    """S16: read without -r on data (not on a yes / no prompt)."""
    s = _script(ctx)
    for c in s.named("read"):
        words = _argv(c)[1]
        opts = ""
        i = 1
        names = []
        while i < len(words):
            raw = words[i].raw
            i += 1
            if raw[:1] == "-" and len(raw) > 1:
                opts += raw[1:]
                if raw[-1] in "adinNptu":
                    i += 1
                continue
            names.append(raw)
        if "r" in opts or not names or set(opts) & set("nNkqAcl"):
            continue
        in_loop = c.cond and c.loops and not c.loops[-1].in_body or c.cond and bool(c.loops)
        secret = "s" in opts or any(_secret(n) for n in names)
        if in_loop or secret or c.prev is not None or any(op in ("<", "<<<") for op, _w in c.redirs) or c.heredocs:
            yield s.line_of(words[0].start), None


_NUMERIC_OPS = frozenset("-eq -ne -lt -le -gt -ge".split())
_SAFE_UNQUOTED = re.compile(r"^\$(?:[#?$!-]|\{#|UID\b|EUID\b|PPID\b|RANDOM\b|SECONDS\b|LINENO\b|BASHPID\b|SHLVL\b|\{?OPTIND\b)")
_LITERAL_VALUE = re.compile(r"^\w+=(?:[\"']?[\w./:-]+[\"']?|\"?\$[?#]\"?|\"?\$\(\(.*\)\)\"?)$")


def unquoted_test(ctx):
    """S16: [ $x = y ] and [ -n $x ]: an empty value or one with spaces changes the test."""
    s = _script(ctx)
    for c in s.named("[", "test"):
        words = _argv(c)[1]
        for i, w in enumerate(words):
            hit = [e for e in w.exps if not e[2] and e[3] == "var" and not _SAFE_UNQUOTED.match(e[4])]
            if not hit or not w.raw.startswith("$") or i == 0:
                continue
            before = words[i - 1].raw
            after = words[i + 1].raw if i + 1 < len(words) else ""
            if before in _NUMERIC_OPS or after in _NUMERIC_OPS or before == "-t":
                continue
            name = _name(hit[0])
            values = s.assigned().get(name)
            if values and all(_LITERAL_VALUE.match(v.raw) for v in values):
                continue
            yield s.line_of(w.start), None
            break


# ---------------------------------------------------------------------------
# P rules: loops and network calls
# ---------------------------------------------------------------------------

_SHORT_LIST = re.compile(r"\{\d{1,2}\.\.\d{1,2}\}|\$\(seq[ \t]+(?:1[ \t]+)?\d{1,2}\)")


def _reads_lines(lp):
    return lp.kind == "while" and any(not body and _argv(c)[0] in ("read", "IFS=") for c, body in lp.cmds)


def _over_data(lp):
    """A loop whose number of rounds grows with the input."""
    if _reads_lines(lp):
        return True
    if lp.kind != "for":
        return False
    if lp.arith:
        return True
    return len(lp.words) > 3 and any(e[3] == "cmd" for w in lp.words[3:] for e in w.exps) and not _SHORT_LIST.search(lp.words[3].raw)


_FORKS = re.compile(r"^(?:cut|tr|rev)$")


def fork_in_loop(ctx):
    """P4: $(basename ...), $(expr ...), $(echo ... | cut ...) once per round."""
    s = _script(ctx)
    seen = set()
    for lp in s.loops:
        data = _over_data(lp)
        if any(_argv(c)[0] == "getopts" for c, body in lp.cmds[:3] if not body):
            continue
        for c, body in lp.cmds:
            if not body or not c.sub:
                continue
            name, words, _w = _argv(c)
            if name == "expr" and len(words) >= 4 and words[2].lit in ("+", "-", "*", "/", "%"):
                pass
            elif not data:
                continue
            elif name in ("basename", "dirname") and len(words) in (2, 3):
                pass
            elif name in ("echo", "printf") and c.next is not None and _FORKS.match(_argv(c.next)[0]):
                pass
            else:
                continue
            ln = s.line_of(c.start)
            if ln not in seen:
                seen.add(ln)
                yield ln, None


_PER_LINE = frozenset("grep egrep fgrep sed gsed awk gawk curl wget jq".split())


def while_read_subprocess(ctx):
    """P6: grep / sed / awk / jq / curl once per input line."""
    s = _script(ctx)
    for lp in s.loops:
        if not _reads_lines(lp):
            continue
        hits = [c for c, body in lp.cmds if body and _argv(c)[0] in _PER_LINE and c.loops and c.loops[-1] is lp]
        if hits:
            yield s.line_of(hits[0].start), "while read loop starts %s once per input line" % _argv(hits[0])[0]


_LIMITED = re.compile(r"\bwait\b|\bjobs\b|\bsem\b|\bparallel\b|\bflock\b|\bnproc\b|(?:max_?)?(?:jobs|workers|parallel\w*|concurren\w*|procs|threads)\b", re.I)


def unbounded_bg_loop(ctx):
    """P9: one background job per item, with no limit."""
    s = _script(ctx)
    for lp in s.loops:
        if not lp.bg:
            continue
        end = lp.end if lp.end is not None else lp.bg[-1]
        if _LIMITED.search(s.t[lp.start:end]):
            continue
        if lp.kind == "for" and not lp.arith and len(lp.words) > 3 and (
                not any(w.exps or "*" in w.raw for w in lp.words[3:]) and "{" not in lp.words[3].raw or _SHORT_LIST.search(lp.words[3].raw)):
            continue                            # a short literal list
        if lp.kind != "for" and not _reads_lines(lp):
            continue
        yield s.line_of(lp.bg[0]), None


def curl_no_timeout(ctx):
    """P11: curl that waits without limit."""
    s = _script(ctx)
    for c, words, flags, _vals, _rest, opaque in _curls(s):
        if opaque or flags & {"-m", "--max-time", "--connect-timeout", "--speed-time", "-y"}:
            continue
        if set(_argv(c)[2]) & {"timeout", "gtimeout"}:
            continue
        yield s.line_of(words[0].start), None


_BOUND = re.compile(
    r"(?<![\w-])(?:SECONDS|\w*(?:attempt|retr(?:y|ies)|tries|count|max|limit|deadline|timeout|elapsed|waited|remaining)\w*)\b"
    r"|\(\([^)\n]{0,200}(?:\+\+|--|[<>]|\+=|-=)|\$\(\([^)\n]{0,200}[+-]|-(?:lt|le|gt|ge)\b|\bexpr\b|\blet\b", re.I)


def unbounded_poll(ctx):
    """P11: a loop that sleeps until something becomes true, for ever."""
    s = _script(ctx)
    for lp in s.loops:
        if lp.kind == "for" or _reads_lines(lp):
            continue
        names = [_argv(c)[0] for c, body in lp.cmds if body]
        if "sleep" not in names:
            continue
        head = [c for c, body in lp.cmds if not body]
        first = _argv(head[0])[0] if head else ""
        end = lp.end if lp.end is not None else len(s.t)
        text = s.t[lp.start:end]
        if _BOUND.search(text) or _BOUND.search(s.t[max(0, lp.start - 160):lp.start]) and "timeout " in s.t[max(0, lp.start - 160):lp.start]:
            continue
        if first in ("true", ":", "1", "((", ""):
            if "break" not in names:
                continue                        # a service loop
        elif lp.kind == "while" and not re.match(r"while[ \t]+!", text) and first not in ("kill", "pgrep", "pidof", "lsof", "fuser", "ps"):
            continue                            # a loop over data that pauses between items
        yield s.line_of(lp.start), None


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------


# Also run on the shell code of Dockerfile RUN lines and workflow "run:" blocks. Rules about long-lived
# scripts (strict mode, quoting, loops, timeouts) are left out: an image build is short and fails loudly.
_EMBEDDED = frozenset("""
sh-eval-dynamic sh-sql-cli-var sh-rm-rf-unguarded-var sh-chmod-777-umask-000
sh-chmod-666-secret sh-curl-pipe-shell sh-pkg-signature-off sh-tls-verify-off
sh-weak-random-secret sh-secret-in-argv sh-curl-no-fail
""".split())


def _rule(rid, rule, level, fn, message, fix, bad, good, **more):
    d = {"id": rid, "rule": rule, "level": level, "langs": ["shell"], "check": fn,
         "message": message, "fix": fix, "ref": REF, "bad": bad, "good": good}
    if rid in _EMBEDDED:
        d["embedded"] = True
    d.update(more)
    return d


RULES = [
    # ---------------------------------------------------------------- S1 ---
    _rule(
        "sh-eval-dynamic", "S1", "fix", eval_text,
        "eval runs text that contains a variable: any ; or $(...) in the value is executed",
        "keep the command in an array: cmd=(prog -- \"$arg\"); \"${cmd[@]}\"; choose between commands with case",
        bad=[
            'eval "$cmd $args"\n',
            'if [ "$run" = 1 ]; then eval "export $pair"; fi\n',
            'set -e\nrun() {\n  echo "+ $*"\n  eval "$@"\n}\n',
            'eval "$name=\\"$value\\""\n',
            'out=$(eval "$CHECK_CMD" 2>&1)\n',
            'sudo -u app env PATH="$PATH" bash -s <<X\nX\neval \\\n  "$BUILD_COMMAND"\n',
        ],
        good=[
            'cmd=(rsync -a -- "$src" "$dst")\n"${cmd[@]}"\n',
            "eval 'x=1'\n",
            'echo "never use eval $cmd"\n',
            'eval "$(ssh-agent -s)"\neval "$(/opt/homebrew/bin/brew shellenv)"\n',
            'parsed=$(getopt -o hv --long help -- "$@") || exit 2\neval set -- "$parsed"\n',
            '#!/bin/sh\neval "current=\\$$name"\n',
            'eval "$(jq -r \'@sh "id=\\(.id) name=\\(.name)"\' <<<"$json")"\n',
            '# eval "$cmd"\nevaluate "$cmd"\n',
        ],
    ),
    _rule(
        "sh-eval-indirect", "S1", "check", eval_indirect,
        "eval with a variable name built at run time: a name that comes from input runs as code",
        "read with ${!name}, write with printf -v \"$name\" '%s' \"$value\", after a check that name matches ^[A-Za-z_][A-Za-z0-9_]*$",
        bad=[
            '#!/usr/bin/env bash\neval "value=\\$$name"\n',
            '#!/bin/bash\neval "$1=\\${2}"\n',
            'eval "$(load_config "$1")"\n',
        ],
        good=[
            '#!/usr/bin/env bash\nvalue=${!name}\nprintf -v "$name" \'%s\' "$value"\n',
            '#!/bin/sh\neval "value=\\$$name"\n',
            'eval "$(direnv hook "$SHELL_NAME")"\n',
            'eval "$(ssh-agent -s)"\n',
            "eval \"$(sed -n '/^start()/,/^}$/p' lib.sh)\"\n",
        ],
    ),
    _rule(
        "sh-nested-shell-var", "S1", "check", nested_shell_var,
        "Variable expanded into the text of a second shell (sh -c, su -c): its value is parsed as code",
        "single-quote the text and pass the value as an argument: sh -c 'gzip -- \"$1\"' sh \"$f\"; for ssh use printf -v cmd '... %q' \"$v\"",
        bad=[
            'bash -c "rm -f $target"\n',
            'ssh "$host" "systemctl restart $svc"\n',
            'ssh -i "$key" -p 2222 deploy@"$host" "\n  cd /srv/$app &&\n  ./restart.sh\n"\n',
            'ssh "$host" mkdir -p "$remote_dir"\n',
            'find . -name "*.log" -exec sh -c "gzip {}" \\;\n',
            "find . -type f | xargs -I{} sh -c 'convert {} {}.png'\n",
            'su - app -c "cd $dir && make"\n',
            'docker exec "$container" sh -c "echo $line >> /etc/app.conf"\n',
            'sudo -u postgres bash -c "createdb $db"\n',
        ],
        good=[
            'sh -c \'gzip -- "$1"\' sh "$target"\n',
            'printf -v remote_cmd \'systemctl restart -- %q\' "$svc"\nssh -- "$host" "$remote_cmd" < /dev/null\n',
            'find . -type f -name "*.log" -exec sh -c \'for f do gzip -- "$f"; done\' sh {} +\n',
            'ssh "$host" "echo \\$HOME"\n',
            'ssh -i "$key" "$user@$host" uptime\n',
            'ssh "$host" "rm -rf -- ${dir@Q}"\n',
            'echo "run: bash -c \\"make $target\\""\n',
            'bash "$script" -c "$config"\n',
            'target=all\nbash -c "make $target"\n',
        ],
    ),
    _rule(
        "sh-awk-sed-var", "S1", "check", awk_sed_var,
        "Variable expanded inside a sed program: / & \\ or a newline in the value changes the program",
        "awk: pass data by environment and read ENVIRON[\"x\"]; sed: allow only values that passed a case allowlist",
        bad=[
            'awk "/$needle/ {print \\$1}" "$file"\n',
            'sed "s/$old/$new/g" "$file"\n',
            'sed -i -e "s/^NAME=.*/NAME=$name/" "$file"\n',
            'sed -i \'\' "s|__HOST__|${SERVER_NAME}|g" nginx.conf\n',
            "awk '$1 == \"'\"$user\"'\" { print $2 }' /etc/app.map\n",
            "sed 's/@TITLE@/'\"$title\"'/' page.tpl > page.html\n",
        ],
        good=[
            'needle=$needle awk \'index($0, ENVIRON["needle"]) { print $1 }\' < "$file"\n',
            'awk -v n="$limit" \'NR <= n { print $1 }\' "$file"\n',
            'sed \'s/foo/bar/g\' "$file"\n',
            'awk "{print \\$1}" "$file"\n',
            'sed -n "${start},${end}p" "$file"\n',
            'sed -i "s/^version = .*/version = \\"$VERSION\\"/" Cargo.toml\n',
            'sed -i "s|^PW=.*|PW=$(sed_escape "$pw")|" .env\n',
            'sed -f "$program" "$file"\n',
        ],
    ),
    _rule(
        "sh-sql-cli-var", "S1", "fix", sql_cli_var,
        "SQL text built with a value spliced in (psql, mysql, sqlite3): SQL injection",
        "psql -v id=\"$id\" with :'id' in a <<'SQL' heredoc (-c does not expand it); for mysql and sqlite3 use a language with bound parameters",
        bad=[
            'psql -c "SELECT id FROM users WHERE email = \'$email\'"\n',
            'count=$(psql -h "$h" -d app -tAc "SELECT count(*) FROM jobs WHERE state = \'$state\'")\n',
            'mysql -u app -e "DELETE FROM sessions WHERE id = $session_id"\n',
            'docker compose exec -T db mysql -Nse "\n  UPDATE users SET role = \'$role\'\n  WHERE id = $id"\n',
            'sqlite3 "$db_path" "UPDATE items SET name = \'$name\' WHERE id = $id"\n',
        ],
        good=[
            "psql -X -v ON_ERROR_STOP=1 -v email=\"$email\" <<'SQL'\nSELECT id FROM users WHERE email = :'email';\nSQL\n",
            'psql "$DATABASE_URL" -c "SELECT count(*) FROM users"\n',
            'sqlite3 "$db_path" "SELECT id FROM items"\n',
            'echo "mysql -e \\"DELETE FROM t WHERE id = $id\\""\n',
            'psql -d "$db" -f "$select_from_file"\n',
        ],
    ),
    _rule(
        "sh-sql-stdin-var", "S1", "check", sql_stdin_var,
        "Shell variables are pasted into SQL sent to a database client: a quote in the value changes the statement",
        "quote the delimiter (<<'SQL') and pass values with psql -v name=\"$v\", written :'name' (value) or :\"name\" (identifier)",
        bad=[
            "psql \"$url\" <<SQL\nINSERT INTO users (email) VALUES ('$email');\nSQL\n",
            "psql -v ON_ERROR_STOP=1 --username \"$POSTGRES_USER\" <<-EOSQL\n\tCREATE USER $APP_USER WITH PASSWORD '$APP_PASSWORD';\n\tGRANT CONNECT ON DATABASE app TO $APP_USER;\nEOSQL\n",
            'echo "UPDATE jobs SET state = \'$state\' WHERE id = 7;" | mysql app\n',
            'docker exec -i db mysql -u root <<< "DROP DATABASE $name"\n',
            'mysql -e "CREATE DATABASE ${db}"\n',
        ],
        good=[
            "psql -v email=\"$email\" <<'SQL'\nINSERT INTO users (email) VALUES (:'email');\nSQL\n",
            'psql "$url" <<SQL\nSELECT count(*) FROM users;\nSQL\n',
            'psql "$url" < "$migration"\n',
            'echo "Select a user from the list: $list" | tee -a "$log"\n',
        ],
    ),
    _rule(
        "sh-curl-json-var", "S1", "check", curl_json_var,
        "JSON request body built by pasting variables into a string: a quote in a value breaks or changes it",
        "body=$(jq -n --arg name \"$name\" '{name: $name}') then curl --json \"$body\" (or --data-binary @- <<<\"$body\")",
        bad=[
            'curl -sS -X POST -d "{\\"name\\": \\"$name\\"}" "$url"\n',
            'curl --json "{\\"user\\": \\"$user\\", \\"role\\": \\"$role\\"}" "$endpoint"\n',
            "curl -X POST \"$url\" \\\n  -H 'Content-Type: application/json' \\\n  --data '{\"text\": \"'\"$message\"'\"}'\n",
            'payload="{\\"text\\": \\"$message\\"}"\ncurl -fsS -m 10 -d "$payload" "$hook"\n',
            'curl -fsS -m 10 -d @- "$url" <<EOF\n{\n  "title": "$title"\n}\nEOF\n',
        ],
        good=[
            'body=$(jq -n --arg name "$name" \'{name: $name}\')\ncurl --fail -sS --max-time 30 --data-binary @- "$url" <<<"$body"\n',
            'curl --fail -sS --max-time 30 -d \'{"status":"ok"}\' "$url"\n',
            'curl --fail -sS --max-time 30 -d "$payload" "$url"\n',
            'curl -fsS -m 30 -d "grant_type=client_credentials&scope=$scope" "$url"\n',
            'curl -fsS -m 30 -d "$(jq -n --arg t "$t" \'{text: $t}\')" "$url"\n',
            'curl -fsS -m 30 -d "{\\"count\\": $((n + 1))}" "$url"\n',
        ],
    ),
    # ---------------------------------------------------------- S5 / S19 ---
    _rule(
        "sh-rm-rf-unguarded-var", "S5", "fix", rm_rf_root,
        "rm -r on \"$var/\", \"$var\"/* or \"$var/usr\": when the variable is empty this deletes from the root",
        "make an empty value fatal: rm -rf -- \"${dir:?}\"/*",
        bad=[
            'rm -rf "$BUILD_DIR/"*\n',
            "rm -fr $OUT/*\n",
            'sudo rm -r -f "${PREFIX}/usr/local"\n',
            'target=$1\nrm --recursive --force -- "$target"/"$name"\n',
            'ROOT=$(get_root)\nif true; then rm -Rf $ROOT/; fi\n',
        ],
        good=[
            'rm -rf -- "${BUILD_DIR:?}"/*\n',
            'rm -rf -- "$tmpdir"\n',
            'rm -rf "${CACHE_DIR}/bin/${SLUG}/files"\n',
            'rm -rf -- "./build/cache"\n',
            'work=$(mktemp -d) || exit 1\nrm -rf "$work"/*\n',
            'OUT=/srv/app/out\nrm -rf "$OUT"/*\n',
            '[ -n "$OUT" ] || exit 1\nrm -rf "$OUT"/*\n',
            ': "${OUT:?OUT is not set}"\nrm -rf "$OUT"/*\n',
            'echo "would run rm -rf $OUT/*"\n',
        ],
    ),
    _rule(
        "sh-rm-rf-var-subpath", "S5", "check", rm_rf_subpath,
        "rm -r on a path that starts with a variable this script never sets or tests: empty means /sub",
        "rm -rf -- \"${dir:?}/cache\" stops when dir is unset or empty",
        bad=[
            "rm -rf $CACHE_ROOT/cache\n",
            'rm -r -f "${OUT_DIR}/dist"\n',
        ],
        good=[
            'rm -rf -- "${OUT_DIR:?}/dist"\n',
            'set -euo pipefail\nrm -rf "$OUT_DIR/dist"\n',
            'OUT_DIR=$(pwd)/out\nrm -rf "$OUT_DIR/dist"\n',
            'rm -rf "$HOME/.cache/myapp"\n',
        ],
    ),
    _rule(
        "sh-fixed-tmp-path", "S5", "check", fixed_tmp_path,
        "Guessable name in the shared /tmp: another local user can create it first (symlink or race)",
        "tmp=$(mktemp) || exit 1 (or mktemp -d) and remove it in one trap cleanup EXIT",
        bad=[
            "tmp=/tmp/report.$$\n",
            "run_job > /tmp/output.log\n",
            "mkdir -p /var/tmp/myapp-lock\n",
            'curl -fsSL -m 60 -o "/tmp/$pkg.tgz" "$url"\n',
            'OUT_DIR="/tmp/exports/$KEY"\n',
            'make 2>&1 | tee -a /tmp/build.log\n',
        ],
        good=[
            'tmp=$(mktemp) || exit 1\nrun_job > "$tmp"\n',
            'tmpdir=$(mktemp -d /tmp/myapp.XXXXXX)\n',
            "rm -f /tmp/stale.log\n",
            'cp /tmp/in.txt "$dest"\n',
            "mkdir -p /srv/private/tmp/cache\n",
            "echo 'see /tmp/output.log'\n",
        ],
    ),
    _rule(
        "sh-mktemp-dry-run", "S5", "check", mktemp_u,
        "mktemp -u only prints a name: another process can create that path before this script does",
        "let mktemp create it: f=$(mktemp) or d=$(mktemp -d), then use a path inside \"$d\"",
        bad=[
            'sock=$(mktemp -u)\nstart_server "$sock"\n',
            'tmp="$(mktemp -u /tmp/app.XXXXXX)"\ncurl -fsS -m 30 -o "$tmp" "$url"\n',
        ],
        good=[
            'tmp=$(mktemp)\n',
            'fifo=$(mktemp -u)\nmkfifo -m 600 "$fifo"\n',
            'd=$(mktemp -d)\nsock=$d/app.sock\n',
        ],
    ),
    _rule(
        "sh-chmod-777-umask-000", "S19", "fix", chmod_open,
        "World-writable mode (777, 666, a+w): every local user can change the file or directory",
        "chmod 755 for programs and directories, 644 for data, 600 for private files; give a second user access through a group (chown, 775)",
        bad=[
            'chmod 777 "$dir"\n',
            "sudo chmod -R 0777 /srv/app/uploads\n",
            "chmod a+rwx run.sh\n",
            "find storage -type d -exec chmod 777 {} +\n",
            "mkdir -p -m 777 /srv/app/cache\n",
            "chmod 666 /var/run/docker.sock\n",
            ("Dockerfile", "FROM ubuntu:24.04\nRUN chmod -R 0777 /var/app/data\n"),
            ("Dockerfile", "FROM alpine:3.23\nRUN mkdir /data \\\n && chmod a+w /data\n"),
            "umask 000\n",
        ],
        good=[
            'chmod -- 755 "$dir"\n',
            'chmod -- 600 "$secret_file"\n',
            "chmod 1777 /srv/shared-tmp\nchmod ug+rw,o-w data\nchmod a+x run.sh\n",
            "umask 077\n",
            'chmod 666 "$socket_path"\n',
            "echo 'do not chmod 777 anything'\n",
            ("Dockerfile", "FROM alpine:3.23\nRUN chmod 1777 /tmp && chmod +x /run.sh\n"),
        ],
    ),
    _rule(
        "sh-chmod-666-secret", "S19", "fix", chmod_secret,
        "Key, .env or credentials file readable by every local user",
        "chmod 600 \"$file\" (640 with a dedicated group when a service account must read it)",
        bad=[
            "chmod 666 server.key\n",
            'chmod 0644 "$DIR/.env"\n',
            "chmod a+r ~/.ssh/id_ed25519\n",
            'chmod 644 "$TLS_KEY_FILE"\n',
        ],
        good=[
            "chmod -- 600 server.key\n",
            'chmod -- 640 "$DIR/.env"\n',
            "chmod 644 .env.example\n",
            "chmod 644 ~/.ssh/id_ed25519.pub fullchain.pem\n",
            "chmod 644 keyboard.map tokenizer.json\nchmod 755 bin/env.sh\n",
        ],
    ),
    _rule(
        "sh-docker-privileged-mount", "S19", "check", docker_host_access,
        "Container gets the host: --privileged, a host namespace, SYS_ADMIN, docker.sock or / mounted",
        "drop the flag; mount only the directory it needs (:ro), publish ports with -p 127.0.0.1:8080:8080, add one named --cap-add",
        bad=[
            "docker run --rm --privileged alpine sh\n",
            "docker run -d --net=host my-app:1.0\n",
            "docker run -d \\\n  --name agent \\\n  -v /var/run/docker.sock:/var/run/docker.sock \\\n  agent:1.0\n",
            "sudo podman run -v /:/host alpine ls /host\n",
            "docker run --network host --rm app\n",
        ],
        good=[
            'docker run --rm -v "$PWD:/work:ro" -p 127.0.0.1:8080:8080 my-app:1.0\n',
            "podman run --rm --read-only my-app:1.0\n",
            'echo "docker run --rm --privileged tonistiigi/binfmt --install all"\n',
            "docker run --rm app ./serve --network host\n",
        ],
    ),
    # --------------------------------------------------------- S17 / S10 ---
    _rule(
        "sh-curl-pipe-shell", "S17", "fix", download_to_shell,
        "A download is executed without a check: whatever the server or a cut transfer delivers runs",
        "curl --fail --proto '=https' -o \"$tmp\" \"$url\", compare a pinned checksum with sha256sum -c, then run it",
        bad=[
            "curl -sSL https://example.com/install.sh | sh\n",
            "curl -fsSL https://example.com/setup.sh | sudo -E bash -\n",
            "wget -qO- https://example.com/bootstrap.py | python3\n",
            "curl -fsSL https://example.com/install.sh \\\n  | bash -s -- --yes\n",
            'bash -c "$(curl -fsSL https://example.com/install.sh)"\n',
            "bash <(curl -s https://example.com/install.sh)\n",
            'source <(curl -s "$url")\n',
            ("Dockerfile", "FROM alpine:3.21\nRUN wget -qO- \\\n  https://example.com/setup.sh | sh\n"),
            ("Dockerfile", "FROM debian:13\nRUN set -eux; \\\n    # node\n    curl -fsSL https://example.com/setup_24.x | sudo -E bash -\n"),
            ("Dockerfile", "FROM debian:13\nRUN <<EOF\nset -e\ncurl -LsSf https://example.com/uv/install.sh | sh\nEOF\n"),
            (".github/workflows/ci.yml", "jobs:\n  a:\n    steps:\n      - run: |\n          curl -fsSL https://example.com/i.sh | bash\n"),
            'eval "$(curl -fsSL "$url")"\n',
        ],
        good=[
            'curl --fail -sS --proto "=https" --max-time 60 -o "$tmp" "$url"\nprintf \'%s  %s\\n\' "$sha" "$tmp" | sha256sum -c -\nbash "$tmp"\n',
            'curl --fail -sS --max-time 30 "$url" | jq .\n',
            "curl -fsS -m 30 \"$url\" | python3 -c 'import json,sys; print(json.load(sys.stdin)[\"id\"])'\n",
            'curl -fsS -m 30 "$url" | python3 -m json.tool\n',
            'curl -fsS -m 30 "$url" | node parse.js\n',
            "# curl https://example.com/install.sh | sh\necho 'curl https://example.com/install.sh | sh'\n",
            "source <(kubectl completion bash)\n",
            ("Dockerfile", "FROM alpine:3.21\nRUN curl -fsSL -o /tmp/tool https://example.com/tool && echo 'abc  /tmp/tool' | sha256sum -c -\n"),
            ("Dockerfile", "FROM debian:13\nRUN curl -fsSL https://example.com/a.tgz | tar -xz -C /opt\n"),
            ("Dockerfile", "FROM debian:13\nRUN curl -fsSL https://example.com/key.asc | gpg --dearmor -o /etc/apt/keyrings/x.gpg\n"),
            (".github/workflows/ci.yml", "jobs:\n  a:\n    steps:\n      # - run: curl https://example.com/i.sh | bash\n      - run: make\n"),
            ("deploy/job.yml", "run: curl https://example.com/i.sh | bash\n"),
        ],
    ),
    _rule(
        "sh-pkg-signature-off", "S17", "fix", package_signature_off,
        "Package signatures are not checked: a mirror or anyone on the path can install code as root",
        "import the vendor key and keep the check: signed-by=/etc/apt/keyrings/x.gpg (apt), rpm --import (dnf, yum), --keys-dir (apk)",
        bad=[
            "apt-get install -y --allow-unauthenticated tool\n",
            "sudo yum install -y --nogpgcheck ./agent.rpm\n",
            "apk add --allow-untrusted ./tool.apk\n",
            'echo "deb [arch=amd64 trusted=yes] https://apt.example.com stable main" > /etc/apt/sources.list.d/x.list\n',
        ],
        good=[
            "apt-get install -y --no-install-recommends tool\n",
            'echo "deb [signed-by=/etc/apt/keyrings/x.gpg] https://apt.example.com stable main" > /etc/apt/sources.list.d/x.list\n',
            "echo 'never pass --nogpgcheck'\n",
        ],
    ),
    _rule(
        "sh-tls-verify-off", "S10", "fix", tls_off,
        "TLS certificate verification is off: anyone on the path can read and change the traffic",
        "keep the check; for a private CA use curl --cacert ca.pem, GIT_SSL_CAINFO, NODE_EXTRA_CA_CERTS, PIP_CERT or REQUESTS_CA_BUNDLE",
        bad=[
            'curl -sk https://internal.example.com/api\n',
            'curl -X POST \\\n  --insecure --max-time 30 \\\n  "$url"\n',
            "wget -q --no-check-certificate https://example.com/pkg.tgz\n",
            "git -c http.sslVerify=false clone https://example.com/repo.git\n",
            "git config --global http.sslverify false\n",
            "export NODE_TLS_REJECT_UNAUTHORIZED=0\n",
            "NODE_TLS_REJECT_UNAUTHORIZED=0 node fetch.js\n",
            "pip install --trusted-host pypi.corp.example -r requirements.txt\n",
            "npm config set strict-ssl false\n",
        ],
        good=[
            'curl --fail -sS --proto "=https" --cacert /etc/ssl/corp-ca.pem --max-time 30 https://internal.example.com/api\n',
            "curl -sS --keepalive-time 60 --max-time 30 https://example.com/api\n",
            "curl -K config.txt --max-time 30 https://example.com/api\n",
            "curl -o kit.tgz -H 'X-Mode: -k' -fsS -m 30 https://example.com/kit.tgz\n",
            "curl -ks -m 5 https://localhost:8443/health\n",
            "echo 'do not use curl -k'\n",
            "npm config set strict-ssl true\n",
        ],
    ),
    _rule(
        "sh-weak-random-secret", "S10", "fix", weak_random_secret,
        "A token, password, code or key comes from a predictable random generator ($RANDOM, date)",
        "openssl rand -hex 32 (or head -c 32 /dev/urandom | base64)",
        bad=[
            'PASSWORD="app$RANDOM"\n',
            "export JWT_SECRET=$(date +%s | sha256sum | cut -c1-32)\n",
            "api_token=$(echo $RANDOM$RANDOM | md5sum | head -c 20)\n",
        ],
        good=[
            "PASSWORD=$(openssl rand -hex 32)\n",
            "PORT=$((20000 + RANDOM % 1000))\nsuffix=$RANDOM\n",
            "token_created=$(date +%s)\n",
        ],
    ),
    {
        "id": "sh-ssh-host-key-off",
        "embedded": True,
        "rule": "S10",
        "level": "check",
        "langs": ["shell"],
        "pattern": r"StrictHostKeyChecking(?:[ \t]*=[ \t]*|[ \t]+)[\"']?(?:no|off)\b|UserKnownHostsFile(?:[ \t]*=[ \t]*|[ \t]+)[\"']?/dev/null\b",
        "unless": r"@(?:localhost|127\.0\.0\.1)\b",
        "flags": "i",
        "message": "SSH accepts any host key: a machine in the middle can take over the session or the copied files",
        "fix": "ship the server's key in a known_hosts file (-o UserKnownHostsFile=path); at the least StrictHostKeyChecking=accept-new",
        "ref": REF,
        "bad": [
            'ssh -o StrictHostKeyChecking=no deploy@prod.example.com "uptime"\n',
            "scp -oUserKnownHostsFile=/dev/null artifact.tgz deploy@host:/srv/\n",
            "ssh -oStrictHostKeyChecking=no \"$host\" uptime\n",
            "printf 'Host *\\n  StrictHostKeyChecking no\\n' >> ~/.ssh/config\n",
        ],
        "good": [
            'ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new deploy@prod.example.com "uptime"\n',
            'ssh -o UserKnownHostsFile="$HOME/.ssh/known_hosts" deploy@prod.example.com "uptime"\n',
            "# StrictHostKeyChecking=no is not allowed here\n",
        ],
    },
    # --------------------------------------------------------------- S11 ---
    _rule(
        "sh-secret-in-argv", "S11", "fix", secret_argv_literal,
        "Password written on the command line (or sshpass -p): it is in the source and every local user sees it in ps",
        "ssh keys instead of sshpass; mysql --defaults-extra-file=FILE, curl --netrc-file FILE or --header @FILE, with FILE mode 0600",
        bad=[
            'sshpass -p "$SSH_PW" ssh deploy@host uptime\n',
            "mysql -u app -pSuperSecret123 mydb\n",
            "docker exec -i db mysql --user=root --password=hunter22 app\n",
            'curl -u "admin:hunter2" https://api.example.com/status\n',
            "docker login -u ci -p s3cr3tvalue registry.example.com\n",
        ],
        good=[
            "ssh -i /run/secrets/deploy_key deploy@host uptime\n",
            "mysql --defaults-extra-file=/run/secrets/my.cnf mydb\n",
            'curl --fail -sS --max-time 30 --header @"$hdr_file" https://api.example.com/status\n',
            "mysql -u app -p mydb\n",
            "curl -u admin https://api.example.com/status\ncurl -u '<user>:<password>' https://api.example.com/\n",
            "sshpass -e ssh deploy@host uptime\n",
        ],
        mask_excerpt=True,
    ),
    _rule(
        "sh-secret-in-argv-var", "S11", "check", secret_argv_var,
        "Secret variable expanded into a command's arguments: every local user can read it in ps",
        "hand it over by stdin or a 0600 file: --password-stdin, mysql --defaults-extra-file, curl --header @file or --netrc-file",
        bad=[
            'mysql -u app -p"$DB_PASSWORD" mydb\n',
            'curl -fsS -m 10 -u "admin:$API_PASSWORD" https://api.example.com/data\n',
            'mysqldump --password="$MYSQL_PASS" mydb > dump.sql\n',
            'curl -fsS -m 10 \\\n  -H "Authorization: Bearer $API_TOKEN" \\\n  "$url"\n',
            'docker login -u "$USER" -p "$REGISTRY_TOKEN" registry.example.com\n',
        ],
        good=[
            "mysql --defaults-extra-file=/run/secrets/my.cnf mydb\n",
            'printf \'Authorization: Bearer %s\\n\' "$token" > "$hdr"\ncurl --fail -sS --max-time 30 --header @"$hdr" "$url"\n',
            'curl --fail -sS --max-time 30 --netrc-file "$netrc" "$url"\n',
            'printf %s "$REGISTRY_TOKEN" | docker login -u "$USER" --password-stdin registry.example.com\n',
            'curl -fsS -m 10 -H "X-Request-Id: $request_id" "$url"\n',
            'mysql -u app -P "$DB_PORT" mydb\n',
        ],
    ),
    _rule(
        "sh-log-secret", "S11", "check", log_secret,
        "A password, token or key is written to the log",
        "print that it is set, not what it is: echo \"token: ${API_TOKEN:+set}\"",
        bad=[
            'echo "Using API_KEY=$API_KEY"\n',
            'printf "password is %s\\n" "$DB_PASSWORD"\n',
            'echo "$AUTH_TOKEN"\n',
            'log_info "login with ${client_secret}"\n',
            'echo "auth token: $authToken" >&2\n',
        ],
        good=[
            'printf \'Authorization: Bearer %s\\n\' "$API_TOKEN" > "$hdr_file"\n',
            'printf \'%s\' "$DB_PASSWORD" | docker login --username app --password-stdin\n',
            'echo "Loaded secret from $SECRET_FILE"\n',
            'echo "checking files in $1 ($PWD)"\n',
            'echo "token: ${API_TOKEN:+set}, length ${#API_TOKEN}"\n',
            'echo "::add-mask::$API_TOKEN"\n',
            'echo "results: $pass passed, $fail failed"\n',
            'get_token() {\n  token=$(cat "$f")\n  echo "$token"\n}\n',
        ],
    ),
    _rule(
        "sh-set-x-with-secrets", "S11", "check", set_x_secrets,
        "set -x is on while the script uses a secret: the trace prints the value to stderr and the CI log",
        "remove set -x, or switch it off before the secret is read: { set +x; } 2>/dev/null",
        bad=[
            "set -euxo pipefail\nexport API_TOKEN\ncurl --fail --max-time 30 -d \"key=$API_TOKEN\" \"$url\"\n",
            "set -o xtrace\npass=$DB_PASSWORD\n",
            '#!/bin/sh\nset -x\nlogin "$user" "$password"\n',
        ],
        good=[
            "set -euo pipefail\ntoken=$(< \"$TOKEN_FILE\")\n",
            "set -euxo pipefail\necho \"building $APP_NAME in $PWD\"\n",
            "set -x\nmake\nset +x\nlogin \"$password\"\n",
            'if [ -n "$DEBUG" ]; then\n  set -x\nfi\nlogin "$password"\n',
        ],
    ),
    # --------------------------------------------------------------- S16 ---
    _rule(
        "sh-bash-no-strict-mode", "S16", "check", bash_no_strict_mode,
        "Bash script without set -e: it goes on after a failed command and can end with status 0",
        "put set -euo pipefail below the shebang and add || die \"message\" to the commands that matter",
        bad=[
            "#!/usr/bin/env bash\n\nAPP=demo\nDIR=/srv/app\nmkdir -p \"$DIR\"\ncp build/app \"$DIR/\"\nchmod 755 \"$DIR/app\"\necho done\n",
            "#!/bin/bash\nSRC=\"$1\"\nDST=\"$2\"\ntar czf archive.tgz \"$SRC\"\nmv archive.tgz \"$DST\"\nrm -rf tmp\nprintf 'ok\\n'\nexit 0\n",
        ],
        good=[
            "#!/usr/bin/env bash\nset -euo pipefail\nAPP=demo\nDIR=/srv/app\nmkdir -p \"$DIR\"\ncp build/app \"$DIR/\"\nchmod 755 \"$DIR/app\"\necho done\n",
            "#!/bin/bash -e\nAPP=demo\nDIR=/srv/app\nmkdir -p \"$DIR\"\ncp build/app \"$DIR/\"\nchmod 755 \"$DIR/app\"\necho done\n",
            "#!/bin/bash\n# every test runs, failures are counted\nset -uo pipefail\nfailed=0\ntest_a || failed=1\ntest_b || failed=1\ntest_c || failed=1\nmake report\nexit \"$failed\"\n",
            "#!/usr/bin/env bash\nset_color() {\n  tput setaf 1\n}\nreset() {\n  tput sgr0\n}\nhelp() {\n  cat usage.txt\n}\n",
            "#!/usr/bin/env bash\necho short\n",
        ],
    ),
    _rule(
        "sh-unchecked-cd", "S16", "check", unchecked_cd,
        "cd is not checked and set -e is off: when it fails, the next commands run in the wrong directory",
        "cd -- \"$dir\" || exit 1, or keep it local: (cd -- \"$dir\" && make)",
        bad=[
            '#!/bin/sh\ncd "$BUILD_DIR"\nrm -rf ./out\n',
            '#!/bin/bash\ncd /srv/app\n./deploy.sh\n',
            'cd "$repo"; git pull\n',
            '(\n  cd "$pkg"\n  make install\n)\n',
        ],
        good=[
            '#!/bin/sh\ncd -- "$BUILD_DIR" || exit 1\nrm -rf ./out\n',
            '#!/usr/bin/env bash\nset -euo pipefail\ncd -- "$BUILD_DIR"\nmake\n',
            '#!/bin/sh\n(cd -- "$BUILD_DIR" && make all)\n(cd "$BUILD_DIR" \\\n  && make test)\n',
            '#!/bin/sh\nif cd -- "$dir"; then ls; fi\n',
            '#!/bin/sh\ncd -\ncd ..\nls\n',
            'cd "$dir"\nif [ $? -ne 0 ]; then exit 1; fi\n',
            'proj() {\n  cd "$HOME/projects/$1"\n}\nls\n',
        ],
    ),
    _rule(
        "sh-curl-no-fail", "S16", "check", curl_no_fail,
        "curl without --fail: the body of a 404 or 500 is saved or parsed as if it were the answer",
        "curl --fail --silent --show-error ... (--fail-with-body keeps the error text; needs curl 7.76)",
        bad=[
            'curl -sS --max-time 30 -o release.tgz "$url"\n',
            'data=$(curl -s --max-time 30 "$api_url")\n',
            'curl -s --max-time 30 "$api_url" | jq -r .version\n',
            'curl -sSL -m 60 "$url" > pkg.tgz\n',
            'curl -L -m 60 "$url" | tar xz -C "$dir"\n',
        ],
        good=[
            'curl --fail -sS --max-time 30 -o release.tgz "$url"\n',
            'data=$(curl -fsS --max-time 30 "$api_url")\n',
            'code=$(curl -s -o /dev/null -w "%{http_code}" --max-time 10 "$url")\n',
            'curl -s -m 5 "$url/health" | grep -q ok\n',
            'curl -sS -m 5 -X POST "$url/ping"\n',
            'fetch() { curl "$@" > "$out"; }\n',
        ],
    ),
    _rule(
        "sh-for-command-sub", "S5", "check", for_over_files,
        "for loop over the output of ls, find or git ls-files: names with spaces or * are split",
        "for f in ./*.log, or: find ... -print0 | while IFS= read -r -d '' f; do ...; done",
        bad=[
            'for f in $(ls "$dir"); do echo "$f"; done\n',
            'for f in $(find "$dir" -name "*.bak"); do rm -- "$f"; done\n',
            'for f in `ls -1 *.csv`\ndo\n  import "$f"\ndone\n',
            'for file in $(git diff --cached --name-only); do lint "$file"; done\n',
        ],
        good=[
            'for f in "$dir"/*.bak; do [ -e "$f" ] || continue; rm -- "$f"; done\n',
            'while IFS= read -r -d "" f; do rm -- "$f"; done < <(find "$dir" -name "*.bak" -print0)\n',
            'for i in $(seq 1 5); do echo "$i"; done\n',
            "for svc in $(docker ps --format '{{.Names}}'); do docker logs \"$svc\"; done\n",
        ],
    ),
    _rule(
        "sh-unquoted-at-star", "S1", "check", unquoted_args,
        "Unquoted $@ or $*: arguments with spaces are split and * is expanded to file names",
        "\"$@\" passes every argument unchanged",
        bad=[
            "run_tool $@\n",
            "exec python3 script.py $*\n",
            'main() { build ${@:2}; }\n',
            "for f in $@; do\n  lint \"$f\"\ndone\n",
        ],
        good=[
            'run_tool "$@"\n',
            'msg=$*\nprintf "%s\\n" "$msg"\n',
            'case $* in *--help*) usage ;; esac\n',
            'echo $*\n',
            '[[ $* == *--fix* ]] && fix=1\n',
        ],
    ),
    _rule(
        "sh-read-no-r", "S16", "check", read_no_r,
        "read without -r drops backslashes: paths, passwords and data lines are changed",
        "while IFS= read -r line; do ...; done",
        bad=[
            'while read line; do printf "%s\\n" "$line"; done < "$file"\n',
            'read -s -p "Password: " password\n',
            'find . -type f | while read f; do\n  stat "$f"\ndone\n',
            'read a b <<< "$pair"\n',
        ],
        good=[
            'while IFS= read -r line; do printf "%s\\n" "$line"; done < "$file"\n',
            'read -n 1 -s -r -p "Press any key"\n',
            'read -p "Continue? [y/N] " yn\n',
            'IFS=: read -ra parts <<< "$PATH"\n',
        ],
    ),
    _rule(
        "sh-unquoted-single-bracket", "S16", "check", unquoted_test,
        "Unquoted variable in [ ... ]: when it is empty or has spaces the test fails or is always true",
        "[ \"$var\" = x ] and [ -n \"$var\" ]; in Bash also [[ $var == x ]]",
        bad=[
            '[ $status = ok ] && echo done\n',
            'if [ -n $target ]; then rm -f -- "$target"; fi\n',
            'if [ ! -d $1 ]; then mkdir "$1"; fi\n',
            'if [ $APP_ENV == "production" ]; then migrate; fi\n',
        ],
        good=[
            '[ "$status" = "ok" ] && echo done\n',
            'if [[ $status == "ok" ]]; then echo done; fi\n',
            '[ $? -eq 0 ] && echo ok\n',
            '[ $# -gt 0 ] || exit 2\n',
            'rc=0\nrun || rc=$?\n[ $rc = 0 ] && echo ok\n',
            'fresh=true\n[ $fresh = true ] && build\n',
        ],
    ),
    # --------------------------------------------- P4 / P6 / P9 / P11 ---
    _rule(
        "sh-fork-in-loop", "P4", "check", fork_in_loop,
        "Each round of a data loop starts a process for work the shell does itself",
        "${p##*/} for basename, ${p%/*} for dirname, $((n + 1)) for expr, IFS=, read -r a b for cut, ${s//a/b} for tr",
        bad=[
            'while IFS= read -r f; do\n  name=$(basename "$f")\n  echo "$name"\ndone < list.txt\n',
            'while IFS= read -r line; do\n  ip=$(echo "$line" | cut -d" " -f1)\n  echo "$ip"\ndone < access.log\n',
            'i=0\nwhile [ "$i" -lt 100 ]; do\n  i=$(expr $i + 1)\ndone\n',
            'for f in $(git ls-files); do\n  d=`dirname "$f"`\n  echo "$d"\ndone\n',
        ],
        good=[
            'for f in ./*.log; do\n  name=${f##*/}\n  printf "%s\\n" "$name"\ndone\n',
            'awk \'{ print $1 }\' access.log\n',
            'name=$(basename "$single_file")\n',
            'while getopts "vn" opt; do\n  case $opt in\n    v) level=$(expr $level + 1) ;;\n  esac\ndone\n',
            'for m in addons/*/; do\n  ln -s "$PWD/$m" "/srv/$(basename "$m")"\ndone\n',
        ],
    ),
    _rule(
        "sh-while-read-subprocess", "P6", "check", while_read_subprocess,
        "while read loop starts grep / sed / awk / jq / curl once per input line",
        "one awk or jq pass over the file; grep -F -f patterns file; for URLs: xargs -n 1 -P 8 curl -fsS -m 10",
        bad=[
            'while IFS= read -r line; do\n  grep -q "ERROR" <<< "$line" && printf "%s\\n" "$line"\ndone < app.log\n',
            'while IFS= read -r url; do\n  curl --fail -sS --max-time 10 "$url"\ndone < urls.txt\n',
            'cat users.csv | while IFS= read -r row; do\n  id=$(echo "$row" | awk -F, \'{print $1}\')\n  echo "$id"\ndone\n',
            'while read -r k; do v=$(jq -r ".$k" conf.json); echo "$v"; done < keys\n',
        ],
        good=[
            'grep -F "ERROR" app.log\n',
            'xargs -r -n 1 -P 4 curl --fail -sS --max-time 10 < urls.txt\n',
            'while IFS= read -r f; do\n  use "$f"\ndone < <(grep -rl TODO src | sed "s/^/x/")\n',
            'while IFS=, read -r id name; do\n  printf "%s\\n" "$id"\ndone < users.csv\n',
        ],
    ),
    _rule(
        "sh-unbounded-bg-loop", "P9", "check", unbounded_bg_loop,
        "One background job per item and no limit: a long list exhausts CPU, memory or file descriptors",
        "printf '%s\\0' \"${items[@]}\" | xargs -0 -n 1 -P 8 cmd, or wait -n while jobs -rp shows 8 or more",
        bad=[
            'for f in "$dir"/*.png; do\n  convert_one "$f" &\ndone\nwait\n',
            'while IFS= read -r host; do\n  sync_host "$host" &\ndone < hosts.txt\n',
            'for u in "${urls[@]}"; do\n  (\n    fetch "$u"\n  ) &\ndone\nwait\n',
        ],
        good=[
            'find "$dir" -name "*.png" -print0 | xargs -0 -r -n 1 -P 4 ./convert_one.sh\n',
            'for f in "$dir"/*.png; do\n  while (( $(jobs -rp | wc -l) >= 4 )); do wait -n; done\n  convert_one "$f" &\ndone\nwait\n',
            'for f in "$dir"/*.png; do\n  convert_one "$f" 2>&1\ndone\n',
            'for svc in api worker web; do\n  start "$svc" &\ndone\nwait\n',
            'for f in "$dir"/*.png; do\n  convert_one "$f"\ndone &\n',
            'case $x in\n  *[\\&\\|]*) for a in "$@"; do echo "$a"; done ;;\nesac\n',
        ],
    ),
    _rule(
        "sh-curl-no-timeout", "P11", "check", curl_no_timeout,
        "curl without a time limit: it waits forever when the server accepts and then stalls",
        "--connect-timeout 10 --max-time 60; for a large download --speed-limit 1000 --speed-time 30 instead of --max-time",
        bad=[
            'curl --fail -sS https://api.example.com/health\n',
            'curl -fsSL \\\n  -o "$tmp" \\\n  https://example.com/pkg.tgz\n',
            'body=$(curl -fsS "$url")\n',
        ],
        good=[
            'curl --fail -sS --connect-timeout 10 --max-time 60 https://api.example.com/health\n',
            'curl -fsSLm 30 https://api.example.com/health\n',
            'curl --version\ncommand -v curl >/dev/null\n',
            'timeout 30 curl -fsS "$url"\n',
            'curl -fsSL --speed-limit 1000 --speed-time 30 -o "$iso" "$url"\n',
            'curl "${curl_opts[@]}" "$url"\n',
        ],
    ),
    _rule(
        "sh-unbounded-sleep-loop", "P11", "check", unbounded_poll,
        "Loop sleeps until something is ready and has no last attempt: it hangs forever when that never happens",
        "deadline=$((SECONDS + 60)) before the loop and inside: (( SECONDS < deadline )) || { echo timeout >&2; exit 1; }",
        bad=[
            'while ! curl --fail -sS --max-time 5 "$url"; do\n  sleep 2\ndone\n',
            'until pg_isready -q; do\n  sleep 1\ndone\n',
            'while true; do\n  state=$(get_state "$id")\n  [ "$state" = ready ] && break\n  sleep 10\ndone\n',
            'until nc -z db 5432; do echo "waiting"; sleep 1; done\n',
        ],
        good=[
            'attempts=0\nwhile ! curl --fail -sS --max-time 5 "$url"; do\n  attempts=$((attempts + 1))\n  [ "$attempts" -lt 30 ] || exit 1\n  sleep 2\ndone\n',
            'deadline=$((SECONDS + 60))\nuntil pg_isready -q; do\n  (( SECONDS < deadline )) || exit 1\n  sleep 1\ndone\n',
            'while true; do\n  collect_metrics\n  sleep 60\ndone\n',
            'for i in $(seq 1 30); do pg_isready -q && break; sleep 1; done\n',
        ],
    ),
]
