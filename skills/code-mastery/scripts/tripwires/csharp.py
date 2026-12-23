#!/usr/bin/env python3
"""C#, Razor, and appsettings.json tripwires for self_check.py.

Language keys: csharp (.cs), razor (.cshtml, .razor), json (appsettings*.json).
Contract: README.md.
Test alone:  python3 ../self_check.py --self-test --pack csharp
Exit codes (through the engine): 0 = clean, 1 = FIX findings, 2 = usage / I/O error.

Most rules need more than one line of context (which method, which loop, what was
assigned to this variable), so the check functions share one index per file: _Src.
"""
from __future__ import annotations

import bisect
import os
import re

REF = "references/lang/csharp.md"

# --- the structural index --------------------------------------------------

_STR_OPEN = re.compile(r'(?:\$+@?|@\$?)?("{3,}|")')
_STR_STEP = re.compile(r'["{]')
_HOLE_STEP = re.compile(r'[{}"]')
_BRACKET = re.compile(r"[()\[\]{}]")
_CLOSES = {")": "(", "]": "[", "}": "{"}
_STMT_TOKEN = re.compile(r"[;,()\[\]{}]")
_TYPE_HEAD = re.compile(r"\b(?:class|struct|record|interface|enum|namespace)\s+\w")
_CONTROL_HEAD = re.compile(r"^\s*(?:if|else|for|foreach|while|do|try|catch|finally|using|lock|switch|checked|unchecked|fixed|await)\b")
_ATTRIBUTE = re.compile(r"\[[^\[\]\n]{0,200}\]")
_FN_NAME = re.compile(r"(?<!\w)([A-Za-z_]\w*)\s{0,5}(?:<[\w ,]{1,60}>)?\s{0,5}\(")
_FIELD_DECL = re.compile(
    r"^\s*(?:\[[^\[\]\n]{0,200}\]\s*)?(?:(?:public|private|protected|internal|static|readonly|required|new|volatile)\s+){1,5}"
    r"[\w.<>?,\[\] ]{1,120}?\s\w+\s*(?:\{[^{}]{0,60}\}\s*)?=(?![>=])"
)
_MEMBER_ARROW = re.compile(r"\s{0,99}(?:public|private|protected|internal|static)\b[^=;]{0,300}\)[^=;()]{0,100}=>")
_DEFINITION = re.compile(r"(?:[\w\]?]|(?<!=)>)\s+$")
_NOT_DEFINITION = re.compile(r"\b(?:return|await|throw|else|in|is|and|or|not|case|new|yield)\s+$")


class _Src(object):
    """Strings, brackets, statements and methods of one C# file. `flat` is the
    nostr view with the holes of interpolated strings blanked as well, so that
    their braces do not look like blocks."""

    def __init__(self, ctx):
        self.ctx = ctx
        self.n = ctx.nostr
        self.c = ctx.code
        self.strs = {}          # start of the prefix -> (end, content start, content end, holes)
        self.flat = self._read_strings()
        self._read_brackets()

    # strings
    def _read_strings(self):
        n = self.n
        out = []
        done = 0
        pos = 0
        failed = 0
        while failed < 50:
            m = _STR_OPEN.search(n, pos)
            if m is None:
                break
            end = self._string(m, 0)
            if end is None:
                pos = m.end()
                failed += 1
                continue
            _e, cs, ce, holes = self.strs[m.start()]
            if holes:
                out.append(n[done:cs])
                out.append(re.sub(r"[^\n]", " ", n[cs:ce]))
                done = ce
            pos = end
        out.append(n[done:])
        return "".join(out)

    def _string(self, m, depth):
        n = self.n
        close = m.group(1)
        cs = i = m.end()
        holes = []
        if "$" not in m.group(0)[:m.start(1) - m.start()]:
            e = n.find(close, cs)
        else:
            e = -1
            while True:
                s = _STR_STEP.search(n, i)
                if s is None:
                    break
                p = s.start()
                if s.group() == "{":
                    he = self._hole(p, depth)
                    if he is None:
                        break
                    holes.append((p, he))
                    i = he + 1
                elif n.startswith(close, p):
                    e = p
                    break
                else:
                    i = p + 1
        if e < 0:
            return None
        self.strs[m.start()] = (e + len(close), cs, e, holes)
        return e + len(close)

    def _hole(self, p, depth):
        if depth > 8:
            return None
        n = self.n
        level = 1
        i = p + 1
        while True:
            s = _HOLE_STEP.search(n, i)
            if s is None or s.start() - p > 2000:
                return None
            q = s.start()
            if s.group() == "{":
                level += 1
            elif s.group() == "}":
                level -= 1
                if level == 0:
                    return q
            else:
                b = q
                while b > p + 1 and q - b < 4 and n[b - 1] in "$@":
                    b -= 1
                m = _STR_OPEN.match(n, b)
                end = self._string(m, depth + 1) if m else None
                if end is None:
                    return None
                i = end
                continue
            i = q + 1

    # brackets
    def _read_brackets(self):
        self.pair = {}
        self.opener = {}
        self.opens = []
        self.parent = {}
        stack = []
        live = {"(": 0, "[": 0, "{": 0}
        for m in _BRACKET.finditer(self.flat):
            ch = m.group()
            p = m.start()
            if ch in "([{":
                self.parent[p] = stack[-1] if stack else None
                self.opens.append(p)
                stack.append(p)
                live[ch] += 1
                continue
            want = _CLOSES[ch]
            if not live[want]:
                continue
            while stack:
                o = stack.pop()
                live[self.flat[o]] -= 1
                if self.flat[o] == want:
                    self.pair[o] = p
                    self.opener[p] = o
                    break

    def around(self, off):
        """Openers of the brackets that enclose off, inner to outer."""
        i = bisect.bisect_left(self.opens, off) - 1
        o = self.opens[i] if i >= 0 else None
        steps = 0
        while o is not None and steps < 80:
            if self.pair.get(o, len(self.flat)) >= off:
                yield o
            o = self.parent[o]
            steps += 1

    # statements
    def stmt_start(self, off):
        """Offset just after the ";", "{" or "}" before off."""
        lo = max(0, off - 2500)
        f = self.flat
        return max(lo, f.rfind(";", lo, off) + 1, f.rfind("{", lo, off) + 1, f.rfind("}", lo, off) + 1)

    def expr_end(self, off, stop_at_comma=True):
        """End of the expression that starts at off: ";", "," or an unmatched closer."""
        i = off
        limit = min(len(self.flat), off + 8000)
        while True:
            m = _STMT_TOKEN.search(self.flat, i, limit)
            if m is None:
                return limit
            ch = m.group()
            p = m.start()
            if ch in "([{":
                close = self.pair.get(p)
                if close is None:
                    return limit
                i = close + 1
            elif ch == "," and not stop_at_comma:
                i = p + 1
            else:
                return p

    def head(self, op):
        """The text between the previous statement and the block that opens at op."""
        return self.flat[self.stmt_start(op):op]

    def method(self, off):
        """(start, end, header) of the function that contains off. The header holds
        attributes, name and parameters; for a lambda also the call it sits in."""
        best = None
        for o in self.around(off):
            if self.flat[o] != "{":
                continue
            h = self.head(o)
            if _TYPE_HEAD.search(h):
                if best is None:       # an expression-bodied member
                    s = self.stmt_start(off)
                    return s, self.expr_end(off, False), self.flat[s:off]
                return best
            best = (o, self.pair.get(o, len(self.flat)), h if best is None or not _CONTROL_HEAD.match(h) else best[2])
        if best is None:
            s = self.stmt_start(off)
            if _MEMBER_ARROW.match(self.flat[s:off]):
                return s, self.expr_end(off, False), self.flat[s:off]
        return best or (0, len(self.flat), "")

    def fn_header(self, off):
        """Headers of every function around off, and the statement before off."""
        out = [self.flat[self.stmt_start(off):off]]
        for o in self.around(off):
            if self.flat[o] == "{":
                h = self.head(o)
                if _TYPE_HEAD.search(h):
                    break
                out.append(h)
        return " ; ".join(out)

    def fn_name(self, off):
        h = _ATTRIBUTE.sub(" ", self.method(off)[2])
        m = _FN_NAME.search(h)
        return m.group(1) if m else ""

    def is_field(self, off):
        """off lies in the initializer of a field or property, not in a method."""
        for o in self.around(off):
            if self.flat[o] == "{" and not _TYPE_HEAD.search(self.head(o)):
                h = self.head(o)
                return bool(_FIELD_DECL.match(h))
        text = self.flat[self.stmt_start(off):off]      # "static X P { get; } = new X()": the text starts at "="
        return bool(_FIELD_DECL.match(text)) or text.strip() == "="

    # calls and arguments
    def calls(self, rx):
        """(callee start, offset of "(", offset of ")") of the calls whose callee ends in rx."""
        for m in rx.finditer(self.flat):
            op = m.end() - 1
            close = self.pair.get(op)
            if close is None or close - op > 6000:
                continue
            before = self.flat[max(0, m.start() - 60):m.start()]
            if self.flat[m.start()] != "." and _DEFINITION.search(before) and not _NOT_DEFINITION.search(before):
                continue
            yield m.start(), op, close

    def args(self, op):
        """[(start, end)] of the arguments of the call that opens at op."""
        close = self.pair.get(op)
        out = []
        a = op + 1
        while close is not None and a <= close:
            e = min(self.expr_end(a), close)
            if e > a and self.flat[a:e].strip():
                out.append((a, e))
            if e >= close or self.flat[e] != ",":
                break
            a = e + 1
        return out

    def assignments(self, name, off):
        """[(offset, start, end)] of the values given to a local before off, in the same method."""
        start, _end, _h = self.method(off)
        lo = max(start, off - 4000)
        rx = re.compile(r"(?<![\w.])%s\s*\+?=(?![=>])\s*" % re.escape(name))
        out = []
        for m in rx.finditer(self.flat, lo, off):
            out.append((m.start(), m.end(), self.expr_end(m.end())))
        return out[-12:]

    def line(self, off):
        return self.ctx.line_of(off)

    # expressions made of string pieces
    def trim(self, a, b):
        f = self.n
        while True:
            while a < b and f[a].isspace():
                a += 1
            while b > a and f[b - 1].isspace():
                b -= 1
            if a < b and self.flat[a] == "(" and self.pair.get(a) == b - 1:
                a += 1
                b -= 1
                continue
            return a, b

    def split(self, a, b):
        """Operands of a top-level "+", or the parts of a top-level "c ? x : y"."""
        plus = []
        compared = False
        i = a
        while i < b:
            m = _EXPR_TOKEN.search(self.flat, i, b)
            if m is None:
                break
            ch = m.group()
            if ch in ("(", "[", "{"):
                close = self.pair.get(m.start())
                if close is None:
                    break
                i = close + 1
                continue
            if ch == "?":
                colon = self._colon(m.end(), b)
                if colon is not None:
                    return "?", [(m.end(), colon), (colon + 1, b)]
            elif ch == "+":
                plus.append(m.start())
            elif ch in ("==", "!="):            # a bool, unless it is the condition of "? :"
                compared = True
            else:                               # "??", "=>", "switch": an opaque expression
                return "", [(a, b)]
            i = m.end()
        if compared:
            return "", [(a, b)]
        spans = []
        for p in plus:
            spans.append((a, p))
            a = p + 1
        spans.append((a, b))
        return ("+" if plus else ""), spans

    def _colon(self, i, b):
        while i < b:
            m = _COLON_TOKEN.search(self.flat, i, b)
            if m is None:
                return None
            if m.group() == ":":
                return m.start()
            close = self.pair.get(m.start())
            if close is None:
                return None
            i = close + 1
        return None

    def parts(self, a, b, depth=0):
        """[(is_literal, text, start, end)] of a string expression, in order."""
        a, b = self.trim(a, b)
        if a >= b:
            return []
        if depth > 6:
            return [(False, self.c[a:b], a, b)]
        kind, spans = self.split(a, b)
        if kind and len(spans) <= 200:
            out = []
            has_text = False
            for s, e in spans:
                got = self.parts(s, e, depth + 1)
                has_text = has_text or any(p[0] for p in got)
                out.extend(got)
            return out if has_text else [(False, self.c[a:b], a, b)]
        s = self.strs.get(a)
        if s is not None and s[0] <= b and (s[0] == b or self.flat[s[0]:b].lstrip()[:1] == "."):
            out = []
            pos = s[1]
            for hs, he in s[3]:
                out.append((True, self.c[pos:hs], pos, hs))
                out.extend(self._hole_parts(hs + 1, he, depth))
                pos = he + 1
            out.append((True, self.c[pos:s[2]], pos, s[2]))
            return out
        m = _STRING_FN.match(self.flat, a, b)
        if m is not None and self.pair.get(m.end() - 1) == b - 1:
            args = self.args(m.end() - 1)
            if m.group(1) == "Concat":
                out = []
                for s, e in args:
                    out.extend(self.parts(s, e, depth + 1))
                return out
            return self._format(args, depth) or [(False, self.c[a:b], a, b)]
        return [(False, self.c[a:b], a, b)]

    def _hole_parts(self, a, b, depth):
        while a < b and self.n[a] == "{":       # $$"""{{x}}"""
            a += 1
            b -= 1
        i = a
        level = 0
        while i < b:                            # cut the format: {x:N2}
            ch = self.n[i]
            if ch in "([{":
                level += 1
            elif ch in ")]}":
                level -= 1
            elif ch == ":" and level <= 0:
                b = i
                break
            i += 1
        text = self.c[a:b].strip()
        s = self.strs.get(a)
        if s is not None and s[0] == b and not s[3]:
            return [(True, self.c[s[1]:s[2]], a, b)]
        return [(False, text, a, b)]

    def _format(self, args, depth):
        for k, (s, e) in enumerate(args[:2]):
            s, e = self.trim(s, e)
            fmt = self.parts(s, e, depth + 1)
            if not fmt or not all(p[0] for p in fmt):
                continue
            out = []
            text = "".join(p[1] for p in fmt)
            pos = 0
            for m in _FORMAT_SLOT.finditer(text):
                out.append((True, text[pos:m.start()], s, e))
                i = int(m.group(1)) + k + 1
                if i < len(args):
                    x, y = self.trim(*args[i])
                    out.append((False, self.c[x:y], x, y))
                pos = m.end()
            out.append((True, text[pos:], s, e))
            return out
        return None

    def only_literals(self, a, b, depth=0):
        """The value can only be one of the string literals written in the code."""
        a, b = self.trim(a, b)
        if a >= b or depth > 3:
            return False
        parts = self.parts(a, b)
        if all(p[0] for p in parts):
            return True
        text = self.flat[a:b]
        if _SWITCH_EXPR.match(text):
            return len(_ARM.findall(text)) == len(_ARM_LITERAL.findall(text)) > 0
        holes = [p for p in parts if not p[0]]
        for _l, expr, s, e in holes:
            if _is_constant(self, expr):
                continue
            if not _IDENT.match(expr):
                return False
            got = self.assignments(expr, a)
            if not got or not all(self.only_literals(x, y, depth + 1) for _o, x, y in got):
                return False
        return True


_EXPR_TOKEN = re.compile(r"[(\[{]|\?\?|\?(?![.\[])|=>|[=!]=|\bswitch\b|(?<!\+)\+(?![+=])")
_COLON_TOKEN = re.compile(r"[(\[{]|(?<!:):(?!:)")
_STRING_FN = re.compile(r"(?:string|String)\.(Format|Concat)\s*\(")
_FORMAT_SLOT = re.compile(r"(?<!\{)\{(\d{1,2})(?:[:,][^{}\n]{0,30})?\}")
_SWITCH_EXPR = re.compile(r"[\w.()?!\s]{1,120}\bswitch\s*\{")
_ARM = re.compile(r"=>")
_ARM_LITERAL = re.compile(r'=>\s*(?:@?"|throw\b|nameof\b|null\b)')
_IDENT = re.compile(r"^[A-Za-z_]\w*$")
_PATH = re.compile(r"^\(?[A-Za-z_][\w.?!]*(?:\.ToString\(\))?$")


def _src(ctx):
    """The index of this file, built once and kept on its ctx."""
    src = getattr(ctx, "cs_index", None)
    if src is None:
        src = ctx.cs_index = _Src(ctx)
    return src


def _consts(src):
    got = getattr(src, "consts", None)
    if got is None:
        got = src.consts = set(m.group(1) for m in _CONST_DECL.finditer(src.flat))
    return got


_CONST_DECL = re.compile(r"\b(?:const\s+[\w.]{1,40}|static\s+readonly\s+(?:string|String|int|long))\s+(\w+)\s*=")


def _is_constant(src, expr):
    """A hole that carries no outside data: a constant, nameof, a number, an enum cast."""
    e = expr.strip()
    return bool(_CONST_EXPR.match(e)) or e.split(".")[-1] in _consts(src)


_CONST_EXPR = re.compile(
    r'^(?:nameof\s*\(.{0,200}\)|-?\d[\d_.]*[mMlLdDfF]?|\((?:int|long|short|byte)\)\s*[\w.()]{1,80}|[A-Z][A-Z0-9_]{2,60}'
    r'|(?:true|false|null)|Environment\.NewLine|[sS]tring\.Empty|"[^"{}\n]{0,200}")$'
)

# words of an identifier: "userApiKey" -> ["user", "api", "key"]
_CAMEL = re.compile(r"[A-Z]+(?=[A-Z][a-z]|\d|\b)|[A-Z]?[a-z]+|\d+")


def _words(name):
    last = re.split(r"[.?!]+", name.strip("_?! "))[-1]
    return [w.lower() for seg in last.split("_") if seg for w in _CAMEL.findall(seg)]


_SECRET_LAST = frozenset("""otp passcode nonce salt secret token password passwd pwd csrf apikey passphrase jwt""".split())
_SECRET_PAIRS = frozenset(tuple(p.split("-")) for p in """
api-key session-id session-key secret-key signing-key private-key encryption-key access-key license-key
verification-code verify-code confirm-code confirmation-code reset-code auth-code sms-code invite-code
activation-code login-code security-code recovery-code backup-code access-code pin-code otp-code
reset-link invite-link reset-url user-pin card-pin login-pin new-pin one-time""".split())
_NEUTRAL_TAIL = frozenset("""value string str text char chars byte bytes buffer builder sb result hex data raw plain
array arr stringchars""".split())
_NOT_SECRET = frozenset("""cancellation concurrency correlation continuation page next change syntax idempotency lock
lease placeholder fake mock dummy sample public stopping paging pagination end start json lexer request""".split())


def _is_secret(name, extra=()):
    """The last words of a name say that it holds a secret (not its length, count or expiry)."""
    words = _words(name)
    while len(words) > 1 and words[-1] in _NEUTRAL_TAIL:
        words.pop()
    if not words or any(w in _NOT_SECRET for w in words) or words[0] in ("is", "has", "should", "requires", "use", "no"):
        return False
    return (words[-1] in _SECRET_LAST or words[-1] in extra or tuple(words[-2:]) in _SECRET_PAIRS
            or words == ["pin"])


# --- code that runs only in development ------------------------------------

_DEV_TEST = re.compile(r"\bif\s*\(")
_DEV_WORD = re.compile(r"\bIsDevelopment\s*\(|\bIsEnvironment\s*\(|\bEnvironmentName\b|\bisDev(?:elopment)?\b", re.I)
_DEV_NEGATED = re.compile(r"!\s*(?:\w+\.){0,4}(?:IsDevelopment|IsEnvironment|isDev)|!=", re.I)
_PP_DEBUG = re.compile(r"^[ \t]*#(if[ \t]+DEBUG\b|else|elif|endif)", re.M)
_ELSE = re.compile(r"\s{0,200}else\b\s*")


def _dev_spans(src):
    """Offset ranges under if (env.IsDevelopment()) or #if DEBUG."""
    got = getattr(src, "dev", None)
    if got is not None:
        return got
    got = src.dev = []
    since = None
    for m in _PP_DEBUG.finditer(src.n):
        if m.group(1).startswith("if"):
            since = m.start()
        elif since is not None:
            got.append((since, m.start()))
            since = None
    if _DEV_WORD.search(src.c) is None:
        return got
    for m in _DEV_WORD.finditer(src.c):
        # ternaries, "x = env.IsDevelopment() ? a : b" and one-line guards
        got.append((m.start(), src.expr_end(m.start())))
    for m in _DEV_TEST.finditer(src.flat):
        close = src.pair.get(m.end() - 1)
        if close is None or close - m.end() > 400:
            continue
        cond = src.c[m.end():close]
        if not _DEV_WORD.search(cond):
            continue
        a, b = src.body(close + 1)
        if _DEV_NEGATED.search(cond):
            e = _ELSE.match(src.flat, b + 1)
            if e is None:
                continue
            a, b = src.body(e.end())
        got.append((a, b))
    return got


def _body(self, off):
    """(start, end) of the block or single statement that starts at off."""
    while off < len(self.flat) and self.flat[off].isspace():
        off += 1
    if off < len(self.flat) and self.flat[off] == "{":
        return off, self.pair.get(off, len(self.flat))
    return off, self.expr_end(off, False)


_Src.body = _body


def _in_dev(src, off):
    return any(a <= off <= b for a, b in _dev_spans(src))


def _near(ctx, line, rx, up, down=0):
    """rx matches a code line from `up` lines above to `down` lines below."""
    lines = ctx.code_lines
    return any(rx.search(s) for s in lines[max(0, line - 1 - up):line + down])


def _pattern_check(rx, message=None, unless=None, dev_ok=True, view="nostr"):
    """A line-independent regex over the whole file that stays quiet in development-only code."""
    def check(ctx):
        text = getattr(ctx, view)
        if rx.search(text) is None:
            return
        src = _src(ctx)
        for m in rx.finditer(text):
            if dev_ok and _in_dev(src, m.start()):
                continue
            if unless is not None and unless(ctx, src, m):
                continue
            yield ctx.line_of(m.start()), message
    return check


# --- request data ----------------------------------------------------------

_REQUEST = re.compile(r"\bRequest\s*(?:\[|\.(?:Query|QueryString|Form|Params|Headers|Cookies|RouteValues|Path|Body)\b)")
_HTTP_HEADER = re.compile(
    r"\bMap(?:Get|Post|Put|Patch|Delete|Methods)\s*\(|\[\s*(?:Http(?:Get|Post|Put|Patch|Delete)|Route|From(?:Query|Route|Body|Form))\b"
    r"|\b(?:I?ActionResult|IResult|JsonResult|FileResult|ContentResult)\b|\bOn(?:Get|Post)\w{0,60}\s*\("
)
_STRING_PARAM = re.compile(r"\b(?:string|String|Uri)\??\s+(\w+)\s*(?=[,)=])")
_BODY_ROOT = re.compile(r"^(?:dto|req|request|input|model|body|command|cmd|payload|form|query)$", re.I)


def _request_names(src, off):
    """String and Uri parameters of the HTTP handler around off."""
    header = src.fn_header(off)
    if not _HTTP_HEADER.search(header):
        return ()
    return set(_STRING_PARAM.findall(header))


def _from_request(src, expr, off, hops=1):
    """expr is request data: Request.*, a handler parameter, a member of the bound body, or a local copy."""
    if _REQUEST.search(expr):
        return True
    e = expr.strip().rstrip("!")
    m = re.match(r"^new\s+Uri\s*\(\s*([\w.]+)\s*\)$", e)
    if m:
        e = m.group(1)
    if not _PATH.match(e):
        return False
    root = re.split(r"[.?!]", e)[0]
    if root != e:
        return bool(_BODY_ROOT.match(root) and _HTTP_HEADER.search(src.fn_header(off)))
    if e in _request_names(src, off):
        return True
    return hops > 0 and any(_from_request(src, src.c[a:b], o, hops - 1) for o, a, b in src.assignments(e, off)[-1:])


# --- S1: SQL ---------------------------------------------------------------

_GENERIC = r"(?:\s*<[\w ,.?<>\[\]()]{1,120}?>)?\s*\("
_ADO = r"(?:Sql|Npgsql|MySql|Sqlite|SQLite|Oracle|Odbc|OleDb|Fb|DB2)(?:Command|DataAdapter|BatchCommand)"
_EF_RAW = re.compile(r"\.\s*(?:FromSqlRaw|ExecuteSqlRaw(?:Async)?|SqlQueryRaw)" + _GENERIC)
_SQL_CTOR = re.compile(
    r"\bnew\s+(?:[A-Z]\w{0,40}\.){0,4}(?:" + _ADO + r"|CommandDefinition|QueryDefinition)\s*\("
    r"|\b" + _ADO + r"\s+\w+\s*=\s*new\s*\(|\.\s*CreateCommand\s*\("
)
_SQL_DAPPER = re.compile(
    r"\.\s*(?:Query(?:First|FirstOrDefault|Single|SingleOrDefault|Multiple|Unbuffered)?|Execute(?:Scalar|Reader)?)(?:Async)?" + _GENERIC
)
# string only when built with "+": given one $"..." these bind the values (EF Core)
_SQL_PLUS_ONLY = re.compile(r"\.\s*(?:SqlQuery|FromSql|ExecuteSql(?:Async|Command|CommandAsync)?)" + _GENERIC)
_SQL_TEXT_SET = re.compile(r"\bCommandText\s*\+?=(?![=>])")
_SQL_BUILDER = re.compile(r"\.\s*(?:Append(?:Line|Format)?|Add|Insert)\s*\(")
_NAMED_ARG = re.compile(r"\s{0,80}\w{1,40}\s{0,4}:(?!:)")

_SQL_WORDS = re.compile(
    r"\bSELECT\b[^;]{0,400}?\bFROM\b|\bINSERT\s+INTO\b|\bUPDATE\s+[^\s;]{1,80}\s+SET\b|\bDELETE\s+FROM\b|\bMERGE\s+INTO\b"
    r"|\b(?:EXEC|EXECUTE|CALL|PRAGMA|USE)\s+[\w\x00.]|\b(?:CREATE|ALTER|DROP|TRUNCATE)\s+(?:TABLE|INDEX|VIEW|SCHEMA|DATABASE|USER|LOGIN|ROLE)\b"
    r"|\bWHERE\b[^;]{0,200}?[=<>]|\bORDER\s+BY\b|\bSET\s+\w+\s*=", re.I
)
_SQL_UPPER = re.compile(r"\b(?:SELECT\b[^;]{0,400}?\bFROM|INSERT\s+INTO|UPDATE\s+[^\s;]{1,80}\s+SET|DELETE\s+FROM|WHERE|AND|OR|EXEC)\s")
_SQL_KEYWORD = re.compile(
    r"\b(SELECT|FROM|JOIN|INTO|UPDATE|SET|WHERE|VALUES|IN|BY|TABLE|VIEW|INDEX|SCHEMA|DATABASE|EXEC|EXECUTE|CALL|LIMIT|OFFSET"
    r"|AND|OR|LIKE|ILIKE|BETWEEN|ON|HAVING|PRAGMA|USE|TRUNCATE|DELETE|TOP|FETCH|AS)\b", re.I
)
_SQL_VALUE_TAIL = re.compile(r"(?:[=<>+]|\b(?:LIKE|ILIKE|BETWEEN|LIMIT|OFFSET|TOP|FETCH\s+NEXT))\s*\(?\s*N?$", re.I)
_SQL_VALUE_WORDS = frozenset("VALUES IN EXEC EXECUTE CALL LIMIT OFFSET LIKE ILIKE BETWEEN TOP FETCH".split())
_SQL_NAME_WORDS = frozenset("SELECT FROM JOIN INTO UPDATE SET BY TABLE VIEW INDEX SCHEMA DATABASE PRAGMA USE TRUNCATE DELETE ON".split())
_SQL_MARKER_TAIL = re.compile(r"@\w*$")
_SQL_FRAGMENT = re.compile(
    r"(?:sql|clauses?|placeholders?|param(?:eter)?s?|param(?:eter)?names?|subquery|predicate|conditions?|filters?|joins?|where)$", re.I
)
_SQL_BOUND_LIST = re.compile(r'\$?"[@:]|"[^"\n]{0,20}@p', re.I)
_JOINED_LIST = re.compile(r"\bJoin\s*\([^()]{0,40},\s*(\w+)\s*\)$")
_ALLOWLIST = re.compile(r"allow(?:ed|list)|whitelist|sortable|valid\w{0,20}columns?|\bTryGetValue\b|\bQuoteIdentifier\b|\bSorts?\w*\s*\[", re.I)


def _slot(before):
    """What a hole after this SQL text is: "value", "name" (of a table or column) or "" (a fragment)."""
    if before.count("'") % 2:
        return "value"
    if _SQL_MARKER_TAIL.search(before):
        return ""
    if _SQL_VALUE_TAIL.search(before):
        return "value"
    last = None
    for last in _SQL_KEYWORD.finditer(before[-400:]):
        pass
    if last is None:
        return ""
    word = last.group(1).upper()
    rest = before[-400:][last.end():].strip()
    if word in _SQL_VALUE_WORDS:
        if word in ("EXEC", "EXECUTE", "CALL"):
            return "value" if rest and not rest.endswith(".") else "name"
        return "value" if rest.endswith(("(", ",")) else ""
    if word in _SQL_NAME_WORDS and (not rest or rest.endswith((",", ".", "[", '"', "`", "("))):
        return "name"
    return ""


def _sql_eval(src, a, b, words, seen, depth=0):
    """[(offset, kind)] of the holes in the SQL text at a..b; follows a local variable."""
    parts = src.parts(a, b)
    if not parts:
        return [], ""
    out = []
    text = ""
    for lit, piece, s, _e in parts:
        if lit:
            text += piece
            continue
        kind = _slot(text)
        start = not text.strip()
        text += "\x00"
        if _is_constant(src, piece):
            continue
        name = piece.strip()
        local = _IDENT.match(name)
        if local and depth < 2 and (start or not kind) and name not in seen:
            seen.add(name)
            joined = []
            for _o, x, y in src.assignments(name, s):
                got, t = _sql_eval(src, x, y, None, seen, depth + 1)
                joined.extend(got)
                text = t + " " + text
            out.extend(joined)
            continue
        if kind == "value":
            if _SQL_FRAGMENT.search(name) and "'" not in text[-3:] or _SQL_BOUND_LIST.search(piece):
                continue
            listed = _JOINED_LIST.search(piece)         # string.Join(", ", names) with names = "@p0", "@p1"
            if listed:
                got = src.assignments(listed.group(1), s)
                if _SQL_FRAGMENT.search(listed.group(1)) or got and _SQL_BOUND_LIST.search(src.c[got[-1][1]:got[-1][2]]):
                    continue
            if local:
                got = src.assignments(name, s)
                if got and (_SQL_BOUND_LIST.search(src.c[got[-1][1]:got[-1][2]])
                            or all(src.only_literals(x, y) for _o, x, y in got)):
                    continue
            out.append((s, "value"))
        elif kind == "name" and _PATH.match(name):
            root = name.split(".")[0]
            if not root[:1].islower() or re.search(r"(?:TableName|Schema(?:Name)?|\.Name)$", name) or _SQL_FRAGMENT.search(name):
                continue
            if local:
                got = src.assignments(name, s)
                if got and all(src.only_literals(x, y) or _ALLOWLIST.search(src.c[x:y]) for _o, x, y in got):
                    continue
            if not _near(src.ctx, src.line(s), _ALLOWLIST, 8, 1):
                out.append((s, "name"))
    if words is not None and not words.search(text):
        return [], text
    return out, text


def _sql_sites(ctx):
    """{line: "ef" | "value" | "name"} for the SQL built from strings in this file."""
    src = _src(ctx)
    got = getattr(src, "sql", None)
    if got is not None:
        return got
    hits = src.sql = {}

    def add(found, as_kind):
        for off, kind in found:
            kind = as_kind if kind == "value" else kind
            line = src.line(off)
            if hits.get(line) in (None, "name"):
                hits[line] = kind

    def first_arg(op):
        args = src.args(op)
        if not args:
            return None
        a, b = args[0]
        m = _NAMED_ARG.match(src.flat, a, b)
        return (m.end() if m else a), b

    if not _SQL_ANY.search(src.flat):
        return hits
    for rx, kind in ((_EF_RAW, "ef"), (_SQL_CTOR, "value"), (_SQL_DAPPER, "value"), (_SQL_PLUS_ONLY, "plus")):
        for _s, op, _c in src.calls(rx):
            span = first_arg(op)
            if span is None:
                continue
            if kind == "plus":
                a, b = src.trim(*span)
                if src.split(a, b)[0] != "+":
                    continue
            add(_sql_eval(src, span[0], span[1], _SQL_WORDS, set())[0], "ef" if kind == "ef" else "value")
    for m in _SQL_TEXT_SET.finditer(src.flat):
        add(_sql_eval(src, m.end(), src.expr_end(m.end()), _SQL_WORDS, set())[0], "value")
    # text that is plainly SQL, with a value in it: string.Format("... = {0}", x), sb.Append($" AND name = '{x}'")
    for rx in (_FORMAT_CALL, _SQL_BUILDER):
        for s, op, close in src.calls(rx):
            if rx is _FORMAT_CALL:
                a, b = s, close + 1
            else:
                a, b = op + 1, close
            add([f for f in _sql_eval(src, a, b, _SQL_UPPER, set(), 2)[0] if f[1] == "value"], "value")
    return hits


_FORMAT_CALL = re.compile(r"\b(?:string|String)\.Format\s*\(")
_SQL_ANY = re.compile(r"Sql|SQL|Command|\bQuery|\.Query|\.Execute|\.Format|\.Append|\.Add\b|\.Insert\b")


def _sql_rule(kind):
    def check(ctx):
        for line, k in sorted(_sql_sites(ctx).items()):
            if k == kind:
                yield line, None
    return check


# --- S1: processes and code ------------------------------------------------

_START_CALL = re.compile(r"\bProcess\s*\.\s*Start\s*\(|\bnew\s+(?:System\.Diagnostics\.)?ProcessStartInfo\s*\(|\bProcessStartInfo\s+\w+\s*=\s*new\s*\(")
_ARGUMENTS_SET = re.compile(r"\bArguments\s*\+?=(?![=>])")
_SHELL_NAME = re.compile(r'^\s*@?"(?:[^"\n]{0,60}[/\\])?(?:sh|bash|zsh|cmd|powershell|pwsh)(?:\.exe)?"\s*$', re.I)
_FILE_NAME_SET = re.compile(r"\bFileName\s*=(?![=>])\s*")
_USE_SHELL = re.compile(r"\bUseShellExecute\s*=\s*true\b")
_SHELL_FLAG = re.compile(r"(?:^|\s)(?:-l?c|/c|/k|-command|-encodedcommand)\b", re.I)


_PROCESS_FILE = re.compile(r"\bProcess\b|\bProcessStartInfo\b|\.StartInfo\b")


def _shell_sites(ctx):
    """{line: "shell" | "args" | "open"} of process starts with built command lines."""
    src = _src(ctx)
    got = getattr(src, "shell", None)
    if got is not None:
        return got
    hits = src.shell = {}
    if not _PROCESS_FILE.search(src.flat):
        return hits

    def judge(a, b, exe):
        """The argument string at a..b, for the program text exe."""
        spans = [(a, b)]
        x, y = src.trim(a, b)
        if _IDENT.match(src.c[x:y]):
            spans = [(s, e) for _o, s, e in src.assignments(src.c[x:y], a)]
        for s, e in spans:
            parts = src.parts(s, e)
            text = "".join(p[1] for p in parts if p[0])
            holes = [p for p in parts if not p[0] and not _is_constant(src, p[1])]
            if not holes or (len(parts) == 1 and not exe):
                continue
            shell = bool(exe) and (len(parts) == 1 or _SHELL_FLAG.search(text))
            if len(parts) == 1 and not shell:
                continue
            line = src.line(holes[0][2])
            hits[line] = "shell" if shell or hits.get(line) == "shell" else "args"

    for _s, op, _close in src.calls(_START_CALL):
        args = src.args(op)
        if len(args) >= 2:
            exe = bool(_SHELL_NAME.match(src.c[args[0][0]:args[0][1]]))
            judge(args[1][0], args[1][1], exe)
        elif len(args) == 1:
            parts = src.parts(*args[0])
            if len(parts) > 1 and _SHELL_FLAG.search("".join(p[1] for p in parts if p[0])):
                judge(args[0][0], args[0][1], False)
    for m in _ARGUMENTS_SET.finditer(src.flat):
        # the FileName of the same initializer or of the lines around
        lo = max(0, src.stmt_start(m.start()) - 400)
        exe = False
        for f in _FILE_NAME_SET.finditer(src.flat, lo, m.end() + 400):
            exe = exe or bool(_SHELL_NAME.match(src.c[f.end():src.expr_end(f.end())]))
        for c in _START_CALL.finditer(src.flat, lo, m.start()):
            args = src.args(c.end() - 1)
            exe = exe or bool(args and _SHELL_NAME.match(src.c[args[0][0]:args[0][1]]))
        if exe or "ProcessStartInfo" in src.flat or ".StartInfo" in src.flat:
            judge(m.end(), src.expr_end(m.end()), exe)
    for m in _USE_SHELL.finditer(src.flat):
        lo = max(0, src.stmt_start(m.start()) - 300)
        target = None
        for c in _START_CALL.finditer(src.flat, lo, m.start()):
            args = src.args(c.end() - 1)
            if args:
                target = src.trim(*args[0])
        for f in _FILE_NAME_SET.finditer(src.flat, lo, m.end() + 300):
            target = src.trim(f.end(), src.expr_end(f.end()))
        if target is None or _is_constant(src, src.c[target[0]:target[1]]) or src.only_literals(*target):
            continue
        if re.match(r'\s*\$?@?"https?://', src.c[target[0]:target[1]]):
            continue
        hits.setdefault(src.line(m.start()), "open")
    return hits


def check_shell_command(ctx):
    for line, kind in sorted(_shell_sites(ctx).items()):
        if kind == "shell":
            yield line, None


def check_process_arguments(ctx):
    for line, kind in sorted(_shell_sites(ctx).items()):
        if kind == "args":
            yield line, None
        elif kind == "open":
            yield line, "UseShellExecute = true opens whatever the variable names: a program, a script or a file: URL"


_CODE_EVAL = re.compile(r"\bCSharpScript\s*\.\s*(?:EvaluateAsync|RunAsync|Create)" + _GENERIC + r"|\bCompileAssemblyFromSource\s*\(")
_JS_EVAL = re.compile(r"\.\s*Invoke(?:Void)?(?:Async)?" + _GENERIC)


def check_code_eval(ctx):
    """S1: a string executed as C# or as JavaScript."""
    src = _src(ctx)
    for s, op, _close in src.calls(_CODE_EVAL):
        args = src.args(op)
        if args and not src.only_literals(*args[-1 if "Compile" in src.flat[s:op] else 0]):
            yield src.line(s), None
    for s, op, _close in src.calls(_JS_EVAL):
        args = src.args(op)
        if len(args) >= 2 and src.c[args[0][0]:args[0][1]].strip() == '"eval"' and not src.only_literals(*args[1]):
            yield src.line(s), "JS interop runs eval on a built string: script injection"


# --- S3: raw HTML ----------------------------------------------------------

_RAW_HTML = re.compile(r"\bHtml\s*\.\s*Raw\s*\(|\bnew\s+(?:Html|MvcHtml|Markup)String\s*\(|\bMvcHtmlString\s*\.\s*Create\s*\(")
_MARKUP_CAST = re.compile(r"\(\s*MarkupString\s*\)\s*")
_SET_HTML = re.compile(r"\.\s*(?:SetHtmlContent|AppendHtml|AppendHtmlLine)\s*\(")
_HTML_RESPONSE = re.compile(r"\b(?:Content|Text)\s*\(")
_RESPONSE_WRITE = re.compile(r"\bResponse\s*\.\s*Write(?:Async)?\s*\(")
_UNTRUSTED_HTML = re.compile(r"\b(?:Model|ViewBag|ViewData|TempData)\b")
_HTML_SAFE = re.compile(
    r"Saniti[sz]|Encode|Escape|\b(?:Json|JsonSerializer)\s*\.\s*Serialize\b|\b_?[Ll]ocalizer\s*\[|\bAntiForgeryToken\b"
    r"|\bUrl\.\w+\s*\(|\b(?:Count|Length|Id)$|\bHtml\.(?!Raw)\w+\s*\("
)
_STATIC_MEMBER = re.compile(r"^(?:\w{0,40}(?:Icons?|Resources?|Constants)|Svg\w{0,40}|Strings|Templates?)\.[A-Z][\w.]*$")
_NOT_HTML_NEAR = re.compile(r"text/plain|application/json|text/csv")


def _raw_html_holes(src, a, b, off):
    """The pieces of an HTML expression that are neither literal, encoded nor constant."""
    out = []
    parts = src.parts(a, b)
    for lit, text, s, _e in parts:
        if lit or _is_constant(src, text) or _HTML_SAFE.search(text):
            continue
        name = text.strip()
        if _IDENT.match(name):
            got = src.assignments(name, off)
            if got and all(src.only_literals(x, y) or not _raw_pieces(src, x, y) for _o, x, y in got):
                continue
        if _STATIC_MEMBER.match(name) and not _UNTRUSTED_HTML.search(name):
            continue
        out.append((text, s))
    return out


def _raw_pieces(src, a, b):
    return [p for p in src.parts(a, b) if not p[0] and not _is_constant(src, p[1]) and not _HTML_SAFE.search(p[1])]


def _raw_html_args(ctx, src):
    for s, op, close in src.calls(_RAW_HTML):
        yield s, op + 1, close
    for m in _MARKUP_CAST.finditer(src.flat):
        a = m.end()
        while a < len(src.flat) and src.flat[a].isspace():
            a += 1
        e = src.expr_end(a)
        yield m.start(), a, e


def check_html_raw_untrusted(ctx):
    """S3 fix: view-model or request data written as raw HTML."""
    src = _src(ctx)
    for s, a, b in _raw_html_args(ctx, src):
        if any(_UNTRUSTED_HTML.search(t) or _REQUEST.search(t) for t, _o in _raw_html_holes(src, a, b, s)):
            yield src.line(s), None
    for s, op, close in src.calls(_RESPONSE_WRITE):
        if any(_REQUEST.search(t) for t, _o in _raw_html_holes(src, op + 1, close, s)):
            if not _near(ctx, src.line(s), _NOT_HTML_NEAR, 5, 1):
                yield src.line(s), "Request data written to the response without HTML encoding: XSS"


def check_html_raw_markup(ctx):
    """S3 check: any other variable written as raw HTML."""
    src = _src(ctx)
    for s, a, b in _raw_html_args(ctx, src):
        holes = _raw_html_holes(src, a, b, s)
        if holes and not any(_UNTRUSTED_HTML.search(t) or _REQUEST.search(t) for t, _o in holes):
            yield src.line(s), None
    for s, op, close in src.calls(_SET_HTML):
        if len(src.parts(op + 1, close)) > 1 and _raw_html_holes(src, op + 1, close, s):
            yield src.line(s), "HTML for a tag helper built from a string: its values are not encoded"
    for s, op, close in src.calls(_HTML_RESPONSE):
        if '"text/html' not in src.c[op:close]:
            continue
        a, b = src.args(op)[0]
        x, y = src.trim(a, b)
        if _IDENT.match(src.c[x:y]):
            got = src.assignments(src.c[x:y], s)
            a, b = got[-1][1:] if got else (a, b)
        if len(src.parts(a, b)) > 1 and _raw_html_holes(src, a, b, s):
            yield src.line(s), "text/html response built from a string: its values are not encoded"


# --- S4: deserializers and XML ---------------------------------------------

_FORMATTER = re.compile(
    r"\bnew\s+(?:[A-Z]\w{0,40}\.){0,6}(?:BinaryFormatter|NetDataContractSerializer|SoapFormatter|LosFormatter|ObjectStateFormatter)\b"
    r"|\b(?:BinaryFormatter|NetDataContractSerializer|SoapFormatter|LosFormatter|ObjectStateFormatter)\s+\w+\s*=\s*new\b"
    r"|\bnew\s+SimpleTypeResolver\b"
)
_TYPE_NAMES = re.compile(r"(?<![=!]=)(?<![=!]= )(?<!case )\b(?:Newtonsoft\.Json\.)?TypeNameHandling\.(?:All|Auto|Objects|Arrays)\b")
_BINDER = re.compile(r"\bSerializationBinder\s*=(?!\s*null)")
_XML_DTD = re.compile(
    r"\bDtdProcessing\s*=\s*(?:System\.Xml\.)?DtdProcessing\.Parse\b|\bProhibitDtd\s*=\s*false\b"
    r"|\bXmlResolver\s*=\s*new\s+(?:System\.Xml\.)?XmlUrlResolver\b"
)
_NO_RESOLVER = re.compile(r"\bXmlResolver\s*=\s*null\b")

check_formatter = _pattern_check(_FORMATTER, dev_ok=False)
check_type_names = _pattern_check(
    _TYPE_NAMES, dev_ok=False, unless=lambda ctx, src, m: _near(ctx, ctx.line_of(m.start()), _BINDER, 6, 6))


def check_xml_dtd(ctx):
    src = _src(ctx)
    last = -99
    for m in _XML_DTD.finditer(src.flat):
        line = src.line(m.start())
        if "Url" not in m.group() and _near(ctx, line, _NO_RESOLVER, 5, 5):
            continue
        if line - last > 3:        # DtdProcessing and XmlResolver of one settings object
            yield line, None
        last = line


# --- S5: paths -------------------------------------------------------------

_UPLOAD_TYPE = re.compile(r"\b(?:IFormFile(?:Collection)?|HttpPostedFile(?:Base)?|IBrowserFile|MultipartFileData|Request\.(?:Form\.)?Files)\b")
_UPLOAD_NAME = re.compile(r"\b(\w+)(?:\[[^\[\]]{0,40}\])?[?!]?\.(FileName|Name)\b")
_UPLOAD_VAR = re.compile(r"\bI(?:Form|Browser)File\??\s+(\w+)|\bHttpPostedFile(?:Base)?\??\s+(\w+)")
_UPLOAD_WORD = re.compile(r"(?:^|_)(?:file|formfile|upload\w*|postedfile|attachment|avatar|photo|image|picture|document|logo)s?$|File$", re.I)
_PATH_SINK = re.compile(
    r"\bPath\s*\.\s*(?:Combine|Join)\s*\(|\bnew\s+(?:System\.IO\.)?(?:FileStream|StreamWriter|FileInfo|PhysicalFileInfo)\s*\("
    r"|\bFile\s*\.\s*(?:Create|Copy|Move|Exists|Delete|Open(?:Read|Write)?|(?:Read|Write|Append)All(?:Text|Bytes|Lines)(?:Async)?)\s*\("
    r"|(?<![\w.])PhysicalFile\s*\(|\bResults\s*\.\s*File\s*\(|\bMapPath\s*\(|\.\s*SaveAs\s*\("
)
_SAFE_NAME = re.compile(r"\bPath\s*\.\s*(?:GetExtension|GetFileName|GetFileNameWithoutExtension|GetRandomFileName)\s*\(")
_NEW_NAME = re.compile(r"\bGuid\b|\bRandomNumberGenerator\b|\bGetRandomFileName\b|\bTicks\b|\bUlid\b")
_ROOT_CHECK = re.compile(r"\bGetFullPath\b|\bIs(?:Path)?(?:Inside|Under|Within)\w*\s*\(|\bResolveUnder\s*\(|\bGetRelativePath\b")
_STARTS_WITH = re.compile(r"\.StartsWith\s*\(|\bIs(?:Path)?(?:Inside|Under|Within)\w*\s*\(|\bResolveUnder\s*\(")
_NAME_CHECK = re.compile(r"\bGetInvalidFileNameChars\b|\bGetFileName\s*\(|\.Contains\s*\(\s*\"\.\.|\bIsMatch\s*\(|\bAllowed\w*", re.I)
_ENTRY = re.compile(r"\b(\w+)\.(FullName|Key|Name)\b")
_ARCHIVE = re.compile(r"\b(?:ZipArchive|ZipFile|ZipInputStream|TarReader|TarEntry|TarInputStream|IArchiveEntry|IReader|ArchiveFactory|ReaderFactory)\b")
_ZIP_NET = re.compile(r"\bSystem\.IO\.Compression\b|\bZipArchive(?:Entry)?\b|\bZipFile\.Open")
_ENTRY_NAME = re.compile(r"entry|^(?:e|item|file)$", re.I)


def _root_checked(src, off):
    a, b, _h = src.method(off)
    body = src.n[max(a, off - 1500):min(b, off + 1500)]
    return bool(_ROOT_CHECK.search(body) and _STARTS_WITH.search(body))


def _path_args(src):
    """(callee start, [(text of each piece, offset)]) of the calls that take a path."""
    for s, op, close in src.calls(_PATH_SINK):
        pieces = []
        for a, b in src.args(op):
            for lit, text, x, _y in src.parts(a, b):
                if not lit:
                    pieces.append((text, x))
        if pieces:
            yield s, pieces


def _without_calls(text):
    """The text minus Path.GetExtension(...) and friends: what is left reaches the path unchanged."""
    return re.sub(r"\bPath\s*\.\s*Get(?:Extension|FileName|FileNameWithoutExtension|RandomFileName)\s*\([^()]{0,200}(?:\([^()]{0,80}\)[^()]{0,80})?\)", " ", text)


def _uploads(src):
    names = set()
    for m in _UPLOAD_VAR.finditer(src.flat):
        names.add(m.group(1) or m.group(2))
    return names


def _client_name(text, declared, blazor):
    for m in _UPLOAD_NAME.finditer(text):
        if m.group(2) == "Name" and not (blazor and m.group(1) in declared):
            continue
        if m.group(1) in declared or _UPLOAD_WORD.search(m.group(1)):
            return True
    return False


def check_upload_filename(ctx):
    """S5: the client's file name decides where an upload is written."""
    src = _src(ctx)
    if not _UPLOAD_TYPE.search(src.flat):
        return
    declared = _uploads(src)
    blazor = "IBrowserFile" in src.flat
    if blazor:
        declared = declared | set(["file"])
    seen = set()
    for s, pieces in _path_args(src):
        line = src.line(s)
        if line in seen:
            continue
        for text, x in pieces:
            cands = [text]
            if _IDENT.match(text.strip()):
                cands = [c for c in (src.c[a:b] for _o, a, b in src.assignments(text.strip(), s)[-3:])
                         if not _PATH_SINK.search(c)]           # that line is reported itself
            joined = " ".join(t for t, _x in pieces) + " " + " ".join(cands)
            hit = [c for c in cands if _client_name(c, declared, blazor)]
            if not hit:
                continue
            if any(_client_name(_without_calls(c), declared, blazor) for c in hit):
                if not _root_checked(src, s):
                    seen.add(line)
                    yield line, None
                    break
            elif any("GetFileName(" in re.sub(r"\s", "", c) for c in hit) and not _NEW_NAME.search(joined):
                seen.add(line)
                yield line, "Upload stored under the client's file name: it can overwrite another file and choose its type"
                break


def check_zip_slip(ctx):
    """S5: archive entry names joined into a path."""
    src = _src(ctx)
    if not _ARCHIVE.search(src.flat):
        return
    zip_net = bool(_ZIP_NET.search(src.flat)) and "Tar" not in src.flat
    seen = set()
    for s, pieces in _path_args(src):
        line = src.line(s)
        for text, _x in pieces:
            if _IDENT.match(text.strip()):
                text = " ".join(src.c[a:b] for _o, a, b in src.assignments(text.strip(), s)[-2:])
            for m in _ENTRY.finditer(_without_calls(text)):
                if not _ENTRY_NAME.search(m.group(1)) or (m.group(2) == "Name" and zip_net):
                    continue
                if line not in seen and not _root_checked(src, s):
                    seen.add(line)
                    yield line, None


def check_request_path(ctx):
    """S5: a request value in a file path with no containment check."""
    src = _src(ctx)
    seen = set()
    for s, pieces in _path_args(src):
        line = src.line(s)
        if line in seen:
            continue
        for text, _x in pieces:
            if _UPLOAD_NAME.search(text) or _SAFE_NAME.search(text) or not _from_request(src, text, s):
                continue
            a, b, _h = src.method(s)
            if _root_checked(src, s) or _NAME_CHECK.search(src.c[max(a, s - 1200):s]):
                continue
            seen.add(line)
            yield line, None
            break


# --- S6: SSRF --------------------------------------------------------------

_HTTP_SEND = re.compile(
    r"\.\s*(?:Get(?:String|Stream|ByteArray)?Async|GetFromJsonAsync|(?:Post|Put|Patch)(?:AsJson)?Async|DeleteAsync"
    r"|Download(?:String|Data|File)(?:TaskAsync|Async)?|OpenRead(?:TaskAsync)?)" + _GENERIC
    + r"|\bnew\s+HttpRequestMessage\s*\(|\bWebRequest\s*\.\s*Create(?:Http)?\s*\("
)
_URL_NAME = re.compile(r"(?:url|uri|link|endpoint|callback|webhook|address|href|site|target|host|feed)\w{0,10}$", re.I)
_URL_GUARD = re.compile(r"\b\w*(?:Allow|Whitelist|Trusted|IsSafe|IsPublic|IsInternal|IsPrivate|Validate|Blocked)\w*\s*[.(\[]|\.Host\s*(?:==|!=)|\bIsLoopback\b", re.I)


def check_ssrf(ctx):
    src = _src(ctx)
    for s, op, _close in src.calls(_HTTP_SEND):
        args = src.args(op)
        if "HttpRequestMessage" in src.flat[s:op]:
            args = args[1:]
        if not args:
            continue
        x, y = src.trim(*args[0])
        expr = src.c[x:y]
        parts = src.parts(x, y)
        if len(parts) > 1:                 # $"{url}/ping": the caller chooses the host only when it comes first
            first = [p for p in parts if not p[0] or p[1].strip()][0]
            if first[0]:
                continue
            expr = first[1]
        name = re.sub(r"^new\s+Uri\s*\(\s*|\s*\)$", "", expr.strip())
        if not _REQUEST.search(expr) and not _URL_NAME.search(name):
            continue
        if not _from_request(src, expr, s):
            continue
        a, _b, _h = src.method(s)
        if _URL_GUARD.search(src.c[max(a, s - 2000):s]):
            continue
        yield src.line(s), None


# --- S7: authentication ----------------------------------------------------

_JWT_FLAG = re.compile(
    r"\b(?:ValidateIssuer|ValidateAudience|ValidateLifetime|ValidateIssuerSigningKey|RequireSignedTokens|RequireExpirationTime)\s*=\s*false\b"
)
_JWT_NO_SIGNATURE = re.compile(
    r"\bSignatureValidator\s*=\s*(?:delegate\b|\(?[\w\s,]{1,60}\)?\s*=>)[^;]{0,160}?\bnew\s+(?:JwtSecurityToken|JsonWebToken)\s*\("
)
_EXPIRED_FLOW = re.compile(r"expired|refresh", re.I)
_ISSUER_VALIDATOR = re.compile(r"\bIssuerValidator\s*=(?!\s*null)")
_AUDIENCE_VALIDATOR = re.compile(r"\bAudienceValidator\s*=(?!\s*null)")


def check_jwt_flags(ctx):
    src = _src(ctx)
    for m in _JWT_FLAG.finditer(src.flat):
        off = m.start()
        line = src.line(off)
        if _in_dev(src, off):
            continue
        flag = m.group()
        if flag.startswith("ValidateLifetime"):
            a, _b, h = src.method(off)
            # the one legitimate use: reading an expired access token in a refresh flow
            if _EXPIRED_FLOW.search(h) or _EXPIRED_FLOW.search(src.flat[max(a, off - 400):off]):
                continue
        if flag.startswith("ValidateIssuer ") or flag.startswith("ValidateIssuer="):
            if _near(ctx, line, _ISSUER_VALIDATOR, 8, 8):
                continue
        if flag.startswith("ValidateAudience") and _near(ctx, line, _AUDIENCE_VALIDATOR, 8, 8):
            continue
        yield line, None
    for m in _JWT_NO_SIGNATURE.finditer(src.flat):
        yield src.line(m.start()), "SignatureValidator returns the parsed token unchecked: anyone can forge a JWT"


check_https_metadata = _pattern_check(re.compile(r"\bRequireHttpsMetadata\s*=\s*false\b"))

_ANON_ATTR = re.compile(r"\[(?:[\w.\s,()]{0,80},\s*)?AllowAnonymous\s*[\],]")
_CTRL_CLASS = re.compile(r"\bclass\s+(\w{1,80}Controller)\b")
_PUBLIC_CTRL = re.compile(
    r"^(?:Account|Accounts|Auth\w*|Login|Logon|Token\w*|Register|Registration|SignUp|SignIn|Session|Password\w*|Health\w*|Ping|Status|Version"
    r"|Home|Error\w*|Public\w*|Webhook\w*|\w*Webhook|\w*Callback|WellKnown|External\w*|Metadata|Sitemap|Landing|Contact)Controller$"
)


def check_anonymous_controller(ctx):
    src = _src(ctx)
    for m in _ANON_ATTR.finditer(src.flat):
        c = _CTRL_CLASS.search(src.flat, m.end(), m.end() + 600)
        if c is None or _PUBLIC_CTRL.match(c.group(1)):
            continue
        between = src.flat[m.end():c.start()]
        if ";" in between or "{" in between or "(" in _ATTRIBUTE.sub("", between):
            continue
        yield src.line(m.start()), None


# --- S9: passwords and tokens ----------------------------------------------

_FAST_HASH = re.compile(r"\b(?:HMAC)?(?:MD5|SHA1|SHA256|SHA384|SHA512)\s*\.\s*HashData(?:Async)?\s*\(|\.\s*ComputeHash(?:Async)?\s*\(")
_HASH_TYPE = re.compile(r"\b(?:HMAC)?(?:MD5|SHA1|SHA256|SHA384|SHA512)\w*|\bHashAlgorithm\b")
_PASSWORD_LAST = frozenset(["password", "passwd", "pwd", "passphrase", "pass"])
_KDF_NEAR = re.compile(r"\bRfc2898|\bPbkdf2\b|\bBCrypt\b|\bArgon2|\bScrypt\b|pwned|hibp", re.I)
_NAMES = re.compile(r"[A-Za-z_][\w.]*")
_PASSWORD_FN = re.compile(r"(?:Hash|Encrypt|Encode|Compute|Verify|Check|Validate|Create|Get)\w{0,20}(?:Password|Pwd|Passwd)", re.I)
_PBKDF2_CTOR = re.compile(r"\bnew\s+Rfc2898DeriveBytes\s*\(|\bRfc2898DeriveBytes\s+\w+\s*=\s*new\s*\(")


def _is_password(name):
    words = _words(name)
    while len(words) > 1 and words[-1] in _NEUTRAL_TAIL:
        words.pop()
    return bool(words) and words[-1] in _PASSWORD_LAST and words[0] not in ("is", "has")


def check_password_fast_hash(ctx):
    src = _src(ctx)
    if _HASH_TYPE.search(src.flat):
        for s, op, close in src.calls(_FAST_HASH):
            text = src.n[op + 1:close]
            names = _NAMES.findall(text)
            for name in list(names):
                if _IDENT.match(name) and name[:1].islower():
                    for _o, a, b in src.assignments(name, s)[-1:]:
                        names.extend(_NAMES.findall(src.n[a:b]))
            if not any(_is_password(n) for n in names) and not _PASSWORD_FN.search(src.fn_name(s)):
                continue
            if _near(ctx, src.line(s), _KDF_NEAR, 5, 5):
                continue
            yield src.line(s), None
    for s, op, close in src.calls(_PBKDF2_CTOR):
        args = src.args(op)
        if args and "HashAlgorithmName" not in src.flat[op:close] and len(args) < 4:
            yield src.line(s), "Rfc2898DeriveBytes without a hash algorithm uses PBKDF2-SHA1 (1000 rounds by default)"


_PLAIN_PASSWORD = re.compile(r"(?<![\w.])((?:\w+[?!]?\.)*)(\w*[pP]assword)\s*(?:==|!=)\s*((?:\w+[?!]?\.)*)(\w*[pP]assword)\b(?!\s*[(.])")
_PLAIN_EQUALS = re.compile(r"(?<![\w.])((?:\w+[?!]?\.){0,4})(\w*[pP]assword)[?!]?\.Equals\s*\(\s*((?:\w+[?!]?\.){0,4})(\w*[pP]assword)\b")
_CONFIRM = re.compile(r"confirm|repeat|retype|again|verif|new|old|current|previous", re.I)


def check_plaintext_password(ctx):
    src = _src(ctx)
    for rx in (_PLAIN_PASSWORD, _PLAIN_EQUALS):
        for m in rx.finditer(src.flat):
            if _CONFIRM.search(m.group(2)) or _CONFIRM.search(m.group(4)):
                continue
            if m.group(1) == m.group(3):        # two fields of one form
                continue
            yield src.line(m.start()), None


_GUID = re.compile(r"\bGuid\s*\.\s*(?:NewGuid|CreateVersion7)\s*\(")
_ASSIGN_NAME = re.compile(r"(?<![\w.])([A-Za-z_][\w.]*)\s*=(?![=>])")


def _target_name(src, off):
    """The variable, property or method that receives the value computed at off."""
    text = src.flat[src.stmt_start(off):off]
    cut = 0
    level = 0
    for i in range(len(text) - 1, -1, -1):    # the last top-level comma: another initializer entry
        ch = text[i]
        if ch in ")]":
            level += 1
        elif ch in "([":
            level -= 1
        elif ch == "," and level == 0:
            cut = i
            break
    names = _ASSIGN_NAME.findall(text[cut:]) or _ASSIGN_NAME.findall(text)[:1]
    if names:
        return names[-1]
    if re.match(r"\s*return\b", text) or "=>" in text:
        return src.fn_name(off)
    return ""


def check_guid_token(ctx):
    src = _src(ctx)
    seen = set()
    for m in _GUID.finditer(src.n):
        line = src.line(m.start())
        name = _target_name(src, m.start())
        if line not in seen and name and _is_secret(name):
            seen.add(line)
            yield line, None


_LOCKOUT = re.compile(r"\blockoutOnFailure\s*:\s*false\b")
_SIGN_IN = re.compile(r"\.\s*(?:PasswordSignInAsync|CheckPasswordSignInAsync)\s*\(")


def check_lockout_off(ctx):
    src = _src(ctx)
    for s, op, close in src.calls(_SIGN_IN):
        args = src.args(op)
        if _LOCKOUT.search(src.flat, op, close) or (len(args) >= 3 and src.flat[args[-1][0]:args[-1][1]].strip() == "false"):
            yield src.line(s), None


# --- S10: randomness, ciphers, TLS, comparisons ----------------------------

_RANDOM_DECL = re.compile(r"\bRandom\??\s+(\w+)\s*(?:=|;|\{|,|\))|\b(\w+)\s*=\s*(?:new\s+(?:System\.)?Random\s*\(|Random\.Shared\b(?!\.))")
_RANDOM_USE = re.compile(r"(?:\bnew\s+(?:System\.)?Random\s*\([^()\n]{0,60}\)|\bRandom\.Shared|(?<![\w.])(\w+))\s*\.\s*(?:Next(?:Bytes|Int64|Double|Single)?|GetItems(?:<\w+>)?)\s*\(")
_CODE_SHAPE = re.compile(r"\.Next\s*\(\s*10{3,7}\s*,\s*(?:9{4,8}|10{4,8})\s*(?:\+\s*1\s*)?\)")
_MAKES_SECRET = re.compile(r"^(?:Generate|Create|New|Make|Build|Get|Random|Next|Issue)")


def check_weak_random(ctx):
    src = _src(ctx)
    if "Random" not in src.n:
        return
    randoms = set()
    for m in _RANDOM_DECL.finditer(src.flat):
        randoms.add(m.group(1) or m.group(2))
    seen = set()
    for m in _RANDOM_USE.finditer(src.n):
        if m.group(1) is not None and m.group(1) not in randoms and not re.match(r"_?(?:random|rand|rnd)$", m.group(1)):
            continue
        line = src.line(m.start())
        if line in seen:
            continue
        name = _target_name(src, m.start())
        if "NextBytes" in m.group():           # the buffer is the target
            name = src.n[m.end():m.end() + 80].split(")")[0].strip()
        words = _words(name)
        hit = bool(name) and (_is_secret(name) or (words[-1:] == ["code"] and _CODE_SHAPE.search(src.n, m.start(), m.end() + 60) is not None))
        if not hit:
            fn = src.fn_name(m.start())
            # a loop that fills a buffer: the method name says what the characters are for
            hit = bool(_MAKES_SECRET.match(fn)) and _is_secret(re.sub(r"Async$", "", fn))
        if hit:
            seen.add(line)
            yield line, None


_WEAK_CIPHER = re.compile(
    r"(?<!case )(?<![=!]= )\bCipherMode\.ECB\b|\b(?:DES|TripleDES|RC2)\s*\.\s*Create\s*\(|\bnew\s+(?:DES|TripleDES|RC2)(?:CryptoServiceProvider|Cng)\b"
    r"|\.\s*(?:EncryptEcb|TryEncryptEcb)\s*\("
)
_IV_SET = re.compile(r"\bIV\s*=(?![=>])\s*")
_IV_ARG = re.compile(r"\.\s*(?:CreateEncryptor|EncryptCbc|EncryptCfb)\s*\(")
_CONST_BYTES = re.compile(
    r"^\s*(?:new\s+byte\s*\[[^\[\]\n]{0,40}\]\s*(?:\{[^{}]{0,400}\})?\s*$|new\s*(?:byte\s*)?\[\s*\]\s*\{|\[\s*(?:0x[0-9a-fA-F]+|\d+)\s*[,\]]"
    r"|(?:System\.Text\.)?Encoding\.\w+\.GetBytes\s*\(\s*@?\"|Convert\.From(?:Base64|Hex)String\s*\(\s*@?\")"
)
_IV_FILLED = r"(?:Fill|GetBytes|GetNonZeroBytes|Copy|BlockCopy|CopyTo|Read\w*|TryRead\w*)\s*\([^;]{0,120}\b%s\b"


def check_weak_cipher(ctx):
    src = _src(ctx)
    for m in _WEAK_CIPHER.finditer(src.flat):
        yield src.line(m.start()), None
    spans = [(m.start(), m.end(), src.expr_end(m.end())) for m in _IV_SET.finditer(src.flat)]
    for s, op, _close in src.calls(_IV_ARG):
        args = src.args(op)
        if len(args) >= 2:
            spans.append((s, args[1][0], args[1][1]))
    for off, a, b in spans:
        value = src.c[a:b].strip()
        if _IDENT.match(value):
            decl = re.search(r"\b%s\s*=(?![=>])\s*" % re.escape(value), src.flat)
            if decl is None or decl.start() == off or re.search(_IV_FILLED % re.escape(value), src.flat):
                continue
            value = src.c[decl.end():src.expr_end(decl.end())]
        if _CONST_BYTES.match(value):
            yield src.line(off), "Constant or all-zero IV: equal plaintexts give equal ciphertexts, and CBC / CTR break"


_TLS_OFF = re.compile(
    r"\bDangerousAcceptAnyServerCertificateValidator\b"
    r"|\b(?:ServerCertificateCustomValidationCallback|ServerCertificateValidationCallback|RemoteCertificateValidationCallback)\s*(?:\+?=|\()\s*"
    r"(?:new\s+RemoteCertificateValidationCallback\s*\(\s*)?(?:static\s+)?"
    r"(?:(?:\([^()]{0,160}\)|\w+)\s*=>\s*(?:\{\s*return\s+true\s*;\s*\}|true\b(?!\s*[&=?]))"
    r"|delegate(?:\s*\([^()]{0,160}\))?\s*\{\s*return\s+true\s*;\s*\})"
    r"|\bnew\s+SslStream\s*\([^;]{0,120}?=>\s*true\b"
)
check_tls_off = _pattern_check(_TLS_OFF)

_TRUST_CERT = re.compile(r"\bTrust\s?Server\s?Certificate\s*=\s*(?:true|yes)\b", re.I)
_LOCAL_DB = re.compile(r"\b(?:localhost|127\.0\.0\.1|localdb|host\.docker\.internal)\b|(?:Server|Data Source|Host)\s*=\s*(?:tcp:)?(?:\.|::1|db|sqlserver|mssql|postgres)\s*[;,\\]", re.I)


def check_trust_server_cert(ctx):
    if re.search(r"(?:Development|Local|Test\w*)\.json$", ctx.rel):
        return
    src = _src(ctx) if ctx.lang == "csharp" else None
    for m in _TRUST_CERT.finditer(ctx.code):
        line = ctx.line_of(m.start())
        if _near(ctx, line, _LOCAL_DB, 6 if src else 0, 0) or (src and _in_dev(src, m.start())):
            continue
        yield line, None


_COMPARE = re.compile(r"(?<![\w.])([A-Za-z_][\w.]{0,100})\s*(?:==|!=)\s*([A-Za-z_][\w.]{0,100})(?![\w.(\[<])")
_COMPARE_CALL = re.compile(r"(?<![\w.])([A-Za-z_][\w.]{0,100})\.(?:SequenceEqual|Equals)\s*\(\s*([A-Za-z_][\w.]{0,100})\s*[,)]|\bstring\.Equals\s*\(\s*([A-Za-z_][\w.]{0,100})\s*,\s*([A-Za-z_][\w.]{0,100})\s*[,)]")
_MAC_LAST = frozenset("signature sig hmac mac".split())
_HASH_LAST = frozenset("hash digest checksum".split())
_SECRET_CMP = frozenset(tuple(p.split("-")) for p in "api-key access-token auth-token csrf-token reset-token webhook-secret client-secret shared-secret api-token bearer-token secret-key verify-token admin-token".split())
_EXPECTED = frozenset("expected computed calculated actual provided received presented supplied incoming".split())
_ENTITY_LAMBDA = re.compile(r"\b(\w+)\s*=>\s*[^;]{0,300}$")


def check_secret_compare(ctx):
    src = _src(ctx)
    seen = set()
    for rx in (_COMPARE, _COMPARE_CALL):
        for m in rx.finditer(src.flat):
            a, b = [g for g in m.groups() if g][:2]
            wa, wb = _words(a), _words(b)
            if not wa or not wb or b in ("null", "default", "true", "false") or a in ("null", "typeof", "nameof"):
                continue
            tail = b.split(".")
            if len(tail) > 1 and tail[-1] in ("Empty", "None") or a.split(".")[-1] in ("Length", "Count"):
                continue
            strong = [w for w in (wa, wb) if w[-1] in _MAC_LAST or tuple(w[-2:]) in _SECRET_CMP]
            weak = [w for w in (wa, wb) if w[-1] in _HASH_LAST or w[-1] in ("token", "secret")]
            words = set(wa) | set(wb)
            if not strong and not (weak and words & _EXPECTED) and not (len(weak) == 2 and words & set(["password", "hmac"])):
                continue
            if wa[-1] in ("type", "kind") or words & set(["cancellation", "file", "content", "etag", "syntax", "commit", "block"]):
                continue
            if not strong and wa == wb and not words & _EXPECTED:
                continue       # the same column of two rows
            lam = _ENTITY_LAMBDA.search(src.flat, max(0, m.start() - 300), m.start())
            if lam and (a.startswith(lam.group(1) + ".") or b.startswith(lam.group(1) + ".")):
                continue       # x => x.TokenHash == hash: the database compares
            line = src.line(m.start())
            if line not in seen:
                seen.add(line)
                yield line, None


_OLD_HASH = re.compile(r"\bHashAlgorithmName\.(?:MD5|SHA1)\b|\bHMACMD5\b|\b(?:MD5|SHA1)\s*\.\s*HashData\s*\(|\b(?:MD5|SHA1)\s*\.\s*Create\s*\(\s*\)|\bnew\s+(?:MD5|SHA1)(?:CryptoServiceProvider|Managed|Cng)\b")
_SIGN_WORD = re.compile(r"\b\w*(?:[sS]ignature|[sS]igned|Sign(?:Data|Hash)|Verify(?:Data|Hash)|[tT]oken|[sS]ecret|[aA]pi_?[kK]ey|Hmac|HMAC)\w*")
_NOT_SIGN = re.compile(r"[cC]ancellationToken|[sS]yntaxToken|JToken|TokenType")


def check_old_hash(ctx):
    """S10 check: MD5 / SHA-1 where forging matters; checksums and cache keys are left alone."""
    src = _src(ctx)
    for m in _OLD_HASH.finditer(src.flat):
        a, b, h = src.method(m.start())
        if _PASSWORD_FN.search(src.fn_name(m.start())):
            continue                       # cs-password-fast-hash
        text = _NOT_SIGN.sub(" ", src.flat[src.stmt_start(m.start()):src.expr_end(m.end() - 1, False)] + " "
                             + _ATTRIBUTE.sub(" ", h) + " " + src.flat[m.start():min(b, m.start() + 300)])
        if _SIGN_WORD.search(text) and not re.search(r"pwned|hibp|gravatar|etag", src.c[max(a, m.start() - 400):m.start() + 400], re.I):
            yield src.line(m.start()), None


# --- S11: secrets in configuration and logs --------------------------------

_JSON_KV = re.compile(r'"([^"\n]{1,100})"\s{0,8}:\s{0,8}"((?:[^"\\\n]|\\.){4,600})"')
_JSON_SECRET_KEY = re.compile(
    r"(?:^|[._:-]|(?<=[a-z]))(?:Password|Passwd|Pwd|Secret|ClientSecret|ApiSecret|Api[_-]?Key|SecretKey|JwtSecret|JwtKey"
    r"|SigningKey|PrivateKey|AccessKey|WebhookSecret|EncryptionKey|MasterKey)$", re.I
)
_JSON_KEY_FLAG = re.compile(r"^(?:Require|Allow|Enable|Disable|Use|Is|Has|Min|Max|Check|Reset|Forgot)", re.I)
_JSON_JWT_SECTION = re.compile(r'"(?:Jwt\w*|\w*Jwt|Token\w*|Auth\w*|Bearer|Encryption|AppSettings)"\s*:\s*\{', re.I)
_CONN_SECRET = re.compile(r"(?:^|;)\s*(?:Password|Pwd|AccountKey|SharedAccessKey|SharedSecretValue)\s*=\s*([^;\"\n]{3,200})", re.I)
_URL_SECRET = re.compile(r"^[a-z][a-z0-9+]{1,20}://[^:/@\s]{1,80}:([^@/\s]{3,120})@", re.I)
_CONN_LOCAL = re.compile(r"(?:localhost|127\.0\.0\.1|\(localdb\)|host\.docker\.internal)", re.I)
_PLACEHOLDER = re.compile(
    r"^(?:\$\{|\{|<|\[|%\w|#\{|__|@Microsoft\.KeyVault|\$\(|\*{3}|\.{3}|x{4}|-+$"
    r"|your[ _-]|change|replace|insert|enter[ _-]|put[ _-]|add[ _-]|todo\b|placeholder|example|dummy|sample|redacted|secret[: _]?here"
    r"|env[:.]|vault:|secret:|kv:|from[ _-]|set[ _-](?:in|via|by|with|from|me|this)|(?:use|see|stored|configured|overrid\w+|provided|injected)[ _-]"
    r"|X-|/|~/|\.{1,2}/|[A-Za-z]:\\|(?:true|false|null|none|disabled|enabled|required|optional|string|password|secret)$)"
    r"|\.(?:pem|pfx|key|crt|p12|txt)$|(?:[_ -]here|goes here)$", re.I
)
_DEV_SETTINGS = re.compile(r"\.(?:Development|Local|Test\w*|Example|Sample|Template)\.json$", re.I)


def check_appsettings_secret(ctx):
    """S11: a secret or a connection-string password in appsettings*.json."""
    local_file = bool(_DEV_SETTINGS.search(ctx.rel))
    lines = ctx.code_lines
    for i, line in enumerate(lines):
        for m in _JSON_KV.finditer(line):
            key, val = m.group(1), m.group(2).strip()
            conn = _CONN_SECRET.search(val) or _URL_SECRET.match(val)
            if conn:
                if not _PLACEHOLDER.search(conn.group(1).strip()) and not (local_file and _CONN_LOCAL.search(val)):
                    yield i + 1, "Password or key inside a connection string in appsettings JSON"
                    break
                continue
            if _PLACEHOLDER.search(val) or " " in val:
                continue
            named = _JSON_SECRET_KEY.search(key) and not _JSON_KEY_FLAG.match(key)
            if not named and key in ("Key", "Token") and len(val) >= 12:
                named = any(_JSON_JWT_SECTION.search(s) for s in lines[max(0, i - 6):i + 1])
            if named:
                yield i + 1, None
                break


_LOG_CALL = re.compile(
    r"\.\s*Log(?:Trace|Debug|Information|Warning|Error|Critical)?\s*\(|\b(?:_?\w{0,30}[lL]ogger|_?[lL]og)\s*\.\s*"
    r"(?:Verbose|Debug|Information|Info|Warn|Warning|Error|Fatal|Trace)\s*\(|\b(?:Console|Debug|Trace)\s*\.\s*Write(?:Line)?\s*\("
)
_LOG_EXTRA = frozenset(["authorization"])
_AUTH_HEADER = re.compile(r'\bHeaders\s*(?:\.\s*Authorization\b|\[\s*"(?:Authorization|Cookie|X-Api-Key)"\s*\])', re.I)
_CONN_NAME = re.compile(r"(?:connection_?string|conn_?str)$", re.I)
_NOT_STRING_TOKEN = re.compile(r"\b(?:CancellationToken|SyntaxToken|JToken|IToken|TokenKind|SyntaxKind|IChangeToken)\??\s+(\w+)|\b(?:Lexer|Tokenizer)\b")


def check_log_secret(ctx):
    src = _src(ctx)
    other = [m.group(1) for m in _NOT_STRING_TOKEN.finditer(src.flat)]
    for s, op, _close in src.calls(_LOG_CALL):
        for a, b in src.args(op):
            hit = False
            for lit, text, _x, _y in src.parts(a, b):
                name = text.strip()
                if lit or not (_PATH.match(name) or _AUTH_HEADER.search(name)):
                    continue
                name = name.replace(".ToString()", "")
                last = re.split(r"[.?!]+", name.strip("()?!"))[-1]
                if last in other or (_words(last) in (["token"], ["tokens"]) and None in other):
                    continue
                hit = hit or _is_secret(name, _LOG_EXTRA) or bool(_CONN_NAME.search(last)) or bool(_AUTH_HEADER.search(name))
            if hit:
                yield src.line(s), None
                break


check_sensitive_logging = _pattern_check(
    re.compile(r"\.\s*EnableSensitiveDataLogging\s*\(\s*(?:true\s*)?\)"),
    unless=lambda ctx, src, m: _near(ctx, ctx.line_of(m.start()), _DEV_WORD, 3))


# --- S13: size limits and regular expressions ------------------------------

_NO_BODY_LIMIT = re.compile(
    r"\bDisableRequestSizeLimit\b(?=[^;{}]{0,200}\])|\bMaxRequestBodySize\s*=\s*(?:null|(?:long|int|Int64|Int32)\.MaxValue)\b"
    r"|\bRequestSizeLimit\s*\(\s*(?:long|int|Int64|Int32)\.MaxValue|\bMultipartBodyLengthLimit\s*=\s*(?:long|int|Int64|Int32)\.MaxValue"
)
check_body_limit = _pattern_check(_NO_BODY_LIMIT, dev_ok=False)

_WEB_FILE = re.compile(
    r"\b(?:ApiController|ControllerBase|Controller|PageModel|HttpContext|IActionResult|IResult|Map(?:Get|Post|Put|Delete|Patch)|FromBody|FromQuery|AspNetCore)\b")
_REGEX_CALL = re.compile(r"\bnew\s+(?:System\.Text\.RegularExpressions\.)?Regex\s*\(|\bRegex\s*\.\s*(?:IsMatch|Match|Matches|Replace|Split|Count)\s*\(")
_REGEX_BOUNDED = re.compile(r"\bNonBacktracking\b|\bTimeSpan\b|timeout", re.I)
# a repeated group that holds nothing but repeats: (a+)+, (\\w+\\s?)*, (([a-z])+.)+; or ".*.*" side by side.
# (-[a-z]+)* is harmless: every round must consume the separator.
_ATOM = r"(?:\\[wdsWDS]|\[[^\[\]\n]{1,60}\]|\.|[a-zA-Z]|\([^()\n]{1,40}\))"
_NESTED_REPEAT = re.compile(
    r"\((?:\?:)?" + _ATOM + r"[*+](?:" + _ATOM + r"[?*]){0,3}\.?\)(?:[*+]|\{\d+,\})|\.[*+]\??\.[*+]")
_REGEX_ESCAPE = re.compile(r"\bRegex\s*\.\s*Escape\s*\(")


def check_regex_unbounded(ctx):
    if not _WEB_FILE.search(ctx.code):
        return
    src = _src(ctx)
    for s, op, close in src.calls(_REGEX_CALL):
        if _REGEX_BOUNDED.search(src.flat, op, close):
            continue
        args = src.args(op)
        k = 0 if src.flat[s:s + 3] == "new" else 1
        if len(args) <= k:
            continue
        a, b = args[k]
        x, y = src.trim(a, b)
        name = src.c[x:y]
        if _IDENT.match(name):
            decl = re.search(r"(?<![\w.])%s\s*=(?![=>])\s*" % re.escape(name), src.flat)
            if decl is not None:
                a, b = decl.end(), src.expr_end(decl.end())
        parts = src.parts(a, b)
        text = "".join(p[1] for p in parts if p[0])
        holes = [p for p in parts if not p[0] and not _is_constant(src, p[1]) and not _REGEX_ESCAPE.search(p[1])]
        if _NESTED_REPEAT.search(text):
            yield src.line(s), None
        elif any(_from_request(src, h[1], s) for h in holes):
            yield src.line(s), "Regex pattern taken from the request, no matchTimeout: the caller can hang a thread"


# --- S15: CORS, redirects, antiforgery, cookies ----------------------------

_ANY_ORIGIN = re.compile(
    r"\.\s*(?:AllowAnyOrigin\s*\(\s*\)|SetIsOriginAllowed\s*\(\s*(?:static\s+)?(?:\([^()\n]{0,60}\)|\w+)\s*=>\s*(?:\{\s*return\s+true\s*;\s*\}|true\b)\s*\))")
_WITH_CREDENTIALS = re.compile(r"\.\s*AllowCredentials\s*\(\s*\)|\bSupportsCredentials\s*=\s*true\b")
_ECHO_ORIGIN = re.compile(
    r'"?Access-?Control-?Allow-?Origin"?\s*(?:\]\s*=|=|,)\s*(?:\w+\.){0,3}Request\.Headers(?:\s*\[\s*"Origin"\s*\]|\.Origin\b)')


def check_cors(ctx):
    src = _src(ctx)
    for m in _ANY_ORIGIN.finditer(src.flat):
        a, b = 0, len(src.flat)
        for o in src.around(m.start()):          # the policy: the argument list or the block the chain stands in
            a, b = o, src.pair.get(o, b)
            break
        else:
            a, b = src.stmt_start(m.start()), src.expr_end(m.start(), False)
        if _WITH_CREDENTIALS.search(src.flat, a, b) and not _in_dev(src, m.start()):
            yield src.line(m.start()), None
    if re.search(r"Allow-?Credentials", ctx.code):
        for m in _ECHO_ORIGIN.finditer(ctx.code):
            yield ctx.line_of(m.start()), "CORS echoes the request's Origin together with credentials: any site can act as the user"


_REDIRECT = re.compile(r"(?:\b(?:Results|TypedResults|Response)\s*\.\s*|(?<![\w.]))Redirect(?:Permanent|PreserveMethod|PermanentPreserveMethod)?\s*\(")
_REDIRECT_NAME = re.compile(r"(?:return|redirect|callback|continue|next|dest\w*|target|goto|back)_?(?:to|url|uri|path)?$", re.I)
_REDIRECT_GUARD = re.compile(
    r"\bIsLocalUrl\s*\(|\bLocalRedirect\s*\(|\bUriKind\.Relative\b|\b\w*(?:[aA]llowed|[tT]rusted|[wW]hitelist|[vV]alidate|IsValid|IsSafe)\w*\s*[.(\[]|\.Host\s*(?:==|!=)|\bIsValidReturnUrl\w*")


def check_open_redirect(ctx):
    src = _src(ctx)
    for s, op, _close in src.calls(_REDIRECT):
        args = src.args(op)
        if not args:
            continue
        parts = src.parts(*args[0])
        first = [p for p in parts if not p[0] or p[1].strip()]
        if not first or first[0][0]:           # starts with fixed text: the host or the path is ours
            continue
        text = first[0][1]
        expr = re.split(r"\?\?", text)[0].strip().rstrip("!")
        if not _REQUEST.search(expr):
            if not _PATH.match(expr):
                continue
            named = _REDIRECT_NAME.search(re.split(r"[.?!]+", expr)[-1])
            root = re.split(r"[.?!]", expr)[0]
            if re.match(r"_|.*(?:options|settings|config)", root, re.I) or (not named and not _from_request(src, expr, s)):
                continue
            if root != expr and any(not _from_request(src, src.c[a:b], o) for o, a, b in src.assignments(root, s)[-1:]):
                continue                       # link.Target of a row that was loaded
            got = src.assignments(expr, s) if _IDENT.match(expr) else []
            if got and not any(_from_request(src, src.c[a:b], o) for o, a, b in got) and expr not in _request_names(src, s):
                continue                       # built here: Url.Action(...), a provider's checkout URL
        a, _b, _h = src.method(s)
        if _REDIRECT_GUARD.search(src.c[max(a, s - 2500):s]):
            continue
        yield src.line(s), None


_ANTIFORGERY_OFF = re.compile(r"\bIgnoreAntiforgeryToken(?:Attribute)?\b|\.\s*DisableAntiforgery\s*\(\s*\)")


def check_antiforgery(ctx):
    src = _src(ctx)
    for m in _ANTIFORGERY_OFF.finditer(src.flat):
        after = src.flat[m.end():m.end() + 400]
        if re.search(r"\bclass\s+Error\w*", after) or re.search(r"webhook|/hooks?/", src.c[max(0, m.start() - 300):m.end() + 300], re.I):
            continue          # the template's error page; a webhook checks a signature instead
        yield src.line(m.start()), None


_COOKIE_FLAG = re.compile(r"\b(?:HttpOnly|Secure)\s*=\s*false\b|\bCookieSecurePolicy\.None\b")
_AUTH_COOKIE = re.compile(r"\b(?:AddCookie|ConfigureApplicationCookie|ConfigureExternalCookie|AddSession|CookieAuthenticationOptions)\b"
                          r"|(?:auth|session|token|jwt|login|identity|(?<![a-z])sid(?![a-z])|\.AspNetCore)", re.I)
_JS_COOKIE = re.compile(r"xsrf|csrf|antiforgery|RequestToken|theme|culture|lang|consent", re.I)
_COOKIE_CTX = re.compile(r"\bCookie")
_COOKIE_APPEND = re.compile(r"\bCookies\s*\.\s*Append\s*\(")


def check_cookie_flags(ctx):
    src = _src(ctx)
    if not _COOKIE_CTX.search(src.flat):
        return
    seen = set()
    for m in _COOKIE_FLAG.finditer(src.flat):
        line = src.line(m.start())
        a = src.stmt_start(max(0, src.stmt_start(m.start()) - 1))
        around = src.c[max(a - 160, 0):m.end() + 200]
        if line in seen or _in_dev(src, m.start()) or _JS_COOKIE.search(around) or not _AUTH_COOKIE.search(around):
            continue
        seen.add(line)
        flag = "HttpOnly = false: any script on the page can read it" if m.group().startswith("HttpOnly") else "sent over plain HTTP"
        yield line, "Authentication cookie " + flag
    for s, op, close in src.calls(_COOKIE_APPEND):
        args = src.args(op)
        if len(args) < 2:
            continue
        what = src.c[args[0][0]:args[1][1]]
        if _JS_COOKIE.search(what) or not _AUTH_COOKIE.search(what) or src.line(s) in seen:
            continue
        opts = src.flat[args[2][0]:args[2][1]] if len(args) > 2 else ""
        if len(args) == 2 or ("new" in opts and "{" in opts and not re.search(r"\bHttpOnly\b", opts)):
            seen.add(src.line(s))
            yield src.line(s), "Authentication cookie appended without HttpOnly: the default lets scripts read it"


# --- S16: errors -----------------------------------------------------------

_DEV_PAGE = re.compile(r"\.\s*UseDeveloperExceptionPage\s*\(")
check_dev_page = _pattern_check(_DEV_PAGE)

_RESPONSE = re.compile(
    r"(?<![\w.])(?:this\s*\.\s*)?(?:BadRequest|StatusCode|Problem|Ok|Content|Json|NotFound|Conflict|UnprocessableEntity|Unauthorized)\s*\("
    r"|\b(?:Results|TypedResults)\s*\.\s*(?:Problem|BadRequest|StatusCode|Ok|Content|Text|Json|Conflict|NotFound|UnprocessableEntity)\s*\("
    r"|\bResponse\s*\.\s*Write(?:Async|AsJsonAsync)?\s*\(|\bnew\s+(?:Object|Json|Content|BadRequestObject|NotFoundObject|ConflictObject|OkObject)Result\s*\("
    r"|\bnew\s+(?:Validation)?ProblemDetails\b[^;(){}]{0,20}(?=\{)"
)
_DETAIL = re.compile(r"\b(\w+(?:\.Error)?)(?:[?!]?\.(?:InnerException|GetBaseException\(\)))?[?!]?\.(Message\b|ToString\s*\(\s*\)|StackTrace\b)")
_CATCH_HEAD = re.compile(r"\bcatch\s*\(\s*([\w.]+)(?:\s+(\w+))?\s*\)")
_BROAD = frozenset("""Exception SystemException ApplicationException AggregateException DbException SqlException NpgsqlException
MySqlException SqliteException DbUpdateException IOException HttpRequestException NullReferenceException InvalidOperationException
JsonException TaskCanceledException""".split())
_EXC_NAME = re.compile(r"^(?:ex|exc|exception)$|(?:^|\.)Error$")


def check_error_details(ctx):
    src = _src(ctx)
    seen = set()
    for m in _RESPONSE.finditer(src.flat):
        op = m.end() - 1 if src.flat[m.end() - 1] == "(" else m.end()
        close = src.pair.get(op)
        if close is None or close - op > 3000:
            continue
        last = src.args(op)[-1:] if src.flat[op] == "(" else []
        if last:                            # StatusCode(500, ex): the whole exception object
            x, y = src.trim(*last[0])
            caught = [_CATCH_HEAD.search(src.head(o)) for o in src.around(m.start()) if src.flat[o] == "{"]
            if any(c and c.group(2) and c.group(2) == src.flat[x:y] for c in caught) and src.line(x) not in seen:
                seen.add(src.line(x))
                yield src.line(x), None
        for d in _DETAIL.finditer(src.n, op, close):
            name, member = d.group(1), d.group(2)
            kind = None
            for o in src.around(m.start()):
                if src.flat[o] == "{":
                    h = _CATCH_HEAD.search(src.head(o))
                    if h and h.group(2) == name:
                        kind = h.group(1).split(".")[-1]
                        break
            if kind is None and not (_EXC_NAME.search(name) and ("." not in name or re.search(r"[Ff]eature|[Hh]andler", name + src.flat[max(0, d.start() - 60):d.start()]))):
                continue
            if kind is not None and kind not in _BROAD and member == "Message":
                continue            # a domain exception whose message was written for the caller
            line = src.line(d.start())
            if line in seen or _in_dev(src, d.start()) or _DEV_WORD.search(src.c[op:close]):
                continue
            seen.add(line)
            yield line, None


_EMPTY_CATCH = re.compile(r"\bcatch\s{0,120}(?:\(\s{0,20}(?:System\.)?Exception(?:\s{1,20}\w+)?\s{0,20}\)\s{0,120})?\{\s{0,300}\}")
_CLEANUP = re.compile(
    r"\.\s*(?:Dispose|DisposeAsync|Close|CloseAsync|Delete|Kill|Cancel|Abort|Release|Shutdown|Disconnect\w*|StopAsync|Stop|RollbackAsync|Rollback|Flush|Remove\w*|SetAttributes)\s*\(")
_CATCH_REASON = re.compile(r"\b[A-Za-z]{2,30}(?:\W{1,9}[A-Za-z]{2,30}){2}")


def check_empty_catch(ctx):
    src = _src(ctx)
    for m in _EMPTY_CATCH.finditer(src.flat):
        op = src.flat.find("{", m.start(), m.end())
        note = ctx.text[op:m.end() + 80].split("\n")
        note = "\n".join(note[:max(1, ctx.text.count("\n", op, m.end()) + 1)])
        if _CATCH_REASON.search(note):       # the comment gives the reason
            continue
        close = src.flat.rfind("}", max(0, m.start() - 200), m.start())
        body = src.opener.get(close)
        if body is not None:
            text = src.flat[body + 1:close]
            if text.count(";") <= 2 and _CLEANUP.search(text):
                continue                     # best-effort cleanup
        yield src.line(m.start()), None


# --- loops -----------------------------------------------------------------

_LOOP = re.compile(r"\b(await\s+)?(foreach|for|while)\s*\(")
_BATCHES = re.compile(r"\b\w*(?:[bB]atch|[cC]hunk|[pP]age|[aA]ttempt|[rR]etr(?:y|ies)|[mM]igration|[tT]able|[tT]enant)\w*\b")
_CONSUMER = re.compile(r"\b(?:ReadAllAsync|Consume\w*|Receive\w*|Subscribe\w*|GetConsumingEnumerable)\b")
_WORK_WHILE = re.compile(r"\.Read(?:Async)?\s*\(|\bTry(?:Dequeue|Pop|Take)\s*\(|\bMoveNext(?:Async)?\s*\(|\.Count\s*>\s*0")


def _loops(src):
    got = getattr(src, "loops", None)
    if got is None:
        got = src.loops = []
        for m in _LOOP.finditer(src.flat):
            close = src.pair.get(m.end() - 1)
            if close is None:
                continue
            a, b = src.body(close + 1)
            got.append((m.group(2), bool(m.group(1)), src.flat[m.end():close], a, b))
    return got


_STRING_DECL = r"\b(?:string|String|var)\s+%s\s*=\s*(?:string\.Empty|\$?@?\")|\b(?:string|String)\s+%s\s*[;,)]"
_PLUS_ASSIGN = re.compile(r"(?<![\w.])(\w+)\s*(?:\+=|=\s*(?=\w+\s*\+))\s*")


def check_string_in_loop(ctx):
    src = _src(ctx)
    seen = set()
    for _kind, _aw, _head, a, b in _loops(src):
        for m in _PLUS_ASSIGN.finditer(src.flat, a, min(b, a + 6000)):
            name = m.group(1)
            line = src.line(m.start())
            if line in seen or name in ("i", "sum", "total", "count"):
                continue
            if "+=" not in m.group() and not re.match(re.escape(name) + r"\s*\+", src.flat[m.end():m.end() + 80]):
                continue
            q = re.escape(name)
            decl = re.search(_STRING_DECL % (q, q), src.flat[max(0, a - 3000):a])
            if decl is None or re.search(r"\b(?:string|String|var)\s+%s\s*=" % q, src.flat[a:m.start()]):
                continue                 # not a string, or a new one in every round
            seen.add(line)
            yield line, None


_NEW_JSON = re.compile(r"\bnew\s+(?:System\.Text\.Json\.)?JsonSerializerOptions\b|\bJsonSerializerOptions\s+\w+\s*=\s*new\s*[({]")
_KEPT_TARGET = re.compile(r"^\s*(?:return\s+)?(?:this\.)?\w+\s*(?:\?\?)?=\s*$")     # assigned, not declared: a field
_JSON_KEPT = re.compile(r"\b(?:AddSingleton|Configure\w*|AddJsonOptions|Lazy)\b|\b(?:static|Default)\b[^;]{0,60}$")
_JSON_USED = re.compile(r"\.\s*(?:Serialize\w*|Deserialize\w*|\w*JsonAsync)" + _GENERIC)


def check_json_options(ctx):
    src = _src(ctx)
    if os.path.basename(ctx.rel).lower() in ("program.cs", "startup.cs"):
        return
    seen = set()
    for m in _NEW_JSON.finditer(src.flat):
        s = src.stmt_start(m.start())
        before = src.flat[s:m.start()]
        line = src.line(m.start())
        if line in seen or src.is_field(m.start()) or re.search(r"\bstatic\s+(?:readonly\s+)?[\w.?]+\s+\w+\s*(?:\{[^{}]*\}\s*)?=(?!>)", before):
            continue
        if _KEPT_TARGET.match(before) or _JSON_KEPT.search(before) or re.match(r"\s*return\s*$", before):
            continue                     # kept in a field, registered once, or a factory
        if not _JSON_USED.search(src.flat[s:src.method(m.start())[1]]):
            continue                     # built here, but not used here
        seen.add(line)
        yield line, None


# --- P6 / P7: EF Core ------------------------------------------------------

_SAVE = re.compile(r"\.\s*SaveChanges(?:Async)?\s*\(")
_QUERY_ASYNC = re.compile(
    r"\.\s*(?:FirstOrDefaultAsync|SingleOrDefaultAsync|FirstAsync|SingleAsync|FindAsync|ToListAsync|ToArrayAsync|CountAsync|AnyAsync|SumAsync|LoadAsync)" + _GENERIC
    + r"|\b_?(?:\w{0,40}(?:[rR]epository|[rR]epo))\s*\.\s*(?:Get|Find|Load|Fetch)\w{0,60}\s*\("
    + r"|\b_?(?:conn|connection|sqlConnection|dbConnection)\s*\.\s*(?:Query|Execute)\w{0,40}" + _GENERIC
)
_DB_NAME = r"(?<![\w.])(?:this\.)?(?:_?(?:\w{0,40}[dD]b|\w{0,40}[dD]bContext)|%s)\s*[?!]?\s*\.\s*(?:Set\s*<[\w.]{1,60}>\s*\(\s*\)|(?!%s)[A-Z]\w*\b)"
_NOT_SETS = r"ChangeTracker\b|Database\b|Entry\b|Model\b"
_DB_STRICT = re.compile(_DB_NAME % (r"_db", _NOT_SETS))
_DB_LOOSE = re.compile(_DB_NAME % (
    r"_?(?:context|ctx)",
    _NOT_SETS + r"|Request\b|Response\b|User\b|Items\b|HttpContext\b|Features\b|ModelState\b|Compilation\b|Arguments\b|Connection\b"))
_EF_FILE = re.compile(r"\bEntityFrameworkCore\b|\bDbSet\b|\bDbContext\b|\bSaveChanges|\bAsNoTracking\b|\bDbContext\b|\b\w{1,40}DbContext\s+_?\w+")
_SYNC_END = re.compile(r"\.\s*(?:FirstOrDefault|SingleOrDefault|First|Single|Find|ToList|ToArray|Count|Any|Sum)\s*\(")
_EVERY_N = re.compile(r"%|\bCount\s*(?:>=|==)|\bbatch\w*", re.I)


_LEAVES = re.compile(r";\s{0,80}(?:break|return)\b")


def _db_root(src):
    return _DB_LOOSE if _EF_FILE.search(src.flat) else _DB_STRICT


def check_query_in_loop(ctx):
    src = _src(ctx)
    if not re.search(r"\.\s*(?:SaveChanges|Query|Execute|Get|Find|Load|Fetch|First|Single|ToList|ToArray|Count|Any|Sum)", src.flat):
        return
    root = _db_root(src)
    seen = set()
    for kind, _aw, head, a, b in _loops(src):
        if _BATCHES.search(head) or _CONSUMER.search(head) or (kind == "while" and not _WORK_WHILE.search(head)) or not head.strip(" ;"):
            continue
        b = min(b, a + 8000)
        hits = [(m.start(), "SaveChanges in a loop: one transaction and round trip per item") for m in _SAVE.finditer(src.flat, a, b)]
        hits += [(m.start(), None) for m in _QUERY_ASYNC.finditer(src.flat, a, b)]
        for m in root.finditer(src.flat, a, b):
            e = _SYNC_END.search(src.flat, m.end(), src.expr_end(m.end(), False))
            if e and ".Local" not in src.flat[m.start():e.start()]:
                hits.append((e.start(), None))
        for off, message in hits:
            line = src.line(off)
            if line in seen:
                continue
            if message and _EVERY_N.search(src.flat[max(a, off - 160):off]):
                continue                   # every 500 rows
            if _LEAVES.match(src.flat, src.expr_end(off, False)):
                continue                   # the loop ends here
            seen.add(line)
            yield line, message


_INCLUDE = re.compile(r"\.\s*Include\s*\(")
_NOT_PLURAL = re.compile(r"(?:ss|us|is|as|os|Details?|Settings|Series|Status|Address|Metrics)$")


def check_includes(ctx):
    """P6: two or more collections loaded by one joined query."""
    src = _src(ctx)
    done = -1
    for s, op, close in src.calls(_INCLUDE):
        if s < done:
            continue
        a = src.stmt_start(s)
        done = src.expr_end(s, False)
        stmt = src.flat[a:done]
        if "AsSplitQuery" in stmt or "UseQuerySplittingBehavior" in src.flat:
            continue
        plural = []
        for m in _INCLUDE.finditer(src.flat, s, done):
            c = src.pair.get(m.end() - 1)
            if c is None:
                continue
            path = re.split(r"\.\s*(?:Where|OrderBy|OrderByDescending|Take)\s*\(", src.c[m.end():c])[0]
            last = re.findall(r"\w+", path)
            if last and last[-1].endswith("s") and not _NOT_PLURAL.search(last[-1]):
                plural.append(m.start())
        if len(plural) >= 2:
            yield src.line(plural[1]), None


_MATERIALIZE = re.compile(r"\.\s*(ToList|ToListAsync|ToArray|ToArrayAsync|AsEnumerable)\s*\(")
_NARROW_NEXT = re.compile(r"\s{0,120}(?:\)\s{0,120})?\.\s*(Where|OrderBy|OrderByDescending|Skip|Take|Count|Any|All|First|FirstOrDefault|Single|SingleOrDefault|Sum|Max|Min)\s*(?:\(|(?=\W))")
_NARROWED = re.compile(r"\.\s*(?:Where|Take|FromSql\w*|GroupBy|Find)\s*\(")
_REDUCES = frozenset("Skip Take Count Any First FirstOrDefault Single SingleOrDefault".split())


def _chain_start(src, off):
    """Start of the member chain that ends at off: db.Orders.Where(...)<off>."""
    f = src.flat
    i = off
    steps = 0
    while i > 0 and steps < 400:
        steps += 1
        ch = f[i - 1]
        if ch in ")]":
            o = src.opener.get(i - 1)
            if o is None:
                return i
            i = o
        elif ch == ">":
            m = re.search(r"<[\w.,<>? ]{1,80}>$", f[max(0, i - 90):i])
            if m is None:
                return i
            i -= len(m.group())
        elif ch.isalnum() or ch in "_.?!":
            i -= 1
        elif ch.isspace():
            j = i
            while j > 0 and f[j - 1].isspace():
                j -= 1
            if f[i:i + 1] != "." and f[j - 1:j] != ".":
                return i
            i = j
        else:
            return i
    return i


def check_materialize(ctx):
    src = _src(ctx)
    root = _db_root(src)
    for s, op, close in src.calls(_MATERIALIZE):
        m = _NARROW_NEXT.match(src.flat, close + 1)
        if m is None:
            continue
        chain = src.flat[_chain_start(src, s):s]
        if not root.match(chain):
            continue
        if _NARROWED.search(chain) and not (m.group(1) in _REDUCES and "AsEnumerable" not in src.flat[s:op]):
            continue                       # the database has filtered; the rest may not translate to SQL
        yield src.line(s), None


_COUNT_ANY = re.compile(r"\.\s*Count(?:Async)?\s*\(")
_COUNT_CMP = re.compile(r"\s{0,40}(?:\)\s{0,40})?(?:>\s*0\b|!=\s*0\b|==\s*0\b|>=\s*1\b)")


def check_count_any(ctx):
    src = _src(ctx)
    root = _db_root(src)
    for s, _op, close in src.calls(_COUNT_ANY):
        chain = src.flat[_chain_start(src, s):s] if _COUNT_CMP.match(src.flat, close + 1) else ""
        if root.match(chain) and ".Local" not in chain:
            yield src.line(s), None


check_lazy = _pattern_check(re.compile(r"\.\s*UseLazyLoadingProxies\s*\(\s*(?!false)"), dev_ok=False)


# --- P8: HttpClient --------------------------------------------------------

_NEW_CLIENT = re.compile(r"\bnew\s+(?:System\.Net\.Http\.)?HttpClient\s*[({]|\bHttpClient\s+\w+\s*=\s*new\s*[({]")
_STATIC_FIELD = re.compile(r"^\s*(?:\w+\s+){0,2}?static\s+(?:readonly\s+)?(?:[\w.?]+\s+\w+\s*=(?!>)|$)")
_CLIENT_KEPT = re.compile(r"\b(?:AddSingleton|AddScoped|AddTransient|AddHttpClient|Lazy)\b")


def check_new_httpclient(ctx):
    src = _src(ctx)
    startup = os.path.basename(ctx.rel).lower() in ("program.cs", "startup.cs")
    for m in _NEW_CLIENT.finditer(src.flat):
        s = src.stmt_start(m.start())
        before = src.flat[s:m.start()]
        disposed = re.search(r"\busing\b", before)
        if src.is_field(m.start()) or src.is_field(m.end() - 1) or _STATIC_FIELD.match(before):
            continue
        if _KEPT_TARGET.match(before) or _CLIENT_KEPT.search(before):
            continue                       # kept in a field, or registered
        if startup and not disposed:
            continue
        if "disposeHandler: false" in src.flat[m.start():m.end() + 200] or re.search(r"\bCreateClient\w*$", src.fn_name(m.start())):
            continue                       # the handler, and its sockets, are shared
        yield src.line(m.start()), None


# --- P9: async -------------------------------------------------------------

_TASK_CALL = re.compile(r"(?:Async|\bConfigureAwait|\bAsTask|\bTask\s*\.\s*(?:Run|WhenAll|WhenAny|Delay)|\bStartNew)(?:\s*<[\w ,.?<>\[\]]{1,80}>)?\s*$")
_RESULT = re.compile(r"\)\s*[!?]?\s*\.\s*Result\b(?!\s*(?:\(|=(?!=)))")
_GET_RESULT = re.compile(r"\.\s*GetAwaiter\s*\(\s*\)\s*\.\s*GetResult\s*\(")
_WAIT_CALL = re.compile(r"\)\s*[!?]?\s*\.\s*Wait\s*\(|\bTask\s*\.\s*Wait(?:All|Any)\s*\(")
_NAME_TASK = re.compile(r"(?<![\w.])(\w+)\s*\.\s*(Result\b(?!\s*(?:\(|=(?!=)))|Wait\s*\()")
_DONE = r"\bawait\s+%s\b|\bWhenA(?:ll|ny)\s*\([^;]{0,300}\b%s\b|\b%s\.IsCompleted"
_MAIN = re.compile(r"\bstatic\s+(?:int|void)\s+Main\s*\(")


def check_sync_over_async(ctx):
    if os.path.basename(ctx.rel).lower() == "program.cs":
        return
    src = _src(ctx)
    hits = set(m.start() for m in _GET_RESULT.finditer(src.flat))
    for rx in (_RESULT, _WAIT_CALL):
        for m in rx.finditer(src.flat):
            if src.flat[m.start()] != ")":
                hits.add(m.start())
                continue
            op = src.opener.get(m.start())
            if op is not None and _TASK_CALL.search(src.flat[max(0, op - 160):op]):
                hits.add(m.end() - 1)
    for m in _NAME_TASK.finditer(src.flat):
        name = m.group(1)
        got = src.assignments(name, m.start())[-1:]
        if not got:
            continue
        value = src.flat[got[0][1]:got[0][2]].rstrip()
        op = src.opener.get(got[0][1] + len(value) - 1) if value.endswith(")") else None
        if op is None or value.lstrip().startswith("await") or not _TASK_CALL.search(src.flat[max(0, op - 160):op]):
            continue
        q = re.escape(name)
        if not re.search(_DONE % (q, q, q), src.flat[got[0][2]:m.start()]):
            hits.add(m.start())
    seen = set()
    for off in sorted(hits):
        line = src.line(off)
        if line not in seen and not _MAIN.search(src.method(off)[2]):
            seen.add(line)
            yield line, None


_ASYNC_HEAD = re.compile(r"\basync\s+(?:(?:static|override|virtual|sealed|partial|unsafe)\s+){0,3}(?:(?:Task|ValueTask|IAsyncEnumerable|void)\b[\w<>\[\],.?() ]{0,120}?\s\w+(?:\s{0,3}<[\w ,]{1,60}>)?\s{0,9})?\(|\basync\s+\w+\s*=>")
_AFTER_PARAMS = re.compile(r"\s*(?:where\b[^{};=]{0,200})?(=>)?\s*")
_SLEEP = re.compile(r"\bThread\s*\.\s*Sleep\s*\(")
_OWN_THREAD = re.compile(r"\bnew\s+Thread\s*$|\bLongRunning\b")


def _async_bodies(src):
    for m in _ASYNC_HEAD.finditer(src.flat):
        end = m.end()
        if src.flat[end - 1] == "(":
            close = src.pair.get(end - 1)
            if close is None:
                continue
            end = _AFTER_PARAMS.match(src.flat, close + 1).end()
        yield src.body(end)


def check_sleep_in_async(ctx):
    src = _src(ctx)
    if not _SLEEP.search(src.flat):
        return
    spans = list(_async_bodies(src))
    for m in _SLEEP.finditer(src.flat):
        if not any(a <= m.start() <= b for a, b in spans):
            continue
        if any(src.flat[o] == "(" and _OWN_THREAD.search(src.flat[max(0, o - 40):o]) for o in src.around(m.start())):
            continue
        yield src.line(m.start()), None


_ASYNC_VOID = re.compile(r"\basync\s+(?:static\s+|new\s+|partial\s+)?void\s+([\w.]+)\s*(?:<[\w ,]{1,60}>\s*)?\(")
_EVENT_PARAM = re.compile(r"EventArgs\b|\b(?:object|Object)\??\s+(?:sender|s|_)\b|\bArgs\b")
_FRAMEWORK_VOID = re.compile(r"^(?:Execute|OnNavigatedTo|OnNavigatedFrom|OnAppearing|OnDisappearing|OnStart|OnStartup|OnLaunched|ApplyQueryAttributes)$|\.Execute$")
_UNITY = re.compile(r"\bUnityEngine\b|\bMonoBehaviour\b")


def check_async_void(ctx):
    src = _src(ctx)
    if _UNITY.search(src.flat):
        return
    for m in _ASYNC_VOID.finditer(src.flat):
        close = src.pair.get(m.end() - 1)
        if close is None or _EVENT_PARAM.search(src.flat, m.end(), close) or _FRAMEWORK_VOID.search(m.group(1)):
            continue
        if re.search(r"\boverride\b", src.flat[src.stmt_start(m.start()):m.start()]):
            continue                       # the base class fixes the return type
        # += Handler, or a delegate that wants void
        if re.search(r"\+=\s*%s\b" % re.escape(m.group(1)), src.flat):
            continue
        yield src.line(m.start()), None


_FOREACH_CALL = re.compile(r"\.\s*ForEach\s*\(|\bParallel\s*\.\s*(?:ForEach|For|Invoke)" + _GENERIC)
_ASYNC_LAMBDA = re.compile(r"\s{0,80}(?:static\s+)?async\b(?:\s*\(|\s+\w+\s*=>)")


def check_async_foreach(ctx):
    src = _src(ctx)
    for s, op, _close in src.calls(_FOREACH_CALL):
        if any(_ASYNC_LAMBDA.match(src.flat, a, b) for a, b in src.args(op)):
            yield src.line(s), None


_WHEN_ALL = re.compile(r"\bTask\s*\.\s*WhenAll" + _GENERIC)
_FAN_SOURCE = re.compile(r"(?<![\w.])[\w.]{1,100}(?:\([^()]{0,80}\))?\s*\.\s*Select\s*\(")
_IO_CALL = re.compile(r"\basync\b|Async\b")
_BOUNDED = re.compile(r"\bSemaphoreSlim\b|\bWaitAsync\b|\.\s*(?:Chunk|Take)\s*\(|\bMaxDegreeOfParallelism\b|\bRateLimiter\b|\bBulkhead\w*|\bConcurrencyLimiter\b", re.I)


def check_when_all(ctx):
    src = _src(ctx)
    bounded = {}
    for s, op, close in src.calls(_WHEN_ALL):
        args = src.args(op)
        if len(args) != 1:
            continue
        a, b = src.trim(*args[0])
        value = src.flat[a:b]
        if _IDENT.match(value):
            got = src.assignments(value, s)
            if not got:
                continue
            value = src.flat[got[-1][1]:got[-1][2]]
        m = _FAN_SOURCE.match(value.lstrip())
        if m is None or not _IO_CALL.search(value):
            continue
        x, y, _h = src.method(s)
        if x not in bounded:
            bounded[x] = _BOUNDED.search(src.flat, x, min(y, x + 8000)) is not None
        if bounded[x] or any(p <= s <= q and _BATCHES.search(h) for _k, _w, h, p, q in _loops(src)):
            continue
        yield src.line(s), None


# --- P16: log templates ----------------------------------------------------

_LOG_TEMPLATE = re.compile(
    r"\.\s*Log(?:Trace|Debug|Information|Warning|Error|Critical)\s*\(|\b(?:_?\w{0,30}[lL]ogger|_?[lL]og)\s*\.\s*"
    r"(?:Verbose|Debug|Information|Info|Warn|Warning|Error|Fatal|Trace)\s*\(")


def check_log_interpolated(ctx):
    src = _src(ctx)
    for s, op, _close in src.calls(_LOG_TEMPLATE):
        for a, b in src.args(op)[:3]:
            parts = src.parts(a, b)
            if not any(p[0] for p in parts):
                continue                   # an exception or an event id comes before the template
            if any(not p[0] and not _is_constant(src, p[1]) for p in parts):
                yield src.line(s), None
            break


# --- rules -----------------------------------------------------------------

_CS = ["csharp"]
_CS_RAZOR = ["csharp", "razor"]
_SETTINGS_JSON = r"(?:^|/)appsettings(?:\.[^/]+)?\.json$"

RULES = [
    # ---------------------------------------------------------------- S1 ---
    {
        "id": "cs-ef-raw-sql",
        "rule": "S1",
        "level": "fix",
        "langs": _CS,
        "check": _sql_rule("ef"),
        "message": "SQL text built with a value spliced in (EF Core *Raw method): SQL injection",
        "fix": 'FromSql($"..."), ExecuteSqlAsync($"...") or SqlQuery<T>($"...") bind each {value}; with the *Raw methods write {0} and pass the value',
        "ref": REF,
        "bad": [
            'var rows = await db.Orders.FromSqlRaw($"SELECT * FROM orders WHERE status = \'{status}\'").ToListAsync(ct);\n',
            'await db.Database.ExecuteSqlRawAsync("DELETE FROM sessions WHERE user_id = " + userId, ct);\n',
            'var totals = await db.Database.SqlQueryRaw<decimal>($"SELECT total FROM orders WHERE id = {id}").ToListAsync(ct);\n',
            'var rows = db.Users.FromSqlRaw(string.Format("SELECT * FROM users WHERE email = \'{0}\'", email)).ToList();\n',
            '''
            public async Task<List<User>> Search(string term)
            {
                var sql = $"SELECT * FROM Users WHERE Name LIKE '%{term}%'";
                return await _context.Users.FromSqlRaw(sql).ToListAsync();
            }
            ''',
            '''
            await _context.Database
                .ExecuteSqlRawAsync(
                    $@"UPDATE Accounts
                       SET Balance = Balance - {amount}
                       WHERE Id = {accountId}");
            ''',
            'var r = db.Reports.FromSqlRaw($"EXEC dbo.GetReport \'{name}\', {year}").AsEnumerable();\n',
        ],
        "good": [
            'var rows = await db.Orders.FromSql($"SELECT * FROM orders WHERE status = {status}").ToListAsync(ct);\n',
            'var rows = await db.Orders.FromSqlRaw("SELECT * FROM orders WHERE status = {0}", status).ToListAsync(ct);\n',
            'await db.Database.ExecuteSqlAsync($"DELETE FROM sessions WHERE user_id = {userId}", ct);\n',
            'var totals = await db.Database.SqlQuery<decimal>($"SELECT total FROM orders WHERE id = {id}").ToListAsync(ct);\n',
            'var rows = await db.Orders.FromSqlRaw("SELECT * " + "FROM orders WHERE status = {0}", status).ToListAsync(ct);\n',
            '''
            private const string Table = "audit_log";
            public Task Purge(DateTime cutoff) =>
                _db.Database.ExecuteSqlRawAsync($"DELETE FROM {Table} WHERE created_at < {{0}}", cutoff);
            ''',
            '''
            var names = string.Join(", ", ids.Select((_, i) => $"@p{i}"));
            var rows = db.Orders.FromSqlRaw($"SELECT * FROM orders WHERE id IN ({names})", parameters).ToList();
            ''',
        ],
    },
    {
        "id": "cs-sql-command-concat",
        "rule": "S1",
        "level": "fix",
        "langs": _CS,
        "check": _sql_rule("value"),
        "message": "SQL text built with a value spliced in ($\"...\", + or string.Format): SQL injection",
        "fix": 'constant SQL with @id: cmd.Parameters.Add(new SqlParameter("@id", SqlDbType.BigInt) { Value = id }); Dapper: QueryAsync<T>(sql, new { id })',
        "ref": REF,
        "bad": [
            'using var cmd = new SqlCommand($"SELECT * FROM users WHERE email = \'{email}\'", conn);\n',
            'cmd.CommandText = "DELETE FROM tokens WHERE token = \'" + token + "\'";\n',
            'var user = await conn.QueryFirstOrDefaultAsync<User>($"SELECT * FROM users WHERE id = {userId}");\n',
            'var sql = string.Format("UPDATE accounts SET balance = {0} WHERE id = {1}", amount, accountId);\n',
            '''
            public User? Find(string email)
            {
                string query = "SELECT * FROM Users WHERE Email = '" + email + "'";
                using var command = new SqlCommand(query, _connection);
                return Read(command);
            }
            ''',
            '''
            var command = connection.CreateCommand();
            command.CommandText =
            $@"
                SELECT name
                FROM user
                WHERE id = {id}
            ";
            ''',
            '''
            var sql = "SELECT * FROM products WHERE 1 = 1";
            if (name != null) sql += $" AND name LIKE '%{name}%'";
            var rows = await connection.QueryAsync<Product>(sql);
            ''',
            'using var cmd = new NpgsqlCommand { Connection = conn, CommandText = $"DELETE FROM carts WHERE owner = \'{owner}\'" };\n',
            'SqlCommand cmd = new("SELECT id FROM users WHERE name = \'" + name + "\'", conn);\n',
            'sb.Append($" AND city = \'{filter.City}\'");\n',
            'var q = new QueryDefinition($"SELECT * FROM c WHERE c.userId = \'{userId}\'");\n',
            'var users = db.Database.SqlQuery<User>("SELECT * FROM Users WHERE Name = \'" + name + "\'").ToList();\n',
            '''
            var orders = await _connection.QueryAsync<Order, Customer, Order>(
                sql: $"""
                      SELECT o.*, c.* FROM orders o JOIN customers c ON c.id = o.customer_id
                      WHERE o.status = '{status}'
                      """,
                map: (o, c) => o);
            ''',
        ],
        "good": [
            'using var cmd = new SqlCommand("SELECT * FROM users WHERE email = @email", conn);\ncmd.Parameters.AddWithValue("@email", email);\n',
            'cmd.CommandText = "DELETE FROM tokens WHERE token = @token";\n',
            'var user = await conn.QueryFirstOrDefaultAsync<User>("SELECT * FROM users WHERE id = @Id", new { Id = userId });\n',
            'var msg = string.Format("Updated {0} records for {1}", count, name);\n',
            'if (!AllowedColumns.TryGetValue(sortKey, out var col)) return BadRequest();\nvar rows = await conn.QueryAsync<Order>($"SELECT id FROM orders ORDER BY {col}");\n',
            '''
            var sql = "SELECT * FROM products WHERE 1 = 1";
            if (name != null) sql += " AND name LIKE @name";
            sql += " ORDER BY id LIMIT @take";
            var rows = await connection.QueryAsync<Product>(sql, new { name = $"%{name}%", take });
            ''',
            '''
            const string Columns = "id, name, price";
            var row = await conn.QuerySingleAsync<Product>($"SELECT {Columns} FROM products WHERE id = @id", new { id });
            ''',
            'var label = string.Format("Select {0} from the list", itemName);\n',
            'await policy.ExecuteAsync(() => client.GetAsync($"/orders/{id}"));\n',
            '_logger.LogError($"DELETE FROM carts failed for {owner}");\n',
            'cmd.CommandText = $"INSERT INTO items (id, name) VALUES (@id{i}, @name{i})";\n',
            '''
            var names = ids.Select((_, i) => $"@p{i}").ToArray();
            using var cmd = new NpgsqlCommand($"SELECT sku FROM lines WHERE order_id IN ({string.Join(", ", names)})", conn);
            ''',
            'cmd.CommandText = $"SELECT * FROM jobs WHERE state = {(int)JobState.Ready}";\n',
        ],
    },
    {
        "id": "cs-sql-dynamic-name",
        "rule": "S1",
        "level": "check",
        "langs": _CS,
        "check": _sql_rule("name"),
        "message": "A variable supplies a table, column or sort name in SQL and no allowlist is in sight",
        "fix": 'map the key to a fixed name first: if (!Columns.TryGetValue(key, out var col)) return BadRequest(); names cannot be parameters',
        "ref": REF,
        "bad": [
            'var rows = await conn.QueryAsync<Order>($"SELECT id, total FROM orders ORDER BY {sortBy} {dir}");\n',
            'var rows = db.Orders.FromSqlRaw("SELECT * FROM orders ORDER BY " + sort).ToList();\n',
            '''
            var sql = $"SELECT * FROM {table} WHERE id = @id";
            using var cmd = new NpgsqlCommand(sql, conn);
            ''',
            'cmd.CommandText = "TRUNCATE TABLE " + tableName;\n',
        ],
        "good": [
            '''
            var direction = desc ? "DESC" : "ASC";
            var rows = await conn.QueryAsync<Order>($"SELECT id FROM orders ORDER BY id {direction}");
            ''',
            '''
            var column = sort switch { "name" => "name", "price" => "price_cents", _ => "id" };
            var rows = await conn.QueryAsync<Order>($"SELECT id FROM orders ORDER BY {column}");
            ''',
            'var rows = await conn.QueryAsync<Row>($"SELECT * FROM {TableName} WHERE id = @id", new { id });\n',
            'var rows = await conn.QueryAsync<Row>($"SELECT * FROM {_options.Schema}.orders WHERE id = @id", new { id });\n',
            '''
            if (!AllowedTables.Contains(table)) throw new ArgumentException(nameof(table));
            cmd.CommandText = $"SELECT count(*) FROM {table}";
            ''',
        ],
    },
    {
        "id": "cs-shell-command",
        "rule": "S1",
        "level": "fix",
        "langs": _CS,
        "check": check_shell_command,
        "message": "Shell command line built from a value (sh -c, cmd /c, powershell): command injection",
        "fix": 'start the program itself: new ProcessStartInfo("/usr/bin/ffmpeg") { UseShellExecute = false } and psi.ArgumentList.Add(value) for each value',
        "ref": REF,
        "bad": [
            'Process.Start("/bin/sh", $"-c \\"ffmpeg -i {inputPath} out.mp4\\"");\n',
            'Process.Start("cmd.exe", "/c dir " + folder);\n',
            '''
            var process = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = "/bin/bash",
                    Arguments = $"-c \\"{escapedArgs}\\"",
                    RedirectStandardOutput = true,
                }
            };
            ''',
            'var psi = new ProcessStartInfo("powershell.exe", $"-NoProfile -Command Get-Item {path}") { UseShellExecute = false };\n',
            '''
            var args = "/c ping -n 1 " + host;
            using var p = Process.Start(new ProcessStartInfo("cmd", args));
            ''',
        ],
        "good": [
            'var psi = new ProcessStartInfo("/usr/bin/ffmpeg") { UseShellExecute = false };\npsi.ArgumentList.Add("-i");\npsi.ArgumentList.Add(inputPath);\nProcess.Start(psi);\n',
            'Process.Start("/bin/sh", "-c \\"uptime\\"");\n',
            'Process.Start("git", $"clone {url}");\n',
            'await RunShellAsync("cmd.exe", "/c " + command);\n',
        ],
    },
    {
        "id": "cs-process-arguments",
        "rule": "S1",
        "level": "check",
        "langs": _CS,
        "check": check_process_arguments,
        "message": "Process arguments built as one string: a value with a space or a quote becomes extra arguments",
        "fix": 'psi.ArgumentList.Add(value) once per argument, with "--" before values that may start with "-"; UseShellExecute = false',
        "ref": REF,
        "bad": [
            'Process.Start("git", $"clone {url}");\n',
            '''
            var psi = new ProcessStartInfo
            {
                FileName = "ffmpeg",
                Arguments = $"-i {inputPath} -vf scale={width}:-1 {outputPath}",
                UseShellExecute = false,
            };
            ''',
            'var psi = new ProcessStartInfo(userTarget) { UseShellExecute = true };\nProcess.Start(psi);\n',
            'process.StartInfo.FileName = "convert";\nprocess.StartInfo.Arguments = "\\"" + source + "\\" out.png";\n',
        ],
        "good": [
            'Process.Start("dotnet", "--version");\n',
            'var psi = new ProcessStartInfo("https://example.com") { UseShellExecute = true };\nProcess.Start(psi);\n',
            'var psi = new ProcessStartInfo("git") { UseShellExecute = false };\npsi.ArgumentList.Add("clone");\npsi.ArgumentList.Add(url);\n',
            'var command = new ToolCommand { Arguments = $"{name} {value}" };\n',
            'throw new InvalidOperationException($"Process.Start failed for {name}");\n',
        ],
    },
    {
        "id": "cs-code-eval",
        "rule": "S1",
        "level": "fix",
        "langs": _CS_RAZOR,
        "check": check_code_eval,
        "message": "A string that is not a literal is compiled and run as C#",
        "fix": 'parse the input into your own expression type and evaluate that; for JS interop call a named function: InvokeVoidAsync("app.show", value)',
        "ref": REF,
        "bad": [
            "var result = await CSharpScript.EvaluateAsync(request.Formula);\n",
            "var value = await CSharpScript.EvaluateAsync<decimal>(formula, ScriptOptions.Default);\n",
            'await JS.InvokeVoidAsync("eval", $"document.title = \'{Title}\'");\n',
            "var script = CSharpScript.Create<bool>(rule.Expression, globalsType: typeof(RuleGlobals));\n",
        ],
        "good": [
            'var two = await CSharpScript.EvaluateAsync<int>("1 + 1");\n',
            'await JS.InvokeVoidAsync("app.setTitle", Title);\n',
            "var result = await evaluator.EvaluateAsync(request.Formula);\n",
            'await JS.InvokeVoidAsync("eval", "window.scrollTo(0, 0)");\n',
        ],
    },
    # ---------------------------------------------------------------- S3 ---
    {
        "id": "cs-html-raw-untrusted",
        "rule": "S3",
        "level": "fix",
        "langs": _CS_RAZOR,
        "check": check_html_raw_untrusted,
        "message": "View-model or request data written as raw HTML: cross-site scripting (XSS)",
        "fix": "write @Model.Value and let Razor encode it; when HTML is the feature: Html.Raw(_sanitizer.Sanitize(x)) with Ganss.Xss.HtmlSanitizer",
        "ref": REF,
        "bad": [
            "var body = Html.Raw(Model.Bio);\n",
            "var notice = new HtmlString(ViewBag.Message);\n",
            'await Response.WriteAsync("Hello " + Request.Query["name"]);\n',
            'var s = Html.Raw($"<b>{Model.Title}</b>");\n',
            "var data = Html.Raw(JsonConvert.SerializeObject(Model.Items));\n",
            'Response.Write("<h1>" + Request["title"] + "</h1>");\n',
            "var t = Html.Raw(ViewData[\"Title\"]);\n",
        ],
        "good": [
            'var icon = Html.Raw("<span class=\\"icon\\"></span>");\n',
            "var safe = Html.Raw(_htmlSanitizer.Sanitize(Model.Bio));\n",
            'await Response.WriteAsync(HtmlEncoder.Default.Encode(Request.Query["name"].ToString()));\n',
            'await Response.WriteAsync("OK");\n',
            'var attr = Html.Raw(Model.IsActive ? "checked" : "");\n',
            'var sel = Html.Raw(Model.Selected == item.Id ? "selected" : string.Empty);\n',
            "var json = Html.Raw(Json.Serialize(Model.Items));\n",
            "var json = Html.Raw(JsonSerializer.Serialize(Model));\n",
            'Response.ContentType = "text/plain";\nawait Response.WriteAsync(Request.Query["hub.challenge"]);\n',
        ],
    },
    {
        "id": "cs-html-raw-markup",
        "rule": "S3",
        "level": "check",
        "langs": _CS_RAZOR,
        "check": check_html_raw_markup,
        "message": "A variable is written as raw HTML: Razor / Blazor encoding is off for it",
        "fix": "write @value and let Razor encode it, or sanitize first: (MarkupString)_sanitizer.Sanitize(html) with Ganss.Xss.HtmlSanitizer",
        "ref": REF,
        "bad": [
            "var frag = Html.Raw(articleHtml);\n",
            "var html = (MarkupString)comment.Body;\n",
            "return new MarkupString(renderedMarkdown);\n",
            "public MarkupString Render(string md) => (MarkupString) Markdown.ToHtml(md, _pipeline);\n",
            'output.Content.SetHtmlContent($"<a href=\\"{Url}\\">{Title}</a>");\n',
            'app.MapGet("/hi/{name}", (string name) => Results.Content($"<h1>Hello {name}</h1>", "text/html"));\n',
        ],
        "good": [
            'var icon = Html.Raw("<b>Notice</b>");\n',
            "var star = (MarkupString)Icons.Star;\n",
            "var safe = (MarkupString)_htmlSanitizer.Sanitize(comment.Body);\n",
            'var ok = new MarkupString("<span>OK</span>");\n',
            "var encoded = HtmlEncoder.Default.Encode(comment.Body);\n",
            "var clean = _sanitizer.Sanitize(post.Html);\nvar html = Html.Raw(clean);\n",
            'var css = open ? "is-open" : "is-closed";\nvar html = new HtmlString(css);\n',
            "output.Content.SetHtmlContent(innerBuilder);\n",
            'return Results.Content(csv, "text/csv");\n',
            'return Content($"<h1>{HtmlEncoder.Default.Encode(name)}</h1>", "text/html");\n',
        ],
    },
    # ---------------------------------------------------------------- S4 ---
    {
        "id": "cs-unsafe-deserializer",
        "rule": "S4",
        "level": "fix",
        "langs": _CS,
        "check": check_formatter,
        "message": "This formatter creates any .NET type named in the payload: remote code execution",
        "fix": "JsonSerializer.Deserialize<T>(json) from System.Text.Json; polymorphism with [JsonPolymorphic] and [JsonDerivedType]; no SimpleTypeResolver",
        "ref": REF,
        "bad": [
            "var bf = new BinaryFormatter();\nvar obj = bf.Deserialize(stream);\n",
            "var ser = new JavaScriptSerializer(new SimpleTypeResolver());\n",
            "BinaryFormatter formatter = new();\n",
            "IFormatter formatter = new System.Runtime.Serialization.Formatters.Binary.BinaryFormatter();\n",
            "return (Session)new LosFormatter().Deserialize(cookie.Value);\n",
        ],
        "good": [
            "var dto = JsonSerializer.Deserialize<OrderDto>(body);\n",
            '// Never use new BinaryFormatter()\nvar name = nameof(BinaryFormatter);\n',
            "if (formatter is BinaryFormatter) throw new NotSupportedException();\n",
            "var ser = new JavaScriptSerializer();\n",
            "var bf = new BinaryFormatterMigrationReport();\n",
        ],
    },
    {
        "id": "cs-type-name-handling",
        "rule": "S4",
        "level": "fix",
        "langs": _CS,
        "check": check_type_names,
        "message": "TypeNameHandling lets the \"$type\" field in the JSON choose the .NET type: remote code execution",
        "fix": "leave TypeNameHandling.None (the default); for subtypes use System.Text.Json [JsonPolymorphic] + [JsonDerivedType(typeof(T), \"name\")]",
        "ref": REF,
        "bad": [
            "var obj = JsonConvert.DeserializeObject<object>(body, new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All });\n",
            "JsonConvert.DefaultSettings = () => new JsonSerializerSettings\n{\n    TypeNameHandling = Newtonsoft.Json.TypeNameHandling.Auto,\n};\n",
            "services.AddControllers().AddNewtonsoftJson(o => o.SerializerSettings.TypeNameHandling = TypeNameHandling.Objects);\n",
        ],
        "good": [
            "var obj = JsonConvert.DeserializeObject<OrderDto>(body, new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.None });\n",
            "// TypeNameHandling.All is forbidden here\nvar s = new JsonSerializerSettings();\n",
            "if (settings.TypeNameHandling == TypeNameHandling.All) throw new InvalidOperationException();\n",
            "var s = new JsonSerializerSettings\n{\n    TypeNameHandling = TypeNameHandling.Auto,\n    SerializationBinder = new KnownTypesBinder(),\n};\n",
        ],
    },
    {
        "id": "cs-xml-dtd",
        "rule": "S4",
        "level": "fix",
        "langs": _CS,
        "check": check_xml_dtd,
        "message": "XML parser accepts DTDs or fetches external entities: XXE (file read, SSRF) and entity bombs",
        "fix": "new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = 1_000_000 }",
        "ref": REF,
        "bad": [
            "var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse, XmlResolver = new XmlUrlResolver() };\n",
            "var settings = new XmlReaderSettings();\nsettings.DtdProcessing = DtdProcessing.Parse;\n",
            "var doc = new XmlDocument();\ndoc.XmlResolver = new XmlUrlResolver();\ndoc.Load(stream);\n",
        ],
        "good": [
            "var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = 1_000_000 };\n",
            "var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Ignore };\n",
            "var doc = new XmlDocument { XmlResolver = null };\n",
            "var settings = new XmlReaderSettings\n{\n    DtdProcessing = DtdProcessing.Parse,\n    XmlResolver = null,\n    MaxCharactersFromEntities = 1024,\n};\n",
        ],
    },
    # ---------------------------------------------------------------- S5 ---
    {
        "id": "cs-upload-filename",
        "rule": "S5",
        "level": "fix",
        "langs": _CS_RAZOR,
        "check": check_upload_filename,
        "message": "The client's upload file name is used in a path: path traversal, overwritten files",
        "fix": 'name the file yourself: RandomNumberGenerator.GetHexString(32) + ".png" (extension from an allowlist); keep FileName for display only',
        "ref": REF,
        "bad": [
            "public async Task SaveAsync(IFormFile file) {\n    var path = Path.Combine(_uploadRoot, file.FileName);\n}\n",
            '''
            public async Task<IActionResult> Upload(IFormFile avatar)
            {
                var fileName = avatar.FileName;
                var target = Path.Combine(_env.WebRootPath, "uploads", fileName);
                await using var stream = System.IO.File.Create(target);
                await avatar.CopyToAsync(stream);
                return Ok();
            }
            ''',
            '''
            foreach (var f in Request.Form.Files)
            {
                using var fs = new FileStream(root + "/" + upload.FileName, FileMode.Create);
            }
            ''',
            '''
            public string Store(IFormFile file)
            {
                var name = Path.GetFileName(file.FileName);
                return Path.Combine(_root, name);
            }
            ''',
            '''
            private async Task Load(IBrowserFile file)
            {
                var path = Path.Combine(Env.ContentRootPath, "unsafe_uploads", file.Name);
            }
            ''',
            'public void Save(IFormFile file) {\n    var p = Path.Combine(_root, Guid.NewGuid() + "_" + file.FileName);\n}\n',
        ],
        "good": [
            'public async Task SaveAsync(IFormFile file) {\n    var name = RandomNumberGenerator.GetHexString(32, lowercase: true) + ".png";\n    var path = Path.Join(_uploadRoot, name);\n}\n',
            'public void Save(IFormFile file) {\n    var path = Path.Combine(_root, $"{Guid.NewGuid()}{Path.GetExtension(file.FileName)}");\n}\n',
            'public void Save(IFormFile file) {\n    _logger.LogInformation("Received {Name}", file.FileName);\n    var ext = Path.GetExtension(file.FileName);\n}\n',
            'var info = FileVersionInfo.GetVersionInfo(path);\nvar p = Path.Combine(dir, info.FileName);\n',
            '''
            public string Store(IFormFile file)
            {
                var full = Path.GetFullPath(Path.Join(_root, file.FileName));
                if (!full.StartsWith(_root + Path.DirectorySeparatorChar)) throw new UnauthorizedAccessException();
                return full;
            }
            ''',
            'public void Save(IFormFile file, StoredBlob blob) {\n    var path = Path.Combine(_root, blob.FileName);\n}\n',
            'public void Save(IFormFile file) {\n    var ext = Path.GetExtension(file.FileName).ToLowerInvariant();\n    var name = $"{Guid.NewGuid():N}{ext}";\n    var path = Path.Combine(_root, name);\n}\n',
        ],
    },
    {
        "id": "cs-zip-slip",
        "rule": "S5",
        "level": "fix",
        "langs": _CS,
        "check": check_zip_slip,
        "message": "Archive entry name joined into a path with no containment check: zip slip",
        "fix": "ZipFile.ExtractToDirectory(zip, dir) refuses such entries; else full = Path.GetFullPath(Path.Join(dir, name)) and full.StartsWith(dir + separator)",
        "ref": REF,
        "bad": [
            "using var archive = ZipFile.OpenRead(zipPath);\nforeach (var entry in archive.Entries) {\n    entry.ExtractToFile(Path.Combine(destDir, entry.FullName));\n}\n",
            '''
            using var zip = new ZipArchive(stream);
            foreach (ZipArchiveEntry e in zip.Entries)
            {
                var destination = Path.Combine(target, e.FullName);
                Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
                e.ExtractToFile(destination, overwrite: true);
            }
            ''',
            '''
            await using var tar = new TarReader(stream);
            while (await tar.GetNextEntryAsync() is { } entry)
                await entry.ExtractToFileAsync(Path.Combine(dir, entry.Name), overwrite: true);
            ''',
        ],
        "good": [
            '''
            var prefix = Path.TrimEndingDirectorySeparator(Path.GetFullPath(destDir)) + Path.DirectorySeparatorChar;
            using var archive = ZipFile.OpenRead(zipPath);
            foreach (var entry in archive.Entries) {
                var full = Path.GetFullPath(Path.Join(prefix, entry.FullName));
                if (!full.StartsWith(prefix, StringComparison.Ordinal)) throw new UnauthorizedAccessException();
            }
            ''',
            "ZipFile.ExtractToDirectory(zipPath, destDir);\n",
            'using var zip = ZipFile.OpenRead(p);\nvar entry = zip.GetEntry("manifest.json");\n_logger.LogInformation("{Name}", entry.FullName);\n',
            "using var zip = ZipFile.Open(zipPath, ZipArchiveMode.Create);\nforeach (var file in dir.GetFiles())\n    zip.CreateEntryFromFile(file.FullName, file.Name);\n",
        ],
    },
    {
        "id": "cs-request-path",
        "rule": "S5",
        "level": "check",
        "langs": _CS,
        "check": check_request_path,
        "message": "A request value becomes a file path and nothing keeps it inside the base folder",
        "fix": "full = Path.GetFullPath(Path.Join(root, name)); refuse unless full.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.Ordinal)",
        "ref": REF,
        "bad": [
            'var text = await File.ReadAllTextAsync(Request.Query["file"]);\n',
            '''
            [HttpGet("download")]
            public IActionResult Download(string fileName)
            {
                var path = Path.Combine(_env.ContentRootPath, "files", fileName);
                return PhysicalFile(path, "application/octet-stream");
            }
            ''',
            'app.MapGet("/logs/{name}", (string name) => Results.File(Path.Combine(logDir, name)));\n',
            '[HttpPost]\npublic IActionResult Export(ExportRequest request) {\n    using var fs = new FileStream(Path.Join(_root, request.OutputName), FileMode.Create);\n    return Ok();\n}\n',
        ],
        "good": [
            'var cfgPath = Path.Combine(AppContext.BaseDirectory, "appsettings.json");\n',
            '''
            [HttpGet("download")]
            public IActionResult Download(string fileName)
            {
                var full = Path.GetFullPath(Path.Join(_root, fileName));
                if (!full.StartsWith(_root + Path.DirectorySeparatorChar, StringComparison.Ordinal)) return NotFound();
                return PhysicalFile(full, "application/octet-stream");
            }
            ''',
            "public string Resolve(string relative) => Path.Combine(_root, relative);\n",
            '[HttpGet("{id:guid}")]\npublic IActionResult Get(Guid id) => PhysicalFile(Path.Combine(_root, id.ToString("N")), "image/png");\n',
            '[HttpGet]\npublic IActionResult Get(string name) {\n    if (name != Path.GetFileName(name)) return BadRequest();\n    return PhysicalFile(Path.Combine(_root, name), "image/png");\n}\n',
        ],
    },
    # ---------------------------------------------------------------- S6 ---
    {
        "id": "cs-ssrf-request-url",
        "rule": "S6",
        "level": "check",
        "langs": _CS,
        "check": check_ssrf,
        "message": "A URL from the request is fetched with no host check: SSRF",
        "fix": "require https and an allowlisted uri.Host; block private addresses in SocketsHttpHandler.ConnectCallback; AllowAutoRedirect = false",
        "ref": REF,
        "bad": [
            'var html = await _http.GetStringAsync(Request.Query["url"]);\n',
            '''
            [HttpPost("import")]
            public async Task<IActionResult> Import(ImportRequest request, CancellationToken ct)
            {
                var bytes = await _client.GetByteArrayAsync(request.ImageUrl, ct);
                return Ok(bytes.Length);
            }
            ''',
            'app.MapGet("/proxy", async (string url, HttpClient http) => await http.GetStringAsync(url));\n',
            '[HttpPost]\npublic async Task<IActionResult> Ping(WebhookDto dto) {\n    var msg = new HttpRequestMessage(HttpMethod.Post, dto.CallbackUrl);\n    return Ok();\n}\n',
        ],
        "good": [
            'var order = await _http.GetFromJsonAsync<Order>($"/orders/{id}", ct);\n',
            '''
            [HttpPost("import")]
            public async Task<IActionResult> Import(ImportRequest request)
            {
                if (!_policy.IsAllowedHost(request.ImageUrl)) return BadRequest();
                var bytes = await _client.GetByteArrayAsync(request.ImageUrl);
                return Ok(bytes.Length);
            }
            ''',
            "public Task<string> LoadAsync(string url) => _http.GetStringAsync(url);\n",
            '[HttpGet("{sku}")]\npublic async Task<IActionResult> Get(string sku) => Ok(await _http.GetStringAsync($"{_options.BaseUrl}/items/{sku}"));\n',
        ],
    },
    # ---------------------------------------------------------------- S7 ---
    {
        "id": "cs-jwt-validation-disabled",
        "rule": "S7",
        "level": "fix",
        "langs": _CS,
        "check": check_jwt_flags,
        "message": "A JWT check (issuer, audience, lifetime, key or signature) is off: foreign or stale tokens pass",
        "fix": "set ValidIssuer, ValidAudience and IssuerSigningKey, leave every Validate* flag true, ValidAlgorithms = [SecurityAlgorithms.RsaSha256]",
        "ref": REF,
        "bad": [
            "options.TokenValidationParameters = new TokenValidationParameters {\n    ValidateIssuer = false,\n    ValidateAudience = true,\n};\n",
            "var tvp = new TokenValidationParameters { ValidateLifetime = false, RequireSignedTokens = false };\n",
            "tvp.ValidateIssuerSigningKey = false;\n",
            "options.TokenValidationParameters.ValidateAudience=false;\n",
            "var p = new TokenValidationParameters\n{\n    SignatureValidator = (token, parameters) => new JwtSecurityToken(token),\n};\n",
        ],
        "good": [
            "options.TokenValidationParameters = new TokenValidationParameters {\n    ValidateIssuer = true,\n    ValidateAudience = true,\n    ValidateLifetime = true,\n    ValidateIssuerSigningKey = true,\n    ValidAlgorithms = [SecurityAlgorithms.RsaSha256],\n};\n",
            '// Never set ValidateIssuer = false in production\nvar msg = "ValidateLifetime = false";\n',
            '''
            private ClaimsPrincipal GetPrincipalFromExpiredToken(string token)
            {
                var parameters = new TokenValidationParameters
                {
                    ValidateIssuerSigningKey = true,
                    ValidateLifetime = false,
                };
                return _handler.ValidateToken(token, parameters, out _);
            }
            ''',
            "var p = new TokenValidationParameters { ValidateIssuer = false, IssuerValidator = ValidateTenantIssuer };\n",
            "if (builder.Environment.IsDevelopment())\n{\n    o.TokenValidationParameters.ValidateAudience = false;\n}\n",
        ],
    },
    {
        "id": "cs-https-metadata-off",
        "rule": "S7",
        "level": "check",
        "langs": _CS,
        "check": check_https_metadata,
        "message": "RequireHttpsMetadata = false outside Development: signing keys may be fetched over plain HTTP",
        "fix": "delete the line (the default is true), or RequireHttpsMetadata = !builder.Environment.IsDevelopment()",
        "ref": REF,
        "bad": [
            "builder.Services.AddAuthentication().AddJwtBearer(o => {\n    o.Authority = authority;\n    o.RequireHttpsMetadata = false;\n});\n",
            "if (!env.IsDevelopment())\n{\n    options.RequireHttpsMetadata = false;\n}\n",
            ".AddOpenIdConnect(opts => { opts.RequireHttpsMetadata=false; });\n",
        ],
        "good": [
            "builder.Services.AddAuthentication().AddJwtBearer(o => {\n    if (builder.Environment.IsDevelopment()) { o.RequireHttpsMetadata = false; }\n});\n",
            "o.RequireHttpsMetadata = !builder.Environment.IsDevelopment();\n",
            "#if DEBUG\n    o.RequireHttpsMetadata = false;\n#endif\n",
        ],
    },
    {
        "id": "cs-anonymous-controller",
        "rule": "S7",
        "level": "check",
        "langs": _CS,
        "check": check_anonymous_controller,
        "message": "[AllowAnonymous] on a whole controller: every action, also the ones added later, is public",
        "fix": "put [Authorize] on the controller and [AllowAnonymous] only on the single actions that are meant to be public",
        "ref": REF,
        "bad": [
            "[AllowAnonymous]\n[ApiController]\n[Route(\"api/orders\")]\npublic class OrdersController : ControllerBase { }\n",
            "[ApiController, AllowAnonymous]\npublic sealed class InvoicesController(AppDb db) : ControllerBase { }\n",
            "[Route(\"api/[controller]\")] [AllowAnonymous]\npublic class PatientsController : Controller\n{\n}\n",
        ],
        "good": [
            "[Authorize]\npublic class AccountController : ControllerBase {\n    [AllowAnonymous]\n    [HttpPost(\"login\")]\n    public IActionResult Login() => Ok();\n}\n",
            "[AllowAnonymous]\npublic class LoginModel : PageModel { }\n",
            "[AllowAnonymous]\n[Route(\"health\")]\npublic class HealthController : ControllerBase { }\n",
            "public class A : ControllerBase {\n    [AllowAnonymous]\n    public IActionResult Ping() => Ok();\n}\npublic class OrdersController : ControllerBase { }\n",
        ],
    },
    # ---------------------------------------------------------------- S9 ---
    {
        "id": "cs-password-fast-hash",
        "rule": "S9",
        "level": "fix",
        "langs": _CS,
        "check": check_password_fast_hash,
        "message": "Password hashed with a fast digest (MD5, SHA-*, HMAC): a leaked table is cracked offline",
        "fix": "Identity's PasswordHasher<TUser> (IterationCount = 220_000), or Rfc2898DeriveBytes.Pbkdf2(pw, salt, 600_000, HashAlgorithmName.SHA256, 32)",
        "ref": REF,
        "bad": [
            "var hash = SHA256.HashData(Encoding.UTF8.GetBytes(password));\n",
            "using var md5 = MD5.Create();\nvar digest = md5.ComputeHash(Encoding.UTF8.GetBytes(user.Password));\n",
            "var bytes = SHA512.HashData(Encoding.UTF8.GetBytes(newPassword));\n",
            '''
            private void CreatePasswordHash(string password, out byte[] passwordHash, out byte[] passwordSalt)
            {
                using var hmac = new HMACSHA512();
                passwordSalt = hmac.Key;
                passwordHash = hmac.ComputeHash(System.Text.Encoding.UTF8.GetBytes(password));
            }
            ''',
            '''
            public static string HashPassword(string input)
            {
                using (SHA256 sha256Hash = SHA256.Create())
                {
                    byte[] bytes = sha256Hash.ComputeHash(Encoding.UTF8.GetBytes(input));
                    return Convert.ToHexString(bytes);
                }
            }
            ''',
            "var data = Encoding.UTF8.GetBytes(password + salt);\nvar hash = SHA256.HashData(data);\n",
            "var pbkdf2 = new Rfc2898DeriveBytes(password, salt, 10000);\nvar hash = pbkdf2.GetBytes(20);\n",
        ],
        "good": [
            "var hashed = hasher.HashPassword(user, password);\n",
            "var tokenHash = SHA256.HashData(Encoding.UTF8.GetBytes(passwordResetToken));\n",
            "var checksum = SHA256.HashData(fileBytes);\n",
            'var prefix = Convert.ToHexString(SHA1.HashData(Encoding.UTF8.GetBytes(password)))[..5];\nvar url = "https://api.pwnedpasswords.com/range/" + prefix;\n',
            "var key = Rfc2898DeriveBytes.Pbkdf2(password, salt, 600_000, HashAlgorithmName.SHA256, 32);\n",
            "var kdf = new Rfc2898DeriveBytes(password, salt, 600_000, HashAlgorithmName.SHA256);\n",
            "var mac = HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(body));\n",
        ],
    },
    {
        "id": "cs-plaintext-password",
        "rule": "S9",
        "level": "fix",
        "langs": _CS,
        "check": check_plaintext_password,
        "message": "Passwords compared as plain text: they are stored readable (or the hash is used as the password)",
        "fix": "store hasher.HashPassword(user, pw); check with hasher.VerifyHashedPassword(user, user.PasswordHash, attempt) (PasswordHasher<TUser>)",
        "ref": REF,
        "bad": [
            "var user = await db.Users.FirstOrDefaultAsync(u => u.Email == dto.Email && u.Password == dto.Password);\n",
            "if (user == null || user.Password != password) return Unauthorized();\n",
            "return account.Password.Equals(model.Password) ? Ok() : Unauthorized();\n",
        ],
        "good": [
            "if (model.Password != model.ConfirmPassword) return BadRequest();\n",
            "if (dto.NewPassword == dto.OldPassword) return BadRequest();\n",
            "var ok = hasher.VerifyHashedPassword(user, user.PasswordHash, password) != PasswordVerificationResult.Failed;\n",
            "if (user.Password == null || password == string.Empty) return BadRequest();\n",
        ],
    },
    {
        "id": "cs-guid-token",
        "rule": "S9",
        "level": "check",
        "langs": _CS,
        "check": check_guid_token,
        "message": "Guid.NewGuid() used as a secret: a GUID promises uniqueness, not unpredictability",
        "fix": "RandomNumberGenerator.GetHexString(64, lowercase: true); store only SHA256.HashData of it, with an expiry",
        "ref": REF,
        "bad": [
            "user.PasswordResetToken = Guid.NewGuid().ToString();\n",
            'var apiKey = $"sk_{Guid.NewGuid():N}";\n',
            "private static string GenerateRefreshToken() => Guid.NewGuid().ToString(\"N\") + Guid.NewGuid().ToString(\"N\");\n",
            "var user = new User { Id = Guid.NewGuid(), InviteToken = Guid.NewGuid().ToString(), Name = name };\n",
        ],
        "good": [
            "var orderId = Guid.NewGuid();\n",
            "entity.ConcurrencyToken = Guid.NewGuid();\n",
            "var correlationToken = Guid.NewGuid().ToString();\n",
            "var user = new User { Id = Guid.NewGuid(), Password = hash };\n",
            "var resetToken = RandomNumberGenerator.GetHexString(64);\n",
        ],
    },
    {
        "id": "cs-lockout-off",
        "rule": "S9",
        "level": "check",
        "langs": _CS,
        "check": check_lockout_off,
        "message": "Sign-in with lockoutOnFailure: false: password guessing is never slowed down",
        "fix": "PasswordSignInAsync(user, password, isPersistent, lockoutOnFailure: true), plus a rate limit on the login endpoint",
        "ref": REF,
        "bad": [
            "var result = await _signInManager.PasswordSignInAsync(Input.Email, Input.Password, Input.RememberMe, lockoutOnFailure: false);\n",
            "var r = await signInManager.CheckPasswordSignInAsync(user, dto.Password, false);\n",
            "await _signIn.PasswordSignInAsync(\n    model.Email,\n    model.Password,\n    model.RememberMe,\n    false);\n",
        ],
        "good": [
            "var result = await _signInManager.PasswordSignInAsync(Input.Email, Input.Password, Input.RememberMe, lockoutOnFailure: true);\n",
            "var r = await signInManager.PasswordSignInAsync(email, password, false, true);\n",
            "await _signInManager.SignInAsync(user, isPersistent: false);\n",
        ],
    },
    # --------------------------------------------------------------- S10 ---
    {
        "id": "cs-weak-random-secret",
        "rule": "S10",
        "level": "fix",
        "langs": _CS,
        "check": check_weak_random,
        "message": "A token, password, code or key comes from a predictable random generator (System.Random)",
        "fix": 'RandomNumberGenerator.GetHexString(64) for tokens, GetInt32(0, 1_000_000).ToString("D6") for codes, GetBytes(16) for salts',
        "ref": REF,
        "bad": [
            "var otp = Random.Shared.Next(100000, 999999).ToString();\n",
            "user.ResetToken = new Random().NextInt64().ToString(\"x\");\n",
            "public string CreateApiKey() {\n    return new Random().Next(100000, 999999).ToString();\n}\n",
            "var code = Random.Shared.Next(100000, 999999);\n",
            '''
            private static string GenerateToken(int length)
            {
                const string chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
                var rnd = new Random();
                return new string(Enumerable.Repeat(chars, length)
                    .Select(s => s[rnd.Next(s.Length)]).ToArray());
            }
            ''',
            '''
            public string GenerateRandomPassword()
            {
                var random = new Random();
                var buffer = new char[12];
                for (int i = 0; i < buffer.Length; i++)
                {
                    buffer[i] = Alphabet[random.Next(Alphabet.Length)];
                }
                return new string(buffer);
            }
            ''',
            "var salt = new byte[16];\nvar tempPassword = new string(Random.Shared.GetItems<char>(Alphabet, 12));\n",
            'var salt = new byte[16];\nnew Random().NextBytes(salt);\n',
            'var token = $"{new Random().Next()}";\n',
        ],
        "good": [
            "var resetToken = RandomNumberGenerator.GetHexString(64, lowercase: true);\n",
            "var jitterMs = Random.Shared.Next(100, 500);\nvar winner = players[Random.Shared.Next(players.Count)];\n",
            "var passwordLength = Random.Shared.Next(12, 20);\nvar statusCode = Random.Shared.Next(200, 204);\n",
            "var keyboardLayout = layouts[Random.Shared.Next(layouts.Length)];\n",
            "var tokenRefreshDelay = TimeSpan.FromSeconds(Random.Shared.Next(1, 30));\n",
            "var otp = RandomNumberGenerator.GetInt32(100000, 1000000).ToString();\nvar i = Random.Shared.Next(3);\n",
            "public string PickColor() {\n    var random = new Random();\n    return Colors[random.Next(Colors.Length)];\n}\n",
        ],
    },
    {
        "id": "cs-weak-cipher",
        "rule": "S10",
        "level": "fix",
        "langs": _CS,
        "check": check_weak_cipher,
        "message": "Broken cipher or mode (ECB, DES, 3DES, RC2): plaintext patterns show or the key can be searched",
        "fix": "new AesGcm(key, tagSizeInBytes: 16) with a fresh nonce = RandomNumberGenerator.GetBytes(12) for every message, stored beside the ciphertext",
        "ref": REF,
        "bad": [
            "using var aes = Aes.Create();\naes.Mode = CipherMode.ECB;\n",
            "using var des = TripleDES.Create();\n",
            'aes.IV = Encoding.UTF8.GetBytes("1234567890123456");\n',
            "aes.IV = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };\n",
            "aes.Key = key;\naes.IV = new byte[16];\n",
            '''
            private static readonly byte[] FixedIv = Encoding.ASCII.GetBytes("abcdefghijklmnop");
            public byte[] Encrypt(byte[] data)
            {
                using var aes = Aes.Create();
                using var enc = aes.CreateEncryptor(_key, FixedIv);
                return enc.TransformFinalBlock(data, 0, data.Length);
            }
            ''',
            "var cipher = aes.EncryptEcb(data, PaddingMode.PKCS7);\n",
        ],
        "good": [
            "var nonce = RandomNumberGenerator.GetBytes(AesGcm.NonceByteSizes.MaxSize);\nusing var aes = new AesGcm(key, tagSizeInBytes: 16);\n",
            "using var aes = Aes.Create();\naes.GenerateIV();\n",
            "aes.IV = RandomNumberGenerator.GetBytes(16);\n",
            "var iv = new byte[16];\nBuffer.BlockCopy(payload, 0, iv, 0, 16);\naes.IV = iv;\n",
            "var iv = new byte[16];\nRandomNumberGenerator.Fill(iv);\nusing var enc = aes.CreateEncryptor(key, iv);\n",
            "if (aes.Mode == CipherMode.ECB) throw new CryptographicException();\n",
            "aes.IV = payload[..16];\n",
        ],
    },
    {
        "id": "cs-tls-validation-disabled",
        "rule": "S10",
        "level": "fix",
        "langs": _CS,
        "check": check_tls_off,
        "message": "TLS certificate verification is off: anyone on the path can read and change the traffic",
        "fix": "remove the callback; add a private CA to the trust store, or CertificateChainPolicy with CustomTrustStore (X509ChainTrustMode.CustomRootTrust)",
        "ref": REF,
        "bad": [
            "var handler = new HttpClientHandler {\n    ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator\n};\n",
            "handler.ServerCertificateCustomValidationCallback = (_, _, _, _) => true;\n",
            "ServicePointManager.ServerCertificateValidationCallback += (sender, cert, chain, errors) => true;\n",
            "ServicePointManager.ServerCertificateValidationCallback = delegate { return true; };\n",
            '''
            handler.ServerCertificateCustomValidationCallback =
                (message, cert, chain, sslPolicyErrors) =>
                {
                    return true;
                };
            ''',
            "var h = new SocketsHttpHandler { SslOptions = new SslClientAuthenticationOptions { RemoteCertificateValidationCallback = (_, _, _, _) => true } };\n",
            "ServicePointManager.ServerCertificateValidationCallback = new RemoteCertificateValidationCallback((a, b, c, d) => true);\n",
        ],
        "good": [
            "handler.ServerCertificateCustomValidationCallback = (msg, cert, chain, errors) => errors == SslPolicyErrors.None;\n",
            "var handler = new SocketsHttpHandler { PooledConnectionLifetime = TimeSpan.FromMinutes(2) };\n",
            '// Never assign DangerousAcceptAnyServerCertificateValidator\nvar h = new HttpClientHandler();\n',
            "if (env.IsDevelopment())\n{\n    handler.ServerCertificateCustomValidationCallback = (_, _, _, _) => true;\n}\n",
            "#if DEBUG\nhandler.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;\n#endif\n",
        ],
    },
    {
        "id": "cs-trust-server-cert",
        "rule": "S10",
        "level": "check",
        "langs": ["csharp", "json"],
        "check": check_trust_server_cert,
        "mask_excerpt": True,
        "message": "TrustServerCertificate=True: the database connection is encrypted, but to whoever answers",
        "fix": "Encrypt=True;TrustServerCertificate=False with a certificate the client trusts (HostNameInCertificate= when the names differ)",
        "ref": REF,
        "bad": [
            'var cs = "Server=sql01.corp.example;Database=app;User Id=app;Encrypt=True;TrustServerCertificate=True";\n',
            'options.UseSqlServer($"Server={host};Database=shop;TrustServerCertificate=true;");\n',
            'var cs = "Host=pg.internal.example;Database=app;SSL Mode=Require;Trust Server Certificate=true";\n',
        ],
        "good": [
            'var cs = "Server=localhost;Database=app;Trusted_Connection=True;TrustServerCertificate=True";\n',
            'var cs = "Server=sql01.corp.example;Database=app;Encrypt=True;TrustServerCertificate=False";\n',
            'var cs = "Server=(localdb)\\\\mssqllocaldb;Database=app;TrustServerCertificate=True";\n',
            "// never TrustServerCertificate=True\nvar cs = config.GetConnectionString(\"Default\");\n",
        ],
    },
    {
        "id": "cs-secret-compare",
        "rule": "S10",
        "level": "check",
        "langs": _CS,
        "check": check_secret_compare,
        "message": "A secret is compared with == or Equals: the response time leaks how much of it matches",
        "fix": "CryptographicOperations.FixedTimeEquals(a, b) on the raw bytes (hash both sides with SHA256.HashData when the lengths may differ)",
        "ref": REF,
        "bad": [
            "if (computedSignature != signatureHeader) return Unauthorized();\nif (signature == expected) return Ok();\n",
            "return expectedHash.SequenceEqual(actualHash);\n",
            "if (providedApiKey != _options.ApiKey) return Results.Unauthorized();\n",
            "return computedHash.SequenceEqual(user.PasswordHash);\n",
            "if (!string.Equals(expectedToken, token, StringComparison.Ordinal)) return Forbid();\n",
        ],
        "good": [
            "return CryptographicOperations.FixedTimeEquals(expectedMac, actualMac);\n",
            "var row = await db.Tokens.SingleOrDefaultAsync(t => t.TokenHash == hash, ct);\n",
            "if (signature == null || token == string.Empty) return BadRequest();\n",
            "if (file.Hash == existing.Hash) return existing;\n",
            "if (reader.TokenType == JsonTokenType.EndObject) return;\n",
            "if (contentHash != cachedHash) Rebuild();\n",
            'var same = a.PasswordHash == b.PasswordHash;\n',
        ],
    },
    {
        "id": "cs-weak-signature-hash",
        "rule": "S10",
        "level": "check",
        "langs": _CS,
        "check": check_old_hash,
        "message": "MD5 or SHA-1 protects a signature, token or key: collisions can be made to order",
        "fix": "HMACSHA256.HashData(key, data) for a MAC, HashAlgorithmName.SHA256 for SignData / VerifyData, SHA256.HashData for a token hash",
        "ref": REF,
        "bad": [
            "var signature = rsa.SignData(payload, HashAlgorithmName.SHA1, RSASignaturePadding.Pkcs1);\n",
            "var sign = Convert.ToHexString(MD5.HashData(Encoding.UTF8.GetBytes(body + apiSecret)));\n",
            "public string HashToken(string token) {\n    using var sha1 = SHA1.Create();\n    return Convert.ToHexString(sha1.ComputeHash(Encoding.UTF8.GetBytes(token)));\n}\n",
        ],
        "good": [
            "using var md5 = MD5.Create();\nvar etag = Convert.ToHexString(md5.ComputeHash(stream));\n",
            "var cacheKey = Convert.ToHexString(MD5.HashData(Encoding.UTF8.GetBytes(url)));\n",
            "var signature = rsa.SignData(payload, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);\n",
            "public async Task<string> ChecksumAsync(Stream s, CancellationToken cancellationToken) {\n    using var md5 = MD5.Create();\n    return Convert.ToHexString(await md5.ComputeHashAsync(s, cancellationToken));\n}\n",
        ],
    },
    # --------------------------------------------------------------- S11 ---
    {
        "id": "cs-appsettings-secret",
        "rule": "S11",
        "level": "fix",
        "langs": ["json"],
        "paths": _SETTINGS_JSON,
        "sample_name": "appsettings.json",
        "check": check_appsettings_secret,
        "mask_excerpt": True,
        "message": "Secret in appsettings JSON: everyone with the repository or the image has it",
        "fix": "leave the value empty and rotate it; dotnet user-secrets set in Development, environment variable (Jwt__Key) or a vault in production",
        "ref": REF,
        "bad": [
            '{\n  "ConnectionStrings": {\n    "Default": "Server=db.prod.local;User Id=app;Password=ProdSecret99!;Encrypt=True"\n  }\n}\n',
            '{\n  "Jwt": {\n    "SigningKey": "my-hardcoded-super-secret-signing-key-256"\n  }\n}\n',
            '{\n  "Stripe": {\n    "ApiKey": "sk_live_51H8k9L2m3N4p5Q6r"\n  }\n}\n',
            '{\n  "Jwt": {\n    "Issuer": "https://api.example.com",\n    "Key": "9f3c1a77b2e84d6a9f3c1a77b2e84d6a"\n  }\n}\n',
            '{\n  "Storage": "DefaultEndpointsProtocol=https;AccountName=shop;AccountKey=q8Zk3nP0Lw==;EndpointSuffix=core.windows.net"\n}\n',
            '{\n  "Smtp": { "Host": "smtp.example.com", "User": "mailer", "Password": "Tr0ub4dor&3" }\n}\n',
            '{\n  "Redis": "redis://default:Zx81kfPq@cache.example.com:6379"\n}\n',
        ],
        "good": [
            '{\n  "ConnectionStrings": {\n    "Default": ""\n  },\n  "Jwt": {\n    "SigningKey": ""\n  }\n}\n',
            '{\n  "ConnectionStrings": {\n    "Default": "Server=localhost;Database=app;Trusted_Connection=True;"\n  },\n  "Stripe": {\n    "ApiKey": "<set-via-user-secrets>"\n  }\n}\n',
            '{\n  "Jwt": { "Key": "", "Issuer": "https://api.example.com" },\n  "Db": { "Password": "${DB_PASSWORD}" },\n  "Mail": { "Password": "#{SmtpPassword}#" }\n}\n',
            '{\n  "Api": { "ApiKey": "@Microsoft.KeyVault(SecretUri=https://kv.vault.azure.net/secrets/api)" },\n  "Tls": { "PrivateKey": "/run/secrets/tls.key" }\n}\n',
            '{\n  "Cache": { "Key": "product-list-v2" },\n  "Header": { "ApiKey": "X-Api-Key" },\n  "Jwt": { "Key": "set in user secrets" }\n}\n',
            '{\n  "Labels": { "Password": "Password", "ForgotPassword": "Forgot-your-password" }\n}\n',
        ],
    },
    {
        "id": "cs-log-secret",
        "rule": "S11",
        "level": "check",
        "langs": _CS,
        "check": check_log_secret,
        "max_per_file": 5,
        "mask_excerpt": False,
        "message": "A password, token or key is written to the log",
        "fix": "log an id instead (user id, key id, HttpContext.TraceIdentifier); redact classified data with Microsoft.Extensions.Compliance.Redaction",
        "ref": REF,
        "bad": [
            '_logger.LogInformation("Connecting with {Conn}", connectionString);\n',
            '_logger.LogDebug("Auth failed for {User} password={Pwd}", username, password);\n',
            'Console.WriteLine($"Using key: {apiKey}");\n',
            '_logger.LogInformation("Issued {Token} to {User}", accessToken, user.Id);\n',
            'Log.Information("Login {Email} {Password}", dto.Email, dto.Password);\n',
            'logger.LogDebug("Header: {H}", Request.Headers["Authorization"]);\n',
            'Console.WriteLine("Reset token: " + user.ResetToken);\n',
        ],
        "good": [
            '_logger.LogInformation("Password reset requested for user {UserId}", userId);\n',
            '_logger.LogDebug("Token length {Len}", token.Length);\n',
            'public Task RunAsync(CancellationToken token) {\n    _logger.LogInformation("Cancelled={C}", token.IsCancellationRequested);\n    return Task.CompletedTask;\n}\n',
            '_logger.LogInformation("Password valid: {Ok}", string.IsNullOrEmpty(password));\n',
            '_logger.LogInformation("Token expires {At}", tokenExpiry);\n',
            '_logger.LogInformation("Key {Key}", Mask(apiKey));\n',
            '_logger.LogTrace("Next page {T}", response.ContinuationToken);\n',
            'await _mailer.SendAsync(user.Email, resetToken);\n',
        ],
    },
    {
        "id": "cs-ef-sensitive-logging",
        "rule": "S11",
        "level": "check",
        "langs": _CS,
        "check": check_sensitive_logging,
        "message": "EnableSensitiveDataLogging() writes every SQL parameter value (e-mails, hashes, tokens) to the log",
        "fix": "if (builder.Environment.IsDevelopment()) options.EnableSensitiveDataLogging();",
        "ref": REF,
        "bad": [
            "builder.Services.AddDbContext<AppDb>(o => o.UseNpgsql(cs).EnableSensitiveDataLogging());\n",
            "optionsBuilder\n    .UseSqlServer(cs)\n    .EnableDetailedErrors()\n    .EnableSensitiveDataLogging(true);\n",
        ],
        "good": [
            "if (builder.Environment.IsDevelopment())\n    options.EnableSensitiveDataLogging();\n",
            "options.UseNpgsql(cs).EnableSensitiveDataLogging(env.IsDevelopment());\n",
            "options.UseNpgsql(cs).EnableSensitiveDataLogging(false);\n",
            "#if DEBUG\n        options.EnableSensitiveDataLogging();\n#endif\n",
        ],
    },
    # --------------------------------------------------------------- S13 ---
    {
        "id": "cs-body-limit-off",
        "rule": "S13",
        "level": "check",
        "langs": _CS,
        "check": check_body_limit,
        "message": "The request body size limit is removed: one upload can fill the memory or the disk",
        "fix": "[RequestSizeLimit(n)] and [RequestFormLimits(MultipartBodyLengthLimit = n)] with the real maximum of this endpoint",
        "ref": REF,
        "bad": [
            "[DisableRequestSizeLimit]\n[HttpPost(\"upload\")]\npublic IActionResult Upload() => Ok();\n",
            "options.Limits.MaxRequestBodySize = null;\n",
            "builder.Services.Configure<FormOptions>(o => o.MultipartBodyLengthLimit = long.MaxValue);\n",
            "[HttpPost, DisableRequestSizeLimit]\npublic IActionResult Upload(IFormFile file) => Ok();\n",
        ],
        "good": [
            "[RequestSizeLimit(2_000_000)]\n[HttpPost(\"upload\")]\npublic IActionResult Upload() => Ok();\n",
            "options.Limits.MaxRequestBodySize = 10 * 1024 * 1024;\n",
            "var limit = feature.MaxRequestBodySize == null ? 0 : feature.MaxRequestBodySize;\n",
        ],
    },
    {
        "id": "cs-regex-backtracking",
        "rule": "S13",
        "level": "check",
        "langs": _CS,
        "check": check_regex_unbounded,
        "message": "Regex with a repeat inside a repeat and no timeout: a crafted input keeps a CPU busy for minutes",
        "fix": "RegexOptions.NonBacktracking, or TimeSpan.FromMilliseconds(200) as matchTimeout; Regex.Escape(text) for text from the user",
        "ref": REF,
        "bad": [
            '[ApiController]\npublic class UsersController : ControllerBase {\n    public bool Valid(string s) => Regex.IsMatch(s, @"^([a-z]+)+$");\n}\n',
            '''
            public class SearchModel : PageModel {
                private static readonly Regex Words = new Regex(@"^(\\w+\\s?)*$", RegexOptions.Compiled);
            }
            ''',
            '''
            [HttpGet]
            public IActionResult Find(string pattern) => Ok(_lines.Where(l => Regex.IsMatch(l, pattern)));
            ''',
            'using Microsoft.AspNetCore.Mvc;\nvar r = new Regex("^(([a-z])+.)+[A-Z]([a-z])+$");\n',
        ],
        "good": [
            '[ApiController]\npublic class UsersController : ControllerBase {\n    public bool Valid(string s) => Regex.IsMatch(s, @"^([a-z]+)+$", RegexOptions.NonBacktracking);\n}\n',
            '[ApiController]\npublic class SearchController : ControllerBase {\n    public Match Find(string s) => new Regex(@"^(\\w+\\s?)*$", RegexOptions.None, TimeSpan.FromMilliseconds(200)).Match(s);\n}\n',
            '[ApiController]\npublic class C : ControllerBase {\n    public string Slug(string s) => Regex.Replace(s.ToLower(), @"[^a-z0-9]+", "-");\n}\n',
            '[ApiController]\npublic class C : ControllerBase {\n    public bool Zip(string s) => Regex.IsMatch(s, @"^\\d{5}(-\\d{4})?$");\n}\n',
            '[HttpGet]\npublic IActionResult Find(string q) => Ok(Regex.IsMatch(_text, Regex.Escape(q)));\n',
            'using Microsoft.AspNetCore.Mvc;\nvar ok = Regex.IsMatch(s, @"^[a-z]+(-[a-z0-9]+)*$");\n',
            'using Microsoft.AspNetCore.Mvc;\nvar ok = Regex.IsMatch(s, @"^(\\d{1,3}\\.){3}\\d{1,3}$");\n',
        ],
    },
    # --------------------------------------------------------------- S15 ---
    {
        "id": "cs-cors-any-credentials",
        "rule": "S15",
        "level": "fix",
        "langs": _CS,
        "check": check_cors,
        "message": "CORS allows every origin together with credentials: any site can act as the user",
        "fix": 'WithOrigins("https://app.example.com") with the exact origins, then AllowCredentials()',
        "ref": REF,
        "bad": [
            'builder.Services.AddCors(o => o.AddPolicy("api", p => p.AllowAnyOrigin().AllowAnyHeader().AllowCredentials()));\n',
            'builder.Services.AddCors(o => o.AddDefaultPolicy(p => p.SetIsOriginAllowed(_ => true).AllowCredentials()));\n',
            '''
            app.UseCors(x => x
                .AllowAnyMethod()
                .AllowAnyHeader()
                .SetIsOriginAllowed(origin => true) // allow any origin
                .AllowCredentials());
            ''',
            '''
            options.AddPolicy("all", builder =>
            {
                builder.SetIsOriginAllowed((host) => true);
                builder.AllowAnyMethod().AllowCredentials();
            });
            ''',
            'ctx.Response.Headers["Access-Control-Allow-Origin"] = ctx.Request.Headers["Origin"];\nctx.Response.Headers["Access-Control-Allow-Credentials"] = "true";\n',
        ],
        "good": [
            'builder.Services.AddCors(o => o.AddPolicy("spa", p => p.WithOrigins("https://app.example.com").AllowCredentials()));\n',
            'builder.Services.AddCors(o => o.AddPolicy("public", p => p.AllowAnyOrigin().WithMethods("GET")));\n',
            'builder.Services.AddCors(o => o.AddPolicy("sub", p => p.SetIsOriginAllowed(origin => allowedHosts.Contains(origin)).AllowCredentials()));\n',
            '''
            builder.Services.AddCors(o =>
            {
                o.AddPolicy("public", p => p.AllowAnyOrigin().WithMethods("GET"));
                o.AddPolicy("spa", p => p.WithOrigins("https://app.example.com").AllowCredentials());
            });
            ''',
            "if (app.Environment.IsDevelopment())\n{\n    app.UseCors(p => p.SetIsOriginAllowed(_ => true).AllowCredentials());\n}\n",
        ],
    },
    {
        "id": "cs-open-redirect",
        "rule": "S15",
        "level": "check",
        "langs": _CS,
        "check": check_open_redirect,
        "message": "Redirect target comes from the request unchecked: open redirect",
        "fix": "LocalRedirect(returnUrl) or Results.LocalRedirect(returnUrl); or test Url.IsLocalUrl(returnUrl) first",
        "ref": REF,
        "bad": [
            "public IActionResult Login(string returnUrl) {\n    return Redirect(returnUrl);\n}\n",
            'app.MapGet("/go", (string next) => Results.Redirect(next));\n',
            "context.Response.Redirect(context.Request.Query[\"redirect\"]);\n",
            'public async Task<IActionResult> OnPostAsync(LoginInput input) {\n    return Redirect(input.ReturnUrl ?? "/");\n}\n',
            "[HttpGet]\npublic IActionResult Out(string url) => RedirectPermanent(url);\n",
        ],
        "good": [
            'public IActionResult Login(string returnUrl) {\n    return Url.IsLocalUrl(returnUrl) ? LocalRedirect(returnUrl) : Redirect("/home");\n}\n',
            'public IActionResult Created(long id) => Redirect($"/orders/{id}");\n',
            'app.MapGet("/home", () => Results.Redirect("/dashboard"));\n',
            "var session = await service.CreateAsync(options);\nreturn Redirect(session.Url);\n",
            'var redirectUrl = Url.Action("Done", "Checkout");\nreturn Redirect(redirectUrl);\n',
            "return Redirect(_options.PostLogoutRedirectUri);\n",
            "public ActionResult Out(int id) {\n    var link = _links.Find(id);\n    return Redirect(link.Target);\n}\n",
            'public override RedirectResult Redirect(string url) => base.Redirect(Clean(url));\n',
        ],
    },
    {
        "id": "cs-antiforgery-off",
        "rule": "S15",
        "level": "check",
        "langs": _CS,
        "check": check_antiforgery,
        "message": "Antiforgery check switched off: a cookie-authenticated endpoint is open to CSRF",
        "fix": "remove it; clients send the token from IAntiforgery.GetAndStoreTokens(ctx). Keep it only where no cookie signs the caller in (bearer token)",
        "ref": REF,
        "bad": [
            "[IgnoreAntiforgeryToken]\n[HttpPost]\npublic IActionResult Transfer() => Ok();\n",
            'app.MapPost("/profile", handler).DisableAntiforgery();\n',
            "options.Filters.Add(new IgnoreAntiforgeryTokenAttribute());\n",
        ],
        "good": [
            "[ValidateAntiForgeryToken]\n[HttpPost]\npublic IActionResult Transfer() => Ok();\n",
            '[ResponseCache(Duration = 0, Location = ResponseCacheLocation.None, NoStore = true)]\n[IgnoreAntiforgeryToken]\npublic class ErrorModel : PageModel\n{\n}\n',
            'app.MapPost("/webhooks/stripe", HandleStripe).DisableAntiforgery();\n',
            "options.Filters.Add(new AutoValidateAntiforgeryTokenAttribute());\n",
        ],
    },
    {
        "id": "cs-auth-cookie-flags",
        "rule": "S7",
        "level": "check",
        "langs": _CS,
        "check": check_cookie_flags,
        "message": "Authentication cookie without HttpOnly or Secure",
        "fix": "new CookieOptions { HttpOnly = true, Secure = true, SameSite = SameSiteMode.Lax }; for schemes Cookie.SecurePolicy = CookieSecurePolicy.Always",
        "ref": REF,
        "bad": [
            "builder.Services.ConfigureApplicationCookie(o => {\n    o.Cookie.HttpOnly = false;\n    o.Cookie.SecurePolicy = CookieSecurePolicy.None;\n});\n",
            'Response.Cookies.Append("sid", sid, new CookieOptions { Secure = false, HttpOnly = true });\n',
            'Response.Cookies.Append("access_token", jwt);\n',
            'Response.Cookies.Append("refreshToken", token, new CookieOptions { Expires = expires, Secure = true });\n',
        ],
        "good": [
            "builder.Services.ConfigureApplicationCookie(o => {\n    o.Cookie.HttpOnly = true;\n    o.Cookie.SecurePolicy = CookieSecurePolicy.Always;\n    o.Cookie.SameSite = SameSiteMode.Lax;\n});\n",
            'Response.Cookies.Append("sid", sid, new CookieOptions { Secure = true, HttpOnly = true, SameSite = SameSiteMode.Strict });\n',
            "if (app.Environment.IsDevelopment()) {\n    o.Cookie.SecurePolicy = CookieSecurePolicy.None;\n}\n",
            'context.Response.Cookies.Append("XSRF-TOKEN", tokens.RequestToken!, new CookieOptions { HttpOnly = false });\n',
            'Response.Cookies.Append("theme", theme, new CookieOptions { HttpOnly = false });\n',
            'Response.Cookies.Append("auth", ticket, cookieOptions);\n',
        ],
    },
    # --------------------------------------------------------------- S16 ---
    {
        "id": "cs-developer-page",
        "rule": "S16",
        "level": "check",
        "langs": _CS,
        "check": check_dev_page,
        "message": "UseDeveloperExceptionPage() outside IsDevelopment(): stack traces and source reach every client",
        "fix": "if (!app.Environment.IsDevelopment()) app.UseExceptionHandler(); with builder.Services.AddProblemDetails(). WebApplication adds the page itself",
        "ref": REF,
        "bad": [
            "var app = builder.Build();\napp.UseDeveloperExceptionPage();\napp.MapControllers();\n",
            '''
            if (env.IsDevelopment())
            {
                app.UseSwagger();
            }
            app.UseDeveloperExceptionPage();
            ''',
            "if (!env.IsDevelopment()) app.UseDeveloperExceptionPage();\n",
        ],
        "good": [
            "if (app.Environment.IsDevelopment()) {\n    app.UseDeveloperExceptionPage();\n} else {\n    app.UseExceptionHandler();\n}\n",
            '''
            if (env.IsDevelopment())
            {
                app.UseSwagger();
                app.UseSwaggerUI(c =>
                {
                    c.SwaggerEndpoint("/swagger/v1/swagger.json", "v1");
                    c.RoutePrefix = "docs";
                });
                app.UseMigrationsEndPoint();
                app.UseDeveloperExceptionPage();
            }
            ''',
            "if (!app.Environment.IsDevelopment())\n{\n    app.UseExceptionHandler();\n}\nelse\n{\n    app.UseDeveloperExceptionPage();\n}\n",
        ],
    },
    {
        "id": "cs-error-details-exposed",
        "rule": "S16",
        "level": "check",
        "langs": _CS,
        "check": check_error_details,
        "message": "The text of an internal error is sent to the client: SQL, paths and host names leak",
        "fix": '_logger.LogError(ex, "..."), then Problem("Request failed", statusCode: 500); add HttpContext.TraceIdentifier as the correlation id',
        "ref": REF,
        "bad": [
            "try { Work(); }\ncatch (Exception ex) {\n    return StatusCode(500, ex.ToString());\n}\n",
            "try { Work(); }\ncatch (Exception ex) {\n    return BadRequest(ex.Message);\n}\n",
            'try { Work(); }\ncatch (Exception e)\n{\n    return StatusCode(500, new { error = e.Message, trace = e.StackTrace });\n}\n',
            "try { Work(); }\ncatch (DbUpdateException ex)\n{\n    return Results.Problem(detail: ex.InnerException?.Message);\n}\n",
            '''
            public async Task HandleAsync(HttpContext context, Exception ex)
            {
                context.Response.StatusCode = 500;
                await context.Response.WriteAsJsonAsync(new ProblemDetails { Title = "Error", Detail = ex.Message });
            }
            ''',
            'try { Work(); }\ncatch (Exception ex) { return StatusCode(500, ex); }\n',
        ],
        "good": [
            'try { Work(); }\ncatch (Exception ex) {\n    _logger.LogError(ex, "Order failed");\n    return Problem("Request failed", instance: HttpContext.TraceIdentifier);\n}\n',
            "try { Work(); }\ncatch (OrderValidationException ex)\n{\n    return BadRequest(ex.Message);\n}\n",
            "return BadRequest(result.Error.Message);\n",
            'var detail = Problem(app.Environment.IsDevelopment() ? ex.ToString() : "Unexpected error");\n',
            'return Ok(new { message = model.Message });\n',
        ],
    },
    {
        "id": "cs-empty-catch",
        "rule": "S16",
        "level": "check",
        "langs": _CS_RAZOR,
        "check": check_empty_catch,
        "message": "Broad catch with an empty body: the failure disappears",
        "fix": 'catch the one exception you expect, or _logger.LogError(ex, "what failed"); throw; best-effort cleanup gets a comment that says why',
        "ref": REF,
        "bad": [
            "try {\n    Charge(order);\n} catch (Exception) { }\n",
            "try {\n    Verify(token);\n}\ncatch {\n    // ignore\n}\n",
            "try {\n    Sync();\n} catch (Exception ex)\n{\n}\n",
            "try { await _mail.SendAsync(m); } catch (System.Exception) {}\n",
        ],
        "good": [
            "try {\n    File.Delete(tempPath);\n} catch (FileNotFoundException) { }\n",
            'try {\n    Charge(order);\n} catch (Exception ex) {\n    _logger.LogError(ex, "Charge failed");\n    throw;\n}\n',
            "try { process.Kill(); } catch { }\n",
            "try { Notify(); }\ncatch (Exception)\n{\n    // the notifier retries on its own; a failure here must not fail the order\n}\n",
            "try { await Loop(ct); } catch (OperationCanceledException) { }\n",
        ],
    },
    # ---------------------------------------------------------------- P4 ---
    {
        "id": "cs-new-json-options",
        "rule": "P4",
        "level": "check",
        "langs": _CS,
        "check": check_json_options,
        "message": "new JsonSerializerOptions per call: the type metadata is rebuilt every time",
        "fix": "private static readonly JsonSerializerOptions Options = new() { ... }; or a source-generated JsonSerializerContext",
        "ref": REF,
        "bad": [
            "public string Serialize(Order o) {\n    var opts = new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };\n    return JsonSerializer.Serialize(o, opts);\n}\n",
            "public Order? Parse(string json) => JsonSerializer.Deserialize<Order>(json, new JsonSerializerOptions { PropertyNameCaseInsensitive = true });\n",
            "public static string ToJson(this object o) => JsonSerializer.Serialize(o, new JsonSerializerOptions { WriteIndented = true });\n",
            "public T Read<T>(string s) {\n    JsonSerializerOptions options = new(JsonSerializerDefaults.Web);\n    return JsonSerializer.Deserialize<T>(s, options)!;\n}\n",
        ],
        "good": [
            "private static readonly JsonSerializerOptions JsonOpts = new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };\n",
            "public string Serialize(Order o) => JsonSerializer.Serialize(o, AppJsonContext.Default.Order);\n",
            "public class Codec {\n    private readonly JsonSerializerOptions _options = new JsonSerializerOptions(JsonSerializerDefaults.Web);\n    public string Write(Order o) => JsonSerializer.Serialize(o, _options);\n}\n",
            "public Codec() {\n    _options = new JsonSerializerOptions { WriteIndented = true };\n    _cached = JsonSerializer.Serialize(this, _options);\n}\n",
            "services.AddSingleton(new JsonSerializerOptions(JsonSerializerDefaults.Web));\n",
        ],
    },
    {
        "id": "cs-string-concat-loop",
        "rule": "P4",
        "level": "check",
        "langs": _CS,
        "check": check_string_in_loop,
        "message": "A string grows with += in a loop: every round copies the whole text (O(n^2))",
        "fix": "var sb = new StringBuilder(); sb.Append(x) in the loop, sb.ToString() after it; or string.Join(separator, items)",
        "ref": REF,
        "bad": [
            'var csv = "";\nforeach (var row in rows)\n{\n    csv += row.Id + "," + row.Name + "\\n";\n}\n',
            "string html = string.Empty;\nfor (int i = 0; i < items.Count; i++)\n    html += Render(items[i]);\n",
            'string s = "";\nwhile (reader.Read())\n{\n    s = s + reader.GetString(0);\n}\n',
        ],
        "good": [
            'var sb = new StringBuilder();\nforeach (var row in rows)\n{\n    sb.Append(row.Id).Append(\',\');\n}\n',
            "var total = 0m;\nforeach (var line in lines)\n    total += line.Price;\n",
            'foreach (var row in rows)\n{\n    var line = "";\n    line += row.Name;\n    Write(line);\n}\n',
            "foreach (var b in buttons)\n    b.Click += OnClick;\n",
        ],
    },
    # ---------------------------------------------------------------- P6 ---
    {
        "id": "cs-query-in-loop",
        "rule": "P6",
        "level": "check",
        "langs": _CS,
        "check": check_query_in_loop,
        "max_per_file": 5,
        "message": "Database call inside a loop: one round trip per item (N+1)",
        "fix": "load once: Where(x => ids.Contains(x.Id)) into a Dictionary before the loop; write with AddRange and one SaveChangesAsync(ct) after it",
        "ref": REF,
        "bad": [
            "foreach (var id in orderIds) {\n    var order = await _db.Orders.FirstOrDefaultAsync(o => o.Id == id, ct);\n}\n",
            "foreach (var item in items) {\n    _db.Items.Add(item);\n    await _db.SaveChangesAsync(ct);\n}\n",
            "foreach (var order in orders.Where(o => o.IsOpen))\n    order.Customer = _db.Customers.Single(c => c.Id == order.CustomerId);\n",
            "private readonly AppDbContext _context;\nvoid R() {\n    foreach (var o in orders)\n        o.Name = _context.Customers.Find(o.CustomerId).Name;\n}\n",
            "for (int i = 0; i < ids.Count; i++)\n{\n    var product = await _productRepository.GetByIdAsync(ids[i]);\n}\n",
            "foreach (var u in users)\n{\n    u.Orders = (await connection.QueryAsync<Order>(sql, new { u.Id })).ToList();\n}\n",
            'foreach (var item in cart.Items)\n{\n    var product = await _db.Products.FindAsync(item.ProductId);\n    if (product == null) return NotFound();\n    product.Stock -= item.Quantity;\n}\n',
        ],
        "good": [
            "var orders = await _db.Orders.Where(o => orderIds.Contains(o.Id)).ToListAsync(ct);\n",
            "_db.Items.AddRange(items);\nawait _db.SaveChangesAsync(ct);\n",
            "foreach (var batch in items.Chunk(500)) {\n    _db.Items.AddRange(batch);\n    await _db.SaveChangesAsync(ct);\n}\n",
            "foreach (var o in await _db.Orders.Where(x => x.IsOpen).ToListAsync(ct)) {\n    o.Close();\n}\nawait _db.SaveChangesAsync(ct);\n",
            "while (!stoppingToken.IsCancellationRequested)\n{\n    var jobs = await _db.Jobs.Where(j => j.Due).Take(50).ToListAsync(stoppingToken);\n    await Task.Delay(1000, stoppingToken);\n}\n",
            "foreach (var row in rows)\n{\n    _db.Rows.Add(row);\n    if (++n % 500 == 0) await _db.SaveChangesAsync(ct);\n}\n",
            "foreach (var id in ids)\n{\n    if (byId.TryGetValue(id, out var p) && p.Tags.Any(t => t.IsHot)) hot.Add(p);\n}\n",
        ],
    },
    {
        "id": "cs-ef-lazy-loading",
        "rule": "P6",
        "level": "check",
        "langs": _CS,
        "check": check_lazy,
        "message": "UseLazyLoadingProxies(): each navigation property read in a loop is one more query",
        "fix": "remove it; load what the use case needs with Select(...) into a DTO, or with Include(...)",
        "ref": REF,
        "bad": [
            "optionsBuilder.UseLazyLoadingProxies().UseNpgsql(connStr);\n",
            "builder.Services.AddDbContext<AppDb>(o => o\n    .UseLazyLoadingProxies()\n    .UseSqlServer(cs));\n",
        ],
        "good": [
            "optionsBuilder.UseNpgsql(connStr);\n",
            "// no UseLazyLoadingProxies() here\noptionsBuilder.UseSqlServer(cs);\n",
        ],
    },
    {
        "id": "cs-ef-cartesian-include",
        "rule": "P6",
        "level": "check",
        "langs": _CS,
        "check": check_includes,
        "message": "Two or more collections in one joined query: rows multiply (lines x payments x ...)",
        "fix": "add .AsSplitQuery(), or project the needed columns with Select(...)",
        "ref": REF,
        "bad": [
            "var rows = await _db.Orders\n    .Include(o => o.Lines)\n    .Include(o => o.Payments)\n    .Include(o => o.Shipments)\n    .ToListAsync(ct);\n",
            "var blog = await db.Blogs.Include(b => b.Posts).ThenInclude(p => p.Author).Include(b => b.Contributors).FirstAsync(b => b.Id == id);\n",
        ],
        "good": [
            "var rows = await _db.Orders\n    .Include(o => o.Lines)\n    .Include(o => o.Payments)\n    .Include(o => o.Shipments)\n    .AsSplitQuery()\n    .ToListAsync(ct);\n",
            "var rows = await _db.Orders.Include(o => o.Customer).Include(o => o.Address).Include(o => o.Status).Include(o => o.Lines).ToListAsync(ct);\n",
            "var a = db.Orders.Include(o => o.Lines);\nvar b = db.Users.Include(u => u.Roles);\n",
        ],
    },
    # ---------------------------------------------------------------- P7 ---
    {
        "id": "cs-ef-materialize-before-filter",
        "rule": "P7",
        "level": "fix",
        "langs": _CS,
        "check": check_materialize,
        "message": "The query is loaded into memory first and filtered, sorted or paged afterwards",
        "fix": "put Where, OrderBy, Skip, Take, CountAsync, AnyAsync and FirstOrDefaultAsync before ToListAsync(ct), so that SQL does the work",
        "ref": REF,
        "bad": [
            "var active = _db.Orders.ToList().Where(o => o.Status == OrderStatus.Active);\n",
            "var page = (await _db.Orders.ToListAsync(ct)).OrderByDescending(o => o.Id).Take(20);\n",
            "var hit = _db.Users.AsEnumerable().FirstOrDefault(u => u.Email == email);\n",
            "var n = (await db.Orders.Where(o => o.UserId == id).ToListAsync()).Count;\n",
            "var rows = _dbContext.Products\n    .Where(p => p.TenantId == tenant)\n    .ToList()\n    .Skip(offset)\n    .Take(20);\n",
            "using Microsoft.EntityFrameworkCore;\nvar u = _context.Users.ToList().FirstOrDefault(x => x.Id == id);\n",
        ],
        "good": [
            "var active = await _db.Orders.Where(o => o.Status == OrderStatus.Active).ToListAsync(ct);\n",
            "var page = await _db.Orders.OrderByDescending(o => o.Id).Take(20).ToListAsync(ct);\n",
            "var hit = await _db.Users.FirstOrDefaultAsync(u => u.Email == email, ct);\n",
            "var dtos = _db.Orders.Where(o => o.Id == id).Take(10).AsEnumerable().Select(ToDto).ToList();\n",
            "var first = names.ToList().First();\nvar big = Directory.GetFiles(dir).ToList().Where(IsBig);\n",
            "var rows = _db.Orders.Where(o => o.Day == day).AsEnumerable().Where(o => Pattern.IsMatch(o.Note));\n",
            "var view = (await _db.Orders.Where(o => o.UserId == id).ToListAsync(ct)).Select(o => o.ToDto());\n",
        ],
    },
    {
        "id": "cs-ef-count-any",
        "rule": "P7",
        "level": "check",
        "langs": _CS,
        "check": check_count_any,
        "message": "The database counts every matching row only to learn whether there is one",
        "fix": "await db.Orders.AnyAsync(o => o.UserId == id, ct) (EXISTS stops at the first row)",
        "ref": REF,
        "bad": [
            "if (_db.Orders.Count(o => o.UserId == id) > 0) return Conflict();\n",
            "var used = await db.Users.Where(u => u.Email == email).CountAsync(ct) > 0;\n",
            "if ((await _db.Items.CountAsync()) == 0) Seed();\n",
        ],
        "good": [
            "if (await _db.Orders.AnyAsync(o => o.UserId == id, ct)) return Conflict();\n",
            "if (items.Count() > 0) Process(items);\n",
            "var total = await _db.Orders.CountAsync(ct);\n",
            "if (await _db.Seats.CountAsync(s => s.Taken, ct) >= limit) return Conflict();\n",
            'if (_db.Orders.Local.Count() > 0) return;\n',
        ],
    },
    # ---------------------------------------------------------------- P8 ---
    {
        "id": "cs-new-httpclient",
        "rule": "P8",
        "level": "fix",
        "langs": _CS,
        "check": check_new_httpclient,
        "message": "new HttpClient per call: every one opens new connections, and sockets run out under load",
        "fix": "inject a typed client (AddHttpClient<TClient>()), or one static HttpClient over SocketsHttpHandler { PooledConnectionLifetime = ... }",
        "ref": REF,
        "bad": [
            "public async Task<string> FetchAsync(string path) {\n    using var client = new HttpClient();\n    return await client.GetStringAsync(path);\n}\n",
            "public Task<string> PingAsync() => new HttpClient().GetStringAsync(_url);\n",
            "public static async Task<string> Get(string url) {\n    using (HttpClient client = new HttpClient())\n    {\n        return await client.GetStringAsync(url);\n    }\n}\n",
            "public async Task Send(Order o) {\n    var http = new HttpClient { BaseAddress = _base, Timeout = TimeSpan.FromSeconds(5) };\n    await http.PostAsJsonAsync(\"orders\", o);\n}\n",
            "public async Task Send() {\n    using HttpClient c = new();\n    await c.GetAsync(_url);\n}\n",
        ],
        "good": [
            "private static readonly HttpClient SharedClient = new HttpClient(new SocketsHttpHandler { PooledConnectionLifetime = TimeSpan.FromMinutes(2) });\n",
            "public class InventoryClient(HttpClient http) {\n    public Task<string> GetAsync(string p, CancellationToken ct) => http.GetStringAsync(p, ct);\n}\n",
            "public class Api {\n    private readonly HttpClient _http = new HttpClient();\n}\n",
            "public class Api {\n    private readonly HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(10) };\n}\n",
            "static readonly HttpClient Fetcher = new(new SocketsHttpHandler { AllowAutoRedirect = false });\n",
            "public Api(HttpMessageHandler handler) {\n    _http = new HttpClient(handler);\n}\n",
            "builder.Services.AddScoped(sp => new HttpClient { BaseAddress = new Uri(builder.HostEnvironment.BaseAddress) });\n",
            "public class F {\n    private static readonly Lazy<HttpClient> Client = new Lazy<HttpClient>(() => new HttpClient());\n}\n",
            'public class S {\n    private readonly HttpClient client;\n    public S() { client = new HttpClient(); }\n}\n',
            'public static HttpClient Shared { get; } = new HttpClient();\n',
        ],
    },
    # ---------------------------------------------------------------- P9 ---
    {
        "id": "cs-sync-over-async",
        "rule": "P9",
        "level": "fix",
        "langs": _CS_RAZOR,
        "check": check_sync_over_async,
        "message": "A thread blocks on a task (.Result, .Wait(), GetResult()): the thread pool starves, UI code deadlocks",
        "fix": "make the caller async Task and await the call; pass the CancellationToken on",
        "ref": REF,
        "bad": [
            "public Order GetOrder(long id) => _repo.FindAsync(id).Result;\n",
            "public void Flush() {\n    _writer.FlushAsync().GetAwaiter().GetResult();\n}\n",
            "public void Save(Order o) {\n    var t = _db.SaveChangesAsync();\n    t.Wait();\n}\n",
            "public string Get() {\n    var response = _http.GetAsync(_url).Result;\n    return response.Content.ReadAsStringAsync().Result;\n}\n",
            "public string Get() {\n    return LoadAsync()\n        .ConfigureAwait(false)\n        .GetAwaiter()\n        .GetResult();\n}\n",
            "public int Run() {\n    var task = Task.Run(() => Work());\n    return task.Result;\n}\n",
            "Task.WaitAll(first, second);\n",
        ],
        "good": [
            "public Task<Order> GetOrderAsync(long id, CancellationToken ct) => _repo.FindAsync(id, ct);\n",
            "public IActionResult Show(ActionResult<Order> actionResult) => Ok(actionResult.Result);\n",
            "public void RunSync() {\n    _semaphore.Wait();\n    try { Work(); } finally { _semaphore.Release(); }\n}\n",
            "var value = (await _pipeline.ExecuteAsync(ct)).Result;\n",
            "var outcome = validator.Validate(order).Result;\n",
            "public async Task<int> Sum() {\n    var a = LoadAAsync();\n    var b = LoadBAsync();\n    await Task.WhenAll(a, b);\n    return a.Result + b.Result;\n}\n",
            "_slots.Wait(ct);\n_done.Wait();\n",
        ],
    },
    {
        "id": "cs-sleep-in-async",
        "rule": "P9",
        "level": "fix",
        "langs": _CS,
        "check": check_sleep_in_async,
        "message": "Thread.Sleep in an async method holds the thread it should give back",
        "fix": "await Task.Delay(TimeSpan.FromSeconds(1), ct)",
        "ref": REF,
        "bad": [
            "public async Task PollAsync(CancellationToken ct) {\n    Thread.Sleep(1000);\n    await CheckAsync(ct);\n}\n",
            'app.MapGet("/slow", async () =>\n{\n    Thread.Sleep(500);\n    return await Load();\n});\n',
            "protected override async Task ExecuteAsync(CancellationToken stoppingToken)\n{\n    while (!stoppingToken.IsCancellationRequested)\n    {\n        await Work();\n        System.Threading.Thread.Sleep(TimeSpan.FromSeconds(5));\n    }\n}\n",
        ],
        "good": [
            "public async Task PollAsync(CancellationToken ct) {\n    await Task.Delay(1000, ct);\n    await CheckAsync(ct);\n}\n",
            "public class W {\n    public async Task A() => await B();\n    public void Blocking() {\n        Thread.Sleep(10);\n    }\n}\n",
            "public async Task Start() {\n    new Thread(() => { Thread.Sleep(100); Beep(); }).Start();\n    await Ready();\n}\n",
        ],
    },
    {
        "id": "cs-async-void",
        "rule": "P9",
        "level": "fix",
        "langs": _CS_RAZOR,
        "check": check_async_void,
        "message": "async void: nobody can await it, and an exception inside it ends the process",
        "fix": "return async Task and await it at the call; async void only for event handlers (object sender, EventArgs e), with a try / catch inside",
        "ref": REF,
        "bad": [
            "public async void ProcessOrder(long orderId) {\n    await _service.ShipAsync(orderId);\n}\n",
            "private async void RefreshCache() {\n    await ReloadAsync();\n}\n",
            "public static async void Run(\n    string name,\n    int count)\n{\n    await Go(name, count);\n}\n",
        ],
        "good": [
            "public async Task ProcessOrderAsync(long orderId, CancellationToken ct) {\n    await _service.ShipAsync(orderId, ct);\n}\n",
            "private async void OnSubmitClicked(object? sender, EventArgs e) {\n    await SubmitAsync();\n}\n",
            "private async void OnKeyDown(object sender, RoutedEventArgs e) {\n    await HandleAsync();\n}\n",
            "protected override async void OnAppearing()\n{\n    base.OnAppearing();\n    await vm.LoadAsync();\n}\n",
            "public async void Execute(object? parameter) => await _run();\n",
            "using UnityEngine;\npublic class P : MonoBehaviour {\n    async void Start() { await Load(); }\n}\n",
            "void Init() { bus.Changed += OnChanged; }\nasync void OnChanged(string key) { await Load(key); }\n",
        ],
    },
    {
        "id": "cs-async-lambda-foreach",
        "rule": "P9",
        "level": "fix",
        "langs": _CS,
        "check": check_async_foreach,
        "message": "async lambda given to ForEach is async void: the loop does not wait and errors crash the process",
        "fix": "await Parallel.ForEachAsync(items, new ParallelOptions { MaxDegreeOfParallelism = 8, CancellationToken = ct }, async (x, t) => ...)",
        "ref": REF,
        "bad": [
            "items.ForEach(async item => await SendAsync(item));\n",
            "Parallel.ForEach(orders, async order =>\n{\n    await ShipAsync(order);\n});\n",
            "Parallel.ForEach(urls, new ParallelOptions { MaxDegreeOfParallelism = 4 }, async (url) => await Fetch(url));\n",
        ],
        "good": [
            "await Parallel.ForEachAsync(items, ct, async (item, t) => await SendAsync(item, t));\n",
            "items.ForEach(item => Log(item));\n",
            "Parallel.ForEach(images, image => Resize(image));\nitems.Select(async i => await Go(i));\n",
        ],
    },
    {
        "id": "cs-when-all-unbounded",
        "rule": "P9",
        "level": "check",
        "langs": _CS,
        "check": check_when_all,
        "message": "Task.WhenAll starts one I/O call per item at once: the list size decides the load",
        "fix": "Parallel.ForEachAsync with MaxDegreeOfParallelism, or a SemaphoreSlim(8) around each call; cap the list length first",
        "ref": REF,
        "bad": [
            "var results = await Task.WhenAll(ids.Select(id => _client.GetItemAsync(id, ct)));\n",
            "var tasks = urls.Select(async url => await _http.GetStringAsync(url));\nvar pages = await Task.WhenAll(tasks);\n",
            "await Task.WhenAll(\n    users.Select(u => _mail.SendAsync(u.Email)));\n",
        ],
        "good": [
            "await Task.WhenAll(LoadUserAsync(id), LoadOrdersAsync(id));\n",
            "using var gate = new SemaphoreSlim(8);\nawait Task.WhenAll(ids.Select(async id => { await gate.WaitAsync(ct); try { await Get(id); } finally { gate.Release(); } }));\n",
            "foreach (var chunk in ids.Chunk(10))\n    await Task.WhenAll(chunk.Select(id => _client.GetItemAsync(id, ct)));\n",
            "var tasks = new[] { AAsync(), BAsync() };\nawait Task.WhenAll(tasks);\n",
        ],
    },
    # --------------------------------------------------------------- P16 ---
    {
        "id": "cs-log-interpolated",
        "rule": "P16",
        "level": "check",
        "langs": _CS,
        "check": check_log_interpolated,
        "message": "Log message built with $\"...\" or +: no searchable fields, and the text is built even when disabled",
        "fix": 'constant template with named placeholders: LogInformation("Order {OrderId} paid", id); hot paths: [LoggerMessage]',
        "ref": REF,
        "bad": [
            '_logger.LogInformation($"Order {orderId} created for {userId}");\n',
            '_logger.LogError(ex, $"Failed to charge order {orderId}");\n',
            '_logger.LogWarning($@"Retry {attempt} for {endpoint}");\n',
            '_logger.LogInformation("Order " + orderId + " created");\n',
            'Log.Error(ex, $"Import of {file} failed");\n',
            '_logger.LogInformation(string.Format("Order {0} created", orderId));\n',
        ],
        "good": [
            '_logger.LogInformation("Order {OrderId} created for {UserId}", orderId, userId);\n',
            '_logger.LogError(ex, "Failed to charge order {OrderId}", orderId);\n',
            '_logger.LogInformation("Cache key {Key}", $"order:{orderId}");\n',
            '_logger.LogInformation("Imported {Count} rows " + "from {File}", count, file);\n',
            '_logger.LogInformation($"{nameof(ImportJob)} started");\n',
        ],
    },
]
