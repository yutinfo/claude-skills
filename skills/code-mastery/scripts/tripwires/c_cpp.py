#!/usr/bin/env python3
"""C and C++ tripwires for self_check.py (language keys: c, cpp; build files through "makefile" and "any").

Contract: README.md.
Test alone with:  python3 ../self_check.py --self-test --pack c_cpp
Exit codes (through the engine): 0 = clean, 1 = FIX findings, 2 = usage / I/O error.

A ".h" file has the key "c" even when it holds C++. The "cpp-" rules therefore also run on "c" and
look for tokens that only C++ has (std::, .lock(), new T).
"""
from __future__ import annotations

import re

REF = "references/lang/c-cpp.md"
BOTH = ["c", "cpp"]
BUILD_PATHS = r"(?:^|/)(?:[Gg][Nn][Uu])?[Mm]akefile$|\.mk$|(?:^|/)CMakeLists\.txt$|\.cmake$"

# --- source model: calls with their statement, functions, string constants ---

_FREE = r"(?<![\w.>:])(?:std::|::)?"      # a free function: not obj.f(), p->f(), Other::f()
_STMT_CUT = re.compile(r"[;{}]")
_TOKENS = re.compile(r"[;{}]")
_CONTROL = re.compile(r"^\W*(?:\}?\s*else\s+)?(?:if|for|while|switch|catch|do|else)\b")
_FUNC_TAIL = re.compile(
    r"\)\s*(?:(?:const|noexcept|override|final|mutable|volatile|&&?)\s*){0,4}(?:->\s*[\w:<>,*& ]{1,60})?\s*$")
_FUNC_NAME = re.compile(r"(~?[A-Za-z_]\w*)\s*\(")
_KEYWORD_LAST = frozenset(
    "return else do throw co_return co_await co_yield case goto and or not in if while for switch".split())
_PROTO_ARG = re.compile(
    r"^\s*(?:(?:const|volatile|struct|union|enum|unsigned|signed|register|IN|OUT)\s+[A-Za-z_]"
    r"|(?:void|char|wchar_t|short|int|long|float|double|size_t|ssize_t|FILE|LPSTR|LPCSTR|LPWSTR|\w{1,30}_t)\b\s*(?:[\w*&,\[]|$))")
_MACRO_LINE = re.compile(r"^\s*#\s*(?:define|undef|if|elif|ifdef|ifndef|pragma|error|warning)\b")
_HASH_LINE = re.compile(r"^[ \t]*#[^\n]*$", re.M)
_LABEL = re.compile(r"^\s*(?:case\b[^:?]{1,60}|default|[A-Za-z_]\w*)\s*:(?!:)")
_CONST_STR = re.compile(r"\b([A-Za-z_]\w*)\s*(?:\[[^\]\n]{0,30}\])?\s*=\s*(?:L|u8|u|U|R)?\"")
_DEFINE_STR = re.compile(r"^\s*#\s*define\s+([A-Za-z_]\w*)\s+(?:L|u8|u|U|R)?\"", re.M)
_CONST_TABLE = re.compile(r"\b([A-Za-z_]\w*)\s*(?:\[[^\]\n]{0,30}\]\s*){1,2}=\s*\{")
_ANY_ASSIGN = re.compile(r"\b([A-Za-z_]\w*)\s*(?:\[[^\]\n]{0,30}\])?\s*[+]?=(?!=)\s*(?!\s|L?\"|u8\"|[uUR]\")")

_LAST = [None, None]      # the source model of the file under scan: rules of a pack share it


class _Site(object):
    """One call: line, name (without std::), args, before / after (the rest of its statement)."""
    __slots__ = ("line", "name", "args", "start", "close", "before", "after")


class _Source(object):
    def __init__(self, ctx):
        self.ctx = ctx
        t = ctx.nostr
        starts = [0]
        for ln in ctx.nostr_lines:
            starts.append(starts[-1] + len(ln) + 1)
        self.starts = starts
        self._funcs = None
        self._consts = None
        self.text = t
        self.macro_lines = set()           # "#define" and the lines it continues on
        inside = False
        for i, ln in enumerate(ctx.lines):
            if inside or ln.lstrip()[:1] == "#" and _MACRO_LINE.match(ln):
                self.macro_lines.add(i + 1)
                inside = ln.rstrip().endswith("\\")

    def functions(self):
        """[(open brace offset, close offset, header text)] of function bodies, outermost first."""
        if self._funcs is None:
            out = []
            stack = []
            cut = 0
            inside = 0
            t = self.text
            for m in _TOKENS.finditer(t):
                c = m.group()
                if c == "{":
                    head = t[max(cut, m.start() - 600):m.start()]
                    is_func = (not inside and _FUNC_TAIL.search(head[-160:]) is not None
                               and not _CONTROL.match(head))
                    if not is_func and not inside and re.search(r"\)\s*:[^:?]", head[-400:]):
                        is_func = not _CONTROL.match(head)       # constructor with an initializer list
                    stack.append((m.start(), head if is_func else None))
                    inside += 1 if is_func else 0
                elif c == "}" and stack:
                    pos, head = stack.pop()
                    if head is not None:
                        inside -= 1
                        out.append((pos, m.start(), head))
                cut = m.end()
            out.sort()
            self._funcs = out
        return self._funcs

    def function_at(self, offset):
        """(body start, body end, header) around an offset; the whole file when there is none."""
        for a, b, head in self.functions():
            if a <= offset <= b:
                return a, b, head
            if a > offset:
                break
        return 0, len(self.text), ""

    def constants(self):
        """Names that only ever hold string literals of this file."""
        if self._consts is None:
            t = self.text
            names = set(m.group(1) for m in _CONST_STR.finditer(t))
            names -= set(m.group(1) for m in _ANY_ASSIGN.finditer(t))
            names |= set(m.group(1) for m in _DEFINE_STR.finditer(t))
            names |= set(m.group(1) for m in _CONST_TABLE.finditer(t))
            self._consts = names
        return self._consts

    def before(self, offset):
        """The text of the statement in front of an offset, without preprocessor lines and labels."""
        lo = max(0, offset - 500)
        s = self.text[lo:offset]
        cut = 0
        for m in _STMT_CUT.finditer(s):
            cut = m.end()
        s = s[cut:]
        if "#" in s:
            s = _HASH_LINE.sub("", s)
        m = _LABEL.match(s)
        return s[m.end():] if m else s


def _source(ctx):
    if _LAST[0] is not ctx:
        _LAST[1] = _Source(ctx)
        _LAST[0] = ctx
    return _LAST[1]


def _is_declaration(before, args):
    """A prototype or a definition of the function itself, not a call."""
    if _PROTO_ARG.match(args):
        return True
    b = before.rstrip()
    if not b or b[-1] not in "*&>" and not (b[-1].isalnum() or b[-1] == "_"):
        return False
    if "=" in b or b.count("(") > b.count(")") or re.search(r"[?,|!+/%<-]\s*[*&]*$", b):
        return False
    words = re.findall(r"[A-Za-z_]\w*", b[-200:])
    if not words or any(w in _KEYWORD_LAST for w in words[-3:]):
        return False
    if re.search(r"[A-Z]{3}", words[-1]) and "\n" in before[len(b):]:
        return False                       # a macro statement such as Py_BEGIN_ALLOW_THREADS on its own line
    return True


def _sites(ctx, names, view="nostr", prefix=_FREE):
    """Yield a _Site for every call of one of the names (a regex alternation)."""
    src = _source(ctx)
    rx = re.compile(prefix + r"(?:" + names + r")[ \t]*\(")
    where = {}
    for line, callee, args in ctx.calls(prefix + r"(?:" + names + r")", view=view):
        if line not in where:
            where[line] = [m for m in rx.finditer(ctx.nostr_lines[line - 1])]
        spots = where[line]
        if not spots:
            continue
        m = spots.pop(0)
        if line in src.macro_lines:
            continue
        s = _Site()
        s.line = line
        s.name = re.split(r"::|\.|->", callee)[-1].strip()
        s.args = args
        s.start = src.starts[line - 1] + m.start()
        s.close = src.starts[line - 1] + m.end() + len(args)
        s.before = src.before(s.start)
        s.after = src.text[s.close + 1:s.close + 81]
        if callee[0] not in ".-" and _is_declaration(s.before, args):
            continue
        yield s


def _split_top_args(args_text):
    """Split a call argument string on top-level commas (string-aware)."""
    out = []
    depth = 0
    start = 0
    quote = ""
    skip = False
    for idx, ch in enumerate(args_text):
        if skip:
            skip = False
        elif quote:
            if ch == "\\":
                skip = True
            elif ch == quote:
                quote = ""
        elif ch == '"' or ch == "'" and not args_text[idx - 1:idx].isalnum():
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth > 0:
                depth -= 1
        elif ch == "," and depth == 0:
            out.append(args_text[start:idx].strip())
            start = idx + 1
    tail = args_text[start:].strip()
    if tail or out:
        out.append(tail)
    return out


_CAST = re.compile(r"^(?:\([A-Za-z_][\w\s*:<>]{0,40}\)|(?:static|reinterpret|const)_cast\s*<[^<>]{1,40}>)\s*(?=[\w&*(])")


def _bare(expr):
    """The expression without white space, outer parentheses and leading casts."""
    s = expr.strip()
    for _i in range(4):
        m = _CAST.match(s)
        if m:
            s = s[m.end():].strip()
            continue
        if s.startswith("(") and s.endswith(")"):
            depth = 0
            for i, ch in enumerate(s):
                depth += 1 if ch == "(" else -1 if ch == ")" else 0
                if depth == 0:
                    break
            if i == len(s) - 1:
                s = s[1:-1].strip()
                continue
        break
    return re.sub(r"\s+", "", s)


def _leaf(expr):
    """user->auth.token[3] -> token"""
    m = re.search(r"([A-Za-z_]\w*)(?:\[[^\]]*\]|\(\))*$", _bare(expr))
    return m.group(1) if m else ""


def _root(expr):
    m = re.search(r"[A-Za-z_]\w*", _bare(expr))
    return m.group(0) if m else ""


_LIT = r'(?:L|u8|u|U|R)?"[^"]*"'
_ALL_LIT = re.compile(r"^(?:\s|" + _LIT + r"|\b[A-Z][A-Z0-9_]*\b)*$")


def _is_constant_text(ctx, expr):
    """A literal, literals joined with macros, a choice between them, or a name that only holds one."""
    e = expr.strip()
    if e.startswith("(") and e.endswith(")"):
        e = e[1:-1].strip()
    if "?" in e:
        e = e.split("?", 1)[1]
        parts = re.split(r"(?<!:):(?!:)", e)
    else:
        parts = [e]
    for p in parts:
        p = p.strip().strip("()").strip()
        if p in ("NULL", "nullptr", "0") or p and _ALL_LIT.match(p):
            continue
        m = re.match(r"^([A-Za-z_]\w*)(?:\[[^\]]*\]){0,2}(?:\.c_str\(\))?$", p)
        if m and (m.group(1) in _source(ctx).constants() or re.match(r"k[A-Z]", p)):
            continue
        return False
    return True


def _words(name):
    """generateSessionToken / generate_session_token -> [generate, session, token]"""
    return [w.lower() for w in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+", name)]


def _window(ctx, first, last, view="nostr"):
    lines = ctx.nostr_lines if view == "nostr" else ctx.code_lines
    return "\n".join(lines[max(0, first - 1):max(0, last)])


def _call_check(names, args_match=None, args_missing=None, skip=None):
    """check(ctx) for a C library function: never a prototype, a macro or a method."""
    am = re.compile(args_match) if args_match else None
    an = re.compile(args_missing) if args_missing else None

    def _check(ctx):
        for s in _sites(ctx, names):
            if am is not None and am.search(s.args) is None:
                continue
            if an is not None and an.search(s.args) is not None:
                continue
            if skip is not None and skip(ctx, s):
                continue
            yield s.line, None

    return _check


# --- S18: bounds and lifetime ------------------------------------------------

_SIZE_WORK = re.compile(r"\b\w*(?:alloc|ALLOC)\w*\s*\(|\bnew\s+(?:char|wchar_t|unsigned\s+char|std::byte|uint8_t)\s*\[")
_PCT = re.compile(r"%([-+ #0']{0,5})(\*|\d{1,6})?(?:\.(\*|\d{1,6}))?(hh|h|ll|l|L|q|j|z|t)?([a-zA-Z%\[])")


def _literal_text(code_args):
    """All string literals of an argument text (code view), joined."""
    out = ""
    for m in re.finditer(r'"((?:[^"\\\n]|\\.){0,2000})"', code_args):
        if re.search(r"%[-+ #0-9.]{0,12}$", out):
            out += "d"                      # "%" PRIu64 "...": the macro holds a number conversion
        out += m.group(1)
    return out


# if (len >= MAX_PATH) { ...; return -1; }
_LENGTH_GUARD = re.compile(
    r"\bif\s*\([^;{}<>]{0,120}(?:[lL]en|LEN)(?![a-z])[^;{}<>]{0,60}>=?\s*(?!0\b)[^;{}]{0,60}\)\s*\{?[^{}]{0,200}\b(?:return|goto|throw|abort|exit|\w*raise)\b")


def _allocated_or_checked(ctx, s, dst, src_expr):
    """The destination was allocated for this text, or the length was compared, in the same function."""
    src = _source(ctx)
    a, _b, _h = src.function_at(s.start)
    above = src.text[max(a, s.start - 1800):s.start]
    names = "|".join(re.escape(x) for x in (_leaf(dst), _root(dst)) if x) or "\x00"
    if _LENGTH_GUARD.search(above):
        return True
    for m in re.finditer(r"\b(?:" + names + r")\s*=\s*([^;]{0,200})", above):
        if _SIZE_WORK.search(m.group(1)):
            return True
    if re.search(r"\b\w*(?:strlen|size|len|length)\b[^;{}\n]{0,80}(?:<|>)", src.before(s.start)):
        return True
    name = _root(src_expr) if src_expr else ""
    if name and re.search(r"\b(?:strlen|strnlen|wcslen)\s*\(\s*" + re.escape(name) + r"\b[^;{}]{0,80}(?:<|>)", above):
        return True
    return False


def unsafe_string_copy(ctx):
    """S18: strcpy / strcat / sprintf without any size, except constant or measured copies."""
    code = ctx.code
    for s in _sites(ctx, r"strcpy|strcat|stpcpy|wcscpy|wcscat|lstrcpy[AW]?|lstrcat[AW]?|sprintf|vsprintf"):
        parts = _split_top_args(s.args)
        if len(parts) < 2 or not parts[0]:
            continue
        if s.name in ("sprintf", "vsprintf"):
            if s.name == "sprintf" and not _text_conversion(code[s.close - len(s.args):s.close]):
                continue                    # numbers only: c-sprintf-numbers
            if _allocated_or_checked(ctx, s, parts[0], ""):
                continue
        else:
            if _is_constant_text(ctx, parts[1]) or _allocated_or_checked(ctx, s, parts[0], parts[1]):
                continue
        yield s.line, None


_LITERAL_CHOICE = re.compile(r'^[^?"]{1,200}\?\s*"[^"\n]{0,200}"\s*:\s*"[^"\n]{0,200}"$')


def _text_conversion(code_args):
    """True when a printf format can write text of any length (%s without a precision, or no literal)."""
    parts = _split_top_args(code_args)
    fmt = parts[1] if len(parts) > 1 else ""
    if '"' not in fmt:
        return True
    text = _literal_text(fmt)
    if text in ("%s", "%s\\n") and len(parts) == 3 and _LITERAL_CHOICE.match(parts[2]):
        return False
    for m in _PCT.finditer(text):
        if m.group(5) in "sS[" and m.group(3) is None:
            return True
        if m.group(5) in "fF" and m.group(3) is None:
            return True
    return False


def sprintf_numbers(ctx):
    """S18: sprintf that writes only numbers: bounded, but the buffer size is not checked."""
    code = ctx.code
    for s in _sites(ctx, r"sprintf"):
        args = code[s.close - len(s.args):s.close]
        parts = _split_top_args(args)
        if len(parts) < 3 or _text_conversion(args):
            continue
        if '"' in parts[1] and not re.search(r"%[-+ #0-9.*]{0,12}(?:hh|h|ll|l|j|z|t|L)?[diouxXeEgGaAcp]", _literal_text(parts[1])):
            continue                        # "%s" with a choice of literals
        yield s.line, None


_SCANF_INDEX = {
    "scanf": 0, "vscanf": 0, "wscanf": 0, "vwscanf": 0,
    "fscanf": 1, "vfscanf": 1, "sscanf": 1, "vsscanf": 1,
    "fwscanf": 1, "vfwscanf": 1, "swscanf": 1, "vswscanf": 1,
}
_UNBOUNDED_SCANF_CONV = re.compile(r"(?:^|[^%])(?:%%){0,8}%(?:hh|h|ll|l|j|z|t|L)?(?:s|S|\[)")


def scanf_unbounded_string(ctx):
    """S18: scanf family with a %s or %[ conversion that has no width."""
    for s in _sites(ctx, r"(?:[fs]|v[fs]?)?w?scanf", view="code"):
        idx = _SCANF_INDEX.get(s.name)
        parts = _split_top_args(s.args)
        if idx is None or len(parts) <= idx + 1:
            continue
        if any(_UNBOUNDED_SCANF_CONV.search(m.group(1))
               for m in re.finditer(r'"((?:[^"\\\n]|\\.){0,400})"', parts[idx])):
            yield s.line, None


_LEN_CALL = re.compile(r"\b(?:strlen|wcslen)\s*\(\s*([^()]{1,80}?)\s*\)")


def copy_strlen_source(ctx):
    """S18: memcpy / memmove / strncpy bounded by strlen(source), the destination never measured."""
    src = _source(ctx)
    for s in _sites(ctx, r"memcpy|memmove|strncpy|wcsncpy|wmemcpy"):
        parts = _split_top_args(s.args)
        if len(parts) < 3:
            continue
        source = _bare(parts[1])
        length = parts[2]
        if not source or '"' in source or re.search(r"\b(?:sizeof|min|MIN)\b", length):
            continue
        a, _b, _h = src.function_at(s.start)
        above = src.text[max(a, s.start - 1800):s.start]
        m = _LEN_CALL.search(length)
        var = ""
        if m is None:
            mv = re.match(r"^\(?\s*([A-Za-z_]\w*)\s*(?:\+\s*1)?\s*\)?$", length)
            if mv is None:
                continue
            var = mv.group(1)
            sets = [x for x in re.finditer(r"\b" + re.escape(var) + r"\s*=(?!=)\s*([^;]{1,120});", above)]
            if not sets:
                continue
            m = re.match(r"^(?:\([\w ]{1,20}\)\s*)?(?:std::)?(?:strlen|wcslen)\s*\(\s*([^()]{1,80}?)\s*\)\s*(?:\+\s*1\s*)?$",
                         sets[-1].group(1))
            if m is None:
                continue
        if _bare(m.group(1)) != source or _is_constant_text(ctx, parts[1]):
            continue
        # A pointer that walks through a buffer, a comparison of the length, an allocation: it was measured.
        if var and re.search(r"\b" + re.escape(var) + r"\b[^;\n]{0,60}(?:<|>)|(?:<|>)=?[^;\n]{0,60}\b" + re.escape(var) + r"\b"
                             r"|\(\s*[^;()]{0,60}\b" + re.escape(var) + r"\b[^;]{0,60}\)\s*(?:<|>)", above):
            continue
        if _SIZE_WORK.search(above) or re.search(r"\b\w*(?:reserve|resize|grow|ensure|expand|room|space|capacity)\w*\s*\(", above, re.I):
            continue
        if re.search(r"\b(?:strlen|wcslen)\s*\([^()]{1,60}\)[^;\n]{0,40}(?:<|>)|(?:<|>)=?\s*[^;\n]{0,40}\b(?:strlen|wcslen)\s*\(", above):
            continue
        if re.search(r"\bwhile\s*\(|\bfor\s*\(", s.before):
            continue
        out = _leaf(_bare(parts[0]))
        if out and re.search(r"\([^;{}]{0,120}&\s*" + re.escape(out) + r"\b[^;{}]{0,80}\)", above):
            continue                        # make_buffer(env, len, &dst) allocated it
        yield s.line, None


_ZERO_STORE = r"\s*=\s*(?:\([\w ]{1,12}\)\s*)?(?:L?'\\(?:0|x00|000)'|0|NUL|EOS)\s*[;,)]"


def strncpy_no_null_term(ctx):
    """S18: strncpy into a buffer that nothing terminates or zero-fills."""
    src = _source(ctx)
    for s in _sites(ctx, r"strncpy|wcsncpy", view="code"):
        parts = _split_top_args(s.args)
        if len(parts) < 3:
            continue
        dst = _bare(parts[0])
        if not re.match(r"^[A-Za-z_][\w.>\-\[\]]*$", dst):
            continue
        a, b, _h = src.function_at(s.start)
        after = ctx.code[s.close:min(b, s.close + 500)]
        leaf = re.escape(_leaf(dst) or dst)
        if re.search(r"\b" + leaf + r"\s*(?:\[[^\]\n]{0,40}\]\s*)?\[[^;\n]{1,80}\]" + _ZERO_STORE, after):
            continue
        if re.search(r"\*\s*\(?\s*[^;\n]{0,40}\b" + leaf + r"\b[^;\n]{0,60}" + _ZERO_STORE, after):
            continue
        if re.search(r"\breturn\s+" + re.escape(parts[2]) + r"\s*;", after):
            continue                        # the caller gets the length: raw bytes, not a C string
        root = re.escape(_root(dst))
        above = ctx.code[max(0, a, s.start - 4000):s.start]
        zeroed = (r"\b(?:memset|bzero|ZeroMemory|SecureZeroMemory)\s*\([^;\n]{0,60}\b(?:" + root + "|" + leaf + r")\b"
                  r"|\b(?:" + root + "|" + leaf + r")\s*(?:\[[^\]\n]{0,40}\])?\s*(?:=\s*)?\{\s*(?:0|'\\0'|\"\")?\s*\}"
                  r"|\b(?:" + root + "|" + leaf + r")\s*=[^;\n]{0,60}\b\w*(?:calloc|zalloc|new0|alloc0)\w*\s*\("
                  r"|\b(?:" + root + "|" + leaf + r")\s*\[[^\]\n]{1,60}\]" + _ZERO_STORE)
        if re.search(zeroed, above):
            continue
        yield s.line, None


def strncat_full_size(ctx):
    """S18: strncat(dst, src, sizeof dst): the third argument is the space left, not the buffer size."""
    for s in _sites(ctx, r"strncat|wcsncat"):
        parts = _split_top_args(s.args)
        if len(parts) != 3:
            continue
        dst = _bare(parts[0])
        n = re.sub(r"\s+", "", parts[2])
        if re.match(r"^\(?sizeof\(?" + re.escape(dst) + r"\)?(?:-1)?\)?$", n):
            yield s.line, None


def snprintf_offset(ctx):
    """S18: off += snprintf(buf + off, size - off, ...) with no check: snprintf returns the wanted length."""
    src = _source(ctx)
    for s in _sites(ctx, r"v?snprintf"):
        m = re.search(r"([A-Za-z_][\w.>\-]*)\s*\+=\s*(?:\(\w{1,20}\)\s*)?$", s.before)
        parts = _split_top_args(s.args)
        if m is None or len(parts) < 3:
            continue
        off = re.escape(m.group(1))
        if not re.search(r"-\s*" + off + r"\b", parts[1]):
            continue
        a, b, _h = src.function_at(s.start)
        body = src.text[a:b]
        size = re.escape(re.split(r"\s*-\s*" + off, parts[1])[0].strip("( "))
        if size and re.search(r"(?:<|>)=?\s*" + size + r"(?!\w)", body):
            continue
        if re.search(r"(?<![\w.>])" + off + r"\s*(?:<|>)|(?:<|>)=?\s*(?:\(\w{1,20}\)\s*)?" + off + r"\b", body):
            continue
        yield s.line, None


_DIES = re.compile(r"\b(?:abort|_?exit|_Exit|errx?|\w*(?:die|fatal|panic|oom|out_of_memory|no_memory|nomem)\w*)\)?\s*\(", re.I)


def realloc_same_pointer(ctx):
    """S18: p = realloc(p, ...): the old block leaks when realloc fails."""
    for s in _sites(ctx, r"realloc|reallocarray"):
        parts = _split_top_args(s.args)
        if len(parts) < 2:
            continue
        ptr = _bare(parts[0])
        if not ptr or ptr in ("NULL", "nullptr", "0"):
            continue
        before = re.sub(r"\s+", "", s.before)
        for _i in range(3):
            before = re.sub(r"(?:\([\w*:<>]{1,60}\)|(?:static|reinterpret)_cast<[^<>]{1,40}>\(?|\()$", "", before)
        if not before.endswith(ptr + "="):
            continue
        rest = before[:-len(ptr) - 1]
        if rest and (rest[-1].isalnum() or rest[-1] in "_.>*"):
            continue
        if _DIES.search(_window(ctx, s.line, ctx.line_of(s.close) + 4)):
            continue
        saved = re.search(r"\b(\w+)\s*=\s*" + re.escape(ptr) + r"\s*;", _window(ctx, s.line - 40, s.line - 1))
        if saved and re.search(r"\bfree\s*\(\s*" + saved.group(1) + r"\s*\)", _window(ctx, s.line, s.line + 8)):
            continue                        # the old pointer was kept and is freed
        yield s.line, None


_FACTOR = re.compile(r"(?<![\w.>)])((?:\([\w ]{1,20}\)\s*)?[A-Za-z_]\w*(?:(?:\.|->)[A-Za-z_]\w*){0,3})\s*\*\s*(?=((?:\([\w ]{1,20}\)\s*)?[A-Za-z_]\w*(?:(?:\.|->)[A-Za-z_]\w*){0,3})(?![\w(]))")
_SIZEOF = re.compile(r"\bsizeof\s*(?:\([^()]{0,80}(?:\([^()]{0,40}\))?[^()]{0,20}\)|\*?\s*[\w.>\-\[\]]{1,60})")
_CONST_NAME = re.compile(r"^(?:[A-Z][A-Z0-9_]*|k[A-Z]\w*)$")
_OVERFLOW_GUARD = re.compile(
    r"ckd_mul|_mul_overflow|umul|SIZE_MAX|INT_MAX|UINT_MAX|SSIZE_MAX|PTRDIFF_MAX|(?<![a-z])overflow|"
    r"safe_mul|checked_mul|mul_ok|mult_ok|numeric_limits", re.I)
_FROM_INPUT = re.compile(
    r"\b(?:atoi|atol|atoll|strtou?ll?|strtou?l|ntohl|ntohs|be\d\dtoh|le\d\dtoh|(?:std::)?sto(?:i|l|ul|ull)|read_?u?(?:int)?(?:16|32|64)\w*|get_?u?(?:16|32|64)\w*)\s*\("
    r"|\*\s*\(\s*(?:const\s+)?(?:unsigned\s+|u)?(?:int|short|long|int\d\d_t)\s*\*\s*\)")


def alloc_mul_overflow(ctx):
    """S18: an allocation size that multiplies two variables, or an input count with sizeof, unchecked."""
    src = _source(ctx)
    for s in _sites(ctx, r"malloc|realloc|valloc|xmalloc|g_malloc0?|av_malloc|kmalloc|vmalloc"):
        parts = _split_top_args(s.args)
        idx = 1 if s.name == "realloc" else 0
        if len(parts) <= idx or "*" not in parts[idx]:
            continue
        size = parts[idx]
        plain = _SIZEOF.sub("SIZEOF", size)
        a, _b, _h = src.function_at(s.start)
        above = src.text[max(a, s.start - 2500):s.start]
        names = []
        product = False
        for m in _FACTOR.finditer(plain):
            left, right = _leaf(m.group(1)), _leaf(m.group(2))
            var = [x for x in (left, right) if x and not _CONST_NAME.match(x)]
            names += var
            product = product or len(var) == 2
        if not product:
            # count * sizeof(T): only when the count was parsed from input in this function
            if "SIZEOF" not in plain or len(set(names)) != 1:
                continue
            x = re.search(r"\b" + re.escape(names[0]) + r"\s*=(?!=)\s*([^;]{1,160});", above)
            if x is None or not _FROM_INPUT.search(x.group(1)):
                continue
        if _OVERFLOW_GUARD.search(above[-1200:]):
            continue
        if any(re.search(r"(?<![\w.])(?:\w+(?:\.|->)){0,3}" + re.escape(n) + r"\s*(?:>|<=?\s*[1-9A-Z])|/\s*(?:\w+(?:\.|->)){0,3}" + re.escape(n) + r"\b", above)
               for n in set(names)):
            continue
        yield s.line, None


def alloca_dynamic(ctx):
    """S18: alloca with a size that is neither constant nor compared before."""
    src = _source(ctx)
    for s in _sites(ctx, r"alloca|__builtin_alloca|_alloca"):
        size = _SIZEOF.sub("SIZEOF", s.args)
        names = [n for n in re.findall(r"[A-Za-z_]\w*", size) if not _CONST_NAME.match(n) and n not in ("size_t", "unsigned", "int", "long")]
        if not names:
            continue
        if re.search(r"(?:<|>)=?[^;?]{0,60}\?", s.before):
            continue
        a, _b, _h = src.function_at(s.start)
        above = src.text[max(a, s.start - 1500):s.start]
        if any(re.search(r"\b" + re.escape(n) + r"\b\s*(?:<|>)", above) for n in names):
            continue
        yield s.line, None


_NEW = re.compile(r"(?<![\w.:>])new\s+(?:\(\s*std::nothrow\s*\)\s*)?((?:const\s+|unsigned\s+|struct\s+)?[A-Za-z_][\w:]{0,60}(?:\s*<[^;{}()]{0,80}>)?)\s*([\[({;,)]|$)", re.M)
_DELETE = re.compile(r"(?<![\w.:>=])delete\s*(?:\[\s*\])?\s*([A-Za-z_][\w.>\-\[\]]{0,80})\s*[;,)]")
_CPP_ONLY = re.compile(r"\bstd::|\bnamespace\s+\w|\btemplate\s*<|\bclass\s+\w+\s*[:{]|#\s*include\s*<(?:string|vector|memory|iostream|map)>")
_OWNED_ELSEWHERE = re.compile(
    r"#\s*include\s*[<\"](?:Q[A-Z]\w+|Qt\w+/|wx/|napi\.h|node_api\.h|node\.h|nan\.h|juce|gtkmm|FL/|JuceHeader)", re.I)
_SMART = re.compile(r"\b(?:unique_ptr|shared_ptr|make_unique|make_shared|intrusive_ptr|scoped_ptr|auto_ptr|scoped_refptr|RefPtr|ComPtr|WeakPtr|\w*Ptr\s*<|\w+Ptr)\b|\breset\s*\($|\bstatic\b|\bemplace_back\b|\boperator\b")


def naked_new_delete(ctx):
    """S18: a raw array new, a new with its manual delete in the same file, a factory that returns new."""
    if ctx.lang == "c" and not ctx.has(_CPP_ONLY.pattern):
        return
    if _OWNED_ELSEWHERE.search(ctx.code):
        return
    src = _source(ctx)
    t = src.text
    freed = {}
    for m in _DELETE.finditer(t):
        freed.setdefault(_leaf(m.group(1)), m.start())
    for m in _NEW.finditer(t):
        line = ctx.line_of(m.start())
        if line in src.macro_lines:
            continue
        before = src.before(m.start())
        if _SMART.search(before):
            continue
        a = re.search(r"([A-Za-z_][\w.>\-\[\]]*)\s*(?:=|\()\s*$", before)
        name = _leaf(a.group(1)) if a and "return" not in before else ""
        handed_out = name and re.search(r"[*&]\s*\w+\s*=\s*$|\bauto\s+\w+\s*=\s*$", before) and re.search(
            r"\breturn\s+" + re.escape(name) + r"\s*;", t[m.start():src.function_at(m.start())[1]])
        if m.group(2) == "[" or handed_out or name and name in freed or re.search(r"\breturn\s*$", before):
            yield line, None


_SECRET_LAST = frozenset("password passwd passphrase secret pwd passcode pin cvv token otp".split())
_SECRET_PAIR = frozenset(
    "private_key api_key secret_key signing_key encryption_key enc_key aes_key hmac_key master_key session_key"
    " auth_key access_key shared_key root_key derived_key round_key session_token auth_token".split())
_TAIL_WORDS = frozenset("buf buffer data bytes str string hex raw val value ptr copy tmp plain text 1 2 32 64 128 256".split())


def _secret_name(name, bare_key=False):
    """True for password, apiKey, session_key_buf; False for token_count, key_size, monkey."""
    w = _words(name)
    while len(w) > 1 and w[-1] in _TAIL_WORDS:
        w.pop()
    if not w:
        return False
    if w[-1] in _SECRET_LAST or "_".join(w[-2:]) in _SECRET_PAIR:
        return True
    return bare_key and w[-1] in ("key", "keys")


def memset_secret_wipe(ctx):
    """S11: memset(secret, 0, n) as the last use before free or the end of a local's scope."""
    src = _source(ctx)
    for s in _sites(ctx, r"memset|bzero|ZeroMemory|RtlZeroMemory"):
        parts = _split_top_args(s.args)
        if s.name == "memset" and (len(parts) < 3 or not re.match(r"^(?:0|0x0{1,2}|'\s*'|0U)$", parts[1])):
            continue
        if not parts:
            continue
        target = _bare(parts[0]).lstrip("&")
        leaf = _leaf(target)
        if not leaf or not _secret_name(leaf, True):
            continue
        a, b, _h = src.function_at(s.start)
        if not a and b == len(src.text):
            continue
        rest = src.text[s.close + 1:b]
        used = r"(?<![\w.>])(?:\w+(?:\.|->)){0,3}" + re.escape(leaf) + r"\b"
        release = re.compile(r"\b\w*(?:free|munlock|delete|VirtualUnlock)\w*\s*(?:\[\s*\]\s*)?\(?\s*[^;]{0,20}\b(?:"
                             + re.escape(leaf) + "|" + re.escape(_root(target)) + r")\b[^;]{0,40};")
        released = release.search(rest) is not None
        if re.search(used, release.sub(";", re.sub(r"\b(?:memset|bzero)\s*\([^;]{0,120};", ";", rest))):
            continue
        local = re.search(r"(?:^|[;{}])\s*(?:unsigned\s+|const\s+)?(?:char|wchar_t|uint8_t|u_char|BYTE|int|std::array<[^;{}]{1,40}>|struct\s+\w+|\w+_t)\s+"
                          r"[^;(){}]{0,80}\b" + re.escape(_root(target)) + r"\s*(?:\[|[;,={])", src.text[a:s.start], re.M)
        if released or local:
            yield s.line, None


# --- S1: format strings, commands, SQL ---------------------------------------

_FMT_ARG_INDEX = {
    "printf": 0, "wprintf": 0, "g_print": 0, "g_printerr": 0, "warn": 0, "warnx": 0, "NSLog": 0,
    "fprintf": 1, "fwprintf": 1, "dprintf": 1, "syslog": 1, "err": 1, "errx": 1, "sprintf": 1,
    "snprintf": 2,
}
_GETTEXT = re.compile(r"^(?:_|N_|gettext|dgettext|ngettext|tr|QT_TR_NOOP|__VA_\w+)\b")


def format_string_var(ctx):
    """S1: printf(text) where text is not a literal and there are no further arguments."""
    names = r"printf|wprintf|fprintf|fwprintf|dprintf|sprintf|snprintf|syslog|g_print|g_printerr"
    if re.search(r"#\s*include\s*<err\.h>", ctx.code):
        names += r"|errx?|warnx?"
    for s in _sites(ctx, names):
        idx = _FMT_ARG_INDEX[s.name]
        parts = _split_top_args(s.args)
        if len(parts) != idx + 1 or not parts[idx]:
            continue
        fmt = parts[idx]
        if '"' in fmt and "?" not in fmt and "+" not in fmt or _GETTEXT.match(fmt) or "..." in fmt:
            continue
        if _is_constant_text(ctx, fmt):
            continue
        yield s.line, None


_SHELL_NAME = re.compile(r'"(?:/usr/bin/|/bin/)?(?:env|(?:ba|z|da|k)?sh)"')


def dynamic_command(ctx):
    """S1: system / popen with a computed command, or execl("/bin/sh", "sh", "-c", command)."""
    for s in _sites(ctx, r"_?w?system|_?w?popen"):
        parts = _split_top_args(s.args)
        if parts and parts[0] and not _is_constant_text(ctx, parts[0]):
            yield s.line, None
    for s in _sites(ctx, r"execlp?e?|_?spawnlp?e?", view="code"):
        parts = _split_top_args(s.args)
        if '"-c"' in parts[:-1] and any(_SHELL_NAME.search(p) for p in parts[:2]):
            cmd = parts[parts.index('"-c"') + 1]
            if not _is_constant_text(ctx, re.sub(r'"(?:[^"\\]|\\.)*"', '" "', cmd)):
                yield s.line, None


_SQL_START = re.compile(
    r"\b(?:SELECT\s[\s\S]{0,400}?\bFROM|INSERT\s+(?:OR\s+\w+\s+)?INTO|REPLACE\s+INTO|UPDATE\s+\S{1,60}\s+SET|DELETE\s+FROM"
    r"|DROP\s+(?:TABLE|DATABASE|INDEX)|ALTER\s+TABLE|CREATE\s+(?:TABLE|USER|INDEX|DATABASE))\b", re.I)
_SQL_PART = re.compile(r"\b(?:WHERE|AND|OR|VALUES|ORDER\s+BY|LIMIT|SET|LIKE|IN|FROM)\b", re.I)
_SQL_SINK = re.compile(
    r"(?<![\w.>:])(?:sqlite3_(?:exec|get_table|prepare(?:16)?(?:_v[23])?)|mysql_(?:real_)?query|mysql_stmt_prepare"
    r"|PQ(?:exec|sendQuery|prepare)|SQL(?:ExecDirect|Prepare)[AW]?)\s*\("
    r"|(?:\.|->)\s*(?:exec|exec0|exec1|exec_params\w{0,2}|execute|executeQuery|executeUpdate|execSql\w{0,8}|query|query_value|prepare|prepareStatement)(?:<[^<>()]{0,40}>)?\s*\("
    r"|\bSQLite::Statement\s+\w+\s*[({]")
_SQL_ESCAPED = re.compile(r"escape_string|PQescape|quote_name|\bquote\s*\(|%[qQw]\b|%[qQw]['\")]|[eE]scape\w{0,20}\s*\(")
_CONCAT = re.compile(r"\"\s*(?:\+|<<)\s*(?![\"\s]|std::to_string|to_string|std::endl|[A-Z][A-Z0-9_]+\b(?!\()|k[A-Z])[A-Za-z_(]"
                     r"|\)\s*\.\s*(?:arg|append)\s*\(\s*(?![\"\d\s])[A-Za-z_]"
                     r"|[\w)\]]\s*\+\s*\"")
_LHS = re.compile(r"(?:^|[\s*&(])([A-Za-z_]\w*)\s*(?:\+?=(?!=)|<<|\(|\{)")


def _sql_literals(ctx):
    """Yield (offset, text) for each run of adjacent string literals that looks like SQL."""
    for m in re.finditer(r'"(?:[^"\\\n]|\\[\s\S]){0,2000}"(?:\s{0,200}"(?:[^"\\\n]|\\[\s\S]){0,2000}"){0,30}', ctx.code):
        if _SQL_START.search(m.group()) or _SQL_PART.search(m.group()):
            yield m.start(), m.group()


def _unsafe_format(fmt, rest, ctx):
    """True when a %s of the format receives something that is not a constant."""
    i = 0
    for m in _PCT.finditer(fmt):
        if m.group(5) == "%":
            continue
        i += (m.group(2) == "*") + (m.group(3) == "*")
        if m.group(5) in "sS":
            arg = rest[i] if i < len(rest) else "x"
            if not _is_constant_text(ctx, arg):
                return True
        i += 1
    return False


def sql_string_build(ctx):
    """S1: SQL text assembled from data and sent to the database in the same function."""
    if _SQL_SINK.search(ctx.nostr) is None:
        return
    src = _source(ctx)
    t = src.text
    built = []            # (offset of the literal, variable or "" when it stands in the sink call)
    seeds = {}
    for pos, lit in _sql_literals(ctx):
        end = t.find(";", pos + len(lit))
        end = min(len(t) if end < 0 else end, pos + len(lit) + 600)
        before = src.before(pos)
        stmt = before + t[pos:end]
        stmt_code = ctx.code[pos - len(before):end] if "#" not in stmt else lit
        started = _SQL_START.search(lit) is not None
        call = re.search(r"\b((?:std::|fmt::|absl::)?(?:v?s?n?printf|asprintf|sqlite3_v?mprintf|sqlite3_snprintf|g_strdup_printf|format|format_to|StrFormat|StrCat|strcpy|strcat|strncat|append))\s*\(([^;]*)$", before)
        fn = call.group(1).split("::")[-1] if call else ""
        var = ""
        dyn = False
        if fn in ("sprintf", "snprintf", "asprintf", "sqlite3_snprintf", "sqlite3_mprintf", "g_strdup_printf"):
            rest = _split_top_args(t[pos + len(lit):end].lstrip().lstrip(",").rsplit(")", 1)[0])
            dyn = _unsafe_format(lit, rest, ctx)
            first = _split_top_args(call.group(2))
            if fn in ("sprintf", "snprintf", "asprintf"):
                var = _leaf(first[0].lstrip("&")) if first else ""
            elif fn == "sqlite3_snprintf":
                var = _leaf(first[1]) if len(first) > 1 else ""
        elif fn in ("format", "StrFormat", "StrCat"):
            rest = _split_top_args(t[pos + len(lit):end].lstrip().lstrip(",").rsplit(")", 1)[0])
            dyn = bool(rest) and ("{" in lit or "%s" in lit or fn == "StrCat") and any(
                r and not _is_constant_text(ctx, r) and "to_string" not in r for r in rest)
        elif fn in ("strcpy", "strcat", "strncat"):
            first = _split_top_args(call.group(2))
            if first:
                seeds.setdefault(_leaf(first[0]), pos)
            continue
        else:
            tail = t[pos + len(lit) - 1:end]
            dyn = _CONCAT.search(tail) is not None or re.search(r"[\w)\]]\s*\+\s*$", before) is not None and not started
        if not started and not (re.search(r"\+=|<<", before) or re.search(r"[\w)]\s*\+\s*$", before)):
            continue
        if not var:
            head = before[:call.start()] if call else before
            m = None
            for m in _LHS.finditer(head):
                if m.group(1) not in ("QString", "string", "return", "if", "while"):
                    break
            var = m.group(1) if m else ""
        if started and not dyn:
            seeds.setdefault(var, pos)
        if dyn:
            built.append((pos, var, _SQL_SINK.search(stmt) is not None and _SQL_SINK.search(before) is not None))
    for s in _sites(ctx, r"strcat|strncat|strcpy"):
        parts = _split_top_args(s.args)
        if len(parts) >= 2 and _leaf(parts[0]) in seeds and not _is_constant_text(ctx, parts[1]):
            built.append((s.start, _leaf(parts[0]), False))
    seen = set()
    for pos, var, inline in sorted(built):
        a, b, _h = src.function_at(pos)
        body = ctx.code[a:b]
        if _SQL_ESCAPED.search(body):
            continue
        if not inline:
            if not var:
                continue
            used = False
            for m in _SQL_SINK.finditer(t, pos, b):
                if re.search(r"\b" + re.escape(var) + r"\b", t[m.end():m.end() + 300].split(";")[0]):
                    used = True
                    break
            if not used:
                continue
        line = ctx.line_of(pos)
        if line not in seen:
            seen.add(line)
            yield line, None


# --- S4, S5, S19: parsers and files --------------------------------------------

_OPENERS = re.compile(
    r"(?<![\w.>:])(?:std::|::)?(?:open|open64|openat|fopen|freopen|fopen_s)\s*\(([^;]{1,200})"
    r"|\bstd::[io]?fstream\s+\w+\s*[({]([^;]{1,160})|\bstd::[io]?fstream\s*[({]([^;]{1,160})"
    r"|(?:\.|->)open\s*\(([^;]{1,160})")


def access_open_toctou(ctx):
    """S5: access(path) and then open / fopen of the same path."""
    src = _source(ctx)
    for s in _sites(ctx, r"_?access|_waccess|faccessat|euidaccess"):
        parts = _split_top_args(s.args)
        idx = 1 if s.name == "faccessat" else 0
        if len(parts) <= idx:
            continue
        path = _bare(parts[idx])
        if not re.match(r"^[A-Za-z_][\w.>\-()\[\]]{0,60}$", path):
            continue
        _a, b, _h = src.function_at(s.start)
        after = src.text[s.close:min(b, s.close + 600)]
        rx = re.compile(r"(?<![\w.>])" + re.escape(path) + r"(?!\w)")
        for m in _OPENERS.finditer(after):
            if rx.search(re.sub(r"\s+", "", "".join(g or "" for g in m.groups()))):
                yield s.line, None
                break


def open_creat_no_mode(ctx):
    """S5: open(path, O_CREAT) without the mode argument."""
    for s in _sites(ctx, r"open|open64|openat"):
        parts = _split_top_args(s.args)
        idx = 2 if s.name == "openat" else 1
        if len(parts) == idx + 1 and re.search(r"\b(?:O_CREAT|O_TMPFILE)\b", parts[idx]):
            yield s.line, None


_OPEN_MODE = re.compile(r"(?<![\w.])0?[0-7]?[0-7][0-7][2367]\b|\bS_IWOTH\b|\bS_IRWXO\b")


def world_writable(ctx):
    """S19: chmod to a world-writable mode, or umask(0) left in force."""
    src = _source(ctx)
    for s in _sites(ctx, r"chmod|fchmod|fchmodat|umask"):
        parts = _split_top_args(s.args)
        if s.name == "umask":
            if not re.match(r"^0+$", parts[0] if parts else ""):
                continue
            # old = umask(0); umask(old); is how a program reads its own umask
            if re.search(r"\bumask\s*\(", src.text[s.close:s.close + 160]):
                continue
            yield s.line, None
            continue
        idx = 2 if s.name == "fchmodat" else 1
        if len(parts) <= idx:
            continue
        mode = parts[idx]
        if re.search(r"(?<![\w.])0?1[0-7]{3}\b|\bS_ISVTX\b|~", mode):      # sticky directory, or bits taken away
            continue
        if _OPEN_MODE.search(mode):
            yield s.line, None
    for m in re.finditer(r"\bpermissions\s*\([^;]{0,160}\bperms::(?:all|others_all|others_write)\b", src.text):
        yield ctx.line_of(m.start()), None


# --- S10: cryptography -----------------------------------------------------------

_WEAK_RAND = re.compile(
    r"(?<![\w.>:])(?:std::|::)?(?:rand|random|drand48|lrand48|mrand48|rand_r)\s*\("
    r"|\b(?:std::)?(?:mt19937(?:_64)?|minstd_rand0?|default_random_engine)\b(?!\s*[&*>])")
_ENGINE_VAR = re.compile(r"\b(?:std::)?(?:mt19937(?:_64)?|minstd_rand0?|default_random_engine)\s+([A-Za-z_]\w*)")
_RAND_STRONG = frozenset("token password passwd passphrase secret nonce salt otp csrf".split())
_RAND_PAIR = _SECRET_PAIR | frozenset("session_id reset_code auth_code verification_code init_vector".split())
_CRYPTO_FILE = r"(?i)crypt|cipher|\baes|hmac|openssl|sodium|mbedtls"
_NOT_VALUE = frozenset("test bench benchmark shuffle count counts size len length index idx type kind id name max min num".split())


def _rand_target(name, crypto):
    w = _words(name)
    while len(w) > 1 and w[-1] in _TAIL_WORDS:
        w.pop()
    if not w or any(x in _NOT_VALUE for x in w) and "_".join(w[-2:]) != "session_id":
        return False
    if any(x in _RAND_STRONG for x in w) or "_".join(w[-2:]) in _RAND_PAIR:
        return True
    return crypto and w[-1] in ("key", "keys", "iv")


def weak_random_for_secret(ctx):
    """S10: rand / random / mt19937 where a token, key, nonce, salt or password is made."""
    src = _source(ctx)
    t = src.text
    crypto = None
    for m in _WEAK_RAND.finditer(t):
        line = ctx.line_of(m.start())
        if line in src.macro_lines:
            continue
        before = src.before(m.start())
        if t[m.end() - 1] == "(" and _is_declaration(before, t[m.end():m.end() + 60].split(")")[0]):
            continue
        if crypto is None:
            crypto = ctx.has(_CRYPTO_FILE)
        a, b, head = src.function_at(m.start())
        names = [x.group(1) for x in re.finditer(r"([A-Za-z_]\w*)\s*(?:\[[^\]]{0,40}\]\s*)*(?:[+^|]?=(?!=)|\.(?:push_back|append)\s*\()", before)]
        fn = _FUNC_NAME.search(head)
        if fn:
            names.append(fn.group(1))
        ev = _ENGINE_VAR.match(t, m.start())
        if ev and a:
            g = re.escape(ev.group(1))
            for x in re.finditer(r"([A-Za-z_]\w*)\s*(?:\[[^\]\n]{0,40}\]\s*)?(?:\+?=(?!=)|\.(?:push_back|append)\s*\()[^;]{0,120}(?:\(\s*" + g + r"\s*\)|\b" + g + r"\s*\()", t[m.end():b]):
                names.append(x.group(1))
        if any(_rand_target(n, crypto) for n in names):
            yield line, None


_CMP_LAST = frozenset("password passwd passphrase secret hmac digest signature mac csrf".split())
_CMP_PAIR = _SECRET_PAIR | frozenset(
    "auth_tag gcm_tag mac_tag session_id password_hash csrf_token access_token refresh_token bearer_token reset_token".split())


def _compared_secret(name, parser):
    w = _words(name)
    while len(w) > 1 and w[-1] in _TAIL_WORDS | frozenset(["expected", "stored", "input", "computed", "actual", "received", "hash", "calc"]):
        if "_".join(w[-2:]) in _CMP_PAIR:
            break
        w.pop()
    if not w or w[0] in ("use", "is", "has", "no", "with", "allow", "need", "enable", "want"):
        return False
    if w[-1] in _CMP_LAST or "_".join(w[-2:]) in _CMP_PAIR:
        return True
    return w[-1] == "token" and not parser


_PARSER_FILE = r"(?i)\bstrtok|\blexer?\b|tokeni[sz]|\byytext\b|\bpars(?:e|er|ing)\w*\s*\(|next_?token|token_?type"
_STR_EQ = re.compile(r"(?<![\w.>\])])([A-Za-z_][\w.]*(?:->[\w.]+)?(?:\(\))?)\s*(?:==|!=)\s*([A-Za-z_][\w.]*(?:->[\w.]+)?(?:\(\))?)(?![\w(:])")


def secret_compare(ctx):
    """S10: strcmp / memcmp, or == on std::string, with a password, MAC or token."""
    parser = None
    for s in _sites(ctx, r"strcmp|strncmp|strcasecmp|memcmp|bcmp"):
        parts = _split_top_args(s.args)
        if len(parts) < 2 or re.match(r"\s*(?:<|>)", s.after):
            continue
        if any('"' in p or _CONST_NAME.match(_leaf(p)) or _leaf(p) in ("NULL", "nullptr") for p in parts[:2]):
            continue
        if len(parts) > 2 and re.match(r"^(?:[1-8]|ETH\w*|IFHWADDRLEN|\w*MAC_?ADDR\w*|\w*MAGIC\w*|sizeof\s*\(\s*\w*(?:magic|mac)\w*\s*\))$", parts[2]):
            continue
        if parser is None:
            parser = ctx.has(_PARSER_FILE)
        if any(_compared_secret(_leaf(p), parser) for p in parts[:2]):
            yield s.line, None
    if not ctx.has(r"\bstd::string(?:_view)?\b"):
        return
    for i, ln in enumerate(ctx.nostr_lines):
        if "==" not in ln and "!=" not in ln:
            continue
        for m in _STR_EQ.finditer(ln):
            pair = [_leaf(m.group(1)), _leaf(m.group(2))]
            if any(p in ("nullptr", "NULL", "true", "false", "end", "npos", "") or _CONST_NAME.match(p) for p in pair):
                continue
            if any(_compared_secret(p, True) for p in pair) and not any(_words(p)[-1:] in (["size"], ["length"], ["type"], ["count"]) for p in pair):
                yield i + 1, None
                break


_CIPHER_CALL = (r"EVP_(?:rc4(?:_\w+)?|(?:des|bf|rc2|cast5)_\w+)|EVP_(?:aes|aria|camellia|sm4)_\d+_ecb|EVP_sm4_ecb"
                r"|AES_ecb_encrypt|DES_\w*(?:ecb|cbc)\w*_encrypt|RC4_set_key|RC4|mbedtls_(?:aes|des|des3|camellia|aria)_crypt_ecb"
                r"|mbedtls_(?:des3?|arc4)_setkey\w*|wc_(?:AesEcb|Des|Des3_Ecb)\w*crypt")
_CIPHER_NAME = re.compile(
    r"\bCryptoPP::ECB_Mode\s*<|\bECB_Mode\s*<|\bkCCOptionECBMode\b(?!\s*=)|\bkCCAlgorithm(?:DES|3DES|RC2|RC4)\b(?!\s*=)"
    r"|\bGCRY_CIPHER_MODE_ECB\b(?!\s*=)|\bBCRYPT_CHAIN_MODE_ECB\b|\bCALG_(?:DES|3DES|RC2|RC4)\b")
_CIPHER_TEXT = re.compile(r"\bEVP_(?:CIPHER_fetch|get_cipherbyname)\s*\([^;\n]{0,60}\"(?:[^\"\n]{0,20}-ECB|DES[^\"\n]{0,12}|RC4|RC2[^\"\n]{0,8}|BF[^\"\n]{0,8})\"", re.I)
_COMPARED = re.compile(r"(?:[=!]=|\bcase)\s*$")


def weak_cipher(ctx):
    """S10: DES, RC4, Blowfish, RC2 or ECB mode."""
    for s in _sites(ctx, _CIPHER_CALL):
        if not _COMPARED.search(s.before) and not re.match(r"\s*[=!]=", s.after):
            yield s.line, None
    for i, ln in enumerate(ctx.code_lines):
        if _MACRO_LINE.match(ln):
            continue
        m = _CIPHER_NAME.search(ctx.nostr_lines[i])
        if m and not _COMPARED.search(ln[:m.start()]) or "EVP_" in ln and _CIPHER_TEXT.search(ln):
            yield i + 1, None


_HASH_TEXT = re.compile(r"\b(?:EVP_(?:MD_fetch|get_digestbyname|Q_digest))\s*\([^;\n]{0,40}\"(?:MD5|SHA-?1)\"", re.I)
_HASH_QT = re.compile(r"\bQCryptographicHash::(?:Md4|Md5|Sha1)\b")


def weak_hash(ctx):
    """S10: MD5 or SHA-1."""
    for s in _sites(ctx, r"EVP_(?:md4|md5|sha1)|(?:MD[45]|SHA1)(?:_?Init(?:_ex)?)?|CC_(?:MD5|SHA1)(?:_Init)?|mbedtls_(?:md5|sha1)(?:_ret|_starts\w{0,4})?"):
        if not _COMPARED.search(s.before) and not re.match(r"\s*[=!]=", s.after):
            yield s.line, None
    for i, ln in enumerate(ctx.code_lines):
        if "EVP_" in ln and _HASH_TEXT.search(ln) or _HASH_QT.search(ln):
            yield i + 1, None


_TLS_CALL = (r"SSL_CTX_set_verify|SSL_set_verify|wolfSSL_(?:CTX_)?set_verify|curl_easy_setopt|curl_share_setopt"
             r"|mbedtls_ssl_conf_authmode|gnutls_certificate_set_verify_flags")
_TLS_METHOD = r"(?:\.|->)\s*(?:set_verify_mode|enable_server_certificate_verification|setPeerVerifyMode|setInsecure|SetVerify)"
_TLS_OFF = re.compile(
    r"\b\w*VERIFY_NONE\b|\bverify_none\b|\bVerifyNone\b"
    r"|\bCURLOPT_(?:PROXY_|DOH_)?SSL_VERIFY(?:PEER|HOST)\s*,\s*(?:\(\s*long\s*\)\s*)?(?:0[LUlu]{0,2}|false|FALSE)\s*$")
_TLS_CTOR = re.compile(r"\bcpr::VerifySsl\s*[({]\s*(?:false|0)\b|\bSslVerify(?:Peer|Host)\s*\(\s*(?:false|0L?)\s*\)")


def tls_verify_disabled(ctx):
    """S10: certificate or host name verification switched off in a TLS client."""
    # A server that asks for no client certificate also says SSL_VERIFY_NONE: that is its normal setting.
    server = ctx.has(r"\b(?:TLS|SSLv23|TLSv1_2|DTLS)_server_method\b|\bSSL_accept\s*\(|\bMBEDTLS_SSL_IS_SERVER\b|\btls(?:v1[23])?_server\b") \
        and not ctx.has(r"_client_method\b|\bSSL_connect\s*\(|\bMBEDTLS_SSL_IS_CLIENT\b|\btls(?:v1[23])?_client\b|\bcurl_easy_")
    for prefix, names in ((_FREE, _TLS_CALL), ("", _TLS_METHOD)):
        for s in _sites(ctx, names, prefix=prefix):
            off = (_TLS_OFF.search(s.args) is not None
                   or s.name == "setInsecure" and not s.args.strip()
                   or s.name == "enable_server_certificate_verification" and s.args.strip() in ("false", "0"))
            if off and not (server and "CURLOPT" not in s.args):
                yield s.line, None
    for i, ln in enumerate(ctx.nostr_lines):
        if "erify" in ln and _TLS_CTOR.search(ln):
            yield i + 1, None


# --- S14, S16: failures and shared state --------------------------------------------

_BODY_OF = re.compile(r"^\s*(?:else\b|do\b)\s*")


def _is_statement(before):
    """True when nothing in front of a call uses its result: a whole statement, also as the body of an if."""
    b = before.strip()
    for _i in range(4):
        m = _BODY_OF.match(b)
        if m:
            b = b[m.end():].strip()
            continue
        m = re.match(r"^(?:if|for|while)\s*(?:constexpr\s*)?\(", b)
        if m is None:
            break
        depth = 0
        for i in range(m.end() - 1, len(b)):
            depth += 1 if b[i] == "(" else -1 if b[i] == ")" else 0
            if depth == 0:
                break
        else:
            return False                     # the call stands inside the condition
        b = b[i + 1:].strip()
    return b in ("", "(void)", "( void )")


_PRIV_DROP = r"set(?:e|re|res)?[ug]id|setgroups|initgroups|chroot|setresuid|setresgid"


def unchecked_priv_drop(ctx):
    """S16: setuid / setgid / setgroups / chroot as a bare statement."""
    for s in _sites(ctx, _PRIV_DROP):
        if s.args.strip() and _is_statement(s.before) and re.match(r"\s*[;,]", s.after):
            yield s.line, None


_CATCH_ALL = re.compile(r"\bcatch\s*\(\s*\.\.\.\s*\)\s{0,200}\{\s{0,400}\}")


def empty_catch_all(ctx):
    """S16: catch (...) with an empty body, outside a destructor or a noexcept function."""
    src = _source(ctx)
    for m in _CATCH_ALL.finditer(ctx.nostr):
        head = src.function_at(m.start())[2]
        if re.search(r"~\s*\w+\s*\(|\bnoexcept\b", head):
            continue
        yield ctx.line_of(m.start()), None


_CV_DECL = re.compile(r"\bcondition_variable(?:_any)?\s*[&*]?\s*([A-Za-z_]\w*)")
_CV_NAME = re.compile(r"(?i)(?:^|_|m)(?:cv|cond|condvar|condition)(?:$|_|\d|var)|(?:Cv|Cond|Condition)$")
_LOCK_NAME = re.compile(r"(?i)lock|lk|lck|guard")


def condvar_wait_no_pred(ctx):
    """S14: condition_variable.wait(lock) outside a loop that tests the condition."""
    if not ctx.has(r"\bstd::|\bcondition_variable"):
        return
    src = _source(ctx)
    t = src.text
    names = set(m.group(1) for m in _CV_DECL.finditer(t))
    for m in re.finditer(r"\b([A-Za-z_]\w*)\s*(?:\.|->)\s*wait\s*\(\s*([A-Za-z_][\w.>\-]*)\s*\)\s*;", t):
        if m.group(1) not in names and not (_CV_NAME.search(m.group(1)) and _LOCK_NAME.search(m.group(2))):
            continue
        a, b, _h = src.function_at(m.start())
        above = "\n".join(t[a:m.start()].split("\n")[-9:])
        if re.search(r"\b(?:while|for)\s*\(|\bdo\s*\{", above) or re.search(r"\}\s*while\s*\(", t[m.end():min(b, m.end() + 300)]):
            continue
        yield ctx.line_of(m.start()), None


_THREADS = r"\bstd::j?thread\b|\bpthread_create\b|\bstd::async\b|\bCreateThread\b|\b_beginthreadex\b|#\s*include\s*<(?:thread|pthread\.h|threads\.h|mutex)>"
_VOLATILE_FLAG = re.compile(
    r"\bvolatile\s+(?:std::)?(?:bool|_Bool|int|unsigned|long|char|uint\d+_t|int\d+_t|BOOL)\s+"
    r"(\w*(?i:running|run|stop|stopped|done|quit|ready|finished|exit|shutdown|terminate|cancel|cancelled|flag|active|alive)\w*)\s*(?:=|;|\{)")


def volatile_flag(ctx):
    """S18: a volatile flag shared by threads."""
    if ctx.has(r"\bsignal\s*\(|\bsigaction\b|\bsig_atomic_t\b|\bISR\s*\(|\bIRAM_ATTR\b"):
        return
    for i, ln in enumerate(ctx.nostr_lines):
        if "volatile" in ln and _VOLATILE_FLAG.search(ln):
            yield i + 1, None


# --- P: performance ------------------------------------------------------------------

_LOOP_HDR = re.compile(r"^\s*(?:\}\s*)?(?:for|while)\s*\(|^\s*do\s*(?:\{|$)")


def _loops(ctx):
    """Yield (header line, first, last) of each loop, also of one without braces."""
    n = len(ctx.nostr_lines)
    for i, ln in enumerate(ctx.nostr_lines):
        if ("for" in ln or "while" in ln or "do" in ln) and _LOOP_HDR.match(ln):
            blk = ctx.block_after(i + 1)
            if blk is not None:
                yield i + 1, blk[0], blk[1]
            elif not ln.rstrip().endswith(";") or ln.count("(") > ln.count(")"):
                yield i + 1, i + 1, min(n, i + 2)
            elif ln.strip().startswith("for"):
                yield i + 1, i + 1, i + 1


_ENDL = re.compile(r"<<\s*(?:std::)?endl\b")


def endl_in_loop(ctx):
    """P4: std::endl flushes once per iteration."""
    if "endl" not in ctx.nostr:
        return
    seen = set()
    lines = ctx.nostr_lines
    for _head, first, last in _loops(ctx):
        body = None
        for n in range(first, last + 1):
            if n in seen or n in _source(ctx).macro_lines or not _ENDL.search(lines[n - 1]):
                continue
            stmt = _source(ctx).before(_source(ctx).starts[n - 1] + lines[n - 1].index("endl"))
            if re.search(r"\bstd::(?:cerr|flush)\b|\bcerr\b|\bclog\b", stmt + lines[n - 1]):
                continue                  # cerr flushes after every output anyway
            if re.search(r"\b(?:return|break|exit|throw|abort)\b", _window(ctx, n, n + 2)):
                continue                  # runs once, on the way out
            if body is None:
                body = _window(ctx, first, last)
            if re.search(r"\bcin\b", body):
                break                     # a prompt has to be flushed
            seen.add(n)
            yield n, None


_HEAVY = (r"std::(?:string|wstring|u8string|vector|map|unordered_map|set|unordered_set|flat_map|flat_set|list|deque"
          r"|multimap|multiset|shared_ptr|function|any|(?:pair|tuple)\s*<[^;:\n]{0,40}\bstd::(?:string|vector|map|unordered_map|set|shared_ptr))")
_COPY_LOOP = re.compile(
    r"\bfor\s*\(\s*(?:const\s+)?" + _HEAVY + r"\b(?:\s*<(?:[^<>;\n]|<[^<>;\n]{0,60}>){1,120}>|[^;:\n]{0,60}>)?(?:\s+const)?\s+([A-Za-z_]\w*)\s*:(?!:)\s*(\{?)")
_AUTO_LOOP = re.compile(r"\bfor\s*\(\s*(?:const\s+)?auto\s+(?:const\s+)?(\w+|\[[^\]\n]{1,60}\])\s*:(?!:)\s*(?:\*|this->)?([A-Za-z_]\w*)\s*\)")
_HEAVY_VAR = re.compile(
    r"\bstd::(?:(?:vector|list|deque|set|array|span|unordered_set|multiset|map|unordered_map|multimap)\s*<)"
    r"((?:[^<>;(){}\n]|<(?:[^<>;(){}\n]|<[^<>;(){}\n]{0,60}>){0,80}>){1,160})>\s*(?:const\s*)?[&*]?\s*([A-Za-z_]\w*)")


def range_for_copy(ctx):
    """P3: a range-for that copies a string, container, pair or shared_ptr per element."""
    if "for" not in ctx.nostr or "std::" not in ctx.nostr:
        return
    heavy = None
    for i, ln in enumerate(ctx.nostr_lines):
        if "for" not in ln or ":" not in ln:
            continue
        m = _COPY_LOOP.search(ln)
        var = ""
        if m:
            if m.group(2):
                continue
            var = m.group(1)
        else:
            m = _AUTO_LOOP.search(ln)
            if m is None:
                continue
            if heavy is None:
                heavy = set(x.group(2) for x in _HEAVY_VAR.finditer(ctx.nostr)
                            if re.search(_HEAVY + r"\b", x.group(1)))
            if m.group(2) not in heavy:
                continue
            var = m.group(1)
        blk = ctx.block_after(i + 1)
        body = ln[m.end():] + ("\n" + _window(ctx, blk[0] + 1, blk[1]) if blk else "\n" + _window(ctx, i + 2, i + 2))
        names = re.findall(r"[A-Za-z_]\w*", var)
        if any(re.search(r"\bmove\s*\(\s*" + re.escape(v) + r"\b|\b" + re.escape(v)
                         + r"(?:\.(?:first|second))?\s*(?:\[[^\]\n]{0,40}\]\s*)?(?:[-+*/]?=(?!=)|\+\+|--|\.(?:erase|insert|append|push_back|emplace_back|pop_back|clear|resize|replace|assign|begin|swap)\s*\()", body)
               for v in names):
            continue                       # the copy is wanted: the loop changes it or moves it on
        yield i + 1, None


_REGEX_BUILD = re.compile(r"\b(?:std|boost)::(?:w|basic_)?regex(?:\s*<[^<>\n]{1,20}>)?(?:\s+[A-Za-z_]\w*)?\s*[({=]")


def regex_in_loop(ctx):
    """P13: a std::regex built in every iteration."""
    if "regex" not in ctx.nostr:
        return
    seen = set()
    for head, first, last in _loops(ctx):
        for n in range(max(first, head), last + 1):
            ln = ctx.nostr_lines[n - 1]
            if n not in seen and "regex" in ln and _REGEX_BUILD.search(ln) and not re.search(r"\bstatic\b", ln):
                seen.add(n)
                yield n, None


_MUTEX_DECL = re.compile(r"\b(?:std::|absl::|boost::)?(?:recursive_|shared_|timed_|recursive_timed_|shared_timed_)?[mM]utex\s*[&*]?\s*([A-Za-z_]\w*)")
_MUTEX_NAME = re.compile(r"(?i)mutex|mtx|(?:^|_)mu_?$|spinlock")


def manual_mutex_lock(ctx):
    """P10: mutex.lock() as a statement, with the unlock left to hand-written code."""
    if "lock" not in ctx.nostr:
        return
    names = None
    for m in re.finditer(r"([A-Za-z_]\w*)\s*(?:\[[^\]\n]{0,30}\]\s*)?(?:\.|->)\s*lock\s*\(\s*\)\s*;", ctx.nostr):
        if names is None:
            names = set(x.group(1) for x in _MUTEX_DECL.finditer(ctx.nostr))
        if m.group(1) not in names and not _MUTEX_NAME.search(m.group(1)):
            continue
        src = _source(ctx)
        fn = _FUNC_NAME.search(src.function_at(m.start())[2])
        if fn and re.match(r"(?i)~|(?:\w*_)?(?:lock|acquire|enter)\w*$", fn.group(1)):
            continue                        # this function is itself a lock wrapper
        yield ctx.line_of(m.start()), None


_THREAD_VAR = re.compile(r"\b(?:std::)?j?thread\s+[&*]?\s*([A-Za-z_]\w*)")


def thread_detach(ctx):
    """S18: a detached std::thread."""
    if "detach" not in ctx.nostr or not ctx.has(r"\b(?:std::)?j?thread\b"):
        return
    names = set(m.group(1) for m in _THREAD_VAR.finditer(ctx.nostr))
    names |= set(re.findall(r"\b([A-Za-z_]\w*)\s*=\s*std::j?thread\b", ctx.nostr))
    temp = re.search(r"\bstd::j?thread\s*[({]", ctx.nostr) is not None
    for m in re.finditer(r"([A-Za-z_]\w*|[)}\]])\s*(?:\.|->)\s*detach\s*\(\s*\)", ctx.nostr):
        who = m.group(1)
        if "get_id" in ctx.nostr[max(0, m.start() - 200):m.start()]:
            continue                        # the thread ends itself: it cannot join
        if who in names or re.search(r"(?i)thread|worker", who) or who in ")}]" and (temp or "thread" in ctx.nostr[max(0, m.start() - 80):m.start()]):
            yield ctx.line_of(m.start()), None


_ITEM_LOOP = re.compile(r"^\s*(?:for\s*\([^;]*(?<!:):(?!:)(?!\s*\{)|for\s*\(\s*;\s*;|while\s*\()")
_SPAWN = re.compile(r"\bstd::j?thread\s*(?:[A-Za-z_]\w*\s*)?[({]\s*(?=[^\s)};])|\bstd::async\s*\(")


def thread_per_item(ctx):
    """P9: one std::thread or std::async per connection, message or list element."""
    if not re.search(r"\bstd::(?:j?thread|async)\b", ctx.nostr):
        return
    names = set(m.group(1) for m in re.finditer(r"\bstd::vector\s*<\s*std::j?thread\s*>\s*&?\s*([A-Za-z_]\w*)", ctx.nostr))
    seen = set()
    for head, first, last in _loops(ctx):
        hdr = ctx.nostr_lines[head - 1]
        if not _ITEM_LOOP.match(hdr) or re.search(r"(?i)thread|worker|core", hdr):
            continue
        for n in range(first, last + 1):
            ln = ctx.nostr_lines[n - 1]
            grow = names and re.search(r"\b(?:" + "|".join(map(re.escape, sorted(names))) + r")\s*\.\s*(?:emplace_back|push_back)\s*\(", ln)
            if n not in seen and (_SPAWN.search(ln) or grow):
                seen.add(n)
                yield n, None


_CURL_TIME = r"\bCURLOPT_(?:TIMEOUT(?:_MS)?|LOW_SPEED_TIME)\b"


def curl_no_timeout(ctx):
    """P11: curl_easy_perform in a file that never sets a timeout."""
    if ctx.has(_CURL_TIME) or ctx.has(r"\bcurl_multi_\w+\s*\("):
        return
    for s in _sites(ctx, r"curl_easy_perform"):
        yield s.line, None


def xml_entities(ctx):
    """S4: libxml2 told to expand entities or load a DTD."""
    for i, ln in enumerate(ctx.nostr_lines):
        if "XML_PARSE_" in ln and not _MACRO_LINE.match(ln):
            m = re.search(r"\bXML_PARSE_(?:NOENT|DTDLOAD|DTDATTR|DTDVALID)\b(?!\s*=)", ln)
            if m is None or re.search(r"~\s*\(?\s*$|&\s*$", ln[:m.start()]):
                continue
            stmt = _source(ctx).before(_source(ctx).starts[i] + m.start())
            if re.search(r"(?<![=!<>])=(?!=)|\breturn\b|\bxml\w+\s*\(", stmt):
                yield i + 1, None
    for s in _sites(ctx, r"xmlSubstituteEntitiesDefault|xmlLoadExtDtdDefaultValue"):
        if s.args.strip() == "1":
            yield s.line, None


# --- P14: build files --------------------------------------------------------------------

_O0_FLAG = re.compile(r"(?:^|[\s\"'=(;:>])-O0(?=$|[\s\"')/,;>])")
_RELEASE_CTX = re.compile(r"(?:^|[^A-Za-z0-9])(?:RELEASE|PROD|PRODUCTION|RELWITHDEBINFO|MINSIZEREL)(?:$|[^A-Za-z0-9])", re.I)
_DEBUG_CTX = re.compile(r"(?:^|[^A-Za-z0-9])(?:DEBUG|DBG|DEV|ASAN|TSAN|UBSAN|MSAN|SANITIZ[A-Z]*|COVERAGE|COV|TESTS?|GCOV)(?:$|[^A-Za-z0-9])", re.I)


def _build_lines(ctx):
    for i, raw in enumerate(ctx.lines):
        pos = raw.find("#")
        yield i, raw[:pos] if pos >= 0 else raw


def build_o0_release(ctx):
    """P14: -O0 in a release configuration of a Makefile or CMakeLists.txt."""
    in_release = False
    for i, ln in _build_lines(ctx):
        s = ln.strip()
        if not s:
            continue
        if re.match(r"(?:endif|else|elseif)\b", s, re.I) or ln[:1] not in " \t" and re.match(r"[\w.$()/%-]+[^:=]{0,80}:(?!=)", ln):
            in_release = False
        if _RELEASE_CTX.search(s) and not _DEBUG_CTX.search(s) and re.match(r"(?:else)?if\w*\b|[\w.$()/%-]+\s*:(?!=)", s, re.I) \
                and not re.search(r"\bNOT\b|\bifneq\b", s):
            in_release = True
        if _O0_FLAG.search(ln) and not _DEBUG_CTX.search(ln) and (_RELEASE_CTX.search(ln) or in_release):
            yield i + 1, None


_HAS_WARN = re.compile(r"(?:^|[\s\"'=(;:>,])(?:-Wall|-Wextra|-Weverything|-pedantic|/W[34]|/Wall|-W[a-z][\w=-]*)(?![\w])|(?i:warning)")
_OPT_FLAGS = re.compile(
    r"\b(?:CFLAGS|CXXFLAGS|CMAKE_C(?:XX)?_FLAGS(?:_RELEASE)?)\b\s*[:+?]{0,3}=?[^\n]{0,160}?[\s\"'=(;](?:-O[23s]|/O2)(?=$|[\s\"')/,;])"
    r"|\b(?:target_compile_options|add_compile_options)\s*\([^\n]{0,160}?[\s\"'(;](?:-O[23s]|/O2)(?=$|[\s\"')/,;])")
_ELSEWHERE = re.compile(r"^\s*-?include\b|\bfind_package\s*\(\s*ament|\bCMAKE_TOOLCHAIN_FILE\b|\bconfigure\b", re.M)


def build_no_warnings(ctx):
    """P14: optimized compile flags in a build file that never enables a warning."""
    full = "\n".join(ln for _i, ln in _build_lines(ctx))
    if _HAS_WARN.search(full) or _ELSEWHERE.search(full):
        return
    for i, ln in _build_lines(ctx):
        if len(ln) < 2000 and _OPT_FLAGS.search(ln):
            yield i + 1, None
            return


# --- rules -----------------------------------------------------------------

RULES = [
    # --------------------------------------------------------------- S18 ---
    {
        "id": "c-gets",
        "rule": "S18",
        "level": "fix",
        "langs": BOTH,
        "check": _call_check(r"gets|_getws", args_match=r"\S"),
        "message": "gets() cannot know the size of the buffer: a long line overflows it",
        "fix": "fgets(buf, sizeof buf, stdin) and handle a missing newline as \"line too long\"; in C++ std::getline(std::cin, s)",
        "ref": REF,
        "bad": [
            "void read_line(char *buf) {\n    gets(buf);\n}\n",
            "void read_line(char *buf) {\n    if (std::gets(buf) == nullptr) return;\n}\n",
            "int main(void) {\n    char name[64];\n    while (gets (name) != NULL)\n        puts(name);\n}\n",
        ],
        "good": [
            "void read_line(char *buf, size_t n) {\n    if (fgets(buf, (int)n, stdin) == NULL) return;\n}\n",
            "void read_line(Reader &r, char *buf) {\n    r.gets(buf);\n}\n",
            "char *gets(char *str);\n",
            "void f(io::Port &p, char *b) {\n    net::gets(b);\n    log(\"never call gets(buf)\");  /* gets(b) */\n}\n",
        ],
    },
    {
        "id": "c-unsafe-string-copy",
        "rule": "S18",
        "level": "fix",
        "langs": BOTH,
        "check": unsafe_string_copy,
        "message": "strcpy / strcat / sprintf writes text of unknown length with no regard to the buffer size",
        "fix": "n = snprintf(dst, size, \"%s\", src); treat n < 0 || (size_t)n >= size as an error; or strlcpy / strlcat, std::string",
        "ref": REF,
        "bad": [
            'void kind(char *out, uint64_t n, const char *type) {\n    sprintf(out, "%" PRIu64 "-%s", n, type);\n}\n',
            'void greet(char *out, const char *name) {\n    strcpy(out, name);\n}\n',
            'void fmt(char *out, const char *user) {\n    sprintf(out, "hi %s", user);\n}\n',
            'void append(char *dst, const char *tail) {\n    strcat(dst, tail);\n}\n',
            'void path_of(const char *dir, const char *file) {\n    char path[256];\n    sprintf(path,\n            "%s/%s",\n            dir, file);\n    use(path);\n}\n',
            'void set(struct user *u, const char *n) {\n    if (n) strcpy(u->name, n);\n    wcscpy(u->wide, g_wide);\n}\n',
            'void price(char *out, double v) {\n    sprintf(out, "%.2f", v);\n    sprintf(out, "%f", v);\n}\n',
            '// a number too big for "%f" prints more than 300 digits\nvoid run(const char *arg) {\n    Py_BEGIN_ALLOW_THREADS\n    strcpy(g_buf, arg);\n    Py_END_ALLOW_THREADS\n}\n',
        ],
        "good": [
            'int open_mod(const char *name) {\n    char path[MAX_PATH];\n    size_t len = strlen(name);\n    if (len >= MAX_PATH) {\n        set_error(TOO_LONG);\n        return -1;\n    }\n    strcpy(path, name);\n    return load(path);\n}\n',
            'char *prompt(char *buf, int on) {\n    sprintf(buf, "%s", on ? "yes> " : "no> ");\n    return buf;\n}\n',
            'int fmt(char *out, size_t n, const char *user) {\n    int r = snprintf(out, n, "hi %s", user);\n    return (r < 0 || (size_t)r >= n) ? -1 : 0;\n}\n',
            'void copy(char *dst, size_t n, const char *src) {\n    strlcpy(dst, src, n);\n}\n',
            'char *strcpy(char *dst, const char *src);\nOPENSSL_EXPORT char *strcat(char *a, const char *b);\n',
            'void wrap(Buf *b, const char *s) {\n    b->strcpy(s);\n}\n',
            'char *join(const char *a, const char *b) {\n    char *p = malloc(strlen(a) + strlen(b) + 1);\n    if (p == NULL) return NULL;\n    strcpy(p, a);\n    strcat(p, b);\n    return p;\n}\n',
            'int put(char dst[32], const char *src) {\n    if (strlen(src) >= 32) return -1;\n    strcpy(dst, src);\n    return 0;\n}\n',
            'void init(char mode[8]) {\n    strcpy(mode, "rb");\n}\n',
            'static const char kDefault[] = "none";\nvoid reset(char *mode) {\n    strcpy(mode, kDefault);\n}\n',
            'std::string f(const char *u) {\n    return fmt::sprintf("hi %s", u);\n}\n',
        ],
    },
    {
        "id": "c-sprintf-numbers",
        "rule": "S18",
        "level": "check",
        "langs": BOTH,
        "check": sprintf_numbers,
        "message": "sprintf without a size: %d needs up to 12 bytes, a 64-bit number 21, plus the fixed text",
        "fix": "snprintf(buf, sizeof buf, \"%d\", n) and check the result; in C++ std::to_chars or std::to_string",
        "ref": REF,
        "bad": [
            'void big(char *out, uint64_t n) {\n    sprintf(out, "%" PRIu64 " bytes", n);\n}\n',
            'void id_text(int id, char *out) {\n    sprintf(out, "%d", id);\n}\n',
            'void hex(const unsigned char *d, char *out) {\n    for (int i = 0; i < 16; i++)\n        sprintf(out + i * 2, "%02x", d[i]);\n}\n',
            'void stamp(char buf[16], int h, int m) {\n    std::sprintf(buf, "%02d:%02d",\n                 h, m);\n}\n',
        ],
        "good": [
            'char *prompt(char *buf, int on) {\n    sprintf(buf, "%s", on ? "yes> " : "no> ");\n    return buf;\n}\n',
            'void id_text(int id, char *out, size_t n) {\n    snprintf(out, n, "%d", id);\n}\n',
            'int sprintf(char *out, const char *fmt, ...);\n',
            'void log_it(int id) {\n    printf("sprintf(out, %d)", id);\n}\n',
        ],
    },
    {
        "id": "c-scanf-unbounded-string",
        "rule": "S18",
        "level": "fix",
        "langs": BOTH,
        "check": scanf_unbounded_string,
        "message": "scanf family: %s or %[ without a field width writes past the end of the buffer",
        "fix": "give a width one smaller than the buffer (\"%63s\" for char buf[64]) and check the return value, or use fgets",
        "ref": REF,
        "bad": [
            'void read_user(char buf[64]) {\n    scanf("%s", buf);\n}\n',
            'void parse_line(const char *in, char key[32]) {\n    sscanf(in, "%[^=]=", key);\n}\n',
            'void read_fp(FILE *fp, char name[32]) {\n    fscanf(fp, "%d %s", &id, name);\n}\n',
            'int parse(const char *line, char *verb, char *path) {\n    if (std::sscanf(line,\n                    "%15s %s HTTP/1.1",\n                    verb, path) != 2) return -1;\n    return 0;\n}\n',
        ],
        "good": [
            'void read_user(char buf[64]) {\n    scanf("%63s", buf);\n}\n',
            'void parse_line(const char *in, char key[32]) {\n    sscanf(in, "%31[^=]=", key);\n}\n',
            'void skip_word(const char *in, int *n) {\n    sscanf(in, "%*s %d", n);\n}\n',
            'void read_num(FILE *fp, int *n) {\n    fscanf(fp, "%d%%", n);\n}\n',
            'void alloc(FILE *fp, char **w) {\n    fscanf(fp, "%ms", w);\n    puts("use scanf(\\"%s\\") never");\n}\n',
        ],
    },
    {
        "id": "c-copy-strlen-source",
        "rule": "S18",
        "level": "fix",
        "langs": BOTH,
        "check": copy_strlen_source,
        "message": "The copy is as long as strlen(source); nothing here compares that with the destination size",
        "fix": "size_t n = strlen(src); if (n >= dst_size) return -1; memcpy(dst, src, n + 1); or strlcpy(dst, src, dst_size)",
        "ref": REF,
        "bad": [
            "void copy_name(char *dst, const char *src) {\n    memcpy(dst, src, strlen(src) + 1);\n}\n",
            "void copy_name(char *dst, const char *src) {\n    strncpy(dst, src, strlen(src));\n}\n",
            "void set_name(struct user *u, const char *name) {\n    size_t len = strlen(name);\n    memcpy(u->name, name, len + 1);\n}\n",
            "void f(const char *in) {\n    char tmp[32];\n    std::memcpy(tmp,\n                in,\n                std::strlen(in));\n    use(tmp);\n}\n",
        ],
        "good": [
            'void emit(js_env_t *env, const char *name) {\n    size_t len = strlen(name);\n    void *data;\n    js_create_arraybuffer(env, len, &data, &value);\n    memcpy(data, (void *) name, len);\n}\n',
            "char *dup_name(const char *src) {\n    char *dst = malloc(strlen(src) + 1);\n    if (!dst) return NULL;\n    memcpy(dst, src, strlen(src) + 1);\n    return dst;\n}\n",
            "int copy_name(char *dst, size_t dst_size, const char *src) {\n    if (strlen(src) >= dst_size) return -1;\n    memcpy(dst, src, strlen(src) + 1);\n    return 0;\n}\n",
            "void copy_name(char *dst, size_t dst_size, const char *src) {\n    strlcpy(dst, src, dst_size);\n}\n",
            "int put(struct buf *b, const char *s) {\n    size_t n = strlen(s);\n    if (n > b->cap - b->len) return -1;\n    memcpy(b->data + b->len, s, n);\n    return 0;\n}\n",
            "void add(struct buf *b, const char *s) {\n    size_t n = strlen(s);\n    buf_reserve(b, n);\n    memcpy(b->data + b->len, s, n);\n}\n",
        ],
    },
    {
        "id": "c-strncpy-no-null-term",
        "rule": "S18",
        "level": "check",
        "langs": BOTH,
        "check": strncpy_no_null_term,
        "message": "strncpy writes no terminator when the source fills the limit, and none is stored here",
        "fix": "snprintf(dst, sizeof dst, \"%s\", src) or strlcpy(dst, src, sizeof dst); with strncpy add dst[sizeof dst - 1] = '\\0'",
        "ref": REF,
        "bad": [
            "void set_name(char dst[32], const char *src) {\n    strncpy(dst, src, 32);\n}\n",
            "void set_host(char *host, size_t n, const char *in) {\n    strncpy(host, in, n);\n    connect_to(host);\n}\n",
            "void set_user(struct user *u, const char *in) {\n    strncpy(u->name, in,\n            sizeof(u->name));\n    save(u);\n}\n",
            "void f(const char *in) {\n    char dst[16];\n    strncpy(dst, in, sizeof(dst) - 1);\n    puts(dst);\n}\n",
        ],
        "good": [
            'int read_cb(struct doc *d, char *buffer, int len) {\n    int n = d->left < len ? d->left : len;\n    strncpy(buffer, d->pos, n);\n    d->pos += n;\n    return n;\n}\n',
            "void set_name(char dst[32], const char *src) {\n    strncpy(dst, src, 31);\n    dst[31] = '\\0';\n}\n",
            "void set_name(const char *src) {\n    char dst[32] = {0};\n    strncpy(dst, src, sizeof(dst) - 1);\n    use(dst);\n}\n",
            "void set_name(char dst[32], const char *src) {\n    strlcpy(dst, src, 32);\n}\n",
            "int listen_on(const char *path) {\n    struct sockaddr_un addr;\n    int fd = socket(AF_UNIX, SOCK_STREAM, 0);\n    if (fd < 0) return -1;\n    memset(&addr, 0, sizeof(addr));\n    addr.sun_family = AF_UNIX;\n    strncpy(addr.sun_path, path, sizeof(addr.sun_path) - 1);\n    return bind(fd, (struct sockaddr *)&addr, sizeof(addr));\n}\n",
            "void set(struct user *u, const char *in) {\n    strncpy(u->name, in, sizeof(u->name) - 1);\n    u->name[sizeof(u->name) - 1] = 0;\n}\n",
        ],
    },
    {
        "id": "c-strncat-full-size",
        "rule": "S18",
        "level": "fix",
        "langs": BOTH,
        "check": strncat_full_size,
        "message": "strncat takes the space that is left, not the buffer size: this still writes past the end",
        "fix": "strncat(dst, src, sizeof dst - strlen(dst) - 1), or strlcat(dst, src, sizeof dst), or one snprintf",
        "ref": REF,
        "bad": [
            "void add(const char *s) {\n    char buf[64] = \"x\";\n    strncat(buf, s, sizeof(buf));\n}\n",
            "void add(struct msg *m, const char *s) {\n    strncat(m->text, s, sizeof m->text - 1);\n}\n",
        ],
        "good": [
            "void add(const char *s) {\n    char buf[64] = \"x\";\n    strncat(buf, s, sizeof(buf) - strlen(buf) - 1);\n}\n",
            "void add(char *dst, const char *s) {\n    strlcat(dst, s, 64);\n    strncat(dst, s, left);\n}\n",
        ],
    },
    {
        "id": "c-snprintf-offset",
        "rule": "S18",
        "level": "check",
        "langs": BOTH,
        "check": snprintf_offset,
        "message": "off += snprintf(...) can step past the buffer: snprintf returns the length it wanted, not wrote",
        "fix": "int n = snprintf(buf + off, size - off, ...); if (n < 0 || (size_t)n >= size - off) return -1; off += n;",
        "ref": REF,
        "bad": [
            "void dump(char *buf, size_t size, const int *v, int n) {\n    size_t off = 0;\n    for (int i = 0; i < n; i++)\n        off += snprintf(buf + off, size - off, \"%d,\", v[i]);\n}\n",
            "void head(struct out *o, const char *k) {\n    o->len += snprintf(o->buf + o->len,\n                       sizeof(o->buf) - o->len,\n                       \"%s: \", k);\n}\n",
        ],
        "good": [
            'void hexdump(char buf[MAX_HEX], const uint8_t *in, size_t n) {\n    assert(n * 2 < MAX_HEX);\n    size_t pos = 0;\n    for (size_t i = 0; i < n; i++)\n        pos += snprintf(buf + pos, MAX_HEX - pos, "%02x", in[i]);\n}\n',
            "int dump(char *buf, size_t size, const int *v, int n) {\n    size_t off = 0;\n    for (int i = 0; i < n; i++) {\n        off += snprintf(buf + off, size - off, \"%d,\", v[i]);\n        if (off >= size) return -1;\n    }\n    return 0;\n}\n",
            "int one(char *buf, size_t size, int v) {\n    int n = snprintf(buf, size, \"%d\", v);\n    return n < 0 || (size_t)n >= size ? -1 : n;\n}\n",
            "size_t total(const int *v, int n) {\n    size_t len = 0;\n    for (int i = 0; i < n; i++) len += snprintf(NULL, 0, \"%d\", v[i]);\n    return len;\n}\n",
        ],
    },
    {
        "id": "c-realloc-same-pointer",
        "rule": "S18",
        "level": "fix",
        "langs": BOTH,
        "check": realloc_same_pointer,
        "message": "p = realloc(p, n): on failure NULL overwrites the only pointer and the old block leaks",
        "fix": "void *tmp = realloc(p, n); if (tmp == NULL) { free(p); return -1; } p = tmp;",
        "ref": REF,
        "bad": [
            "int grow(char **out, size_t n) {\n    char *buf = *out;\n    buf = realloc(buf, n);\n    return buf ? 0 : -1;\n}\n",
            "int grow(struct vec *v, size_t n) {\n    v->data = (int *)realloc(v->data, n * sizeof(int));\n    return v->data ? 0 : -1;\n}\n",
            "int grow(char **buf, size_t n) {\n    *buf = realloc(*buf, n);\n    if (!*buf) return -1;\n    return 0;\n}\n",
            "int grow(struct vec *v) {\n    if ((v->data =\n             static_cast<int *>(std::realloc(v->data, v->cap * 8))) == nullptr) return -1;\n    return 0;\n}\n",
            "int grow(char **rows, int i, size_t n) {\n    rows[i] = realloc(rows[i], n);\n    return rows[i] != NULL;\n}\n",
        ],
        "good": [
            'int grow(struct buf *b, size_t size) {\n    char *old = b->data;\n    b->data = (char*)realloc(b->data, size);\n    if (b->data == NULL) {\n        free(old);\n        return 1;\n    }\n    return 0;\n}\n',
            'void *lt_realloc(void *mem, size_t n) {\n    if (!(mem = realloc(mem, n)))\n        (*lt_alloc_die)();\n    return mem;\n}\n',
            "int grow(char **p, size_t n) {\n    char *tmp = realloc(*p, n);\n    if (!tmp) return -1;\n    *p = tmp;\n    return 0;\n}\n",
            "void *alloc_new(size_t n) {\n    void *buf = NULL;\n    buf = realloc(NULL, n);\n    return buf;\n}\n",
            "void *xrealloc(void *p, size_t n) {\n    p = realloc(p, n);\n    if (p == NULL) {\n        perror(\"realloc\");\n        abort();\n    }\n    return p;\n}\n",
        ],
    },
    {
        "id": "c-alloc-mul-overflow",
        "rule": "S18",
        "level": "check",
        "langs": BOTH,
        "check": alloc_mul_overflow,
        "message": "The allocation size is a product nobody checked: when it wraps, the block is too small for the data",
        "fix": "calloc(n, size), or ckd_mul(&bytes, a, b) (C23), or __builtin_mul_overflow(a, b, &bytes); cap counts from input first",
        "ref": REF,
        "bad": [
            "void *alloc_grid(size_t rows, size_t cols) {\n    return malloc(rows * cols);\n}\n",
            "void *resize_buf(void *p, size_t count, size_t stride) {\n    return realloc(p, count * stride);\n}\n",
            "int load(struct image *img) {\n    img->px = malloc(img->width * img->height * 4);\n    return img->px ? 0 : -1;\n}\n",
            "double *matrix(int rows, int cols) {\n    return (double *)malloc((size_t)rows * cols * sizeof(double));\n}\n",
            "struct item *load_items(const unsigned char *in) {\n    uint32_t count = ntohl(*(const uint32_t *)in);\n    struct item *v = malloc(count * sizeof(*v));\n    return v;\n}\n",
        ],
        "good": [
            "void *alloc_grid(size_t rows, size_t cols) {\n    size_t bytes;\n    if (ckd_mul(&bytes, rows, cols)) return NULL;\n    return malloc(bytes);\n}\n",
            "void *alloc_grid(size_t rows, size_t cols) {\n    return calloc(rows, cols);\n}\n",
            "void *alloc_grid(size_t rows, size_t cols) {\n    if (cols != 0 && rows > SIZE_MAX / cols) return NULL;\n    return malloc(rows * cols);\n}\n",
            "int load(struct image *img) {\n    if (img->width > MAX_DIM || img->height > MAX_DIM) return -1;\n    img->px = malloc(img->width * img->height * 4);\n    return img->px ? 0 : -1;\n}\n",
            "int *table(void) {\n    return malloc(ROWS * COLS * sizeof(int));\n}\n",
            "int *list(size_t n) {\n    return malloc(n * sizeof(int));\n}\n",
        ],
    },
    {
        "id": "c-alloca",
        "rule": "S18",
        "level": "check",
        "langs": BOTH,
        "check": alloca_dynamic,
        "message": "alloca() with a size that is not checked here: a large value runs over the end of the stack",
        "fix": "compare the size with a small constant first, or use malloc / std::vector<std::byte> with a cap",
        "ref": REF,
        "bad": [
            "void process(size_t n) {\n    char *tmp = alloca(n);\n    fill(tmp, n);\n}\n",
            "void process(size_t n) {\n    void *p = __builtin_alloca(n + 16);\n    use(p);\n}\n",
            "void copy(const char *s) {\n    char *t = (char *)alloca(strlen(s) + 1);\n    use(t);\n}\n",
        ],
        "good": [
            '#define do_alloca(p, size) \\\n    ((p) = alloca(size))\nint x;\n',
            "void process(size_t n) {\n    if (n > 4096) return;\n    char buf[4096];\n    fill(buf, n);\n}\n",
            "void *alloca(size_t size);\n#define alloca(size) __builtin_alloca(size)\n",
            "void f(void) {\n    struct big *b = alloca(sizeof(struct big));\n    char *c = alloca(BUF_SIZE);\n    use(b, c);\n}\n",
            "void f(size_t n) {\n    char *p = n <= 640 ? alloca(n) : malloc(n);\n    use(p);\n}\n",
            "void f(size_t n) {\n    if (n > MAX_STACK) return;\n    use(alloca(n));\n}\n",
        ],
    },
    {
        "id": "cpp-naked-new-delete",
        "rule": "S18",
        "level": "check",
        "langs": BOTH,
        "sample_name": "sample.cpp",
        "check": naked_new_delete,
        "max_per_file": 5,
        "message": "Raw new with a manual delete or a raw owner: an early return or an exception leaks it",
        "fix": "std::make_unique<T>(...) for one object, std::vector<T> or std::string for an array; return std::unique_ptr<T>",
        "ref": REF,
        "bad": [
            'Node *clone(const Node &from) {\n    Node *copy = new Node(from);\n    copy->next = nullptr;\n    return copy;\n}\n',
            "void run() {\n    auto *conn = new Connection(host);\n    use(conn);\n    delete conn;\n}\n",
            "int *make_buf(std::size_t n) {\n    return new int[n];\n}\n",
            "class Cache {\npublic:\n    Cache() : table_(new Table()) {}\n    ~Cache() { delete table_; }\nprivate:\n    Table *table_;\n};\n",
            "Shape *make_shape(int kind) {\n    if (kind == 1) return new Circle();\n    return new Square{2};\n}\n",
        ],
        "good": [
            "void run() {\n    auto conn = std::make_unique<Connection>(host);\n    use(*conn);\n}\n",
            "struct NonCopyable {\n    NonCopyable(const NonCopyable&) = delete;\n    NonCopyable& operator=(const NonCopyable&) = delete;\n};\n",
            "void *operator new(std::size_t n);\nvoid construct(void *buf) { ::new (buf) Widget(); }\n",
            "#include <QPushButton>\nvoid Window::build() {\n    auto *ok = new QPushButton(\"OK\", this);\n    layout()->addWidget(ok);\n}\n",
            "Registry& registry() {\n    static Registry* r = new Registry();\n    return *r;\n}\n",
            "std::unique_ptr<Conn> open() {\n    std::unique_ptr<Conn> c(new Conn());\n    return c;\n}\n",
        ],
    },
    {
        "id": "c-memset-secret",
        "rule": "S11",
        "level": "fix",
        "langs": BOTH,
        "check": memset_secret_wipe,
        "message": "memset as the last use of a secret is a dead store: the compiler may drop it and the secret stays",
        "fix": "explicit_bzero(p, n), C23 memset_explicit, memset_s (macOS), SecureZeroMemory (Windows), OPENSSL_cleanse or sodium_memzero",
        "ref": REF,
        "bad": [
            "void clear_key(unsigned char *api_key, size_t n) {\n    memset(api_key, 0, n);\n    free(api_key);\n}\n",
            "int check_pw(void) {\n    char password[64];\n    read_pw(password, sizeof password);\n    int ok = verify(password);\n    memset(password, 0, sizeof password);\n    return ok;\n}\n",
            "void close_session(struct session *s) {\n    memset(s->session_key, 0x00,\n           sizeof(s->session_key));\n    free(s);\n}\n",
            "void derive(const char *pw) {\n    uint8_t aesKey[32];\n    kdf(pw, aesKey);\n    use(aesKey);\n    bzero(aesKey, sizeof(aesKey));\n}\n",
        ],
        "good": [
            "void clear_key(unsigned char *api_key, size_t n) {\n    explicit_bzero(api_key, n);\n    free(api_key);\n}\n",
            "void init_key(void) {\n    unsigned char api_key[32];\n    memset(api_key, 0, sizeof api_key);\n    fill_random(api_key, 32);\n}\n",
            "void clear_buf(char *buf, size_t n) {\n    memset(buf, 0, n);\n    free(buf);\n}\n",
            "void reset(struct params *P) {\n    memset(P->salt, 0, sizeof(P->salt));\n    memset(P->key_index, 0, 4);\n    memset(P->key, 0, 32);\n}\n",
        ],
    },
    {
        "id": "c-volatile-sync",
        "rule": "S18",
        "level": "check",
        "langs": BOTH,
        "check": volatile_flag,
        "requires": _THREADS,
        "message": "volatile does not synchronize threads: this flag is a data race, which is undefined behaviour",
        "fix": "std::atomic<bool> (C++) or atomic_bool from <stdatomic.h> (C11); for a stoppable thread std::jthread with std::stop_token",
        "ref": REF,
        "bad": [
            '#include <mutex>\n#include <pthread.h>\nstatic volatile int g_done = 0;\nvoid *worker(void *arg) {\n    while (!g_done) step(arg);\n    return NULL;\n}\n',
            "#include <thread>\nstatic volatile bool running = true;\nvoid start() { std::thread t([] { while (running) work(); }); t.join(); }\n",
            "#include <pthread.h>\nvolatile int stop_requested;\nvoid go(pthread_t *t) { pthread_create(t, NULL, loop, NULL); }\n",
        ],
        "good": [
            "#include <thread>\nstatic std::atomic<bool> running{true};\nvoid start() { std::thread t([] { while (running) work(); }); t.join(); }\n",
            "#include <pthread.h>\n#include <signal.h>\nstatic volatile sig_atomic_t stop;\nvoid go(pthread_t *t) { pthread_create(t, NULL, loop, NULL); }\n",
            "#include <thread>\nvolatile uint32_t *const reg = map_registers();\nvoid start() { std::thread t(poll, reg); t.join(); }\n",
        ],
    },
    {
        "id": "c-strtok",
        "rule": "S18",
        "level": "check",
        "langs": BOTH,
        "check": _call_check(r"strtok", args_match=r","),
        "message": "strtok() keeps its position in hidden static state: two threads or nested loops corrupt it",
        "fix": "strtok_r(s, delim, &saveptr) (POSIX), strtok_s(s, delim, &ctx) (MSVC), or std::string_view::find in C++",
        "ref": REF,
        "bad": [
            'void split(char *line) {\n    char *tok = strtok(line, ",");\n    (void)tok;\n}\n',
            'void split(char *line) {\n    for (char *p = std::strtok(line, " "); p; p = std::strtok(nullptr, " ")) {}\n}\n',
            'void split(char *line) {\n    char *key = strtok (\n        line, "=");\n    use(key);\n}\n',
        ],
        "good": [
            'void split(char *line) {\n    char *save = NULL;\n    char *tok = strtok_r(line, ",", &save);\n    (void)tok;\n}\n',
            "char *strtok(char *str, const char *delim);\n",
            'void split(Text &t) {\n    t.strtok(",", 1);\n    log("strtok(a, b)");\n}\n',
        ],
    },
    {
        "id": "cpp-thread-detach",
        "rule": "S18",
        "level": "check",
        "langs": BOTH,
        "sample_name": "sample.cpp",
        "check": thread_detach,
        "message": "A detached thread can outlive everything it captured by reference, and shutdown cannot wait for it",
        "fix": "keep a std::jthread as a member (it joins in its destructor), or post the work to a pool such as asio::thread_pool",
        "ref": REF,
        "bad": [
            'void start() {\n    auto poller = std::thread(poll_forever);\n    poller.detach();\n}\n',
            "void start(int& state) {\n    std::thread([&] { work(state); }).detach();\n}\n",
            "void launch() {\n    std::thread t(run_job);\n    t.detach();\n}\n",
            "void Server::accept_one(int fd) {\n    std::thread([this, fd]() {\n        handle(fd);\n    }).detach();\n}\n",
        ],
        "good": [
            'Backend::~Backend() {\n    std::thread& t = worker_;\n    if (t.get_id() == std::this_thread::get_id()) t.detach();\n    else t.join();\n}\n',
            "void launch() {\n    std::jthread t(run_job);\n}\n",
            "void launch() {\n    std::thread t(run_job);\n    t.join();\n}\n",
            "void f(QVector<int>& v) {\n    std::thread t(run_job);\n    v.detach();\n    t.join();\n}\n",
        ],
    },
    # ---------------------------------------------------------------- S1 ---
    {
        "id": "c-format-string-var",
        "rule": "S1",
        "level": "fix",
        "langs": BOTH,
        "check": format_string_var,
        "message": "A variable is the format string: %s or %n in its text reads or writes memory",
        "fix": "printf(\"%s\", msg), fprintf(fp, \"%s\", msg), syslog(LOG_ERR, \"%s\", msg), or fputs(msg, fp)",
        "ref": REF,
        "bad": [
            "void show(const char *user_msg) {\n    printf(user_msg);\n}\n",
            "void log_err(FILE *fp, const char *err) {\n    fprintf(fp, err);\n}\n",
            "void audit(const char *line) {\n    syslog(LOG_INFO, line);\n}\n",
            "void show(const std::string& msg) {\n    std::printf(msg.c_str());\n}\n",
            "void copy(char *out, size_t n, const char *in) {\n    snprintf(out,\n             n,\n             in);\n}\n",
            "#include <err.h>\nvoid die(const char *why) {\n    errx(1, why);\n}\n",
        ],
        "good": [
            'void show(const char *user_msg) {\n    printf("%s", user_msg);\n}\n',
            'void log_err(FILE *fp, const char *err) {\n    fprintf(fp, "%s\\n", err);\n}\n',
            'void show_flag(int ok) {\n    printf(ok ? "ok\\n" : "fail\\n");\n}\n',
            "#include <err.h>\nvoid die(void) {\n    err(1, NULL);\n}\n",
            'static const char usage[] = "usage: app FILE\\n";\nvoid help(void) {\n    printf(usage);\n    printf("%" PRIu64 "\\n", n);\n    printf(BANNER "\\n");\n}\n',
            "void Logger::warn(const std::string& m) {\n    err(m);\n    warn(m);\n    fmt::printf(m);\n}\n",
            "void log_all(const char *fmt, va_list ap) {\n    vprintf(fmt, ap);\n}\n",
        ],
    },
    {
        "id": "c-system-popen-dynamic",
        "rule": "S1",
        "level": "fix",
        "langs": BOTH,
        "check": dynamic_command,
        "message": "Shell command line built from a value (system, popen): command injection",
        "fix": "posix_spawn or execve with an absolute program path and an argv array, \"--\" before values from users; no shell",
        "ref": REF,
        "bad": [
            "int run_cmd(const char *cmd) {\n    return system(cmd);\n}\n",
            'FILE *list_dir(const char *cmd) {\n    return popen(cmd, "r");\n}\n',
            'int del(const std::string& dir) {\n    return std::system(("rm -rf " + dir).c_str());\n}\n',
            'std::string run(const std::string& cmd) {\n    std::unique_ptr<FILE, decltype(&pclose)> pipe(popen(cmd.c_str(), "r"), pclose);\n    return read_all(pipe.get());\n}\n',
            'void child(const char *cmd) {\n    execl("/bin/sh", "sh", "-c", cmd, (char *)NULL);\n}\n',
        ],
        "good": [
            'int check_shell(void) {\n    return system(NULL);\n}\n',
            'int clear_screen(void) {\n    return system("clear");\n}\n',
            'int run_gzip(char *const argv[], char *const envp[]) {\n    pid_t pid;\n    return posix_spawn(&pid, "/usr/bin/gzip", NULL, NULL, argv, envp);\n}\n',
            'int clear_screen(void) {\n    const char *cmd = "clear";\n    system(cmd);\n    system(IS_WIN ? "cls" : "clear");\n    return system("ls " DATA_DIR " | wc -l");\n}\n',
            'void child(const char *file) {\n    execl("/usr/bin/gzip", "gzip", "--", file, (char *)NULL);\n    execl("/bin/sh", "sh", "-c", "date", (char *)NULL);\n}\n',
            'int f(Solver &s, Matrix &m) {\n    s.system(m);\n    return boost::process::system(exe, args);\n}\n',
        ],
    },
    {
        "id": "c-sql-string-build",
        "rule": "S1",
        "level": "fix",
        "langs": BOTH,
        "check": sql_string_build,
        "message": "SQL text built with a value spliced in (sprintf, + or append): SQL injection",
        "fix": "sqlite3_prepare_v2 with ?1 and sqlite3_bind_text; PQexecParams with $1; mysql_stmt_prepare with ?; names from a fixed table",
        "ref": REF,
        "bad": [
            'int find_user(sqlite3 *db, const char *name) {\n    char sql[256];\n    snprintf(sql, sizeof sql, "SELECT id FROM users WHERE name = \'%s\'", name);\n    return sqlite3_exec(db, sql, NULL, NULL, NULL);\n}\n',
            'PGresult *get_order(PGconn *conn, const std::string& id) {\n    std::string q = "SELECT * FROM orders WHERE id = " + id;\n    return PQexec(conn, q.c_str());\n}\n',
            'int login(MYSQL *conn, const char *user, const char *pass) {\n    char query[512];\n    snprintf(query, sizeof(query),\n             "SELECT id FROM users "\n             "WHERE name=\'%s\' AND pass=\'%s\'",\n             user, pass);\n    return mysql_query(conn, query);\n}\n',
            'int del(sqlite3 *db, const std::string& name) {\n    return sqlite3_exec(db, ("DELETE FROM users WHERE name = \'" + name + "\'").c_str(), nullptr, nullptr, nullptr);\n}\n',
            'void add(pqxx::work& tx, const std::string& name) {\n    tx.exec(std::format("INSERT INTO users(name) VALUES (\'{}\')", name));\n}\n',
            'int find(sqlite3 *db, const std::string& n) {\n    std::ostringstream sql;\n    sql << "SELECT id FROM users WHERE name = \'" << n << "\'";\n    sqlite3_stmt *st;\n    return sqlite3_prepare_v2(db, sql.str().c_str(), -1, &st, nullptr);\n}\n',
            'int find(sqlite3 *db, const char *n) {\n    char sql[200];\n    strcpy(sql, "SELECT id FROM users WHERE name = \'");\n    strcat(sql, n);\n    strcat(sql, "\'");\n    return sqlite3_exec(db, sql, 0, 0, 0);\n}\n',
        ],
        "good": [
            'int init_db(sqlite3 *db) {\n    return sqlite3_exec(db, "CREATE TABLE IF NOT EXISTS t(id INT)", NULL, NULL, NULL);\n}\n',
            'int find_user(sqlite3 *db, const char *name) {\n    sqlite3_stmt *st = NULL;\n    sqlite3_prepare_v2(db, "SELECT id FROM users WHERE name = ?1", -1, &st, NULL);\n    sqlite3_bind_text(st, 1, name, -1, SQLITE_TRANSIENT);\n    return sqlite3_step(st);\n}\n',
            'int page(sqlite3 *db, int limit) {\n    char sql[128];\n    snprintf(sql, sizeof sql, "SELECT id FROM users ORDER BY id LIMIT %d", limit);\n    return sqlite3_exec(db, sql, NULL, NULL, NULL);\n}\n',
            'int page(sqlite3 *db) {\n    std::string sql = "SELECT id FROM users " "WHERE active = 1";\n    sql += " ORDER BY id";\n    return sqlite3_exec(db, sql.c_str(), nullptr, nullptr, nullptr);\n}\n',
            'int count(sqlite3 *db) {\n    char sql[128];\n    snprintf(sql, sizeof sql, "SELECT count(*) FROM %s", TABLE_USERS);\n    return sqlite3_exec(db, sql, NULL, NULL, NULL);\n}\n',
            'int find(sqlite3 *db, const char *n) {\n    char *sql = sqlite3_mprintf("SELECT id FROM users WHERE name = %Q", n);\n    int rc = sqlite3_exec(db, sql, 0, 0, 0);\n    sqlite3_free(sql);\n    return rc;\n}\n',
            'void note(sqlite3 *db, const char *table) {\n    printf("SELECT failed: UPDATE %s SET", table);\n    sqlite3_exec(db, "COMMIT", 0, 0, 0);\n}\n',
        ],
    },
    # ---------------------------------------------------------------- S2 ---
    {
        "id": "c-atoi-family",
        "rule": "S2",
        "level": "check",
        "langs": BOTH,
        "check": _call_check(r"atoi|atol|atoll|atof|_wtoi", args_match=r"^\s*[^\s\"]"),
        "message": "atoi / atol / atof cannot report an error: \"abc\" becomes 0 and an overflow is undefined",
        "fix": "errno = 0; v = strtol(s, &end, 10); reject errno != 0, end == s, *end != 0 and v out of range; C++: std::from_chars",
        "ref": REF,
        "bad": [
            "int parse_port(const char *s) {\n    return atoi(s);\n}\n",
            "long parse_id(const char *s) {\n    return std::atol(s);\n}\n",
            "int main(int argc, char **argv) {\n    int n = argc > 1 ? atoi(argv[1]) : 10;\n    double r = atof(\n        argv[2]);\n    return run(n, r);\n}\n",
        ],
        "good": [
            'double inf(void) {\n    return atof("INF");\n}\n',
            "long parse_id(const char *s, char **end) {\n    errno = 0;\n    return strtol(s, end, 10);\n}\n",
            "int atoi(const char *nptr);\n",
            "void f(Conv &c, const char *s) {\n    c.atoi(s);\n    puts(\"atoi(s)\");\n}\n",
        ],
    },
    # ------------------------------------------------------- S4 / S5 / S19 ---
    {
        "id": "c-libxml2-entities",
        "rule": "S4",
        "level": "fix",
        "langs": BOTH,
        "check": xml_entities,
        "message": "libxml2 is told to expand entities or load the DTD: a document can read local files (XXE)",
        "fix": "xmlReadMemory(buf, len, NULL, NULL, XML_PARSE_NONET): NOENT means \"substitute entities\", so leave it and DTDLOAD out",
        "ref": REF,
        "bad": [
            'int configure(int options, int resolve) {\n    if (resolve)\n        options |= XML_PARSE_NOENT;\n    return options;\n}\n',
            "xmlDocPtr load(const char *b, int n) {\n    return xmlReadMemory(b, n, \"in.xml\", NULL, XML_PARSE_NOENT | XML_PARSE_NONET);\n}\n",
            "xmlDocPtr load(const char *p) {\n    int opts = XML_PARSE_RECOVER |\n               XML_PARSE_DTDLOAD;\n    return xmlReadFile(p, NULL, opts);\n}\n",
            "void setup(void) {\n    xmlSubstituteEntitiesDefault(1);\n}\n",
        ],
        "good": [
            'void init(void) {\n    rb_define_const(mOptions, "NOENT", INT2NUM(XML_PARSE_NOENT));\n}\n',
            "xmlDocPtr load(const char *b, int n) {\n    return xmlReadMemory(b, n, \"in.xml\", NULL, XML_PARSE_NONET);\n}\n",
            "enum opts {\n    XML_PARSE_NOENT = 1 << 1, /* substitute entities */\n    XML_PARSE_DTDLOAD = 1 << 2\n};\n",
            "int clean(int opts) {\n    xmlSubstituteEntitiesDefault(0);\n    return opts & ~XML_PARSE_NOENT;\n}\n",
        ],
    },
    {
        "id": "c-insecure-temp-file",
        "rule": "S5",
        "level": "fix",
        "langs": BOTH,
        "check": _call_check(r"_?_?w?mktemp|tmpnam|tmpnam_r|_?w?tempnam", args_match=r"\S"),
        "message": "mktemp / tmpnam / tempnam only invents a name: another user can create the file first",
        "fix": "fd = mkstemp(tmpl) or mkostemp(tmpl, O_CLOEXEC) creates and opens it in one step; mkdtemp(tmpl) for a directory",
        "ref": REF,
        "bad": [
            'void make_tmp(void) {\n    char tmpl[] = "/tmp/appXXXXXX";\n    char *p = mktemp(tmpl);\n    (void)p;\n}\n',
            "void make_tmp(char *buf) {\n    tmpnam(buf);\n}\n",
            "std::string temp_path() {\n    return std::tmpnam(nullptr);\n}\n",
        ],
        "good": [
            'int make_tmp(void) {\n    char tmpl[] = "/tmp/appXXXXXX";\n    return mkstemp(tmpl);\n}\n',
            "char *mktemp(char *template_name);\n",
            "FILE *make_tmp(void) {\n    /* not tmpnam(buf) */\n    return tmpfile();\n}\n",
        ],
    },
    {
        "id": "c-access-open-toctou",
        "rule": "S5",
        "level": "check",
        "langs": BOTH,
        "check": access_open_toctou,
        "message": "access() and then open() of the same path: the file can be swapped between the two calls",
        "fix": "open it at once with O_NOFOLLOW | O_CLOEXEC, handle ENOENT / EACCES, then fstat(fd); create with O_CREAT | O_EXCL",
        "ref": REF,
        "bad": [
            'FILE *open_doc(const char *path) {\n    if (access(path, R_OK) == 0) {\n        return fopen(path, "r");\n    }\n    return NULL;\n}\n',
            "int open_doc(const char *p) {\n    if (access(p, W_OK) != 0) return -1;\n    return open(p, O_WRONLY);\n}\n",
            'FILE *open_doc(const char *path) {\n    return access(path, R_OK) == 0 ? fopen(path, "r") : NULL;\n}\n',
            "std::string slurp(const std::string& path) {\n    if (::access(path.c_str(), F_OK) != 0) return {};\n    std::ifstream in(path.c_str());\n    return read_all(in);\n}\n",
        ],
        "good": [
            "int open_doc(int dirfd, const char *name) {\n    int fd = openat(dirfd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);\n    struct stat st;\n    if (fd >= 0 && fstat(fd, &st) == 0) return fd;\n    return -1;\n}\n",
            "int check_other(const char *flag_path, const char *data_path) {\n    if (access(flag_path, F_OK) == 0) return open(data_path, O_RDONLY);\n    return -1;\n}\n",
            "int has(const char *p) {\n    return access(p, F_OK) == 0;\n}\nint get(const char *p) {\n    return open(p, O_RDONLY);\n}\n",
        ],
    },
    {
        "id": "c-open-creat-no-mode",
        "rule": "S5",
        "level": "fix",
        "langs": BOTH,
        "check": open_creat_no_mode,
        "message": "open() with O_CREAT and no mode: the permissions of the new file are whatever was on the stack",
        "fix": "open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600)",
        "ref": REF,
        "bad": [
            "int create_file(const char *path) {\n    return open(path, O_WRONLY | O_CREAT);\n}\n",
            "int create_at(int dfd, const char *name) {\n    return openat(dfd, name, O_CREAT | O_RDWR);\n}\n",
            "int create(const std::string& p) {\n    int fd = ::open(p.c_str(),\n                    O_WRONLY | O_CREAT | O_TRUNC);\n    return fd;\n}\n",
        ],
        "good": [
            "int create_file(const char *path) {\n    return open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);\n}\n",
            "int read_file(const char *path) {\n    return open(path, O_RDONLY | O_CLOEXEC);\n}\n",
            "bool f(Store &db, const char *p) {\n    return db.open(p, O_CREAT);\n}\n",
        ],
    },
    {
        "id": "c-world-writable-perms",
        "rule": "S19",
        "level": "fix",
        "langs": BOTH,
        "check": world_writable,
        "message": "Every local user may write here: a world-writable mode, or umask(0) for all later files",
        "fix": "0600 for private files, 0700 for directories, 0644 / 0755 when others must read; umask(077) in a daemon",
        "ref": REF,
        "bad": [
            "void expose(const char *path) {\n    chmod(path, 0777);\n}\n",
            "void init_proc(void) {\n    umask(0);\n}\n",
            "void relax(int fd) {\n    fchmod(fd, 0666);\n}\n",
            "int share(const char *p) {\n    if (chmod(p, S_IRWXU | S_IRWXG | S_IRWXO) != 0) return -1;\n    return fchmodat(AT_FDCWD, p, 0777, 0);\n}\n",
            "void share(const fs::path& p) {\n    fs::permissions(p, fs::perms::all);\n}\n",
        ],
        "good": [
            "void restrict_file(const char *path) {\n    chmod(path, 0600);\n    chmod(path, 0755);\n    chmod(path, 0664);\n}\n",
            "void init_proc(void) {\n    umask(0077);\n    umask(0777);\n}\n",
            "mode_t current_umask(void) {\n    mode_t old = umask(0);\n    umask(old);\n    return old;\n}\n",
            "void tmp_dir(const char *path) {\n    chmod(path, 01777);\n    chmod(path, st.st_mode & ~S_IWOTH);\n}\n",
        ],
    },
    # --------------------------------------------------------------- S10 ---
    {
        "id": "c-weak-random-secret",
        "rule": "S10",
        "level": "fix",
        "langs": BOTH,
        "check": weak_random_for_secret,
        "message": "A token, password, code or key comes from a predictable random generator (rand, random, mt19937)",
        "fix": "getrandom(buf, n, 0), getentropy (n <= 256), arc4random_buf, BCryptGenRandom, RAND_bytes or randombytes_buf",
        "ref": REF,
        "bad": [
            "void make_token(unsigned char *token, size_t n) {\n    for (size_t i = 0; i < n; ++i) token[i] = (unsigned char)rand();\n}\n",
            "uint64_t next_nonce() {\n    std::mt19937_64 rng(seed);\n    uint64_t nonce = rng();\n    return nonce;\n}\n",
            "int generate_session_id(void) {\n    return random();\n}\n",
            "std::string generateToken(size_t n) {\n    static const char set[] = \"abcdef0123456789\";\n    std::random_device rd;\n    std::mt19937 gen(rd());\n    std::uniform_int_distribution<> pick(0, 15);\n    std::string out;\n    while (out.size() < n) out += set[pick(gen)];\n    return out;\n}\n",
            "void login(User& u) {\n    std::mt19937 gen(std::random_device{}());\n    std::uniform_int_distribution<int> d(0, 61);\n    std::string sessionToken;\n    for (int i = 0; i < 32; ++i)\n        sessionToken += kChars[d(gen)];\n    u.save(sessionToken);\n}\n",
            "#include <openssl/evp.h>\nvoid enc(unsigned char *iv) {\n    for (int i = 0; i < 16; i++)\n        iv[i] = rand() % 256;\n}\n",
        ],
        "good": [
            "void make_token(unsigned char *token, size_t n) {\n    arc4random_buf(token, n);\n}\n",
            "int roll_dice(void) {\n    int face = rand() % 6 + 1;\n    return face;\n}\n",
            "void shuffle_items(std::vector<int>& items) {\n    std::mt19937 rng(42);\n    std::shuffle(items.begin(), items.end(), rng);\n}\n",
            "void fill_tree(struct tree *t) {\n    int key = rand() % 1000;\n    keys[0] = rand();\n    tree_insert(t, key);\n    int token_count = rand() % 5;\n    use(token_count);\n}\n",
        ],
    },
    {
        "id": "c-secret-memcmp",
        "rule": "S10",
        "level": "check",
        "langs": BOTH,
        "check": secret_compare,
        "message": "A secret is compared with memcmp or strcmp: the response time leaks how much of it matches",
        "fix": "compare equal lengths with CRYPTO_memcmp(a, b, n) (OpenSSL), sodium_memcmp or timingsafe_bcmp; passwords: crypto_pwhash_str_verify",
        "ref": REF,
        "bad": [
            "int verify_mac(const void *mac, const void *expected, size_t n) {\n    return memcmp(mac, expected, n) == 0;\n}\n",
            "int check_token(const char *token, const char *stored) {\n    return strcmp(token, stored) == 0;\n}\n",
            "bool ok(const Req& r, const unsigned char *computedHmac) {\n    return !std::memcmp(r.body,\n                        computedHmac, 32);\n}\n",
            "bool authorized(const std::string& given, const Config& cfg) {\n    return given == cfg.api_key;\n}\n",
        ],
        "good": [
            '#include <string>\nbool f(const std::string& s, bool accept, bool use_secret) {\n    return accept == use_secret;\n}\n',
            "int verify_mac(const void *mac, const void *expected, size_t n) {\n    return CRYPTO_memcmp(mac, expected, n) == 0;\n}\n",
            'int is_div(const char *tag) {\n    return strcmp(tag, "div") == 0;\n}\n',
            "int cmp_token_type(const char *token_type, const char *other) {\n    return strcmp(token_type, other) == 0;\n}\n",
            'int keyword(char *line, const struct kw *k) {\n    char *token = strtok_r(line, " ", &save);\n    if (strcmp(token, "define") == 0) return 1;\n    return strcmp(token, k->name) == 0;\n}\n',
            "int same_nic(const struct nic *a, const unsigned char *mac) {\n    return memcmp(a->mac, mac, 6) == 0 && memcmp(a->mac, mac, ETH_ALEN) == 0;\n}\n",
            "bool f(const std::string& password, const std::string& token) {\n    return password == \"\" || token.size() == max || password.empty();\n}\n",
        ],
    },
    {
        "id": "c-weak-crypto-cipher",
        "rule": "S10",
        "level": "fix",
        "langs": BOTH,
        "check": weak_cipher,
        "message": "Broken cipher or mode (DES, 3DES, RC4, RC2, Blowfish, ECB): the plaintext leaks or can be recovered",
        "fix": "EVP_aes_256_gcm() or EVP_chacha20_poly1305() with a fresh nonce, or crypto_aead_xchacha20poly1305_ietf_encrypt",
        "ref": REF,
        "bad": [
            "void enc(EVP_CIPHER_CTX *ctx, const unsigned char *k) {\n    EVP_EncryptInit_ex(ctx, EVP_aes_256_ecb(), NULL, k, NULL);\n}\n",
            "void enc_legacy(EVP_CIPHER_CTX *ctx, const unsigned char *k) {\n    EVP_EncryptInit_ex(ctx, EVP_rc4(), NULL, k, NULL);\n}\n",
            "void enc_des(EVP_CIPHER_CTX *ctx, const unsigned char *k) {\n    const EVP_CIPHER *c = EVP_des_ede3_cbc();\n    EVP_EncryptInit_ex(ctx, c, NULL, k, NULL);\n}\n",
            "void enc(EVP_CIPHER_CTX *ctx) {\n    EVP_CIPHER *c = EVP_CIPHER_fetch(NULL, \"AES-128-ECB\", NULL);\n    use(ctx, c);\n}\n",
            "void enc(mbedtls_aes_context *c, const unsigned char *in, unsigned char *out) {\n    mbedtls_aes_crypt_ecb(c, MBEDTLS_AES_ENCRYPT, in, out);\n}\n",
            "void enc() {\n    CryptoPP::ECB_Mode<CryptoPP::AES>::Encryption e(key, sizeof key);\n}\n",
        ],
        "good": [
            "void enc(EVP_CIPHER_CTX *ctx, const unsigned char *k, const unsigned char *iv) {\n    EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, k, iv);\n}\n",
            "void enc(EVP_CIPHER_CTX *ctx, const unsigned char *k, const unsigned char *iv) {\n    EVP_EncryptInit_ex(ctx, EVP_chacha20_poly1305(), NULL, k, iv);\n}\n",
            "OPENSSL_EXPORT const EVP_CIPHER *EVP_rc4(void);\nconst EVP_CIPHER *EVP_des_cbc(void);\n",
            "int refuse(const EVP_CIPHER *c) {\n    if (c == EVP_rc4()) return -1;\n    return EVP_des_cbc() == c ? -1 : 0;\n}\n",
            "enum { kCCOptionPKCS7Padding = 1, kCCOptionECBMode = 2, kCCAlgorithmDES = 1 };\n",
        ],
    },
    {
        "id": "c-weak-hash",
        "rule": "S10",
        "level": "check",
        "langs": BOTH,
        "check": weak_hash,
        "unless_near": (r"258EAFA5|(?i:sec.?websocket)", 12),
        "message": "MD5 or SHA-1: collisions are practical, so an equal digest does not prove that the data is the same",
        "fix": "EVP_sha256() or crypto_generichash for integrity, HMAC-SHA-256 for authenticity, crypto_pwhash_str for passwords",
        "ref": REF,
        "bad": [
            "void hash_msg(EVP_MD_CTX *ctx) {\n    EVP_DigestInit_ex(ctx, EVP_md5(), NULL);\n}\n",
            "void hash_msg(const unsigned char *d, size_t n, unsigned char *out) {\n    SHA1(d, n, out);\n}\n",
            "void hash_msg(EVP_MD_CTX *ctx) {\n    const EVP_MD *md = EVP_get_digestbyname(\"md5\");\n    EVP_DigestInit(ctx, md);\n}\n",
            "QString sum(const QByteArray& d) {\n    return QCryptographicHash::hash(d, QCryptographicHash::Md5).toHex();\n}\n",
            "void hash_msg(const char *s) {\n    MD5_CTX c;\n    MD5_Init(&c);\n    MD5_Update(&c, s, strlen(s));\n}\n",
        ],
        "good": [
            "void hash_msg(EVP_MD_CTX *ctx) {\n    EVP_DigestInit_ex(ctx, EVP_sha256(), NULL);\n}\n",
            "const EVP_MD *EVP_md5(void);\n",
            "OPENSSL_EXPORT uint8_t *SHA1(const uint8_t *data, size_t len, uint8_t *out);\nOPENSSL_EXPORT int MD5_Init(MD5_CTX *md5);\n",
            "std::string accept_key(const std::string& k) {\n    std::string s = k + \"258EAFA5-E914-47DA-95CA-C5AB0DC85B11\";\n    unsigned char d[20];\n    SHA1(bytes(s), s.size(), d);\n    return base64(d, 20);\n}\n",
            "int refuse(const EVP_MD *md) {\n    return md == EVP_md5() || md == EVP_sha1();\n}\n",
        ],
    },
    {
        "id": "c-tls-verify-disabled",
        "rule": "S10",
        "level": "fix",
        "langs": BOTH,
        "check": tls_verify_disabled,
        "message": "TLS certificate verification is off: anyone on the path can read and change the traffic",
        "fix": "leave verification on: SSL_VERIFY_PEER plus SSL_set1_host, CURLOPT_SSL_VERIFYPEER 1L and VERIFYHOST 2L; add a CA with CURLOPT_CAINFO",
        "ref": REF,
        "bad": [
            "void cfg(SSL_CTX *ctx) {\n    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);\n}\n",
            "void cfg(CURL *h) {\n    curl_easy_setopt(h, CURLOPT_SSL_VERIFYPEER, 0L);\n}\n",
            "void cfg(CURL *h) {\n    curl_easy_setopt(h, CURLOPT_SSL_VERIFYHOST, FALSE);\n    curl_easy_setopt(h,\n                     CURLOPT_SSL_VERIFYPEER,\n                     (long)0);\n}\n",
            "void cfg(httplib::Client &cli) {\n    cli.enable_server_certificate_verification(false);\n}\n",
            "void cfg(asio::ssl::context& ctx, mbedtls_ssl_config *conf) {\n    ctx.set_verify_mode(asio::ssl::verify_none);\n    mbedtls_ssl_conf_authmode(conf, MBEDTLS_SSL_VERIFY_NONE);\n}\n",
            "WiFiClientSecure client;\nvoid setup() {\n    client.setInsecure();\n}\n",
        ],
        "good": [
            "void cfg(SSL_CTX *ctx) {\n    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);\n}\n",
            "void cfg(CURL *h) {\n    curl_easy_setopt(h, CURLOPT_SSL_VERIFYPEER, 1L);\n    curl_easy_setopt(h, CURLOPT_SSL_VERIFYHOST, 2L);\n}\n",
            "void cfg(httplib::Client &cli) {\n    cli.enable_server_certificate_verification(true);\n}\n",
            "SSL_CTX *server_ctx(void) {\n    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());\n    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);   /* no client certificates */\n    return ctx;\n}\n",
            "void SSL_CTX_set_verify(SSL_CTX *ctx, int mode, SSL_verify_cb cb);\n#define SSL_VERIFY_NONE 0\n",
        ],
    },
    # --------------------------------------------------------- S14 / S16 ---
    {
        "id": "c-unchecked-priv-drop",
        "rule": "S16",
        "level": "fix",
        "langs": BOTH,
        "check": unchecked_priv_drop,
        "message": "The result of setuid / setgid / setgroups / chroot is ignored: on failure the process stays privileged",
        "fix": "in this order: if (setgroups(0, NULL) != 0 || setgid(gid) != 0 || setuid(uid) != 0) abort(); chroot: check it, then chdir(\"/\")",
        "ref": REF,
        "bad": [
            "void drop_privs(uid_t uid, gid_t gid) {\n    setgid(gid);\n    setuid(uid);\n}\n",
            "void jail(const char *dir) {\n    (void)chroot(dir);\n}\n",
            "void drop(uid_t uid) {\n    if (getuid() == 0) setuid(uid);\n    if (geteuid() == 0)\n        seteuid(uid);\n    else\n        ::setgroups(0, NULL);\n}\n",
        ],
        "good": [
            "int drop_privs(uid_t uid, gid_t gid) {\n    if (setgroups(0, NULL) != 0) return -1;\n    if (setgid(gid) != 0) return -1;\n    if (setuid(uid) != 0) return -1;\n    return 0;\n}\n",
            "int drop_uid(uid_t uid) {\n    int rc = setuid(uid);\n    return rc;\n}\n",
            "void drop(uid_t uid, gid_t gid) {\n    if (setgid(gid) ||\n        setuid(uid))\n        abort();\n    check(setuid(uid));\n}\n",
            "int setuid(uid_t uid);\nextern int chroot(const char *path);\n",
        ],
    },
    {
        "id": "cpp-empty-catch-all",
        "rule": "S16",
        "level": "check",
        "langs": BOTH,
        "sample_name": "sample.cpp",
        "check": empty_catch_all,
        "message": "Broad catch with an empty body: the failure disappears",
        "fix": "catch (const std::exception& e), log e.what() and return an error; at a thread or C boundary log in catch (...) too",
        "ref": REF,
        "bad": [
            "void sync() {\n    try { work(); } catch (...) {}\n}\n",
            "void sync() {\n    try {\n        work();\n    } catch (...) {\n        // ignored\n    }\n}\n",
            "bool ok() {\n    try\n    {\n        verify();\n    }\n    catch( ... )\n    {\n    }\n    return true;\n}\n",
        ],
        "good": [
            "int sync() {\n    try {\n        work();\n        return 0;\n    } catch (const std::exception& e) {\n        log_err(e.what());\n        return -1;\n    } catch (...) {\n        log_err(\"unknown error\");\n        return -1;\n    }\n}\n",
            "void sync() {\n    try { work(); } catch (const NotFound&) {}\n}\n",
            "Writer::~Writer() {\n    try { flush(); } catch (...) {}\n}\n",
        ],
    },
    {
        "id": "cpp-condvar-wait-no-pred",
        "rule": "S14",
        "level": "fix",
        "langs": BOTH,
        "sample_name": "sample.cpp",
        "check": condvar_wait_no_pred,
        "message": "wait(lock) without a predicate or a loop: it returns with no signal, and misses an earlier one",
        "fix": "cv.wait(lock, [&] { return ready; }); or while (!ready) cv.wait(lock);",
        "ref": REF,
        "bad": [
            "void wait_ready(std::condition_variable& cv, std::unique_lock<std::mutex>& lk) {\n    cv.wait(lk);\n}\n",
            "void consume(std::condition_variable& cv, std::mutex& m) {\n    std::unique_lock lk(m);\n    cv.wait(lk);\n    pop();\n}\n",
            "Task Queue::pop() {\n    std::unique_lock<std::mutex> lock(mutex_);\n    if (items_.empty())\n        cv_.wait(lock);\n    return take();\n}\n",
        ],
        "good": [
            "void wait_ready(std::condition_variable& cv, std::unique_lock<std::mutex>& lk, bool& ready) {\n    cv.wait(lk, [&] { return ready; });\n}\n",
            "void wait_ready(std::condition_variable& cv, std::unique_lock<std::mutex>& lk, bool& ready) {\n    while (!ready) {\n        cv.wait(lk);\n    }\n}\n",
            "void wait_future(std::condition_variable&, std::future<int>& f) {\n    f.wait();\n}\n",
            "void wait_ready(std::condition_variable& cv, std::unique_lock<std::mutex>& lk, bool& ready) {\n    while (!ready) cv.wait(lk);\n    do { cv.wait(lk); } while (!ready);\n}\n",
            "void sync(std::barrier<>& b, std::condition_variable& cv) {\n    sem.wait(count);\n    proc.wait(status);\n}\n",
        ],
    },
    # ------------------------------------------------------------ P (C++) ---
    {
        "id": "cpp-mutex-manual-lock",
        "rule": "P10",
        "level": "check",
        "langs": BOTH,
        "sample_name": "sample.cpp",
        "check": manual_mutex_lock,
        "message": "mutex.lock() by hand: a return or an exception before unlock() blocks every other thread forever",
        "fix": "std::scoped_lock lock(mtx); in the smallest block, or std::unique_lock when a condition variable waits on it",
        "ref": REF,
        "bad": [
            "std::mutex mtx;\nvoid inc(int& x) {\n    mtx.lock();\n    x++;\n    mtx.unlock();\n}\n",
            "struct S {\n    std::mutex mu;\n    void f() { mu.lock(); work(); mu.unlock(); }\n};\n",
            "void Pool::add(Job j) {\n    this->queue_mutex_.lock();\n    jobs_.push(j);\n    this->queue_mutex_.unlock();\n}\n",
        ],
        "good": [
            "std::mutex mtx;\nvoid inc(int& x) {\n    std::scoped_lock lock(mtx);\n    x++;\n}\n",
            "std::mutex mtx;\nvoid f() {\n    std::unique_lock<std::mutex> lk(mtx, std::defer_lock);\n    lk.lock();\n}\n",
            "std::mutex mtx;\nstd::weak_ptr<Node> parent;\nvoid f() {\n    auto p = parent.lock();\n    if (auto q = parent.lock()) use(q);\n}\n",
        ],
    },
    {
        "id": "cpp-thread-per-item",
        "rule": "P9",
        "level": "check",
        "langs": BOTH,
        "sample_name": "sample.cpp",
        "check": thread_per_item,
        "message": "One thread per connection or list item: the number of threads grows with the input",
        "fix": "asio::thread_pool pool(n); asio::post(pool, job); or a fixed set of std::jthread workers on a bounded queue",
        "ref": REF,
        "bad": [
            "void serve(int fd) {\n    for (;;) {\n        int c = accept(fd, nullptr, nullptr);\n        std::thread t(handle, c);\n        t.detach();\n    }\n}\n",
            "void serve(int fd) {\n    while (true) {\n        int client = accept(fd, nullptr, nullptr);\n        std::thread(handle, client).detach();\n    }\n}\n",
            "void fetch_all(const std::vector<std::string>& urls) {\n    std::vector<std::thread> workers;\n    for (const auto& url : urls) {\n        workers.emplace_back([&url] { fetch(url); });\n    }\n    for (auto& w : workers) w.join();\n}\n",
            "void fetch_all(const std::vector<std::string>& urls) {\n    std::vector<std::future<int>> out;\n    for (const auto& url : urls)\n        out.push_back(std::async(std::launch::async, fetch, url));\n}\n",
        ],
        "good": [
            'void both_modes(SSL *ssl) {\n    for (bool renew : {false, true}) {\n        std::vector<std::thread> threads;\n        threads.emplace_back([&] { connect(ssl, renew); });\n        threads.emplace_back([&] { connect(ssl, renew); });\n        for (auto& t : threads) t.join();\n    }\n}\n',
            "void start(unsigned n) {\n    std::vector<std::thread> workers;\n    for (unsigned i = 0; i < n; ++i)\n        workers.emplace_back(run_worker);\n    for (auto& w : workers) w.join();\n}\n",
            "void fetch_all(asio::thread_pool& pool, const std::vector<std::string>& urls) {\n    std::thread monitor(watch);\n    for (const auto& url : urls) asio::post(pool, [url] { fetch(url); });\n    monitor.join();\n}\n",
        ],
    },
    {
        "id": "cpp-endl-in-loop",
        "rule": "P4",
        "level": "check",
        "langs": BOTH,
        "sample_name": "sample.cpp",
        "check": endl_in_loop,
        "message": "std::endl in a loop flushes the stream on every pass: one system call per line",
        "fix": "write '\\n' in the loop and flush once afterwards; or build the text with std::format_to and write it once",
        "ref": REF,
        "bad": [
            "void dump(const std::vector<int>& xs) {\n    for (int x : xs) {\n        std::cout << x << std::endl;\n    }\n}\n",
            "void dump(std::ostream& out, int n) {\n    while (n-- > 0) {\n        out << n << endl;\n    }\n}\n",
            "void dump(std::ofstream& out, const std::vector<int>& xs) {\n    for (int x : xs)\n        out << x\n            << std::endl;\n    for (int x : xs) out << x << std::endl;\n}\n",
        ],
        "good": [
            '#define TRACE(x) \\\ndo { \\\n    *debug_ << x; \\\n    *debug_ << std::endl; \\\n} while (false)\nstd::ostream *debug_;\n',
            "void dump(const std::vector<int>& xs) {\n    for (int x : xs) {\n        std::cout << x << '\\n';\n    }\n}\n",
            "void prompt() {\n    std::cout << \"ready\" << std::endl;\n}\n",
            "int parse(int argc, char **argv) {\n    for (int i = 1; i < argc; ++i) {\n        if (!known(argv[i])) {\n            std::cout << \"unknown option\" << std::endl;\n            return 1;\n        }\n        std::cerr << argv[i] << std::endl;\n    }\n    return 0;\n}\n",
            "void repl() {\n    std::string line;\n    while (std::getline(std::cin, line)) {\n        std::cout << eval(line) << std::endl;\n    }\n}\n",
        ],
    },
    {
        "id": "cpp-range-for-copy",
        "rule": "P3",
        "level": "check",
        "langs": BOTH,
        "sample_name": "sample.cpp",
        "check": range_for_copy,
        "message": "The loop variable is a copy of each string or container: one allocation per element",
        "fix": "for (const auto& item : items), or auto& to change the elements in place; const auto& [key, value] for a map",
        "ref": REF,
        "bad": [
            "void show(const std::vector<std::string>& names) {\n    for (std::string s : names) use(s);\n}\n",
            "void walk(const std::vector<std::vector<int>>& rows) {\n    for (const std::vector<int> row : rows) process(row);\n}\n",
            "void show(const std::map<std::string, int>& m) {\n    for (std::pair<std::string, int> kv : m) {\n        print(kv.first, kv.second);\n    }\n}\n",
            "void show(const std::vector<std::string>& names) {\n    for (auto name : names) {\n        print(name);\n    }\n}\n",
            "void show(const std::unordered_map<std::string, std::vector<int>>& m) {\n    for (auto [k, v] : m) print(k, v.size());\n}\n",
        ],
        "good": [
            'void show(const std::vector<std::pair<int, int>>& ps) {\n    for (std::pair<int, int> p : ps) use(p.first);\n    for (auto p : ps) use(p.second);\n}\n',
            "void show(const std::vector<std::string>& names) {\n    for (const std::string& s : names) use(s);\n}\n",
            "void show(const std::vector<std::string>& names) {\n    for (const auto& s : names) use(s);\n}\n",
            "void show(const std::vector<std::string_view>& names) {\n    for (std::string_view s : names) use(s);\n    for (auto s : names) use(s);\n}\n",
            "void add(const std::vector<int>& ids, std::vector<std::string> names) {\n    for (auto id : ids) use(id);\n    for (std::string s : names) {\n        s += \"!\";\n        out.push_back(std::move(s));\n    }\n}\n",
        ],
    },
    {
        "id": "cpp-regex-in-loop",
        "rule": "P13",
        "level": "check",
        "langs": BOTH,
        "sample_name": "sample.cpp",
        "check": regex_in_loop,
        "message": "A std::regex is compiled again on every pass of the loop",
        "fix": "static const std::regex re(\"...\"); before the loop; RE2 when the pattern or the text comes from users",
        "ref": REF,
        "bad": [
            'void scan(const std::vector<std::string>& lines) {\n    for (const auto& ln : lines) {\n        std::regex re("[0-9]+");\n        std::regex_search(ln, re);\n    }\n}\n',
            'void scan(std::istream& in) {\n    std::string ln;\n    while (std::getline(in, ln)) {\n        if (std::regex_match(ln, std::regex("ok.*"))) count++;\n    }\n}\n',
            'void scan(const std::vector<std::string>& lines) {\n    for (const auto& ln : lines) {\n        const std::regex re = std::regex("[0-9]+");\n        use(ln, re);\n    }\n}\n',
        ],
        "good": [
            'void scan(const std::vector<std::string>& lines) {\n    static const std::regex re("[0-9]+");\n    for (const auto& ln : lines) {\n        std::regex_search(ln, re);\n    }\n}\n',
            'void scan(const std::vector<std::string>& lines) {\n    for (const auto& ln : lines) {\n        static const std::regex re("[0-9]+");\n        std::regex_search(ln, re);\n    }\n}\n',
            'bool any(const std::string& s, const std::vector<std::regex>& patterns) {\n    for (const std::regex& re : patterns) {\n        if (std::regex_search(s, re, std::regex_constants::match_any)) return true;\n    }\n    return false;\n}\n',
        ],
    },
    # --------------------------------------------------------------- P11 ---
    {
        "id": "c-curl-no-timeout",
        "rule": "P11",
        "level": "check",
        "langs": BOTH,
        "check": curl_no_timeout,
        "message": "curl_easy_perform in a file that sets no timeout: by default a transfer may take forever",
        "fix": "curl_easy_setopt(h, CURLOPT_CONNECTTIMEOUT_MS, 3000L); curl_easy_setopt(h, CURLOPT_TIMEOUT_MS, 10000L);",
        "ref": REF,
        "bad": [
            "int get(CURL *h, const char *url) {\n    curl_easy_setopt(h, CURLOPT_URL, url);\n    return curl_easy_perform(h);\n}\n",
            "int get(CURL *h) {\n    curl_easy_setopt(h, CURLOPT_CONNECTTIMEOUT, 3L);\n    CURLcode rc = curl_easy_perform( h );\n    return rc;\n}\n",
        ],
        "good": [
            "int get(CURL *h, const char *url) {\n    curl_easy_setopt(h, CURLOPT_URL, url);\n    curl_easy_setopt(h, CURLOPT_TIMEOUT_MS, 10000L);\n    return curl_easy_perform(h);\n}\n",
            "int get(CURL *h) {\n    curl_easy_setopt(h, CURLOPT_LOW_SPEED_LIMIT, 100L);\n    curl_easy_setopt(h, CURLOPT_LOW_SPEED_TIME, 30L);\n    return curl_easy_perform(h);\n}\n",
        ],
    },
    # ------------------------------------------------------- P14 (build) ---
    {
        "id": "c-build-o0-release",
        "rule": "P14",
        "level": "check",
        "langs": ["makefile", "any"],
        "paths": BUILD_PATHS,
        "sample_name": "CMakeLists.txt",
        "check": build_o0_release,
        "message": "A release configuration compiles with -O0: slow code, and _FORTIFY_SOURCE does nothing",
        "fix": "-O2 (or -O3 when a benchmark shows a gain) with -DNDEBUG in release builds; keep -O0 for debug",
        "ref": REF,
        "bad": [
            "set(CMAKE_CXX_FLAGS_RELEASE \"-O0 -DNDEBUG\")\n",
            "if(CMAKE_BUILD_TYPE STREQUAL \"Release\")\n    add_compile_options(-O0)\nendif()\n",
            "target_compile_options(app PRIVATE $<$<CONFIG:Release>:-O0>)\n",
        ],
        "good": [
            "set(CMAKE_CXX_FLAGS_RELEASE \"-O2 -DNDEBUG -Wall -Wextra\")\n",
            "set(CMAKE_CXX_FLAGS_DEBUG \"-O0 -g\")\n",
            "# set(CMAKE_CXX_FLAGS_RELEASE \"-O0\")\n",
            "if(CMAKE_BUILD_TYPE STREQUAL \"Release\")\n    add_compile_options(-O2)\nelse()\n    add_compile_options(-O0)\nendif()\n",
            "release: all\n\t$(CC) -O2 main.c\ncheck: main.c\n\t$(CC) -O0 -g main.c\n",
        ],
    },
    {
        "id": "c-build-no-warnings",
        "rule": "P14",
        "level": "check",
        "langs": ["makefile", "any"],
        "paths": BUILD_PATHS,
        "sample_name": "Makefile",
        "check": build_no_warnings,
        "message": "Optimized build flags, and no compiler warning is switched on anywhere in this file",
        "fix": "add -Wall -Wextra -Wformat=2 -Wconversion -Werror=format-security (MSVC: /W4 /sdl)",
        "ref": REF,
        "bad": [
            "CFLAGS = -O2 -DNDEBUG\nall:\n\t$(CC) $(CFLAGS) main.c -o app\n",
            "CXXFLAGS := -O3 -std=c++23\n",
            "add_executable(app main.cpp)\ntarget_compile_options(app PRIVATE -O3 -march=x86-64-v3)\n",
        ],
        "good": [
            "CFLAGS = -O2 -Wall -Wextra -Werror=format-security\n",
            "WARNINGS = -Wall -Wextra\nCFLAGS = -O2 $(WARNINGS)\n",
            "include ../common.mk\nCFLAGS += -O2\n",
        ],
    },
]
