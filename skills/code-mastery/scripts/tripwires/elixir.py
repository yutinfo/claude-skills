#!/usr/bin/env python3
"""Elixir and HEEx tripwires for self_check.py (language keys: elixir, heex).

Contract: README.md.
Test alone with:  python3 ../self_check.py --self-test --pack elixir
Exit codes (through the engine): 0 = clean, 1 = FIX findings, 2 = usage / I/O error.
"""
from __future__ import annotations

import re

REF = "references/lang/elixir.md"

# --- shared helpers --------------------------------------------------------
#
# Elixir code is written with pipes, so most rules need the piped value as the
# first argument. _sites() finds a call in each of its spellings:
#   f(a, b)     a |> f(b)     a |> f     f a, b     &f/1

_DEF = re.compile(r"^(\s*)(defp?|defmacrop?)\s+([a-z_]\w*[?!]?)")
_LAST = [None, None]


_SIGIL_OPEN = re.compile(r"(?:~[a-z]{1,8}(?=[^\w\s])|(?<![\w?'])(?='[^'\n]))(\"\"\"|'''|[\"'/|(\[{<])")
_CLOSER = {"(": ")", "{": "}", "[": "]", "<": ">"}


def _with_interpolation(t, code):
    """The nostr view blanks a sigil completely: show the #{...} of ~s, ~c and ~r again."""
    out, pos = [], 0
    for m in _SIGIL_OPEN.finditer(t):
        if m.start() < pos:
            continue
        end = t.find(_CLOSER.get(m.group(1), m.group(1)), m.end())
        if end < 0 or "#{" not in code[m.end():end]:
            continue
        for k in re.finditer(r"#\{[^{}\n]{0,200}\}", code[m.end():end]):
            out.append(t[pos:m.end() + k.start()])
            out.append(k.group(0))
            pos = m.end() + k.end()
    out.append(t[pos:])
    return "".join(out)


class _Source(object):
    """The nostr view of one file, with its functions."""

    def __init__(self, ctx):
        self.ctx = ctx
        # ?( and ?" are characters, not brackets
        self.text = _with_interpolation(re.sub(r"(?<![\w?!])\?[()\[\]{}]", "?_", ctx.nostr), ctx.code)
        self.code = ctx.code
        self.names = {}
        self.lines = self.text.split("\n")
        self.starts = [0]
        for ln in self.lines:
            self.starts.append(self.starts[-1] + len(ln) + 1)
        self._defs = None

    def line(self, offset):
        return self.ctx.line_of(offset)

    def defs(self):
        """List of (start offset, end offset, kind, name, header text)."""
        if self._defs is None:
            out = []
            lines = self.lines
            n = len(lines)
            for i, ln in enumerate(lines):
                m = _DEF.match(ln)
                if not m:
                    continue
                indent = len(m.group(1))
                j = i + 1
                while j < n:
                    s = lines[j].strip()
                    if s and len(lines[j]) - len(lines[j].lstrip()) <= indent:
                        break
                    j += 1
                last = j if j < n and lines[j].strip().startswith("end") else j - 1
                body = self.text[self.starts[i]:self.starts[min(n, last + 1)]]
                h = re.search(r"\bdo\b", body)
                out.append((self.starts[i], self.starts[i] + len(body), m.group(2), m.group(3),
                            body[:h.start()] if h else body))
            self._defs = out
        return self._defs

    def def_at(self, offset):
        """The function around an offset; the whole file when there is none."""
        best = None
        for d in self.defs():
            if d[0] > offset:
                break
            if offset < d[1]:
                best = d
        if best is None:                    # a script or a config file: look around the line only
            a = self.text.rfind("\n", 0, max(0, offset - 1500)) + 1
            return (a, min(len(self.text), offset + 1000), "", "", "")
        return best


def _source(ctx):
    if _LAST[0] is not ctx:
        _LAST[0], _LAST[1] = ctx, _Source(ctx)
    return _LAST[1]


def _split(args_text):
    """Split an argument text on its top-level commas."""
    out, depth, start = [], 0, 0
    for i, ch in enumerate(args_text):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            out.append(args_text[start:i].strip())
            start = i + 1
    tail = args_text[start:].strip()
    if tail or out:
        out.append(tail)
    return out


def _close(t, opening):
    """Offset of the bracket that closes the one at `opening`, or -1."""
    depth = 0
    for i in range(opening, min(len(t), opening + 8000)):
        ch = t[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                return i
    return -1


def _string_end(t, i):
    """Offset of the last character of the string that opens at i, or -1."""
    q = t[i:i + 3] if t[i:i + 3] in ('"""', "'''") else t[i]
    j, depth = i + len(q), 0
    high = min(len(t), i + 4000)
    while j < high:
        if t[j:j + 2] == "#{":
            depth += 1
            j += 1
        elif depth and t[j] in "{}":
            depth += 1 if t[j] == "{" else -1
        elif not depth and t.startswith(q, j):
            return j + len(q) - 1
        j += 1
    return -1


def _chain_start(t, pipe):
    """Offset where the expression that ends at a |> begins."""
    depth = 0
    i = pipe - 1
    low = max(0, pipe - 4000)
    while i >= low:
        ch = t[i]
        if ch in "\"'" and t[i - 2:i + 1] == ch * 3:
            i = max(low, t.rfind(ch * 3, low, i - 2))
        elif ch in ")]}":
            depth += 1
        elif ch in "([{":
            if depth == 0:
                return i + 1
            depth -= 1
        elif depth == 0:
            if ch in ",;":
                return i + 1
            if ch == "=" and t[i - 1:i] not in ("=", "!", "<", ">", "~", "|") and t[i + 1:i + 2] not in ("=", "~", ">"):
                return i + 1
            if t[i:i + 2] in ("->", "<-"):
                return i + 2
            if ch == "\n":
                rest = t[i + 1:pipe + 2].lstrip()
                if not rest.startswith("|>") and not t[max(0, i - 60):i].rstrip().endswith(("|>", "<>")):
                    return i + 1
        i -= 1
    return low


def _stmt_end(t, start):
    """Offset where the expression that starts here ends (pipes and operators on the next line continue it)."""
    depth = 0
    i = start
    high = min(len(t), start + 3000)
    while i < high:
        ch = t[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                return i
            depth -= 1
        elif ch in "\"'":
            j = _string_end(t, i)
            if j > 0:
                i = j
        elif ch == "\n" and depth == 0 and t[start:i].strip():
            if not re.match(r"\s*(?:\|>|<>|\+\+|\|\|)", t[i:i + 200]) and not t[max(start, i - 60):i].rstrip().endswith(("|>", "<>", "=", ",", "||", "->")):
                return i
        i += 1
    return high


class _Site(object):
    __slots__ = ("start", "line", "name", "args", "code_args", "piped", "capture")


def _sites(ctx, names):
    """Every call of a function matched by `names`; args[0] is the piped value when there is one."""
    src = _source(ctx)
    t, code = src.text, src.code
    out = []
    for m in re.finditer(r"(?<![\w.@:?!])(?:" + names + r")(?![\w?!:])", t):
        s = _Site()
        s.start, s.name, s.line = m.start(), m.group(0), src.line(m.start())
        before = t[max(0, m.start() - 200):m.start()].rstrip()
        s.capture = False
        s.piped = ""
        if re.search(r"\b(?:defp?|defmacrop?|defdelegate|import|alias)\s*$", before):
            continue
        end = m.end()
        a = b = end
        if t[end:end + 1] == "(":
            c = _close(t, end)
            a, b = end + 1, c if c >= 0 else t.find("\n", end) if t.find("\n", end) > 0 else min(len(t), end + 200)
        elif before.endswith("&") and re.match(r"/\d", t[end:end + 2]):
            s.capture = True
        elif not before.endswith("|>"):
            if not re.match(r"[ \t]+[\w\"'@%~:\[{(]", t[end:end + 40]) or re.match(r"[ \t]+(?:do|end|and|or|in|when|not)\b", t[end:end + 12]):
                continue
            a, b = end, _stmt_end(t, end)
        s.args = _split(t[a:b])
        s.code_args = _split_like(t[a:b], code[a:b])
        if before.endswith("|>"):
            pipe = m.start() - (len(t[max(0, m.start() - 200):m.start()]) - len(before)) - 2
            p = _chain_start(t, pipe)
            s.piped = re.sub(r"^\s*(?:do|else)\s", "", t[p:pipe]).strip()
            s.args.insert(0, s.piped)
            s.code_args.insert(0, code[p:pipe].strip())
        out.append(s)
    return out


def _split_like(nostr_args, code_args):
    """Split the code view at the commas that the nostr view shows."""
    out, depth, start = [], 0, 0
    for i, ch in enumerate(nostr_args):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            out.append(code_args[start:i].strip())
            start = i + 1
    tail = code_args[start:].strip()
    if tail or out:
        out.append(tail)
    return out


_STR_BLANK = re.compile(r"\"\"\"[^\"#]*\"\"\"|'''[^'#]*'''|\"[^\"#]*\"|'[^'#]*'")
_SIGIL_BLANK = re.compile(r"~[a-zA-Z]{1,8}(?:\"\"\"\s*\"\"\"|\"\s*\"|'\s*'|\(\s*\)|\[\s*\]|\{\s*\}|<\s*>|\|\s*\||/\s*/)[a-z]*")
_CONST_CALL = re.compile(
    r"\b(?:Path\.(?:join|expand|absname)|Application\.(?:app_dir|get_env|fetch_env!|compile_env!?)|String\.to_charlist|to_charlist"
    r"|to_string|List\.to_string|File\.cwd!?|String\.trim)\b|:code\.priv_dir\b|\b__(?:DIR|MODULE|ENV)__\b(?:\.\w+)?")


def _is_constant(expr):
    """True when an expression (nostr view) has no variable and no call: literals, module attributes, app paths."""
    e = re.sub(r"#\{\s*@?[A-Z_a-z]\w*\s*\}", lambda m: "" if re.match(r"#\{\s*(?:@|__)", m.group(0)) else m.group(0), expr)
    if "#{" in e:
        return False
    e = _SIGIL_BLANK.sub(" ", e)
    e = _STR_BLANK.sub(" ", e)
    e = _CONST_CALL.sub(" ", e)
    e = re.sub(r"@[a-z_]\w*|:[a-zA-Z_]\w*[?!]?|\b\w+:(?=\s)|\b[A-Z]\w*(?:\.[A-Z]\w*)*\b(?!\.)|\b(?:true|false|nil)\b", " ", e)
    return re.search(r"[A-Za-z_]", e) is None


_ASSIGN = re.compile(r"(?<![\w.@:%])([a-z_]\w*)\s{0,4}=(?![=~>])\s{0,40}")


def _origin(src, name, offset):
    """(expression, offset) of the last assignment to `name` before `offset` in the same function."""
    d = src.def_at(offset)
    table = src.names.get(d[0])
    if table is None:                       # one scan per function: name -> offsets of its values
        table = src.names[d[0]] = {}
        for m in _ASSIGN.finditer(src.text, d[0], d[1]):
            table.setdefault(m.group(1), []).append(m.end())
    p = -1
    for x in table.get(name, ()):
        if x <= offset:
            p = x
    if p < 0:
        return None
    key = ("end", p)
    if key not in src.names:
        src.names[key] = _stmt_end(src.text, p)
    return src.text[p:min(offset, src.names[key])], p


_PARAMS = re.compile(r"(?<![\w.:@])(?:conn\.)?(?:params|\w+_params)\b(?!:)|\bget_req_header\b|\bread_body\b")


def _request_vars(src, offset):
    """Names bound from string-keyed maps (request params) in this function."""
    a, b, _k, _n, head = src.def_at(offset)
    key = ("request", a, b)
    if key in src.names:
        return src.names[key]
    out = set(re.findall(r"\"[^\"#]*\"\s*=>\s*([a-z_]\w*)", head))
    for m in re.finditer(r"%\{([^{}]{1,300})\}\s*(?:=|<-)\s*(?:conn\.)?\w*params\b", src.text[a:b]):
        out |= set(re.findall(r"\"[^\"#]*\"\s*=>\s*([a-z_]\w*)", m.group(1)))
    src.names[key] = out
    return out


def _from_request(src, expr, offset, hops=1):
    """True when the expression uses request parameters, directly or through one assignment."""
    if _PARAMS.search(expr):
        return True
    names = set(re.findall(r"(?<![\w.:@])([a-z_]\w*)\b(?![\w(:!?])", expr))
    if names & _request_vars(src, offset):
        return True
    if hops:
        for n in sorted(names):
            o = _origin(src, n, offset)
            if o and _from_request(src, o[0], o[1], hops - 1):
                return True
    return False


def _dynamic_parts(expr):
    """The interpolated expressions of a nostr expression."""
    return [m.group(1).strip() for m in re.finditer(r"#\{((?:[^{}]|\{[^{}]*\}){0,200})\}", expr)]


_DEV_FILE = r"^(?!(?:.*/)?config/(?:dev|test)\.exs$)"
_DEV_BRANCH = re.compile(r"(?:config_env\(\)|Mix\.env(?:\(\))?)\s*(?:==|in|!=)|(?:^|\s):(?:dev|test)\s*->|\bdev_routes\b")


def _config_flag(rx):
    """check(ctx): a line pattern that does not count inside a dev/test branch or a dev/test condition."""
    pat = re.compile(rx)

    def _check(ctx):
        for i, ln in enumerate(ctx.nostr_lines):
            if pat.search(ln) is None:
                continue
            if any(_DEV_BRANCH.search(x) for x in ctx.nostr_lines[max(0, i - 8):i + 1]):
                continue
            yield i + 1, None

    return _check


# --- S1: SQL, code, commands -------------------------------------------------

_SAFE_SQL_PART = re.compile(
    r"^(?:@\w+|__MODULE__|\d+|\w*(?:placeholders?|quoted)\w*|(?:\w+\.)?(?:quote_\w+|\w*placeholders?|escape_identifier)\(.*\)"
    r"|(?:length|map_size|Enum\.count|String\.to_integer|Integer\.\w+)\(.*\)|Enum\.map_join\(.*)$", re.S)


def _sql_dynamic(expr):
    """True when SQL text (nostr view) takes in run-time text."""
    parts = _dynamic_parts(expr)
    if parts:
        return any(not _SAFE_SQL_PART.match(p) for p in parts)
    return "<>" in expr and not _is_constant(expr) and re.search(r"\"", expr) is not None


def sql_interpolation(ctx):
    """S1: raw SQL text built with #{} or <> and executed, also through a variable or a pipe."""
    src = _source(ctx)
    for s in _sites(ctx, r"(?:[A-Z]\w*\.)*(?:Repo|SQL|Postgrex|MyXQL|Exqlite|Tds)\.(?:query(?:_many)?!?|stream|prepare_execute!?)"):
        is_repo = re.search(r"Repo\.query", s.name) is not None
        if s.name.endswith("Repo.stream") or s.capture:
            continue
        idx = 0 if is_repo else 1
        if s.name.split(".")[-2] == "Postgrex" and "prepare" in s.name:
            idx = 2
        if len(s.args) <= idx:
            continue
        expr = s.args[idx]
        if re.match(r"^[a-z_]\w*$", expr):
            o = _origin(src, expr, s.start)
            if o and _sql_dynamic(o[0]):
                yield src.line(o[1]), None
        elif _sql_dynamic(expr):
            yield s.line, None


def code_eval_dynamic(ctx):
    """S1: Code.eval_* or EEx.eval_* on text that is not constant."""
    src = _source(ctx)
    for s in _sites(ctx, r"Code\.eval_(?:string|quoted|file)|EEx\.eval_(?:string|file)"):
        if s.capture or not s.args:
            continue
        expr = s.args[0]
        if re.match(r"^[a-z_]\w*$", expr):
            o = _origin(src, expr, s.start)
            expr = o[0] if o else expr
        if s.name == "Code.eval_quoted" and re.match(r"^\s*quote\b", expr):
            continue
        if not _is_constant(expr):
            yield s.line, None


def _command_dynamic(src, expr, offset):
    if re.match(r"^[a-z_]\w*$", expr):
        o = _origin(src, expr, offset)
        return not (o and _is_constant(o[0]))
    return not _is_constant(expr)


def shell_command(ctx):
    """S1: a shell command line that contains run-time text."""
    src = _source(ctx)
    for s in _sites(ctx, r"System\.shell"):
        if s.args and _command_dynamic(src, s.args[0], s.start):
            yield s.line, None
    for m in re.finditer(r":os\.cmd\s*\(", src.text):
        c = _close(src.text, m.end() - 1)
        args = _split(src.text[m.end():c if c > 0 else m.end() + 500])
        before = src.text[:m.start()].rstrip()
        if before.endswith("|>"):
            args = [src.text[_chain_start(src.text, len(before) - 2):len(before) - 2].strip()]
        if args and _command_dynamic(src, args[0], m.start()):
            yield src.line(m.start()), None
    for s in _sites(ctx, r"(?:System|MuonTrap|Porcelain|Rambo)\.(?:cmd|run)"):
        if len(s.args) < 2 or not re.match(r"^\"(?:/usr)?(?:/bin/)?(?:env |ba|z|da|a|k)?sh\"$|^\"cmd(?:\.exe)?\"$", s.code_args[0]):
            continue
        items = _split(re.sub(r"^\[|\]$", "", s.args[1]))
        codes = _split_like(re.sub(r"^\[|\]$", "", s.args[1]), re.sub(r"^\[|\]$", "", s.code_args[1]))
        for k, item in enumerate(codes[:-1]):
            if re.match(r"^\"(?:-\w*c|/c)\"$", item) and _command_dynamic(src, items[k + 1], s.start):
                yield s.line, None
                break
    for s in _sites(ctx, r"Port\.open"):
        m = re.match(r"^\{\s*:spawn\s*,\s*(.+?)\s*\}$", s.args[0], re.S) if s.args else None
        if m and _command_dynamic(src, m.group(1), s.start):
            yield s.line, None


def dynamic_apply(ctx):
    """S1: apply/3 with a module or a function name out of the request."""
    src = _source(ctx)
    for s in _sites(ctx, r"(?:Kernel\.)?apply"):
        if len(s.args) >= 2 and _from_request(src, " ".join(s.args[:len(s.args) - 1][:2]), s.start):
            yield s.line, None


# --- S13: atoms, patterns ------------------------------------------------------------

_BUILD_FILE = re.compile(r"(?:^|/)(?:config|priv|rel)/|(?:^|/)lib/mix/|(?:^|/)mix\.exs$")
_ENV_READ = re.compile(r"\bSystem\.(?:get_env|fetch_env!?)|\bApplication\.")


def atom_exhaustion(ctx):
    """S13: atoms made from run-time text."""
    if _BUILD_FILE.search(ctx.rel):
        return
    src = _source(ctx)
    t = src.text
    found = []
    for s in _sites(ctx, r"(?:String|List)\.to_atom"):
        d = src.def_at(s.start)
        if d[2].startswith("defmacro") or not s.capture and not s.args:
            continue
        if re.search(r"\bquote\s+(?:do|[^\n]{0,60}\bdo)\b", t[d[0]:s.start]):
            continue
        if s.capture:
            if re.search(r"(?:~w|@\w+)[^\n]{0,80}$", t[max(0, s.start - 100):s.start]):
                continue
            found.append(s.start)
            continue
        expr = s.args[0]
        if _is_constant(expr) or _ENV_READ.search(expr):
            continue
        if not d[2] and re.search(r"^\s*(?:@\w|unquote)|\bfor\b[^\n]{0,80}<-\s*(?:@|~w|\[)", src.lines[s.line - 1]):
            continue                        # module body: runs once, at compile time
        found.append(s.start)
    for m in re.finditer(r":erlang\.(?:binary|list)_to_atom\s*\(", t):
        c = _close(t, m.end() - 1)
        args = _split(t[m.end():c]) if c > 0 else []
        if args and not _is_constant(args[0]):
            found.append(m.start())
    for m in re.finditer(r"(?<![\w.])keys:\s*:atoms(?![\w!])", t):
        if not re.search(r"\bFile\.read", t[max(0, m.start() - 160):m.start()]):
            found.append(m.start())
    for s in _sites(ctx, r"Module\.concat"):
        if s.args and _from_request(src, " ".join(s.args), s.start):
            found.append(s.start)
    for o in sorted(found):
        yield src.line(o), None


_PER_USER = re.compile(r"(?:^|[._])(?:user|account|org|tenant|room|game|session|customer|device|chat|order|player|conn|socket)?_?(?:id|uuid|slug|email|username|token)$")


def atom_interpolation(ctx):
    """S13: :"room_#{id}" makes one atom per user, room or request."""
    if _BUILD_FILE.search(ctx.rel):
        return
    src = _source(ctx)
    for m in re.finditer(r"(?<![\w:]):\"[^\"#\n]*#\{([^{}\n]{1,120})\}", src.text):
        d = src.def_at(m.start())
        if not d[2] or d[2].startswith("defmacro"):
            continue
        inner = m.group(1).strip()
        if _PER_USER.search(inner) or _from_request(src, inner, m.start()):
            yield src.line(m.start()), None


def regex_from_request(ctx):
    """S13: a pattern compiled from request text."""
    src = _source(ctx)
    for s in _sites(ctx, r"Regex\.compile!?"):
        if s.args and "Regex.escape" not in s.args[0] and _from_request(src, s.args[0], s.start):
            yield s.line, None
    for m in re.finditer(r"~r(?:\"|/|\(|\{|\||<|\[)[^\n]{0,80}?#\{([^{}\n]{1,120})\}", src.text):
        if "Regex.escape" not in m.group(1) and _from_request(src, m.group(1), m.start()):
            yield src.line(m.start()), None


# --- S3 / S15: output, redirects -------------------------------------------------------

_CLEAN = re.compile(r"\b(?:HtmlSanitizeEx|\w*[sS]anitiz\w*|html_escape\w*|escape_javascript|javascript_escape|safe_to_string|html_safe"
                    r"|inline_svg|File\.read!?|scrub\w*|Phoenix\.HTML\.Safe)\b")
_TEMPLATE = re.compile(r"~[HLE](\"\"\"|\"|\(|\{|\||/|\[|<|')")


def _template_text(ctx):
    """The nostr view with the bodies of ~H sigils put back; the code view for a template file."""
    if ctx.lang == "heex":
        return ctx.code
    t = ctx.nostr
    code = ctx.code
    out, pos = [], 0
    for m in _TEMPLATE.finditer(code):
        if m.start() < pos or t[m.start():m.start() + 2] != code[m.start():m.start() + 2]:
            continue
        end = code.find(_CLOSER.get(m.group(1), m.group(1)), m.end())
        if end < 0:
            continue
        out.append(t[pos:m.end()])
        out.append(code[m.end():end])
        pos = end
    out.append(t[pos:])
    return "".join(out)


def raw_html_sink(ctx):
    """S3: raw/1 on a value that is neither constant nor sanitized."""
    t = _template_text(ctx)
    if not re.search(r"\braw\b", t):
        return
    src = _source(ctx)
    for m in re.finditer(r"(?<![\w.@:/\-])(?:Phoenix\.HTML\.)?raw(\(|(?=[ \t]+@)|(?=[ \t]*(?:$|%>|\})))", t, re.M):
        before = t[max(0, m.start() - 300):m.start()].rstrip()
        if re.search(r"\b(?:defp?|import|only:\s*\[)\s*$", before):
            continue
        if m.group(1):
            c = _close(t, m.end() - 1)
            arg = t[m.end():c if c > 0 else m.end() + 200].strip()
            if arg.startswith("%") and "=>" in arg:
                continue
        elif before.endswith("|>"):
            arg = ""
        elif re.match(r"[ \t]+@", t[m.end():m.end() + 10]):
            arg = re.split(r"%>|\}|\n", t[m.end():m.end() + 200])[0].strip()
        else:
            continue
        if ctx.lang == "heex" and not re.search(r"\{|<%", before):
            continue
        if before.endswith("|>"):
            p = _chain_start(t, max(0, m.start() - 300) + len(before) - 2)
            arg = t[p:m.start()] + " " + arg
        elif not arg:
            continue
        name = arg.strip()
        if ctx.lang != "heex" and re.match(r"^[a-z_]\w*$", name):
            o = _origin(src, name, m.start())
            if o and (_CLEAN.search(o[0]) or _is_constant(o[0])):
                continue
        if _CLEAN.search(arg) or not re.search(r"[A-Za-z_]", re.sub(r"\"[^\"#]*\"|'[^'#]*'", "", arg)):
            continue
        yield ctx.line_of(m.start()), None


_ESCAPED = re.compile(r"html_escape|safe_to_string|HtmlSanitizeEx|sanitiz|^\w*(?:id|count|total|size|status|port|version|nonce)$|^@|csrf|^length\(|^Integer\.|^System\.|^DateTime|~p", re.I)


def _html_with_data(expr, code_expr):
    """True when a string starts a tag and takes in text that nothing escaped."""
    if not re.search(r"<[a-zA-Z!][\w\-]*[\s>/]", code_expr):
        return False
    parts = _dynamic_parts(expr)
    if not parts and "<>" in expr:
        parts = [p.strip() for p in expr.split("<>") if not _is_constant(p)]
    return any(not _ESCAPED.search(p) for p in parts)


def html_interpolation(ctx):
    """S3: html(conn, "<p>#{x}</p>"), send_resp with HTML text, {:safe, "...#{x}"}."""
    src = _source(ctx)
    for s in _sites(ctx, r"(?:Phoenix\.Controller\.)?html|(?:Plug\.Conn\.)?send_resp"):
        idx = 1 if s.name.endswith("html") else 2
        if len(s.args) <= idx:
            continue
        expr, code_expr = s.args[idx], s.code_args[idx]
        if re.match(r"^[a-z_]\w*$", expr):
            o = _origin(src, expr, s.start)
            if o is None:
                continue
            if _html_with_data(o[0], src.code[o[1]:o[1] + len(o[0])]):
                yield src.line(o[1]), None
        elif _html_with_data(expr, code_expr):
            yield s.line, None
    for m in re.finditer(r"\{\s*:safe\s*,", src.text):
        c = _close(src.text, m.start())
        if c < 0 or re.match(r"\s*(?:=|->|<-)", src.text[c + 1:c + 6]):
            continue
        expr = src.text[m.end():c]
        if any(not _ESCAPED.search(p) for p in _dynamic_parts(expr)):
            yield src.line(m.start()), None


_URL_CHECK = re.compile(r"\bURI\.(?:parse|new)|\ballowed|\ballowlist|\bwhitelist|\b\w*valid\w*\(|\bsafe_\w*(?:url|redirect)|\btrusted", re.I)
_BACK_NAME = re.compile(r"^(?:return_to|return_url|redirect_to|redirect_url|redirect_uri|next|next_url|target|target_url|back|back_url|destination|continue|goto)$")


def open_redirect(ctx):
    """S15: redirect(conn, external: url) with a URL out of the request."""
    src = _source(ctx)
    for s in _sites(ctx, r"(?:Phoenix\.Controller\.|Phoenix\.LiveView\.)?redirect"):
        m = re.search(r"\bexternal:\s*(.+)$", s.args[-1] if s.args else "", re.S)
        if m is None:
            continue
        expr = m.group(1).strip().rstrip("]").strip()
        if _is_constant(expr) or _ENV_READ.search(expr):
            continue
        d = src.def_at(s.start)
        if _URL_CHECK.search(src.text[d[0]:s.start + 200]):
            continue
        known = _BACK_NAME.match(expr) and not _origin(src, expr, s.start)
        if known or _from_request(src, expr, s.start):
            yield s.line, None


# --- S4 / S5: parsing, files -------------------------------------------------------------

def binary_to_term_unsafe(ctx):
    """S4: :erlang.binary_to_term without the :safe option."""
    t = _source(ctx).text
    for m in re.finditer(r"(?<!\w):erlang\.binary_to_term\b(\s*\(|/1|)", t):
        if m.group(1).strip() == "(":
            c = _close(t, m.end() - 1)
            args = _split(t[m.end():c if c > 0 else m.end() + 200])
            piped = t[max(0, m.start() - 200):m.start()].rstrip().endswith("|>")
            opts = args[0:] if piped else args[1:]
            if opts and (":safe" in opts[0] or re.match(r"^@?[a-z_]\w*$", opts[0])):
                continue
        yield ctx.line_of(m.start()), None


def xml_entities(ctx):
    """S4: SweetXml with its default dtd: :all, xmerl told to allow entities."""
    if "SweetXml" in ctx.nostr:
        for s in _sites(ctx, r"(?:SweetXml\.)?(?:parse|stream_tags!?)"):
            if not s.name.startswith("SweetXml.") and not ctx.has(r"\bimport\s+SweetXml\b"):
                continue
            if s.args and not s.capture and not re.search(r"\bdtd:\s*(?::none|:internal_only|\[)", " ".join(s.args)) \
                    and not re.match(r"^[a-z_]*opt\w*$", s.args[-1]) and not _is_constant(s.args[0]):
                yield s.line, None
    for i, ln in enumerate(ctx.nostr_lines):
        if "allow_entities" in ln and re.search(r"\{:allow_entities,\s*true\}|\ballow_entities:\s*true\b", ln):
            yield i + 1, None


_FILE_CALL = (r"File\.(?:read!?|stream!|open!?|write!?|rm!?|rm_rf!?|cp!?|cp_r!?|rename!?|touch!?|mkdir_p!?|ls!?)|(?:Plug\.Conn\.)?send_file"
              r"|(?:Phoenix\.Controller\.)?send_download|Path\.(?:join|expand)")
_CLIENT_NAME = re.compile(r"\b\w+\.(?:client_name|filename)\b")


def _strip_name_only(text):
    """Remove uses of the client name that keep only its extension or only label a download."""
    text = re.sub(r"\bPath\.extname\s*\([^()]{0,80}\)", "", text)
    return re.sub(r"\bfilename:\s*[^,\])]{1,80}", "", text)


def upload_client_filename(ctx):
    """S5: the file name sent by the browser used in a path."""
    src = _source(ctx)
    for s in _sites(ctx, _FILE_CALL):
        if s.capture:
            continue
        expr = _strip_name_only(" , ".join(s.args))
        if re.search(r"\bPath\.(?:safe_relative|basename)\b", expr):
            continue
        if _CLIENT_NAME.search(expr):
            yield s.line, None
            continue
        a, b, _k, _n, head = src.def_at(s.start)
        bound = set(re.findall(r"\b(?:filename|client_name):\s*([a-z_]\w*)", head))
        for n in sorted(set(re.findall(r"(?<![\w.:@])([a-z_]\w*)\b(?![\w(:])", expr))):
            o = _origin(src, n, s.start)
            if n in bound or o and re.match(r"^\w+\.(?:client_name|filename)\s*$", o[0].strip()):
                yield s.line, None
                break


def params_file_path(ctx):
    """S5: a path with a request parameter and no containment check in the function."""
    src = _source(ctx)
    for s in _sites(ctx, _FILE_CALL.replace("|Path\\.(?:join|expand)", "")):
        if s.capture or not s.args:
            continue
        idx = 2 if s.name.endswith("send_file") else 1 if s.name.endswith("send_download") else 0
        if len(s.args) <= idx:
            continue
        expr = s.args[idx]
        d = src.def_at(s.start)
        if re.search(r"\bPath\.(?:safe_relative|basename)\b|\bstarts_with\?\s*\(", src.text[d[0]:d[1]]):
            continue
        if re.search(r"\b\w*params\b[^,)]{0,40}\.path\b|\b\w+\.path\b", expr):
            continue                        # %Plug.Upload{}.path is made by the server
        if _from_request(src, expr, s.start, 1):
            yield s.line, None


# --- S7 / S8 / S2: tokens, records, changesets ----------------------------------------

def _token_calls(ctx):
    for s in _sites(ctx, r"(?:Phoenix\.Token|Plug\.Crypto)\.(?:verify|decrypt)"):
        if not s.capture:
            yield s


def token_infinite(ctx):
    """S7: a signed token accepted for ever."""
    for s in _token_calls(ctx):
        if re.search(r"\bmax_age:\s*(?::infinity|nil)\b", " ".join(s.args)):
            yield s.line, None


def token_default_age(ctx):
    """S7: no max_age, so the default of one day applies."""
    for s in _token_calls(ctx):
        if len(s.args) <= 3 or not re.search(r"\bmax_age:", s.args[3]) and not re.match(r"^@?[a-z_]\w*(?:\(.*\))?$", s.args[3], re.S):
            yield s.line, None


_HANDLER = re.compile(r"^(?:show|edit|update|delete|handle_event|handle_params|handle_in|download)$")
_SCOPE_MARK = re.compile(
    r"\b(?:\w*scope\w*|current_\w+|user_id|owner_id|org\w*_id|tenant\w*|account_id|authoriz\w*|authoris\w*|permit\w*|can\?"
    r"|\w*[pP]olicy\w*|Bodyguard|Canada|Canary|owns?\?|owner\?|admin\w*)\b")
_WEB_FILE = r"\bPhoenix\.(?:Controller|LiveView|Channel)\b|\buse\s+[\w.]+\s*,\s*:(?:controller|live_view|live_component|channel)\b"


def unscoped_repo_get(ctx):
    """S8: Repo.get on a request id in a handler that never mentions the caller."""
    if not ctx.has(_WEB_FILE) or re.search(r"(?i)admin", ctx.rel) or ctx.has(r"defmodule\s+[\w.]*Admin"):
        return
    src = _source(ctx)
    for s in _sites(ctx, r"(?:[A-Z]\w*\.)*Repo\.(?:get!?|get_by!?)"):
        d = src.def_at(s.start)
        if not _HANDLER.match(d[3]) or _SCOPE_MARK.search(ctx.code[d[0]:d[1]]):
            continue
        if len(s.args) > 1 and _from_request(src, " ".join(s.args[1:]), s.start):
            yield s.line, None


_PRIVILEGED = r"(?:role|roles|admin|is_admin|superuser|is_superuser|user_id|owner_id|org_id|organization_id|tenant_id|account_id|confirmed_at|hashed_password|password_hash|balance)"
_TRUSTED_CHANGESET = re.compile(r"admin|system|internal|seed|import|role|owner|member|invite|sync")


def cast_all_fields(ctx):
    """S8: cast/4 that permits whatever arrives, or every schema field."""
    src = _source(ctx)
    for s in _sites(ctx, r"(?:Ecto\.Changeset\.|Changeset\.)?cast"):
        if len(s.args) < 3:
            continue
        allow = s.args[2]
        if re.match(r"^@[a-z_]\w*$", allow):
            m = re.search(r"^[ \t]*" + allow + r"[ \t]+([^\n]{1,200})", src.text, re.M)
            allow = m.group(1) if m else allow
        elif re.match(r"^[a-z_]\w*$", allow):
            o = _origin(src, allow, s.start)
            allow = o[0] if o else allow
        if re.search(r"\bMap\.keys\s*\(|\|>\s*Map\.keys\b|__schema__\s*\(\s*:fields\s*\)", allow) and "--" not in allow \
                and not re.search(r"\bMap\.drop|\bList\.delete|\bEnum\.reject|\bMap\.keys\s*\(\s*(?:@|types\b)", allow):
            yield s.line, None


def cast_privileged(ctx):
    """S8: a role or owner field that the client may set."""
    src = _source(ctx)
    code = src.code
    for s in _sites(ctx, r"(?:Ecto\.Changeset\.|Changeset\.)?cast"):
        if len(s.args) < 3:
            continue
        d = src.def_at(s.start)
        if _TRUSTED_CHANGESET.search(d[3]):
            continue
        allow = s.code_args[2]
        line = s.line
        m = re.match(r"^@([a-z_]\w*)$", allow)
        if m:
            a = re.search(r"^[ \t]*@" + m.group(1) + r"[ \t]+((?:\[[^\]]{0,600}\]|~w[^\n]{0,300}))", code, re.M)
            if a is None:
                continue
            allow = a.group(1)
            hit = re.search(r"(?<!\w)" + _PRIVILEGED + r"\b", allow)
            line = src.line(a.start(1) + hit.start()) if hit else line
        if re.search(r"(?::|~w[^\n]{0,300}?[\s({\[/|\"])" + _PRIVILEGED + r"(?![\w?!:])", allow):
            yield line, None


def integer_from_params(ctx):
    """S2: String.to_integer on a request parameter."""
    src = _source(ctx)
    for s in _sites(ctx, r"String\.to_(?:integer|float)"):
        if s.args and not s.capture and _from_request(src, s.args[0], s.start):
            yield s.line, None


# --- S9 / S10 / S11: secrets and crypto -------------------------------------------------

_PASS_NAME = re.compile(r"(?<![\w:])(?:\w+\.)?(?:plain_?|user_?|new_?|raw_?|clear_?)?(?:password|passwd|passphrase|pwd)(?![\w:(])")


def fast_password_hash(ctx):
    """S9: a password hashed with a fast digest."""
    if ctx.has(r"(?i)pwned|\bhibp"):
        return
    t = _source(ctx).text
    for m in re.finditer(r"(?<!\w):(?:crypto\.(?:hash|mac)|erlang\.md5)\s*\(", t):
        c = _close(t, m.end() - 1)
        args = t[m.end():c if c > 0 else m.end() + 300]
        before = t[max(0, m.start() - 300):m.start()].rstrip()
        if re.search(r"\|>\s*(?:then\s*\(\s*&?\s*)?$|&$", before):
            p = _chain_start(t, max(0, m.start() - 300) + before.rfind("|>")) if "|>" in before else m.start()
            args += " " + t[p:m.start()]
        if _PASS_NAME.search(args):
            yield ctx.line_of(m.start()), None


_RAND_CALL = re.compile(r":rand\.(?:uniform|bytes)\b|:random\.uniform\b|\bEnum\.(?:random|shuffle|take_random)\b")
_SECRET_NAME = re.compile(
    r"(?:^|_)(?:token|otp|totp|passcode|password|passwd|nonce|salt|secret|csrf|session_id|pin|(?:api|secret|access|private|signing|encryption|auth|license)_key"
    r"|(?:verification|verify|reset|auth|invite|invitation|login|recovery|confirmation|access|security|one_time)_code)(?:_\w+)?[?!]?$")
_NOT_SECRET = re.compile(r"(?:^|_)(?:count|size|len|length|index|type|ttl|limit|max|min|delay)$|^max_tokens$|^tokens$")
_OTP_RANGE = re.compile(r"\b1_?0{3,5}\.\.9_?9{3,5}\b|\b9_?0{3,5}\b|\b8_?9{3,5}\b|\b9{3}_?9{1,3}\b")


def weak_random_secret(ctx):
    """S10: a token, code or password made with a predictable generator."""
    src = _source(ctx)
    t = src.text
    seen = set()
    for m in _RAND_CALL.finditer(t):
        d = src.def_at(m.start())
        line = src.line(m.start())
        names = [d[3]] if d[3] else []
        # name = ... call ... : the assignment whose statement contains this call
        low = max(d[0], m.start() - 600)
        for a in re.finditer(r"(?<![\w.@])([a-z_]\w*)\s*=(?![=~>])\s*", t[low:m.start()]):
            if _stmt_end(t, low + a.end()) >= m.start():
                names.append(a.group(1))
        # token: ... call ... : keyword, map or struct field on this line
        head = src.lines[line - 1][:m.start() - src.starts[line - 1]]
        k = re.search(r"\b([a-z_]\w*):\s+[^,]{0,60}$", head)
        if k:
            names.append(k.group(1))
        k = re.search(r"\bput_(?:change|session|in)?\(?[^\n]{0,40}:([a-z_]\w*)\s*,[^,\n]{0,60}$", head)
        if k:
            names.append(k.group(1))
        for nm in names:
            otp = nm in ("code", "generate_code", "gen_code") and _OTP_RANGE.search(t[m.start():m.start() + 80])
            if (_SECRET_NAME.search(nm) and not _NOT_SECRET.search(nm) or otp) and line not in seen:
                seen.add(line)
                yield line, None
                break


_EQ = re.compile(r"(?<![\w.:@^])([A-Za-z_][\w.]*(?:\[[^\]\n]{1,40}\])?)\s*(?:===?|!==?)\s*(\^?[A-Za-z_@][\w.]*(?:\[[^\]\n]{1,40}\])?)(?![\w(])")
_EQ_SECRET = re.compile(
    r"(?:^|_)(?:token|signature|sig|hmac|api_key|webhook_secret|password_hash|hashed_password|secret|csrf|otp|access_key)$")
_EQ_PLAIN = frozenset(["nil", "true", "false"])


def _eq_leaf(name):
    m = re.search(r"\[\s*[\":]([\w\-]+)\"?\s*\]$", name)
    return (m.group(1) if m else name.split(".")[-1]).lower().replace("-", "_")


def secret_equality(ctx):
    """S10: a secret compared with == or !=."""
    for i, ln in enumerate(ctx.code_lines):
        if "==" not in ln and "!=" not in ln:
            continue
        shown = ctx.nostr_lines[i]
        if re.search(r"\b(?:where|from|join|on|dynamic|having|select|assert|refute)\b\s*:?|\^", shown):
            continue                        # an Ecto query: the database compares
        for m in _EQ.finditer(ln):
            if shown[m.start():m.start() + 1] != ln[m.start()]:
                continue
            left, right = m.group(1), m.group(2)
            if left in _EQ_PLAIN or right in _EQ_PLAIN or right.startswith("^"):
                continue
            a, b = _eq_leaf(left), _eq_leaf(right)
            if "confirm" in a + b:
                continue
            if _EQ_SECRET.search(a) or _EQ_SECRET.search(b):
                yield i + 1, None
                break


_LOG_SECRET = re.compile(
    r"(?<![\w:])(?:[\w.]+\.)?(?:password|passwd|secret|api_key|access_token|refresh_token|private_key|client_secret|secret_key|session_token|reset_token|token)(?![\w?!(:.])")


def log_secret(ctx):
    """S11: a secret given to Logger or IO.inspect."""
    for s in _sites(ctx, r"Logger\.(?:debug|info|notice|warning|warn|error|critical|alert|emergency|bare_log|log)|IO\.(?:inspect|puts)"):
        text = " , ".join(s.args)
        text = re.sub(r"\b(?:byte_size|String\.length|String\.slice|is_\w+|\w*(?:mask|redact|hash|filter|finger)\w*)\s*\([^()]{0,120}\)", "", text)
        if _LOG_SECRET.search(text):
            yield s.line, None


def debug_in_lib(ctx):
    """S19: IO.inspect, dbg or IEx.pry left behind."""
    if ctx.has(r"\buse\s+Mix\.Task\b|\bdef\s+main\s*\(\s*(?:args|argv|_\w*)\s*\)"):
        return
    for i, ln in enumerate(ctx.nostr_lines):
        if re.search(r"(?<![\w.:&@])(?:(?:IO\.inspect|dbg)\(|IO\.inspect[ \t]+[\w@%\"\[{])|\|>\s*(?:IO\.inspect|dbg)\b|&IO\.inspect/|\bIEx\.pry\b", ln) \
                and not re.match(r"^\s*(?:defp?|defmacrop?)\s+dbg\b", ln):
            yield i + 1, None


_ENV_SECRET = (r"System\.(?:get_env|fetch_env!)\s*\(\s*\"[^\"\n]{0,40}(?:SECRET|PASSWORD|PASSWD|TOKEN|API_KEY|PRIVATE_KEY|ACCESS_KEY|DATABASE_URL)[^\"\n]{0,40}\"")


def compile_time_secret(ctx):
    """S11: a secret read while the release is built."""
    in_config = re.search(r"(?:^|/)config/", ctx.rel) is not None
    rx = re.compile(_ENV_SECRET if in_config else r"^\s*@[a-z_]\w*\s+[^\n]{0,60}" + _ENV_SECRET)
    for i, ln in enumerate(ctx.code_lines):
        if "System." in ln and rx.search(ln):
            yield i + 1, None


# --- S15 / S7: browser ---------------------------------------------------------------------

def cors_credentials(ctx):
    """S15: every origin together with credentials."""
    src = _source(ctx)
    for m in re.finditer(r"^[ \t]*(?:plug|use)[ \t(]+(CORSPlug|Corsica(?:\.Router)?)\b", src.text, re.M):
        code = src.code[m.end():_stmt_end(src.text, m.end())]
        creds = re.search(r"\b(?:allow_)?credentials:\s*(\w+)", code)
        star = re.search(r"\borigins?:\s*(?:\[\s*)?(\"\*\"|~r[/\"({|]\^?(?:https\?:(?:\\?/){2})?\.[*+]\$?[/\")}|])", code)
        cors_plug = m.group(1) == "CORSPlug"
        on = creds.group(1) == "true" if creds else cors_plug and star is not None and star.group(1) != "\"*\""
        if star is None or not on:
            continue
        if cors_plug and star.group(1) == "\"*\"":
            yield ctx.line_of(m.start(1)), "CORS origin \"*\" with credentials: browsers refuse the pair, so logged-in calls fail"
        else:
            yield ctx.line_of(m.start(1)), None


def insecure_cookie(ctx):
    """S7: a session or auth cookie that scripts or plain HTTP can read."""
    src = _source(ctx)
    t = src.text
    for m in re.finditer(r"\b(http_only|secure):\s*false\b", t):
        line = src.line(m.start())
        if any(_DEV_BRANCH.search(x) for x in ctx.nostr_lines[max(0, line - 4):line + 1]):
            continue
        near = ctx.code[max(0, m.start() - 400):m.start() + 200]
        if not re.search(r"@session_options|Plug\.Session|store:\s*:cookie|put_resp_cookie|\bcookie_options\b|@remember_me_options|same_site:", near):
            continue
        if re.search(r"(?i)csrf|xsrf|theme|locale|consent|\blang\b", near):
            continue
        yield line, None


def router_browser_pipeline(ctx):
    """S15: a browser pipeline without its CSRF or header plug."""
    for i, ln in enumerate(ctx.code_lines):
        m = re.match(r"^(\s*)pipeline[\s(]+:(\w+)\)?\s+do\b", ln)
        if m is None:
            continue
        blk = ctx.block_after(i + 1)
        if blk is None:
            continue
        body = "\n".join(ctx.code_lines[blk[0] - 1:blk[1]])
        if m.group(2) != "browser" and not (re.search(r"\bplug[\s(]+:fetch_session\b", body) and re.search(r"\"html\"", body)):
            continue
        missing = [p for p in ("protect_from_forgery", "put_secure_browser_headers") if not re.search(r"\b" + p + r"\b", body)]
        if missing and not re.search(r"\bplug[\s(]+:(?:browser|(?!put_secure_browser_headers)\w*secur\w*|\w*csrf\w*)\b", body):
            yield i + 1, "Pipeline :%s has no plug %s" % (m.group(2)[:30], " and no ".join(":" + p for p in missing))


# --- S12 / S16 -------------------------------------------------------------------------------

def derive_encoder(ctx):
    """S12: a JSON encoder derived for an Ecto schema without an allowlist."""
    if not ctx.has(r"^\s*(?:schema|embedded_schema)\b(?=[^\n]*\bdo\b)", "nostr"):
        return
    for i, ln in enumerate(ctx.nostr_lines):
        m = re.search(r"@derive\s+(?:\[\s*)?(\{?)\s*(?:Jason\.Encoder|JSON\.Encoder|Poison\.Encoder)\b(.*)$", ln)
        if m is None:
            continue
        rest = m.group(2) + " " + " ".join(ctx.nostr_lines[i + 1:i + 3])
        if not m.group(1) or not re.match(r"\s*,\s*(?:\[\s*)?only:", rest):
            yield i + 1, None


def rescue_reports_success(ctx):
    """S16: rescue _ -> :ok, the failure is reported as a success."""
    lines = ctx.nostr_lines
    for i, ln in enumerate(lines):
        if not re.match(r"^\s*(?:rescue|catch)\b", ln):
            continue
        same = re.sub(r"^\s*(?:rescue|catch)\b", "", ln)
        for k, x in enumerate([same] + lines[i + 1:i + 4]):
            m = re.match(r"^\s*(?:_\w*|:\w+\s*,\s*_\w*|_\w*\s*,\s*_\w*)\s*->\s*(.*)$", x)
            if m is None:
                if k and x.strip():
                    break
                continue
            result = m.group(1).strip() or (lines[i + k + 1].strip() if i + k + 1 < len(lines) else "")
            if re.match(r"^(?::ok|true|\{:ok\b.*\}|\{:noreply\b.*\})$", result):
                yield i + k + 1, None
            break


# --- P ---------------------------------------------------------------------------------------

_REPO_CALL = re.compile(
    r"\bRepo\.(?:get!?|get_by!?|one!?|all|aggregate!?|preload|exists\?|insert!?|update!?|delete!?|insert_or_update!?)(?=\s*\(|/\d)")
_BATCHED = re.compile(r"\b(?:chunk\w*|batch\w*|Stream\.interval|Stream\.cycle)\b")
_ONE_OFF = re.compile(r"(?:^|/)priv/|(?:^|/)lib/mix/|seeds?\w*\.exs$|(?:^|/)config/")
_FOR = re.compile(r"(?:^|[=(>,]|\bdo:?)\s*for\s+(?=[^\n]{0,200}<-)", re.M)


def _loop_bodies(ctx):
    """Yield (collection text, start, end) for each Enum callback and each for body."""
    src = _source(ctx)
    t = src.text
    for s in _sites(ctx, r"(?:Enum|Stream)\.(?:map|each|flat_map|reduce|map_reduce|reduce_while|filter|reject|find|any\?|all\?|into|map_join|sum_by|sort_by|group_by)"):
        if s.capture:
            continue
        op = s.start + len(s.name)
        if t[op:op + 1] != "(":
            continue
        c = _close(t, op)
        if c < 0:
            continue
        inside = t[op + 1:c]
        first = 0
        if not s.piped:
            parts = _split(inside)
            if len(parts) < 2:
                continue
            first = inside.find(parts[0]) + len(parts[0])
        yield s.args[0], op + 1 + first, c
    for m in _FOR.finditer(t):
        p = m.end()
        d = None
        for k in re.finditer(r"\bdo\b(:?)", t[p:p + 800]):
            head = t[p:p + k.start()]
            if head.count("(") == head.count(")") and head.count("{") == head.count("}") and head.count("[") == head.count("]"):
                d = k
                break
        if d is None:
            continue
        body = p + d.end()
        if d.group(1):
            yield t[p:p + d.start()], body, _stmt_end(t, body)
        else:
            blk = ctx.block_after(src.line(p))
            if blk:
                yield t[p:p + d.start()], body, src.starts[min(len(src.lines), blk[1])]


def ecto_n_plus_one(ctx):
    """P6: a query per element."""
    if _ONE_OFF.search(ctx.rel) or "Repo." not in ctx.nostr:
        return
    src = _source(ctx)
    seen = set()
    for coll, a, b in _loop_bodies(ctx):
        body = src.text[a:b]
        if _BATCHED.search(coll) or re.match(r"[\s,]*(?:\(\s*)?fn\s+\(?(?:\w*(?:batch|chunk|ids|page)\w*)\)?\s*(?:,\s*\w+\s*)?->", body):
            continue
        for m in _REPO_CALL.finditer(body):
            line = src.line(a + m.start())
            if line not in seen:
                seen.add(line)
                yield line, None


_IN_MEMORY = r"Enum\.(?:filter|reject|find|count|sort|sort_by|take|slice|at|sum_by|max_by|min_by)|Enum\.(?:sum|empty\?|any\?)|length"


def repo_all_in_memory(ctx):
    """P7: a whole table loaded, then reduced in Elixir."""
    src = _source(ctx)
    for s in _sites(ctx, _IN_MEMORY):
        if s.capture or not s.args:
            continue
        first = s.args[0]
        stage = first if not s.piped else re.split(r"\|>", first)[-1] if not re.search(r"\bRepo\.all\b", first) else first
        if not re.search(r"\bRepo\.all\b", stage) or re.search(r"\blimit:|\blimit\(", stage):
            continue
        if s.piped and not re.search(r"\bRepo\.all\s*(?:\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\))?\s*(?:\|>\s*Repo\.preload\s*\([^()]*\)\s*)?$", first):
            continue
        yield s.line, None


def unbounded_tasks(ctx):
    """P9: Task.async for each element."""
    src = _source(ctx)
    seen = set()
    for coll, a, b in _loop_bodies(ctx):
        c = coll.strip()
        if re.search(r"^\s*\[[^\[\]|]*\]$|\.\.\s*\d+|^\s*@\w+$|\bchunk|\bbatch|System\.schedulers|~w", c.split("<-")[-1].strip().rstrip(",")):
            continue                        # a literal list or a fixed count
        for m in re.finditer(r"\bTask\.(?:Supervisor\.)?async(?:_nolink)?\b(?=\s*\(|/)", src.text[a:b]):
            line = src.line(a + m.start())
            if line not in seen:
                seen.add(line)
                yield line, None


_CALLBACK = re.compile(r"^(?:handle_call|handle_cast|handle_info|handle_continue|init|index|show|create|update|delete|edit|new|mount|handle_event|handle_params|handle_in|render|call)$")


def sleep_in_handler(ctx):
    """P9: a sleep that stops a process which has to answer others."""
    if not ctx.has(r"\buse\s+GenServer\b|\bGenServer\b|" + _WEB_FILE + r"|@behaviour\s+Plug\b|\bimport\s+Plug\.Conn\b|\bdef\s+handle_(?:call|cast|info|event|params|continue|in)\b|\bdef\s+\w+\(\s*conn\b"):
        return
    src = _source(ctx)
    for m in re.finditer(r"\bProcess\.sleep\s*\(|:timer\.sleep\s*\(", src.text):
        d = src.def_at(m.start())
        if not _CALLBACK.match(d[3]):
            continue
        if re.search(r"\b(?:Task\.(?:Supervisor\.)?(?:async|start|start_child)\w*|spawn\w*)\s*\([^\n]*$", src.text[max(d[0], m.start() - 160):m.start()].split("end)")[-1], re.M):
            continue
        yield src.line(m.start()), None


def append_in_loop(ctx):
    """P2: acc ++ [x] for each element."""
    src = _source(ctx)
    t = src.text
    seen = set()
    append = re.compile(r"(?<![\w.@\])])([a-z_]\w*(?:\.\w+)?)\s*\+\+\s*\[")
    for s in _sites(ctx, r"Enum\.(?:reduce|reduce_while|map_reduce)"):
        op = s.start + len(s.name)
        c = _close(t, op) if t[op:op + 1] == "(" else -1
        if c < 0:
            continue
        body = t[op:c]
        f = re.search(r"\bfn\b([^\n]{1,160}?)->", body)
        names = set(re.findall(r"[a-z_]\w*", f.group(1).split(",", 1)[-1])) if f else set()
        for m in append.finditer(body):
            if m.group(1).split(".")[0] in names or m.group(1).startswith("acc"):
                line = src.line(op + m.start())
                if line not in seen:
                    seen.add(line)
                    yield line, None
    for d in src.defs():
        body = t[d[0] + len(d[4]):d[1]]
        for m in re.finditer(r"(?<![\w.])" + re.escape(d[3]) + r"\(([^()\n]{1,200})", body):
            a = append.search(m.group(1))
            if a and re.search(r"\|\s*\w+\s*\]", d[4]):
                line = src.line(d[0] + len(d[4]) + m.start(1) + a.start())
                if line not in seen:
                    seen.add(line)
                    yield line, None


def http_no_timeout(ctx):
    """P11: :httpc, whose default timeout is :infinity, without one; or a client told to wait for ever."""
    t = _source(ctx).text
    for m in re.finditer(r"(?<!\w):httpc\.request\s*\(", t):
        c = _close(t, m.end() - 1)
        args = t[m.end():c if c > 0 else m.end() + 600]
        if re.search(r"\btimeout\b", args):
            continue
        parts = _split(args)
        opts = parts[2] if len(parts) >= 4 else ""
        o = _origin(_source(ctx), opts, m.start()) if re.match(r"^[a-z_]\w*$", opts) else None
        if o and "timeout" in o[0] or re.match(r"^(?:@\w+|\w+\(.*\))$", opts) or opts and re.match(r"^[a-z_]\w*$", opts) and o is None:
            continue
        yield ctx.line_of(m.start()), None
    for i, ln in enumerate(ctx.nostr_lines):
        if ":infinity" in ln and re.search(r"\b(?:receive_timeout|recv_timeout):\s*:infinity\b", ln):
            yield i + 1, "The HTTP client may wait for ever: receive timeout set to :infinity"


# --- rules -----------------------------------------------------------------

def _rule(rid, canon, level, check, message, fix, bad, good, **more):
    r = {"id": rid, "rule": canon, "level": level, "langs": ["elixir"],
         "message": message, "fix": fix, "ref": REF, "bad": bad, "good": good}
    if check is not None:
        r["check"] = check
    r.update(more)
    return r


_CTRL = "defmodule MyAppWeb.PostController do\n  use MyAppWeb, :controller\n"

RULES = [
    # ---------------------------------------------------------------- S1 ---
    _rule(
        "ex-sql-interpolation", "S1", "fix", sql_interpolation,
        "SQL text built with a value spliced in (#{} or <>): SQL injection",
        "keep the SQL constant with $1, $2 and pass the values: Repo.query(sql, [value]); column names from an allowlist map",
        bad=[
            'Repo.query!("SELECT id, title FROM posts WHERE title = \'#{title}\'")\n',
            'Ecto.Adapters.SQL.query(Repo, "SELECT * FROM users WHERE email = \'" <> email <> "\'")\n',
            'Postgrex.query(conn, "DELETE FROM tokens WHERE id = #{id}", [])\n',
            'def search(term) do\n  sql = "SELECT id FROM posts WHERE title LIKE \'%#{term}%\'"\n  Repo.query(sql)\nend\n',
            'def search(term) do\n  "SELECT id FROM posts WHERE title = \'#{term}\'"\n  |> MyApp.Repo.query!()\nend\n',
            'def report(sort) do\n  Repo.query(\n    """\n    SELECT id, total\n    FROM orders\n    ORDER BY #{sort}\n    """,\n    []\n  )\nend\n',
        ],
        good=[
            'Repo.query!("SELECT id, title FROM posts WHERE title = $1", [title])\n',
            'Ecto.Adapters.SQL.query(Repo, "SELECT * FROM users WHERE email = $1", [email])\n',
            'Repo.query!("SELECT id FROM posts " <> "WHERE active = true", [])\n',
            'def count(id) do\n  sql = "SELECT count(*) FROM #{@table} WHERE org_id = $1"\n  Repo.query!(sql, [id])\nend\n',
            'def by_ids(ids) do\n  placeholders = Enum.map_join(1..length(ids), ",", &"$#{&1}")\n  Repo.query!("SELECT * FROM t WHERE id IN (#{placeholders})", ids)\nend\n',
            'Logger.info("Repo.query(#{sql}) took #{ms} ms")\n',
        ]),
    _rule(
        "ex-code-eval", "S1", "fix", code_eval_dynamic,
        "Code.eval_* or EEx.eval_* runs text that is not constant: whoever controls it runs Elixir code",
        "use a map of allowed functions or explicit function clauses; JSON.decode/1 for data; EEx.function_from_file/5 for templates",
        bad=[
            "Code.eval_string(params[\"expr\"])\n",
            "EEx.eval_string(user_template, assigns: [name: name])\n",
            "Code.eval_file(uploaded_path)\n",
            "def calc(formula) do\n  {result, _} = formula |> String.trim() |> Code.eval_string([])\n  result\nend\n",
        ],
        good=[
            'Code.eval_string("1 + 1")\n',
            'EEx.eval_string("Hello <%= @name %>", assigns: [name: name])\n',
            'JSON.decode(params["payload"])\n',
            'def body(a) do\n  path = Path.join(:code.priv_dir(:my_app), "mail/welcome.eex")\n  EEx.eval_file(path, assigns: a)\nend\n',
            'EEx.eval_file(Application.app_dir(:my_app, "priv/mail.eex"), name: name)\n',
        ]),
    _rule(
        "ex-shell-cmd-injection", "S1", "fix", shell_command,
        "Shell command line built from a value (:os.cmd, sh -c): command injection",
        "System.cmd(\"gzip\", [\"--keep\", \"--\", path]): a literal program name, a list of arguments, no shell",
        bad=[
            "def ping(h), do: :os.cmd('ping -c1 #{h}')\n",
            'System.shell("gzip --keep #{path}")\n',
            'System.cmd("sh", ["-c", "grep #{pattern} /var/log/app.log"])\n',
            ':os.cmd(String.to_charlist("ping -c 1 " <> host))\n',
            'Port.open({:spawn, "convert #{src} #{dst}"}, [:binary])\n',
            '"nslookup #{host}" |> String.to_charlist() |> :os.cmd()\n',
            ':os.cmd(~c"ping #{host}")\n',
            'def run(file) do\n  cmd = "ffmpeg -i #{file} out.mp4"\n  System.cmd("/bin/bash", ["-lc", cmd], stderr_to_stdout: true)\nend\n',
        ],
        good=[
            'System.cmd("gzip", ["--keep", "--", path])\n',
            'Port.open({:spawn_executable, "/usr/bin/gzip"}, args: ["--keep", "--", path])\n',
            ':os.cmd(~c"uname -a")\n',
            'System.shell("git status")\n',
            'System.cmd("sh", ["-c", "gzip \\"$1\\"", "--", path])\n',
            'def up do\n  cmd = "uptime"\n  System.shell(cmd)\nend\n',
        ]),
    _rule(
        "ex-dynamic-apply", "S1", "fix", dynamic_apply,
        "apply/3 with a module or function name out of the request: the client chooses what runs",
        "one function clause per allowed string (defp run(\"summary\", scope)) and a catch-all that returns {:error, :bad_request}",
        bad=[
            'apply(MyApp.Actions, String.to_existing_atom(params["action"]), [conn])\n',
            'apply(Module.concat(MyApp, params["mod"]), :run, [args])\n',
            _CTRL + '  def run(conn, %{"action" => action}) do\n    fun = String.to_existing_atom(action)\n    json(conn, apply(Reports, fun, [conn]))\n  end\nend\n',
        ],
        good=[
            "apply(MyApp.Worker, :perform, [job])\n",
            "apply(adapter, :charge, [invoice, token])\n",
            'def call(conn, action), do: apply(__MODULE__, action_name(conn), [conn, conn.params])\n',
        ]),
    # --------------------------------------------------------------- S13 ---
    _rule(
        "ex-atom-exhaustion", "S13", "fix", atom_exhaustion,
        "Atoms made from run-time text are never freed: enough different values stop the whole VM",
        "keep string keys, or look the string up in a map of allowed values; String.to_existing_atom/1 when the atom must exist",
        bad=[
            'for {k, v} <- params, into: %{}, do: {String.to_atom(k), v}\n',
            'sort = String.to_atom(params["sort"])\n',
            "Jason.decode(body, keys: :atoms)\n",
            "List.to_atom(charlist_input)\n",
            'Module.concat([MyApp, params["handler"]])\n',
            'def sort_key(params) do\n  params["sort"]\n  |> String.downcase()\n  |> String.to_atom()\nend\n',
            'def atomize(map) do\n  Map.new(map, fn {k, v} -> {String.to_atom(k), v} end)\nend\n',
            'def keys(map), do: Enum.map(Map.keys(map), &String.to_atom/1)\n',
            'def parse(body) do\n  body |> Jason.decode!(keys: :atoms)\nend\n',
        ],
        good=[
            'sort = Map.get(@sorts, params["sort"], :inserted_at)\n',
            "Jason.decode(body)\n",
            'String.to_atom("static_atom")\n',
            "Module.concat(MyApp, Billing)\n",
            "Jason.decode(body, keys: :atoms!)\n",
            'defmacro field(name) do\n  getter = String.to_atom("get_#{name}")\n  quote do\n    def unquote(getter)(), do: nil\n  end\nend\n',
            'def level, do: String.to_atom(System.get_env("LOG_LEVEL", "info"))\n',
            '@fields Enum.map(~w(a b c), &String.to_atom/1)\n',
        ]),
    _rule(
        "ex-atom-interpolation", "S13", "check", atom_interpolation,
        "An atom is made for each user, room or request (:\"room_#{id}\"): atoms are never freed",
        "name processes with {:via, Registry, {MyApp.Registry, {:room, id}}}; use a tuple {:room, id} as an ETS or cache key",
        bad=[
            'def start_link(room_id) do\n  GenServer.start_link(__MODULE__, room_id, name: :"room_#{room_id}")\nend\n',
            _CTRL + '  def show(conn, %{"slug" => slug}) do\n    Cache.get(:"page_#{slug}")\n  end\nend\n',
        ],
        good=[
            'def start_link(room_id) do\n  GenServer.start_link(__MODULE__, room_id, name: {:via, Registry, {MyApp.Registry, room_id}})\nend\n',
            'def child(name), do: Supervisor.child_spec({Worker, []}, id: :"#{name}.Worker")\n',
            'def topic(room_id), do: "room:#{room_id}"\n',
        ]),
    _rule(
        "ex-regex-from-request", "S13", "check", regex_from_request,
        "A regex is compiled from request text: a crafted pattern can backtrack for a very long time",
        "String.contains?(text, term), or Regex.escape(term) when the term is only a part of the pattern",
        bad=[
            'def search(conn, params) do\n  {:ok, re} = Regex.compile(params["q"])\n  Enum.filter(@items, &Regex.match?(re, &1))\nend\n',
            'def search(conn, %{"q" => q}) do\n  Enum.filter(@items, &(&1 =~ ~r/#{q}/i))\nend\n',
        ],
        good=[
            'def search(conn, %{"q" => q}) do\n  re = Regex.compile!(Regex.escape(q), "i")\n  Enum.filter(@items, &(&1 =~ re))\nend\n',
            'def valid?(s), do: Regex.match?(~r/^[a-z]+$/, s)\n',
            'def prefix(name), do: Regex.compile!("^#{name}")\n',
        ]),
    # ------------------------------------------------------------ S3 / S15 ---
    _rule(
        "ex-raw-html", "S3", "check", raw_html_sink,
        "raw/1 switches HTML escaping off: text from a user in this value runs as script (XSS)",
        "{@value} or <%= @value %> escapes it; for rich text raw(HtmlSanitizeEx.basic_html(value))",
        bad=[
            "<div><%= raw(@comment.body) %></div>\n",
            'def render(assigns) do\n  ~H"<div>{raw(@comment.body)}</div>"\nend\n',
            "Phoenix.HTML.raw(user_bio)\n",
            'def show(assigns) do\n  ~H"""\n  <article>\n    {@post.body |> Earmark.as_html!() |> raw()}\n    <%= raw @post.title %>\n  </article>\n  """\nend\n',
            'def body(post), do: raw(String.replace(post.body, "\\n", "<br>"))\n',
        ],
        good=[
            "<div>{@comment.body}</div>\n",
            "<div><%= raw(HtmlSanitizeEx.basic_html(@comment.body)) %></div>\n",
            '<div><%= raw("<span>static</span>") %></div>\n',
            'def show(assigns) do\n  ~H"""\n  <p>The raw (uncooked) value of {@post.raw}</p>\n  """\nend\n',
            '@doc """\nCalls raw(value) for the caller.\n"""\ndef x, do: :ok\n',
            'def body(post) do\n  html = HtmlSanitizeEx.markdown_html(post.body)\n  raw(html)\nend\n',
        ],
        langs=["elixir", "heex"]),
    _rule(
        "ex-html-interpolation", "S3", "fix", html_interpolation,
        "HTML text is built with #{} or <> and sent without escaping: XSS",
        "render a HEEx template (render(conn, :show, name: name)), or escape with Plug.HTML.html_escape(value)",
        bad=[
            'html(conn, "<p>Hello #{name}</p>")\n',
            'send_resp(conn, 200, "<h1>" <> params["title"] <> "</h1>")\n',
            'def show(conn, %{"name" => name}) do\n  body = """\n  <html>\n    <h1>#{name}</h1>\n  </html>\n  """\n\n  conn\n  |> put_resp_content_type("text/html")\n  |> send_resp(200, body)\nend\n',
            'def badge(user), do: {:safe, "<b>#{user.name}</b>"}\n',
        ],
        good=[
            'html(conn, "<h1>OK</h1>")\n',
            'send_resp(conn, 200, JSON.encode!(%{name: name}))\n',
            "render(conn, :show, name: name)\n",
            'html(conn, "<p>Hello #{Plug.HTML.html_escape(name)}</p>")\n',
            'send_resp(conn, 404, "no order #{id}")\n',
            'def view({:safe, iodata}), do: iodata\n',
        ]),
    _rule(
        "ex-open-redirect", "S15", "check", open_redirect,
        "Redirect target comes from the request unchecked: open redirect",
        "redirect(conn, to: path) for local paths; else URI.parse(url) and compare scheme and host with a list of allowed hosts",
        bad=[
            'redirect(conn, external: params["return_to"])\n',
            "redirect(conn, external: target_url)\n",
            _CTRL + '  def go(conn, %{"url" => url}) do\n    conn\n    |> put_status(302)\n    |> redirect(external: url)\n  end\nend\n',
            'def handle_event("go", %{"to" => to}, socket) do\n  {:noreply, redirect(socket, external: "https://#{to}")}\nend\n',
        ],
        good=[
            'redirect(conn, to: "/dashboard")\n',
            'redirect(conn, external: "https://docs.example.com")\n',
            'redirect(conn, external: @docs_url)\n',
            'def pay(conn, _params) do\n  {:ok, session} = Stripe.Checkout.Session.create(@opts)\n  redirect(conn, external: session.url)\nend\n',
            _CTRL + '  def go(conn, %{"url" => url}) do\n    if URI.parse(url).host in @hosts, do: redirect(conn, external: url), else: redirect(conn, to: "/")\n  end\nend\n',
        ]),
    # ---------------------------------------------------------------- S4 ---
    _rule(
        "ex-binary-to-term-unsafe", "S4", "fix", binary_to_term_unsafe,
        "binary_to_term builds any term, also new atoms and functions; even [:safe] still lets functions in",
        "JSON.decode/1; Phoenix.Token.verify/4 for data you signed; Plug.Crypto.non_executable_binary_to_term(bin, [:safe])",
        bad=[
            "term = :erlang.binary_to_term(payload)\n",
            "params[\"cursor\"] |> Base.url_decode64!() |> :erlang.binary_to_term()\n",
            "Enum.map(rows, &:erlang.binary_to_term/1)\n",
        ],
        good=[
            "term = Plug.Crypto.non_executable_binary_to_term(payload, [:safe])\n",
            "term = :erlang.binary_to_term(trusted_bin, [:safe])\n",
            "data = JSON.decode!(payload)\n",
            "bin = :erlang.term_to_binary(term)\nx = bin |> :erlang.binary_to_term([:safe])\n",
        ]),
    _rule(
        "ex-xml-entities", "S4", "check", xml_entities,
        "The XML parser accepts DTDs and entities: a document can read files or expand without limit",
        "SweetXml.parse(xml, dtd: :none); leave :allow_entities of :xmerl_scan at false; or Saxy.SimpleForm.parse_string(xml)",
        bad=[
            "def items(body) do\n  body |> SweetXml.parse() |> SweetXml.xpath(~x\"//item\"l)\nend\n",
            "import SweetXml\ndef read(xml), do: parse(xml, namespace_conformant: true)\n",
            ":xmerl_scan.string(chars, [{:allow_entities, true}])\n",
        ],
        good=[
            "def items(body), do: SweetXml.parse(body, dtd: :none)\n",
            "def when_at(s), do: parse(s)\n",
            ":xmerl_scan.string(chars, quiet: true)\n",
        ]),
    # ---------------------------------------------------------------- S5 ---
    _rule(
        "ex-upload-client-filename", "S5", "fix", upload_client_filename,
        "The client's upload file name is used in a path: path traversal, overwritten files",
        "name = Base.url_encode64(:crypto.strong_rand_bytes(16), padding: false) <> ext, with ext from an allowlist",
        bad=[
            'dest = Path.join("/srv/uploads", entry.client_name)\n',
            'File.cp!(upload.path, Path.join("priv/static/uploads", upload.filename))\n',
            'def create(conn, %{"file" => %Plug.Upload{path: tmp, filename: filename}}) do\n  File.cp!(tmp, "/srv/uploads/#{filename}")\n  send_resp(conn, 201, "")\nend\n',
            'def store(upload) do\n  name = upload.filename\n  dest = Path.join([@base, "docs", name])\n  File.rename!(upload.path, dest)\nend\n',
        ],
        good=[
            'name = Base.url_encode64(:crypto.strong_rand_bytes(16), padding: false) <> ".jpg"\ndest = Path.join("/srv/uploads", name)\n',
            'Logger.info("uploaded #{entry.client_name}")\n',
            'dest = Path.join(@dir, "#{entry.uuid}#{Path.extname(entry.client_name)}")\n',
            'send_download(conn, {:file, doc.path}, filename: doc.filename)\n',
        ]),
    _rule(
        "ex-params-file-path", "S5", "check", params_file_path,
        "A file path contains a request parameter and this function does not check that it stays inside",
        "with {:ok, rel} <- Path.safe_relative(name, base), do: File.read(Path.join(base, rel)); better: look the path up by id",
        bad=[
            'send_file(conn, 200, Path.join("/srv/uploads", params["name"]))\n',
            'File.read!("/srv/reports/#{params["file"]}")\n',
            _CTRL + '  def show(conn, %{"name" => name}) do\n    path = Path.join(@base, name)\n    send_download(conn, {:file, path})\n  end\nend\n',
            _CTRL + '  def raw(conn, %{"name" => name}) do\n    conn |> put_resp_content_type("text/plain") |> send_file(200, @base <> "/" <> name)\n  end\nend\n',
        ],
        good=[
            'with {:ok, rel} <- Path.safe_relative(params["name"], base) do\n  send_file(conn, 200, Path.join(base, rel))\nend\n',
            'File.read!("/etc/app/defaults.json")\n',
            _CTRL + '  def show(conn, %{"id" => id}) do\n    doc = Docs.get_doc!(conn.assigns.current_scope, id)\n    send_file(conn, 200, doc.path)\n  end\nend\n',
            'def create(conn, %{"file" => upload}) do\n  data = File.read!(upload.path)\n  store(conn, data)\nend\n',
        ]),
    # ------------------------------------------------------------ S7 / S8 ---
    _rule(
        "ex-token-infinite-age", "S7", "fix", token_infinite,
        "max_age: :infinity: a signed token that leaked once is accepted forever",
        "pass the age the feature needs, in seconds: Phoenix.Token.verify(Endpoint, salt, token, max_age: 3600)",
        bad=[
            'Phoenix.Token.verify(MyAppWeb.Endpoint, "user auth", token, max_age: :infinity)\n',
            'token |> then(&Phoenix.Token.decrypt(conn, @salt, &1, max_age: :infinity))\n',
        ],
        good=[
            'Phoenix.Token.verify(MyAppWeb.Endpoint, "user auth", token, max_age: 3600)\n',
            'config :my_app, Repo, timeout: :infinity\n',
        ]),
    _rule(
        "ex-token-verify-no-max-age", "S7", "check", token_default_age,
        "No max_age: the token is accepted for the default of one day, too long for a reset or login link",
        "pass the age the feature needs, in seconds: Phoenix.Token.verify(Endpoint, salt, token, max_age: 900)",
        bad=[
            'Phoenix.Token.verify(MyAppWeb.Endpoint, "user auth", token)\n',
            'case Plug.Crypto.verify(secret, "reset", token) do\n  {:ok, id} -> id\nend\n',
            'Phoenix.Token.verify(\n  MyAppWeb.Endpoint,\n  "magic link",\n  token,\n  key_length: 64\n)\n',
        ],
        good=[
            'Phoenix.Token.verify(MyAppWeb.Endpoint, "user auth", token, max_age: 3600)\n',
            'Phoenix.Token.decrypt(MyAppWeb.Endpoint, "cursor", token, max_age: 900)\n',
            'Phoenix.Token.verify(MyAppWeb.Endpoint, "cursor", token, @token_opts)\n',
        ]),
    _rule(
        "ex-unscoped-repo-get", "S8", "check", unscoped_repo_get,
        "A handler loads a record by the id the client sent and never mentions who is asking",
        "pass conn.assigns.current_scope to the context: Repo.get_by!(Post, id: id, user_id: scope.user.id)",
        bad=[
            _CTRL + '  def show(conn, %{"id" => id}) do\n    post = Repo.get!(Post, id)\n    render(conn, :show, post: post)\n  end\nend\n',
            'defmodule MyAppWeb.PostLive do\n  use MyAppWeb, :live_view\n  def handle_event("delete", params, socket) do\n    post = Repo.get!(Post, params["id"])\n    Repo.delete!(post)\n    {:noreply, socket}\n  end\nend\n',
            _CTRL + '  def delete(conn, %{"id" => post_id}) do\n    Post\n    |> MyApp.Repo.get!(post_id)\n    |> MyApp.Repo.delete!()\n    send_resp(conn, 204, "")\n  end\nend\n',
        ],
        good=[
            _CTRL + '  def show(conn, %{"id" => id}) do\n    post = Blog.get_post!(conn.assigns.current_scope, id)\n    render(conn, :show, post: post)\n  end\nend\n',
            _CTRL + '  def show(conn, %{"id" => id}) do\n    post = Repo.get!(Post, id)\n    :ok = Policy.authorize!(conn.assigns.current_user, :view, post)\n    render(conn, :show, post: post)\n  end\nend\n',
            'defmodule MyApp.Blog do\n  def show(%{"id" => id}), do: Repo.get!(Post, id)\nend\n',
        ]),
    _rule(
        "ex-cast-all-fields", "S8", "fix", cast_all_fields,
        "cast/4 permits every key that arrives, or every schema field: the client can set role or owner",
        "name the fields a user may edit: cast(struct, attrs, [:title, :body])",
        bad=[
            "user |> cast(attrs, Map.keys(attrs))\n",
            "cast(user, attrs, __schema__(:fields))\n",
            "@fields __schema__(:fields)\ndef changeset(user, attrs) do\n  user\n  |> cast(attrs, @fields)\nend\n",
            "def changeset(user, attrs) do\n  Ecto.Changeset.cast(user, attrs, User.__schema__(:fields))\nend\n",
        ],
        good=[
            "user |> cast(attrs, [:name, :bio])\n",
            "Ecto.Changeset.cast(post, attrs, [:title, :body])\n",
            "cast(user, attrs, __schema__(:fields) -- [:id, :role])\n",
            "types = %{q: :string}\n{%{}, types} |> cast(params, Map.keys(types))\n",
        ]),
    _rule(
        "ex-cast-sensitive-field", "S8", "check", cast_privileged,
        "cast/4 lets the client set a privileged or ownership field (role, admin, user_id, tenant_id ...)",
        "take the field out of cast/4 and set it on the server: put_change(changeset, :user_id, scope.user.id)",
        bad=[
            "user |> cast(attrs, [:email, :name, :role])\n",
            "post |> cast(attrs, [:title, :body, :user_id])\n",
            "def changeset(post, attrs) do\n  post\n  |> cast(attrs, ~w(title body tenant_id)a)\n  |> validate_required([:title])\nend\n",
            "@fields [\n  :title,\n  :body,\n  :user_id\n]\ndef changeset(post, attrs), do: cast(post, attrs, @fields)\n",
        ],
        good=[
            "post |> cast(attrs, [:title, :body]) |> put_change(:user_id, scope.user.id)\n",
            "def admin_changeset(user, attrs) do\n  cast(user, attrs, [:email, :role])\nend\n",
            "def changeset(post, attrs) do\n  post |> cast(attrs, [:title]) |> validate_required([:title, :user_id])\nend\n",
            "GenServer.cast(pid, {:set, [:role]})\n",
        ]),
    # ---------------------------------------------------------------- S2 ---
    _rule(
        "ex-string-to-integer-params", "S2", "check", integer_from_params,
        "String.to_integer/1 raises when a request parameter is not a number: a 500 instead of a 400",
        "case Integer.parse(value) do {n, \"\"} when n in 1..100 -> ...; or cast it in an Ecto embedded_schema",
        bad=[
            'page = String.to_integer(params["page"])\n',
            'limit = String.to_integer(params["limit"] || "20")\n',
            'def index(conn, %{"page" => page}) do\n  json(conn, Blog.list(String.to_integer(page)))\nend\n',
            'def page(params) do\n  params\n  |> Map.get("page", "1")\n  |> String.to_integer()\nend\n',
        ],
        good=[
            'case Integer.parse(params["page"] || "") do\n  {n, ""} when n > 0 -> {:ok, n}\n  _ -> {:error, :bad_request}\nend\n',
            'port = String.to_integer(System.fetch_env!("PORT"))\n',
            'def rows(line), do: line |> String.split(",") |> Enum.map(&String.to_integer/1)\n',
        ]),
    # ---------------------------------------------------------- S9 / S10 ---
    _rule(
        "ex-tls-verify-none", "S10", "fix", _config_flag(
            r"\bverify:\s*:verify_none\b|\{\s*:verify\s*,\s*:verify_none\s*\}|\bhackney:\s*\[[^\]\n]{0,80}(?::insecure\b|\binsecure:\s*true\b)"),
        "TLS certificate verification is off: anyone on the path can read and change the traffic",
        "verify: :verify_peer, cacerts: :public_key.cacerts_get(); Req, Finch and Mint do this by default",
        bad=[
            "Req.get(url, connect_options: [transport_opts: [verify: :verify_none]])\n",
            "ssl_opts = [{:verify, :verify_none}]\n",
            "HTTPoison.get(url, [], hackney: [:insecure])\n",
            "config :my_app, MyApp.Repo,\n  url: url,\n  ssl: [verify: :verify_none]\n",
        ],
        good=[
            "Req.get(url, connect_options: [transport_opts: [verify: :verify_peer]])\n",
            "# never use verify: :verify_none\n",
            'Logger.warning("verify: :verify_none is not allowed")\n',
            "if config_env() == :dev do\n  config :my_app, MyApp.Repo, ssl: [verify: :verify_none]\nend\n",
        ],
        paths=_DEV_FILE),
    _rule(
        "ex-weak-password-hash", "S9", "fix", fast_password_hash,
        "Password hashed with a fast digest (:crypto.hash): a leaked table is cracked offline",
        "Argon2.hash_pwd_salt(password) or Bcrypt.hash_pwd_salt(password), checked with Argon2.verify_pass(password, hash)",
        bad=[
            "hash = :crypto.hash(:md5, password)\n",
            "hash = :crypto.hash(:sha256, password)\n",
            ":crypto.hash(:sha256, salt <> user.password) |> Base.encode16()\n",
            "def hash(password), do: password |> then(&:crypto.hash(:sha512, &1)) |> Base.encode64()\n",
        ],
        good=[
            "hash = Bcrypt.hash_pwd_salt(password)\n",
            "token_hash = :crypto.hash(:sha256, password_reset_token)\n",
            "etag = :crypto.hash(:sha256, body)\n",
        ]),
    _rule(
        "ex-weak-random-secret", "S10", "fix", weak_random_secret,
        "A token, password, code or key comes from a predictable random generator (:rand, Enum.random)",
        ":crypto.strong_rand_bytes(32) |> Base.url_encode64(padding: false); a code: rem(:binary.decode_unsigned(bytes), 1_000_000)",
        bad=[
            "token = for _ <- 1..32, into: \"\", do: Enum.random(@chars)\n",
            "def generate_otp do\n  :rand.uniform(999_999)\nend\n",
            "code = Enum.random(100_000..999_999)\n",
            "def random_password(n) do\n  @alphabet\n  |> Enum.take_random(n)\n  |> List.to_string()\nend\n",
            "def create(user) do\n  token =\n    1..40\n    |> Enum.map(fn _ -> Enum.random(@alphabet) end)\n    |> List.to_string()\n\n  save(user, token)\nend\n",
            "Repo.insert!(%Invite{email: email, invite_code: Enum.random(1000..9999)})\n",
        ],
        good=[
            "token = :crypto.strong_rand_bytes(32) |> Base.url_encode64(padding: false)\n",
            "winner = Enum.random(players)\n",
            "jitter = :rand.uniform(500)\n",
            "def pick do\n  key = Enum.random(keys)\n  token_count = :rand.uniform(10)\n  {key, token_count}\nend\n",
            "def retry(token) do\n  Process.send_after(self(), {:retry, token}, :rand.uniform(1000))\nend\n",
        ]),
    _rule(
        "ex-secret-equality", "S10", "check", secret_equality,
        "A secret is compared with ==: the response time leaks how much of it matches",
        "Plug.Crypto.secure_compare(expected, given); passwords with Argon2.verify_pass/2 or Bcrypt.verify_pass/2",
        bad=[
            "if provided_sig == expected.signature, do: :ok, else: :error\n",
            "user.api_key == header_key\n",
            "if token == expected_token, do: h, else: nil\n",
            'def auth(conn, params) do\n  if params["token"] == @webhook_secret, do: conn, else: halt(conn)\nend\n',
        ],
        good=[
            "Plug.Crypto.secure_compare(expected.signature, provided_sig)\n",
            "if token != nil, do: verify(token)\n",
            "if token_type == :bearer, do: :ok\n",
            "from u in User, where: u.token == ^token\n",
            "query |> join(:inner, [u], t in Token, on: t.token == u.reset_token)\n",
            'if password == password_confirmation, do: :ok\nif token == "" or signature == "none", do: :error\n',
        ]),
    # --------------------------------------------------------- S11 / S19 ---
    _rule(
        "ex-log-secret", "S11", "check", log_secret,
        "A password, token or key is written to the log",
        "log an id instead (user_id: user.id); add redact: true to the schema field and :filter_parameters for request params",
        bad=[
            'Logger.info("login with #{password}")\n',
            "IO.inspect(api_key)\n",
            'Logger.debug("refresh failed", token: conn.assigns.access_token)\n',
            'def f(token) do\n  token\n  |> IO.inspect(label: "got")\n  |> verify()\nend\n',
        ],
        good=[
            'Logger.info("password reset requested for user #{user.id}")\n',
            'Logger.debug("token size: #{byte_size(token)}")\n',
            'Logger.info("sent", token_id: token.id, secret: redact(secret))\n',
        ]),
    _rule(
        "ex-debug-in-lib", "S19", "check", debug_in_lib,
        "Debug output (IO.inspect, dbg, IEx.pry) is left in application code; pry also stops the process",
        "delete it, or Logger.debug(\"...\", order_id: order.id) with ids only",
        bad=[
            'def total(x), do: dbg(x)\n',
            'def total(x) do\n  IO.inspect x, label: "x"\n  x\nend\n',
            "def list_orders(scope) do\n  IO.inspect(scope)\nend\n",
            "def run(data) do\n  dbg(data)\nend\n",
            "def run(data) do\n  data\n  |> transform()\n  |> IO.inspect(label: \"x\")\n  |> dbg\nend\n",
            "def run(data) do\n  require IEx\n  IEx.pry()\nend\n",
        ],
        good=[
            'def list_orders(scope) do\n  Logger.debug("listing orders", user_id: scope.user.id)\nend\n',
            "# IO.inspect(scope)\n",
            "defmodule Mix.Tasks.Report do\n  use Mix.Task\n  def run(_), do: IO.inspect(MyApp.report())\nend\n",
            "def show(order), do: inspect(order)\n",
        ],
        paths=r"(?:^|/)lib/(?!mix/).*\.ex$", sample_name="lib/my_app/orders.ex"),
    _rule(
        "ex-compile-time-env-secret", "S11", "check", compile_time_secret,
        "A secret is read while the release is built: it ends up in the build, or is nil in production",
        "config/runtime.exs: config :my_app, api_key: System.fetch_env!(\"API_KEY\"); read it with Application.fetch_env!/2",
        bad=[
            'config :my_app, MyAppWeb.Endpoint, secret_key_base: System.get_env("SECRET_KEY_BASE")\n',
            'config :my_app, MyApp.Mailer,\n  adapter: Swoosh.Adapters.Postmark,\n  api_key: System.get_env("POSTMARK_API_KEY")\n',
            'config :stripity_stripe, api_key: System.fetch_env!("STRIPE_SECRET")\n',
        ],
        good=[
            'config :my_app, MyAppWeb.Endpoint, cache_static_manifest: "priv/static/cache_manifest.json"\n',
            'config :my_app, region: System.get_env("REGION", "eu")\n',
            '# api_key: System.get_env("API_KEY") belongs in runtime.exs\n',
        ],
        paths=r"(?:^|/)config/(?:config|prod|staging)\.exs$", sample_name="config/prod.exs"),
    _rule(
        "ex-module-attribute-secret", "S11", "check", compile_time_secret,
        "A module attribute reads a secret when the code is compiled: the value is fixed inside the .beam file",
        "defp api_key, do: Application.fetch_env!(:my_app, :api_key), with the value set in config/runtime.exs",
        bad=[
            'defmodule Pay do\n  @api_key System.get_env("STRIPE_API_KEY")\nend\n',
            'defmodule Pay do\n  @secret System.fetch_env!("WEBHOOK_SECRET")\nend\n',
        ],
        good=[
            "def api_key, do: Application.fetch_env!(:my_app, :stripe_api_key)\n",
            'def api_key, do: System.fetch_env!("STRIPE_API_KEY")\n',
            '@region System.get_env("REGION")\n',
        ],
        paths=r"(?:^|/)lib/(?!mix/).*\.ex$", sample_name="lib/my_app/pay.ex"),
    # ---------------------------------------------------------- S15 / S7 ---
    _rule(
        "ex-check-origin-false", "S15", "fix", _config_flag(r"\bcheck_origin:\s*false\b"),
        "check_origin: false: any website can open a WebSocket to this app with the visitor's cookies",
        "check_origin: [\"https://app.example.com\"], or leave it out: the default checks the host of the endpoint url",
        bad=[
            "config :my_app, MyAppWeb.Endpoint, check_origin: false\n",
            'socket "/live", Phoenix.LiveView.Socket, websocket: [check_origin: false]\n',
            'socket "/socket", MyAppWeb.UserSocket,\n  websocket: [\n    timeout: 45_000,\n    check_origin: false\n  ]\n',
        ],
        good=[
            'config :my_app, MyAppWeb.Endpoint, check_origin: ["https://app.example.com"]\n',
            'socket "/live", Phoenix.LiveView.Socket, websocket: [connect_info: [session: @session_options]]\n',
            "if config_env() == :dev do\n  config :my_app, MyAppWeb.Endpoint, check_origin: false\nend\n",
        ],
        paths=_DEV_FILE),
    _rule(
        "ex-cors-any-origin-credentials", "S15", "fix", cors_credentials,
        "CORS allows every origin together with credentials: any site can act as the user",
        "list the origins: origins: [\"https://app.example.com\"] (Corsica), origin: [\"https://app.example.com\"] (CORSPlug)",
        bad=[
            'plug CORSPlug, origin: "*", credentials: true\n',
            'plug Corsica,\n  origins: "*",\n  allow_credentials: true\n',
            "plug CORSPlug, origin: ~r/.*/\n",
            'plug Corsica, max_age: 600, allow_credentials: true, origins: ["*"]\n',
        ],
        good=[
            'plug CORSPlug, origin: ["https://app.example.com"], credentials: true\n',
            'plug CORSPlug, origin: "*", credentials: false\n',
            'plug Corsica, origins: "*"\n',
            'plug Corsica, origins: ~r{^https://.*\\.example\\.com$}, allow_credentials: true\n',
        ]),
    _rule(
        "ex-insecure-session-cookie", "S7", "check", insecure_cookie,
        "A session cookie without http_only or secure: scripts, or anyone on plain HTTP, can read it",
        "leave http_only at its default (true) and set secure: true, same_site: \"Lax\" outside dev and test",
        bad=[
            '@session_options [store: :cookie, key: "_app_key", signing_salt: "abc", http_only: false]\n',
            'plug Plug.Session, store: :cookie, key: "_app_key", signing_salt: "abc", secure: false\n',
            '@session_options [\n  store: :cookie,\n  key: "_app_key",\n  signing_salt: "abc",\n  same_site: "Lax",\n  secure: false\n]\n',
            'put_resp_cookie(conn, "user_token", token, http_only: false, max_age: 86_400)\n',
        ],
        good=[
            '@session_options [store: :cookie, key: "_app_key", signing_salt: "abc", secure: true, same_site: "Lax"]\n',
            'plug Plug.Session, store: :cookie, key: "_app_key", signing_salt: "abc", http_only: true\n',
            'put_resp_cookie(conn, "theme", theme, http_only: false)\n',
            'plug Plug.Session, store: :cookie, key: "_k", secure: Mix.env() == :prod\n',
        ],
        paths=_DEV_FILE),
    _rule(
        "ex-router-browser-pipeline", "S15", "check", router_browser_pipeline,
        "A browser pipeline lacks the CSRF plug or the security-header plug",
        "add plug :protect_from_forgery and plug :put_secure_browser_headers, %{\"content-security-policy\" => \"default-src 'self'\"}",
        bad=[
            "defmodule MyAppWeb.Router do\n  pipeline :browser do\n    plug :accepts, [\"html\"]\n    plug :fetch_session\n  end\nend\n",
            "defmodule MyAppWeb.Router do\n  pipeline :browser do\n    plug :accepts, [\"html\"]\n    plug :protect_from_forgery\n  end\nend\n",
            "defmodule MyAppWeb.Router do\n  pipeline :admin do\n    plug :accepts, [\"html\"]\n    plug :fetch_session\n    plug :put_secure_browser_headers\n  end\nend\n",
        ],
        good=[
            "defmodule MyAppWeb.Router do\n  pipeline :browser do\n    plug :accepts, [\"html\"]\n    plug :fetch_session\n    plug :protect_from_forgery\n    plug :put_secure_browser_headers\n  end\nend\n",
            "defmodule MyAppWeb.Router do\n  pipeline :api do\n    plug :accepts, [\"json\"]\n  end\nend\n",
            "defmodule MyAppWeb.Router do\n  pipeline :require_admin do\n    plug :browser\n    plug :fetch_session\n    plug :accepts, [\"html\"]\n  end\nend\n",
        ],
        paths=r"(?:^|/)\w*router\.ex$", sample_name="lib/my_app_web/router.ex"),
    # --------------------------------------------------------- S12 / S16 ---
    _rule(
        "ex-derive-encoder-all", "S12", "check", derive_encoder,
        "The JSON encoder of a database schema has no only: list, so each new column is sent to clients",
        "@derive {Jason.Encoder, only: [:id, :title]}, or build the map in a JSON view",
        bad=[
            "defmodule User do\n  use Ecto.Schema\n  @derive {Jason.Encoder, except: [:__meta__]}\n  schema \"users\" do\n    field :email, :string\n  end\nend\n",
            "defmodule User do\n  use Ecto.Schema\n  @derive JSON.Encoder\n  schema \"users\" do\n    field :email, :string\n  end\nend\n",
        ],
        good=[
            "defmodule User do\n  use Ecto.Schema\n  @derive {Jason.Encoder, only: [:id, :name]}\n  schema \"users\" do\n    field :email, :string\n  end\nend\n",
            "defmodule Point do\n  @derive Jason.Encoder\n  defstruct [:x, :y]\nend\n",
        ]),
    _rule(
        "ex-rescue-reports-success", "S16", "check", rescue_reports_success,
        "Every exception is turned into a success value: a failed check or write goes unnoticed",
        "rescue only the exception you expect (e in Req.TransportError), log it and return {:error, reason}",
        bad=[
            "def charge(o) do\n  Gateway.charge(o)\nrescue\n  _ -> :ok\nend\n",
            "def allowed?(u) do\n  Policy.check(u)\nrescue\n  _e -> true\nend\n",
            "def push(m) do\n  try do\n    send_push(m)\n  catch\n    _, _ -> {:ok, nil}\n  end\nend\n",
        ],
        good=[
            "def charge(o) do\n  Gateway.charge(o)\nrescue\n  e in Req.TransportError -> {:error, e.reason}\nend\n",
            "def allowed?(u) do\n  Policy.check(u)\nrescue\n  _ -> false\nend\n",
            "def f(x) do\n  case x do\n    _ -> :ok\n  end\nend\n",
        ]),
    # --------------------------------------------------------- P2/P6/P7/P9/P11 ---
    _rule(
        "ex-infinity-timeout", "P11", "check", None,
        "This call waits forever: when the other process hangs, the caller hangs with it",
        "a finite timeout in milliseconds: GenServer.call(server, msg, 10_000), Task.await(task, 15_000)",
        bad=[
            "GenServer.call(MyServer, :sync, :infinity)\n",
            "Task.await_many(tasks, :infinity)\n",
            "task |> Task.await(:infinity)\n",
            ":gen_server.call(pid, :get, :infinity)\n",
        ],
        good=[
            "GenServer.call(MyServer, :sync, 5_000)\n",
            "Task.await_many(tasks, 15_000)\n",
            "GenServer.start_link(M, arg, timeout: :infinity)\n",
        ],
        view="nostr",
        call={"callee": r"(?<![\w.])(?:GenServer\.call|Task\.(?:await|await_many|yield|yield_many)|:gen_server\.call|:gen_statem\.call)",
              "args_match": r":infinity\b"}),
    _rule(
        "ex-ecto-n-plus-one", "P6", "check", ecto_n_plus_one,
        "Database call inside a loop: one round trip per item (N+1)",
        "Repo.preload(list, :assoc), or one query with where: x.id in ^ids; writes with Repo.insert_all/3 or update_all/3",
        bad=[
            "Enum.map(posts, fn post ->\n  Repo.preload(post, :author)\nend)\n",
            "for id <- user_ids do\n  Repo.get!(User, id)\nend\n",
            "Enum.each(rows, fn row ->\n  Repo.insert!(row)\nend)\n",
            "def authors(posts) do\n  posts\n  |> Enum.map(fn p ->\n    %{title: p.title, author: Repo.get(User, p.user_id)}\n  end)\nend\n",
            "users = Enum.map(ids, &Repo.get(User, &1))\n",
            "for p <- posts, do: MyApp.Repo.preload(p, [:comments])\n",
        ],
        good=[
            "Repo.preload(posts, :author)\n",
            "Repo.all(from o in Order, limit: 50) |> Enum.map(& &1.total_cents)\n",
            "Enum.each(Enum.chunk_every(rows, 1_000), fn batch ->\n  Repo.insert_all(Contact, batch)\nend)\n",
            "for post <- Repo.all(recent_posts()), do: post.title\n",
            "Enum.map(Repo.all(query), fn p -> p.title end)\n",
            "rows |> Enum.chunk_every(500) |> Enum.each(fn ids -> Repo.all(from t in T, where: t.id in ^ids) end)\n",
        ],
        max_per_file=5),
    _rule(
        "ex-repo-all-enum-filter", "P7", "check", repo_all_in_memory,
        "Repo.all loads every row, then Elixir filters, sorts, counts or cuts the list",
        "where:, order_by:, limit: in the query; Repo.aggregate(query, :count); Repo.exists?(query)",
        bad=[
            "Repo.all(Post) |> Enum.filter(& &1.published)\n",
            "total = length(Repo.all(User))\n",
            "Repo.all(Order)\n|> Enum.take(10)\n",
            "def top(n) do\n  from(p in Post, where: p.published)\n  |> MyApp.Repo.all()\n  |> Enum.sort_by(& &1.score, :desc)\nend\n",
            "Enum.count(Repo.all(from(u in User, where: u.active)))\n",
        ],
        good=[
            'query |> Repo.all() |> Enum.group_by(& &1.day) |> Enum.map(fn {k, v} -> {k, length(v)} end)\n',
            "Repo.all(from p in Post, where: p.published == true, limit: 50)\n",
            "total = Repo.aggregate(User, :count)\n",
            "Repo.all(query) |> Enum.map(& &1.id) |> Enum.sort()\n",
        ]),
    _rule(
        "ex-unbounded-task-async", "P9", "check", unbounded_tasks,
        "One Task.async for each element: the number of processes and connections grows with the input",
        "Task.async_stream(items, &work/1, max_concurrency: 8, timeout: 15_000, on_timeout: :kill_task)",
        bad=[
            "urls |> Enum.map(&Task.async(fn -> fetch(&1) end)) |> Task.await_many()\n",
            "Enum.map(items, fn item ->\n  Task.async(fn -> process(item) end)\nend)\n",
            "tasks = for url <- urls, do: Task.async(fn -> Req.get!(url) end)\n",
            "for id <- ids do\n  Task.Supervisor.async_nolink(MyApp.TaskSup, fn -> sync(id) end)\nend\n",
        ],
        good=[
            "Task.Supervisor.async_stream_nolink(MyApp.TaskSup, urls, &fetch/1, max_concurrency: 8, timeout: 15_000)\n",
            "task = Task.async(fn -> compute() end)\nTask.await(task, 5_000)\n",
            "[:users, :orders] |> Enum.map(fn t -> Task.async(fn -> count(t) end) end) |> Task.await_many()\n",
        ]),
    _rule(
        "ex-process-sleep-in-handler", "P9", "check", sleep_in_handler,
        "A sleep inside a callback or a request handler: this process answers nobody until it ends",
        "Process.send_after(self(), :retry, 1_000) and handle_info(:retry, state); an Oban job for later work",
        bad=[
            'def handle_event("save", _params, socket) do\n  Process.sleep(1000)\n  {:noreply, socket}\nend\n',
            "def handle_call(:retry, _from, state) do\n  Process.sleep(1_000)\n  {:reply, :ok, state}\nend\n",
            "def create(conn, params) do\n  Process.sleep(500)\n  json(conn, %{ok: true})\nend\n",
            "def handle_info(:poll, state) do\n  case fetch() do\n    :empty -> :timer.sleep(5_000)\n    x -> work(x)\n  end\n\n  {:noreply, state}\nend\n",
        ],
        good=[
            "def handle_call(:retry, _from, state) do\n  Process.send_after(self(), :do_retry, 1_000)\n  {:reply, :ok, state}\nend\n",
            "def wait_in_script do\n  Process.sleep(100)\nend\n",
            "def handle_cast(:go, state) do\n  Task.start(fn -> Process.sleep(100); ping() end)\n  {:noreply, state}\nend\n",
        ]),
    {
        "id": "ex-length-empty-check",
        "rule": "P2",
        "level": "check",
        "langs": ["elixir", "heex"],
        "view": "code",
        "pattern": (r"(?<![\w.])(?:length|Enum\.count)\((?:[^()\n]|\([^()\n]{0,60}\)){1,80}\)\s*(?:===?\s*0|!==?\s*0|>\s*0|<\s*1|>=\s*1)(?![\w.])"
                    r"|\|>\s*(?:length|Enum\.count)\(\)\s*(?:===?|!==?|>)\s*0(?![\w.])"),
        "message": "The whole list is counted only to learn whether it is empty",
        "fix": "list == [] or list != []; in function heads [] and [_ | _]; Enum.empty?/1 for other enumerables",
        "ref": REF,
        "bad": [
            "if length(items) > 0, do: process(items)\n",
            "def empty?(xs) when length(xs) == 0, do: true\n",
            "if Enum.count(cart.items) == 0, do: :empty\n",
            "if length(Map.get(m, :rows, [])) >= 1, do: :ok\n",
            "empty = orders |> length() == 0\n",
        ],
        "good": [
            "if items != [], do: process(items)\n",
            "def empty?([]), do: true\n",
            "if length(items) > 10, do: :too_many\n",
            "if String.length(name) == 0 or length(xs) > 0.5, do: :error\n",
        ],
    },
    _rule(
        "ex-list-append-in-reduce", "P2", "check", append_in_loop,
        "acc ++ [item] copies the whole list for each element: O(n^2) in total",
        "[item | acc] in the loop and Enum.reverse(acc) once at the end; or Enum.map / Enum.flat_map",
        bad=[
            "Enum.reduce(items, [], fn x, acc ->\n  acc ++ [transform(x)]\nend)\n",
            "Enum.reduce(items, [], fn x, acc -> acc ++ [x] end)\n",
            "items\n|> Enum.reduce(%{ok: [], bad: []}, fn i, state ->\n  %{state | ok: state.ok ++ [i]}\nend)\n",
            "defp loop([h | t], out), do: loop(t, out ++ [h * 2])\n",
        ],
        good=[
            "items |> Enum.reduce([], fn x, acc -> [transform(x) | acc] end) |> Enum.reverse()\n",
            "header ++ [footer]\n",
            "Enum.reduce(items, %{}, fn x, acc -> Map.put(acc, x.id, base ++ [x]) end)\n",
        ]),
    _rule(
        "ex-http-no-timeout", "P11", "check", http_no_timeout,
        ":httpc waits forever by default, and this request sets no timeout",
        ":httpc.request(:get, req, [timeout: 5_000, connect_timeout: 3_000], []); with Req: receive_timeout: 5_000",
        bad=[
            ":httpc.request(:get, {~c\"https://example.com\", []}, [], [])\n",
            ":httpc.request(~c\"https://example.com/health\")\n",
            "Req.get(url, receive_timeout: :infinity)\n",
            "HTTPoison.get(url, [], recv_timeout: :infinity)\n",
        ],
        good=[
            "Req.get(url, receive_timeout: 5_000, request_timeout: 15_000)\n",
            "HTTPoison.post(url, body, headers, timeout: 3_000, recv_timeout: 5_000)\n",
            ":httpc.request(:get, {~c\"https://example.com\", []}, [timeout: 5_000], [])\n",
            "Req.get(url)\n",
            "def get(url) do\n  opts = [timeout: 5_000, ssl: ssl()]\n  :httpc.request(:get, {url, []}, opts, [])\nend\n",
        ]),
]
