#!/usr/bin/env python3
"""PHP tripwires for self_check.py (language keys: php, and html for .twig).

Contract: README.md.
Test alone:  python3 scripts/self_check.py --self-test --pack php
Exit codes (through the engine): 0 = clean, 1 = FIX findings, 2 = usage / I/O error.

How the S rules decide: _pieces() reads one PHP expression as literal text plus
variables, _Facts knows how each variable of the file is filled (cast, escaped,
allowlisted, taken from the request). A rule fires on a variable that reaches a
sink and for which the file shows no cast, escape or allowlist.
"""
from __future__ import annotations

import re

REF = "references/lang/php.md"

# --- request input ---------------------------------------------------------
_SUPER = r"\$_(?:GET|POST|REQUEST|COOKIE)\b"
# $request->name reads an input field in Laravel; these members are not input.
_NOT_FIELD = (
    r"(?:user|session|files?|attributes|server|headers|cookies|query|request|correlation_?id|request_?id|method|path|route|ip"
    r"|validated|safe)"
)
_REQ = (
    r"(?:\$_(?:GET|POST|REQUEST|COOKIE)\s*\["
    r"|\$_SERVER\s*\[\s*['\"](?:HTTP_|REQUEST_URI|QUERY_STRING|PHP_SELF|PATH_INFO)"
    r"|\$(?:this->)?request->(?:input|query|post|get|cookie|header|string|json|route|all)\s*\("
    r"|\$(?:this->)?request->(?:query|request|cookies|headers)->get\s*\("
    r"|\$(?:this->)?request->(?!" + _NOT_FIELD + r"\b)[a-z_]\w{0,60}\b(?!\s{0,3}(?:\(|->|\?->))"
    r"|(?<![\w>:$])request\s*\(\s*['\"]"
    r"|(?<![\w>:$])request\s*\(\s*\)->(?:input|query|post|get|cookie|header|all)\s*\("
    r"|\b(?:Request|Input)::(?:input|get|query|post)\s*\()"
)
_PASS = (
    r"(?:\\?(?:trim|ltrim|rtrim|stripslashes|urldecode|rawurldecode|strtolower|strtoupper|ucfirst|nl2br|strip_tags|addslashes"
    r"|html_entity_decode|base64_decode|mb_strtolower|mb_strtoupper)\s*\(\s*|\(\s*string\s*\)\s*)"
)
_REQ_START = re.compile(r"^[\s({@]{0,8}" + _PASS + r"{0,4}" + _REQ)
_REQ_ANY = re.compile(_REQ)
_REQ_ALL = re.compile(
    r"^\s*(?:(?:\$(?:this->)?request|(?<![\w>:$])request\s*\(\s*\))->(?:all|input|post|query|except|toArray)\s*\(|"
    r"\b(?:Request|Input)::all\s*\(|\$_(?:POST|GET|REQUEST)\s*$)"
)
_REQ_ALL_ONE = re.compile(r"->(?:input|post|query)\s*\(\s*[^)\s]")      # one named field, not all of them

# --- reading an expression -------------------------------------------------
_HEREDOC = re.compile(r"<<<[ \t]*(['\"]?)(\w+)\1[ \t]*\n")
_DQ_TEXT = re.compile(r"[^\"\\{$]+")
_DQ_VAR = re.compile(r"\$\w+(?:\[[^\]\s\"]{0,60}\]|\??->\w+)?|\$\{\w[^}\"]{0,60}\}")
_CODE_TEXT = re.compile(r"[^\s'\"`()\[\]{},;.?:<]+")
_CAST = re.compile(r"\(\s*(?:int|integer|float|double|bool|boolean)\s*\)")


class _Var(str):
    """The text of a variable expression that knows its offset in the source."""
    at = 0


def _var_at(text, at):
    var = _Var(text)
    var.at = at
    return var


def _dq_pieces(src, i, end, out):
    """Read interpolated text from i up to `end` (an offset) or, when end is
    None, up to the closing quote. Returns the offset after it."""
    n = len(src) if end is None else end
    buf = []
    while i < n:
        m = _DQ_TEXT.match(src, i, n)
        if m:
            buf.append(m.group())
            i = m.end()
            continue
        ch = src[i]
        if ch == "\\":
            buf.append(src[i + 1:i + 2])
            i += 2
            continue
        if ch == '"':
            if end is None:
                i += 1
                break
            buf.append(ch)
            i += 1
            continue
        var = None
        if ch == "{" and src[i + 1:i + 2] == "$":
            close = src.find("}", i, min(n, i + 200))
            if close > 0:
                var, nxt = src[i + 1:close], close + 1
        elif ch == "$":
            m = _DQ_VAR.match(src, i, n)
            if m and not m.group()[1:2].isdigit():
                var, nxt = m.group(), m.end()
        if var is None:
            buf.append(ch)
            i += 1
            continue
        out.append(("s", "".join(buf)))
        buf = []
        out.append(("v", _var_at(var, i)))
        i = nxt
    out.append(("s", "".join(buf)))
    return i


def _skip_string(src, i):
    """Offset after the string literal that starts at i."""
    q = src[i]
    n = len(src)
    j = i + 1
    while j < n:
        if src[j] == "\\":
            j += 2
            continue
        if src[j] == q:
            return j + 1
        j += 1
    return n


def _pieces(src, pos, limit=6000):
    """Read one expression from pos to the "," ";" or closing bracket that ends
    it. Returns ([("s", literal text) | ("v", variable expression)], end)."""
    out = []
    src = src[:pos + limit] if len(src) > pos + limit else src
    n = len(src)
    depth = 0
    i = pos
    while i < n:
        ch = src[i]
        if ch in " \t\n":
            i += 1
        elif ch == "'":
            j = _skip_string(src, i)
            out.append(("s", src[i + 1:j - 1].replace("\\'", "'")))
            i = j
        elif ch == '"':
            i = _dq_pieces(src, i + 1, None, out)
        elif ch == "<" and src.startswith("<<<", i):
            m = _HEREDOC.match(src, i)
            if m is None:
                i += 3
                continue
            stop = re.compile(r"^[ \t]*" + m.group(2) + r"\b", re.M).search(src, m.end())
            end = stop.start() if stop else n
            if m.group(1) == "'":
                out.append(("s", src[m.end():end]))
            else:
                _dq_pieces(src, m.end(), end, out)
            i = stop.end() if stop else n
        elif ch == "(":
            m = _CAST.match(src, i)
            if m:
                j = _operand_end(src, m.end(), n)
                out.append(("v", _var_at(src[i:j], i)))
                i = j
            else:
                depth += 1
                i += 1
        elif ch == ")":
            if depth == 0:
                break
            depth -= 1
            i += 1
        elif ch in ",;]}" or src.startswith("?>", i):
            break
        elif ch == "." and not src.startswith("...", i):
            i += 1
        elif ch == "?" and src[i + 1:i + 2] == "?":
            i += 2
        elif ch == "?":
            # the condition of a ternary is not part of the value
            while out and out[-1][0] == "v":
                out.pop()
            i += 1
        elif ch == ":":
            i += 1
        else:
            j = _operand_end(src, i, n)
            if j == i:
                j += 1
            out.append(("v", _var_at(src[i:j], i)))
            i = j
    return out, i


def _operand_end(src, i, n):
    """End of one operand: up to a top-level . , ; ? : or closing bracket."""
    depth = 0
    while i < n:
        ch = src[i]
        if ch in "'\"":
            i = _skip_string(src, i)
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                return i
            depth -= 1
        elif depth == 0:
            if ch in ",;":
                return i
            if ch == ".":
                if src.startswith("...", i):
                    i += 3
                    continue
                return i
            if ch == "?":
                if src.startswith("?->", i):
                    i += 3
                    continue
                return i
            if ch == ":":
                if src.startswith("::", i):
                    i += 2
                    continue
                return i
        m = _CODE_TEXT.match(src, i, n)
        i = m.end() if m else i + 1
    return n


_CONVERSION = re.compile(r"%(?:\d+\$)?[-+ 0]?\d*(?:\.\d+)?([a-zA-Z%])")


def _sprintf_pieces(args):
    """The text that sprintf(args) builds; None when the format is not a literal."""
    parts = _args(args, 14)
    fmt, _end = _pieces(parts[0], 0)
    if not any(k == "s" and "%" in v for k, v in fmt):
        return None
    out = []
    nth = 1
    for kind, val in fmt:
        if kind == "v":
            out.append((kind, val))
            continue
        pos = 0
        for m in _CONVERSION.finditer(val):
            out.append(("s", val[pos:m.start()]))
            pos = m.end()
            if m.group(1) == "%":
                continue
            if m.group(1) in "sS" and nth < len(parts):
                out.append(("v", parts[nth].strip()))
            else:
                out.append(("s", "0"))                 # %d and %f print a number
            nth += 1
        out.append(("s", val[pos:]))
    return out


def _args(text, most=8):
    """Offsets where the top-level arguments of an argument text start."""
    out = [0]
    i = 0
    n = len(text)
    depth = 0
    while i < n and len(out) < most:
        ch = text[i]
        if ch in "'\"":
            i = _skip_string(text, i)
            continue
        if ch == "<":
            m = _HEREDOC.match(text, i)
            if m:
                stop = re.compile(r"^[ \t]*" + m.group(2) + r"\b", re.M).search(text, m.end())
                i = stop.end() if stop else n
                continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth <= 0:
            out.append(i + 1)
        m = _CODE_TEXT.match(text, i)
        i = m.end() if m else i + 1
    return [text[a:(out[k + 1] - 1 if k + 1 < len(out) else n)] for k, a in enumerate(out)]


# --- what the file shows about a variable ----------------------------------
_ASSIGN = re.compile(r"(?<![\w$])\$(\w+)[ \t]*(\.|\?\?)?=(?![=>~])[ \t]*")
_PROP_ASSIGN = re.compile(r"->(\w+)[ \t]*=(?![=>~])[ \t]*")
_TYPED = re.compile(r"(?<![\w$])\??(?:int|float|bool)[ \t]+&?\$(\w+)")
_CHECKED = re.compile(
    r"\b(?:in_array|array_key_exists|is_numeric|ctype_\w+|filter_var|method_exists)\s*\(\s*(?:\(string\)\s*)?\$(\w+)"
    r"|\bpreg_match\s*\([^;\n]{1,120}?,\s*\$(\w+)"
    r"|\bisset\s*\(\s*(?:\$|self::|static::)\$?\w+\[\$(\w+)\]"
    r"|\bmatch\s*\(\s*\$(\w+)\s*\)|\bswitch\s*\(\s*\$(\w+)\s*\)"
)
_LITERAL_LOOP = re.compile(r"\bforeach\s*\(\s*(?:\[|array\(|range\()[^;{]{0,400}?\bas\s+(?:\$\w+\s*=>\s*)?\$(\w+)")
_SAFE_CALL = re.compile(
    r"^[\s@]*(?:"
    r"\((?:int|integer|float|double|bool|boolean)\)"
    r"|\\?(?:intval|floatval|absint|count|sizeof|strlen|mb_strlen|time|microtime|date|gmdate|mktime|strtotime|round|floor|ceil|abs"
    r"|number_format|random_int|bin2hex|md5|sha1|hash|crc32|uniqid|getmypid|esc_sql|dechex|ip2long|str_repeat|array_fill"
    r"|mysqli_real_escape_string|pg_escape_\w+|mysql_real_escape_string|escapeshellarg|escapeshellcmd|sys_get_temp_dir|tempnam"
    r"|htmlspecialchars|htmlentities|urlencode|rawurlencode|realpath|basename|now|today)\s*\("
    r"|(?:Carbon|DateTime|Str::uuid|Str::slug)\b"
    r"|\$[\w>-]{1,60}->(?:quote\w*|escape\w*|real_escape_string|getTable\w*|getTableName|getKeyName|toSql|format|getPid|getTimestamp|wrap\w*)\s*\("
    r")", re.I
)
_CAST_ANYWHERE = re.compile(
    r"\b(?:intval|floatval|escapeshellarg|escapeshellcmd|real_escape_string|pg_escape_\w+|esc_sql|quoteIdentifier|FILTER_VALIDATE_INT"
    r"|FILTER_VALIDATE_FLOAT|array_fill|array_flip)\b|->quote\s*\("
)
_LOOKUP = re.compile(r"^\s*(?:(?:self|static|[A-Z]\w*)::)?\$?(?!_)\w+(?:->\w+)?\s*\[\s*\$[^\]\n]{1,60}\]")
_MARKS = re.compile(r"['\"]\s*(?:\?|%[sd])\s*,?\s*['\"]")
_STRINGS = re.compile(r"'(?:\\.|[^'\\\n]){0,300}'|\"(?:\\.|[^\"\\$\n]){0,300}\"")


class _Facts(object):
    """How the variables of one file are filled."""

    def __init__(self, ctx):
        self.code = ctx.code
        self.rhs = {}
        for rx in (_ASSIGN, _PROP_ASSIGN):
            for m in rx.finditer(ctx.nostr):
                self.rhs.setdefault(m.group(1), []).append(m.end())
        self.good = set(_TYPED.findall(ctx.nostr))
        self.checked = set()
        for m in _CHECKED.finditer(ctx.code):
            self.checked.update(g for g in m.groups() if g)
        self.checked.update(_LITERAL_LOOP.findall(ctx.code))
        self._safe = {}
        self._req = {}

    def _right(self, name):
        for pos in self.rhs.get(name, ())[:12]:
            stop = self.code.find(";", pos, pos + 400)
            yield self.code[pos:stop if stop > 0 else pos + 400]

    def safe(self, name):
        """Every assignment in the file is a cast, an escape, a constant or an
        allowlist lookup."""
        if name in self.good or name in self.checked:
            return True
        known = self._safe.get(name)
        if known is None:
            rights = list(self._right(name))
            known = self._safe[name] = bool(rights) and all(self._safe_right(r) for r in rights)
        return known

    @staticmethod
    def _safe_right(right):
        if _SAFE_CALL.match(right) or _LOOKUP.match(right) or _CAST_ANYWHERE.search(right) or _MARKS.search(right):
            return True
        if re.search(r"^\s*match\s*\(|\bin_array\s*\(|\barray_key_exists\s*\(|\bisset\s*\([^)\n]{1,60}\[\$", right):
            return True
        rest = _STRINGS.sub(" ", right)
        cut = re.search(r"(?<!\?)\?(?![?-])", rest)
        if cut:
            rest = rest[cut.end():]
        return "$" not in rest and "request" not in rest and "(" not in rest

    def from_request(self, name):
        """The first request read that fills $name ("" when there is none, or
        when the file checks or converts the value)."""
        known = self._req.get(name)
        if known is None:
            known = ""
            if name not in self.good and name not in self.checked:
                rights = list(self._right(name))
                hits = [r for r in rights if _REQ_START.match(r)]
                if hits and len(hits) == len(rights) and not any(_CAST_ANYWHERE.search(r) for r in rights):
                    known = hits[0]
            self._req[name] = known
        return known


_LAST = [None, None]


def _facts(ctx):
    """The facts of this file; the rules of one file run one after the other."""
    if _LAST[0] is not ctx:
        _LAST[0], _LAST[1] = ctx, _Facts(ctx)
    return _LAST[1]


_VAR = re.compile(r"^[\s@&]*\$(\w+)")
_PROP = re.compile(r"^[\s@&]*\$\w+(?:\??->\w+){0,3}\??->(\w+)\s*$")
_SAFE_PROP = re.compile(r"(?:^|_)(?:table|prefix|posts|users|options|\w*meta|terms|comments|blogs)$", re.I)
# Fragments of SQL that a query builder composes: their own text is judged where it is built.
_FRAGMENT = re.compile(
    r"(?:table|tbl|prefix|place_?holders?|marks?|binds?|bindings?|sql|query|where|conditions?|conds?|clauses?|joins?|columns?|cols?"
    r"|fields?|selects?|sets?|alias|schema|database|db_?name|sub|expr\w*|statement|extra|in|values)\d*$", re.I
)


def _unsafe(expr, facts):
    """True when the expression carries data that nothing in the file converts."""
    if "$" not in expr and not _REQ_START.match(expr):
        return False
    if _REQ_START.match(expr):
        return True
    if _SAFE_CALL.match(expr) or _CAST_ANYWHERE.search(expr) or _MARKS.search(expr) or _LOOKUP.match(expr):
        return False
    m = _PROP.match(expr)
    if m:
        return not (_SAFE_PROP.search(m.group(1)) or _FRAGMENT.search(m.group(1)) or facts.safe(m.group(1)))
    names = re.findall(r"\$(\w+)", expr)[:6]
    return any(nm != "this" and not facts.safe(nm) for nm in names) if names[1:] or names[:1] != ["this"] else True


def _name(expr):
    """The last plain name of a variable expression: $a->b -> b, $a['b'] -> a."""
    m = _PROP.match(expr)
    if m:
        return m.group(1)
    m = _VAR.match(expr)
    return m.group(1) if m else ""


# --- check: S1 SQL ---------------------------------------------------------
_SQL_START = re.compile(
    r"(?:\"|'|<<<[ \t]*['\"]?\w+['\"]?[ \t]*\n)\s{0,80}\(?\s{0,20}(?:SELECT|INSERT|REPLACE|UPDATE|DELETE|WITH)\s", re.I
)
_SQL_SHAPE = re.compile(
    r"^\s{0,200}(?:\(\s{0,20})?(?:SELECT\s[\s\S]{1,3000}?\sFROM\s|INSERT\s+(?:IGNORE\s+)?INTO\s|REPLACE\s+INTO\s|UPDATE\s+\S+\s+(?:\w+\s+)?SET\s"
    r"|DELETE\s+(?:\w+\s+)?FROM\s|WITH\s+\w+\s+AS\s)", re.I
)
_SQL_PART = re.compile(r"\$\w{0,30}(?:sql|query|qry|where|conditions?|conds?)\w{0,10}[ \t]*(\[\]|\.)?[ \t]*=(?![=>~])[ \t]*(?=['\"])", re.I)
_SQL_PART_SHAPE = re.compile(
    r"^\s*(?:(?:AND|OR|WHERE|ORDER\s+BY|GROUP\s+BY|HAVING|LIMIT|SET|VALUES|FROM)\s|\(?\s*[\w.`]+\s*(?:=|<>|!=|[<>]=?|LIKE|IN)\s*\(?')"
)
_RAW_CALLEE = (
    r"\bDB::(?:select|selectOne|insert|update|delete|statement|unprepared|raw)"
    r"|(?:->|::)(?:where|orWhere|having|orHaving|orderBy|select|groupBy|from)Raw"
    r"|->(?:createQuery|createNativeQuery|executeQuery|executeStatement|unprepared)"
    r"|->(?:query|exec|prepare|get_results|get_var|get_row|get_col|multi_query|real_query)"
    r"|(?<![\w>:$])(?:mysqli_query|mysqli_multi_query|pg_query|pg_send_query)"
)
_RAW_ONLY = re.compile(r"Raw$|::raw$")
_VALUE_BEFORE = re.compile(
    r"(?:=|<>|!=|<|>|\bLIKE|\bIN\s*\(|\bBETWEEN|\bBETWEEN\s+\S+\s+AND|\bVALUES\s*\((?:[^()]|\([^()]*\)){0,2000}?,?)\s*$", re.I
)
_QUOTED_NAME = re.compile(r"\bAS\s*['\"]$|(?:\bFROM|\bJOIN|\bINTO|\bUPDATE|\bTABLE|\.)\s*\"$", re.I)
_ORDER_BEFORE = re.compile(r"\b(?:ORDER|GROUP)\s+BY\s+[\w.,`\s\x01]{0,200}$|\b(?:LIMIT|OFFSET)\s+(?:\x01\s*,\s*|\d+\s*,\s*)?$", re.I)
_NOT_SQL_LINE = re.compile(r"\bLog::|\blogger\b|\berror_log\b|\bthrow\s+new\b|->(?:info|debug|error|warning|comment|line)\s*\(")


def _sql_slot(before, after):
    """"value", "order" or "" for the place of a variable in SQL text."""
    tail = before[-2400:]
    if re.search(r"'\$[.\[][\w.\"\[]{0,60}$", tail):
        return ""                                       # inside a JSON path: '$.name."th"'
    quotes = tail.count("'") - tail.count("\\'")
    if quotes % 2 == 1:
        return "" if _QUOTED_NAME.search(tail) else "value"
    if (tail.count('"') % 2) == 1 and re.search(r"[=<>(,\s]\"%?$", tail):
        return "" if _QUOTED_NAME.search(tail) else "value"
    if after[:1] in (".", "`", "_") or tail[-1:] in ("`", ".", "_"):
        return ""
    if _VALUE_BEFORE.search(tail):
        return "value"
    if _ORDER_BEFORE.search(tail):
        return "order"
    return ""


def _sql_verdict(pieces, facts, raw_callee, statement=True):
    """(slot, offset of the variable) of the worst place that unconverted data
    has in this SQL expression, or None."""
    text = "".join(p[1] if p[0] == "s" else "\x01" for p in pieces)
    if statement and not _SQL_SHAPE.match(text):
        if not (raw_callee and _RAW_ONLY.search(raw_callee)):
            return None
    if statement and not raw_callee and re.match(r"\s*[A-Z][a-z]", text):
        return None                                    # "Update ..." and "Select ..." are prose
    order = None
    before = ""
    for k, (kind, val) in enumerate(pieces):
        if kind == "s":
            before += val
            continue
        after = pieces[k + 1][1] if k + 1 < len(pieces) and pieces[k + 1][0] == "s" else ""
        slot = _sql_slot(before, after)
        if not slot and raw_callee and _RAW_ONLY.search(raw_callee) and _REQ_START.match(val):
            slot = "value"
        if raw_callee and "orderBy" in raw_callee and not slot and not re.search(r"[(,'\w]\s*$", before.strip() or " "):
            slot = "order"
        if slot and _unsafe(val, facts):
            name = _name(val)
            if slot == "value" and re.search(r"\(\s*$", before) and _FRAGMENT.search(name):
                pass                                    # IN ($placeholders)
            elif slot == "value":
                return slot, getattr(val, "at", 0)
            elif order is None and (_REQ_START.match(val) or facts.from_request(name) or re.search(
                    r"sort|order|dir|column|field|limit|offset", name, re.I)):
                order = slot, getattr(val, "at", 0)
        before += "\x01"
    return order


def _sql_sites(ctx):
    """(line, verdict) for each SQL text of the file that data is spliced into."""
    if "$" not in ctx.code:
        return
    facts = _facts(ctx)
    seen = set()
    code = ctx.code
    for line, callee, args in ctx.calls(_RAW_CALLEE, "code"):
        if "->prepare" in args and "$wpdb" in args:
            continue
        callee = callee.strip()
        text = _args(args, 3)
        first = text[1] if re.match(r"(?:mysqli|pg)_", callee) and len(text) > 1 else text[0]
        if "$" not in first and "request" not in first:
            continue
        found = _sql_verdict(_pieces(first, 0)[0], facts, callee)
        if found:
            hit = (line + args[:args.find(first) + found[1]].count("\n"), found[0])
            if hit not in seen:
                seen.add(hit)
                yield hit
    if "sprintf" in ctx.nostr:
        for line, _callee, args in ctx.calls(r"(?<![\w>:$-])\\?sprintf", "code"):
            pieces = _sprintf_pieces(args) if "$" in args else None
            found = _sql_verdict(pieces, facts, "") if pieces else None
            if found and (line, found[0]) not in seen:
                seen.add((line, found[0]))
                yield line, found[0]
    done = 0
    for m in _SQL_START.finditer(code):
        if m.start() < done or ctx.nostr[m.start()] == " ":
            continue
        line = ctx.line_of(m.start())
        pieces, done = _pieces(code, m.start())
        found = _sql_verdict(pieces, facts, "")
        if found and not _NOT_SQL_LINE.search(ctx.code_lines[line - 1]):
            hit = (ctx.line_of(found[1]), found[0])
            if hit not in seen:
                seen.add(hit)
                yield hit
    for m in _SQL_PART.finditer(code):
        if m.start() < done or ctx.nostr[m.start()] == " ":
            continue
        pieces, done = _pieces(code, m.end())
        text = "".join(p[1] if p[0] == "s" else "\x01" for p in pieces)
        if _SQL_PART_SHAPE.match(text):
            found = _sql_verdict(pieces, facts, "", statement=False)
            hit = (ctx.line_of(found[1]), found[0]) if found else None
            if hit and hit not in seen:
                seen.add(hit)
                yield hit


def sql_values(ctx):
    """S1: data in a value position of an SQL string."""
    for line, verdict in _sql_sites(ctx):
        if verdict == "value":
            yield line, None


_ORDER_BY = r"(?:->|::)(?:orderBy|orderByDesc|latest|oldest|groupBy|reorder)"


def sql_order(ctx):
    """S1: ORDER BY / GROUP BY / LIMIT text or a column name taken from data."""
    seen = set()
    for line, verdict in _sql_sites(ctx):
        if verdict == "order":
            seen.add(line)
            yield line, None
    facts = None
    for line, _callee, args in ctx.calls(_ORDER_BY, "code"):
        if line in seen or ("$" not in args and "request" not in args):
            continue
        facts = facts or _facts(ctx)
        first = _args(args, 2)[0].strip()
        m = _VAR.match(first)
        if _REQ_START.match(first) or (m and first == "$" + m.group(1) and facts.from_request(m.group(1))):
            seen.add(line)
            yield line, "orderBy() / groupBy() column name taken from the request without an allowlist"


# --- check: S1 commands ----------------------------------------------------
_CMD_CALLEE = (
    r"(?<![\w>:$-])\\?(?:system|exec|shell_exec|passthru|popen|proc_open)"
    r"|\bProcess::(?:fromShellCommandline|run|start)|\bProcess::(?:timeout|path|env|forever|quietly)\([^()]{0,80}\)->(?:run|start)"
)
_TICK = re.compile(r"`([^`\n]{1,400})`")
_CMD_SAFE_NAME = re.compile(r"(?:^|_)(?:pid|port|bin|exe|binary|executable|php|null|redirect|cmd|command(?:_?line)?)$|(?:stty|umask)\w{0,10}$|(?:Bin|Binary|Executable|Pid)$", re.I)


def _cmd_unsafe(pieces, facts, code=None):
    if len(pieces) == 1 and pieces[0][0] == "v":
        val = pieces[0][1]
        if re.match(r"^\s*\\?sprintf\s*\(", val):
            pieces = _sprintf_pieces(val[val.find("(") + 1:].rstrip()[:-1]) or []
        elif not _REQ_START.match(val):
            return False                               # a command from elsewhere: nothing is spliced in here
    for kind, val in pieces:
        if kind == "v" and _unsafe(val, facts) and "escapeshell" not in val and (
                _REQ_START.match(val) or not _CMD_SAFE_NAME.search(_name(val))):
            return True
        m = re.match(r"^\s*\$(\w+)\s*$", val) if kind == "v" and code else None
        for pos in facts.rhs.get(m.group(1), ())[:12] if m else ():
            if _cmd_unsafe(_pieces(code, pos)[0], facts):
                return True
    return False


def command_injection(ctx):
    """S1: data spliced into a string that a shell parses."""
    facts = None
    seen = set()
    for line, _callee, args in ctx.calls(_CMD_CALLEE, "code"):
        if "$" not in args and "request" not in args:
            continue
        first = _args(args, 2)[0].strip()
        if first.startswith(("[", "array(")):
            continue                                   # an argv array starts no shell
        facts = facts or _facts(ctx)
        m = re.match(r"^\$(\w+)$", first)
        if m:
            # The command was built before: judge its assignments.
            bad = bool(facts.from_request(m.group(1)))
            for pos in facts.rhs.get(m.group(1), ())[:12]:
                pieces, _end = _pieces(ctx.code, pos)
                if _cmd_unsafe(pieces, facts):
                    bad = True
        elif re.match(r"^\$\w+(?:->\w+)?$", first):
            bad = False
        else:
            bad = _cmd_unsafe(_pieces(first, 0)[0], facts, ctx.code)
        if bad and line not in seen:
            seen.add(line)
            yield line, None
    if ctx.rel.endswith(".blade.php") or "`" not in ctx.nostr:
        return
    for i, ln in enumerate(ctx.nostr_lines):
        m = _TICK.search(ln) if "`" in ln and "$" in ln else None
        if m is None or "<script" in ctx.text or not re.search(r"(?:^|[=(.,]|\breturn|\becho)\s*$", ln[:m.start()]):
            continue
        facts = facts or _facts(ctx)
        out = []
        _dq_pieces(m.group(1), 0, len(m.group(1)), out)
        if _cmd_unsafe(out, facts) and i + 1 not in seen:
            yield i + 1, "Backtick shell command contains a PHP variable: command injection"


# --- check: S1 eval, dynamic call, include ---------------------------------
def eval_code(ctx):
    """S1: eval() of text built at run time; assert() on a code string."""
    for line, callee, args in ctx.calls(r"(?<![\w>:$-])\\?(?:eval|create_function|assert)", "code"):
        if not re.search(r"\$[A-Za-z_]", args):
            continue
        if "assert" in callee:
            if re.match(r"^\s*(?:\"[^\"\n]{0,200}\$|'[^'\n]{0,80}\$\w[^'\n]{0,80}'\s*$)", args):
                yield line, "assert() on a string: PHP 7 runs it as code, PHP 8 never evaluates the condition"
        elif any(p[0] == "v" and "$" in p[1] for p in _pieces(args, 0)[0]) or "create_function" in callee:
            yield line, None


_DYN_CALL = re.compile(
    r"\bcall_user_func(?:_array)?\s*\(\s*(?:" + _REQ + r"|\$(\w+)\s*[,)])"
    r"|\bnew\s+(?:\$_(?:GET|POST|REQUEST|COOKIE)\s*\[|\$(\w+)\s*[(;])"
    r"|\$_(?:GET|POST|REQUEST|COOKIE)\s*\[[^\]\n]{1,40}\]\s*\("
    r"|->\{?\$_(?:GET|POST|REQUEST|COOKIE)\s*\["
    r"|->\$(\w+)\s*\(|(?<![\w>:$])\$(\w+)\s*\("
)


def dynamic_call(ctx):
    """S1: the request chooses the function, method or class."""
    if not _REQ_ANY.search(ctx.code):
        return
    facts = _facts(ctx)
    for i, ln in enumerate(ctx.code_lines):
        if "$" not in ln:
            continue
        for m in _DYN_CALL.finditer(ln):
            names = [g for g in m.groups() if g]
            if ctx.nostr_lines[i][m.start():m.start() + 1] == " " or (names and not facts.from_request(names[0])):
                continue
            yield i + 1, None
            break


_INCLUDE = re.compile(r"(?:^|[;{}(=:]|<\?php|\breturn|\bor\b|@)\s*(?:include|require)(?:_once)?\b(?!\s*=)", re.M)


def dynamic_include(ctx):
    """S1: include / require of a path that comes from the request."""
    if not _REQ_ANY.search(ctx.code):
        return
    facts = _facts(ctx)
    for m in _INCLUDE.finditer(ctx.nostr):
        for kind, val in _pieces(ctx.code, m.end())[0]:
            if kind == "v" and (_REQ_START.match(val) or (_VAR.match(val) and facts.from_request(_name(val)))):
                yield ctx.line_of(m.end() - 1), None
                break


# --- check: S8 mass assignment ---------------------------------------------
_WRITE_CALLEE = r"(?:->|::)(?:create|createQuietly|update|fill|forceFill|forceCreate|insert|insertGetId|firstOrCreate|updateOrCreate|make)|\bnew\s+[A-Z]\w*"
_WHOLE_ARRAY = re.compile(r"^\s*(?:\\?array_(?:merge|filter|replace)\s*\(|\[\s*(?:\.\.\.)?|collect\s*\(|\.\.\.)?\s*(.{0,200})", re.S)


_WRAPPER = re.compile(r"repositor|service|client|gateway|api", re.I)


def mass_assignment(ctx):
    """S8: the whole request body goes into a write on a model."""
    for line, wrapped in _mass_assignments(ctx):
        if not wrapped:
            yield line, None


def mass_assignment_wrapped(ctx):
    """S8: the whole request body goes to a repository, a service or an API client."""
    for line, wrapped in _mass_assignments(ctx):
        if wrapped:
            yield line, None


def _mass_assignments(ctx):
    """(line, True when the callee is not plainly a model)."""
    if "request" not in ctx.code.lower() and "$_POST" not in ctx.code:
        return
    facts = None
    for line, callee, args in ctx.calls(_WRITE_CALLEE, "code"):
        if re.search(r"Validator|Http::|Client|Resource|Exception|Response|Request\b|Event|Job|Mail|Notification|DTO|Dto|Data$", callee):
            continue
        parts = _args(args, 3)
        for arg in parts:
            plain = arg.strip()
            wrapped = plain.startswith(("array_", "\\array_", "[..."))
            body = _WHOLE_ARRAY.match(plain).group(1) if wrapped else plain
            hit = _REQ_ALL.match(body) and not _REQ_ALL_ONE.search(body[:80])
            if not hit and re.match(r"^\$\w+$", plain):
                facts = facts or _facts(ctx)
                rights = list(facts._right(plain[1:]))
                hit = len(rights) == 1 and _REQ_ALL.match(rights[0]) and not _REQ_ALL_ONE.search(rights[0][:80]) \
                    and not re.search(r"\)\s*->", rights[0])
            if hit and (callee.lstrip(":->") != "make" or "Hash" not in callee):
                if re.search(r"(?:->|::)make$", callee) and not re.search(r"\w", callee[:-6]):
                    continue
                text = ctx.nostr_lines[line - 1]
                at = text.find(callee.strip())
                owner = re.search(r"[\w$>:-]*$", text[:max(at, 0)]).group(0)
                yield line, bool(_WRAPPER.search(owner)) or ("->" in callee and len([p for p in parts if p.strip()]) > 1)
                break


# --- check: S3 ---------------------------------------------------------------
_PRINT = re.compile(r"(?<![\w>:$])(?:echo|print)\b(?!\s*=)|<\?=|(?<![\w>:$])(?:die|exit|printf)\s*\(")


def echo_request(ctx):
    """S3: a request value is printed as HTML without escaping."""
    if not _REQ_ANY.search(ctx.code):
        return
    facts = _facts(ctx)
    seen = set()
    for m in _PRINT.finditer(ctx.nostr):
        pos = m.end()
        for _i in range(6):
            pieces, end = _pieces(ctx.code, pos, 2000)
            for kind, val in pieces:
                if kind == "v" and re.search(r"(?:==|[<>]=?|&&|\|\|)", _STRINGS.sub("", val).replace("->", "")):
                    continue
                if kind == "v" and (_REQ_START.match(val) or (re.match(r"^\s*\$\w+\s*$", val) and facts.from_request(_name(val)))):
                    line = ctx.line_of(m.start())
                    if line not in seen:
                        seen.add(line)
                        yield line, None
                    break
            if ctx.code[end:end + 1] != ",":
                break
            pos = end + 1


_BLADE_RAW = re.compile(r"\{!!([^\n]{1,400}?)!!\}")
_BLADE_REQUEST = re.compile(r"^\s*(?:" + _REQ + r"|old\s*\()")
_BLADE_SAFE = re.compile(
    r"^\s*(?:(?:Form|Html|HTML|Js|Vite|Captcha|NoCaptcha|Recaptcha|Purifier|Purify|Breadcrumbs|Settings?|Lang|QrCode|SEO|SEOMeta|Str::(?:markdown|inline)\w*)\b\s*::"
    r"|(?:csrf_field|method_field|csrf_token|clean|purify|sanitize\w*|trans|trans_choice|__|e|nl2br\s*\(\s*e|route|url|asset|mix|config"
    r"|number_format|count|date|vite|link_to\w*|htmlspecialchars|intval|captcha\w*|paginate_links|theme\w*|do_shortcode)\s*\()"
    r"|->(?:links|render|fragment|scripts?|styles?|container|toSvg|appends|withQueryString)\s*\([^\n]{0,120}\)\s*$|^\s*\$(?:slot|attributes|chart\w*)\b"
)
_HEX_FLAGS = re.compile(r"JSON_HEX_TAG|,\s*(?:15|271|527|4194319)\b")      # 15 = the four JSON_HEX flags (compiled @json)
_BLADE_JSON = re.compile(r"^\s*json_encode\s*\(")


_BLADE_HELPER = re.compile(r"^\s*\w*(?:[Ll]abel|[Bb]adge|[Ii]con|[Bb]utton|[Hh]tml|[Ss]vg)\w*\s*\(")


def _blade_raw(ctx, want_request):
    facts = _facts(ctx) if "{!!" in ctx.code else None
    for i, ln in enumerate(ctx.code_lines):
        if "{!!" not in ln:
            continue
        for m in _BLADE_RAW.finditer(ln):
            expr = m.group(1).strip()
            if _BLADE_SAFE.search(expr) or _BLADE_HELPER.match(expr):
                continue
            from_req = _BLADE_REQUEST.match(expr) is not None
            if from_req != want_request:
                continue
            if not from_req:
                if _BLADE_JSON.match(expr):
                    if _HEX_FLAGS.search(expr):
                        continue
                elif not any(p[0] == "v" and "$" in p[1] and not _SAFE_CALL.match(p[1]) and not facts.safe(_name(p[1]))
                             for p in _pieces(expr, 0)[0]):
                    continue
            yield i + 1, None
            break


def blade_raw(ctx):
    """S3: {!! !!} prints a variable."""
    return _blade_raw(ctx, False)


def blade_raw_request(ctx):
    """S3: {!! !!} prints request data."""
    return _blade_raw(ctx, True)


_SCRIPT = re.compile(r"<script\b[^<]{0,300}?>|</script", re.I)


def json_in_script(ctx):
    """S3: json_encode() inside <script> without JSON_HEX_TAG."""
    if "json_encode" not in ctx.code or "<script" not in ctx.code.lower():
        return
    spans = []
    start = None
    for m in _SCRIPT.finditer(ctx.code):
        if m.group()[1] != "/":
            start = m.end() if start is None else start
        elif start is not None:
            spans.append((ctx.line_of(start), start, m.start()))
            start = None
    if not spans:
        return
    for m in re.finditer(r"(?<![\w>:$])json_encode\s*\(", ctx.code):
        if not any(a <= m.start() < b for _l, a, b in spans):
            continue
        args = ctx.code[m.end():m.end() + 600]
        close = args.find(";")
        if not _HEX_FLAGS.search(args[:close if close > 0 else 600]):
            yield ctx.line_of(m.start()), None


# --- check: S4 ---------------------------------------------------------------
_ALLOWED_CLASSES = re.compile(r"['\"]allowed_classes['\"]\s*=>\s*(?!true\b)|^\s*\$\w+\s*,\s*\$\w+\s*$")
_RAW_BODY = re.compile(r"php://input|\bgetallheaders\s*\(")


def _unserialize(ctx, want_request):
    facts = None
    for line, _callee, args in ctx.calls(r"(?<![\w>:$-])\\?unserialize", "code"):
        if "$" not in args and "input" not in args or _ALLOWED_CLASSES.search(args):
            continue
        facts = facts or _facts(ctx)
        m = _VAR.match(args)
        tainted = _REQ_ANY.search(args) or _RAW_BODY.search(args) or (m and facts.from_request(m.group(1)))
        if bool(tainted) == want_request:
            if not want_request and re.match(r"^\s*\\?serialize\s*\(", args):
                continue                               # deep copy
            yield line, None


def unserialize_request(ctx):
    """S4: unserialize() of request data."""
    return _unserialize(ctx, True)


def unserialize_other(ctx):
    """S4: unserialize() of stored data without allowed_classes."""
    return _unserialize(ctx, False)


# --- check: S5 / S6 / S15 ------------------------------------------------------
_DTD_FLAG = re.compile(r"(?<![\w'\"])LIBXML_(?:NOENT|DTDLOAD|DTDATTR|DTDVALID)\b(?!['\"])|\blibxml_disable_entity_loader\s{0,8}\(\s{0,8}false\s{0,8}\)", re.I)
_DOM_FLAG = re.compile(r"->(?:resolveExternals|substituteEntities)\s{0,8}=\s{0,8}true\b", re.I)


def xxe(ctx):
    """S4: the XML parser loads DTDs or expands entities."""
    parses = None
    for i, ln in enumerate(ctx.code_lines):
        if _DTD_FLAG.search(ln):
            yield i + 1, None
        elif _DOM_FLAG.search(ln):
            if parses is None:
                parses = ctx.has(r"->load(?:XML)?[ \t]*\(", "nostr")
            if parses:                                 # a document that is only built reads no input
                yield i + 1, None


_CLIENT_NAME = re.compile(r"getClientOriginalName\s*\(|\$_FILES\s*(?:\[[^\]\n]{1,60}\]\s*){1,3}\[\s*['\"](?:name|full_path)['\"]\s*\]|\$\w+\[\s*['\"]name['\"]\s*\]")
_NAME_CLEANED = re.compile(r"PATHINFO_EXTENSION|\bslug\s*\(|\bmd5\s*\(|\bsha1\s*\(|\bhash\s*\(|\bpreg_replace\s*\(|sanitize_file_name")
_STORE_CALLEE = r"(?<![\w>:$-])\\?move_uploaded_file|->(?:storeAs|storePubliclyAs|move|putFileAs)|\bStorage::putFileAs"


def upload_client_name(ctx):
    """S5: a file is stored under the name the client sent."""
    if "getClientOriginalName" not in ctx.code and "$_FILES" not in ctx.code:
        return
    facts = None
    for line, callee, args in ctx.calls(_STORE_CALLEE, "code"):
        parts = _args(args, 4)
        dest = " , ".join(parts[1:]) if "move_uploaded" in callee else args
        if len(parts) < 2 and "move" in callee:
            continue
        hit = _CLIENT_NAME.search(dest) and not _NAME_CLEANED.search(dest)
        if not hit:
            facts = facts or _facts(ctx)
            names = set(re.findall(r"\$(\w+)", dest))
            for _hop in range(2):
                for name in sorted(names):
                    rights = list(facts._right(name))
                    if any(_CLIENT_NAME.search(r) for r in rights) and not any(_NAME_CLEANED.search(r) for r in rights):
                        hit = True
                    names = names | set(x for r in rights[:3] for x in re.findall(r"\$(\w+)", r)[:4])
                if hit:
                    break
        if hit:
            yield line, None


_PATH_CALLEE = (
    r"(?<![\w>:$-])\\?(?:readfile|unlink|file_put_contents|file_get_contents|fopen|copy|rename|rmdir|scandir)"
    r"|\bresponse\s*\(\s*\)->(?:download|file)|\bResponse::(?:download|file)|\bFile::(?:get|delete|put|deleteDirectory)"
)
_URLISH = re.compile(r"(?:url|uri|link|endpoint|webhook|callback|target|href|image_src|remote)", re.I)
_CONTAINED = (r"\brealpath\s*\(|\bstr_starts_with\s*\(|\bbasename\s*\(", 6)


def _tainted_values(args, facts):
    """(position in the expression, expression) of each request value in args."""
    pieces = _pieces(args, 0)[0]
    solid = [p for p in pieces if p[0] == "v" or p[1].strip()]
    for k, (kind, val) in enumerate(solid):
        if kind != "v":
            continue
        if _REQ_START.match(val):
            yield k, val
        elif re.match(r"^\s*\$\w+\s*$", val):
            src = facts.from_request(_name(val))
            if src:
                yield k, src + " " + val


def path_from_request(ctx):
    """S5: a file function gets a path that contains a request value."""
    if not _REQ_ANY.search(ctx.code):
        return
    facts = _facts(ctx)
    for line, callee, args in ctx.calls(_PATH_CALLEE, "code"):
        first = _args(args, 3)
        for arg in first[:2] if re.search(r"copy|rename$", callee) else first[:1]:
            if re.match(r"^\s*(?:storage_path|public_path|base_path|app_path|resource_path)\s*\(", arg):
                arg = arg[arg.find("(") + 1:]
            hits = [v for k, v in _tainted_values(arg, facts) if k or not _URLISH.search(v)]
            if hits and not re.match(r"^\s*['\"]https?:", arg):
                yield line, None
                break


_FETCH_CALLEE = (
    r"(?<![\w>:$-])\\?(?:curl_init|curl_setopt|file_get_contents|fopen|copy|getimagesize|simplexml_load_file)"
    r"|\bHttp::(?:get|post|put|patch|delete|head)|\bHttp::\w+\([^()\n]{0,120}\)->(?:get|post|put|patch|delete|head)"
    r"|(?i:\$(?:this->)?(?:\w*client|http|guzzle))->(?:get|post|put|patch|delete|head|request|requestAsync|getAsync)"
)


def ssrf_request_url(ctx):
    """S6: the URL of an outbound request starts with a request value."""
    if not _REQ_ANY.search(ctx.code):
        return
    facts = _facts(ctx)
    for line, callee, args in ctx.calls(_FETCH_CALLEE, "code"):
        parts = _args(args, 4)
        url = parts[0]
        if "curl_setopt" in callee:
            if len(parts) < 3 or "CURLOPT_URL" not in parts[1]:
                continue
            url = parts[2]
        elif re.search(r"request(?:Async)?$", callee):
            if len(parts) < 2:
                continue
            url = parts[1]
        for k, val in _tainted_values(url, facts):
            if k == 0 and (_URLISH.search(val) or re.search(r"curl|Http::|->", callee)):
                yield line, None
            break


_REDIRECT_CALLEE = (
    r"(?<![\w>:$-])\\?header|\bredirect\s*\(\s*\)->(?:to|away)|(?<![\w>:$])redirect|\bRedirect::(?:to|away)"
    r"|\bnew\s+\\?(?:[A-Za-z]+\\)*RedirectResponse|\$this->redirect|->withRedirect|\bwp_redirect"
)
_LOCATION = re.compile(r"^\s*Location\s*:\s*$", re.I)


def open_redirect(ctx):
    """S15: the redirect target starts with a request value."""
    if not _REQ_ANY.search(ctx.code):
        return
    facts = _facts(ctx)
    for line, callee, args in ctx.calls(_REDIRECT_CALLEE, "code"):
        pieces = [p for p in _pieces(args, 0)[0] if p[0] == "v" or p[1].strip()]
        if callee.endswith("header"):
            if not pieces or pieces[0][0] != "s" or not _LOCATION.match(pieces[0][1]):
                continue
            pieces = pieces[1:]
        if not pieces or pieces[0][0] != "v":
            continue
        val = pieces[0][1]
        src = val if _REQ_START.match(val) else facts.from_request(_name(val)) if re.match(r"^\s*\$\w+\s*$", val) else ""
        if src and not re.search(r"HTTP_REFERER|REQUEST_URI|PHP_SELF", src):
            yield line, None


_ORIGIN = re.compile(r"HTTP_ORIGIN|header\s*\(\s*['\"]Origin['\"]|headers->get\s*\(\s*['\"]Origin['\"]", re.I)


def cors_reflect(ctx):
    """S15: Access-Control-Allow-Origin repeats the Origin header."""
    if "Access-Control-Allow-Origin" not in ctx.code or not _ORIGIN.search(ctx.code):
        return
    facts = _facts(ctx)
    for line, _callee, args in ctx.calls(r"(?<![\w>:$-])\\?header|->(?:header|set|withHeader|add)", "code"):
        if "Access-Control-Allow-Origin" not in args:
            continue
        tail = args[args.find("Access-Control-Allow-Origin"):]
        m = re.search(r"\$(\w+)", tail)
        if _ORIGIN.search(tail) or (m and m.group(1) not in facts.checked and any(_ORIGIN.search(r) for r in facts._right(m.group(1)))):
            yield line, None


def mail_headers(ctx):
    """S3: a request value inside the header argument of mail()."""
    if not _REQ_ANY.search(ctx.code):
        return
    facts = _facts(ctx)
    for line, _callee, args in ctx.calls(r"(?<![\w>:$-])\\?mail", "code"):
        parts = _args(args, 6)
        if len(parts) < 4:
            continue
        head = parts[3]
        m = re.match(r"^\s*\$(\w+)\s*$", head)
        texts = list(facts._right(m.group(1))) if m else [head]
        if any(True for t in texts for _hit in _tainted_values(t, facts)):
            yield line, None


# --- check: S10 weak random --------------------------------------------------
_WEAK_RAND = re.compile(r"(?<![\w>:$-])\\?(?:mt_rand|rand|uniqid|lcg_value|str_shuffle|array_rand|shuffle)\s*\(")
_SECRET_TARGET = re.compile(
    r"(?:^|_)(?:otp|passcode|nonce|salt|secret|token|password|passwd|csrf|api_?key"
    r"|(?:verification|verify|confirm|confirmation|reset|auth|sms|invite|activation|login|security|recovery|backup|access|pin|otp)_?code"
    r"|session_?(?:id|key)|(?:secret|signing|private|encryption|reset|activation|license)_?key)"
    r"(?:_?value|_?str|_?string|_?bytes|_?hex|_?hash|_?\d+)?$", re.I
)
_CAMEL_SECRET = re.compile(
    r"(?:(?<!Platform)(?<!End)(?<!Start)(?<!Separator)(?<!Page)Token|Password|Passwd|Secret|Nonce|Salt|Otp|OTP|Csrf|ApiKey|SessionId|VerificationCode|ResetCode|AuthCode|PinCode|ActivationCode)$"
)
_PHP_ASSIGN = re.compile(r"\$([A-Za-z_]\w*)(?:->([A-Za-z_]\w*))?\s*\.?=(?!=)")
_PHP_ARRAY_KEY = re.compile(r"['\"]([A-Za-z_]\w*)['\"]\s*(?:=>|\]\s*\.?=(?!=)|,)")
_PHP_FUNC = re.compile(r"\bfunction\s+([A-Za-z_]\w*)\s*\(")
_NEUTRAL = re.compile(r"^(?:str|string|result|res|ret|out|output|code|key|pass|value|rand\w*|chars?|id|text|final|generated\w*|index|n|i)$", re.I)
_OTP_RANGE = re.compile(r"(?:mt_)?rand\s*\(\s*(?:10{3,7}|1{4,8}|0)\s*,\s*9{4,8}\s*\)")


def _is_secret_name(name):
    return bool(_SECRET_TARGET.search(name) or _CAMEL_SECRET.search(name))


def secret_from_weak_random(ctx):
    """S10: rand / mt_rand / uniqid / str_shuffle builds a token, password, OTP, nonce or key."""
    lines = ctx.nostr_lines
    blocks = {}
    for i, line in enumerate(lines):
        m = _WEAK_RAND.search(line)
        if m is None or re.search(r"\bfunction\s+$", line[:m.start()]):
            continue
        stmt = line.rfind(";", 0, m.start()) + 1
        prefix = ctx.code_lines[i][stmt:m.start()]
        if not re.search(r"=|\breturn\b", prefix) and i:
            prefix = " ".join(s.strip() for s in ctx.code_lines[max(0, i - 3):i] if not s.rstrip().endswith((";", "{", "}"))) + " " + prefix
        names = [prop or var for var, prop in _PHP_ASSIGN.findall(prefix)[-2:]]
        names.extend(_PHP_ARRAY_KEY.findall(prefix)[-1:])
        if any(_is_secret_name(nm) for nm in names):
            yield i + 1, None
            continue
        if "code" in [nm.lower() for nm in names] and _OTP_RANGE.search(ctx.code_lines[i]):
            yield i + 1, None
            continue
        if names and not all(_NEUTRAL.match(nm) for nm in names):
            continue
        for j in range(i, max(-1, i - 40), -1):
            fm = _PHP_FUNC.search(lines[j])
            if fm is None:
                continue
            if _is_secret_name(fm.group(1)):
                if j not in blocks:
                    blocks[j] = ctx.block_after(j + 1)
                if blocks[j] and blocks[j][0] <= i + 1 <= blocks[j][1]:
                    yield i + 1, None
            break


# --- check: S10 ciphers ------------------------------------------------------
_BROKEN_CIPHER = re.compile(r"['\"](?:aes-?\d{3}-ecb|[a-z0-9]+-ecb|des(?:-[a-z0-9-]{2,12})?|rc4(?:-\d+)?|rc2(?:-[a-z0-9-]{2,8})?|bf(?:-[a-z]{3})?)['\"]", re.I)
_OPENSSL_CALL = r"(?<![\w>:$-])\\?openssl_(?:encrypt|decrypt)"
_FIXED_IV = re.compile(r"^\s*(?:['\"][^'\"$]{8,64}['\"]|\\?str_repeat\s*\(\s*(?:['\"][^'\"$]{1,6}['\"]|chr\s*\(\s*\d+\s*\))\s*,[^$]{1,60}\))\s*$")


def broken_cipher(ctx):
    """S10: mcrypt, ECB / DES / RC4, or a constant IV."""
    if "mcrypt_" not in ctx.nostr and "openssl_" not in ctx.nostr:
        return
    for i, ln in enumerate(ctx.nostr_lines):
        if "mcrypt_" in ln and re.search(r"(?<![\w>:$-])\\?mcrypt_[a-z_]+\s*\(", ln):
            yield i + 1, None
    facts = None
    seen = set()
    for line, callee, args in ctx.calls(_OPENSSL_CALL, "code"):
        parts = _args(args, 6)
        if len(parts) < 2 or line in seen:
            continue
        facts = facts or _facts(ctx)
        m = re.match(r"^\s*\$(\w+)\s*$|^\s*\$this->(\w+)\s*$|^\s*(?:self|static)::\$?(\w+)\s*$", parts[1])
        method = [parts[1]]
        if m:
            name = m.group(1) or m.group(2) or m.group(3)
            method = list(facts._right(name)) or re.findall(r"\bconst\s+(?:string\s+)?%s\s*=\s*([^;\n]{1,60})" % re.escape(name), ctx.code)[:2]
        if any(_BROKEN_CIPHER.search(t) for t in method):
            seen.add(line)
            yield line, None
        elif "encrypt" in callee and len(parts) > 4 and _FIXED_IV.match(parts[4]):
            seen.add(line)
            yield line, "openssl_encrypt() with a constant IV: equal plaintexts give equal ciphertexts"


# --- check: S11 / S16 ----------------------------------------------------------
_LOG_CALLEE = (
    r"\bLog::(?:channel\([^()\n]{0,60}\)->)?(?:debug|info|notice|warning|error|critical|alert|emergency)"
    r"|(?i:\$(?:this->)?\w*log(?:ger)?)->(?:debug|info|notice|warning|error|critical|log)|(?<![\w>:$-])error_log|(?<![\w>:$])logger"
)
_SECRET_WORD = r"(?:password|passwd|passphrase|secret|api_?key|private_?key|access_?token|refresh_?token|auth_?token|client_?secret|reset_?token|bearer_?token)"
_SECRET_VAR = re.compile(
    r"\$\w{0,40}" + _SECRET_WORD + r"(?!\w)|\$token(?!\w|\[|\??->(?!token|value|plain))|->\w{0,40}" + _SECRET_WORD + r"(?!\w)(?!\s*\()"
    r"|\[\s*['\"]\w{0,20}" + _SECRET_WORD + r"['\"]\s*\](?!\s*=)", re.I
)
_LOG_MASK = re.compile(r"\b(?:strlen|mb_strlen|mask\w*|redact\w*|md5|sha1|hash|isset|empty|substr|is_null|crc32)\s*\([^()\n]{0,120}\)|!\s*\$\w+", re.I)
_SQ_TEXT = re.compile(r"'(?:\\.|[^'\\\n]){0,400}'(?!\s*\])")


def log_secret(ctx):
    """S11: a password, token or the whole request body goes to the log."""
    for line, _callee, args in ctx.calls(_LOG_CALLEE, "code"):
        text = _LOG_MASK.sub(" ", _SQ_TEXT.sub("''", args))
        if re.search(r"\$(?:this->)?request->(?:all|post|input|getContent)\s*\(\s*\)|(?<![\w>:$])request\s*\(\s*\)->all\s*\(|\$_POST\s*(?:[,)\]]|$)", text):
            yield line, "The whole request body is logged: passwords, tokens and personal data end up in the log"
        elif _SECRET_VAR.search(text):
            yield line, None


_CATCH = re.compile(r"\bcatch\s*\(\s*([^()$]{1,200})\$(\w+)\s*\)\s*\{")
_BROAD = re.compile(r"(?:^|[\\|\s])(?:Exception|Throwable|Error|ErrorException|RuntimeException|PDOException|QueryException|mysqli_sql_exception|GuzzleException|RequestException|ClientException|DBALException)\b")
_LEAK_STMT = re.compile(
    r"^\s*(?:(?:echo|print|die|exit)\b|return\b[\s\S]{0,200}?(?:\bresponse\b|json\s*\(|JsonResponse|\bnew\s+Response|send\w*\s*\(|(?<!set)(?<!set_)(?<!add)(?<!log)error\w*\s*\(|abort\s*\(|respond\w*\s*\(|withErrors|->with\s*\()"
    r"|abort\s*\(|\$(?:this->)?res(?:ponse)?->(?:write|getBody|setContent|setData|end|json)\b|wp_send_json\w*\s*\()", re.I
)


def catch_leaks_exception(ctx):
    """S16: a broad catch sends the exception text to the client."""
    if ctx.has(r"^#!.{0,40}php|\bPHP_SAPI\b|\bphp_sapi_name\b|\bextends\s+\w*Command\b|\bSTDERR\b|APP_DEBUG|app\.debug", "raw"):
        return
    code = ctx.code
    nostr = ctx.nostr
    for m in _CATCH.finditer(nostr):
        if not _BROAD.search(m.group(1)):
            continue
        end = min(len(nostr), m.end() + 3000)
        depth = 1
        for t in re.compile(r"[{}]").finditer(nostr, m.end(), end):
            depth += 1 if t.group() == "{" else -1
            if depth == 0:
                end = t.start()
                break
        leak = re.compile(r"\$%s->(?:getMessage|getTraceAsString|getTrace|__toString)\s*\(|^\s*(?:echo|print)\s+\$%s\s*$" % ((re.escape(m.group(2)),) * 2))
        pos = m.end()
        for stmt in nostr[m.end():end].split(";"):
            text = re.sub(r"^[\s\S]*[{}](?=[^{}]*$)", "", code[pos:pos + len(stmt)]) if ("{" in stmt or "}" in stmt) else code[pos:pos + len(stmt)]
            hit = leak.search(text)
            if hit and _LEAK_STMT.search(text) and not re.search(r"\bLog::|\blogger\b|config\s*\(\s*['\"]app|\\n\"\s*$|\bPHP_EOL\b", text):
                yield ctx.line_of(pos + len(stmt) - len(text) + hit.start() + len(hit.group()) - len(hit.group().lstrip())), None
                break
            pos += len(stmt) + 1


# --- check: S9 plaintext password ------------------------------------------------
_PW_GIVEN = r"(?:\$_(?:POST|GET|REQUEST)\s*\[\s*['\"](?:password|passwd|pass|pwd)['\"]\s*\]|\$(?:password|passwd|pass|pwd|input_?password|given_?password)\b(?!\s*(?:\[|->))|\$request->(?:password\b(?!\s*\()|input\s*\(\s*['\"]password['\"]\s*\)))"
_PW_STORED = r"\$(?!_|request\b|this\b)\w+(?:\[\s*['\"](?:\w+_)?(?:password|passwd|pass|pwd)['\"]\s*\]|->(?:password|passwd|pass|pwd)\b(?!\s*\())"
_PLAIN_PASSWORD = _PW_GIVEN + r"\s*[!=]==?\s*" + _PW_STORED + r"|" + _PW_STORED + r"\s*[!=]==?\s*" + _PW_GIVEN


# --- check: P6 query inside loop ---------------------------------------------------
_LOOP_HEAD = re.compile(r"(?:^|[;{}])\s*(foreach|for|while)\s*\((.{1,220})")
_NOT_ITEM_LOOP = re.compile(
    r"\b(?:batch\w*|chunk\w*|\w+chunks?|page\w*|shard\w*|tenant\w*|migration\w*|statement\w*|stmt\w*|schema\w*|table\w*|attempt\w*|retr(?:y|ies)"
    r"|quer(?:y|ies)|sql\w*|connection\w*|dbs?|true|lazy\w*|cursor)\b", re.I
)
_LOOP_DB_QUERY = re.compile(
    r"\bDB::(?:select|selectOne|table|insert|update|delete|statement)\s*\("
    r"|\b(?!(?:System|File|Finder|Arr|Str|Config|Cache|Session|Route|Request|Response|Cookie|View|Event|Log|Mail|Queue|Storage|Carbon"
    r"|DateTime|Reflection\w*|PEAR\w*|XML\w*|Rule|Validator|Schema|Collection|Auth|Gate|Http|Redis|Factory|Input|Module|Process|Bus)::)"
    r"[A-Z]\w*::(?:find|findOrFail|where|whereIn|firstWhere|firstOrCreate|updateOrCreate|exists)\s*\("
    r"|\$(?:this->)?(?:pdo|db|dbh|conn|connection|mysqli|wpdb|em|entityManager|\w*Repo(?:sitory)?)->(?:query|prepare|executeQuery|fetchAssociative|fetchAllAssociative|get_results|get_row|get_var|find|findOneBy|findBy|findOrFail)\s*\("
    r"|(?<![\w>:$])(?:mysqli_query|pg_query)\s*\("
)


def query_in_loop(ctx):
    """P6: database query inside a foreach / for / while loop (N+1)."""
    if not _LOOP_DB_QUERY.search(ctx.nostr):
        return
    lines = ctx.nostr_lines
    hits = [i + 1 for i, ln in enumerate(lines) if _LOOP_DB_QUERY.search(ln)]
    seen = set()
    blade_end = None
    for i, ln in enumerate(lines):
        m = _LOOP_HEAD.search(ln)
        if m is None or _NOT_ITEM_LOOP.search(m.group(2)):
            continue
        block = ctx.block_after(i + 1)
        if block is None and re.search(r"\)\s*:\s*(?:\?>)?\s*$", ln):
            blade_end = next((j + 1 for j in range(i, min(len(lines), i + 200)) if "end" + m.group(1) in lines[j]), None)
            block = (i + 1, blade_end) if blade_end else None
        if block is None:
            continue
        for n in hits:
            if block[0] <= n <= block[1] and n not in seen and n != i + 1:
                seen.add(n)
                if not re.match(r"\s*(?:return|break)\b", lines[n - 1]):
                    yield n, None


# --- check: P11 --------------------------------------------------------------------
def curl_no_timeout(ctx):
    """P11: curl_exec() in a file that never sets CURLOPT_TIMEOUT."""
    if re.search(r"\bCURLOPT_(?:TIMEOUT|CONNECTTIMEOUT)(?:_MS)?\b|\bcurl_setopt_array\s*\(\s*\$\w+\s*,\s*\$", ctx.code):
        return
    for line, _callee, _args_text in ctx.calls(r"(?<![\w>:$-])\\?curl_exec", "nostr"):
        yield line, None


def guzzle_no_timeout(ctx):
    """P11: a Guzzle client in a file that names no timeout option."""
    code = ctx.code
    if "GuzzleHttp" not in code or re.search(r"['\"](?:timeout|connect_timeout)['\"]|\bRequestOptions::(?:CONNECT_)?TIMEOUT\b", code):
        return
    names = [r"\\?GuzzleHttp\\Client"]
    m = re.search(r"^\s*use\s+\\?GuzzleHttp\\Client(?:\s+as\s+(\w+))?\s*;", code, re.M)
    if m:
        names.append(m.group(1) or "Client")
    elif re.search(r"^\s*use\s+GuzzleHttp\\\{[^}\n]{0,120}\bClient\b", code, re.M):
        names.append("Client")
    for line, _callee, args in ctx.calls(r"\bnew\s+(?:%s)" % "|".join(names), "code"):
        if not re.match(r"^\s*(?:\$|\.\.\.|config\s*\(|\w+::)", args):
            yield line, None


def cookie_flags(ctx):
    """S7: setcookie() of a session or token cookie without Secure and HttpOnly."""
    for line, _callee, args in ctx.calls(r"(?<![\w>:$-])\\?set(?:raw)?cookie", "code"):
        parts = _args(args, 8)
        if not re.search(r"sess|auth|token|jwt|\bsid\b|remember", parts[0], re.I) or len(parts) < 2:
            continue
        if re.match(r"^\s*(?:''|\"\"|null|false)\s*$", parts[1], re.I) or (len(parts) > 2 and re.search(r"time\s*\(\s*\)\s*-|^\s*(?:1|\$\w+)\s*$|=>\s*(?:1\b|time\s*\(\s*\)\s*-)", parts[2])):
            continue                                   # deletes the cookie, or options from a variable
        opts = parts[2] if len(parts) > 2 else ""
        if re.match(r"^\s*(?:\[|array\s*\()", opts):
            ok = re.search(r"['\"]httponly['\"]\s*=>\s*(?!false|0)", opts, re.I) and re.search(r"['\"]secure['\"]\s*=>\s*(?!false|0)", opts, re.I)
            ok = ok or "..." in opts
        else:
            ok = len(parts) >= 7 and not re.match(r"^\s*(?:false|0)\s*$", parts[5]) and not re.match(r"^\s*(?:false|0)\s*$", parts[6])
        if not ok:
            yield line, None


def _p(code):
    return "<?php\n" + code + "\n"


RULES = [
    # ---------------------------------------------------------------- S1 ---
    {
        "id": "php-sql-interpolation",
        "rule": "S1",
        "level": "fix",
        "langs": ["php"],
        "check": sql_values,
        "message": "SQL text built with a value spliced in (\"$x\" or .): SQL injection",
        "fix": "bind it: $pdo->prepare('... WHERE a = ?')->execute([$v]), whereRaw('a = ?', [$v]), DB::select($sql, [$v]), $wpdb->prepare($sql, $v)",
        "ref": REF,
        "bad": [
            _p('$rows = $pdo->query("SELECT id FROM orders WHERE user_id = $userId")->fetchAll();'),
            _p('$orders = Order::whereRaw("status = \'$status\'")->get();'),
            _p('$res = mysqli_query($conn, "SELECT * FROM users WHERE email = \'" . $email . "\'");'),
            _p('$rows = $wpdb->get_results("SELECT * FROM {$wpdb->prefix}orders WHERE user_id = {$userId}");'),
            _p('$q = $em->createQuery("SELECT u FROM App\\Entity\\User u WHERE u.email = \'$email\'");'),
            _p('$sql = "SELECT * FROM users WHERE username = \'$username\' AND active = 1";\n$result = $conn->query($sql);'),
            _p('$sql = "INSERT INTO posts (title, body) VALUES (\'" . $_POST[\'title\'] . "\', \'" . $_POST[\'body\'] . "\')";\nmysqli_query($link, $sql);'),
            _p('$rows = DB::select(\n    "SELECT * FROM orders\n     WHERE status = \'{$request->status}\'"\n);'),
            _p('$sql = "SELECT * FROM products WHERE 1 = 1";\nif ($name) {\n    $sql .= " AND name LIKE \'%" . $name . "%\'";\n}'),
            _p('$stmt = $db->prepare(<<<SQL\n    SELECT id FROM users\n    WHERE email = \'$email\'\nSQL);'),
            _p('$ids = implode(",", $request->input("ids"));\n$pdo->exec("DELETE FROM carts WHERE id IN (" . implode(",", $request->ids) . ")");'),
            _p('$users = User::orderByRaw($request->input("sort"))->get();'),
            _p('$query = sprintf("SELECT * FROM users WHERE name = \'%s\' AND age > %d", $name, $age);\n$result = $mysqli->query($query);'),
        ],
        "good": [
            _p('$stmt = $pdo->prepare("SELECT id FROM orders WHERE user_id = ?");\n$stmt->execute([$userId]);'),
            _p('$orders = Order::whereRaw("total_cents > ? * 100", [$minUnits])->get();'),
            _p('$rows = $wpdb->get_results($wpdb->prepare("SELECT * FROM {$wpdb->prefix}orders WHERE user_id = %d", $userId));'),
            _p('$column = match ($sortKey) { "created" => "created_at", default => "id" };\n$stmt = $pdo->prepare("SELECT id FROM orders WHERE user_id = ? ORDER BY $column DESC LIMIT ?");'),
            _p('$page = $request->query("page_$slot");'),
            _p('$q->whereRaw("JSON_EXTRACT(name, \'$." . $lang . "\') = ?", [$value]);'),
            _p('$id = (int) $_GET["id"];\n$rows = $pdo->query("SELECT * FROM orders WHERE id = $id");'),
            _p('$rows = $pdo->query("SELECT * FROM orders WHERE id = " . intval($_GET["id"]));'),
            _p('function find(int $id) {\n    return $this->db->query("SELECT * FROM orders WHERE id = $id");\n}'),
            _p('$marks = implode(",", array_fill(0, count($ids), "?"));\n$stmt = $pdo->prepare("SELECT * FROM orders WHERE id IN ($marks)");'),
            _p('$stmt = $this->db->prepare("SELECT * FROM {$this->table} WHERE id = :id");'),
            _p('$rows = $pdo->query("SELECT * FROM t WHERE name = " . $pdo->quote($name));'),
            _p('$sql = "SELECT * FROM orders WHERE " . implode(" AND ", $conditions);'),
            _p('Log::info("select a plan from list = $plan");\n$msg = "Please select an item from $menu = $x";'),
            _p('$query->select(DB::raw("COUNT(*) as total, {$table}.status"));'),
            _p('$sql = sprintf("SELECT * FROM users WHERE id = %d", $id);'),
            _p('$label = "Update $name set to = $x";'),
            _p('$sql = sprintf("SELECT * FROM users WHERE name = \'%s\'", $db->real_escape_string($name));'),
        ],
    },
    {
        "id": "php-sql-order-by",
        "rule": "S1",
        "level": "check",
        "langs": ["php"],
        "check": sql_order,
        "message": "ORDER BY / GROUP BY / LIMIT text comes from a variable with no allowlist or cast in this file",
        "fix": "map the key: $col = match ($key) { 'created' => 'created_at', default => 'id' }; bind LIMIT or cast it with (int)",
        "ref": REF,
        "bad": [
            _p('$rows = $pdo->query("SELECT id FROM orders ORDER BY $sort LIMIT 50");'),
            _p('$sql = "SELECT * FROM products ORDER BY " . $_GET["sort"] . " " . $_GET["dir"];'),
            _p('$orders = Order::query()->orderBy($request->input("sort"))->paginate(20);'),
            _p('$sort = $_GET["sort"] ?? "id";\n$sql = "SELECT id FROM orders ORDER BY {$sort} DESC";'),
            _p('$items = Item::orderBy($request->sort_by, $request->sort_dir)->get();'),
        ],
        "good": [
            _p('$column = match ($sortKey) { "created" => "created_at", default => "id" };\n$rows = $pdo->query("SELECT id FROM orders ORDER BY $column LIMIT 50");'),
            _p('$orders = Order::orderBy("created_at", "desc")->paginate(20);'),
            _p('$sort = in_array($_GET["sort"], ["id", "name"], true) ? $_GET["sort"] : "id";\n$rows = $pdo->query("SELECT id FROM orders ORDER BY $sort");'),
            _p('$sort = self::SORTS[$key] ?? "id";\n$sql = "SELECT id FROM orders ORDER BY $sort";'),
            _p('$limit = (int) $_GET["limit"];\n$sql = "SELECT id FROM orders ORDER BY id LIMIT $limit";'),
            _p('$items = Item::orderBy($sortable[$request->sort] ?? "id")->get();'),
        ],
    },
    {
        "id": "php-command-injection",
        "rule": "S1",
        "level": "fix",
        "langs": ["php"],
        "check": command_injection,
        "message": "Shell command line built from a value (exec, shell_exec, system): command injection",
        "fix": "use an argv array, no shell: (new Symfony\\Component\\Process\\Process(['ping', '-c', '1', '--', $host]))->mustRun() or proc_open([...])",
        "ref": REF,
        "bad": [
            _p('$out = shell_exec("ping -c 1 {$host}");'),
            _p('system("convert " . $src . " " . $dst);'),
            _p('$out = `git log -n 1 $branch`;'),
            _p('$cmd = "ffmpeg -i " . $input . " out.mp4";\nexec($cmd, $output, $code);'),
            _p('$process = Process::fromShellCommandline("tar czf backup.tgz $dir");\n$process->run();'),
            _p('$result = Process::run("git log {$request->branch}");'),
            _p('exec(\n    "nslookup " . $_GET["domain"],\n    $lines\n);'),
            _p('$cmd = "wkhtmltopdf " . $url . " " . $out;\nshell_exec($cmd . " 2>&1");'),
            _p('$cmd = sprintf("convert %s -resize 200x200 %s", $source, $target);\nexec($cmd);'),
        ],
        "good": [
            _p('$p = new Symfony\\Component\\Process\\Process(["ping", "-c", "1", "--", $host]);\n$p->setTimeout(5)->mustRun();'),
            _p('$proc = proc_open(["ping", "-c", "1", "--", $host], $spec, $pipes);'),
            _p('$out = shell_exec("ping -c 1 -- " . escapeshellarg($host));'),
            _p('$out = shell_exec("uptime");'),
            _p('$pdo->exec("DELETE FROM temp_tokens WHERE expires_at < NOW()");'),
            _p('$cmd = sprintf("tar czf %s %s", escapeshellarg($out), escapeshellarg($dir));\nexec($cmd, $lines, $code);'),
            _p('$arg = escapeshellarg($file);\nexec("file --brief $arg", $lines);'),
            _p('Process::run(["git", "log", "--end-of-options", $branch]);'),
            _p('Log::info("exec($cmd) finished");\n$sql = "SELECT `$column` FROM t";'),
            _p('posix_kill($pid, 15);\nexec("kill -0 $pid", $o, $rc);'),
            _p('$old = shell_exec("stty -g");\nshell_exec(sprintf("stty %s", $sttyMode));\n$line = "exec " . $commandline;\nproc_open($line, $spec, $pipes);'),
            _p('$cmd = array_map("escapeshellarg", $parts);\nexec(implode(" ", $cmd), $out, $rc);'),
            _p('exec(sprintf("taskkill /F /T /PID %d 2>&1", $process->id), $out, $rc);\npassthru($this->serverCommand());'),
        ],
    },
    {
        "id": "php-eval-assert",
        "rule": "S1",
        "level": "fix",
        "langs": ["php"],
        "check": eval_code,
        "message": "eval() / create_function() runs PHP code that is built at run time",
        "fix": "dispatch with match or an allowlist map of closures; parse data with json_decode(); give assert() a boolean expression, not a string",
        "ref": REF,
        "bad": [
            _p('$result = eval($formula);'),
            _p('eval("return " . $expr . ";");'),
            _p('assert("$value > 0");'),
            _p('eval("\\$total = {$row[\'formula\']};");'),
            _p('$f = create_function(\'$a\', "return \\$a * $rate;");'),
        ],
        "good": [
            _p('assert($count > 0, "count must be positive");'),
            _p('assert(is_string($name), "name must be a string");'),
            _p('$obj->eval($expr);\n$redis->eval($script, 1, $key);'),
            _p('// eval($formula) is forbidden'),
            _p('eval(\'$x = 1;\');'),
            _p('assert($node instanceof Node && "$name" !== "");'),
            '<script>\nvar data = eval("(" + $("#json").val() + ")");\n</script>\n',
        ],
    },
    {
        "id": "php-dynamic-call",
        "rule": "S1",
        "level": "fix",
        "langs": ["php"],
        "check": dynamic_call,
        "message": "The request chooses which function, method or class runs",
        "fix": "look the name up in a fixed map: $handlers = ['save' => $this->save(...)]; ($handlers[$key] ?? throw new NotFoundException())()",
        "ref": REF,
        "bad": [
            _p('call_user_func($_GET["callback"], $data);'),
            _p('$action = $_GET["action"] ?? "index";\n$controller->$action();'),
            _p('$class = $request->input("type");\n$handler = new $class($config);'),
            _p('$fn = $_POST["fn"];\necho $fn($value);'),
        ],
        "good": [
            _p('$handlers = ["save" => $this->save(...)];\n$handler = $handlers[$_GET["action"]] ?? null;'),
            _p('$action = $_GET["action"];\nif (!in_array($action, ["index", "show"], true)) { http_response_code(404); exit; }\n$controller->$action();'),
            _p('$class = self::TYPES[$request->input("type")] ?? DefaultHandler::class;\n$handler = new $class();'),
            _p('$id = $_GET["id"];\ncall_user_func([$this, "render"], $id);'),
        ],
    },
    {
        "id": "php-dynamic-include",
        "rule": "S1",
        "level": "fix",
        "langs": ["php"],
        "check": dynamic_include,
        "message": "include / require path contains request input: local or remote file inclusion",
        "fix": "map the key: $views = ['home' => __DIR__ . '/views/home.php']; require $views[$key] ?? __DIR__ . '/views/404.php';",
        "ref": REF,
        "bad": [
            _p('include $_GET["page"] . ".php";'),
            _p('require_once __DIR__ . "/views/" . $_POST["template"];'),
            _p('require $request->input("view");'),
            _p('$page = $_GET["page"] ?? "home";\ninclude "pages/" . $page . ".php";'),
            _p('if (isset($_GET["lang"])) {\n    include("lang/{$_GET[\'lang\']}.php");\n}'),
        ],
        "good": [
            _p('require_once __DIR__ . "/vendor/autoload.php";'),
            _p('$views = ["home" => __DIR__ . "/views/home.php"];\nrequire $views[$key];'),
            _p('// include $_GET["page"];'),
            _p('$includes = $request->has("include") ? $this->manageInclude($request->all()) : [];'),
            _p('$page = $_GET["page"] ?? "home";\nif (!in_array($page, ["home", "about"], true)) { $page = "home"; }\ninclude "pages/$page.php";'),
            _p('$rules = ["include" => $request->input("include")];'),
        ],
    },
    # ------------------------------------------------------------ S2 / S8 ---
    {
        "id": "php-extract-superglobal",
        "rule": "S2",
        "level": "fix",
        "langs": ["php"],
        "multiline": (
            r"(?<![\w>:$-])\\?extract\s{0,3}\(\s{0,40}(?:\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b|\$request->(?:all|input|query|post)\s{0,3}\(|request\(\)->all\()[^;\n]{0,120}"
            r"|\bforeach\s{0,3}\(\s{0,3}\$_(?:GET|POST|REQUEST|COOKIE)\s{1,3}as\s{1,3}\$(\w{1,40})\s{0,3}=>[^{;\n]{1,60}\)\s{0,40}\{?\s{0,40}\$(?:\$\1\b|\{\s{0,3}\$\1\s{0,3}\})"
        ),
        "unless": r"EXTR_PREFIX_ALL",
        "message": "Request fields become local variables: the client can overwrite any variable in scope",
        "fix": "read the fields you need one by one: $id = filter_var($_POST['id'] ?? null, FILTER_VALIDATE_INT); or $request->validated()",
        "ref": REF,
        "bad": [
            _p('extract($_POST);'),
            _p('extract($_GET, EXTR_OVERWRITE);'),
            _p('extract($request->all());'),
            _p('foreach ($_POST as $key => $value) {\n    $$key = $value;\n}'),
            _p('foreach ($_REQUEST as $k => $v) ${$k} = $v;'),
        ],
        "good": [
            _p('extract($viewVars, EXTR_SKIP);'),
            _p('$email = filter_var($_POST["email"] ?? "", FILTER_VALIDATE_EMAIL);'),
            _p('$zip->extract($_POST["dest"]);'),
            _p('extract($_POST, EXTR_PREFIX_ALL, "form");'),
            _p('foreach ($_POST as $key => $value) {\n    $data[$key] = trim($value);\n}'),
        ],
    },
    {
        "id": "php-laravel-mass-assign",
        "rule": "S8",
        "level": "fix",
        "langs": ["php"],
        "check": mass_assignment,
        "message": "The whole request body goes into a create / update / fill call: the client picks the fields",
        "fix": "pass $request->validated() from a FormRequest, or $request->safe()->only(['note', 'quantity'])",
        "ref": REF,
        "bad": [
            _p('$order->update($request->all());'),
            _p('Order::create(request()->all());'),
            _p('$user->forceFill($request->input())->save();'),
            _p('$input = $request->all();\n$input["password"] = Hash::make($input["password"]);\nUser::create($input);'),
            _p('Post::create(array_merge($request->all(), ["user_id" => auth()->id()]));'),
            _p('$post = new Post($request->all());'),
            _p('$user->update($request->except(["_token", "_method"]));'),
        ],
        "good": [
            _p('$order->update($request->validated());'),
            _p('Order::create($request->safe()->only(["note", "quantity"]));'),
            _p('$order->update(["note" => $request->input("note")]);'),
            _p('WebhookLog::create(["payload" => $request->all(), "source" => "stripe"]);'),
            _p('$validator = Validator::make($request->all(), $rules);'),
            _p('$order->update($request->only(["note", "quantity"]));'),
            _p('$hash = Hash::make($request->input("password"));'),
            _p('$model = $this->orderRepository->create($request->all());'),
        ],
    },
    {
        "id": "php-laravel-body-to-repository",
        "rule": "S8",
        "level": "check",
        "langs": ["php"],
        "check": mass_assignment_wrapped,
        "message": "The whole request body goes to a repository or service write: the client picks the fields",
        "fix": "pass $request->validated() from a FormRequest, or $request->safe()->only(['note', 'quantity'])",
        "ref": REF,
        "bad": [
            _p('$model = $this->orderRepository->update(\n    $request->all(),\n    $id\n);'),
            _p('$brand = $this->brandService->create($request->all());'),
            _p('return $adjustStock->update($id, $request->all());'),
        ],
        "good": [
            _p('$model = $this->orderRepository->update($request->validated(), $id);'),
            _p('$order->update($request->all());'),
            _p('$brand = $this->brandService->create($request->only(["name"]));'),
        ],
    },
    {
        "id": "php-laravel-unguarded",
        "rule": "S8",
        "level": "check",
        "langs": ["php"],
        "pattern": r"\b(?:protected|public)\s+(?:static\s+)?(?:array\s+)?\$guarded\s*=\s*(?:\[\s*\]|array\(\s*\))\s*;|^\s*#\[\s*(?:\w+\\)*Unguarded\b|(?<![\w\\])\\?(?:Model|Eloquent)::unguard\s*\(",
        "paths": r"^(?!.*(?:^|/)(?:seeds?|seeders|factories)/)",
        "message": "Mass-assignment protection is off: every column is writable by whoever controls the array",
        "fix": "list the writable columns: protected $fillable = ['note', 'quantity']; or #[Fillable(['note', 'quantity'])] (Laravel 13)",
        "ref": REF,
        "bad": [
            _p('class Order extends Model {\n    protected $guarded = [];\n}'),
            _p('#[Unguarded]\nclass Order extends Model {}'),
            _p('Model::unguard();'),
            _p('class Order extends Model {\n    protected $guarded = array();\n}'),
        ],
        "good": [
            _p('class Order extends Model {\n    protected $fillable = ["note", "quantity"];\n}'),
            _p('#[Fillable(["note", "quantity"])]\nclass Order extends Model {}'),
            _p('class Order extends Model {\n    protected $guarded = ["id", "user_id", "is_paid"];\n}'),
            _p('class Order extends Model {\n    protected $guarded = ["*"];\n}'),
        ],
    },
    {
        "id": "php-in-array-loose",
        "rule": "S2",
        "level": "check",
        "langs": ["php"],
        "call": {
            "callee": r"(?<![\w>:$-])\\?in_array",
            # a variable needle; a needle that is a plain word cannot be juggled on PHP 8
            "args_match": (
                r"^\s*(?!['\"][^'\"$]{0,80}['\"]\s*,)[^,]{0,160}\$(?:_(?:GET|POST|REQUEST|COOKIE)\b|(?:this->)?request->(?!get[A-Z]|is[A-Z]|has|method|user|segment)"
                r"|[^,]{0,80}(?i:role|permi|scope|origin|host|mime|ext\b|extension|algo|ability)"
                r"|[^\n]{0,200}(?i:allow|whitelist|roles|permi|scopes|origins|hosts|mimes|extensions|trusted))"
            ),
            "args_missing": r",\s*(?:true|strict\s*:\s*true)\s*,?\s*$",
        },
        "message": "in_array() without strict = true as an allowlist: JSON true matches everything and '1e1' matches '10'",
        "fix": "pass true as the third argument: in_array($value, $allowed, true)",
        "ref": REF,
        "bad": [
            _p('if (in_array($role, ["admin", "editor"])) { allowEdit(); }'),
            _p('if (in_array($ext, $allowedExtensions)) { save($file); }'),
            _p('if (!in_array($file->getMimeType(), $allowedMimes)) { abort(422); }'),
            _p('if (in_array($request->input("status"), ["open", "closed"])) { apply(); }'),
        ],
        "good": [
            _p('if (in_array($role, ["admin", "editor"], true)) { allowEdit(); }'),
            _p('if (in_array($ext, $allowedExtensions, true)) { save($file); }'),
            _p('if (in_array($item, $items)) { nextItem(); }'),
            _p('$isAdmin = in_array("admin", $credentials->roles);'),
            _p('if (in_array($type, $allowedTypes, strict: true)) { ok(); }'),
            _p('if (in_array($row["status"], ["waiting", "failed"])) { retry($row); }'),
            _p('$open = in_array($request->segment(1), ["orders", "order-activity"]) ? "active" : "";'),
        ],
    },
    # ---------------------------------------------------------------- S3 ---
    {
        "id": "php-echo-superglobal",
        "rule": "S3",
        "level": "fix",
        "langs": ["php"],
        "check": echo_request,
        "excludes": r"Content-Type:\s*(?:application/json|text/plain|text/csv|application/javascript)",
        "message": "A request value is printed without HTML escaping: reflected XSS",
        "fix": "echo htmlspecialchars($v, ENT_QUOTES | ENT_SUBSTITUTE | ENT_HTML5, 'UTF-8'); use rawurlencode($v) for a URL part",
        "ref": REF,
        "bad": [
            _p('echo "<p>Hello {$_GET[\'name\']}</p>";'),
            _p('print $_POST["comment"];'),
            '<p><?= $_GET["q"] ?></p>\n',
            _p('$name = $_GET["name"] ?? "";\necho "<h1>Hi $name</h1>";'),
            '<form method="post" action="<?php echo $_SERVER["PHP_SELF"]; ?>">\n',
            _p('echo "Results for: " . trim($_REQUEST["term"]) . "<br>";'),
        ],
        "good": [
            _p('echo htmlspecialchars($_GET["name"] ?? "", ENT_QUOTES | ENT_SUBSTITUTE | ENT_HTML5, "UTF-8");'),
            '<p><?= e($_GET["q"] ?? "") ?></p>\n',
            _p('echo (int) $_GET["page"];'),
            '<option <?= $_GET["sort"] === "name" ? "selected" : "" ?>>Name</option>\n',
            _p('echo isset($_POST["agree"]) ? "yes" : "no";'),
            _p('$page = (int) ($_GET["page"] ?? 1);\necho "Page $page";'),
            _p('echo $labels[$_GET["tab"]] ?? "";'),
            _p('// echo $_GET["name"]\necho "Use $_GET with care" === "" ? "" : "ok";'.replace("$_GET with", "the request with")),
        ],
    },
    {
        "id": "php-blade-request-raw",
        "rule": "S3",
        "level": "fix",
        "langs": ["php"],
        "paths": r"\.blade\.php$",
        "sample_name": "resources/views/show.blade.php",
        "check": blade_raw_request,
        "message": "{!! !!} prints request data without escaping: reflected XSS",
        "fix": "use {{ request('q') }} / {{ old('name') }}: double braces escape HTML",
        "ref": REF,
        "bad": [
            '<p>{!! $request->input("msg") !!}</p>\n',
            '<input name="q" value="{!! request(\'q\') !!}">\n',
            '<textarea name="bio">{!! old("bio") !!}</textarea>\n',
        ],
        "good": [
            '<input name="q" value="{{ request(\'q\') }}">\n',
            '<p>{!! e(request("q")) !!}</p>\n',
            '{!! Form::text("name", old("name")) !!}\n',
        ],
    },
    {
        "id": "php-blade-unescaped",
        "rule": "S3",
        "level": "check",
        "langs": ["php"],
        "paths": r"\.blade\.php$",
        "sample_name": "resources/views/show.blade.php",
        "check": blade_raw,
        "message": "{!! !!} prints a variable without escaping: stored XSS when a user can influence it",
        "fix": "use {{ $value }}; for rich text sanitize when saving with symfony/html-sanitizer; in scripts use {{ Js::from($value) }}",
        "ref": REF,
        "bad": [
            '<div class="bio">{!! $user->bio !!}</div>\n',
            '<script>var ids = \'{!! $outlet_id !!}\';</script>\n',
            '<p>{!! $page->intro ?? "" !!}</p>\n',
            '<div data-user=\'{!! json_encode($user) !!}\'></div>\n',
            '<p>{!! nl2br($comment->body) !!}</p>\n',
        ],
        "good": [
            '<div class="bio">{{ $user->bio }}</div>\n',
            '<div>{!! $posts->links() !!}</div>\n',
            '{{-- {!! $user->bio !!} --}}\n',
            '<script>const u = {{ Js::from($publicUser) }};</script>\n',
            '{!! Form::text("name", $user->name, ["class" => "form-control"]) !!}\n',
            '{!! nl2br(e($comment->body)) !!}\n',
            '<option {!! $selected ? "selected" : "" !!}>A</option>\n',
            '{!! trans("orders." . $section) !!}\n',
            '<h3>{!! number_format($price) !!}</h3>\n',
            '<td>{!! getStatusLabel("order", $order["status"]) !!}</td>\n',
            '@php $align = "align=center"; @endphp\n<td {!! $align !!}>Total</td>\n',
        ],
    },
    {
        "id": "php-twig-raw",
        "rule": "S3",
        "level": "check",
        "langs": ["html"],
        "paths": r"\.twig$",
        "sample_name": "templates/show.html.twig",
        "pattern": r"\{\{-?(?!\s*['\"])[^}\n]{1,300}\|\s*raw\b|\{%-?\s*autoescape\s+false\b",
        "unless": r"\|\s*(?:sanitize_html|purify|markdown_to_html)\b|\{\{-?\s*(?:csrf_token|form_\w+|include|block|parent|source|render|svg\w*|ux_icon|importmap|encore_\w+|asset)\b",
        "message": "Twig escaping is switched off here: XSS when a user can influence the value",
        "fix": "remove |raw so {{ value }} is escaped, or sanitize first: {{ html|sanitize_html }} (symfony/html-sanitizer)",
        "ref": REF,
        "bad": [
            '<div class="comment">{{ comment.body|raw }}</div>\n',
            '<p>{{ app.request.get("name") | raw }}</p>\n',
            '{% autoescape false %}{{ comment.body }}{% endautoescape %}\n',
        ],
        "good": [
            '<div class="comment">{{ comment.body }}</div>\n',
            '<div>{{ comment.body|sanitize_html|raw }}</div>\n',
            '{# {{ comment.body|raw }} #}\n',
            '<p>{{ "legal.notice"|trans|raw }}</p>\n',
            '{{ include("partials/menu.html.twig")|raw }}\n',
        ],
    },
    {
        "id": "php-json-in-script",
        "rule": "S3",
        "level": "check",
        "langs": ["php"],
        "check": json_in_script,
        "message": "json_encode() inside <script> without JSON_HEX_TAG: '<!--<script' in the data breaks out of the block",
        "fix": "json_encode($v, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_THROW_ON_ERROR); in Blade {{ Js::from($v) }}",
        "ref": REF,
        "bad": [
            _p('echo "<script>var user = " . json_encode($user, JSON_UNESCAPED_SLASHES) . ";</script>";'),
            '<script>const cfg = <?= json_encode($config) ?>;</script>\n',
            '<script>\n  window.app = {\n    user: <?php echo json_encode($user); ?>\n  };\n</script>\n',
        ],
        "good": [
            _p('echo "<script>var user = " . json_encode($user, JSON_HEX_TAG | JSON_HEX_AMP) . ";</script>";'),
            _p('header("Content-Type: application/json");\necho json_encode($user, JSON_THROW_ON_ERROR);'),
            '<script src="/app.js"></script>\n<pre><?= htmlspecialchars(json_encode($config)) ?></pre>\n',
            '<script>\nvar id = <?php echo json_encode($user->id, 15, 512) ?>;\n</script>\n',
        ],
    },
    {
        "id": "php-mail-header-injection",
        "rule": "S3",
        "level": "fix",
        "langs": ["php"],
        "check": mail_headers,
        "message": "A request value goes into the headers of mail(): a line break adds Bcc: or a new body",
        "fix": "validate with filter_var($v, FILTER_VALIDATE_EMAIL) before use, or send with symfony/mailer: (new Email())->replyTo($email)",
        "ref": REF,
        "bad": [
            _p('mail($to, $subject, $body, "From: " . $_POST["email"]);'),
            _p('$headers = "Reply-To: " . $_POST["email"] . "\\r\\n";\nmail("info@example.com", "Contact", $message, $headers);'),
            _p('$from = $_POST["email"];\nmail($to, $subject, $msg, "From: $from\\r\\nX-Mailer: PHP");'),
        ],
        "good": [
            _p('mail($to, $subject, $body, "From: shop@example.com");'),
            _p('$from = filter_var($_POST["email"], FILTER_VALIDATE_EMAIL);\nmail($to, $subject, $msg, "Reply-To: $from");'),
            _p('mail($to, $subject, $_POST["message"], "From: shop@example.com");'),
            _p('$mailer->mail($to, $subject, $body, $_POST["email"]);'),
        ],
    },
    # ---------------------------------------------------------------- S4 ---
    {
        "id": "php-unserialize-untrusted",
        "rule": "S4",
        "level": "fix",
        "langs": ["php"],
        "check": unserialize_request,
        "message": "unserialize() of request data: PHP object injection, up to remote code execution",
        "fix": "json_decode($raw, true, 32, JSON_THROW_ON_ERROR); for old data that must stay: unserialize($raw, ['allowed_classes' => false])",
        "ref": REF,
        "bad": [
            _p('$prefs = unserialize($_COOKIE["prefs"]);'),
            _p('$data = unserialize(base64_decode($request->input("state")));'),
            _p('$raw = $_POST["cart"];\n$cart = unserialize($raw);'),
            _p('$job = unserialize(file_get_contents("php://input"));'),
        ],
        "good": [
            _p('$prefs = json_decode($_COOKIE["prefs"] ?? "{}", true, 16, JSON_THROW_ON_ERROR);'),
            _p('$data = unserialize($verifiedBlob, ["allowed_classes" => false, "max_depth" => 16]);'),
            _p('$prefs = unserialize($_COOKIE["prefs"], ["allowed_classes" => false]);'),
            _p('$prefs = $this->serializer->unserialize($_COOKIE["prefs"]);'),
        ],
    },
    {
        "id": "php-unserialize-check",
        "rule": "S4",
        "level": "check",
        "langs": ["php"],
        "check": unserialize_other,
        "message": "unserialize() without allowed_classes: object injection if anyone else can write the stored bytes",
        "fix": "store JSON (json_decode($s, true, 32, JSON_THROW_ON_ERROR)) or pass ['allowed_classes' => false]",
        "ref": REF,
        "bad": [
            _p('$payload = unserialize($cachedValue);'),
            _p('$state = unserialize($row["blob"]);'),
            _p('$session = \\unserialize(base64_decode($record->data));'),
        ],
        "good": [
            _p('$payload = unserialize($cachedValue, ["allowed_classes" => false]);'),
            _p('$payload = json_decode($cachedValue, true, 32, JSON_THROW_ON_ERROR);'),
            _p('$fixed = unserialize("a:0:{}");'),
            _p('$copy = unserialize(serialize($prototype));'),
            _p('$filter = unserialize($row["filter"], ["allowed_classes" => [Filter::class]]);'),
        ],
    },
    {
        "id": "php-xxe-libxml",
        "rule": "S4",
        "level": "fix",
        "langs": ["php"],
        "check": xxe,
        "message": "XML parser loads DTDs or expands entities: XXE reads local files and reaches internal hosts",
        "fix": "drop LIBXML_NOENT / LIBXML_DTDLOAD, pass LIBXML_NONET, and reject the document when $doc->doctype !== null",
        "ref": REF,
        "bad": [
            _p('$doc->loadXML($body, LIBXML_NOENT | LIBXML_DTDLOAD);'),
            _p('$xml = simplexml_load_string($body, "SimpleXMLElement", LIBXML_NOENT);'),
            _p('libxml_disable_entity_loader(false);'),
            _p('$dom = new DOMDocument();\n$dom->substituteEntities = true;\n$dom->load($path);'),
        ],
        "good": [
            _p('$doc->loadXML($body, LIBXML_NONET);'),
            _p('$xml = simplexml_load_string($body, "SimpleXMLElement", LIBXML_NONET);'),
            _p('// Never pass LIBXML_NOENT or LIBXML_DTDLOAD'),
            _p('$this->dom = new DOMDocument();\n$this->dom->substituteEntities = true;\n$this->dom->appendChild($root);'),
            _p('$dom->resolveExternals = false;\nlibxml_disable_entity_loader(true);'),
        ],
    },
    # ---------------------------------------------------------------- S5 ---
    {
        "id": "php-upload-client-name",
        "rule": "S5",
        "level": "fix",
        "langs": ["php"],
        "check": upload_client_name,
        "message": "The client's upload file name is used in a path: path traversal, overwritten files",
        "fix": "$file->store('docs') or hashName(); plain PHP: bin2hex(random_bytes(16)) + an extension chosen from the detected MIME type",
        "ref": REF,
        "bad": [
            _p('move_uploaded_file($_FILES["f"]["tmp_name"], __DIR__ . "/uploads/" . $_FILES["f"]["name"]);'),
            _p('$request->file("doc")->storeAs("uploads", $request->file("doc")->getClientOriginalName());'),
            _p('$file->move($uploadDir, $file->getClientOriginalName());'),
            _p('$filename = time() . "_" . $file->getClientOriginalName();\n$file->move(public_path("uploads"), $filename);'),
            _p('$target = $dir . basename($_FILES["photo"]["name"]);\nmove_uploaded_file($_FILES["photo"]["tmp_name"], $target);'),
            _p('$name = $_FILES["f"]["name"];\n$path = "uploads/" . $name;\nif (move_uploaded_file($_FILES["f"]["tmp_name"], $path)) { ok(); }'),
        ],
        "good": [
            _p('move_uploaded_file($_FILES["f"]["tmp_name"], $privateDir . "/" . bin2hex(random_bytes(16)) . ".webp");'),
            _p('$request->file("doc")->store("docs");'),
            _p('$displayName = $file->getClientOriginalName();\n$file->storeAs("docs", $file->hashName());'),
            _p('$name = md5($file->getClientOriginalName() . microtime()) . ".pdf";\n$file->move($dir, $name);'),
            _p('Storage::move($old, $new);'),
        ],
    },
    {
        "id": "php-upload-trust-client-type",
        "rule": "S5",
        "level": "check",
        "langs": ["php"],
        "pattern": (
            r"(?:\$_FILES\s*\[[^\]\n]{1,60}\]\s*\[\s*['\"]type['\"]\s*\]"
            r"|->(?:getClientMimeType|getClientOriginalExtension|clientExtension)\s*\(\s*\)"
            r"|\bpathinfo\s*\(\s*(?:\$_FILES\s*\[[^\]\n]{1,60}\]\s*\[\s*['\"]name['\"]\s*\]|\$\w+(?:->\w+\([^()\n]{0,40}\))?->getClientOriginalName\s*\(\s*\))\s*,\s*PATHINFO_EXTENSION)"
        ),
        "unless": r"\b(?:Log::|logger|error_log)\b|\b(?:display|meta|original)\w*['\"]?\s*=|['\"]\w*(?:mime|type|ext|extension)\w*['\"]\s*=>",
        "message": "The client declares this MIME type / extension: it proves nothing about the uploaded bytes",
        "fix": "detect it: (new finfo(FILEINFO_MIME_TYPE))->file($tmp) against an allowlist; Laravel File::types(['pdf']) + $file->extension()",
        "ref": REF,
        "bad": [
            _p('if ($_FILES["avatar"]["type"] === "image/png") { saveUpload(); }'),
            _p('if (in_array($file->getClientOriginalExtension(), ["jpg", "png"], true)) { accept($file); }'),
            _p('$mime = $request->file("doc")->getClientMimeType();'),
            _p('$name = Str::uuid() . "." . $file->getClientOriginalExtension();'),
            _p('$ext = strtolower(pathinfo($_FILES["f"]["name"], PATHINFO_EXTENSION));'),
        ],
        "good": [
            _p('$mime = (new finfo(FILEINFO_MIME_TYPE))->file($_FILES["avatar"]["tmp_name"]);'),
            _p('$mime = $file->getMimeType();\n$ext = $file->extension();'),
            _p('Log::info("upload", ["client_ext" => $file->getClientOriginalExtension()]);'),
            _p('$doc->save(["mime_type" => $file->getClientMimeType()]);'),
            _p('$ext = pathinfo($localPath, PATHINFO_EXTENSION);'),
        ],
    },
    {
        "id": "php-path-from-request",
        "rule": "S5",
        "level": "check",
        "langs": ["php"],
        "check": path_from_request,
        "unless_near": _CONTAINED,
        "message": "A file function gets a path built from request input: path traversal",
        "fix": "$real = realpath($base . '/' . $name); require $real && str_starts_with($real, $base . DIRECTORY_SEPARATOR); or look up an id",
        "ref": REF,
        "bad": [
            _p('readfile("/var/exports/" . $_GET["file"]);'),
            _p('unlink($uploadDir . "/" . $request->input("name"));'),
            _p('$data = file_get_contents($baseDir . "/" . $_POST["path"]);'),
            _p('$file = $_GET["file"];\nheader("Content-Type: application/pdf");\nreadfile("invoices/" . $file);'),
            _p('return response()->download(storage_path("app/exports/" . $request->file_name));'),
        ],
        "good": [
            _p('$real = realpath($base . "/" . basename($_GET["file"]));\nif ($real && str_starts_with($real, $base . DIRECTORY_SEPARATOR)) { readfile($real); }'),
            _p('$body = file_get_contents($_POST["url"]);'),
            _p('readfile($allowedFiles[$key]);'),
            _p('file_put_contents($logFile, $_POST["message"]);'),
            _p('$id = (int) $_GET["id"];\nreadfile("/var/exports/$id.pdf");'),
        ],
    },
    # ------------------------------------------------------------ S6 / S15 ---
    {
        "id": "php-ssrf-request-url",
        "rule": "S6",
        "level": "check",
        "langs": ["php"],
        "check": ssrf_request_url,
        "unless_near": (r"NoPrivateNetworkHttpClient|FILTER_FLAG_GLOBAL_RANGE|FILTER_FLAG_NO_PRIV_RANGE|CURLOPT_RESOLVE|(?i:allowed_?hosts)", 15),
        "message": "A URL from the request is fetched with no host check: SSRF",
        "fix": "allowlist scheme and host, resolve and reject private IPs (FILTER_FLAG_GLOBAL_RANGE), pin with CURLOPT_RESOLVE; or NoPrivateNetworkHttpClient",
        "ref": REF,
        "bad": [
            _p('$body = file_get_contents($_POST["url"]);'),
            _p('$ch = curl_init($_GET["webhook_url"]);'),
            _p('$res = Http::get($request->input("target_url"));'),
            _p('$url = $request->input("image_url");\n$bytes = file_get_contents($url);'),
            _p('curl_setopt($ch, CURLOPT_URL, $_REQUEST["feed"]);'),
            _p('$res = $this->client->request("GET", $request->callback_url, ["timeout" => 5]);'),
        ],
        "good": [
            _p('$body = Http::timeout(5)->get("https://api.example.com/status");'),
            _p('$ip = gethostbyname($host);\nif (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_GLOBAL_RANGE)) {\n    $ch = curl_init($_GET["webhook_url"]);\n}'),
            _p('$raw = file_get_contents("/etc/app/config.json");'),
            _p('$res = Http::get("https://api.example.com/users/" . $request->input("id"));'),
            _p('$res = Http::get($baseUrl . "/search", ["q" => $request->input("url")]);'),
        ],
    },
    {
        "id": "php-open-redirect",
        "rule": "S15",
        "level": "check",
        "langs": ["php"],
        "check": open_redirect,
        "unless_near": (r"\b(?:parse_url|str_starts_with|wp_validate_redirect|wp_safe_redirect)\b|(?i:allowed_?(?:hosts|urls|redirects))", 6),
        "message": "Redirect target comes from the request unchecked: open redirect",
        "fix": "redirect()->route('home') or redirect()->intended('/'); otherwise compare parse_url($next, PHP_URL_HOST) with an allowlist",
        "ref": REF,
        "bad": [
            _p('header("Location: " . $_GET["next"]);'),
            _p('return redirect($request->input("return_to"));'),
            _p('return Redirect::to($_POST["url"]);'),
            _p('$next = $_GET["next"] ?? "/";\nheader("Location: $next");\nexit;'),
            _p('return redirect()->away($request->redirect_uri);'),
            _p('return new RedirectResponse($request->query->get("target"));'),
        ],
        "good": [
            _p('return redirect()->route("dashboard");'),
            _p('return redirect()->intended("/home");'),
            _p('header("Location: /login");'),
            _p('header("Location: /orders.php?id=" . $_GET["id"]);'),
            _p('return redirect("/orders/" . $request->input("id"));'),
            _p('header("Location: " . $_SERVER["REQUEST_URI"]);'),
        ],
    },
    {
        "id": "php-cors-reflect-origin",
        "rule": "S15",
        "level": "fix",
        "langs": ["php"],
        "check": cors_reflect,
        "unless_near": (r"\bin_array\s*\(|\bpreg_match\s*\(|(?i:allowed_?origins?)", 8),
        "message": "Access-Control-Allow-Origin repeats the caller's Origin: every site may read the response",
        "fix": "if (in_array($origin, $allowedOrigins, true)) { header(\"Access-Control-Allow-Origin: $origin\"); header('Vary: Origin'); }",
        "ref": REF,
        "bad": [
            _p('header("Access-Control-Allow-Origin: " . $_SERVER["HTTP_ORIGIN"]);\nheader("Access-Control-Allow-Credentials: true");'),
            _p('if (isset($_SERVER["HTTP_ORIGIN"])) {\n    header("Access-Control-Allow-Origin: {$_SERVER[\'HTTP_ORIGIN\']}");\n}'),
            _p('return $next($request)->header("Access-Control-Allow-Origin", $request->header("Origin"));'),
        ],
        "good": [
            _p('header("Access-Control-Allow-Origin: https://app.example.com");'),
            _p('$origin = $_SERVER["HTTP_ORIGIN"] ?? "";\nif (in_array($origin, $allowedOrigins, true)) {\n    header("Access-Control-Allow-Origin: $origin");\n}'),
            _p('$origin = $_SERVER["HTTP_ORIGIN"] ?? "";\nLog::info("origin", [$origin]);'),
        ],
    },
    # ----------------------------------------------------------- S7 / S9 / S10 ---
    {
        "id": "php-jwt-unverified",
        "rule": "S7",
        "level": "check",
        "langs": ["php"],
        "pattern": r"\bexplode\s*\(\s*['\"]\.['\"]\s*,\s*(?:\$\w*(?i:jwt|token|bearer)\w*|\$\w+->bearerToken\s*\(\s*\))",
        "excludes": r"\bJWT::decode\s*\(|\bopenssl_verify\s*\(|\bhash_hmac\s*\(|\bhash_equals\s*\(|\bsodium_crypto_sign_verify",
        "message": "Token claims are read without checking the signature: anyone can forge them",
        "fix": "use firebase/php-jwt: JWT::decode($jwt, new Key($publicKey, 'RS256')), then compare iss and aud",
        "ref": REF,
        "bad": [
            _p('$payload = json_decode(base64_decode(explode(".", $jwt)[1]));\n$userId = $payload->sub;'),
            _p('[$header, $payload, $sig] = explode(".", $accessToken);\n$claims = json_decode(base64_decode($payload), true);'),
            _p('$parts = explode(".", $request->bearerToken());'),
        ],
        "good": [
            _p('$claims = JWT::decode($jwt, new Key($publicKey, "RS256"));'),
            _p('[$h, $p, $s] = explode(".", $jwt);\nif (!hash_equals(hash_hmac("sha256", "$h.$p", $key, true), $decode($s))) { deny(); }'),
            _p('$parts = explode(".", $filename);'),
        ],
    },
    {
        "id": "php-plaintext-password",
        "rule": "S9",
        "level": "fix",
        "langs": ["php"],
        "pattern": _PLAIN_PASSWORD,
        "message": "The password is compared with a stored password by == / ===: it is stored in clear text",
        "fix": "store password_hash($password, PASSWORD_DEFAULT) and check password_verify($password, $user['password'])",
        "ref": REF,
        "bad": [
            _p('if ($_POST["password"] == $row["password"]) { login($row); }'),
            _p('if ($password === $user->password) { return $user; }'),
            _p('if ($user && $user["password"] !== $password) { fail(); }'),
        ],
        "good": [
            _p('if (password_verify($_POST["password"], $row["password"])) { login($row); }'),
            _p('if ($_POST["password"] !== $_POST["password_confirm"]) { fail(); }'),
            _p('if ($password === $passwordConfirmation) { save(); }'),
            _p('if ($password == "") { fail(); }'),
            _p('if ($request->password !== $request->password_confirmation) { fail(); }'),
        ],
    },
    {
        "id": "php-password-weak-hash",
        "rule": "S9",
        "level": "fix",
        "langs": ["php"],
        "flags": "i",
        "call": {
            "callee": r"(?<![\w>:$-])\\?(?:md5|sha1|crc32|hash)",
            "args_match": (
                r"\$\w{0,30}(?:password|passwd|passphrase|pwd)(?:_?(?:raw|plain|str|input|hash|salt|\d))?(?!\w)"
                r"|(?:->|\[\s*['\"])\w{0,20}(?:password|passwd|passphrase|pwd)['\"]?(?!\w)"
                r"|\(\s*['\"](?:password|passwd|pwd)['\"]\s*\)|\$pass(?!\w)"
            ),
            "args_missing": r"token|_reset|crc32b|&\w+=",
        },
        "unless_near": (r"\b(?:password_hash|password_verify|Hash::(?:make|check)|\w*pwned\w*|hibp)\b", 4),
        "message": "Password hashed with a fast digest (md5, sha1, sha256): a leaked table is cracked offline",
        "fix": "password_hash($password, PASSWORD_ARGON2ID) or PASSWORD_DEFAULT, checked with password_verify(); Laravel Hash::make()",
        "ref": REF,
        "bad": [
            _p('$hash = md5($salt . $password);'),
            _p('$stored = sha1($_POST["password"]);'),
            _p('$digest = hash("sha256", $user->password);'),
            _p('$pw = md5($request->input("password"));'),
            _p('$user->password = hash("sha512", $userPassword . $salt);'),
        ],
        "good": [
            _p('$hash = password_hash($password, PASSWORD_ARGON2ID);'),
            _p('$tokenHash = hash("sha256", $resetToken);'),
            _p('$checksum = sha1($fileContents);'),
            _p('$prefix = strtoupper(substr(sha1($password), 0, 5));\n$url = "https://api.pwnedpasswords.com/range/" . $prefix;'),
            _p('$key = md5("password_policy" . $tenant);'),
            _p('$h = hash("sha256", $passwordResetToken);'),
            _p('$sig = md5("project_id=" . $id . "&msisdn=" . $msisdn . "&password=" . $password);'),
        ],
    },
    {
        "id": "php-weak-random-secret",
        "rule": "S10",
        "level": "fix",
        "langs": ["php"],
        "check": secret_from_weak_random,
        "message": "A token, password, code or key comes from a predictable random generator (rand, mt_rand, uniqid)",
        "fix": "bin2hex(random_bytes(32)); numeric code: random_int(100000, 999999); Laravel Str::random(40)",
        "ref": REF,
        "bad": [
            _p('$token = md5(uniqid((string) mt_rand(), true));'),
            _p('$otp = rand(100000, 999999);'),
            _p('$apiKey = substr(str_shuffle($chars), 0, 32);'),
            _p('function generateResetToken(): string {\n    return uniqid("rst_", true);\n}'),
            _p('$merchant = ["username" => $name, "password" => mt_rand(111111, 999999)];'),
            _p('function generatePassword($length = 8) {\n    $str = "";\n    for ($i = 0; $i < $length; $i++) {\n        $str .= $chars[rand(0, strlen($chars) - 1)];\n    }\n    return $str;\n}'),
            _p('$user->verification_code = mt_rand(1000, 9999);'),
            _p('$code = rand(100000, 999999);\nMail::to($user)->send(new LoginCode($code));'),
        ],
        "good": [
            _p('$token = bin2hex(random_bytes(32));'),
            _p('$otp = random_int(100000, 999999);'),
            _p('$delayMs = mt_rand(100, 500);'),
            _p('$this->docStringEndToken = "_END_" . mt_rand();\nfunction macPlatformToken() {\n    return "Mac OS X 10_" . mt_rand(5, 8);\n}'),
            _p('$winner = $players[array_rand($players)];'),
            _p('$filename = uniqid("upload_", true) . ".tmp";'),
            _p('function generatePassword(): string {\n    return bin2hex(random_bytes(12));\n}\nfunction jitter() {\n    return mt_rand(1, 100);\n}'),
            _p('$token = Str::random(40);\n$color = rand(0, 255);'),
        ],
    },
    {
        "id": "php-loose-secret-compare",
        "rule": "S10",
        "level": "check",
        "langs": ["php"],
        "view": "nostr",
        "pattern": (
            r"(?:\$|->)(?!\w*(?i:is_|has_|show|use_))\w{0,40}?(?i:hash|hmac|signature|sig|token|secret|api_?key|digest|csrf|nonce)\)?\s*[!=]=(?!=)\s*(?:\$|hash\w*\(|md5\(|sha1\(|request\()"
            r"|(?:hash_hmac|hash)\s*\([^()\n]{1,160}\)\s*[!=]==?\s*\$"
            r"|(?:\$|->)\w{0,40}?(?i:hmac|signature)\s*[!=]==\s*(?:\$|hash\w*\()"
        ),
        "unless": r"\$(?:T_|token\s*[!=]==?\s*\$(?:this->)?(?:open|close|end|char|type))|(?i:(?:file|content|checksum|etag|cache|commit|git)\w*hash)|(?i:hash)_?(?:file|algo)|_file\s*\(",
        "excludes": r"\btoken_get_all\s*\(|\bPhpToken\b|\bclass\s+\w*(?:Lexer|Parser|Tokenizer)\b",
        "message": "Hash, token or signature compared with == or ===: timing leak, and == also juggles '0e...' strings",
        "fix": "hash_equals($known, $given), after is_string($given)",
        "ref": REF,
        "bad": [
            _p('if ($givenToken == $storedToken) { grantAccess(); }'),
            _p('if ($signature != $expectedSignature) { abort(403); }'),
            _p('if ($hmac == $headerHash) { acceptWebhook(); }'),
            _p('if (hash_hmac("sha256", $body, $secret) === $_SERVER["HTTP_X_SIGNATURE"]) { accept(); }'),
            _p('if ($request->api_key != $client->key) { abort(401); }'),
        ],
        "good": [
            _p('if (is_string($givenToken) && hash_equals($storedToken, $givenToken)) { grantAccess(); }'),
            _p('if ($token == null) { return; }'),
            _p('if ($token != "") { register($token); }'),
            _p('if ($fileHash === $previousHash) { return; }'),
            _p('if ($token->type == $expected) { next(); }'),
            _p('if ($contentHash == $cached) { return 304; }'),
        ],
    },
    {
        "id": "php-tls-verify-off",
        "rule": "S10",
        "level": "fix",
        "langs": ["php"],
        "pattern": (
            r"\bCURLOPT_SSL_VERIFY(?:PEER|HOST)\s*(?:=>|,)\s*(?:false|0)\b"
            r"|['\"](?:verify_peer|verify_host|verify_peer_name)['\"]\s*=>\s*(?:false|0)\b|['\"]allow_self_signed['\"]\s*=>\s*true\b"
            r"|(?<!Auth::routes\()(?<!Auth::routes\(\[)['\"]verify['\"]\s*=>\s*false\b"
            r"|\bRequestOptions::VERIFY\s*=>\s*false\b|(?:->|::)withoutVerifying\s*\(\s*\)|->setDefaultOption\s*\(\s*['\"]verify['\"]\s*,\s*false"
        ),
        "unless": r"\bAuth::routes\s*\(",
        "flags": "i",
        "message": "TLS certificate verification is off: anyone on the path can read and change the traffic",
        "fix": "leave verification on; for a private CA set CURLOPT_CAINFO or 'verify' => '/etc/ssl/private-ca.pem'",
        "ref": REF,
        "bad": [
            _p('curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);'),
            _p('curl_setopt_array($ch, [CURLOPT_SSL_VERIFYHOST => 0]);'),
            _p('$client = new GuzzleHttp\\Client(["verify" => false, "timeout" => 5]);'),
            _p('$res = Http::withoutVerifying()->timeout(5)->get($url);'),
            _p('$ctx = stream_context_create(["ssl" => ["verify_peer" => false, "verify_peer_name" => false]]);'),
        ],
        "good": [
            _p('curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);'),
            _p('$client = new GuzzleHttp\\Client(["verify" => "/etc/ssl/private-ca.pem", "timeout" => 5]);'),
            _p('// Never set CURLOPT_SSL_VERIFYPEER => false'),
            _p('Auth::routes(["register" => false, "verify" => false]);'),
            _p('curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);'),
        ],
    },
    {
        "id": "php-weak-cipher",
        "rule": "S10",
        "level": "fix",
        "langs": ["php"],
        "check": broken_cipher,
        "message": "Broken cipher: mcrypt_*, ECB mode, DES, RC2, RC4 or Blowfish",
        "fix": "openssl_encrypt($data, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag) with $iv = random_bytes(12), or sodium_crypto_secretbox()",
        "ref": REF,
        "bad": [
            _p('$ct = openssl_encrypt($data, "aes-256-ecb", $key);'),
            _p('$ct = openssl_encrypt($data, "des-ede3", $key, 0, $iv);'),
            _p('$ct = mcrypt_encrypt(MCRYPT_RIJNDAEL_128, $key, $data, MCRYPT_MODE_CBC, $iv);'),
            _p('$method = "AES-128-ECB";\n$ct = openssl_encrypt(\n    $data,\n    $method,\n    $key\n);'),
            _p('$ct = openssl_encrypt($data, "aes-256-cbc", $key, 0, "1234567890123456");'),
        ],
        "good": [
            _p('$ct = openssl_encrypt($data, "aes-256-gcm", $key, OPENSSL_RAW_DATA, random_bytes(12), $tag);'),
            _p('$ct = sodium_crypto_secretbox($data, random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES), $key);'),
            _p('$iv = random_bytes(16);\n$ct = openssl_encrypt($data, "aes-256-cbc", $key, OPENSSL_RAW_DATA, $iv);'),
            _p('$currency = "des";\n$ok = openssl_verify($data, $sig, $pub, OPENSSL_ALGO_SHA256);'),
        ],
    },
    # ---------------------------------------------------------- S11 / S16 / S19 ---
    {
        "id": "php-debug-dump",
        "rule": "S11",
        "level": "check",
        "langs": ["php"],
        "call": {
            "callee": r"(?<![\w>:$-])\\?(?:dd|ddd|dump|var_dump|phpinfo|print_r|var_export)",
            "args_missing": r",\s*(?:true|1|return\s*:\s*true)\s*$|^\s*(?:'[^'\n]{0,200}'|\"[^\"$\n]{0,200}\")\s*$",
        },
        "excludes": r"\bextends\s+\w*Command\b|^#!.{0,40}php|\bPHP_SAPI\b|\bphp_sapi_name\b",
        "message": "Debug output (dd / dump / var_dump / print_r / phpinfo) in application code shows internals to visitors",
        "fix": "delete it, or log chosen fields: Log::debug('order', ['id' => $order->id]) / $logger->debug(...)",
        "ref": REF,
        "bad": [
            _p('dd($request->all());'),
            _p('var_dump($user);'),
            _p('phpinfo();'),
            _p('print_r($response);'),
            _p('echo "<pre>";\nprint_r($rows);\nexit;'),
            _p('if ($debug) { dump($query, $bindings); }'),
        ],
        "good": [
            _p('$formatted = print_r($data, true);'),
            _p('$phpCode = var_export($config, true);'),
            _p('$dumper->dump($ast);\n$query->dd();'),
            _p('// var_dump($user);'),
            _p('class SyncCommand extends Command {\n    public function handle() { dump($this->argument("name")); }\n}'),
            _p('function dump($value) { return $value; }'),
        ],
    },
    {
        "id": "php-log-secret",
        "rule": "S11",
        "level": "check",
        "langs": ["php"],
        "check": log_secret,
        "excludes": r"\btoken_get_all\s*\(|\bclass\s+\w*(?:Lexer|Tokenizer)\b",
        "max_per_file": 5,
        "message": "A password, token or key is written to the log",
        "fix": "log ids and event names: Log::info('login failed', ['user_id' => $user->id]); mark parameters #[\\SensitiveParameter]",
        "ref": REF,
        "bad": [
            _p('Log::info("login", ["password" => $password]);'),
            _p('$logger->debug("using token", ["token" => $token]);'),
            _p('Log::warning("request failed", $request->all());'),
            _p('error_log("reset token for $email: $token");'),
            _p('Log::channel("audit")->info("auth", ["pw" => $request->password]);'),
        ],
        "good": [
            _p('Log::info("password reset requested", ["user_id" => $user->id]);'),
            _p('$logger->debug("token length", ["len" => strlen($token)]);'),
            _p('Log::info("order created", ["order_id" => $order->id]);'),
            _p('Log::warning("password is wrong", ["has_token" => isset($token)]);'),
            _p('$this->mailer->send($user, $token);'),
        ],
    },
    {
        "id": "php-display-errors-on",
        "rule": "S16",
        "level": "check",
        "langs": ["php"],
        "call": {
            "callee": r"(?<![\w>:$-])\\?ini_set",
            "args_match": r"['\"]display_(?:startup_)?errors['\"]\s*,\s*(?:['\"](?:1|on|true|yes)['\"]|(?:1|true)\b)",
        },
        "flags": "i",
        "excludes": r"^#!.{0,40}php|\bPHP_SAPI\b|\bphp_sapi_name\b",
        "unless_near": (r"\b(?:app_debug|app_env|debug|environment|is_?dev\w*|is_?local|WP_DEBUG)\b", 3),
        "message": "display_errors is switched on: visitors see stack traces, paths and SQL",
        "fix": "ini_set('display_errors', '0'); ini_set('log_errors', '1'); and one exception handler that returns a generic message",
        "ref": REF,
        "bad": [
            _p('ini_set("display_errors", "1");'),
            _p("ini_set('display_errors', 'On');"),
            _p("error_reporting(E_ALL);\nini_set('display_errors', 1);"),
        ],
        "good": [
            _p('ini_set("display_errors", "0");\nini_set("log_errors", "1");'),
            _p('// ini_set("display_errors", "1");'),
            _p('if ($debug) {\n    ini_set("display_errors", "1");\n}'),
        ],
    },
    {
        "id": "php-catch-leaks-exception",
        "rule": "S16",
        "level": "check",
        "langs": ["php"],
        "check": catch_leaks_exception,
        "message": "The text of an internal error is sent to the client: SQL, paths and host names leak",
        "fix": "report($e) or $logger->error(...) with a request id; return a generic message and that id",
        "ref": REF,
        "bad": [
            _p('try {\n    charge($order);\n} catch (\\Throwable $e) {\n    return response()->json(["error" => $e->getMessage()], 500);\n}'),
            _p('try {\n    runQuery($pdo);\n} catch (\\PDOException $e) {\n    echo $e->getTraceAsString();\n}'),
            _p('try {\n    $pdo = connect();\n} catch (PDOException $e) {\n    die("Connection failed: " . $e->getMessage());\n}'),
            _p('try {\n    save($order);\n} catch (Exception $exception) {\n    DB::rollBack();\n    return response()->json([\n        "message" => $exception->getMessage(),\n    ], 500);\n}'),
        ],
        "good": [
            _p('try {\n    charge($order);\n} catch (\\Throwable $e) {\n    Log::error("charge failed", ["error" => $e->getMessage(), "request_id" => $reqId]);\n    return response()->json(["error" => "Internal error", "request_id" => $reqId], 500);\n}'),
            _p('try {\n    charge($order);\n} catch (\\DomainException $e) {\n    throw $e;\n}'),
            _p('try {\n    charge($order);\n} catch (InsufficientFunds $e) {\n    return response()->json(["error" => $e->getMessage()], 422);\n}'),
            _p('try {\n    sync();\n} catch (\\Exception $e) {\n    $job->update(["note" => json_encode($e->getMessage())]);\n    return false;\n}'),
            _p('try {\n    sync();\n} catch (\\Exception $e) {\n    echo "[X] " . $e->getMessage() . "\\n";\n}'),
        ],
    },
    {
        "id": "php-chmod-777",
        "rule": "S19",
        "level": "fix",
        "langs": ["php"],
        "pattern": r"(?<![\w$])chmod\s*\([^;\n]{1,120},\s*(?:0o?[0-7]?777|0o?[0-7]?666)\s*\)|(?:^|[;{])\s{0,40}umask\s*\(\s*0+\s*\)",
        "unless": r"&\s*~\s*umask|~\s*umask",
        "unless_near": (r"\bunlink\s*\(|\brmdir\s*\(", 1),
        "message": "World-writable permissions (0777 / 0666 or umask 0): any local user can replace the files",
        "fix": "chmod($dir, 0750) for directories, chmod($file, 0640) for files, owned by the PHP-FPM user",
        "ref": REF,
        "bad": [
            _p('chmod($uploadDir, 0777);'),
            _p('@chmod(storage_path("app/exports"), 0777);'),
            _p('umask(0);\nmkdir($dir, 0777, true);'),
        ],
        "good": [
            _p('chmod($uploadDir, 0750);'),
            _p('mkdir($dir, 0755, true);'),
            _p('chmod($path, 0666 & ~umask());'),
            _p('chmod($path, 0666);\nunlink($path);'),
            _p('$old = umask(0);\nmkdir($dir, 0750);\numask($old);'),
        ],
    },
    # --------------------------------------------------------------- S15 / S7 ---
    {
        "id": "php-csrf-wildcard-except",
        "rule": "S15",
        "level": "check",
        "langs": ["php"],
        "multiline": (
            r"(?:\$except\s{0,3}=\s{0,3}(?:\[|array\()|(?:validateCsrfTokens|preventRequestForgery)\s{0,3}\(\s{0,40}(?:except\s{0,3}:\s{0,3})?\[)[^\])]{0,300}?['\"]/?\*['\"]"
            r"|->withoutMiddleware\s{0,3}\([^;)]{0,120}\b(?:VerifyCsrfToken|ValidateCsrfToken|PreventRequestForgery)::class"
        ),
        "message": "CSRF protection is removed forevery route here ('*' exception or withoutMiddleware)",
        "fix": "keep the CSRF middleware on for cookie-authenticated routes; exempt single signature-checked paths such as 'webhooks/stripe'",
        "ref": REF,
        "bad": [
            _p('class VerifyCsrfToken extends Middleware {\n    protected $except = ["*"];\n}'),
            _p('$middleware->validateCsrfTokens(except: ["/*"]);'),
            _p('class VerifyCsrfToken extends Middleware {\n    protected $except = [\n        "*",\n    ];\n}'),
            _p('$middleware->preventRequestForgery(except: ["*"]);'),
            _p('Route::post("/transfer", [TransferController::class, "store"])->withoutMiddleware([VerifyCsrfToken::class]);'),
        ],
        "good": [
            _p('class VerifyCsrfToken extends Middleware {\n    protected $except = ["webhooks/stripe"];\n}'),
            _p('$middleware->validateCsrfTokens(except: ["webhooks/stripe"]);'),
            _p('class VerifyCsrfToken extends Middleware {\n    protected $except = ["webhooks/*"];\n}'),
            _p('Route::get("/health", HealthController::class)->withoutMiddleware([ThrottleRequests::class]);'),
        ],
    },
    {
        "id": "php-cookie-insecure",
        "rule": "S7",
        "level": "check",
        "langs": ["php"],
        "check": cookie_flags,
        "message": "Session or token cookie without both Secure and HttpOnly",
        "fix": "setcookie($name, $value, ['expires' => $t, 'path' => '/', 'secure' => true, 'httponly' => true, 'samesite' => 'Lax'])",
        "ref": REF,
        "bad": [
            _p('setcookie("session_id", $sid, time() + 3600, "/");'),
            _p('setcookie("auth_token", $tok, ["expires" => time() + 3600, "path" => "/"]);'),
            _p('setcookie("remember_token", $token, time() + 86400 * 30);'),
        ],
        "good": [
            _p('setcookie("session_id", $sid, ["expires" => time() + 3600, "path" => "/", "secure" => true, "httponly" => true, "samesite" => "Lax"]);'),
            _p('setcookie("session_id", $sid, time() + 3600, "/", "", true, true);'),
            _p('setcookie("theme", "dark", time() + 86400, "/");'),
            _p('setcookie("session_id", "", time() - 3600, "/");'),
            _p('setcookie("auth_token", $tok, $cookieOptions);'),
        ],
    },
    # ------------------------------------------------------ P6 / P7 / P11 ---
    {
        "id": "php-query-in-loop",
        "rule": "P6",
        "level": "check",
        "langs": ["php"],
        "check": query_in_loop,
        "message": "Database call inside a loop: one round trip per item (N+1)",
        "fix": "load once before the loop: ->with('customer'), whereIn('id', $ids)->get()->keyBy('id'); write with upsert() / one multi-row INSERT",
        "ref": REF,
        "bad": [
            _p('foreach ($orders as $order) {\n    $customer = Customer::find($order->customer_id);\n}'),
            _p('foreach ($userIds as $id) {\n    $rows = DB::select("SELECT * FROM invoices WHERE user_id = ?", [$id]);\n}'),
            _p('foreach ($items as $item)\n{\n    $stmt = $this->db->prepare("SELECT stock FROM items WHERE id = ?");\n    $stmt->execute([$item["id"]]);\n}'),
            _p('while ($row = mysqli_fetch_assoc($res)) {\n    $r = mysqli_query($conn, "SELECT name FROM users WHERE id = " . (int) $row["user_id"]);\n}'),
        ],
        "good": [
            _p('$orders = Order::with("customer:id,name")->limit(50)->get();\nforeach ($orders as $order) {\n    echo $order->customer->name;\n}'),
            _p('foreach ($batches as $batch) {\n    DB::table("items")->insert($batch);\n}'),
            _p('foreach (array_chunk($ids, 500) as $part) {\n    $rows = Order::whereIn("id", $part)->get();\n}'),
            _p('foreach ($ids as $id) {\n    $rules[] = Rule::exists("orders", "id")->where("user_id", $id);\n}'),
            _p('foreach ($orders as $order) {\n    $name = Str::of($order->name)->trim();\n}\n$first = Order::where("id", 1)->first();'),
        ],
    },
    {
        "id": "php-model-all-filter",
        "rule": "P7",
        "level": "check",
        "langs": ["php"],
        "multiline": (
            r"\b(?!(?:Request|Input|Session|Cookie|Config|Collection|Route)::)[A-Z]\w{0,60}::all\s{0,3}\(\s{0,3}\)\s{0,80}->\s{0,3}(?:filter|reject|where|whereIn|firstWhere|first|count|sortBy|sortByDesc|take|slice|each|map|pluck|sum|isEmpty)\s{0,3}\("
            r"|(?<![\w>$])(?:count|foreach)\s{0,3}\(\s{0,3}(?!(?:Request|Input|Session|Config)::)[A-Z]\w{0,60}::all\s{0,3}\(\s{0,3}\)"
            r"|(?<!\w)->get\s{0,3}\(\s{0,3}\)\s{0,80}->(?:count|isEmpty|isNotEmpty)\s{0,3}\("
            r"|(?<=\w\))->get\s{0,3}\(\s{0,3}\)\s{0,80}->(?:count|isEmpty|isNotEmpty)\s{0,3}\("
        ),
        "message": "Rows are loaded into PHP memory only to be counted, filtered, sorted or walked there",
        "fix": "let SQL do it: ->count(), ->exists(), ->where(...)->limit(50)->get(); walk big tables with ->lazyById(1000)",
        "ref": REF,
        "bad": [
            _p('$active = Order::all()->filter(fn ($o) => $o->status === "paid");'),
            _p('$total = User::all()->count();'),
            _p('$n = Order::where("status", "paid")->get()->count();'),
            _p('foreach (Order::all() as $order) {\n    export($order);\n}'),
        ],
        "good": [
            _p('$active = Order::where("status", "paid")->limit(100)->get();'),
            _p('$total = User::count();'),
            _p('$data = Request::all();\n$n = Order::where("status", "paid")->count();'),
            _p('foreach (Order::lazyById(1000) as $order) {\n    export($order);\n}'),
        ],
    },
    {
        "id": "php-curl-no-timeout",
        "rule": "P11",
        "level": "check",
        "langs": ["php"],
        "check": curl_no_timeout,
        "message": "curl_exec() in a file that sets no CURLOPT_TIMEOUT: a stalled server holds the worker forever",
        "fix": "curl_setopt_array($ch, [CURLOPT_CONNECTTIMEOUT => 3, CURLOPT_TIMEOUT => 10])",
        "ref": REF,
        "bad": [
            _p('$ch = curl_init($url);\ncurl_setopt($ch, CURLOPT_RETURNTRANSFER, true);\n$res = curl_exec($ch);'),
            _p('$ch = curl_init("https://api.example.com/data");\n$body = curl_exec($ch);'),
        ],
        "good": [
            _p('$ch = curl_init($url);\ncurl_setopt_array($ch, [CURLOPT_CONNECTTIMEOUT => 3, CURLOPT_TIMEOUT => 10, CURLOPT_RETURNTRANSFER => true]);\n$res = curl_exec($ch);'),
            _p('$ch = curl_init($url);\ncurl_setopt($ch, CURLOPT_TIMEOUT_MS, 5000);\n$res = curl_exec($ch);'),
            _p('curl_setopt_array($ch, $this->options);\n$res = curl_exec($ch);'),
        ],
    },
    {
        "id": "php-guzzle-no-timeout",
        "rule": "P11",
        "level": "check",
        "langs": ["php"],
        "check": guzzle_no_timeout,
        "message": "Guzzle client in a file that sets no timeout: the default is 0, wait forever",
        "fix": "new GuzzleHttp\\Client(['connect_timeout' => 3, 'timeout' => 10])",
        "ref": REF,
        "bad": [
            _p('use GuzzleHttp\\Client;\n$client = new Client(["base_uri" => "https://api.example.com"]);'),
            _p('$client = new \\GuzzleHttp\\Client();'),
            _p('use GuzzleHttp\\Client as GuzzleHttpClient;\n$client = new GuzzleHttpClient(["verify" => true]);'),
        ],
        "good": [
            _p('use GuzzleHttp\\Client;\n$client = new Client(["base_uri" => "https://api.example.com", "timeout" => 10, "connect_timeout" => 3]);'),
            _p('use GuzzleHttp\\Client;\n$client = new Client($httpConfig);'),
            _p('use Aws\\S3\\Client;\n$client = new Client(); // not GuzzleHttp'),
            _p('use GuzzleHttp\\Client;\n$client = new Client();\n$res = $client->get($url, [RequestOptions::TIMEOUT => 5]);'),
        ],
    },
]
