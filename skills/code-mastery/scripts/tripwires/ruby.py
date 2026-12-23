#!/usr/bin/env python3
"""Ruby and ERB tripwires for self_check.py (language keys: ruby, erb).

Contract: README.md.
Test alone:  python3 scripts/self_check.py --self-test --pack ruby
Exit codes (through the engine): 0 = clean, 1 = FIX findings, 2 = usage / I/O error.

Most rules judge the origin of a value. A value taken straight from the request
(params, cookies, request.*), also through one local variable of the same method,
is "request data"; a value that is converted, quoted, looked up in a constant or
checked with include? is not reported.
"""
from __future__ import annotations

import bisect
import re

REF = "references/lang/ruby.md"

# --- reading Ruby expressions ------------------------------------------------
# Request data at the start of an expression, after harmless wrappers.
_REQ = (
    r"(?:(?<![\w.@:])(?:(?:request\.)?params\b(?=\s*\[|\.(?:fetch|dig|require|expect|to_unsafe_h|values|slice)\b)"
    r"|(?:request\.)?cookies(?:\.(?:signed|encrypted|permanent))?(?=\s*\[)"
    r"|request\.(?:referr?er|query_string|raw_post|user_agent|fullpath|original_url|body(?:\.read)?|headers|env|GET|POST|query_parameters|request_parameters)\b))"
)
_WRAP = (
    r"(?:(?:String|URI|URI\.parse|URI\.decode_www_form_component|URI\.unescape|CGI\.unescape|Addressable::URI\.parse|Base64\.\w+"
    r"|Pathname|Pathname\.new|Arel\.sql|Sequel\.lit|JSON\.parse)\s*\(\s*)"
)
_REQ_START = re.compile(r"^[\s(*]{0,8}" + _WRAP + r"{0,3}" + _REQ)
_REQ_ANY = re.compile(_REQ)
# What turns request data into something harmless when it follows in the chain.
_CONVERTED = re.compile(
    r"\.(?:to_i|to_f|to_d|to_r|to_date|to_time|to_datetime|size|length|count|bytesize|present\?|blank\?|nil\?|empty\?|any\?|key\?"
    r"|presence_in|in\?|include\?|match\?|start_with\?|end_with\?|eql\?|tempfile|path|read|hash|parameterize|shellescape|permit|content_type)"
    r"(?![\w?])|(?:==|!=|=~|===)|\bquote\w*\s*[( ]|\bsanitize\w*\s*[( ]|&\s*[A-Z]"
)
_HEREDOC = re.compile(r"<<[~-]?(['\"`]?)([A-Za-z_]\w*)\1")
_PCT_STRING = re.compile(r"%([Qq]?)([({\[|!])")
_CLOSER = {"(": ")", "{": "}", "[": "]", "|": "|", "!": "!"}
_CHUNK_STOP = re.compile(r"[()\[\]{}+,\n;]")
_ARG_STOP = re.compile(r"[()\[\]{}\n;]|(?<![\w.:@$])(?:do|if|unless|rescue|and|or|while|until|then)(?![\w:?!])|%>")
_BARE_START = r"[ \t]+(?!(?:if|unless|do|and|or|rescue|while|until|then|end|in|is|the|to|for)\b)(?=[\"'`@$\w\[*]|:[\w\"]|::[A-Z]|<<[~-]|%[qQwWi]?[({\[])"


def _calls(ctx, callee, limit=3000):
    """(line, callee text, start, end) for each call, with or without parentheses.
    start and end are the offsets of the argument text."""
    nostr = ctx.nostr
    rx = _call_rx(callee)
    for m in rx.finditer(nostr):
        start = nostr.rfind("\n", 0, m.start()) + 1
        if re.search(r"\bdef\s+(?:self\.)?$|\balias\w*\s[^\n]{0,60}$", nostr[max(start, m.start() - 80):m.start()]):
            continue
        paren = m.group("open") is not None
        end = _args_end(nostr, m.end(), paren, limit)
        if end is None:
            continue
        yield ctx.line_of(m.start("name")), m.group("name"), m.end(), end


_RX = {}


def _call_rx(callee):
    rx = _RX.get(callee)
    if rx is None:
        rx = _RX[callee] = re.compile(r"(?P<name>" + callee + r")(?:(?P<open>\()|" + _BARE_START + r")")
    return rx


def _args_end(nostr, pos, paren, limit):
    depth = 0
    for m in _ARG_STOP.finditer(nostr, pos, pos + limit):
        tok = m.group()
        if tok in ("(", "[", "{"):
            depth += 1
        elif tok in (")", "]", "}"):
            if depth == 0:
                return m.start()
            depth -= 1
        elif paren or depth:
            continue
        elif tok == "\n":
            before = nostr[max(pos, m.start() - 200):m.start()].rstrip()
            if before.endswith((",", "\\", "+", "||", "&&")) or re.match(r"[ \t]{0,80}\.\w", nostr[m.end():m.end() + 90]):
                continue
            return m.start()
        else:
            return m.start()
    if paren or len(nostr) > pos + limit:
        return None
    return len(nostr)


def _split(ctx, start, end, most=8):
    """(start, end) of each top-level argument."""
    out = []
    depth = 0
    begin = start
    for m in re.finditer(r"[()\[\]{},]", ctx.nostr[start:end]):
        tok = m.group()
        if tok in "([{":
            depth += 1
        elif tok in ")]}":
            depth -= 1
        elif depth == 0:
            out.append((begin, start + m.start()))
            begin = start + m.end()
            if len(out) >= most:
                return out
    out.append((begin, end))
    return out


class _Var(str):
    """The text of a spliced expression that knows its offset in the source."""
    at = 0


def _var(text, at):
    var = _Var(text.strip())
    var.at = at
    return ("v", var)


def _interpolated(code, i, end, close, opener, out):
    """Read a double-quoted body from i up to its closer; returns the offset after it."""
    begin = i
    depth = 0
    while i < end:
        c = code[i]
        if c == "\\":
            i += 2
            continue
        if c == "#" and code[i + 1:i + 2] == "{":
            if i > begin:
                out.append(("s", code[begin:i]))
            j = i + 2
            nest = 1
            while j < end and nest:
                if code[j] == "{":
                    nest += 1
                elif code[j] == "}":
                    nest -= 1
                j += 1
            out.append(_var(code[i + 2:j - 1], i + 2))
            i = begin = j
            continue
        if close and c == close and depth == 0:
            break
        if opener and c == opener:
            depth += 1
        elif close and c == close:
            depth -= 1
        i += 1
    out.append(("s", code[begin:min(i, end)]))
    return i + 1


def _heredoc(ctx, m, out):
    """Read the body that belongs to the heredoc opener m; returns (body start, body end)."""
    code = ctx.code
    begin = code.find("\n", m.end()) + 1
    if not begin:
        return None
    stop = re.compile(r"^[ \t]*" + re.escape(m.group(2)) + r"[ \t]*$", re.M).search(code, begin, begin + 12000)
    if stop is None:
        return None
    if m.group(1) == "'":
        out.append(("s", code[begin:stop.start()]))
    else:
        _interpolated(code, begin, stop.start(), "", "", out)
    return begin, stop.end()


def _pieces(ctx, i, end):
    """The parts of a string expression: ("s", literal text) and ("v", spliced expression)."""
    code, nostr = ctx.code, ctx.nostr
    out = []
    skip = None
    n = 0
    while i < end and n < 60:
        n += 1
        if skip and skip[0] <= i < skip[1]:
            i = skip[1]
            continue
        c = code[i]
        if c in " \t\r\n+\\":
            i += 1
            continue
        if c == ",":
            break
        if c == '"':
            i = _interpolated(code, i + 1, end, '"', "", out)
            continue
        if c == "'":
            j = i + 1
            while j < end and code[j] != "'":
                j += 2 if code[j] == "\\" else 1
            out.append(("s", code[i + 1:j]))
            i = j + 1
            continue
        m = _HEREDOC.match(code, i) if c == "<" else None
        if m:
            skip = _heredoc(ctx, m, out)
            i = m.end()
            continue
        m = _PCT_STRING.match(code, i, end) if c == "%" else None
        if m:
            opener, close = m.group(2), _CLOSER[m.group(2)]
            if m.group(1) == "q":
                j = code.find(close, m.end(), end)
                j = end if j < 0 else j
                out.append(("s", code[m.end():j]))
                i = j + 1
            else:
                i = _interpolated(code, m.end(), end, close, opener if opener != close else "", out)
            continue
        depth = 0
        j = i
        for m in _CHUNK_STOP.finditer(nostr, i, end):
            tok = m.group()
            if tok in "([{":
                depth += 1
            elif tok in ")]}":
                depth -= 1
                if depth < 0:
                    j = m.start()
                    break
            elif depth == 0 and not (tok == "\n" and re.match(r"\s{0,80}\.\w", nostr[m.start():m.start() + 90])):
                j = m.start()
                break
        else:
            j = end
        chunk = code[i:j]
        if chunk[:1] == "%" and out and out[-1][0] == "s" and "%s" in out[-1][1]:
            text = out.pop()[1]
            head, _sep, tail = text.partition("%s")
            out.extend([("s", head), _var(chunk[1:].strip(" []"), i), ("s", tail)])
        elif chunk[:1] == "." and out:
            pass                                       # .squish, .freeze and so on after a literal
        elif chunk.strip():
            out.append(_var(chunk, i))
        i = max(j, i + 1)
    return out


# --- where a value comes from --------------------------------------------------
_DEF = re.compile(r"^[ \t]*(?:private[ \t]+|protected[ \t]+)?def[ \t]", re.M)
_ASSIGN = re.compile(r"(?<![\w.@$:?])(@{0,2}[a-z_]\w*)[ \t]*(?:\|\|)?=(?![=~>])[ \t]*")
_LITERAL = re.compile(r"^\s*(?:'[^'\n]*'|\"[^\"#\n]*\"|-?\d[\d_.]*|:\w+|nil|true|false)\s*$")
_CONST = re.compile(r"^\s*(?:self\.class::|::)?[A-Z][A-Z0-9_]+(?:::[A-Z][A-Z0-9_]+)*\b(?!\s*::)|^\s*(?:[A-Z]\w*::)+[A-Z][A-Z0-9_]+\b")
_SAFE_EXPR = re.compile(
    r"\.(?:to_i|to_f|to_d|size|length|count|quoted_\w+|table_name|primary_key|shellescape|iso8601|xmlschema|strftime|quoted_table_name|object_id|pid)\b"
    r"(?!\s*==)|\b(?:quote\w*|sanitize_sql\w*|connection\.quote\w*|escape_\w+|shellescape|shelljoin|Shellwords\.\w+|h|html_escape|escape_once|sanitize"
    r"|escapeHTML|escape_html|escape_javascript|json_escape|number_\w+|Integer|Float|BigDecimal|SecureRandom\.\w+|Time\.\w+|Date\.\w+|Rails\.root|Dir\.pwd"
    r"|RbConfig\.\w+|placeholders?|table_name|__dir__|__FILE__)\b|\.(?:map|collect)\s*(?:\{|\()[^\n]{0,60}['\"]\?['\"]|\[\s*['\"]\?['\"]\s*\]\s*\*|['\"]\?,?\s?['\"]\s*\*"
)
_NUMBER_OR_ENUM = re.compile(r"^[\w.\s()]{1,60}[*/][\w.\s()]{1,60}$|^[A-Z]\w*\.[a-z_]\w*s\[")
_TERNARY = re.compile(r"\?\s*(?:(?:'[^'\n]*'|\"[^\"#\n]*\"|:\w+|\d+)\s*:\s*(?:'[^'\n]*'|\"[^\"#\n]*\"|:\w+|\d+))\s*$")


class _Facts(object):
    """How the variables of one file are filled, method by method."""

    def __init__(self, ctx):
        self.ctx = ctx
        self.defs = [m.start() for m in _DEF.finditer(ctx.nostr)]
        self.sets = {}
        for m in _ASSIGN.finditer(ctx.nostr):
            self.sets.setdefault(m.group(1), []).append(m.end())
        self.memo = {}

    def scope(self, pos):
        k = bisect.bisect_right(self.defs, pos)
        return (self.defs[k - 1] if k else 0, self.defs[k] if k < len(self.defs) else len(self.ctx.nostr))

    def rights(self, name, pos):
        """The offsets of the right-hand sides that fill this variable."""
        if name.startswith("@"):
            return self.sets.get(name, [])[:8]
        starts = self.sets.get(name)
        if not starts:
            return []
        lo, _hi = self.scope(pos)
        k = bisect.bisect_right(starts, pos)
        return [p for p in starts[max(0, k - 6):k] if p >= lo]

    def contained(self, pos):
        """True when the method around pos keeps a path inside a base directory."""
        lo, hi = self.scope(pos)
        hit = self.memo.get(lo)
        if hit is None:
            hit = self.memo[lo] = _CONTAINED.search(self.ctx.code[lo:min(hi, lo + 20000)]) is not None
        return hit

    def right_end(self, start):
        end = _args_end(self.ctx.nostr, start, False, 3000)
        return start if end is None else end

    def checked(self, name, pos):
        """True when the method compares the value with a list or a whole-string pattern."""
        lo, hi = self.scope(pos)
        key = (name, lo)
        hit = self.memo.get(key)
        if hit is None:
            nm = re.escape(name)
            text = self.ctx.code[lo:min(hi, lo + 20000)]
            hit = self.memo[key] = re.search(
                r"\b(?:include|member|cover|key|has_key)\?[ (]\s*" + nm + r"\b|(?<!\w)" + nm + r"(?:\.\w+){0,2}\.(?:in\?|presence_in|start_with\?|match\?)"
                r"|(?<!\w)" + nm + r"\s*=~\s*(?:/|%r.)\\A|\bcase\s+" + nm + r"\b|\\A[^\n]{0,80}\.match\?\(\s*" + nm + r"\b", text) is not None
        return hit

    def tainted(self, expr, pos, hop=1):
        """True when the expression is request data that nothing converts."""
        expr = expr.strip()
        for part in re.split(r"\|\|", expr)[:3]:
            m = _REQ_START.match(part)
            if m and not _CONVERTED.search(part[m.end():]):
                return True
            m = re.match(r"^\s*(@{0,2}[a-z_]\w*)((?:\.\w+[?!]?(?:\([^()]*\))?){0,3})\s*$", part)
            if m and hop and not _CONVERTED.search(m.group(2)) and not self.checked(m.group(1), pos):
                for start in self.rights(m.group(1), pos):
                    end = self.right_end(start)
                    if start < end and self.tainted_text(start, end, hop - 1):
                        return True
        return False

    def tainted_text(self, start, end, hop=1):
        """The same for a string expression: any request data spliced into it."""
        code = self.ctx.code
        if self.tainted(code[start:end], start, hop):
            return True
        if '"' not in code[start:end] and "+" not in code[start:end] and "<<" not in code[start:end]:
            return False
        parts = _pieces(self.ctx, start, end)
        return len(parts) > 1 and any(k == "v" and self.tainted(v, start, hop) for k, v in parts)

    def safe(self, expr, pos, hop=2):
        """True when the expression cannot carry free text: a literal, a constant, a number, quoted data."""
        expr = expr.strip()
        if not expr or _LITERAL.match(expr) or _CONST.match(expr) or _TERNARY.search(expr):
            return True
        if _SAFE_EXPR.search(expr) or _NUMBER_OR_ENUM.match(expr) or re.match(r"^@{0,2}\w+\[[a-z_]\w*\]$", expr) and not _REQ_ANY.match(expr):
            return True                                # a converted value, or a lookup in a table
        m = re.match(r"^(@{0,2}[a-z_]\w*)$", expr)
        if m is None or not hop:
            return False
        if self.checked(m.group(1), pos):
            return True
        rights = self.rights(m.group(1), pos)
        if not rights:
            return False
        for start in rights:
            end = self.right_end(start)
            if self.safe(self.ctx.code[start:end], start, hop - 1):
                continue
            parts = _pieces(self.ctx, start, end)
            if len(parts) > 1 and parts[0][0] == "s" and all(k == "s" or self.safe(v, start, hop - 1) for k, v in parts):
                continue
            return False
        return True


_LAST = [None, None]


def _facts(ctx):
    """The facts of this file; the rules of one file run one after the other."""
    if _LAST[0] is not ctx:
        _LAST[0], _LAST[1] = ctx, _Facts(ctx)
    return _LAST[1]


def _last_name(expr):
    names = re.findall(r"@{0,2}([a-z_]\w*)[?!]?", re.sub(r"\([^()]*\)|\[[^\[\]]*\]", "", expr))
    return names[-1] if names else ""


# --- check: S1 SQL -------------------------------------------------------------
_SQL_SHAPE = re.compile(
    r"^\s{0,200}(?:\(\s{0,20})?(?:SELECT\s[\s\S]{1,3000}?\sFROM\s|INSERT\s+(?:IGNORE\s+)?INTO\s|REPLACE\s+INTO\s|UPDATE\s+\S+\s+(?:\w+\s+)?SET\s"
    r"|DELETE\s+FROM\s|WITH\s+\w+\s+AS\s)", re.I
)
_SQL_START = re.compile(
    r"(?:[\"']|%[Qq]?[({\[|]|<<[~-]?['\"]?\w+['\"]?[^\n]{0,80}\n)\s{0,80}\(?\s{0,20}(?:SELECT|INSERT|REPLACE|UPDATE|DELETE|WITH)\s", re.I
)
_FRAGMENT_CALLEE = (
    r"(?:\.|(?<![\w.:@$\"']))(?:where|rewhere|having|joins|left_joins|group|order|reorder|in_order_of|pluck|pick|exists\?|update_all|delete_by|destroy_by|from"
    r"|find_by_sql|count_by_sql|select|unscope|sum|minimum|maximum|average|calculate)|\bArel\.sql|\bSequel\.lit"
)
_COLUMN_CALLEE = re.compile(r"(?:order|reorder|pluck|pick|group|joins|from|sql|lit|select|having|where|sum|minimum|maximum|average|find_by_sql|count_by_sql)$")
_SQLISH = re.compile(r"=|<|>|\b(?:LIKE|ILIKE|IN|BETWEEN|AND|OR|IS|ASC|DESC|JOIN|FROM|SELECT|ON)\b", re.I)
_VALUE_BEFORE = re.compile(
    r"(?:=|<>|!=|<|>|\bI?LIKE|\bIN\s*\(|\bBETWEEN|\bBETWEEN\s+\S+\s+AND|\b(?:LIMIT|OFFSET)|\bVALUES\s*\((?:[^()]|\([^()]*\)){0,2000}?,?)\s*$", re.I
)
_QUOTED_NAME = re.compile(r"\bAS\s*['\"]$|(?:\bFROM|\bJOIN|\bINTO|\bUPDATE|\bTABLE|\.)\s*\"$", re.I)
_SQL_NAME = re.compile(
    r"(?:table|tbl|prefix|place_?holders?|marks?|binds?|sql|query|where|conditions?|clauses?|joins?|columns?|cols?|fields?|alias|schema|database|scope"
    r"|sub\w*|expr\w*|statement|values|quoted\w*|arel\w*|relation|sets?)\d*$", re.I
)
_NOT_SQL_LINE = re.compile(r"\blog(?:ger)?\.|\braise\b|\bputs\b|\bdescribe\b|\bsay\b|\bflash\b|\bnotice\b")


def _sql_value_slot(before):
    tail = before[-2400:]
    if (tail.count("'") - tail.count("\\'")) % 2 == 1:
        return not _QUOTED_NAME.search(tail)
    if tail.count('"') % 2 == 1:
        return False                                   # a quoted column or table name
    return bool(_VALUE_BEFORE.search(tail))


def _sql_hit(parts, facts, pos):
    """The offset of the worst value spliced into SQL text, or None."""
    before = ""
    for kind, val in parts:
        if kind == "s":
            before += val
            continue
        if _sql_value_slot(before):
            name = _last_name(val)
            composed = _SQL_NAME.search(name) and before.count("'") % 2 == 0 and not facts.tainted(val, pos)
            if not composed and not facts.safe(val, pos) and not re.search(r"\.(?:to_sql|arel)\b", val):
                return val.at
        elif facts.tainted(val, pos):
            return val.at
        before += "\x01"
    return None


def sql_injection(ctx):
    """S1: data spliced into SQL text, or request data used as a SQL fragment."""
    code = ctx.code
    facts = _facts(ctx)
    seen = set()
    for m in _SQL_START.finditer(code):
        if ctx.nostr[m.start()] != code[m.start()]:
            continue                                   # inside another string
        line = ctx.line_of(m.start())
        if _NOT_SQL_LINE.search(ctx.nostr_lines[line - 1]):
            continue
        end = _args_end(ctx.nostr, m.start(), False, 6000)
        parts = _pieces(ctx, m.start(), len(code) if end is None else end)
        text = "".join(v if k == "s" else "\x01" for k, v in parts)
        if not _SQL_SHAPE.match(text) or re.match(r"\s*[A-Z][a-z]", text):
            continue                                   # "Update ..." and "Select ..." are prose
        at = _sql_hit(parts, facts, m.start())
        if at is not None and ctx.line_of(at) not in seen:
            seen.add(ctx.line_of(at))
            yield ctx.line_of(at), None
    for line, callee, start, end in _calls(ctx, _FRAGMENT_CALLEE):
        first, stop = _split(ctx, start, end, 1)[0]
        text = code[first:stop].strip()
        if text.startswith("[") and "?" in text and not text.startswith(("[params", "[:")):
            first = code.find("[", first) + 1
            stop = _split(ctx, first, code.rfind("]", first, stop) if "]" in code[first:stop] else stop, 1)[0][1]
            text = code[first:stop].strip()
        if not text or re.match(r"^\w+:(?!:)|^:\w+\s*(?:=>|$)|^\{", text):
            continue
        parts = _pieces(ctx, first, stop)
        if len(parts) == 1 and parts[0][0] == "v":
            hit = _COLUMN_CALLEE.search(callee) and (ctx.lang == "erb" or not callee.endswith(("select", "from", "group"))
                                                    or callee.startswith(".")) and facts.tainted(text, first)
            # where(params[:filter]) with a Hash is a scalar filter in Rails, a String is SQL text.
            at = parts[0][1].at if hit else None
        elif any(k == "v" for k, _v in parts) and any(k == "s" for k, _v in parts):
            literal = "".join(v if k == "s" else "\x01" for k, v in parts)
            at = _sql_hit(parts, facts, first) if _SQLISH.search(literal) or _COLUMN_CALLEE.search(callee) else None
            if at is not None and callee.endswith("from") and not any(k == "v" and facts.tainted(v, first) for k, v in parts):
                at = None                              # a mail address: from("Bob <#{email}>")
        else:
            at = None
        if at is not None and ctx.line_of(at) not in seen:
            seen.add(ctx.line_of(at))
            yield ctx.line_of(at), None


# --- check: S1 commands ----------------------------------------------------------
_CMD_CALLEE = (
    r"(?:(?<![\w.:@$\"'])|(?<![\w.:])Kernel\.|(?<![\w.:])Process\.)(?:system|exec|spawn)"
    r"|\bIO\.popen|\bOpen3\.(?:capture3|capture2e?|popen3|popen2e?|pipeline\w*)|\bPTY\.spawn"
)
_TICKS = re.compile(r"`([^`\n]{0,60}#\{[^`\n]{0,400})`|(?<![\w)\]])%x([({\[|!])")
_CMD_SAFE_NAME = re.compile(
    r"(?:^|_)(?:pid|port|bin|exe|binary|executable|ruby|bundle|cmd|command(?:_?line)?|root|dir|directory|prefix|null|devnull|flags|options|opts|jobs|redirect|version)$"
)


def _cmd_hit(ctx, parts, facts, pos):
    for kind, val in parts:
        if kind != "v":
            continue
        if facts.tainted(val, pos):
            return True
        if not facts.safe(val, pos) and not _CMD_SAFE_NAME.search(_last_name(val)) and "shell" not in val.lower():
            return True
    return False


def command_injection(ctx):
    """S1: data spliced into one string that a shell parses."""
    facts = None
    seen = set()
    code = ctx.code
    for line, callee, start, end in _calls(ctx, _CMD_CALLEE):
        facts = facts or _facts(ctx)
        args = []
        for a, b in _split(ctx, start, end):
            text = code[a:b].strip()
            if text and not re.match(r"^[a-z_]\w*\s*:(?!:)|^:\w+\s*=>|^\*\*|^&", text):
                args.append((a, b, text))
        if args and (re.match(r"^(?:\{|ENV\b|env\b)", args[0][2]) or re.match(r"^\w*env(?:ironment)?$", args[0][2])):
            args = args[1:]
        if "popen" in callee and len(args) == 2 and re.match(r"^['\"][rwab+]{1,3}['\"]$", args[1][2]):
            args = args[:1]
        if len(args) != 1 or args[0][2].startswith(("[", "*", "%w")):
            continue                                   # a list of arguments starts no shell
        a, b, text = args[0]
        parts = _pieces(ctx, a, b)
        if len(parts) == 1 and parts[0][0] == "v":
            bad = facts.tainted(text, a)
            m = re.match(r"^([a-z_]\w*)$", text)
            for right in facts.rights(m.group(1), a) if m and not bad else ():
                built = _pieces(ctx, right, facts.right_end(right))
                if any(k == "s" for k, _v in built) and code[right:right + 1] != "[" and _cmd_hit(ctx, built, facts, right):
                    bad = True
        else:
            bad = _cmd_hit(ctx, parts, facts, a)
        if bad and line not in seen:
            seen.add(line)
            yield line, None
    if "`" not in ctx.nostr and "%x" not in ctx.nostr:
        return
    for i, ln in enumerate(ctx.code_lines):
        if "#{" not in ln or ("`" not in ln and "%x" not in ln):
            continue
        for m in _TICKS.finditer(ln):
            mark = ctx.nostr_lines[i][m.start():m.start() + 1]
            if mark != ln[m.start()] or i + 1 in seen:
                continue
            parts = []
            if m.group(1) is not None:
                _interpolated(ln, m.start() + 1, m.end() - 1, "", "", parts)
            else:
                _interpolated(ln, m.end(), len(ln), _CLOSER[m.group(2)], m.group(2) if m.group(2) not in "|!" else "", parts)
            facts = facts or _facts(ctx)
            offset = len("\n".join(ctx.code_lines[:i])) + 1
            if _cmd_hit(ctx, parts, facts, offset):
                seen.add(i + 1)
                yield i + 1, "Backtick or %x command splices data into a shell command: command injection"


# --- check: S1 eval and dispatch ---------------------------------------------------
_EVAL_CALLEE = r"(?:(?<![\w.:@$\"'])|(?<![\w.:])Kernel\.|\bbinding\.)eval|\.(?:instance_eval|class_eval|module_eval|instance_exec)"


def eval_request(ctx):
    """S1: request data reaches eval."""
    for line, _callee, start, end in _calls(ctx, _EVAL_CALLEE):
        a, b = _split(ctx, start, end, 1)[0]
        if _facts(ctx).tainted_text(a, b):
            yield line, None


def eval_dynamic(ctx):
    """S1: a string that is not a literal reaches eval (code generation with __FILE__ is left out)."""
    for line, _callee, start, end in _calls(ctx, _EVAL_CALLEE):
        text = ctx.code[start:end].strip()
        most = 2 if re.search(r"\beval$", _callee) and "_eval" not in _callee else 1
        if len(_split(ctx, start, end)) > most:
            continue                                   # a file name is given: code that ships with the program
        if not text or text[0] == "&" or re.search(r"__FILE__|__LINE__|<<", text) or _callee.endswith("exec"):
            continue
        a, b = _split(ctx, start, end, 1)[0]
        facts = _facts(ctx)
        if facts.tainted_text(a, b):
            continue                                   # ruby-eval-request reports it
        parts = _pieces(ctx, a, b)
        if any(k == "v" and not facts.safe(v, a) for k, v in parts):
            yield line, None


_LOOKUP_CALLEE = r"\.(?:public_send|__send__|send|try|method|public_method|const_get)|(?<![\w.:@$\"'])(?:send|public_send|const_get)"
_CONSTANTIZE = re.compile(r"\.(?:safe_)?constantize\b")


def _receiver(ctx, end):
    """The offset where the method chain that ends at end begins."""
    nostr = ctx.nostr
    i = end
    depth = 0
    low = max(0, end - 1500)
    while i > low:
        c = nostr[i - 1]
        if c in ")]}":
            depth += 1
        elif c in "([{":
            if depth == 0:
                break
            depth -= 1
        elif depth == 0:
            if c in "\"'`":
                j = nostr.rfind(c, low, i - 1)
                if j < 0:
                    break
                i = j
                continue
            if not (c.isalnum() or c in "_.@:?!&$"):
                break
        i -= 1
    return i


def dispatch_request(ctx):
    """S1: the request names the method or the class."""
    facts = None
    for line, _callee, start, end in _calls(ctx, _LOOKUP_CALLEE):
        a, b = _split(ctx, start, end, 1)[0]
        facts = facts or _facts(ctx)
        if facts.tainted_text(a, b):
            yield line, None
    for m in _CONSTANTIZE.finditer(ctx.nostr):
        facts = facts or _facts(ctx)
        if facts.tainted_text(_receiver(ctx, m.start()), m.start()):
            yield ctx.line_of(m.start()), None


# --- check: S2 / S8 ------------------------------------------------------------------
_REGEX_LITERAL = re.compile(r"(?:=>|:|=~|\(|!~)\s*(?:/((?:\\.|[^/\\\n]){1,400})/|%r\{((?:\\.|[^}\\\n]|\{\d+,?\d*\}){1,400})\})")
_LINE_ANCHOR = re.compile(r"^\(*(?:\?[:<]\w*>?)?\^|(?<!\\)\$\)*$")


def line_anchors(ctx):
    """S2: a whole-value check written with ^ / $, which match at every line of the value."""
    seen = set()
    for line, _callee, start, end in _calls(ctx, r"(?<![\w.:@$\"'])(?:validates|validates_format_of)"):
        text = ctx.code[start:end]
        for m in _REGEX_LITERAL.finditer(text):
            at = line + ctx.code.count("\n", ctx.code.rfind("\n", 0, start) + 1, start + m.start(0))
            if re.search(r"\b(?:with|without|format)\s*:?\s*$", text[:m.start()]) and _LINE_ANCHOR.search(m.group(1) or m.group(2)) and at not in seen:
                seen.add(at)
                yield at, None
    if "params" not in ctx.nostr:
        return
    for i, ln in enumerate(ctx.code_lines):
        if "params" not in ln or i + 1 in seen:
            continue
        m = re.search(r"\bparams\s*\[[^\]\n]{1,60}\](?:\.to_s)?\s*(?:=~|!~|\.match\??\s*[( ])\s*/((?:\\.|[^/\\\n]){1,300})/", ln)
        if m and re.match(r"^\(*\^", m.group(1)) and re.search(r"(?<!\\)\$\)*$", m.group(1)):
            yield i + 1, None


_WRITE_CALLEE = r"\.(?:create!?|update!?|new|build|assign_attributes|insert!?|upsert|update_columns|update_all|create_with|create_or_find_by!?)"
_NOT_MODEL = re.compile(r"(?:digest|hmac|cipher|sha\w*|md5|hash|session|cache|redis|config|options|sheet|progress\w*)$", re.I)


def raw_params_write(ctx):
    """S8: an unfiltered params hash goes to a model write."""
    for line, callee, start, end in _calls(ctx, _WRITE_CALLEE):
        spans = _split(ctx, start, end, 3)
        text = ctx.code[spans[0][0]:spans[0][1]].strip()
        m = re.match(r"^(?:\*\*)?params(?:\[\s*[:'\"]([a-z_]\w*)['\"]?\s*\]|\.(?:fetch|dig)\(\s*:([a-z_]\w*)[^()]*\))?(?:\.to_h|\.to_hash|\.merge\([^()]*\))?$", text)
        if m is None or len(spans) > 1:
            continue
        key = m.group(1) or m.group(2) or ""
        head = ctx.nostr[max(0, ctx.nostr.rfind(callee, 0, start) - 80):ctx.nostr.rfind(callee, 0, start)]
        name = re.search(r"([A-Za-z_]\w*)[?!]?$", head)
        name = name.group(1) if name else ""
        if _NOT_MODEL.search(name) or re.search(r"(?:^|_)(?:id|ids|name|title|status|state|email|token|date|q|query|url|file|path|key|data|body|text|page|value)$", key):
            continue
        if callee.lstrip(".") in ("new", "build") and (not key or name[:1].isupper() and re.sub(r"(?<!^)([A-Z])", r"_\1", name).lower() != key):
            continue
        yield line, None


# --- check: S3 ---------------------------------------------------------------------------
_HTML_SAFE = re.compile(r"\.html_safe\b(?!\?)")
_HTML_OK = re.compile(
    r"\b(?:h|html_escape|ERB::Util\.\w+|CGI\.escapeHTML|escape_html|escape_once|escape_javascript|json_escape|j|sanitize\w*|strip_tags|yield|render\w*"
    r"|link_to\w*|mail_to|button_to|content_tag|tag|image_tag|simple_format|safe_join|capture|content_for|csrf_meta_tags|csp_meta_tag|\w+_tag|\w+_link_tag|\w+_include_tag"
    r"|number_\w+|time_ago_in_words|pluralize|\w+_(?:path|url)|paginate|pagy_\w+|form_\w+|svg\w*|inline_svg\w*|\w+_(?:icon|badge|svg)|icon)\b(?!\.)|\.to_json\b"
)
_TRANSLATION = re.compile(r"^(?:I18n\.)?(?:t|translate)[ (]\s*(['\"])[^'\"#]{1,120}\1\s*\)?$")


def _in_erb_tag(ctx, offset):
    if ctx.lang != "erb":
        return True
    return ctx.nostr.rfind("<%", max(0, offset - 2000), offset) > ctx.nostr.rfind("%>", max(0, offset - 2000), offset)


def _raw_html(ctx):
    """(offset, start, end) of each expression whose HTML escaping is turned off."""
    for m in _HTML_SAFE.finditer(ctx.nostr):
        if _in_erb_tag(ctx, m.start()):
            yield m.start(), _receiver(ctx, m.start()), m.start()
    if ctx.lang == "erb" or re.search(r"(?:^|/)(?:helpers|views|components|presenters|decorators)/|helper\.rb$", ctx.rel):
        for _line, _callee, start, end in _calls(ctx, r"(?<![\w.:@$\"'-])raw"):
            if _in_erb_tag(ctx, start):
                yield start, start, end


def xss_raw(ctx):
    """S3: html_safe / raw on text that is not known to be escaped."""
    facts = None
    seen = set()
    for at, start, end in _raw_html(ctx):
        line = ctx.line_of(at)
        text = ctx.code[start:end].strip()
        if line in seen or not text or "json_escape" in text:
            continue
        facts = facts or _facts(ctx)
        if facts.tainted_text(start, end):
            continue                                   # ruby-xss-request reports it
        parts = _pieces(ctx, start, end)
        if len(parts) == 1 and parts[0][0] == "v" and (_HTML_OK.search(text) or _TRANSLATION.match(text)):
            continue
        if any(k == "v" and not (_HTML_OK.search(v) or _TRANSLATION.match(v) or facts.safe(v, start)) for k, v in parts):
            seen.add(line)
            yield line, None


def xss_request(ctx):
    """S3: request data printed with escaping turned off."""
    for at, start, end in _raw_html(ctx):
        if _facts(ctx).tainted_text(start, end) and not _HTML_OK.search(ctx.code[start:end]):
            yield ctx.line_of(at), None
    if ctx.lang == "erb":
        for m in _ERB_RAW.finditer(ctx.code):
            if _facts(ctx).tainted_text(m.start(1), m.end(1)) and not _HTML_OK.search(m.group(1)):
                yield ctx.line_of(m.start()), None


_ERB_RAW = re.compile(r"<%==[ \t]*([^%\n]{1,300}?)[ \t]*-?%>")


def erb_unescaped(ctx):
    """S3: <%== on a value that is not known to be escaped."""
    for m in _ERB_RAW.finditer(ctx.code):
        text = m.group(1).strip()
        if _HTML_OK.search(text) or _TRANSLATION.match(text) or _LITERAL.match(text) or _facts(ctx).tainted_text(m.start(1), m.end(1)):
            continue
        yield ctx.line_of(m.start()), None


def render_inline(ctx):
    """S3: a template is compiled from a string that is not fixed."""
    for line, _callee, start, end in _calls(ctx, r"(?<![\w.:@$\"'])render"):
        m = re.search(r"(?:^|,)\s*(?:inline:|:inline\s*=>)\s*", ctx.code[start:end])
        if m is None:
            continue
        a, b = _split(ctx, start + m.end(), end, 1)[0]
        parts = _pieces(ctx, a, b)
        if any(k == "v" and not _facts(ctx).safe(v, a) for k, v in parts):
            yield line, None
    for line, _callee, start, end in _calls(ctx, r"\bERB\.new"):
        a, b = _split(ctx, start, end, 1)[0]
        if _facts(ctx).tainted_text(a, b):
            yield line, "A template is compiled from request data: ERB code in it runs on the server"


def link_from_request(ctx):
    """S3: a link target taken from the request can be a javascript: URL."""
    for line, _callee, start, end in _calls(ctx, r"(?<![\w.:@$\"'])(?:link_to|button_to|link_to_if|link_to_unless)"):
        if not _in_erb_tag(ctx, start):
            continue
        spans = _split(ctx, start, end, 3)
        if len(spans) > 1 and _facts(ctx).tainted(ctx.code[spans[1][0]:spans[1][1]], spans[1][0]):
            yield line, None
    if ctx.lang == "erb":
        for m in re.finditer(r"\bhref=[\"']<%=[ \t]*([^%\n]{1,200}?)[ \t]*%>", ctx.code):
            if _facts(ctx).tainted(m.group(1), m.start(1)):
                yield ctx.line_of(m.start()), None


# --- check: S4 -----------------------------------------------------------------------------
_LOADER = r"(?:\bMarshal\.(?:load|restore)|\b(?:YAML|Psych)\.(?:unsafe_load|load|load_stream|unsafe_load_stream)|\bOj\.load)"
_FOREIGN = re.compile(
    r"\bBase64\b|\bunpack1?\b|\bcookies\b|\bredis\b|\bREDIS\b|\$redis|\bmemcache\w*|\.body\b|\bsocket\b|\.gets\b|\.recv\w*\b|\bpayload\b|\braw_post\b|\buploaded?\w*\b", re.I
)
_OJ_MODE = re.compile(r"\bmode\s*(?::|=>)\s*:(?:strict|compat|json|null|rails|wab)\b|:mode\s*=>\s*:(?:strict|compat|json|null|rails|wab)\b")


def unsafe_load(ctx):
    """S4: Marshal or unsafe YAML on bytes that come from a client, or JSON that builds objects."""
    for line, callee, start, end in _calls(ctx, _LOADER):
        if not ("Marshal" in callee or "unsafe" in callee) or "Marshal.dump" in ctx.code[start:end]:
            continue
        a, b = _split(ctx, start, end, 1)[0]
        if _FOREIGN.search(ctx.code[a:b]) or _facts(ctx).tainted_text(a, b) or _path_taint(ctx, a, b):
            yield line, None
    for line, _callee, start, end in _calls(ctx, r"\bJSON\.(?:parse!?|load)"):
        if re.search(r"\bcreate_additions\s*(?::|=>)\s*true\b", ctx.code[start:end]):
            yield line, "JSON.parse with create_additions: true builds any class that the input names"


def loose_load(ctx):
    """S4: a loader that can build objects, on data whose origin is not visible."""
    for line, callee, start, end in _calls(ctx, _LOADER):
        text = ctx.code[start:end]
        a, b = _split(ctx, start, end, 1)[0]
        first = ctx.code[a:b]
        if "Marshal.dump" in text or re.search(r"\bpermitted_classes\b|\bsafe\s*:\s*true", text) or (callee.startswith("Oj") and _OJ_MODE.search(text)):
            continue
        if ("Marshal" in callee or "unsafe" in callee) and (_FOREIGN.search(first) or _facts(ctx).tainted_text(a, b) or _path_taint(ctx, a, b)):
            continue                                   # ruby-unsafe-deserialization reports it
        if not re.sub(r"'[^'\n]*'|\"[^\"#\n]*\"|<<|\b(?:File|IO|YAML|ERB|Rails|Dir|Pathname)\b|\.\w+|\b__\w+__\b|\b[A-Z][A-Z0-9_]+\b|[\W\d]", "", first).strip():
            continue                                   # a file that ships with the program
        yield line, None


# --- check: S5 -----------------------------------------------------------------------------
_PATH_WRAPPERS = re.compile(r"(?:^|[.:])(?:join|expand_path|absolute_path|new|Pathname|String|URI|parse|unescape|to_s|read|open|cleanpath)$|^$")
_CONTAINED = re.compile(r"\.start_with\?|\brealpath\b|\brelative_path_from\b|\bbasename\b|\bsanitize_filename\b|\.ascend\b")
_FILE_CALLEE = (
    r"\b(?:File|IO)\.(?:read|binread|open|new|readlines|foreach|write|binwrite|delete|unlink|rename|copy_stream)"
    r"|\bFileUtils\.(?:rm\w*|cp\w*|mv|mkdir\w*|touch|remove\w*|copy\w*|move|install|ln\w*)|\bDir\.(?:glob|entries|children|each_child|mkdir|rmdir)|(?<![\w.:@$\"'])send_file"
)


def _path_taint(ctx, a, b, hop=1):
    """True when request data is part of this path or URL without a conversion or a lookup."""
    code, nostr = ctx.code, ctx.nostr
    text = code[a:b]
    for m in _REQ_ANY.finditer(text):
        at = a + m.start()
        depth = 0
        caller = ""
        i = at
        while i > a:
            c = nostr[i - 1]
            if c in ")]}":
                depth += 1
            elif c in "([{":
                if depth == 0:
                    if c == "(":
                        caller = re.search(r"([\w.:]*)$", nostr[max(a, i - 80):i - 1]).group(1)
                    elif c == "[" and re.search(r"[\w)\]]$", nostr[max(a, i - 2):i - 1]):
                        caller = "["
                    break
                depth -= 1
            i -= 1
        if caller and not _PATH_WRAPPERS.search(caller):
            continue
        rest = code[a + m.end():min(b, a + m.end() + 200)]
        stop = re.search(r"[,}+\n]|\)\s*[,)+]|\|\|", rest)
        if not _CONVERTED.search(rest[:stop.start()] if stop else rest):
            return True
    if hop:
        facts = _facts(ctx)
        for m in re.finditer(r"(?<![\w.:@$\"'])(@?[a-z_]\w*)\b(?!\s*(?:\(|:(?!:)|\.(?:" + r"tempfile|read|id)\b))", nostr[a:b]):
            if facts.checked(m.group(1), a):
                continue
            for right in facts.rights(m.group(1), a):
                end = facts.right_end(right)
                if right < end and not (right <= a < end) and _path_taint(ctx, right, end, 0):
                    return True
    return False


def path_from_request(ctx):
    """S5: a file operation on a path that contains request data."""
    if not _REQ_ANY.search(ctx.nostr):
        return
    facts = _facts(ctx)
    for line, callee, start, end in _calls(ctx, _FILE_CALLEE):
        spans = _split(ctx, start, end, 3)
        two = re.search(r"\.(?:cp\w*|mv|rename|copy\w*|move|install|ln\w*)$", callee)
        if facts.contained(start):
            continue
        if any(_path_taint(ctx, a, b) for a, b in spans[:2 if two else 1]):
            yield line, None


_STORE_CALLEE = r"\bFile\.(?:join|open|write|binwrite|new|rename)|\bRails\.root\.join|\bPathname\.new|\.join|\bFileUtils\.(?:cp|mv|copy|move|copy_file|install)|\bIO\.copy_stream"
_ORIGINAL = re.compile(r"\.original_filename\b(?!\s*(?:\.(?:split|parameterize|hash|present\?|blank\?|size|length|end_with\?|start_with\?|match)|=~|==))")
_NAME_CLEANED = re.compile(r"\b(?:extname|basename|sanitize\w*|parameterize|digest|hexdigest|transliterate|gsub|tr|slug\w*)\b")


def upload_name(ctx):
    """S5: the client's file name becomes the name of the stored file."""
    if "original_filename" not in ctx.nostr:
        return
    facts = _facts(ctx)
    names = {}
    for name, starts in facts.sets.items():
        for start in starts:
            text = ctx.code[start:facts.right_end(start)]
            if _ORIGINAL.search(text) and not _NAME_CLEANED.search(text) and not re.match(r"^\s*(?:File|Rails|Pathname|FileUtils)\b", text):
                names[name] = True
    seen = set()
    for line, callee, start, end in _calls(ctx, _STORE_CALLEE):
        text = ctx.code[start:end]
        if line in seen or _NAME_CLEANED.search(text):
            continue
        if callee == ".join" and not re.search(r"(?:root|path|dir|DIR|PATH|ROOT|public|\))$", ctx.nostr[max(0, start - 30):start].rstrip("( ")[:-5]):
            continue
        if _ORIGINAL.search(text) or any(re.search(r"(?<![\w.:@])" + re.escape(nm) + r"\b(?!:)", ctx.nostr[start:end]) for nm in names):
            seen.add(line)
            yield line, None


# --- check: S6 / S15 ---------------------------------------------------------------------------
_CLIENT_CALLEE = (
    r"\bNet::HTTP\.(?:get|get_response|post|post_form|start|new)|\bNet::HTTP::(?:Get|Post|Head|Put)\.new"
    r"|\b(?:HTTParty|RestClient|Faraday|HTTPX|Excon|Typhoeus)\.(?:get|post|put|patch|delete|head|new)|\bRestClient::Request\.execute"
    r"|(?<![\w:.])HTTP\.(?:get|post|put|head)|\bDown\.(?:download|open)"
)
_FIXED_HOST = re.compile(r"^\s*(?:https?://[^/\s\x01]+[/?]|/)")
_USER_URL = re.compile(r"\.(?:webhook|callback|avatar|feed|remote|image|photo|logo|target|endpoint)_ur[il]\b")


def _url_taint(ctx, a, b, hop=1):
    parts = _pieces(ctx, a, b)
    if parts and parts[0][0] == "s" and parts[0][1].strip():
        if _FIXED_HOST.match("".join(v if k == "s" else "\x01" for k, v in parts)):
            return False
    elif len(parts) > 1 and parts[0][0] == "v" and not _facts(ctx).tainted(parts[0][1], a):
        return False                                   # "#{BASE}/items/#{params[:id]}"
    m = re.match(r"^\s*(?:URI\(|URI\.parse\()?\s*([a-z_]\w*)", ctx.code[a:b])
    if m and hop:
        facts = _facts(ctx)
        rights = facts.rights(m.group(1), a)
        if rights:
            return not facts.checked(m.group(1), a) and any(
                _url_taint(ctx, r, facts.right_end(r), 0) for r in rights if r < facts.right_end(r) and not r <= a < facts.right_end(r))
    return _path_taint(ctx, a, b, 0)


def open_uri_request(ctx):
    """S6: open-uri or Kernel#open on an address that the caller chose."""
    if not _REQ_ANY.search(ctx.nostr):
        return
    for line, callee, start, end in _calls(ctx, r"\bURI\.open|(?:(?<![\w.:@$\"'])|(?<![\w.:])Kernel\.)open"):
        a, b = _split(ctx, start, end, 1)[0]
        if _url_taint(ctx, a, b) or (not callee.startswith("URI") and _path_taint(ctx, a, b)):
            yield line, None
    for m in re.finditer(r"\bURI(?:\.parse)?\(([^()\n]{1,120})\)\.(?:open|read)\b", ctx.nostr):
        if _url_taint(ctx, m.start(1), m.end(1)):
            yield ctx.line_of(m.start()), None


def ssrf_request_url(ctx):
    """S6: an HTTP client fetches an address that a user chose."""
    for line, callee, start, end in _calls(ctx, _CLIENT_CALLEE):
        a, b = _split(ctx, start, end, 1)[0]
        m = re.search(r"\burl\s*(?::|=>)\s*", ctx.code[a:end]) if callee.endswith(("execute", "Faraday.new")) else None
        if m:
            a, b = _split(ctx, a + m.end(), end, 1)[0]
        if _url_taint(ctx, a, b) or _USER_URL.search(ctx.code[a:b]):
            yield line, None
    for line, _callee, start, end in _calls(ctx, r"\bURI\.open"):
        if _USER_URL.search(ctx.code[start:end]):
            yield line, None


def open_redirect(ctx):
    """S15: the redirect target comes from the request."""
    for line, _callee, start, end in _calls(ctx, r"(?<![\w.:@$\"'])(?:redirect_to|redirect)"):
        text = ctx.code[start:end]
        if re.search(r"\burl_from\b|\ballow_other_host\s*:\s*false\b", text):
            continue
        a, b = _split(ctx, start, end, 1)[0]
        if _facts(ctx).tainted(ctx.code[a:b], a) or re.match(r"^\s*URI(?:\.parse)?\(", ctx.code[a:b]) and _url_taint(ctx, a, b):
            yield line, None


_ORIGIN_SRC = r"(?:request\.(?:headers|env)\s*\[\s*['\"](?:HTTP_)?ORIGIN['\"]\s*\]|request\.origin\b|(?<![\w.])origin\b)"
_CORS_REFLECT = re.compile(r"['\"]Access-Control-Allow-Origin['\"]\s*(?:\]\s*=|=>|,)\s*(" + _ORIGIN_SRC + r")", re.I)


def cors_reflect(ctx):
    """S15: any calling origin is allowed."""
    for i, ln in enumerate(ctx.code_lines):
        m = _CORS_REFLECT.search(ln) if "llow-" in ln or "ALLOW-" in ln else None
        if m is None:
            continue
        near = "\n".join(ctx.code_lines[max(0, i - 6):i + 1])
        if re.search(r"\.(?:include|member|key|match|end_with)\?|=~|\bALLOWED\w*|\bin\?", near):
            continue
        if m.group(1).lower() == "origin" and not re.search(r"\borigin\s*=\s*request\.", ctx.code):
            continue
        yield i + 1, None


# --- check: S7 / S9 / S10 -----------------------------------------------------------------------
def jwt_unverified(ctx):
    """S7: a JWT is decoded without checking its signature."""
    for line, _callee, start, end in _calls(ctx, r"\bJWT\.decode"):
        spans = _split(ctx, start, end, 5)
        third = ctx.code[spans[2][0]:spans[2][1]].strip() if len(spans) > 2 else ""
        if third == "false" or re.search(r"\balgorithms?['\"]?\s*(?::|=>)\s*\[?\s*(?:nil|['\"]none['\"])", ctx.code[start:end], re.I):
            yield line, None


_PASS_NAME = r"(?:password|passwd|pwd|passphrase|pass_word)(?:_str|_raw|_plain|_input)?"
_PASS_VALUE = re.compile(
    r"(?<![A-Za-z0-9])(?:\w{0,20}_)?" + _PASS_NAME + r"(?![\w?!]|\.(?:size|length|blank|present|nil))|\[\s*[:'\"]" + _PASS_NAME + r"['\"]?\s*\]"
)
_FAST_HASH = r"\b(?:Digest|OpenSSL::Digest)(?:::(?:MD5|SHA1|SHA2|SHA224|SHA256|SHA384|SHA512))?(?:\.new)?\.(?:hexdigest|digest|base64digest|update)"


def password_fast_hash(ctx):
    """S9: a password goes through a fast hash."""
    for line, _callee, start, end in _calls(ctx, _FAST_HASH):
        text = ctx.code[start:end]
        parts = _pieces(ctx, start, end)
        words = " ".join(v for k, v in parts if k == "v")
        if "," in ctx.nostr[start:end]:
            words = text                               # Digest.hexdigest("SHA256", password)
        if not _PASS_VALUE.search(words):
            continue
        around = "\n".join(ctx.code_lines[max(0, line - 4):line + 3])
        if re.search(r"secure_compare|pwned|hibp|BCrypt|Argon2|SCrypt|\bEtag\b|apop|realm|cnonce|challenge", around, re.I):
            continue
        yield line, None


_PLAIN_COMPARE = re.compile(
    r"(?<![\w.@])((?:@?[\w.\[\]:'\"]{1,60}?\.|@)?(?:\w{1,20}_)?password|params\s*(?:\[\s*[:'\"]\w+['\"]?\s*\]\s*){1,3})\s*(==|!=)\s*"
    r"((?:@?[\w.]{1,60}?\.|@)?(?:\w{1,20}_)?password\b(?![\w?!(.])|params\s*(?:\[\s*[:'\"]\w+['\"]?\s*\]\s*){1,3})"
)


def plaintext_password(ctx):
    """S9: a stored password is compared as text."""
    for i, ln in enumerate(ctx.code_lines):
        if "password" not in ln or "=" not in ln:
            continue
        m = _PLAIN_COMPARE.search(ln)
        if m is None or re.search(r"confirm|repeat|again|current_password_field|old_|new_|bcrypt|BCrypt", ln, re.I):
            continue
        sides = (m.group(1), m.group(3))
        if any("params" in s and "password" not in s for s in sides) or not any("." in s or "@" in s for s in sides if "params" not in s):
            continue
        yield i + 1, None


_WEAK_RAND = re.compile(r"(?<![\w.:@])(?:Kernel\.|Random\.)?rand\b(?!\s*[=:?])|\bRandom\.(?:new\.)?(?:rand|bytes|hex|random_number)\b|\.(?:sample|shuffle)\b|\bsrand\b")
_SECRET_NAME = re.compile(
    r"(?:^|_)(?:otp|passcode|nonce|salt|secret|token|password|passwd|csrf|api_?key"
    r"|(?:verification|verify|confirm|confirmation|reset|auth|sms|invite|activation|login|security|recovery|backup|access|pin|otp)_?code"
    r"|session_(?:id|key)|(?:secret|signing|private|encryption|reset|activation|license)_key)"
    r"(?:_value|_str|_string|_hex|_b64|_plain|_raw|_?\d+)?$", re.I
)
_TARGET = re.compile(r"(?<![\w.@$])((?:@{0,2}[A-Za-z_]\w*\.){0,3}@{0,2}[A-Za-z_]\w*)(?:\[[^\]\n]{0,40}\])?\s*(?:\|\||\+|<)?(?:=(?![=~>])|<(?=\s))")
_HASH_KEY = re.compile(r"(?<![\w:])([A-Za-z_]\w*):(?!:)\s|[:'\"]([A-Za-z_]\w*)['\"]?\s*(?:=>|\]\s*=(?!=))")
_BUILDS = re.compile(r"\.join\b|\bArray\.new|\.times\b|\.map\b|\.chars\b|\bto_a\b|\bCHARS\b|\bALPHABET\b|\w*CHARS\w*|\bcharset\b|\bchars\b|\[\*|\brand\b", re.I)
_OTP_RANGE = re.compile(r"\brand\s*\(?\s*(?:10{3,7}\s*\.\.\.?\s*(?:9{4,8}|10{4,8})|10\s*\*\*\s*[4-8]|10{4,8})\b|\.sample\s*\(\s*[4-8]\s*\)")
_DEF_NAME = re.compile(r"^[ \t]*def\s+(?:self\.)?([A-Za-z_]\w*)")
_CLOCK_DIGEST = re.compile(r"\bDigest::\w+\.(?:hexdigest|base64digest)[( ][^\n]{0,80}\b(?:Time\.(?:now|current)|Process\.pid|DateTime\.now)")


def secret_from_weak_random(ctx):
    """S10: rand / Random / sample / shuffle builds a token, password, OTP, nonce or key."""
    lines = ctx.nostr_lines
    for i, line in enumerate(lines):
        if "rand" not in line and "Rand" not in line and "sample" not in line and "shuffle" not in line and "Digest" not in line:
            continue
        m = _WEAK_RAND.search(line) or _CLOCK_DIGEST.search(ctx.code_lines[i])
        if m is None or "SecureRandom" in line or re.search(r"\bdef\s+$", line[:m.start()]):
            continue
        code = ctx.code_lines[i]
        head = code[line.rfind(";", 0, m.start()) + 1:m.start()]
        if m.group().startswith(".") and not _BUILDS.search(line):
            continue                                   # one item picked from a list
        names = [n.lstrip("@").split(".")[-1] for n in _TARGET.findall(head)[-1:]]
        names.extend((a or b) for a, b in _HASH_KEY.findall(head)[-1:])
        if any(_SECRET_NAME.search(nm) for nm in names) or ("code" in names or "pin" in names) and _OTP_RANGE.search(code):
            yield i + 1, None
            continue
        if names and names[-1] not in ("str", "string", "result", "value", "chars", "o", "code", "key", "s", "random", "charset"):
            continue
        for j in range(i, max(-1, i - 15), -1):
            dm = _DEF_NAME.match(lines[j])
            if dm:
                if _SECRET_NAME.search(dm.group(1)):
                    yield i + 1, None
                break
            tm = _TARGET.search(lines[j]) if j < i and lines[j].rstrip().endswith(("do", "{", "|", "(", ",")) else None
            if tm and _SECRET_NAME.search(tm.group(1).split(".")[-1]):
                yield i + 1, None
                break


_SECRET_VALUE = (
    r"(?:[\w.@\[\]:'\"]{0,60}?(?:api_?key|(?:auth|access|refresh|reset|csrf|api|session|bearer|webhook|confirmation|invite|remember)_?token"
    r"|(?:webhook|client|shared)_?secret|signature|hmac|\btoken))"
)
_COMPARE = re.compile(r"(?<![\w.@\"'\]])(" + _SECRET_VALUE + r")(?:\.to_s)?\s*(?:==|!=)\s*([@\w][^\s&|)?]{0,80})", re.I)
_COMPARE_BACK = re.compile(
    r"(?<![\w.@])(params\s*\[[^\]\n]{1,40}\]|request\.\w+\s*\[[^\]\n]{1,40}\]|ENV\s*\[[^\]\n]{1,40}\]|\w{1,30})(?:\.to_s)?\s*(?:==|!=)\s*(@?(?:\w{1,30}\.){0,4}"
    r"\w{0,20}(?:api_?key|token|secret|signature|hmac)\b(?![\w(.])|ENV(?:\.fetch)?[\[(]\s*['\"]\w{0,40}(?:KEY|TOKEN|SECRET)\w{0,10}['\"])", re.I
)
_HARMLESS_SIDE = re.compile(r"^(?:nil|true|false|\d|:\w|['\"][^'\"]{0,3}['\"]|[A-Z]\w*::|self\b|T[A-Z_]+\b)|\.(?:type|size|length|class|kind|count|id)\b|\?$")
_REQUESTISH = re.compile(r"\bparams\b|\brequest\b|\bheaders?\b|\bENV\b|\bcookies\b|(?:expected|computed|given|provided|received|stored|actual|valid|calculated)", re.I)


def secret_compare(ctx):
    """S10: a token or signature is compared with == instead of in constant time."""
    if re.search(r"\b(?:StringScanner|Racc|Ripper|Lexer|Tokenizer)\b", ctx.nostr):
        return
    for i, ln in enumerate(ctx.code_lines):
        if "==" not in ln and "!=" not in ln:
            continue
        for rx in (_COMPARE, _COMPARE_BACK):
            m = rx.search(ln)
            if m is None:
                continue
            left, right = m.group(1), m.group(2)
            if _HARMLESS_SIDE.search(left) or _HARMLESS_SIDE.search(right) or ctx.nostr_lines[i][m.start(2):m.start(2) + 1] == " ":
                continue
            if _REQUESTISH.search(left + " " + right) or re.search(r"\.(?:\w+_token|api_?key|\w*secret)$", left + "\n" + right, re.I | re.M) \
                    or re.search(r"signature|hmac", left + right, re.I) and re.search(r"\bOpenSSL::HMAC\b|\bhmac\b", ctx.nostr, re.I):
                yield i + 1, None
                break


_CIPHER = re.compile(
    r"\bCipher(?:\.new\s*\(?\s*['\"](?:[a-z0-9-]{0,20}-ecb\b|des\b|des-|des3\b|desx|rc4|rc2|bf\b|bf-|blowfish)|::(?:DES|RC4|RC2|BF|Blowfish)\b|::\w+\.new\s*\([^)\n]{0,40}:ECB\b)", re.I
)
_CIPHER_NAME = re.compile(r"\b(?:\w{0,20}(?:cipher|algo|algorithm|mode)\w{0,10})\s*(?:=|=>|:)\s*['\"](?:[a-z0-9-]{0,20}-ecb|des-[a-z0-9-]{0,20}|rc4)['\"]", re.I)


def weak_cipher(ctx):
    """S10: ECB, DES, RC4 or Blowfish."""
    if "Cipher" not in ctx.nostr:
        return
    for i, ln in enumerate(ctx.code_lines):
        if _CIPHER.search(ln) or _CIPHER_NAME.search(ln):
            yield i + 1, None


_SESSION_COOKIE = re.compile(
    r"(?<![\w.@])(?:response\.)?cookies(?:\.(?:signed|encrypted|permanent)){0,2}\s*\[\s*[:'\"](\w{0,20}(?:session|token|auth|jwt|remember)\w{0,12})['\"]?\s*\]\s*=(?!=)\s*", re.I
)


def cookie_flags(ctx):
    """S7: a session cookie that scripts can read."""
    for m in _SESSION_COOKIE.finditer(ctx.code):
        if re.search(r"csrf|xsrf|expires|^has_", m.group(1), re.I):
            continue
        end = _args_end(ctx.nostr, m.end(), False, 1500) or m.end()
        text = ctx.code[m.end():end]
        if re.search(r"\bhttp_?only['\"]?\s*(?::|=>)\s*(?:true|!)", text, re.I) or re.match(r"^\s*(?:nil\b|\w*(?:opt|cookie|attr)\w*\b|\{?\s*\*\*)", text):
            continue
        yield ctx.line_of(m.start()), None


# --- check: S11 / S16 -----------------------------------------------------------------------------
_LOG_CALLEE = r"(?:\b(?:Rails\.)?\w{0,12}logger|\bLOGGER|(?<![\w.])log)\.(?:debug|info|warn|error|fatal|unknown|add)|(?<![\w.:@$\"'])(?:puts|print|pp|p|warn)"
_LOGGED_SECRET = re.compile(
    r"(?:^|[\s.@_(\[:'\"])(?:password|passwd|passphrase|secret|secret_key|api_?key|private_?key|(?:access|refresh|auth|reset|session|bearer|id|api)_?token|client_?secret|otp|cvv|card_number"
    r"|credentials)['\"\])]{0,2}\s*$", re.I
)
_WHOLE_REQUEST = re.compile(r"^(?:request\.)?(?:params(?:\.(?:to_unsafe_h|to_json|inspect|to_h|to_s))?|(?:request\.)?(?:raw_post|headers|body\.read|env)(?:\.\w+){0,2})$")


def log_secret(ctx):
    """S11: a secret, or a whole request, is written to the log."""
    for line, callee, start, end in _calls(ctx, _LOG_CALLEE):
        shown = []
        for a, b in _split(ctx, start, end, 6):
            text = re.sub(r"^\s*\w+:(?!:)\s*", "", ctx.code[a:b])
            shown.extend(v for k, v in _pieces(ctx, a + (b - a) - len(text), b) if k == "v")
        tail = ctx.nostr[start - 1:start + 4]
        if "{" in tail and not shown:
            continue
        for val in shown:
            val = val.strip()
            if _LOGGED_SECRET.search(val) and not re.search(r"\b(?:mask|redact|filter|obfuscat|digest|t\(|I18n)", val, re.I) and " " not in val:
                yield line, None
                break
            if _WHOLE_REQUEST.match(val) and "log" in callee.lower():
                yield line, "The whole request goes to the log unfiltered: passwords and tokens end up there"
                break


def _indent(line):
    exp = line.expandtabs(8)
    return len(exp) - len(exp.lstrip(" "))


_RESCUE = re.compile(r"^[ \t]*rescue\b(.*)$")


def _rescues(ctx):
    """(index, class list and variable, body line indexes) of each rescue clause."""
    lines = ctx.nostr_lines
    for i, ln in enumerate(lines):
        m = _RESCUE.match(ln) if "rescue" in ln else None
        if m is None:
            continue
        base = _indent(ln)
        body = []
        for j in range(i + 1, min(len(lines), i + 60)):
            st = lines[j].strip()
            if not st:
                continue
            if _indent(lines[j]) <= base and (re.match(r"^(?:end|else|ensure|rescue)\b", st) or _indent(lines[j]) < base):
                break
            body.append(j)
        yield i, m.group(1).strip(), body


def rescue_issues(ctx):
    """S16: rescue Exception, or a broad rescue that hides the error."""
    for i, rest, body in _rescues(ctx):
        texts = [ctx.nostr_lines[j].strip() for j in body]
        if "#" in ctx.lines[i] or i and ctx.lines[i - 1].lstrip().startswith("#"):
            continue                                   # a comment gives the reason
        if re.match(r"^(?:::)?Exception\b", rest):
            var = re.search(r"=>\s*@?(\w+)", rest)
            if not any(re.search(r"\b(?:raise|exit!?|abort)\b", t) for t in texts) and not (
                    var and any(re.search(r"=\s*" + var.group(1) + r"\b|<<\s*" + var.group(1) + r"\b|\([^()]*\b" + var.group(1) + r"\)?", t) for t in texts)
                    and not any(re.search(r"\blog", t) for t in texts)):
                yield i + 1, "rescue Exception also catches SignalException, SystemExit and NoMemoryError"
            continue
        if rest.startswith("then") or rest and not rest.startswith("=>") and not re.match(r"^(?:::)?StandardError\b", rest):
            continue
        last = body[-1] if body else i
        if any("#" in raw for raw in ctx.lines[i:max(last + 1, i + 2)] if "#{" not in raw):
            continue                                   # a comment says why the error is dropped
        if not texts or (len(texts) == 1 and texts[0] in ("nil", "return nil", "return", "next")):
            yield i + 1, "A broad rescue with an empty or nil body hides every error"


_BROAD = re.compile(r"^(?:=>|$|(?:::)?(?:StandardError|Exception|RuntimeError)\b)")


def render_exception(ctx):
    """S16: the text of an unexpected error is sent to the client."""
    if "render" not in ctx.nostr:
        return
    broad = {}
    for i, rest, body in _rescues(ctx):
        var = re.search(r"=>\s*@?(\w+)", rest)
        for j in body:
            broad[j + 1] = (bool(_BROAD.match(rest)), var.group(1) if var else "")
    for line, _callee, start, end in _calls(ctx, r"(?<![\w.:@$\"'])render(?:_error|_json)?"):
        text = ctx.nostr[start:end]
        for m in re.finditer(r"(?<![\w.])@?(\w+)\.(message|full_message|backtrace|inspect)\b", text):
            name, trace = m.group(1), m.group(2) in ("backtrace", "full_message")
            if line in broad:
                is_broad, var = broad[line]
                hit = name == var and (is_broad or trace)
            else:
                hit = re.match(r"^(?:e|ex|err|error|exc|exception)$", name) and (
                    trace or re.search(r"rescue_from\s*\(?\s*(?:::)?(?:StandardError|Exception)\b", ctx.nostr))
            if hit:
                yield line, None
                break


# --- check: P5 / P6 / P7 / P11 / P13 -------------------------------------------------------------------
_NOT_RECORD = (
    r"(?!(?:File|Dir|Pathname|IO|ENV|Hash|Array|Set|Struct|Enumerable|ObjectSpace|Gem|Bundler|URI|Regexp|String|YAML|JSON|CSV|Time|Date|DateTime|Net|OpenSSL|Socket"
    r"|Thread|Process|RbConfig|Logger|Rails|Redis|Etc|Find|Open3|Kernel|Math|Module|Object|Class|Homebrew|Formula\w*|Cask\w*|Tap|Keg|HTTP\w*|Encoding|Rake|Sidekiq"
    r"|Rack|Tempfile|Zlib|Zip|Nokogiri|Integer|Float|I18n|Digest)\b)"
)
_ALL_LOOP = re.compile(
    r"(?<![\w.:])" + _NOT_RECORD + r"[A-Z]\w*(?:::[A-Z]\w*)*\.(all(?:\.\w+\([^()\n]{0,60}\)){0,2}|where\([^()\n]{0,120}(?:\([^()\n]{0,40}\)[^()\n]{0,40})?\))\s{0,40}"
    r"\.(each|map|select|reject|find|detect|count|sort_by|group_by|sum|partition|to_a|flat_map|filter|filter_map|min_by|max_by|collect|any\?|each_with_index|each_slice)"
    r"\b(?![\w?])(\s*(?:\{|do\b|\(&))?"
)


def all_in_memory(ctx):
    """P5: a whole table is loaded and walked in Ruby."""
    for m in _ALL_LOOP.finditer(ctx.nostr):
        chain, method, block = m.group(1), m.group(2), m.group(3)
        if block is None and method != "to_a":
            continue
        if re.search(r"\b(?:limit|page|per|first|find_each|in_batches|offset)\b|\bid:|_ids?:", chain) or re.search(r"\.where$", chain):
            continue
        if chain.startswith("where") and method != "each":
            continue
        yield ctx.line_of(m.start()), None


_LOOP = re.compile(
    r"(?<!\w)([\w.@)\]!?]{0,120})\.(?:each|each_with_index|map|flat_map|collect|select|filter_map|reject|each_with_object|sum|sort_by|group_by|to_h|index_with|any\?|all\?)"
    r"(?:\([^()\n]{0,40}\)|\.with_index(?:\([^()\n]{0,10}\))?)?\s*(\{|do)\s*\|\s*\(?\s*(\w+)"
)
_RECORD_FILE = re.compile(r"\b(?:ActiveRecord|ApplicationRecord|Sequel|has_many|belongs_to)\b|\.(?:where|find_by|includes|preload|find_each)\b|(?<![\w.])@\w+s\.each\b")
_BATCHED = re.compile(r"batch|chunk|slice|page|shard|tenant|migrat|\btimes\b|attempt|retr(?:y|ies)|%w|find_in_batches", re.I)
_MODEL_QUERY = re.compile(
    r"(?<![\w.:])" + _NOT_RECORD + r"[A-Z]\w*(?:::[A-Z]\w*)*(?<![A-Z][A-Z_])\.(?:find|find_by!?|find_or_create_by!?|find_or_initialize_by|where|exists\?)(?:\(|\s{1,4}(?![{|=]))\s{0,4}([^\n]{0,160})"
)


def query_in_loop(ctx):
    """P6: a query for each item of a collection."""
    lines = ctx.nostr_lines
    seen = set()
    records = ctx.lang == "erb" or re.search(r"(?:^|/)(?:app|lib/tasks|jobs)/", ctx.rel) or _RECORD_FILE.search(ctx.nostr)
    for i, ln in enumerate(lines):
        if "|" not in ln:
            continue
        m = _LOOP.search(ln)
        if m is None or _BATCHED.search(m.group(1)):
            continue
        item = m.group(3)
        assoc = re.compile(
            r"(?<![\w.:@])" + re.escape(item) + r"\.(?:[a-z]\w*\.){0,2}[a-z]\w*s\.(?:count\b(?!\s*[({])|where\s*\(|exists\?|pluck\s*\(|find_by\s*\(|order\s*\(|sum\s*\(:|maximum\s*\(|minimum\s*\()"
        )
        if m.group(2) == "{" and "}" in ln[m.end():]:
            rows = [(i + 1, ln[m.end():])]
        else:
            base = _indent(ln)
            rows = []
            for j in range(i + 1, min(len(lines), i + 120)):
                st = lines[j].strip()
                if st and _indent(lines[j]) <= base:
                    break
                rows.append((j + 1, lines[j]))
        names = set([item])
        for n, text in rows:
            am = re.match(r"^\s*(\w+)\s*=(?![=~>])\s*(.*)$", text)
            q = _MODEL_QUERY.search(text)
            hit = records and assoc.search(text) or q and any(re.search(r"(?<![\w:])" + re.escape(nm) + r"\b(?!:)", q.group(1)) for nm in names)
            if hit and n not in seen:
                seen.add(n)
                yield n, None
            if am and any(re.search(r"\b" + re.escape(nm) + r"\b", am.group(2)) for nm in names):
                names.add(am.group(1))


_HTTP_USE = re.compile(
    r"\bNet::HTTP\.(?:get|get_response|post|post_form|start|new)\b"
    r"|\b(?:HTTParty|RestClient|Typhoeus|Excon)\.(?:get|post|put|patch|delete|head|new)\b|\bRestClient::(?:Request|Resource)\b|\binclude HTTParty\b"
    r"|\bFaraday\.(?:get|post|put|patch|delete|head|new)\b|(?<![\w:.])HTTP\.(?:get|post|put|patch|delete|head|auth|headers)\b"
)
_HAS_TIMEOUT = re.compile(r"\b(?:open_|read_|write_|default_|connect_|connection_|ssl_)?timeout(?:_ms|_class)?\b|\bTimeout\.timeout\b", re.I)


def http_no_timeout(ctx):
    """P11: an HTTP client in a file that sets no timeout."""
    if _HAS_TIMEOUT.search(ctx.code):
        return
    for i, ln in enumerate(ctx.nostr_lines):
        if _HTTP_USE.search(ln):
            yield i + 1, None


def controller_sync_work(ctx):
    """P13: a request thread sends mail or sleeps."""
    for i, ln in enumerate(ctx.nostr_lines):
        if re.search(r"\.deliver_now!?(?!\w)|(?<![\w.:@])(?:Kernel\.)?sleep\b\s*\(?\s*[\d\w]", ln) and not re.search(r"\bdef\s", ln):
            yield i + 1, None


_CTRL = "class OrdersController < ApplicationController\n  def create\n    %s\n  end\nend\n"

RULES = [
    # ---------------------------------------------------------------- S1 ---
    {
        "id": "ruby-sql-interpolation",
        "rule": "S1",
        "level": "fix",
        "langs": ["ruby", "erb"],
        "check": sql_injection,
        "message": "SQL text built with a value spliced in (#{} or request data): SQL injection",
        "fix": "bind values: where(status: v), where('total > ?', v), exec_params(sql, [v]); take sort and column names from a frozen Hash: SORTS.fetch(key)",
        "ref": REF,
        "bad": [
            'Order.where("status = \'#{params[:status]}\'")\n',
            'User.find_by_sql("SELECT * FROM users WHERE email = \'" + email + "\'")\n',
            'Order.order(params[:sort])\n',
            'Order.order(Arel.sql(params[:sort]))\n',
            'users = User.where "name LIKE \'%#{query}%\'"\n',
            'sql = <<~SQL\n  SELECT id, total FROM orders\n  WHERE user_id = #{user_id}\nSQL\nActiveRecord::Base.connection.execute(sql)\n',
            'db.exec("SELECT * FROM users WHERE id = #{id}")\n',
            'def index\n  sort = params[:sort] || "created_at"\n  direction = params[:direction] || "desc"\n  @orders = Order.order("#{sort} #{direction}")\nend\n',
            'rows = client.query(\n  "SELECT * FROM products WHERE name = \'%s\'" % name\n)\n',
            'User.where(["email = \'#{email}\' AND active = ?", true])\n',
            'scope.where("created_at >= \'#{from}\'").having("COUNT(*) > #{min}")\n',
        ],
        "good": [
            'Order.where(status: params[:status].to_s)\n',
            'Order.where("note LIKE ?", "#{Order.sanitize_sql_like(params[:q].to_s)}%")\n',
            'Order.find_by_sql(["SELECT * FROM orders WHERE id = ?", id])\n',
            'Order.order(SORTS.fetch(params[:sort].to_s) { SORTS["newest"] })\n',
            'Order.where("#{table_name}.created_at > ?", since)\n',
            'conn.execute("UPDATE orders SET total = #{total.to_i} WHERE id = #{conn.quote(id)}")\n',
            'marks = ids.map { "?" }.join(",")\ndb.execute("SELECT * FROM t WHERE id IN (#{marks})", ids)\n',
            'direction = params[:direction] == "asc" ? "asc" : "desc"\nOrder.order("created_at #{direction}")\n',
            'def index\n  sort = params[:sort]\n  sort = "name" unless %w[name email].include?(sort)\n  @users = User.order("#{sort} ASC")\nend\n',
            'User.where("status = #{User.statuses[:active]}").select(params[:fields] & ALLOWED)\n',
            'page = params[:page].to_i\nOrder.find_by_sql("SELECT * FROM orders LIMIT 20 OFFSET #{page * 20}")\n',
            'mail.from("Bob <#{email}>")\nlabel = "Update #{name} set = #{x}"\n',
            'logger.info("SELECT done FROM cache WHERE id = #{id}")\n',
            'files.select { |f| f.end_with?("#{ext}") }\npath = parts.join("a=#{b}")\n',
            'system "git", "update-index"\ngroup = "x = #{y}"\n',
        ],
    },
    {
        "id": "ruby-command-injection",
        "rule": "S1",
        "level": "fix",
        "langs": ["ruby"],
        "paths": r"^(?!(?:.*/)?(?:Rakefile|extconf\.rb|[^/]*\.(?:rake|gemspec))$)",
        "sample_name": "app/services/probe.rb",
        "check": command_injection,
        "message": "Shell command line built from a value (system, backticks, %x): command injection",
        "fix": "pass a list, no shell: Open3.capture3('git', 'log', '--end-of-options', ref) or system('ping', '-c', '1', host, exception: true)",
        "ref": REF,
        "bad": [
            'system("ping -c 1 #{host}")\n',
            'out, err, st = Open3.capture3("git log " + ref)\n',
            'log = `git log -n 1 #{params[:ref]}`\n',
            'out = %x(convert #{src} #{dst})\n',
            'system "convert #{input} -resize 200x200 #{output}"\n',
            'def run(file)\n  cmd = "ffmpeg -i #{file} out.mp4"\n  system(cmd)\nend\n',
            'IO.popen("tar xf #{archive.path}", "r") { |io| io.read }\n',
            'Open3.popen3(\n  "whois #{domain}",\n  chdir: dir\n) { |i, o, e, t| o.read }\n',
            'exec(params[:cmd])\n',
        ],
        "good": [
            'system("ping", "-c", "1", "--", host, exception: true)\n',
            'out, err, st = Open3.capture3("git", "log", "--end-of-options", ref)\n',
            'log = `git log -n 1 #{Shellwords.escape(ref)}`\n',
            'system("uptime")\n',
            'system({ "LANG" => "C" }, "ls", dir)\n',
            'conn.exec("SELECT 1 -- #{note}")\n',
            'kill = `kill -0 #{pid}`\nputs "run `make #{target}` first"\n',
            'file = Shellwords.escape(path)\nsystem("wc -l #{file}")\n',
            'IO.popen([cmd, "-v"]) { |io| io.read }\n',
            'exec "man #{MAN_PAGES[command]}" if MAN_PAGES.key?(command)\n',
            'Kernel.exec "man #{man_pages[command]}"\n',
        ],
    },
    {
        "id": "ruby-eval-request",
        "rule": "S1",
        "level": "fix",
        "langs": ["ruby", "erb"],
        "check": eval_request,
        "message": "Request data reaches eval / instance_eval / class_eval: the caller runs any Ruby code",
        "fix": "never evaluate input: map the key to a method with a frozen Hash (OPS.fetch(key)), or parse data with JSON.parse",
        "ref": REF,
        "bad": [
            'result = eval(params[:expr])\n',
            'def calc\n  formula = params[:formula]\n  render plain: eval(formula)\nend\n',
            'record.instance_eval("self.#{params[:field]} = 1")\n',
            'value = eval "1 + #{params[:n]}"\n',
        ],
        "good": [
            'result = OPS.fetch(params[:op].to_s).call(a, b)\n',
            'value = JSON.parse(params[:expr])\n',
            'n = params[:n].to_i\nblock = eval("proc { #{n} }")\n',
            'record.instance_eval { @field = params[:field] }\n',
        ],
    },
    {
        "id": "ruby-eval-dynamic",
        "rule": "S1",
        "level": "check",
        "langs": ["ruby"],
        "check": eval_dynamic,
        "message": "eval / instance_eval / class_eval runs a string that is not a literal",
        "fix": "use the block form, define_method, public_send with an allowlist, or a Hash of lambdas; keep strings out of eval",
        "ref": REF,
        "bad": [
            'obj.instance_eval(user_code)\n',
            'Klass.class_eval("def #{method_name}; end")\n',
            'total = eval(formula.gsub("x", "*"))\n',
        ],
        "good": [
            'obj.instance_eval { @count += 1 }\n',
            'Klass.class_eval("def #{name}; @#{name}; end", __FILE__, __LINE__)\n',
            'obj.instance_eval(&block)\n',
            'redis.eval(SCRIPT, keys: [key])\n',
            'mod.module_eval(contents, path.to_s)\neval(src, TOPLEVEL_BINDING, path)\n',
            'Klass.class_eval <<~RUBY, __FILE__, __LINE__ + 1\n  def #{name}; end\nRUBY\n',
        ],
    },
    {
        "id": "ruby-dynamic-dispatch-params",
        "rule": "S1",
        "level": "fix",
        "langs": ["ruby", "erb"],
        "check": dispatch_request,
        "message": "Request data names the method or class to use (send / constantize / const_get)",
        "fix": "map the request key through a frozen Hash: EXPORTERS.fetch(params[:type].to_s), and reject unknown keys",
        "ref": REF,
        "bad": [
            'record.send(params[:event])\n',
            'exporter = params[:format].constantize.new\n',
            'klass = Object.const_get(params[:type])\n',
            'service.public_send(params[:action_name], payload)\n',
            'klass = "#{params[:kind].camelize}Report".constantize\n',
            'def update\n  field = params[:field]\n  @user.send("#{field}=", params[:value])\nend\n',
            'model = params[:type].classify.safe_constantize\n',
        ],
        "good": [
            'record.public_send(EVENTS.fetch(params[:event].to_s))\n',
            'exporter = EXPORTERS.fetch(params[:format].to_s).new\n',
            'record.send(:approve!)\n',
            'socket.send(data, 0)\n',
            'def run\n  event = params[:event]\n  return head(:bad_request) unless EVENTS.include?(event)\n  @order.public_send(event)\nend\n',
            '@user.send(:name=, params[:name])\nklass = record.class.name.constantize\n',
        ],
    },
    # ------------------------------------------------------------ S2 / S8 ---
    {
        "id": "ruby-regex-line-anchors",
        "rule": "S2",
        "level": "fix",
        "langs": ["ruby"],
        "check": line_anchors,
        "message": "^ and $ match at every line of the value: 'ok\\n<script>' passes this whole-value check",
        "fix": "anchor the whole string with \\A and \\z: format: { with: /\\A[a-z0-9_-]+\\z/ }",
        "ref": REF,
        "bad": [
            'validates :username, format: { with: /^[a-z0-9_]+$/ }\n',
            'validates_format_of :website, with: /^https?:\\/\\//\n',
            'validates :slug,\n          presence: true,\n          format: {\n            with: /^[a-z-]+$/, multiline: true\n          }\n',
            'validates :site, format: { with: %r{^https://[\\w.]+$}, message: "is invalid" }\n',
            'return head(:bad_request) unless params[:id] =~ /^\\d+$/\n',
            'validates :email, presence: true, format: /^[^@]+@[^@]+$/\n',
        ],
        "good": [
            'validates :username, format: { with: /\\A[a-z0-9_]+\\z/ }\n',
            'validates :tag, format: { with: /\\A[^<>]+\\z/ }\n',
            'validates :price, format: { with: /\\A\\$\\d+\\z/ }\n',
            'headings = text.scan(/^# (.+)$/)\n',
            'line =~ /^\\s*#/\n',
        ],
    },
    {
        "id": "ruby-params-permit-all",
        "rule": "S8",
        "level": "fix",
        "langs": ["ruby", "erb"],
        "view": "nostr",
        "pattern": r"\.permit!(?!\w)|\bparams(?:\.require\([^()\n]{1,40}\)|\[[^\]\n]{1,40}\])?\.to_unsafe_h(?:ash)?\b",
        "unless": r"\.to_query\b|\burl_for\b|_(?:path|url)\b|\.(?:except|slice)\(|\blog(?:ger)?\.",
        "message": "permit! / to_unsafe_h lets the client set every attribute, also role, user_id and price",
        "fix": "list the writable fields: params.expect(order: [:note, :quantity]) (Rails 8+) or params.require(:order).permit(:note)",
        "ref": REF,
        "bad": [
            'order.update(params.require(:order).permit!)\n',
            'User.create!(params.to_unsafe_h)\n',
            'def order_params\n  params[:order].permit!\nend\n',
            'params.permit!\n@user.update(params[:user])\n',
        ],
        "good": [
            'order.update!(params.expect(order: [:note, :gift_wrap]))\n',
            'order.update!(params.require(:order).permit(:note, :gift_wrap))\n',
            '# never call params.permit!\nx = "use permit! with care"\n',
            'link_to "Next", url_for(params.to_unsafe_h.merge(page: 2))\n',
        ],
    },
    {
        "id": "ruby-permit-sensitive-attr",
        "rule": "S8",
        "level": "check",
        "langs": ["ruby"],
        "call": {
            "callee": r"\.(?:permit|expect)",
            "args_match": r"(?<!\w):(?:roles?|role_ids?|admin|is_admin|superadmin|user_id|owner_id|account_id|tenant_id|organization_id|permissions|balance)\b(?!\s*\])|\b(?:roles?|role_ids|permissions):\s*\[",
        },
        "paths": r"^(?!(?:.*/)?admin/)",
        "sample_name": "app/controllers/users_controller.rb",
        "message": "The client may set a privilege or ownership attribute through strong parameters",
        "fix": "drop it from permit / expect; set the owner from current_user, change roles only in an action that checks for admin",
        "ref": REF,
        "bad": [
            'params.require(:user).permit(:name, :email, :role, :admin)\n',
            'params.expect(order: [:note, :user_id, :account_id])\n',
            'params.require(:user).permit(\n  :name,\n  :email,\n  role_ids: []\n)\n',
        ],
        "good": [
            'params.require(:user).permit(:name, :email)\n',
            'params.expect(order: [:note, :gift_wrap])\n',
            'params.require(:job).permit(:role_description, :administrative_area)\n',
            'expect(user.role).to eq(:admin)\n',
        ],
    },
    {
        "id": "ruby-unpermitted-params-write",
        "rule": "S8",
        "level": "check",
        "langs": ["ruby"],
        "check": raw_params_write,
        "message": "A params hash goes to a model write with no list of permitted fields",
        "fix": "filter first: params.expect(order: [:note]) (Rails 8+) or params.require(:order).permit(:note)",
        "ref": REF,
        "bad": [
            'Order.create!(params[:order])\n',
            '@order.update(params[:order])\n',
            '@user.assign_attributes(params[:user])\n',
            '@post = Post.new(params[:post])\n',
            'user = User.create params["user"]\n',
            'Item.create(params)\n',
        ],
        "good": [
            'Order.create!(order_params)\n',
            '@order.update!(params.expect(order: [:note]))\n',
            'Order.new(params.require(:order).permit(:note))\n',
            'search = OrderSearch.new(params[:q])\n',
            'digest.update(params[:data])\nDate.new(params[:year])\n',
            'Tag.create(name: params[:tag])\n',
        ],
    },
    # ---------------------------------------------------------------- S3 ---
    {
        "id": "ruby-xss-request",
        "rule": "S3",
        "level": "fix",
        "langs": ["ruby", "erb"],
        "sample_name": "app/views/search/index.html.erb",
        "check": xss_request,
        "message": "Request data is printed with HTML escaping turned off (html_safe / raw / <%==): XSS",
        "fix": "print it with <%= value %>, which escapes; for rich text use sanitize(html, tags: %w[p br strong], attributes: %w[href])",
        "ref": REF,
        "bad": [
            '<h1>Results for <%= raw params[:q] %></h1>\n',
            '<p><%== params[:q] %></p>\n',
            '<%= "<b>#{params[:name]}</b>".html_safe %>\n',
            '<%= params[:message].html_safe %>\n',
        ],
        "good": [
            '<h1>Results for <%= params[:q] %></h1>\n',
            '<%= raw sanitize(params[:q]) %>\n',
            '<%= content_tag(:b, params[:name]) %>\n',
        ],
    },
    {
        "id": "ruby-xss-html-safe-raw",
        "rule": "S3",
        "level": "check",
        "langs": ["ruby", "erb"],
        "sample_name": "app/views/users/show.html.erb",
        "check": xss_raw,
        "message": "html_safe / raw turns HTML escaping off for a value: XSS when a user can write it",
        "fix": "print it with <%= value %>; build markup with tag.b(name) or safe_join; for rich text use sanitize(html, tags:, attributes:)",
        "ref": REF,
        "bad": [
            '<%= raw @comment.body %>\n',
            '<%= "<b>#{@user.name}</b>".html_safe %>\n',
            '<%= @user.bio.html_safe %>\n',
            '<%= raw(@page.content) %>\n',
            '<%= ("<li>" + item.title + "</li>").html_safe %>\n',
            '<%= @lines.map { |l| "<p>#{l}</p>" }.join.html_safe %>\n',
        ],
        "good": [
            '<%= @comment.body %>\n',
            '<%= sanitize @comment.body_html, tags: %w[p br strong em a], attributes: %w[href] %>\n',
            '<script type="application/json"><%= raw json_escape(@settings.to_json) %></script>\n',
            '<% sep = "<br>".html_safe %>\n',
            '<p>Our raw materials are html_safe. raw @data stays raw.</p>\n',
            '<%= t("home.intro_html").html_safe %>\n',
            '<%= "<b>#{h(@user.name)}</b>".html_safe %>\n',
            '<% if @body.html_safe? %><%= @body %><% end %>\n',
        ],
    },
    {
        "id": "ruby-erb-unescaped",
        "rule": "S3",
        "level": "check",
        "langs": ["erb"],
        "sample_name": "app/views/comments/show.html.erb",
        "check": erb_unescaped,
        "message": "<%== prints a value without HTML escaping: XSS when a user can write it",
        "fix": "use <%= value %>, which escapes; for rich text use <%= sanitize(html, tags:, attributes:) %>",
        "ref": REF,
        "bad": [
            '<div class="comment"><%== @comment.body %></div>\n',
            '<%==post.html-%>\n',
            '<p><%== "<i>#{user.name}</i>" %></p>\n',
        ],
        "good": [
            '<div class="comment"><%= @comment.body %></div>\n',
            '<main><%== yield %></main>\n',
            '<%# <%== @comment.body %> %>\n',
            '<%== pagy_nav(@pagy) %>\n<%== render "form" %>\n',
        ],
    },
    {
        "id": "ruby-render-inline",
        "rule": "S3",
        "level": "fix",
        "langs": ["ruby"],
        "check": render_inline,
        "message": "render inline: compiles a string that is not fixed as an ERB template: its code runs on the server",
        "fix": "render a template file and pass the data: render 'users/greeting', locals: { name: params[:name] }",
        "ref": REF,
        "bad": [
            'render inline: "<h1>Hello #{params[:name]}</h1>"\n',
            'render inline: user_template\n',
            'render(layout: false, inline: "<p>" + @user.bio + "</p>")\n',
            'html = ERB.new("Hi #{params[:name]}").result(binding)\n',
        ],
        "good": [
            'render "users/greeting", locals: { name: params[:name] }\n',
            'render inline: "<h1>OK</h1>"\n',
            'render inline: "<%= tag.h1(params[:name]) %>"\n',
            'html = ERB.new(File.read("mail.erb")).result_with_hash(name: params[:name])\n',
        ],
    },
    {
        "id": "ruby-link-to-params",
        "rule": "S3",
        "level": "check",
        "langs": ["ruby", "erb"],
        "sample_name": "app/views/shared/back.html.erb",
        "check": link_from_request,
        "message": "A link target comes from the request: a javascript: URL survives HTML escaping",
        "fix": "use url_from(params[:return_to]) || root_path; for outside links accept only a URL that matches %r{\\Ahttps://}",
        "ref": REF,
        "bad": [
            '<%= link_to "Website", params[:url] %>\n',
            '<%= link_to("Continue", params[:return_to], class: "btn") %>\n',
            '<a href="<%= params[:next] %>">Next</a>\n',
        ],
        "good": [
            '<%= link_to "Profile", user_path(@user) %>\n',
            '<%= link_to "Website", @user.website if @user.website.to_s.match?(/\\Ahttps?:\\/\\//i) %>\n',
            '<%= link_to "Next", orders_path(page: params[:page]) %>\n',
            '<%= link_to params[:name], root_path %>\n',
        ],
    },
    # ---------------------------------------------------------------- S4 ---
    {
        "id": "ruby-unsafe-deserialization",
        "rule": "S4",
        "level": "fix",
        "langs": ["ruby"],
        "check": unsafe_load,
        "message": "Marshal.load / YAML.unsafe_load on data from outside the program: remote code execution",
        "fix": "exchange JSON: JSON.parse(body, max_nesting: 20), or YAML.safe_load(text, permitted_classes: [], aliases: false)",
        "ref": REF,
        "bad": [
            'prefs = Marshal.load(Base64.decode64(cookies[:prefs]))\n',
            'config = YAML.unsafe_load(params[:config])\n',
            'obj = JSON.parse(payload, create_additions: true)\n',
            'def import\n  blob = params[:blob]\n  Marshal.load(blob)\nend\n',
            'job = Marshal.load(redis.get("job:#{id}"))\n',
        ],
        "good": [
            'prefs = JSON.parse(body, max_nesting: 20)\n',
            'config = YAML.safe_load(text, permitted_classes: [], aliases: false)\n',
            'copy = Marshal.load(Marshal.dump(original))\n',
            'data = JSON.parse(payload, create_additions: false)\n',
        ],
    },
    {
        "id": "ruby-yaml-oj-load",
        "rule": "S4",
        "level": "check",
        "langs": ["ruby"],
        "check": loose_load,
        "message": "This loader can build arbitrary objects (Marshal, unsafe YAML, YAML.load on Psych 3, Oj object mode)",
        "fix": "use YAML.safe_load(text, permitted_classes: [], aliases: false), Oj.load(body, mode: :strict) or JSON.parse(body)",
        "ref": REF,
        "bad": [
            'config = YAML.load(File.read(path))\n',
            'doc = Oj.load(request.raw_post)\n',
            'state = Marshal.load(bytes)\n',
            'settings = YAML.unsafe_load(text)\n',
        ],
        "good": [
            'config = YAML.safe_load(File.read(path), permitted_classes: [], aliases: false)\n',
            'doc = Oj.load(request.raw_post, mode: :strict)\n',
            'doc = Oj.safe_load(request.raw_post)\n',
            'config = YAML.load(File.read(Rails.root.join("config", "app.yml")))\n',
            'config = YAML.load(text, permitted_classes: [Date])\n',
            'copy = Marshal.load(Marshal.dump(original))\n',
        ],
    },
    {
        "id": "ruby-xxe-nokogiri",
        "rule": "S4",
        "level": "fix",
        "langs": ["ruby"],
        "requires": r"\b(?:Nokogiri|LibXML)\b",
        "view": "nostr",
        "pattern": r"(?<![~\w:])(?:\w+::){0,4}\w*Options::(?:NOENT|DTDLOAD|DTDATTR)\b|\b(?:config|cfg|c|opts?|options)\.(?:\w+\.){0,3}(?:noent|dtdload|dtdattr)\b(?!\?)",
        "unless": r"&\s*~|\bParseOptions\.new\s*\(\s*0",
        "message": "XML parser told to expand entities or load DTDs (NOENT / DTDLOAD): XXE file read and SSRF",
        "fix": "keep Nokogiri's defaults: Nokogiri::XML(body) { |c| c.strict.nonet }, with no noent and no dtdload",
        "ref": REF,
        "bad": [
            'doc = Nokogiri::XML(body) { |config| config.noent }\n',
            'doc = Nokogiri::XML(body, nil, nil, Nokogiri::XML::ParseOptions::NOENT | Nokogiri::XML::ParseOptions::DTDLOAD)\n',
            'doc = Nokogiri::XML(xml) do |c|\n  c.strict.dtdload\nend\n',
        ],
        "good": [
            'doc = Nokogiri::XML(body) { |c| c.strict.nonet }\n',
            'opts = Nokogiri::XML::ParseOptions::DEFAULT_XML & ~Nokogiri::XML::ParseOptions::NOENT\n',
            '# config.noent is unsafe\ndoc = Nokogiri::HTML5(body)\n',
        ],
    },
    # ---------------------------------------------------------------- S5 ---
    {
        "id": "ruby-path-traversal",
        "rule": "S5",
        "level": "fix",
        "langs": ["ruby"],
        "check": path_from_request,
        "message": "A file operation uses a path that contains request data: ../ leaves the directory",
        "fix": "path = File.expand_path(name, BASE), then refuse unless path.start_with?(BASE + File::SEPARATOR) && File.file?(path)",
        "ref": REF,
        "bad": [
            'send_file Rails.root.join("exports", params[:name])\n',
            'data = File.read("/var/data/" + params[:file])\n',
            'File.delete(File.join(UPLOAD_DIR, params[:path]))\n',
            'def show\n  path = Rails.root.join("docs", params[:id])\n  send_file(path, disposition: "inline")\nend\n',
            'FileUtils.rm_rf("tmp/#{params[:dir]}")\n',
            'def download\n  name = params[:file]\n  send_file "#{Rails.root}/public/files/#{name}"\nend\n',
        ],
        "good": [
            'path = File.expand_path(params[:name].to_s, BASE)\nraise ActiveRecord::RecordNotFound unless path.start_with?(BASE + File::SEPARATOR)\nsend_file path, disposition: "attachment"\n',
            'data = File.read(Rails.root.join("config", "settings.yml"))\n',
            'send_file Report.find(params[:id]).path\n',
            'body = File.read(params[:upload].tempfile)\n',
            'File.write(LOG_PATH, params[:note])\n',
            'send_file FILES.fetch(params[:name].to_s)\n',
            'send_data report.to_csv, filename: "#{params[:name]}.csv"\n',
            'File.open("exports/#{params[:year].to_i}.csv")\n',
        ],
    },
    {
        "id": "ruby-upload-original-filename",
        "rule": "S5",
        "level": "fix",
        "langs": ["ruby"],
        "check": upload_name,
        "message": "The client's upload file name is used in a path: path traversal, overwritten files",
        "fix": "use Active Storage (has_one_attached), or store under SecureRandom.hex(16) and keep original_filename as a label only",
        "ref": REF,
        "bad": [
            'File.binwrite(Rails.root.join("public/uploads", upload.original_filename), upload.read)\n',
            'dest = File.join(UPLOAD_DIR, params[:file].original_filename)\n',
            'name = uploaded.original_filename\nFile.open(Rails.root.join("public", "uploads", name), "wb") { |f| f.write(uploaded.read) }\n',
            'File.open("uploads/#{file.original_filename}", "wb") do |f|\n  f.write(file.read)\nend\n',
        ],
        "good": [
            'current_user.avatar.attach(upload)\n',
            'dest = File.join(UPLOAD_DIR, "#{SecureRandom.hex(16)}.pdf")\n',
            'display_name = upload.original_filename\n',
            'ext = File.extname(upload.original_filename)\ndest = File.join(UPLOAD_DIR, SecureRandom.hex(16) + ext)\n',
            'names = files.map(&:original_filename).join(", ")\nlabel = [file.original_filename, size].join(" ")\n',
        ],
    },
    # ------------------------------------------------------------ S6 / S15 ---
    {
        "id": "ruby-ssrf-open-uri",
        "rule": "S6",
        "level": "fix",
        "langs": ["ruby"],
        "check": open_uri_request,
        "message": "URI.open / open on an address from the request: SSRF, unchecked redirects; before Ruby 4 '|cmd' also runs",
        "fix": "allowlist the host and use SsrfFilter.get(url, scheme_whitelist: %w[https]) or Net::HTTP pinned to a checked IP address",
        "ref": REF,
        "bad": [
            'body = URI.open(params[:url]).read\n',
            'data = open(params[:source]).read\n',
            'def preview\n  url = params[:url]\n  html = URI.open(url, read_timeout: 5).read\nend\n',
            'page = URI.parse(params[:link]).open.read\n',
        ],
        "good": [
            'body = SsrfFilter.get(url, scheme_whitelist: %w[https], max_redirects: 3).body\n',
            'data = File.open(safe_path, "r", &:read)\n',
            'html = URI.open("https://example.com/feed.xml", read_timeout: 5).read\n',
            'json = URI.open("https://api.example.com/items/#{params[:id].to_i}").read\n',
            'zip.open(params[:entry])\n',
        ],
    },
    {
        "id": "ruby-ssrf-request-url",
        "rule": "S6",
        "level": "check",
        "langs": ["ruby"],
        "check": ssrf_request_url,
        "message": "A URL from the request is fetched with no host check: SSRF",
        "fix": "allowlist the host, or SsrfFilter.get(url, scheme_whitelist: %w[https]): it refuses private addresses on every redirect",
        "ref": REF,
        "bad": [
            'res = HTTParty.get(params[:url], timeout: 5)\n',
            'uri = URI.parse(params[:callback])\nres = Net::HTTP.get_response(uri)\n',
            'RestClient.post(account.webhook_url, payload.to_json)\n',
            'conn = Faraday.new(url: params[:endpoint])\n',
        ],
        "good": [
            'res = HTTParty.get("https://api.example.com/users/#{params[:id]}", timeout: 5)\n',
            'uri = URI("https://api.example.com/search")\nuri.query = URI.encode_www_form(q: params[:q])\nres = Net::HTTP.get_response(uri)\n',
            'res = HTTParty.get("#{BASE}/items/#{params[:id]}")\n',
            'res = HTTParty.post(API_URL, body: params[:payload])\n',
        ],
    },
    {
        "id": "ruby-open-redirect",
        "rule": "S15",
        "level": "check",
        "langs": ["ruby"],
        "check": open_redirect,
        "message": "Redirect target comes from the request unchecked: open redirect",
        "fix": "redirect_to(url_from(params[:return_to]) || root_path); for the referer use redirect_back_or_to(root_path, allow_other_host: false)",
        "ref": REF,
        "bad": [
            'redirect_to params[:return_to], allow_other_host: true\n',
            'redirect_to request.referer || root_path\n',
            'def create\n  target = params[:next]\n  redirect_to(target)\nend\n',
            'redirect_to(params[:url].presence || root_path, notice: "Saved")\n',
        ],
        "good": [
            'redirect_to(url_from(params[:return_to]) || root_path)\n',
            'redirect_to params[:return_to], allow_other_host: false\n',
            'redirect_to orders_path\n',
            'redirect_to order_path(params[:id]), notice: params[:message]\n',
            'redirect_to "/orders/#{params[:id].to_i}"\n',
            'redirect_to action: :show, id: params[:id]\n',
        ],
    },
    {
        "id": "ruby-cors-reflect-origin",
        "rule": "S15",
        "level": "fix",
        "langs": ["ruby"],
        "check": cors_reflect,
        "message": "The request's Origin is echoed into Access-Control-Allow-Origin: every site is allowed",
        "fix": "use rack-cors with fixed origins: origins 'https://app.example.com', or echo it only when ALLOWED_ORIGINS.include?(origin)",
        "ref": REF,
        "bad": [
            'headers["Access-Control-Allow-Origin"] = request.headers["Origin"]\n',
            'response.set_header("Access-Control-Allow-Origin", request.origin)\n',
            'origin = request.env["HTTP_ORIGIN"]\nresponse.headers[\'Access-Control-Allow-Origin\'] = origin\n',
        ],
        "good": [
            'headers["Access-Control-Allow-Origin"] = "https://app.example.com"\n',
            'origin = request.headers["Origin"]\nif ALLOWED_ORIGINS.include?(origin)\n  headers["Access-Control-Allow-Origin"] = origin\nend\n',
            'headers["Vary"] = "Origin"\n',
        ],
    },
    # ------------------------------------------------------ S7 / S9 / S10 ---
    {
        "id": "ruby-jwt-unverified",
        "rule": "S7",
        "level": "fix",
        "langs": ["ruby"],
        "check": jwt_unverified,
        "message": "Token claims are read without checking the signature: anyone can forge them",
        "fix": "JWT.decode(token, key, true, algorithm: 'RS256', iss: ISS, verify_iss: true, aud: AUD, verify_aud: true)",
        "ref": REF,
        "bad": [
            'payload, = JWT.decode(token, nil, false)\n',
            'claims = JWT.decode(\n  token,\n  secret,\n  false\n).first\n',
            'JWT.decode token, nil, true, { algorithm: "none" }\n',
        ],
        "good": [
            'payload, = JWT.decode(token, key, true, algorithm: "RS256")\n',
            'payload, = JWT.decode(token, key, true, { algorithms: ["ES256"], verify_iat: false })\n',
            'JWT.encode(payload, key, "HS256")\n',
        ],
    },
    {
        "id": "ruby-cookie-insecure",
        "rule": "S7",
        "level": "check",
        "langs": ["ruby"],
        "check": cookie_flags,
        "message": "A session or token cookie is set without httponly: scripts on the page can read it",
        "fix": "cookies.encrypted[:auth_token] = { value: token, httponly: true, secure: Rails.env.production?, same_site: :lax }",
        "ref": REF,
        "bad": [
            'cookies[:auth_token] = user.auth_token\n',
            'cookies.permanent.signed[:remember_token] = user.remember_token\n',
            'cookies[:session_id] = {\n  value: session.id,\n  expires: 1.day.from_now\n}\n',
        ],
        "good": [
            'cookies.encrypted[:auth_token] = { value: token, httponly: true, secure: true, same_site: :lax }\n',
            'cookies[:theme] = params[:theme].to_s\n',
            'cookies[:csrf_token] = form_authenticity_token\n',
            'cookies.delete(:auth_token)\n',
        ],
    },
    {
        "id": "ruby-plaintext-password",
        "rule": "S9",
        "level": "fix",
        "langs": ["ruby"],
        "check": plaintext_password,
        "message": "A stored password is compared as plain text with ==",
        "fix": "use has_secure_password and User.authenticate_by(email: email, password: password), or BCrypt::Password.new(digest) == password",
        "ref": REF,
        "bad": [
            'if user && user.password == params[:password]\n  session[:user_id] = user.id\nend\n',
            'return unless @user.password == password\n',
            'user if params[:session][:password] == user.password\n',
        ],
        "good": [
            'user = User.authenticate_by(email: params[:email], password: params[:password])\n',
            'errors.add(:password) if password != password_confirmation\n',
            'ok = BCrypt::Password.new(user.password_digest) == params[:password]\n',
            'raise "missing" if config.password == nil || config.password == ""\n',
        ],
    },
    {
        "id": "ruby-password-weak-hash",
        "rule": "S9",
        "level": "fix",
        "langs": ["ruby"],
        "check": password_fast_hash,
        "message": "Password hashed with a fast digest (MD5, SHA): a leaked table is cracked offline",
        "fix": "use has_secure_password (bcrypt) with User.authenticate_by, or BCrypt::Password.create(password)",
        "ref": REF,
        "bad": [
            'digest = Digest::MD5.hexdigest(password)\n',
            'hash = Digest::SHA1.hexdigest("#{salt}#{user_password}")\n',
            'stored = Digest::SHA256.hexdigest(password)\n',
            'self.password_digest = Digest::SHA256.hexdigest(salt + params[:password])\n',
            'user.crypted = Digest::SHA1.hexdigest password\n',
            'h = OpenSSL::Digest.hexdigest("SHA256", password)\n',
        ],
        "good": [
            'has_secure_password\n',
            'token_hash = Digest::SHA256.hexdigest(reset_token)\n',
            'checksum = Digest::SHA256.hexdigest(file_bytes)\n',
            'ActiveSupport::SecurityUtils.secure_compare(Digest::SHA256.hexdigest(password), Digest::SHA256.hexdigest(ENV["OPS_PASSWORD"]))\n',
            'key = Digest::SHA256.hexdigest("password-reset/#{user.id}")\n',
            'socket.apop(account, Digest::MD5.hexdigest(@apop_stamp + password))\n',
        ],
    },
    {
        "id": "ruby-weak-random-secret",
        "rule": "S10",
        "level": "fix",
        "langs": ["ruby"],
        "check": secret_from_weak_random,
        "message": "A token, password, code or key comes from a predictable random generator (rand, sample, time)",
        "fix": "use SecureRandom.urlsafe_base64(32), SecureRandom.hex(32), or format('%06d', SecureRandom.random_number(10**6))",
        "ref": REF,
        "bad": [
            'token = Array.new(32) { ALPHABET.sample }.join\n',
            'otp = rand(100000..999999).to_s\n',
            'def generate_reset_token\n  Array.new(24) { CHARS.sample }.join\nend\n',
            'self.api_key = (0...32).map { ("a".."z").to_a[rand(26)] }.join\n',
            'user.update!(confirmation_code: rand(10**6).to_s.rjust(6, "0"))\n',
            'reset_token = Digest::SHA1.hexdigest(Time.now.to_s + email)\n',
            'password = [*"a".."z", *"0".."9"].sample(12).join\n',
            'code = Random.rand(100_000..999_999)\n'.replace("100_000..999_999", "100000..999999"),
        ],
        "good": [
            'token = SecureRandom.urlsafe_base64(32)\n',
            'otp = format("%06d", SecureRandom.random_number(10**6))\n',
            'winner = players.sample\n',
            'delay = rand(0.1..0.5)\n',
            'api_key = API_KEYS.sample\n',
            'token = chars.sample(32, random: SecureRandom).join\n',
            'tokens_left = rand(10)\ncache_key = "x#{rand(9)}"\n',
        ],
    },
    {
        "id": "ruby-secret-compare",
        "rule": "S10",
        "level": "check",
        "langs": ["ruby"],
        "check": secret_compare,
        "message": "A secret is compared with ==: the response time leaks how much of it matches",
        "fix": "ActiveSupport::SecurityUtils.secure_compare(expected, given.to_s), or OpenSSL.secure_compare outside Rails",
        "ref": REF,
        "bad": [
            'if user.api_token == params[:token]\n  sign_in(user)\nend\n',
            'return head(:unauthorized) if signature != expected_signature\n',
            'halt 401 unless request.env["HTTP_X_API_KEY"] == ENV["API_KEY"]\n',
            'head :forbidden unless params[:token] == Rails.application.credentials.webhook_token\n',
        ],
        "good": [
            'valid = ActiveSupport::SecurityUtils.secure_compare(expected, signature.to_s)\n',
            'return if token == nil\n',
            'return if token == ""\n',
            'advance if token == :comma || token.type == other.type\n',
            'raise unless checksum == expected_digest\n',
            'same = method.signature == other.arity\n',
            'return if installed.token != cask.token\ncasks.any? { |c| c.token == name }\n',
        ],
    },
    {
        "id": "ruby-tls-verify-off",
        "rule": "S10",
        "level": "fix",
        "langs": ["ruby"],
        "view": "nostr",
        "pattern": (
            r"(?:(?<![=!:])=>?|(?<!:):(?!:)|,|\()\s{0,8}(?:::)?(?:OpenSSL::SSL::)?VERIFY_NONE\b"
            r"|\b(?:verify_ssl|ssl_verify_peer|verify_peer|ssl_verifypeer|verify_hostname|ssl_verifyhost)\]?\s{0,8}(?::|=>|=(?!=))\s{0,8}(?:false|0)\b"
            r"|\bverify_mode\s{0,8}(?::|=>|=(?!=))\s{0,8}:none\b"
            r"|\bssl(?:_options)?\s{0,8}(?::|=>|=(?!=))\s{0,8}\{[^}\n]{0,80}\bverify\s{0,8}(?::|=>)\s{0,8}false\b"
            r"|\bssl\.verify\s{0,8}=\s{0,8}false\b"
            r"|\b(?:HTTParty\.\w+|default_options\.update)\s{0,4}\([^\n]{0,200}\bverify\s{0,8}(?::|=>)\s{0,8}false\b"
        ),
        "unless": r"SSLVerifyClient",
        "message": "TLS certificate verification is off: anyone on the path can read and change the traffic",
        "fix": "remove it (VERIFY_PEER is the default); for a private CA set ca_file: '/etc/ssl/private-ca.pem'",
        "ref": REF,
        "bad": [
            'http = Net::HTTP.new(uri.host, uri.port)\nhttp.verify_mode = OpenSSL::SSL::VERIFY_NONE\n',
            'HTTParty.get(url, verify: false, timeout: 5)\n',
            'Faraday.new(url, ssl: { verify: false })\n',
            'Net::HTTP.start(uri.host, uri.port, use_ssl: true, verify_mode: OpenSSL::SSL::VERIFY_NONE) { |h| h.get("/") }\n',
            'RestClient::Request.execute(method: :get, url: url, verify_ssl: false)\n',
            'conn = Faraday.new(url) do |f|\n  f.ssl.verify = false\nend\n',
        ],
        "good": [
            'http = Net::HTTP.new(uri.host, uri.port)\nhttp.verify_mode = OpenSSL::SSL::VERIFY_PEER\n',
            'HTTParty.get(url, timeout: 5)\n',
            'Faraday.new(url, ssl: { ca_file: "/etc/ssl/private-ca.pem" })\n',
            'raise "unsafe" if http.verify_mode == OpenSSL::SSL::VERIFY_NONE\n',
            'config = { :SSLVerifyClient => OpenSSL::SSL::VERIFY_NONE }\n',
            'payload = JWT.decode(token, key, true, verify: false)\nmail.deliver(verify: false)\n',
        ],
    },
    {
        "id": "ruby-weak-cipher",
        "rule": "S10",
        "level": "fix",
        "langs": ["ruby"],
        "check": weak_cipher,
        "message": "Broken cipher or mode: ECB, DES, RC4 or Blowfish",
        "fix": "use ActiveSupport::MessageEncryptor or Active Record encrypts; plain OpenSSL: Cipher.new('aes-256-gcm') with a random_iv per message",
        "ref": REF,
        "bad": [
            'cipher = OpenSSL::Cipher.new("aes-256-ecb")\n',
            'cipher = OpenSSL::Cipher.new("des-ede3-cbc")\n',
            'cipher = OpenSSL::Cipher::DES.new\n',
            'c = OpenSSL::Cipher.new "AES-128-ECB"\n',
            'c = OpenSSL::Cipher::AES.new(256, :ECB)\n',
            'CIPHER_NAME = "aes-256-ecb"\nc = OpenSSL::Cipher.new(CIPHER_NAME)\n',
        ],
        "good": [
            'cipher = OpenSSL::Cipher.new("aes-256-gcm")\n',
            'encrypts :ssn\n',
            'raise "no ECB" if OpenSSL::Cipher.ciphers.include?("aes-256-ecb") && strict\n',
            'c = OpenSSL::Cipher::AES.new(256, :GCM)\n',
        ],
    },
    # ---------------------------------------------------- S11 / S16 / S19 ---
    {
        "id": "ruby-log-secret",
        "rule": "S11",
        "level": "check",
        "langs": ["ruby"],
        "check": log_secret,
        "max_per_file": 5,
        "message": "A password, token or key is written to the log",
        "fix": "log an identifier only (user.id); add the name to config.filter_parameters, or mask it before logging",
        "ref": REF,
        "bad": [
            'Rails.logger.info("login failed with password=#{password}")\n',
            'logger.debug("api_key: #{api_key}")\n',
            'puts "token: #{user.auth_token}"\n',
            'logger.info "params: #{params.inspect}"\n',
            'Rails.logger.debug { "secret #{client_secret}" }\nlogger.warn("bad login", password: params[:password])\n',
        ],
        "good": [
            'Rails.logger.info("password reset requested for user #{user.id}")\n',
            'logger.debug("token length=#{token.bytesize}")\n',
            'puts "Set API_KEY=<your key> and password in .env"\n',
            'logger.info("order #{params[:id]} token #{mask(auth_token)}")\n',
            'puts "Enter your password:"\n',
        ],
    },
    {
        "id": "ruby-rescue-broad-or-empty",
        "rule": "S16",
        "level": "check",
        "langs": ["ruby"],
        "check": rescue_issues,
        "message": "This rescue hides failures or catches SystemExit and signals",
        "fix": "rescue the exact error class, call Rails.error.report(e) or re-raise; when a security check fails, deny",
        "ref": REF,
        "bad": [
            'begin\n  charge(order)\nrescue Exception => e\n  logger.error(e.message)\nend\n',
            'begin\n  sync_item(item)\nrescue\nend\n',
            'begin\n  verify(token)\nrescue => e\n  nil\nend\n',
            'def allowed?\n  policy.check(user)\nrescue StandardError\nend\n',
        ],
        "good": [
            'begin\n  charge(order)\nrescue PaymentError => e\n  Rails.error.report(e)\n  false\nend\n',
            'begin\n  run_worker\nrescue Exception => e\n  cleanup\n  raise\nend\n',
            'begin\n  cache.warm\nrescue StandardError\n  # best effort: the next request fills the cache\nend\n',
            'begin\n  require "oj"\nrescue LoadError\nend\n',
            'begin\n  step\n# the fiber must unwind on Interrupt too\nrescue Exception => e\n  e\nend\n',
        ],
    },
    {
        "id": "ruby-render-exception-detail",
        "rule": "S16",
        "level": "check",
        "langs": ["ruby"],
        "check": render_exception,
        "message": "The text of an internal error is sent to the client: SQL, paths and host names leak",
        "fix": "Rails.error.report(e); render json: { error: 'internal error', request_id: request.request_id }, status: :internal_server_error",
        "ref": REF,
        "bad": [
            'def show\n  load\nrescue => e\n  render plain: e.message, status: :internal_server_error\nend\n',
            'render json: { error: err.message, trace: err.backtrace }, status: 500\n',
            'def create\n  pay\nrescue StandardError => e\n  render json: {\n    error: e.message\n  }, status: 500\nend\n',
            'rescue_from StandardError do |e|\n  render json: { error: e.message }, status: 500\nend\n',
        ],
        "good": [
            'Rails.error.report(e)\nrender json: { error: "Internal error", request_id: request.request_id }, status: :internal_server_error\n',
            'render json: { message: "Saved" }, status: :ok\n',
            'def create\n  save\nrescue ActiveRecord::RecordInvalid => e\n  render json: { error: e.message }, status: :unprocessable_content\nend\n',
            'render json: { text: chat.message }\n',
        ],
    },
    {
        "id": "ruby-debug-leftover",
        "rule": "S19",
        "level": "fix",
        "langs": ["ruby", "erb"],
        "view": "nostr",
        "pattern": r"(?<![\w.:@])(?:binding\.(?:pry|irb|b|break|remote_pry)|byebug)(?![\w=(.])|^\s{0,80}debugger\s{0,40}(?:$|;|if\b|unless\b)",
        "unless": r"\bdef\s|\bgem\b|\brequire\b[^\n;]{0,60}$|(?:binding\.\w+|byebug|debugger)\s*=",
        "message": "An interactive debugger breakpoint is left in the code: the request stops and opens a console",
        "fix": "delete the breakpoint; keep the debug gem in group :development, :test of the Gemfile",
        "ref": REF,
        "bad": [
            'def create\n  binding.pry\n  @order.save!\nend\n',
            'def process\n  byebug\n  run_job\nend\n',
            'def show\n  debugger\nend\n',
            'def show\n  require "pry"; binding.pry if params[:debug]\nend\n',
        ],
        "good": [
            'def create\n  @order.save!\nend\n',
            'def show\n  # binding.pry\n  render :show\nend\n',
            'def debugger\n  @debugger\nend\n',
            'gem "byebug", group: :development\nputs "binding.irb"\n',
        ],
    },
    {
        "id": "ruby-prod-debug-on",
        "rule": "S19",
        "level": "fix",
        "langs": ["ruby"],
        "paths": r"(?:^|/)production\.rb$",
        "sample_name": "config/environments/production.rb",
        "pattern": r"\bconfig\.consider_all_requests_local\s{0,8}=\s{0,8}true\b",
        "message": "consider_all_requests_local = true in production shows stack traces and source to every visitor",
        "fix": "set config.consider_all_requests_local = false in config/environments/production.rb",
        "ref": REF,
        "bad": [
            'Rails.application.configure do\n  config.consider_all_requests_local = true\nend\n',
            'config.consider_all_requests_local=true\n',
        ],
        "good": [
            'Rails.application.configure do\n  config.consider_all_requests_local = false\nend\n',
            '# config.consider_all_requests_local = true\n',
        ],
    },
    {
        "id": "ruby-chmod-777",
        "rule": "S19",
        "level": "fix",
        "langs": ["ruby"],
        "pattern": (
            r"\b(?:File|FileUtils)\.chmod(?:_R)?\s{0,4}\(?\s{0,4}(?:0?o?0?(?:777|666)\b|['\"](?:a\+rwx|a=rwx|o\+w|a\+w|ugo\+rwx)['\"])"
            r"|\b(?:mkdir|mkdir_p|makedirs)\b[^\n]{0,120}\bmode:\s{0,4}0o?0?777\b|\bsystem\b[^\n]{0,20}\bchmod\b[^\n]{0,20}\b0?777\b"
        ),
        "message": "File or directory is made writable by every user of the machine",
        "fix": "use 0o640 for files and 0o750 for directories, owned by the service user; 0o600 for secrets",
        "unless_near": (r"\bunlink\b|\brm(?:_rf|_f|dir)?\b|\bdelete\b", 1),
        "ref": REF,
        "bad": [
            'FileUtils.chmod(0777, dir)\n',
            'File.chmod 0o666, path\n',
            'FileUtils.mkdir_p(dir, mode: 0777)\n',
            'FileUtils.chmod_R("a+rwx", "tmp")\n',
        ],
        "good": [
            'FileUtils.chmod(0755, bin)\n',
            'File.chmod(0o600, key_path)\n',
            'File.chmod 0777, path\nFile.unlink path\n',
            'File.chmod(0666 & ~File.umask, path)\n'.replace("0666 &", "mode &"),
        ],
    },
    # --------------------------------------------------------------- S15 ---
    {
        "id": "ruby-csrf-disabled",
        "rule": "S15",
        "level": "check",
        "langs": ["ruby"],
        "pattern": (
            r"\bskip_before_action\b[^\n]{0,20}:verify_authenticity_token\b"
            r"|(?<![\w.:])skip_forgery_protection\b"
            r"|\bprotect_from_forgery\b[^\n]{0,60}\bwith\s{0,4}(?::|=>)\s{0,4}:null_session\b"
            r"|\ballow_forgery_protection\s{0,8}=\s{0,8}false\b"
        ),
        "paths": r"^(?!(?:.*/)?config/environments/(?:test|development)\.rb$)",
        "sample_name": "app/controllers/webhooks_controller.rb",
        "message": "CSRF protection is off or weakened: right only when no cookie authenticates the request",
        "fix": "remove it for cookie sessions; for a token API inherit ActionController::API; for a webhook use only: :create and verify the signature",
        "ref": REF,
        "bad": [
            'class WebhooksController < ApplicationController\n  skip_before_action :verify_authenticity_token\nend\n',
            'class ApiController < ApplicationController\n  protect_from_forgery with: :null_session\nend\n',
            'skip_forgery_protection\n',
            'config.action_controller.allow_forgery_protection = false\n',
        ],
        "good": [
            'class ApplicationController < ActionController::Base\n  protect_from_forgery with: :exception\nend\n',
            '# skip_forgery_protection\n',
            'skip_before_action :authenticate_user!, only: :index\n',
        ],
    },
    {
        "id": "ruby-prod-force-ssl-off",
        "rule": "S15",
        "level": "check",
        "langs": ["ruby"],
        "paths": r"(?:^|/)production\.rb$",
        "sample_name": "config/environments/production.rb",
        "pattern": r"\bconfig\.force_ssl\s{0,8}=\s{0,8}false\b",
        "message": "force_ssl = false in production: no HTTPS redirect, no HSTS, session cookie without Secure",
        "fix": "set config.force_ssl = true; behind a TLS-terminating proxy add config.assume_ssl = true (Rails 7.1+)",
        "ref": REF,
        "bad": [
            'Rails.application.configure do\n  config.force_ssl = false\nend\n',
            'config.force_ssl=false\n',
        ],
        "good": [
            'Rails.application.configure do\n  config.force_ssl = true\nend\n',
            '# config.force_ssl = false\n',
        ],
    },
    # ------------------------------------------------- P5 / P6 / P7 / P11 / P13
    {
        "id": "ruby-all-in-memory",
        "rule": "P5",
        "level": "check",
        "langs": ["ruby", "erb"],
        "check": all_in_memory,
        "message": "An unbounded query is loaded into memory and walked in Ruby",
        "fix": "iterate with find_each(batch_size: 1000) or in_batches; filter, sort and count in SQL (where, order, count); add limit",
        "ref": REF,
        "bad": [
            'Order.all.each { |order| export(order) }\n',
            'active = User.all.select { |u| u.active? }\n',
            'total = Order.all.count { |o| o.paid? }\n',
            'User.where(active: true).each do |user|\n  user.touch\nend\n',
            'names = Customer.all.map(&:name)\n',
            'User.all.includes(:posts).each do |u|\n  export(u)\nend\n',
        ],
        "good": [
            'Order.find_each(batch_size: 1000) { |order| export(order) }\n',
            'active = User.where(active: true).limit(100)\n',
            'total = Order.where(status: "paid").count\n',
            'User.where(id: ids).each { |u| u.touch }\n',
            'n = Order.all.count\n',
            'Gem::Specification.all.each { |s| puts s.name }\n',
        ],
    },
    {
        "id": "ruby-order-random",
        "rule": "P7",
        "level": "check",
        "langs": ["ruby", "erb"],
        "flags": "i",
        "pattern": r"(?:\.(?:re)?order\s{0,4}\(?\s{0,4}(?:Arel\.sql\s{0,4}\(?\s{0,4})?['\"]\s{0,4}|\bORDER BY\s{1,8})RAND(?:OM)?\s{0,4}\(\s{0,4}\)",
        "message": "ORDER BY RANDOM() reads and sorts the whole table for each call",
        "fix": "pick random ids first (where('id >= ?', rand(1..Product.maximum(:id))).limit(n)), or use TABLESAMPLE on PostgreSQL",
        "ref": REF,
        "bad": [
            'Product.order("RANDOM()").limit(5)\n',
            'Item.order(Arel.sql("RAND()")).first\n',
            'Product.reorder(Arel.sql(\'random()\')).first\n',
            'Quote.find_by_sql("SELECT * FROM quotes ORDER BY RANDOM() LIMIT 1")\n',
        ],
        "good": [
            'Product.order(created_at: :desc).limit(5)\n',
            'Product.where("id >= ?", rand_id).order(:id).limit(5)\n',
            'order = "random"\n',
        ],
    },
    {
        "id": "ruby-query-in-loop",
        "rule": "P6",
        "level": "check",
        "langs": ["ruby", "erb"],
        "check": query_in_loop,
        "message": "Database call inside a loop: one round trip per item (N+1)",
        "fix": "load it before the loop: includes(:customer) / preload, where(id: ids).index_by(&:id), or one group(:order_id).count",
        "ref": REF,
        "bad": [
            'orders.each do |order|\n  customer = Customer.find(order.customer_id)\nend\n',
            'users.map { |u| Order.where(user_id: u.id).count }\n',
            '@posts.each do |post|\n  puts post.comments.count\nend\n',
            'rows.each_with_index do |row, i|\n  sku = row["sku"]\n  product = Product.find_by(sku: sku)\nend\n',
            'line_items.each { |li| li.product.reviews.where(active: true) }\n',
        ],
        "good": [
            'Order.includes(:customer).strict_loading.limit(50).each do |order|\n  puts order.customer.name\nend\n',
            'orders.in_batches(of: 1000) do |batch|\n  batch.update_all(archived: true)\nend\n',
            'by_id = Customer.where(id: ids).index_by(&:id)\norders.each { |o| puts by_id[o.customer_id].name }\n',
            'ids.each_slice(500) { |part| User.where(id: part).delete_all }\n',
            'files.each { |f| kind = KINDS.find { |k| f.start_with?(k) } }\n',
            'names.each do |name|\n  path = Dir.glob(name).find { |f| File.file?(f) }\n  File.exist?(name)\nend\n',
        ],
    },
    {
        "id": "ruby-http-no-timeout",
        "rule": "P11",
        "level": "check",
        "langs": ["ruby"],
        "check": http_no_timeout,
        "max_per_file": 3,
        "message": "HTTP call in a file that sets no timeout: a slow server holds the thread for 60 s or longer",
        "fix": "Net::HTTP.start(host, port, open_timeout: 2, read_timeout: 5); Faraday request: { open_timeout: 2, timeout: 5 }; HTTParty timeout: 5",
        "ref": REF,
        "bad": [
            'require "net/http"\nbody = Net::HTTP.get(URI("https://api.example.com/status"))\n',
            'resp = Faraday.get("https://api.example.com/items")\n',
            'class Github\n  include HTTParty\n  base_uri "https://api.example.com"\nend\n',
            'require "http"\nHTTP.get("https://api.example.com").to_s\n',
        ],
        "good": [
            'Net::HTTP.start(uri.host, uri.port, use_ssl: true, open_timeout: 2, read_timeout: 5) { |h| h.get(uri.request_uri) }\n',
            'conn = Faraday.new(url, request: { open_timeout: 2, timeout: 5 })\nresp = conn.get("/items")\n',
            'req = Net::HTTP::Get.new(uri)\nputs "Net::HTTP.get"\n',
        ],
    },
    {
        "id": "ruby-controller-sync-work",
        "rule": "P13",
        "level": "check",
        "langs": ["ruby"],
        "paths": r"_controller\.rb$",
        "sample_name": "app/controllers/orders_controller.rb",
        "check": controller_sync_work,
        "message": "deliver_now or sleep in a controller keeps the web thread busy while the client waits",
        "fix": "send mail with .deliver_later (Active Job); move waiting and retries into a background job",
        "ref": REF,
        "bad": [
            _CTRL % "OrderMailer.receipt(@order).deliver_now",
            _CTRL % "sleep(2)",
            _CTRL % "sleep 0.5 until ready?",
        ],
        "good": [
            _CTRL % "OrderMailer.receipt(@order).deliver_later",
            _CTRL % 'render json: { status: "ready" }',
            _CTRL % "@sleep = params[:sleep]\n    # sleep 2",
        ],
    },
]
