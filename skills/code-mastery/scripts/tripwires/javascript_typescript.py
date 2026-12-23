#!/usr/bin/env python3
"""JavaScript, TypeScript, Vue, Svelte, and EJS/Handlebars tripwires for self_check.py.

Language keys: javascript, typescript, vue, svelte, html (for .ejs / .hbs).
Contract: scripts/tripwires/README.md.
Test this pack alone:
  python3 scripts/self_check.py --self-test --pack javascript_typescript
Exit codes (through self_check.py): 0 = clean, 1 = FIX findings, 2 = usage / I/O error.
"""
from __future__ import annotations

import re

REF = "references/lang/javascript-typescript.md"
REF_CLIENT = "references/client-side.md"
REF_LLM = "references/llm-apps.md"

JS_TS = ["javascript", "typescript"]
JS_ALL = ["javascript", "typescript", "vue", "svelte"]

# --- shared regex pieces ---------------------------------------------------
_PURE_LIT = re.compile(r"^\s*(?:'[ \n]*'|\"[ \n]*\"|`[ \n]*`)\s*$")
_PURE_LIT_OR_EMPTY = re.compile(r"^\s*(?:(?:'[ \n]*'|\"[ \n]*\"|`[ \n]*`)\s*)?$")
_STR_START = re.compile(r"^\s*['\"`]")

# One field of the request: req.query.x, request.body?.x, searchParams.get('x'), c.req.query('x').
_REQ_OBJ = r"\b(?:req|request|ctx)\.(?:body|query|params)\b"
_REQ_FIELD = (
    r"(?:" + _REQ_OBJ + r"[!?]?(?:\.|\[)"
    r"|\bevent\.(?:queryStringParameters|pathParameters)\b"
    r"|\bsearchParams\.get\s*\("
    r"|\bnew\s+URLSearchParams\s*\([^()\n]{0,60}\)\.get\s*\("
    r"|\bc\.req\.(?:param|query)\s*\()"
)
_REQ_ANY = r"(?:" + _REQ_OBJ + r"|" + _REQ_FIELD + r")"
_REQ_FIELD_RX = re.compile(_REQ_FIELD)
_REQ_ANY_RX = re.compile(_REQ_ANY)

# res.status(500).type('json') ... in one line or as a chain over several lines.
_RES_CHAIN = (
    r"(?:\s*\.\s*(?:status|code|type|set|header|contentType)\s*\([^()\n]{0,80}\)){0,4}\s*\.\s*"
)
_DEV_ONLY = r"NODE_ENV|\b(?:is)?(?:Dev|Prod|dev|prod)(?:elopment|uction)?\b|DEBUG|__DEV__"

_ALLOWLIST = r"allow|whitelist|permitted|trusted|\.includes\s*\(|\.has\s*\(|\.indexOf\s*\(|hasOwn"
_ALLOWLIST_NEAR = re.compile(_ALLOWLIST, re.I)


# --- helpers ---------------------------------------------------------------
def _split_args(args_text):
    """Split top-level comma-separated arguments (expecting nostr view)."""
    return [args_text[s:e] for s, e in _split_arg_spans(args_text)]


def _split_arg_spans(args_nostr):
    """Return [(start, end), ...] of top-level comma-separated args in nostr view."""
    spans = []
    depth = 0
    start = 0
    for m in _SPLIT_TOKENS.finditer(args_nostr):
        ch = m.group()
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth > 0:
                depth -= 1
        elif depth == 0:
            spans.append((start, m.start()))
            start = m.start() + 1
    if args_nostr[start:].strip() or spans:
        spans.append((start, len(args_nostr)))
    return spans


_SPLIT_TOKENS = re.compile(r"[()\[\]{},]")
_NUMBER = re.compile(r"^\d+(?:\.\d+)?$")


def _is_literal_array_nostr(expr):
    """True when expr (in nostr view) is an array literal of only string/number literals."""
    s = expr.strip()
    if not (s.startswith("[") and s.endswith("]")):
        return False
    items = [t.strip() for t in _split_args(s[1:-1])]
    return all(not t or _PURE_LIT.match(t) or _NUMBER.match(t) for t in items)


def _near_has(ctx, line, rx, radius):
    lo = max(1, line - radius)
    hi = min(len(ctx.code_lines), line + radius)
    return any(rx.search(ctx.code_lines[j - 1]) for j in range(lo, hi + 1))


def _indent_len(line):
    return len(line) - len(line.lstrip(" \t"))


_METHOD_HEAD = re.compile(
    r"^\s*(?:(?:public|private|protected|static|async|override|readonly|abstract|declare)\s+|\*\s*){0,5}$")
_METHOD_DEF_AFTER = re.compile(r"^\s*(?:(?::[^{;=\n]{1,80})?\{|\??:[^{=;\n]{1,120}(?:;|,|$))")


def _is_method_def(ctx, line, callee, args_nostr):
    """True when a bare-name match is a class / object method definition or a
    method signature of a TypeScript interface, not a call."""
    if "." in callee or " " in callee:
        return False
    ln = ctx.nostr_lines[line - 1]
    at = ln.find(callee)
    if at < 0 or not _METHOD_HEAD.match(ln[:at]):
        return False
    end_line = line + args_nostr.count("\n")
    if end_line > len(ctx.nostr_lines):
        return False
    if end_line == line:
        tail = ln[ln.find("(", at) + len(args_nostr) + 2:]
    else:
        tail_line = ctx.nostr_lines[end_line - 1]
        tail = tail_line[len(args_nostr.rsplit("\n", 1)[-1]) + 1:]
    return bool(_METHOD_DEF_AFTER.match(tail))


def _to_snake(ident):
    return re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", ident).lower()


_EXPR_TOKENS = re.compile(r"\$\{|[`'\"()\[\]{};,\n]")
_JOINS_NEXT = re.compile(r"\s*(?:[+.?:&|]|as\b)")
_JOINS_PREV = re.compile(r"[+=?:&|(]\s*$")


def _expr_end(ns, i, limit=3000):
    """End offset of the expression that starts at offset i of the nostr view."""
    stack = []
    end = min(len(ns), i + limit)
    for m in _EXPR_TOKENS.finditer(ns, i, end):
        t = m.group()
        if stack and stack[-1] in "`'\"":
            if t == stack[-1]:
                stack.pop()
            elif t == "${" and stack[-1] == "`":
                stack.append("}")
        elif t in "`'\"":
            stack.append(t)
        elif t in ("(", "[", "{", "${"):
            stack.append("}")
        elif t in ")]}":
            if not stack:
                return m.start()
            stack.pop()
        elif not stack:
            if t != "\n":
                return m.start()
            if _JOINS_NEXT.match(ns, m.end()) or _JOINS_PREV.search(ns, max(i, m.start() - 40), m.start()):
                continue
            if ns[i:m.start()].strip():
                return m.start()
    return end


# Facts about a file, computed once and kept for the file that is being scanned.
_REQUEST_WORD = re.compile(r"\b(?:req|request|ctx|event|searchParams|URLSearchParams)\b")
_LAST = [None, None]
_DESTRUCTURED = re.compile(
    r"\b(?:const|let|var)\s*\{([^{};]{1,300})\}\s*(?::\s*[^=;\n]{1,80})?=\s*(?:await\s+)?\(?\s*"
    r"(?:" + _REQ_OBJ + r"(?!\s*[.\[(])|(?:req|request|c\.req)\.json\s*\(\s*\)|event\.(?:queryStringParameters|pathParameters)\b)"
)
_ASSIGNED = re.compile(
    r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::\s*[^=;\n]{1,60})?=\s*(?:String\s*\(\s*|decodeURIComponent\s*\(\s*)?\(?\s*"
    + _REQ_FIELD + r"(?![^;\n]{0,80}(?:[=!]==|\.length\b|\.map\s*\(|\s\?\s))"
)
_WHOLE_BODY = re.compile(
    r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::\s*[^=;\n]{1,60})?=\s*(?:await\s+)?\(?\s*"
    r"(?:(?:await\s+)?(?:req|request|c\.req)\.json\s*\(\s*\)|\b(?:req|request)\.body\b(?!\s*[.\[(?]))"
)
_LITERAL_NAME = re.compile(
    r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*(?::\s*(?:string|number)\s*)?=\s*"
    r"(?:[\w$.!&|= <>()]{1,100}\?\s*(?:'[^'\n]*'|\"[^\"\n]*\")\s*:\s*)?"
    r"(?:'[^'\n]*'|\"[^\"\n]*\"|`[^`$]{0,2000}`|\d[\d_.]*|[\w$.]{1,60}\.innerHTML)\s*(?:as\s+const\s*)?(?=[;,\n)]|$)"
)
_ANY_ASSIGN = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*(?::\s*(?:string|number)\s*)?[+?|&]{0,2}=(?![=>])")
_BIND_NAME = re.compile(r"\A\s*(?:\.\.\.\s*)?(?:['\"]?[\w$-]+['\"]?\s*:\s*)?([A-Za-z_$][\w$]*)")


def _facts(ctx):
    """tainted: [(name, line)] of variables that hold a request field;
    bodies: [(name, line)] of variables that hold the whole body."""
    if _LAST[0] is not ctx:
        _LAST[0] = ctx
        _LAST[1] = {"tainted": [], "bodies": []}
        if not _REQUEST_WORD.search(ctx.code):
            return _LAST[1]
        tainted = []
        for m in _DESTRUCTURED.finditer(ctx.code):
            line = ctx.line_of(m.end())
            for part in m.group(1).split(","):
                name = _BIND_NAME.match(part)
                if name:
                    tainted.append((name.group(1), line))
        for m in _ASSIGNED.finditer(ctx.code):
            tainted.append((m.group(1), ctx.line_of(m.end())))
        _LAST[1]["tainted"] = tainted
        _LAST[1]["bodies"] = [(m.group(1), ctx.line_of(m.end())) for m in _WHOLE_BODY.finditer(ctx.code)]
    return _LAST[1]


def _literal_names(ctx):
    """Names that are only ever assigned a literal; computed when first asked for."""
    facts = _facts(ctx)
    if "literals" not in facts:
        fixed = {}
        for m in _LITERAL_NAME.finditer(ctx.code):
            fixed[m.group(1)] = fixed.get(m.group(1), 0) + 1
        if fixed:
            total = {}
            for m in _ANY_ASSIGN.finditer(ctx.nostr):
                if m.group(1) in fixed:
                    total[m.group(1)] = total.get(m.group(1), 0) + 1
            fixed = {n for n, c in fixed.items() if total.get(n, 0) <= c}
        facts["literals"] = set(fixed)
    return facts["literals"]


_CHECKED = re.compile(
    r"\.(?:test|match|has|includes|indexOf|startsWith|parse|safeParse|exec)\s*\(|hasOwn|\bin\s+[A-Z]"
    r"|valid|sanit|allow|assert|escape|basename|is[A-Z]\w*\s*\(|Number\s*\(|parseInt\s*\(", re.I)


def _live(ctx, entries, name, line):
    """True when `name` still holds the request data at `line`: assigned above in the
    same block, and no line in between checks, converts or reassigns it."""
    for n, at in entries:
        if n != name or not at <= line <= at + 60:
            continue
        lines = ctx.nostr_lines
        base = _indent_len(lines[at - 1])
        word = re.compile(r"(?<![\w$.])%s(?![\w$])" % re.escape(name))
        ok = True
        for j in range(at, line - 1):
            ln = lines[j]
            if not ln.strip():
                continue
            if _indent_len(ln) < base:
                ok = False
                break
            if word.search(ln) and (_CHECKED.search(ln) or re.search(r"(?<![\w$.])%s\s*=(?!=)" % re.escape(name), ln)):
                ok = False
                break
        if ok:
            return True
    return False


_WRAPPERS = re.compile(
    r"\s*(?:(?:await\s+|new\s+URL\s*\(|String\s*\(|decodeURIComponent\s*\(|encodeURI\s*\(|`\$\{|\()\s*){0,5}")
_IDENT_ONLY = re.compile(r"([A-Za-z_$][\w$]*)(?!\s*[.(\[\w$])")


def _from_request(ctx, expr_nostr, line):
    """True when the expression begins with request data (so the caller controls it from the first character)."""
    at = _WRAPPERS.match(expr_nostr).end()
    if _REQ_FIELD_RX.match(expr_nostr, at):
        return True
    m = _IDENT_ONLY.match(expr_nostr, at)
    return bool(m) and _live(ctx, _facts(ctx)["tainted"], m.group(1), line)


_NAME = re.compile(r"(?<![\w$.])[A-Za-z_$][\w$]*")


def _uses_request(ctx, expr_nostr, line):
    """True when request data occurs anywhere in the expression."""
    if _REQ_FIELD_RX.search(expr_nostr):
        return True
    tainted = _facts(ctx)["tainted"]
    if not tainted:
        return False
    names = {n for n, _ in tainted}
    return any(m.group() in names and _live(ctx, tainted, m.group(), line) for m in _NAME.finditer(expr_nostr))


# --- S1: SQL ---------------------------------------------------------------
_HOLE = "\x01"
_SQ = re.compile(r"'(?:[^'\\\n]|\\.)*'|\"(?:[^\"\\\n]|\\.)*\"")
_TPL_TOKENS = re.compile(r"\\.|\$\{|`", re.S)
_BRACES = re.compile(r"[{}]")
_TAG_BEFORE = re.compile(r"[\w$)\]>]\s*$")
_NOT_TAG = re.compile(r"(?:=>|\b(?:return|case|await|of|in|typeof|else))\s*$")
_NEXT_PLUS = re.compile(r"[+()\[\]{},'\"`?:;]")


def _sql_text(code):
    """Read a JavaScript string expression. Return (text, exprs): the string with every
    interpolated or concatenated value replaced by _HOLE, and the source of those values.
    A tagged template (sql`...`) contributes nothing: its values are bound."""
    out = []
    exprs = []
    i = 0
    n = len(code)
    steps = 0
    while i < n and steps < 400:
        steps += 1
        ch = code[i]
        if ch in "'\"":
            m = _SQ.match(code, i)
            if m is None:
                break
            out.append(m.group()[1:-1].replace("\\'", "'").replace("\\n", "\n"))
            i = m.end()
        elif ch == "`":
            before = code[max(0, i - 40):i]
            tagged = bool(_TAG_BEFORE.search(before)) and not _NOT_TAG.search(before)
            i += 1
            while i < n:
                m = _TPL_TOKENS.search(code, i)
                if m is None:
                    out.append("" if tagged else code[i:])
                    i = n
                    break
                if not tagged:
                    out.append(code[i:m.start()])
                i = m.end()
                if m.group() == "`":
                    break
                if m.group() == "${":
                    depth = 1
                    j = n
                    for b in _BRACES.finditer(code, i):
                        depth += 1 if b.group() == "{" else -1
                        if depth == 0:
                            j = b.start()
                            break
                    if not tagged:
                        out.append(_HOLE)
                        exprs.append(code[i:j])
                    i = j + 1
        elif ch == "+" and out:
            j = i + 1
            depth = 0
            while j < n:
                m = _NEXT_PLUS.search(code, j)
                if m is None:
                    j = n
                    break
                t = m.group()
                j = m.start()
                if t in "'\"`":
                    if depth == 0:
                        break
                    q = _SQ.match(code, j)
                    j = q.end() if q else j + 1
                    continue
                if t in "([{":
                    depth += 1
                elif t in ")]}":
                    if depth == 0:
                        break
                    depth -= 1
                elif depth == 0:
                    break
                j += 1
            value = code[i + 1:j].strip()
            if value:
                out.append(_HOLE)
                exprs.append(value)
            i = max(j, i + 1)
        else:
            m = re.compile(r"['\"`+]").search(code, i + 1)
            i = m.start() if m else n
    return "".join(out), exprs


_SQL_STATEMENT = re.compile(
    r"\bSELECT\b[\s\S]{0,2000}?\bFROM\b|\bINSERT\s+INTO\b|\bREPLACE\s+INTO\b|\bDELETE\s+FROM\b"
    r"|\bUPDATE\s+[\w.`\"\[\]\x01]{1,80}\s+(?:AS\s+\w+\s+|\w+\s+)?SET\b|\bSET\s+(?:LOCAL\s+|SESSION\s+)?[\w.]+\s*=|\b(?:CALL|EXEC)\s+\w",
    re.I,
)
_SQL_COMMENT = re.compile(r"--[^\n]*")
_VALUE_BEFORE = re.compile(
    r"(?:[=<>]|\b(?:LIKE|ILIKE|BETWEEN)|\bIN\s*\(|\bVALUES\s*\([^()]{0,400})\s*$", re.I)
_LIST_BEFORE = re.compile(r"\bIN\s*\(\s*$", re.I)
_SAFE_SQL_CAST = re.compile(
    r"\A\s*(?:Number|parseInt|parseFloat|Boolean|BigInt|Math\.\w+|[\w$.]{0,40}[eE]scape\w*)\s*\(|\A\s*[A-Z][A-Z0-9_]*\s*\[")
_SAFE_SQL_VALUE = re.compile(
    r"^\s*(?:Number|parseInt|parseFloat|Boolean|BigInt|Math\.\w+)\s*\("
    r"|^\s*(?:[\w$]+\.)?[A-Z][A-Z0-9_]*(?![\w$(])"
    r"|\b(?:\w*[eE]scape\w*|quote\w*|[a-z]*[qQ]uoted\w*|sqlstring|\w*[pP]arams?|\w*[pP]laceholders?|\w*[bB]ind\w*|marks?|qs|sql|\w*(?:Sql|SQL|Clause|Fragment|Expr|Subquery))\b(?!\.\w+\.)"
    r"|\.length\s*$|^\s*\d+\s*$|['\"`]\?['\"`]|=>\s*`\$\$\{|=>\s*[\"'`]\$"
    r"|^[^?\n]{1,80}\?\s*(?:'[^'\n]*'|\"[^\"\n]*\")\s*:\s*(?:'[^'\n]*'|\"[^\"\n]*\")\s*$"
)


def _bad_sql(ctx, text, exprs, line, whole_statement=True):
    """True when a value is spliced where a bound parameter belongs, or request data anywhere."""
    if not exprs:
        return False
    text = _SQL_COMMENT.sub("", text) if text.count(_HOLE) == _SQL_COMMENT.sub("", text).count(_HOLE) else text
    if whole_statement and not _SQL_STATEMENT.search(text):
        return False
    literals = _literal_names(ctx)
    quotes = 0
    pos = 0
    names = set()                               # expressions also written left of an operator: identifiers
    for expr, m in zip(exprs, re.finditer(_HOLE, text)):
        if re.match(r"\s*(?:=|<|>|IN\b|LIKE\b|IS\b)", text[m.end():m.end() + 8], re.I):
            names.add(expr.strip())
    for expr in exprs:
        at = text.find(_HOLE, pos)
        if at < 0:
            return False
        quotes += text.count("'", pos, at)
        pos = at + 1
        if not _SAFE_SQL_CAST.match(expr) and _REQ_FIELD_RX.search(expr):
            return True
        if _SAFE_SQL_VALUE.search(expr) or expr.strip() in literals:
            continue
        if expr.strip() in names and quotes % 2 == 0 and not _uses_request(ctx, expr, line):
            continue
        before = text[max(0, at - 420):at]
        if quotes % 2 == 1:
            return True
        if before.endswith(("$", ":", "@", "@p", "?")):      # builds a placeholder: $1, :name, @p1
            continue
        if _VALUE_BEFORE.search(before) and not text.startswith((".", "("), pos):
            if text[at - 1:at] == "." or expr.strip().endswith("("):
                continue
            return True
        if _uses_request(ctx, expr, line):
            return True
    return False


_SQL_CALLEE = (
    r"\.\s*(?:\$(?:query|execute)RawUnsafe|raw|literal|query|execute|exec|prepare|all|get|run|each|rawQuery|unsafe"
    r"|(?:where|having|orderBy|join|select|orWhere|andWhere)Raw|where|andWhere|orWhere|having)(?:\s*<[^()\n]{0,200}>)?"
)
_SQL_FRAGMENT_CALL = re.compile(
    r"(?:Raw|\braw|\bliteral|\bunsafe|\b(?:where|andWhere|orWhere|having))\s*(?:<[^()\n]*>)?$")
_SQL_EXPLICIT_RAW = re.compile(r"(?:Raw|RawUnsafe|\braw|\bliteral|\bunsafe)\s*(?:<[^()\n]*>)?$")
_CONDITION = re.compile(r"^\s*(?:\(\s*)?[\w.\"`\x01]{1,80}\s*(?:=|<|>|!=|\b(?:NOT\s+)?(?:LIKE|ILIKE|IN)\b)", re.I)
_SQL_ASSIGN = re.compile(
    r"(?<![\w$])[A-Za-z_$][\w$.]*\s*(?::\s*string\s*)?(\+?=)\s*\(?\s*"
    r"(?=['\"`]\s*(?:SELECT\s|INSERT\s+INTO\s|UPDATE\s|DELETE\s+FROM\s|WITH\s|select\s|insert\s+into\s|update\s|delete\s+from\s"
    r"|(?:AND|OR|WHERE|and|or|where)\s+[\w.\"$]))"
)
_SQL_QUOTED = re.compile(r"['\"`]\s*(?:SELECT|INSERT|UPDATE|DELETE|WITH|AND|OR|WHERE|select|insert|update|delete|and|or|where)\s")
_SQL_PUSH = r"\b\w*(?:where|cond|condition|filter|clause|predicate)s?\w*\.push"


def sql_interpolation(ctx):
    """S1: SQL text with a value spliced in: in the call, in the variable that
    is passed later, or in a condition added to it. Tagged templates are safe."""
    for line, callee, args in ctx.calls(_SQL_CALLEE, "code"):
        if "`" not in args and "+" not in args:
            continue
        text, exprs = _sql_text(args[:_first_arg_end(args)])
        if not exprs:
            continue
        if _SQL_FRAGMENT_CALL.search(callee):
            if _SQL_EXPLICIT_RAW.search(callee):
                bad = _bad_sql(ctx, text, exprs, line, False)
            else:
                bad = bool(_CONDITION.match(text)) and _bad_sql(ctx, text, exprs, line, False)
        else:
            bad = _bad_sql(ctx, text, exprs, line)
        if bad:
            yield line, None

    for m in _SQL_ASSIGN.finditer(ctx.code) if _SQL_QUOTED.search(ctx.code) else ():
        i = m.end()
        text, exprs = _sql_text(ctx.code[i:_expr_end(ctx.nostr, i)])
        line = ctx.line_of(i)
        if m.group(1) == "+=" or _CONDITION_START.match(text):
            if _CONDITION_START.match(text) and _bad_sql(ctx, text, exprs, line, False):
                yield line, None
        elif _bad_sql(ctx, text, exprs, line):
            yield line, None

    for line, _callee, args in ctx.calls(_SQL_PUSH, "code"):
        text, exprs = _sql_text(args)
        if exprs and _SQL_CONDITION_PUSH.match(text) and _bad_sql(ctx, text, exprs, line, False):
            yield line, None


_CONDITION_START = re.compile(r"\A\s*(?:AND|OR|WHERE)\s+(?:\(\s*)?[\w.\"\x01]{1,80}\s*(?:=|<|>|!=|\b(?:NOT\s+)?(?:LIKE|ILIKE|IN)\b)", re.I)
_SQL_CONDITION_PUSH = re.compile(r"\A\s*(?:\(\s*)?[\w.\"\x01]{1,80}\s*(?:(?:=|<>|<=|>=|!=)\s*'|<\s*'|>\s*'|(?:NOT\s+)?(?:LIKE|ILIKE|IN)\b)", re.I)


def _first_arg_end(args_code):
    """End of the first top-level argument in the code view (strings are skipped)."""
    depth = 0
    i = 0
    n = len(args_code)
    while i < n:
        m = _ARG_TOKENS.search(args_code, i)
        if m is None:
            return n
        t = m.group()
        i = m.end()
        if len(t) > 1 and t[0] in "'\"":
            continue
        if t == "`":
            while i < n:
                q = _TPL_TOKENS.search(args_code, i)
                if q is None:
                    return n
                i = q.end()
                if q.group() == "`":
                    break
                if q.group() == "${":
                    level = 1
                    for b in _BRACES.finditer(args_code, i):
                        level += 1 if b.group() == "{" else -1
                        if level == 0:
                            i = b.end()
                            break
                    else:
                        return n
        elif t in "([{":
            depth += 1
        elif t in ")]}":
            depth = max(0, depth - 1)
        elif t == "," and depth == 0:
            return m.start()
    return n


_ARG_TOKENS = re.compile(r"'(?:[^'\\\n]|\\.)*'|\"(?:[^\"\\\n]|\\.)*\"|[`()\[\]{},]")


# --- S1: shell and dynamic code --------------------------------------------
_EXEC = (
    r"(?:\b(?:child_process|cp|childProcess|shell|shelljs|sh)\.(?:exec|execSync)"
    r"|(?<![\w.$])(?:exec|execSync|execAsync|execPromise|execP|asyncExec|execaCommand|execaCommandSync))"
)
_TPL_HOLES = re.compile(r"\$\{([^{}]{0,200})\}")
_CONST_EXPR = re.compile(r"^\s*(?:[\w$]+\.)?[A-Z][A-Z0-9_]*\s*$|^\s*\d+\s*$|^\s*(?:Number|parseInt)\s*\(")
_BUILT = re.compile(r"`[^`]*\$\{|['\"`]\s*\+|\+\s*['\"`]")
_IDENT = re.compile(r"^\s*([A-Za-z_$][\w$]*)\s*$")


def _built_from_values(ctx, expr_nostr):
    """True when the string expression splices in something that is not a constant."""
    if not _BUILT.search(expr_nostr):
        return False
    literals = _literal_names(ctx)
    if "+" not in re.sub(r"\$\{[^{}]*\}", "", expr_nostr):
        holes = _TPL_HOLES.findall(expr_nostr)
        if holes and expr_nostr.count("${") == len(holes):
            return any(not _CONST_EXPR.match(h) and h.strip() not in literals for h in holes)
        return True
    for piece in re.split(r"\+", expr_nostr):
        p = piece.strip()
        if p and not _PURE_LIT.match(p) and not _CONST_EXPR.match(p) and p not in literals:
            return True
    return False


def shell_injection(ctx):
    """S1: child_process exec / execSync with a command built from values."""
    for line, callee, args_nostr in ctx.calls(_EXEC, "nostr"):
        if _is_method_def(ctx, line, callee, args_nostr):
            continue
        parts = _split_args(args_nostr)
        if not parts or _PURE_LIT_OR_EMPTY.match(parts[0]):
            continue
        first = parts[0]
        m = _IDENT.match(first)
        if m is not None:                       # exec(cmd): judge what cmd was built from
            bad = _live(ctx, _facts(ctx)["tainted"], m.group(1), line)
            if not bad:
                rx = re.compile(r"(?<![\w$.])%s\s*(?::\s*string\s*)?\+?=(?![=>])\s*" % re.escape(m.group(1)))
                for a in rx.finditer(ctx.nostr):
                    if ctx.line_of(a.start()) <= line and _built_from_values(
                            ctx, ctx.nostr[a.end():_expr_end(ctx.nostr, a.end(), 1500)]):
                        bad = True
                        break
        else:
            bad = _built_from_values(ctx, first) or bool(_REQ_ANY_RX.search(first))
        if bad:
            yield line, "%s() runs a shell command built from values: shell injection" % re.split(r"\W", callee)[-1]


_SPAWN = r"(?:\b(?:child_process|cp|childProcess)\.|(?<![\w.$]))(?:spawn|spawnSync|execFile|execFileSync|execa|execaSync)"
_SHELL_ON = re.compile(r"\bshell\s*:\s*(?:true\b|['\"`])")


def spawn_with_shell(ctx):
    """S1: spawn / execFile with shell: true and a non-literal command or argument."""
    for line, callee, args_nostr in ctx.calls(_SPAWN, "nostr"):
        if not _SHELL_ON.search(args_nostr) or _is_method_def(ctx, line, callee, args_nostr):
            continue
        parts = _split_args(args_nostr)
        if len(parts) < 2:
            continue
        second = parts[1].strip()
        if _PURE_LIT.match(parts[0]) and (second.startswith("{") or _is_literal_array_nostr(second)):
            continue
        m = _IDENT.match(parts[0])
        if m and m.group(1) in _literal_names(ctx) and second.startswith("{"):
            continue
        yield line, "%s() with shell: true: a shell parses the non-literal command or arguments" % re.split(r"\W", callee)[-1]


def dynamic_code_exec(ctx):
    """S1: eval(), new Function(), setTimeout/setInterval with a string, or
    require()/import() of request data."""
    for line, callee, args_nostr in ctx.calls(r"(?:\b(?:window|globalThis|global|self)\.|(?<![\w.$]))eval", "nostr"):
        if not args_nostr.strip() or _PURE_LIT.match(args_nostr) or _is_method_def(ctx, line, callee, args_nostr):
            continue
        yield line, "eval() called on a non-literal value: data executes as code"

    for line, _callee, args_nostr in ctx.calls(r"\bnew\s+Function", "nostr"):
        parts = _split_args(args_nostr)
        if not parts or all(_PURE_LIT.match(p) for p in parts if p.strip()):
            continue
        yield line, "new Function() built from non-literal code: data executes as code"

    for line, callee, args_nostr in ctx.calls(
            r"(?:\b(?:window|globalThis)\.|(?<![\w.$]))(?:setTimeout|setInterval)", "nostr"):
        parts = _split_args(args_nostr)
        if parts and _STR_START.match(parts[0]):
            yield line, "%s() given a string instead of a function: evaluates code like eval()" % callee

    for line, callee, args_nostr in ctx.calls(r"(?<![\w.$])(?:require|import)", "nostr"):
        if _uses_request(ctx, args_nostr, line) and not _near_has(ctx, line, _ALLOWLIST_NEAR, 4):
            yield line, "Dynamic %s() of request data: arbitrary module loading" % callee


_READS_FILE = re.compile(r"\breadFile(?:Sync)?\s*\(")


def vm_as_sandbox(ctx):
    """S1: node:vm used to run code that is not a literal and not a file of the project."""
    for line, callee, args_nostr in ctx.calls(
            r"\bvm\.runIn(?:New|This)?Context|\bnew\s+(?:vm\.)?Script|(?<![\w.$])runIn(?:New|This)Context", "nostr"):
        parts = _split_args(args_nostr)
        if parts and not _PURE_LIT.match(parts[0]) and not _READS_FILE.search(parts[0]):
            yield line, None


# --- S1: MongoDB -----------------------------------------------------------
_MONGO_OPS = (
    r"(?:find|findOne|findOneAndUpdate|findOneAndDelete|findOneAndReplace|updateOne|updateMany|deleteOne|deleteMany"
    r"|countDocuments|exists)"
)
_MONGO_WHERE = re.compile(r"\$where['\"]?\s*:\s*(?:`[^`]{0,400}\$\{|(?:'[^'\n]{0,300}'|\"[^\"\n]{0,300}\")\s*\+|[A-Za-z_$][\w$.]*\s*\+|" + _REQ_ANY + r")")
_RAW_FILTER = re.compile(r"\A\s*(?:\{\s*\.\.\.\s*|JSON\.parse\s*\(\s*)?" + _REQ_OBJ + r"(?!\s*[!?]?[.\[])|\A\s*JSON\.parse\s*\(\s*" + _REQ_FIELD)
_NOT_A_COLLECTION = re.compile(
    r"(?:service|controller|usecase|handler|api|client|repo|repository|manager|store|prisma|\))\s*\.\s*\w+$", re.I)


def nosql_injection(ctx):
    """S1: a MongoDB filter taken whole from the request, or a $where built from data."""
    for line, callee, args_nostr in ctx.calls(r"(?:\)|\b[\w$]+)\s*\." + _MONGO_OPS, "nostr"):
        if _RAW_FILTER.match(args_nostr) and not (
                _NOT_A_COLLECTION.search(callee) and not callee.startswith(")")):
            yield line, None
    for m in _MONGO_WHERE.finditer(ctx.code):
        yield ctx.line_of(m.start()), None


_FILTER_FIELD = re.compile(r"[{,]\s*(?:['\"]?[\w$.]+['\"]?\s*:\s*)?(" + _REQ_OBJ + r"[!?]?\.[\w$]+|[A-Za-z_$][\w$]*)\s*(?=[,}])")
_SQL_ORM = re.compile(r"\b(?:sequelize|typeorm|prisma|knex|drizzle|mikro-orm|objection|TypeOrm|InjectRepository)\b|@Entity\b", re.I)


def nosql_operator_value(ctx):
    """S1: a request value in a MongoDB filter without a cast: an object such as {"$ne": null} is an operator."""
    if _SQL_ORM.search(ctx.code):
        return
    for line, callee, args_nostr in ctx.calls(
            r"(?:\.collection\s*(?:<[^()\n]{0,60}>)?\s*\([^()\n]{0,60}\)|\b[A-Z][\w$]*|\b\w*(?:Collection|Model)|\b(?:users|accounts|collection))"
            r"\s*\.\s*(?:findOne|updateOne|deleteOne|findOneAndUpdate|findOneAndDelete|deleteMany|updateMany)", "nostr"):
        parts = _split_args(args_nostr)
        if not parts or not parts[0].strip().startswith("{") or re.match(r"\s*\{\s*where\b", parts[0]):
            continue
        for m in _FILTER_FIELD.finditer(parts[0]):
            value = m.group(1)
            if "." in value or _live(ctx, _facts(ctx)["tainted"], value, line):
                # path parameters are always strings; only body and query can carry an object
                if ".params" in value or ("." not in value and _param_name(ctx, value)):
                    continue
                yield line, None
                break


def _param_name(ctx, name):
    """True when the variable was read from the URL path (always a string)."""
    return bool(re.search(
        r"(?:\{[^{};]*\b%s\b[^{};]*\}|\b%s)\s*(?::[^=;\n]{1,60})?=\s*(?:String\s*\()?\(?\s*(?:(?:req|request|ctx)\.params\b|\w*\.?searchParams\.get|c\.req\.|event\.)"
        % (re.escape(name), re.escape(name)), ctx.code))


# --- S3 --------------------------------------------------------------------
_HTML_SAFE = re.compile(
    r"\b(?:\w*[eE]sc(?:aped?)?(?:H(?:tml|TML)|Attr|Xml)?|h|he\.encode|\w*[sS]anitiz\w*|DOMPurify\.\w+|\w*[pP]urify\w*|filterXSS|xss|encodeURIComponent"
    r"|Number|parseInt|parseFloat|Math\.\w+|String\.fromCharCode|createHTML|formatDate\w*|format(?:Number|Currency|Money|Price|Time|Bytes|Duration|Percent)\w*"
    r"|\$?t|_t|i18n\.t|intl\.\w+)\s*\("
    r"|\\u003c|\\\\u003c"
    r"|\.(?:length|toFixed\s*\([^()]*\)|toLocale\w*String\s*\([^()]*\)|innerHTML|outerHTML|index|size)\s*$"
)
_HTML_CONSTANT = re.compile(
    r"^\s*(?:[\w$]+\.)*[A-Z][A-Z0-9_]*(?:\.[\w$]+|\[[^\]\n]{1,60}\])?\s*$"
    r"|^\s*-?\d[\d.]*\s*$"
    r"|^\s*(?:[\w$]+\.)*\w*[iI]cons?(?:\.\w+|\[[^\]\n]{1,40}\])?\s*$"
    r"|^[^?\n]{1,160}\?\s*(?:'[^'\n]*'|\"[^\"\n]*\"|`[^`$]*`|\d+)\s*:\s*(?:'[^'\n]*'|\"[^\"\n]*\"|`[^`$]*`|\d+)\s*$"
    r"|^\s*(?:\w+\.)*\w*[sS]vg\s*\([^()\n]*\)\s*$"
    r"|^[^?\n]{1,160}\?\s*\w*[iI]cons\.\w+\s*:\s*\w*[iI]cons\.\w+\s*$"
)
_HTML_NEUTRAL = re.compile(
    r"^\s*(?:[\w$]+\.)*(?:\w*(?:[iI]cons?|[cC]olou?r|[cC]ount|[tT]otal|[iI]ndex|[wW]idth|[hH]eight|[pP]ercent|pct|[sS]ize|[lL]ength|Html|HTML|Markup|Svg|SVG|svg|cls|[cC]lass(?:Name)?|style)|idx|i|j|n|x|y|w|cx|cy|top|left|page)(?:\.\w+|\[[^\]\n]{1,40}\])?\s*$"
    r"|^[^?\n]{1,160}\?\s*(?:'[^'\n]*'|\"[^\"\n]*\"|`[^`$]*`|\w*Html|\d+)\s*:\s*(?:'[^'\n]*'|\"[^\"\n]*\"|`[^`$]*`|\w*Html|\d+)\s*$"
    r"|^[^?&\n]{1,160}&&\s*(?:'[^'\n]*'|\"[^\"\n]*\")\s*$"
)
_HTML_SINK = re.compile(r"\.\s*(?:innerHTML|outerHTML)\s*\+?=(?!=)\s*|\bdangerouslySetInnerHTML\s*[=:]\s*\{\s*(?:\{\s*)?__html\s*:\s*")
_HTML_URL = re.compile(r"\blocation\b|\bsearchParams\b|\.hash\b|\bURLSearchParams\b")
_HTML_CALLS = (
    r"\.insertAdjacentHTML|\bdocument\.writeln?|\.bypassSecurityTrust(?:Html|Script|Url|ResourceUrl)"
    r"|(?:\$\([^()\n]{1,80}\)|\$\w+)\.html"
)
_STYLE_TAG = re.compile(r"<style\b[^<>]*$|\bstyle\w*\s*$")
_WORD = re.compile(r"[A-Za-z_$]")
_CLEAN_NAME = re.compile(r"\b(?:sanitized|escaped|purified|safeHtml|safeHTML)|\w(?:Sanitized|Escaped|Purified)")
_CONST_NAME = re.compile(r"^\s*[A-Za-z_$][\w$]*\s*$")
_STATIC_PARTS = re.compile(r"'(?:[^'\\\n]|\\.)*'|\"(?:[^\"\\\n]|\\.)*\"")


def _risky_html(ctx, code):
    """True when the HTML expression carries a value that is neither escaped nor a constant."""
    code = code.strip().rstrip(",")
    if not code or not _WORD.search(code):
        return False
    literals = _literal_names(ctx)
    first = code.lstrip("(")[:1]
    if first in "`'\"" or "`" in code or re.search(r"['\"]\s*\+", code):
        values = []
        rest = code
        for _ in range(6):                      # innermost interpolations first
            found = _TPL_HOLES.findall(rest)
            if not found:
                break
            values.extend(found)
            rest = _TPL_HOLES.sub(" ", rest)
        if "+" in rest:
            bare = _STATIC_PARTS.sub("''", re.sub(r"`[^`]*`", "''", rest))
            values.extend(p for p in bare.split("+") if p.strip() and "''" not in p.strip()[:2])
        if not values:
            return False
    else:
        values = [code]
    for v in values:
        if not _WORD.search(v) or not v.strip():
            continue
        if _HTML_SAFE.search(v) or (len(values) > 1 or first in "`'\"") and _HTML_NEUTRAL.match(v):
            continue
        if _CLEAN_NAME.search(v) or _CONST_NAME.match(v) and v.strip() in literals:
            continue
        if re.match(r"\s*[\w$]{1,40}\s*$", v) and re.search(
                r"\b(?:const|let|var)\s+" + re.escape(v.strip()) + r"\s*=\s*[\w$.]{1,80}\.innerHTML\s*(?:;|$)",
                ctx.nostr, re.M):
            continue                            # markup read from the page and put back
        if _HTML_CONSTANT.match(v) or not re.sub(r"[^\w$]", "", _STATIC_PARTS.sub("", v)):
            continue
        if v is not code and re.search(r"\.(?:map|join)\s*\(|=>", v):   # its parts were judged above
            continue
        return True
    return False


def dom_xss_sink(ctx):
    """S3: DOM / framework raw-HTML sinks given a value that is not escaped."""
    seen = set()
    n = 0
    for m in _HTML_SINK.finditer(ctx.nostr):
        n += 1
        if n > 200:
            break
        i = m.end()
        end = _expr_end(ctx.nostr, i)
        line = ctx.line_of(m.start() + 1 if ctx.nostr[m.start()] == "\n" else m.start())
        if line in seen or _STYLE_TAG.search(ctx.nostr, max(0, m.start() - 120), m.start()):
            continue                            # <style dangerouslySetInnerHTML>: generated CSS
        if not _risky_html(ctx, ctx.code[i:end]):
            continue
        seen.add(line)
        value = ctx.nostr[i:end]
        if m.group().lstrip().startswith("dangerously"):
            if value.lstrip().startswith("JSON.stringify"):
                yield line, "JSON.stringify in dangerouslySetInnerHTML does not escape <: </script> in the data ends the script"
            else:
                yield line, "dangerouslySetInnerHTML given a value that is not sanitized"
        elif _HTML_URL.search(value) or _uses_request(ctx, value, line):
            yield line, "innerHTML/outerHTML built from the page URL: DOM XSS through a link"
        else:
            yield line, "innerHTML/outerHTML built from a value that is not escaped or sanitized"

    for line, callee, args_code in ctx.calls(_HTML_CALLS, "code"):
        if line in seen:
            continue
        cut = _first_arg_end(args_code)
        arg = args_code[cut + 1:] if callee.endswith("insertAdjacentHTML") else args_code[:cut]
        if callee.endswith(".html") and re.match(r"\s*(?:this\.)?\$[\w$]*\s*(?:\(|$)", arg):
            continue                            # a jQuery element, not a string
        if _risky_html(ctx, arg):
            seen.add(line)
            yield line, "%s() given a value that is not escaped or sanitized" % re.split(r"[^\w]", callee)[-1]


_XSS_SAFE = re.compile(
    r"\b(?:\w*[eE]scape\w*|encodeURIComponent|DOMPurify|\w*[sS]anitiz\w*|JSON\.stringify|Number|parseInt|xss)\b")
_XSS_SAFE_CT = re.compile(r"text/plain|application/(?:json|javascript|xml)|\.type\s*\(\s*['\"](?:txt|text|json|text/plain)['\"]")
_HTML_HEAD = re.compile(r"text/html|\.type\s*\(\s*['\"]html['\"]")
_TAG_IN_TEXT = re.compile(r"<[a-zA-Z!/]")


def reflected_xss_send(ctx):
    """S3: a response body string that contains request data."""
    calls = r"\b(?:res|response|reply)" + _RES_CHAIN + r"(?:send|end|write)|\bc\.html|\bnew\s+Response"
    for line, callee, args_code in ctx.calls(calls, "code"):
        if "`" not in args_code and "+" not in args_code:
            continue
        text, exprs = _sql_text(args_code[:_first_arg_end(args_code)])
        if not exprs:
            continue
        # Fastify and fetch Responses send strings as text/plain unless told otherwise.
        plain = callee.startswith(("reply", "new"))
        if plain and not (_HTML_HEAD.search(args_code) or _near_has(ctx, line, _HTML_HEAD, 3)):
            continue
        if not callee.startswith("c.") and not plain and (_XSS_SAFE_CT.search(callee) or _near_has(ctx, line, _XSS_SAFE_CT, 3)):
            continue
        html = bool(_TAG_IN_TEXT.search(text))
        for e in exprs:
            if _XSS_SAFE.search(e):
                continue
            if _REQ_FIELD_RX.search(e) or (html and _uses_request(ctx, e, line)):
                yield line, None
                break


# --- S5 --------------------------------------------------------------------
_FS_CALLEE = (
    r"\b(?:res|response|reply)" + _RES_CHAIN + r"(?:sendFile|download)"
    r"|(?:\bfs(?:\.promises)?|\bfsPromises|\bfsp)\.(?:readFile|readFileSync|createReadStream"
    r"|writeFile|writeFileSync|createWriteStream|unlink|unlinkSync|rm|rmSync|open|stat|readdir|mkdir|rename|copyFile)"
    r"|(?<![\w.$])(?:readFile|readFileSync|createReadStream|writeFile|createWriteStream|unlink)"
    r"|\.(?:mv)"
)
_PATH_JOIN_CALLEE = r"(?:\bpath(?:\.posix)?\.|(?<![\w.$]))(?:join|resolve)"
_PATH_SAFE_ARG = re.compile(
    r"\bbasename\s*\(|\brealpath(?:Sync)?\s*\(|\brandomUUID\s*\(|\b(?:Number|parseInt)\s*\(|[sS]anitiz\w*\s*\(|\bextname\s*\(|[sS]afe")
_PATH_CHECK = re.compile(
    r"\.startsWith\s*\(|\bpath\.relative\s*\(|\brealpath(?:Sync)?\s*\(|\.test\s*\(|\bisUUID|" + _ALLOWLIST, re.I)
_ORIG_NAME = re.compile(r"\.originalname\b|\breq(?:uest)?\.files?\.[\w$.]{1,60}\.name\b")
_ROOT_OPT = re.compile(r"\broot\b")


def path_traversal(ctx):
    """S5: request data or an upload's client filename used in a filesystem path without containment."""
    seen = set()
    for line, callee, args_nostr in ctx.calls(_FS_CALLEE, "nostr"):
        parts = _split_args(args_nostr)
        if not parts or line in seen:
            continue
        first = parts[0]
        if _PATH_SAFE_ARG.search(first):
            continue
        if _ORIG_NAME.search(first):
            seen.add(line)
            yield line, "Client filename used in a file path: path traversal and overwrite"
            continue
        if callee.endswith(".mv"):
            continue
        if callee.endswith(("sendFile", "download")) and len(parts) > 1 and _ROOT_OPT.search(parts[1]):
            continue                            # express contains the path itself when root is set
        if _uses_request(ctx, first, line) and not _near_has(ctx, line, _PATH_CHECK, 6):
            seen.add(line)
            yield line, None

    for line, _callee, args_nostr in ctx.calls(_PATH_JOIN_CALLEE, "nostr"):
        if line in seen or _PATH_SAFE_ARG.search(args_nostr) or "," not in args_nostr:
            continue
        if _ORIG_NAME.search(args_nostr):
            seen.add(line)
            yield line, "Client filename joined into a path: path traversal and overwrite"
        elif _uses_request(ctx, args_nostr, line) and not _near_has(ctx, line, _PATH_CHECK, 6):
            seen.add(line)
            yield line, None


# --- S6 / S15: request data as a URL ----------------------------------------
_HTTP_CALLEE = (
    r"(?:\b(?:globalThis|window)\.|(?<![\w.$]))fetch|\baxios(?:\.(?:get|post|put|patch|delete|head|request))?"
    r"|\bgot(?:\.(?:get|post|put|patch|delete|stream))?|\bky(?:\.(?:get|post))?|\bneedle(?:\.get)?|\bsuperagent\.(?:get|post)"
    r"|\bundici\.(?:request|fetch)|\bhttps?\.(?:get|request)|\b(?:this\.)?http(?:Service)?\.(?:get|post)|\bpage\.goto"
)
_URL_KEY = re.compile(r"\b(?:url|uri|baseURL)\s*:\s*")
_URL_KEY_SHORT = re.compile(r"[{,]\s*(url|uri)\s*(?=[,}])")
_URL_GUARD = re.compile(_ALLOWLIST + r"|isPublic|BlockList|ipaddr|(?:is|assert|ensure|check|validate)\w*(?:url|host)|ssrf|hostname", re.I)


def ssrf_request_url(ctx):
    """S6: an outbound request whose URL begins with request data."""
    for line, _callee, args_nostr in ctx.calls(_HTTP_CALLEE, "nostr"):
        parts = _split_args(args_nostr)
        if not parts:
            continue
        first = parts[0]
        if first.lstrip().startswith("{"):
            m = _URL_KEY.search(first)
            if m:
                first = first[m.end():]
            else:
                m = _URL_KEY_SHORT.search(first)
                if m is None:
                    continue
                first = m.group(1)
        if _from_request(ctx, first, line) and not _near_has(ctx, line, _URL_GUARD, 10):
            yield line, None


_REDIRECT_CALLEE = (
    r"\b(?:res|response|reply)" + _RES_CHAIN + r"redirect|\b(?:c|ctx|NextResponse|Response)\.redirect|(?<![\w.$])redirect"
    r"|\blocation\.(?:assign|replace)|\b(?:router|navigate|history)\.(?:push|replace)"
)
_LOCATION_SET = re.compile(r"\b(?:window|document|self|top)?\.?\blocation(?:\.href)?\s*=(?!=)\s*")
_REDIRECT_GUARD = re.compile(_ALLOWLIST + r"|safe|startsWith\s*\(|isRelative|isLocal|\.origin\b", re.I)


def open_redirect(ctx):
    """S15: a redirect or navigation whose target begins with request data."""
    seen = set()
    for line, _callee, args_nostr in ctx.calls(_REDIRECT_CALLEE, "nostr"):
        if any(_from_request(ctx, p, line) for p in _split_args(args_nostr)[:2]) \
                and not _near_has(ctx, line, _REDIRECT_GUARD, 6):
            seen.add(line)
            yield line, None
    for m in _LOCATION_SET.finditer(ctx.nostr):
        line = ctx.line_of(m.end())
        expr = ctx.nostr[m.end():m.end() + 200]
        if line not in seen and _from_request(ctx, expr, line) and not _near_has(ctx, line, _REDIRECT_GUARD, 6):
            yield line, None


# --- S7 --------------------------------------------------------------------
_OPTIONS_VARIABLE = re.compile(r"^\s*(?!(?:cb|callback|done|next)\b)[A-Za-z_$][\w$.]*\s*(?:\(\s*\))?\s*$")


def jwt_misuse(ctx):
    """S7: verify without pinned algorithms, unverified decode, or sign without expiry."""
    bare = ctx.has(r"\{[^{}\n]{0,120}\b(?:verify|sign)\b[^{}\n]{0,120}\}\s*(?:from\s*|=\s*require\s*\(\s*)['\"]jsonwebtoken")
    owner = r"\b(?:jwt|JWT|jsonwebtoken|jsonWebToken)\."
    seen = set()

    def options(args):
        parts = _split_args(args)
        return parts[2] if len(parts) > 2 else ""

    for line, callee, args in ctx.calls(owner + r"verify|(?<![\w.$])" + (r"(?:jwtVerify|verify)" if bare else r"jwtVerify"), "nostr"):
        opts = options(args)
        if line in seen or re.search(r"\balgorithms\b|\.\.\.", args) or (opts and _OPTIONS_VARIABLE.match(opts)):
            continue
        if _is_method_def(ctx, line, callee, args):
            continue
        seen.add(line)
        yield line, "%s() without a pinned algorithms list: the token helps choose how it is checked" % callee

    if not ctx.has(r"\b(?:verify|jwtVerify|compactVerify)\s*\("):
        for line, callee, _args in ctx.calls(owner + r"decode|(?<![\w.$])decodeJwt", "nostr"):
            if line not in seen:
                seen.add(line)
                yield line, "%s() does not verify the signature: never trust its claims for auth" % callee

    if ctx.has(r"\bexp\s*[:,]|\bexpiresIn\s*="):
        return
    for line, _callee, args in ctx.calls(owner + r"sign" + (r"|(?<![\w.$])sign" if bare else ""), "nostr"):
        opts = options(args)
        if line in seen or re.search(r"\bexpiresIn\b|\bexp\b|\.\.\.", args) or (opts and _OPTIONS_VARIABLE.match(opts)):
            continue
        seen.add(line)
        yield line, "jwt.sign() without expiresIn or an exp claim: the token never expires"


_COOKIE_NAME = re.compile(
    r"\A\s*['\"`](?:__Host-|__Secure-)?[\w.-]{0,30}(?:session|sess|sid|jwt|token|auth)[\w.-]{0,30}['\"`]", re.I)
_COOKIE_PUBLIC = re.compile(r"csrf|xsrf|authenticated|has_?session|token_?type|push", re.I)


def session_cookie_flags(ctx):
    """S7: a session or token cookie that scripts can read or that travels over http."""
    callee = (
        r"\b(?:res|response|reply)" + _RES_CHAIN + r"(?:cookie|setCookie)|(?<![\w.$])setCookie"
        r"|\bcookies\s*\(\s*\)\s*\)?\s*\.\s*set|\b(?:cookieStore|cookies|ctx\.cookies|[\w$]*[rR]es(?:ponse)?\.cookies)\.set"
    )
    for line, name, args in ctx.calls(callee, "code"):
        cut = _first_arg_end(args)
        key, rest = args[:cut], args[cut + 1:]
        if name == "setCookie" and _IDENT.match(key):        # hono: setCookie(c, 'sid', value, options)
            cut = _first_arg_end(rest)
            key, rest = rest[:cut], rest[cut + 1:]
        if not _COOKIE_NAME.match(key) or _COOKIE_PUBLIC.search(key):
            continue
        opts = rest[_first_arg_end(rest) + 1:].strip()
        if opts and not opts.startswith("{") or "..." in opts:
            continue                            # options live in a variable
        if not re.search(r"\bhttpOnly\b", opts, re.I):
            yield line, "Session or token cookie set without httpOnly: any injected script can read it"
        elif re.search(r"\bhttpOnly\s*:\s*false\b|\bsecure\s*:\s*false\b", opts, re.I):
            yield line, "Session or token cookie with httpOnly or secure switched off"
    for i, ln in enumerate(ctx.code_lines):
        m = _DOCUMENT_COOKIE.search(ln)
        if m and not _COOKIE_PUBLIC.search(ln):
            yield i + 1, "Token written to document.cookie: scripts can read it, httpOnly is impossible here"


_DOCUMENT_COOKIE = re.compile(
    r"\bdocument\.cookie\s*=\s*['\"`][\w.-]{0,30}(?:session|sid|jwt|token)[\w.-]{0,20}=(?!\s*;)(?!['\"`]\s*;?\s*$)", re.I)


# --- S8 --------------------------------------------------------------------
_WRITE_CALLEE = (
    r"(?:[\w$]+|\))\s*\.\s*(?:create|update|updateOne|updateMany|findByIdAndUpdate|findOneAndUpdate|findOneAndReplace|replaceOne|upsert|insert"
    r"|insertOne|insertMany|bulkCreate|save|merge|patch|set|values|assign)"
    r"|\bObject\.assign|\b(?:_|lodash)\.(?:merge|mergeWith|defaultsDeep|assign|extend)"
    r"|(?<![\w.$])(?:deepmerge|deepMerge|merge|defaultsDeep)|\bnew\s+[A-Z][\w$]*"
)
_BODY_ARG = re.compile(r"(?:\A\s*|,\s*|\{\s*|\bdata\s*:\s*|\bcreate\s*:\s*|\bupdate\s*:\s*|\$set['\"]?\s*:\s*)(?:\.\.\.\s*)?(?:\(\s*)?(\b(?:req|request)\.body\b(?!\s*[!?]?[.\[(])|[A-Za-z_$][\w$]*(?=\s*(?:as\s+\w+\s*)?(?:[,})]|\Z)))")
_NOT_A_WRITE = re.compile(
    r"\b\w*(?:hash|hmac|sign|verify|cipher|digest|cache|redis|map|axios|http|api|client|headers|params|form|store|state|logger|log|kv|storage)\w*\s*\.\s*\w+$"
    r"|(?:Hash|Hmac|Sign|Verify|Cipheriv)\s*\([^()]*\)\s*\.\s*\w+$"
    r"|\bnew\s+(?:\w*(?:Dto|DTO|Error|Exception|Event|Command|Query|Request|Response|Validator|Schema|Date|URL|URLSearchParams|FormData|Blob|Map|Set|Buffer|Uint8Array|Promise|RegExp|Function|Proxy|Webhook\w*|Command))$", re.I)


def mass_assignment(ctx):
    """S8: the whole request body reaches a write, a model or an object merge."""
    bodies = _facts(ctx)["bodies"]
    if not bodies and not _BODY_WORD.search(ctx.nostr):
        return
    names = {n for n, _ in bodies}
    for line, callee, args in ctx.calls(_WRITE_CALLEE, "nostr"):
        if _NOT_A_WRITE.search(callee) or (callee.startswith(")") and _HASHING.search(ctx.nostr_lines[line - 1])):
            continue
        if callee.endswith(".assign") and re.match(r"\s*\{\s*\}\s*,[^,]*$", args):
            continue                            # a plain copy
        verb = callee.rsplit(".", 1)[-1].strip()
        if verb in ("set", "values", "save", "patch") and "," in args and not args.lstrip().startswith("{"):
            continue                            # map.set(key, body), http.patch(url, body)
        for m in _BODY_ARG.finditer(args):
            v = m.group(1)
            if "." in v or (v in names and _live(ctx, bodies, v, line)):
                yield line, None
                break


_HASHING = re.compile(r"\bcreate(?:Hash|Hmac|Sign|Verify|Cipheriv|Decipheriv)\b")
_BODY_WORD = re.compile(r"\b(?:req|request)\.body\b")


# --- S9 / S10 --------------------------------------------------------------
_MATH_RANDOM = re.compile(r"\bMath\.random\s*\(\s*\)")
_JS_TARGET = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$.]*)\s*(?::\s*[\w\[\]<>| ]{1,40})?[+|?]{0,2}=(?![=>])")
_JS_OBJ_KEY = re.compile(r"(?<![\w$])([A-Za-z_$]\w*)['\"]?\s*:")
_JS_FUNC = re.compile(
    r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_$]\w*)"
    r"|^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$]\w*)\s*(?::[^=\n]{1,60})?=\s*(?:async\s*)?(?:\(|function\b|[A-Za-z_$]\w*\s*=>)"
    r"|^\s*(?:(?:public|private|protected|static|async)\s+){0,3}(?!(?:for|if|while|switch|catch|function|return)\b)([A-Za-z_$]\w*)\s*\([^()\n]{0,120}\)\s*(?::\s*[\w<>\[\] ]{1,40})?\{")
_SECRET_SNAKE = re.compile(
    r"(?:^|_)(?:otp|passcode|nonce|salt|secret|token|password|passwd|csrf|api_?key"
    r"|(?:verification|verify|confirm|confirmation|reset|auth|sms|invite|activation|login|security|recovery|backup|access|pin)_code"
    r"|session_(?:id|key)|(?:secret|signing|private|encryption|reset|activation|license)_key)"
    r"(?:_value|_str|_string|_bytes|_hex|_b64|_plain|_raw|_?\d+)?$",
    re.I,
)
_CODE_SNAKE = re.compile(r"^(?:(?:generate|gen|make|create|random|new|get)_)?(?:code|pin|pin_number)$", re.I)
_OTP_MATH = re.compile(r"\*\s*(?:90{3,7}|10{4,8}|9_000|90_000|900_000|1_000_000)\b|['\"]0123456789['\"]")
_MAKER = re.compile(r"^(?:generate|gen|make|create|random|new|build|get)_", re.I)
_PLAIN_TARGET = re.compile(r"^(?:result|res|out|output|str|string|code|value|val|text|ret|id|key|s|r|password|pass|token|chars?)$", re.I)


def _net_delim(line):
    return sum(line.count(c) for c in "([") - sum(line.count(c) for c in ")]")


def math_random_for_secret(ctx):
    """S10: Math.random() used in a statement building a token, password, OTP, nonce or secret."""
    lines = ctx.nostr_lines
    for i, line in enumerate(lines):
        m = _MATH_RANDOM.search(line)
        if m is None:
            continue
        stmt_col = line.rfind(";", 0, m.start()) + 1
        prefix_nostr = line[stmt_col:m.start()]
        prefix_code = ctx.code_lines[i][stmt_col:m.start()]
        names = _JS_TARGET.findall(prefix_nostr)
        keys = _JS_OBJ_KEY.findall(prefix_code)
        start = i
        returned = bool(re.search(r"\breturn\b", prefix_nostr))
        if not returned and not stmt_col:
            depth = 0
            for j in range(i - 1, max(-1, i - 9), -1):
                depth += _net_delim(lines[j])
                if depth > 0:
                    start = j
                    returned = bool(re.search(r"\breturn\b", lines[j]))
                    names += _JS_TARGET.findall(lines[j][lines[j].rfind(";") + 1:])
                    break
        plain = names and _PLAIN_TARGET.match(names[-1].split(".")[-1])
        if not keys and (returned or plain or not names):
            fn = _JS_FUNC.match(lines[i])
            j = start - 1
            while fn is None and j >= max(0, start - 60):
                if _indent_len(lines[j]) < _indent_len(lines[start]):
                    fn = _JS_FUNC.match(lines[j])
                j -= 1
            if fn:
                name = next(g for g in fn.groups() if g)
                if returned or _MAKER.match(_to_snake(name)):
                    names.append(name)
        for name in names + keys:
            last = _to_snake(name.split(".")[-1])
            if _SECRET_SNAKE.search(last) or (_CODE_SNAKE.search(last) and _OTP_MATH.search(ctx.code_lines[i])):
                yield i + 1, None
                break


_TLS_OFF_NOSTR = re.compile(r"(?:(?<![.\w])(?:rejectUnauthorized|strictSSL)\s*:|\.(?:rejectUnauthorized|strictSSL)\s*=)\s*false\b")
_TLS_WORD = re.compile(r"rejectUnauthorized|strictSSL|NODE_TLS_REJECT_UNAUTHORIZED|checkServerIdentity")
_TLS_OFF_QUOTED = re.compile(r"[{,(\s]['\"](?:rejectUnauthorized|strictSSL)['\"]\s*:\s*false\b")
_TLS_TERNARY = re.compile(r"\?\s*(?:rejectUnauthorized|strictSSL)\s*:\s*false\b")
_TLS_OFF_ENV = re.compile(r"\bNODE_TLS_REJECT_UNAUTHORIZED['\"]?\]?\s*(?:=(?!=)|:)\s*['\"]?0\b")
_TLS_NO_NAME = re.compile(r"\bcheckServerIdentity\s*:\s*\([^()\n]{0,60}\)\s*=>\s*(?:undefined|null|\{\s*\}|true)")


def tls_verify_off(ctx):
    """S10: TLS certificate verification disabled via an option or an environment variable."""
    if not _TLS_WORD.search(ctx.code):
        return
    for i, (ln_nostr, ln_code) in enumerate(zip(ctx.nostr_lines, ctx.code_lines)):
        if (_TLS_OFF_ENV.search(ln_code) or _TLS_NO_NAME.search(ln_nostr) or _TLS_OFF_QUOTED.search(ln_code)
                or (_TLS_OFF_NOSTR.search(ln_nostr) and not _TLS_TERNARY.search(ln_nostr))):
            yield i + 1, None


_WEAK_CIPHER = re.compile(
    r"\A\s*['\"`](?:[\w-]*-ecb|des(?:-[\w-]+)?|des3|rc4(?:-[\w-]+)?|rc2(?:-[\w-]+)?|bf(?:-[\w-]+)?)['\"`]\s*,", re.I)
_FIXED_IV = re.compile(
    r"^\s*(?:Buffer\.alloc\s*\(\s*\d+\s*(?:,\s*0\s*)?\)|new\s+Uint8Array\s*\(\s*\d+\s*\)|['\"`]|Buffer\.from\s*\(\s*['\"`])")


def weak_cipher(ctx):
    """S10: removed createCipher, ECB / DES / RC4, or a constant IV."""
    for line, _callee, args in ctx.calls(r"(?:\bcrypto\.|(?<![\w.$]))create(?:Cipher|Decipher)", "code"):
        if "," in args:
            yield line, "createCipher() derives key and IV from a password with MD5; Node 22 removed it"
    for line, callee, args in ctx.calls(r"(?:\bcrypto\.|(?<![\w.$]))create(?:Cipher|Decipher)iv", "code"):
        if _WEAK_CIPHER.match(args):
            yield line, "ECB mode or an obsolete cipher (DES, 3DES, RC2, RC4, Blowfish): the encryption does not hold"
        elif "Decipher" not in callee:
            nostr_parts = args.split(",")
            if len(nostr_parts) >= 3 and _FIXED_IV.match(",".join(nostr_parts[2:])) and "${" not in args:
                yield line, "Constant IV: equal plaintexts encrypt to equal ciphertexts, and GCM breaks completely"


_SIG_COMPARE = re.compile(
    r"(?:[sS]ignature|[hH]mac|(?<![a-z])[sS]ig(?![a-z])|SIGNATURE)\w{0,12}\s*[!=]==?\s*(?!undefined\b|null\b|true\b|false\b|['\"`]\s*['\"`]|\d|typeof\b|void\b)[\w$]"
    r"|[\w$\])]\s*[!=]==?\s*(?:[\w$]+\.){0,4}\w*(?:[sS]ignature|[hH]mac(?:\.digest)?|(?<![a-z])[sS]ig)\b(?!\s*(?:\.\s*length|\())")
_ENV_COMPARE = re.compile(
    r"[!=]==?\s*(?:`[^`$\n]{0,20}\$\{\s*)?process\.env(?:\.|\[\s*['\"])\w*(?:SECRET|TOKEN|PASSWORD|API_?KEY)\w*\b"
    r"|process\.env\.\w*(?:SECRET|TOKEN|PASSWORD|API_?KEY)\w*\s*[!=]==?\s*(?!undefined|null|['\"]|true|false)[\w$]")
_CRYPTO_FILE = re.compile(r"\bcreateHmac\b|\bHmac(?:SHA|Sha)\w+|[wW]ebhook|x-[\w-]*signature")


def secret_compare(ctx):
    """S10: a signature or a shared secret compared with === (time depends on the matching prefix)."""
    crypto = ctx.has(_CRYPTO_FILE.pattern)
    for i, ln in enumerate(ctx.nostr_lines):
        if "==" not in ln:
            continue
        if _ENV_COMPARE.search(ctx.code_lines[i] if "process.env[" in ctx.code_lines[i] else ln):
            yield i + 1, "Shared secret compared with ===: the time taken reveals how much matched"
        elif crypto:
            m = _SIG_COMPARE.search(ln)
            if m and ".length" not in m.group() and not re.search(r"\.(?:type|kind|name|id|status)\b", m.group()):
                yield i + 1, "Signature compared with ===: the time taken reveals how much matched"


# --- S11 -------------------------------------------------------------------
_STORE_KEY = re.compile(
    r"\A\s*(?:['\"`][^'\"`\n]{0,40}(?:token|jwt|secret|password|passwd|api_?key|auth_?key|credential)s?(?![a-z_]{0,3}(?:type|count|expir|ttl|usage|used|name|hint))[^'\"`\n]{0,20}['\"`]"
    r"|[\w$.]*(?:token|jwt|secret|password|api_?key)(?:_?(?:storage)?_?key|_?name)?\s*$)", re.I)
_STORE_VALUE = re.compile(r"\b(?:access|refresh|id|auth|bearer|session)_?token\b|\bjwt\b|\.token\b|\bpassword\b", re.I)
_STORE_PUBLIC = re.compile(r"csrf|xsrf|push|fcm|token_?(?:type|expir\w*|count|limit|usage)|max_?token|design_?token", re.I)
_STORE_ASSIGN = re.compile(
    r"\b(?:localStorage|sessionStorage)(?:\.(\w{1,40})|\[\s*(['\"][^'\"\n]{1,40}['\"])\s*\])\s*=(?!=)")


def storage_secret(ctx):
    """S11: a credential kept in Web Storage."""
    for line, _callee, args in ctx.calls(r"\b(?:localStorage|sessionStorage)\.setItem", "code"):
        cut = _first_arg_end(args)
        key, value = args[:cut], args[cut + 1:]
        if _STORE_PUBLIC.search(key):
            continue
        if _STORE_KEY.match(key) or _STORE_VALUE.search(value):
            yield line, None
    for line, m in ctx.grep(_STORE_ASSIGN):
        key = (m.group(1) or m.group(2)).strip("'\"")
        if re.search(r"token|jwt|secret|password|api_?key", key, re.I) and not _STORE_PUBLIC.search(key):
            yield line, None


# --- S13 -------------------------------------------------------------------
_REGEX_ESCAPED = re.compile(r"escape\w*\s*\(|\.replace\s*\(", re.I)
_MONGO_REGEX = re.compile(r"\$regex['\"]?\s*:\s*")


def dynamic_regexp(ctx):
    """S13: a pattern compiled from request data."""
    for line, _callee, args in ctx.calls(r"(?:\bnew\s+|(?<![\w.$]))RegExp", "nostr"):
        first = (_split_args(args) or [""])[0]
        if _uses_request(ctx, first, line) and not _REGEX_ESCAPED.search(first):
            yield line, None
    for m in _MONGO_REGEX.finditer(ctx.code):
        line = ctx.line_of(m.start())
        expr = ctx.nostr[m.end():_expr_end(ctx.nostr, m.end(), 300)]
        if _uses_request(ctx, expr, line) and not _REGEX_ESCAPED.search(expr):
            yield line, "$regex takes request data: a hostile pattern scans the whole collection slowly"


# --- S15 -------------------------------------------------------------------
_ORIGIN_ANY = re.compile(
    r"\borigin['\"]?\s*:\s*(?:(\[?\s*['\"]\*['\"])|true\b|(?:function\s*)?\(?[^()=\n]{0,60}\)?\s*(?:=>|\{)\s*\{?\s*(?:return\s+)?(?:\w+\s*\(\s*null\s*,\s*(?:true|origin)\s*\)|origin\s*[,;}\n]))")
_CREDENTIALS_ON = re.compile(r"\b(?:credentials|Access-Control-Allow-Credentials)['\"]?\s*[:,]\s*['\"]?true\b", re.I)
_ACAO = re.compile(r"['\"]Access-Control-Allow-Origin['\"]\s*\]?\s*[,:=]\s*", re.I)
_REQ_ORIGIN = re.compile(
    r"(?:\w+\.)?(?:req|request)\.(?:headers\??\.origin\b|headers\[\s*['\"]origin['\"]\s*\]|(?:headers\.)?(?:get|header)\s*\(\s*['\"]origin['\"]\s*\))", re.I)


def cors_wildcard_or_reflect(ctx):
    """S15: every origin allowed together with credentials, or the Origin header echoed back."""
    if ctx.has(r"[cC]ors\b|enableCors"):
        for i, line in enumerate(ctx.code_lines):
            m = _ORIGIN_ANY.search(line)
            if m is None or not _near_has(ctx, i + 1, _CREDENTIALS_ON, 6):
                continue
            if m.group(1):
                yield i + 1, "CORS origin '*' with credentials: browsers refuse it, and the usual next step reflects any origin"
            else:
                yield i + 1, "CORS allows every origin together with credentials: any site can call the API as the user"
    if not ctx.has(r"(?i:Access-Control-Allow-Origin)"):
        return
    names = [m.group(1) for m in _ORIGIN_VAR.finditer(ctx.code)]
    for i, line in enumerate(ctx.code_lines):
        m = _ACAO.search(line)
        if m is None:
            continue
        rest = line[m.end():]
        ident = re.match(r"([A-Za-z_$][\w$]*)", rest)
        if (_REQ_ORIGIN.match(rest) or (ident and ident.group(1) in names)) \
                and not _near_has(ctx, i + 1, _ALLOWLIST_CORS, 8):
            yield i + 1, "Access-Control-Allow-Origin echoes the request's Origin with no allowlist check"


_ORIGIN_VAR = re.compile(
    r"\b(?:const|let|var)\s+(?:([A-Za-z_$][\w$]*)|\{\s*origin\s*\})\s*=\s*" + _REQ_ORIGIN.pattern, re.I)
_ALLOWLIST_CORS = re.compile(r"allowed|allowlist|whitelist|permitted|trusted|\.includes\s*\(|\.has\s*\(|\.indexOf\s*\(|\.test\s*\(|origins\b|origin\s*===", re.I)

_NON_WINDOW_RECEIVER = re.compile(r"\b\w*(?:worker|port\d?|parentPort|channel|ws|socket|client|sw|controller|active|navigator)\s*!?\??\.\s*postMessage$", re.I)
_EVENT_CHECK = re.compile(r"\borigin\b|\.source\b|\bisTrusted")
_FUNCTION_VALUE = re.compile(r"^(?:async\s+)?(?:\([^)]*\)\s*(?::[^=\n]{1,40})?=>|[A-Za-z_$]\w*\s*=>|function\b)")


def postmessage_origin_check(ctx):
    """S15: postMessage() with '*' targetOrigin, or a window 'message' listener that never checks event.origin."""
    seen = set()
    for line, callee, args_code in ctx.calls(r"(?:[\w$)\]!?]+\s*\.\s*){1,5}postMessage|(?<![\w.$])postMessage", "code"):
        if _NON_WINDOW_RECEIVER.search(callee):
            continue
        cut = _first_arg_end(args_code)
        if re.match(r"\s*(?:['\"]\*['\"]|\{\s*targetOrigin\s*:\s*['\"]\*['\"])", args_code[cut + 1:]):
            seen.add(line)
            yield line, "postMessage() uses '*' as targetOrigin: any window or iframe can read the message"

    if not ctx.has(r"\b(?:window|document)\."):
        return                                  # a worker: its messages carry no origin
    for line, _callee, args_code in ctx.calls(r"(?:\b(?:window|globalThis)\.|(?<![\w.$]))addEventListener", "code"):
        cut = _first_arg_end(args_code)
        if line in seen or not re.match(r"\s*['\"]message['\"]\s*$", args_code[:cut]):
            continue
        rest = args_code[cut + 1:].strip()
        if _FUNCTION_VALUE.match(rest):
            body = rest
        else:
            m = re.match(r"(?:this\.)?([A-Za-z_$][\w$]*)", rest)
            body = _function_body(ctx, m.group(1)) if m else None
        if body is not None and not _EVENT_CHECK.search(body) and re.search(r"\.data\b|\bdata\b", body):
            seen.add(line)
            yield line, "window 'message' listener never checks event.origin: any origin can send messages"


def _function_body(ctx, name):
    """Source of the function `name` defined in this file, or None."""
    m = re.search(
        r"\bfunction\s+%s\s*\(|(?<![\w$.])%s\s*(?::[^=\n]{1,60})?=\s*(?:async\s+)?(?:\(|function\b|\w+\s*=>|useCallback\s*\()|^\s*(?:private\s+|async\s+)?%s\s*\([^)\n]*\)\s*(?::[^{\n]{1,40})?\{"
        % ((re.escape(name),) * 3), ctx.nostr, re.M)
    if m is None:
        return None
    block = ctx.block_after(ctx.line_of(m.end() - 1))
    return "\n".join(ctx.code_lines[block[0] - 1:block[1]]) if block else None


# --- P6 / P9 ---------------------------------------------------------------
_LOOP = re.compile(r"^\s*(?:for\s+(?:await\s+)?|for\s*|while\s*)\((.{1,240})$")
_NOT_NPLUS1_LOOP = re.compile(
    r"\b(?:batch\w*|\w*[cC]hunk\w*|page\w*|cursor\w*|hasMore|nextPage|nextToken|attempt\w*|retry|retries|tries"
    r"|migration\w*|statement\w*|stmt\w*|schema\w*|table\w*|shard\w*|tenant\w*)\b"
    r"|^\s*;\s*;|^\s*true\s*\)|\bi\s*<\s*\d\s*;",
    re.I,
)
_DB_OPS = (
    r"(?:findUnique(?:OrThrow)?|findFirst(?:OrThrow)?|findMany|findOne(?:By|OrFail|AndUpdate)?|findBy(?:Id|Pk|IdAndUpdate)?|findAll|getMany|getOne|getRawMany"
    r"|query|execute|save|update|updateOne|updateMany|create|insert|insertOne|insertMany|upsert|deleteOne|deleteMany|destroy|\$queryRaw(?:Unsafe)?|\$executeRaw(?:Unsafe)?)"
)
_NOT_IO = (
    r"(?<!searchParams)(?<!headers)(?<!params)(?<!cookies)(?<!config)(?<!env)(?<!\bmap)(?<!Map)(?<!cookies\(\))(?<!headers\(\))"
)
_AWAIT_CHAIN = r"\bawait\s+(?:\(\s*await\s+)?[\w$.!?\s]{1,80}(?:\([^()]{0,100}\)[\w$.!?\s]{0,60}){0,3}"
_AWAIT_DB = re.compile(_AWAIT_CHAIN + r"\.\s*" + _DB_OPS + r"\s*(?:<[^()\n]{0,80}>)?\s*[(`]")
_AWAIT_HTTP = re.compile(
    r"\bawait\s+(?:\(\s*await\s+)?(?:(?<![\w.$])fetch\s*\(|\baxios(?:\.(?:get|post|put|patch|delete|request))?\s*(?:<[^()\n]{0,80}>)?\s*\(|(?:[\w$]+\s*[!?]?\.\s*){0,3}[\w$]+" + _NOT_IO + r"\.\s*(?:get|post|put|patch)\s*\()")
_DRIZZLE = re.compile(r"\bawait\s+(?:\w+\.){0,3}(?:db|tx|trx)\s*\.\s*(?:select|insert|update|delete|query)\b|\bawait\s+(?:sql|tx|db)`")
_CHAINED = re.compile(r"^\s*[.?]")
_CONCURRENCY_CAP = r"\bp-?[lL]imit\b|\blimit(?:er)?\s*\(|\bBottleneck\b|\bp-map\b|\bpMap\b|[sS]emaphore|\bconcurrency\b|\basync-pool\b"


def _awaited_call(lines, i, db_only=False):
    """True when the statement on line i (0-based) awaits a database or HTTP call."""
    at = lines[i].find("await")
    if at < 0:
        return False
    text = lines[i][at:]
    for j in range(i + 1, min(len(lines), i + 5)):
        if not _CHAINED.match(lines[j]):
            break
        text += "\n" + lines[j]
    text = text[:600]
    return bool(_AWAIT_DB.search(text) or _DRIZZLE.search(text) or (not db_only and _AWAIT_HTTP.search(text)))


_MAP_ASYNC = re.compile(r"\.(?:map|flatMap)\s*\(\s*async\b")


# Scripts that one person runs by hand, and migration runners: order matters there, speed does not.
_ONE_OFF = re.compile(r"(?:^|/)(?:scripts?|migrations?|seeds?|seeders|tools)/|(?:^|/)(?:migrate|seed|smoke|probe)[^/]*$", re.I)


def await_in_loop(ctx):
    """P6: await on a database or HTTP call inside a loop, or a query in a .map(async) callback."""
    if _ONE_OFF.search(ctx.rel):
        return
    lines = ctx.nostr_lines
    seen = set()
    for i, line in enumerate(lines):
        m = _LOOP.match(line)
        if m is not None:
            if _NOT_NPLUS1_LOOP.search(m.group(1)):
                continue
            block = ctx.block_after(i + 1)
            if block is None or block[0] > i + 4:
                block = (i + 1, min(len(lines), i + 2))
            db_only = False
        elif ".map" in line or ".flatMap" in line:
            if not _MAP_ASYNC.search(line):
                continue
            chain = line + (lines[i - 1] if i else "")
            if re.search(r"[cC]hunk|[bB]atch|\blimit", chain):
                continue
            block = ctx.block_after(i + 1) or (i + 1, i + 1)
            if block[0] > i + 1:
                block = (i + 1, i + 1)
            db_only = True
        else:
            continue
        for n in range(block[0], block[1] + 1):
            if n in seen or "await" not in lines[n - 1]:
                continue
            if _awaited_call(lines, n - 1, db_only):
                seen.add(n)
                yield n, ("Database call per item inside .map(async ...): N+1 queries, all at once" if db_only else None)


_HANDLER_SIG = re.compile(
    r"\.(?:get|post|put|patch|delete|all|use)\s*\(\s*(?:['\"`]|\{)[^\n]{0,240}(?:=>|\bfunction\b)"
    r"|\bfunction\s+\w*\s*\(\s*(?:req|request)\b[^)\n]{0,80},\s*(?:res|response|reply)\b"
    r"|\(\s*(?:_?req|request)\b[^)\n]{0,80},\s*(?:res|response|reply)\b[^)\n]{0,60}\)\s*(?::\s*[\w<>| ]{1,40})?\s*(?:=>|\{)"
    r"|\bexport\s+(?:default\s+)?async\s+function\s+(?:GET|POST|PUT|PATCH|DELETE)\b"
)
_ASYNC_SIG = re.compile(
    r"\basync\s+(?:function\b|\([^)\n]{0,160}\)\s*(?::\s*[\w<>| ]{1,40})?\s*=>|[A-Za-z_$][\w$]*\s*(?:=>|\())")
_SYNC_CRYPTO = (
    r"\b(?:crypto\.)?(?:pbkdf2Sync|scryptSync|argon2Sync)\s*\(|\bbcrypt(?:js)?\.(?:hashSync|compareSync|genSaltSync)\s*\("
    r"|(?<![\w.$])(?:hashSync|compareSync)\s*\("
)
_SYNC_CRYPTO_CALL = re.compile(_SYNC_CRYPTO)
_SYNC_IO_CALL = re.compile(
    r"\b(?:readFileSync|writeFileSync|appendFileSync|readdirSync|copyFileSync|rmSync"
    r"|execSync|execFileSync|spawnSync|gzipSync|gunzipSync|brotliCompressSync|deflateSync|inflateSync)\s*\(|" + _SYNC_CRYPTO
)


def sync_in_handler(ctx):
    """P9: blocking *Sync I/O or crypto inside a request handler (or a sync password hash inside async)."""
    if "Sync" not in ctx.nostr:
        return
    lines = ctx.nostr_lines
    seen = set()
    for i, line in enumerate(lines):
        is_handler = bool(_HANDLER_SIG.search(line))
        if not (is_handler or _ASYNC_SIG.search(line)):
            continue
        block = ctx.block_after(i + 1)
        if block is None:
            continue
        rx = _SYNC_IO_CALL if is_handler else _SYNC_CRYPTO_CALL
        for n in range(block[0], block[1] + 1):
            if n in seen or "Sync" not in lines[n - 1]:
                continue
            m = rx.search(lines[n - 1])
            if m:
                seen.add(n)
                yield n, "%s() blocks the event loop: every other request waits for it" % m.group(0).split("(")[0].strip()


# --- P7 / P11 / P15 --------------------------------------------------------
_FIND_ALL = re.compile(
    r"\b(?:await|return)\s+(?:[\w$]+\.){0,4}(?:[\w$]+)\s*\.\s*(?:"
    r"(?<!repo\.)(?<!Repository\.)(?<!repository\.)(?:findMany|findAll)\s*\(\s*(?:\{\s*\}\s*)?\)|find\s*\(\s*(?:\{\s*\}\s*)?\)(?![^;]{0,300}?\.\s*(?:limit|cursor|stream|next|count)\b))")
_SERVICE_CALL = re.compile(r"(?:service|api|client|controller|manager|store)\s*\.\s*\w+\s*\(", re.I)
_BOUNDED = re.compile(r"\b(?:where|take|limit|cursor|first|last)\b|\.\.\.")


def unbounded_find(ctx):
    """P7: a whole table or collection read into memory."""
    seen = set()
    for m in _FIND_ALL.finditer(ctx.nostr):
        line = ctx.line_of(m.start())
        callee = m.group()
        if _SERVICE_CALL.search(callee):        # findAll() of a service layer: judged where it is written
            continue
        seen.add(line)
        yield line, None
    for line, callee, args in ctx.calls(r"\b(?:prisma|db|tx|client|this\.prisma|this\.db)(?:\.query)?\.[\w$]+\.findMany", "nostr"):
        if line not in seen and args.strip().startswith("{") and not _BOUNDED.search(args):
            yield line, None


_FETCH_LOCAL = re.compile(
    r"^\s*(?:(?:event|evt|ev|e)\.request|req|request|\w*(?:[bB]lob|[dD]ata)(?:URL|Url|Uri|URI)?|input)\b\s*$|import\.meta\.url|createObjectURL")
_LOCAL_SCHEME = re.compile(r"^\s*['\"`](?:data|blob|file):")


def fetch_no_timeout(ctx):
    """P11: fetch() with no signal option."""
    if _ONE_OFF.search(ctx.rel):
        return
    nostr = ctx.calls(_FETCH, "nostr")
    code = ctx.calls(_FETCH, "code")
    for (line, callee, args_nostr), (_l, _c, args_code) in zip(nostr, code):
        if _is_method_def(ctx, line, callee, args_nostr):
            continue
        parts = _split_args(args_nostr)
        if not parts or not parts[0].strip() or parts[0].strip().startswith("..."):
            continue
        if _FETCH_LOCAL.search(parts[0]) or _LOCAL_SCHEME.match(args_code):
            continue
        opts = parts[1].strip() if len(parts) > 1 else ""
        if not opts or (opts.startswith("{") and not re.search(r"\bsignal\b|\.\.\.", opts)):
            yield line, None


_FETCH = r"(?:\b(?:globalThis|window|undici)\.|(?<![\w.$]))fetch"


def axios_no_timeout(ctx):
    """P11: axios in a file that never sets a timeout."""
    created = False
    for line, _callee, args in ctx.calls(r"\baxios\.create", "nostr"):
        parts = _split_args(args)
        created = True
        if not parts or parts[0].strip().startswith("{") and "..." not in parts[0]:
            yield line, "axios.create() without timeout: axios waits forever by default"
    if created:
        return
    for line, _callee, args in ctx.calls(r"(?<![\w.$])axios(?:\.(?:get|post|put|patch|delete|request|head))?(?:<[^()\n]{0,120}>)?", "nostr"):
        yield line, None
        return


_SET_STATE = re.compile(r"(?<![\w.$])set(?!Timeout\b|Interval\b|Immediate\b)[A-Z]\w*\s*\(|(?<![\w.$])fetch\s*\(|\baxios\b")


def useeffect_no_deps(ctx):
    """P15: useEffect() with no dependency array that sets state or fetches on every render."""
    for line, _callee, args_nostr in ctx.calls(r"(?:\bReact\.|(?<![\w.$]))use(?:Layout)?Effect", "nostr"):
        parts = [p for p in _split_args(args_nostr) if p.strip()]
        if len(parts) == 1 and _SET_STATE.search(parts[0]):
            yield line, None


_EXEC_IMPORT = "import { exec, execSync } from 'node:child_process';\n"
_SPAWN_IMPORT = "import { spawn, execFile } from 'node:child_process';\n"
_JWT_IMPORT = "import jwt from 'jsonwebtoken';\n"

RULES = [
    # ---------------------------------------------------------------- S1 ---
    {
        "id": "js-sql-interpolation",
        "rule": "S1",
        "level": "fix",
        "langs": JS_ALL,
        "check": sql_interpolation,
        "message": "SQL text built with a value spliced in (${} or +): SQL injection",
        "fix": "bind values: pool.query('... = $1', [id]), prisma.$queryRaw`... ${id}`, Drizzle sql`...`; take identifiers from a constant map",
        "ref": REF,
        "bad": [
            "const rows = await pool.query(`SELECT id, email FROM users WHERE email = '${email}'`);\n",
            "await prisma.$queryRawUnsafe(`SELECT id FROM orders WHERE status = '${status}' ORDER BY ${sort}`);\n",
            'const res = await db.execute("DELETE FROM sessions WHERE id = \'" + sessionId + "\'");\n',
            "await knex.raw(`SELECT * FROM items WHERE name LIKE '%${q}%'`);\n",
            "const { rows } = await pool.query<User>(\n  `SELECT id, name\n     FROM users\n    WHERE tenant_id = ${tenantId}`,\n);\n",
            "const sql = `SELECT * FROM users WHERE id = ${req.params.id}`;\nconst [rows] = await connection.execute(sql);\n",
            "let query = 'SELECT * FROM products WHERE 1=1';\nif (name) query += ` AND name LIKE '%${name}%'`;\n",
            "const conditions: string[] = [];\nif (status) conditions.push(`status = '${status}'`);\n",
            "const users = await repo.createQueryBuilder('u').where(`u.name = '${name}'`).getMany();\n",
            "app.get('/orders', async (req, res) => {\n  const { sort } = req.query;\n  const { rows } = await pool.query(`SELECT id FROM orders ORDER BY ${sort} LIMIT 50`);\n  res.json(rows);\n});\n",
            "const rows = db.prepare('SELECT * FROM notes WHERE owner = ' + ownerId).all();\n",
            "const rows = await pool.query(`SELECT * FROM t WHERE id IN (${ids.join(',')})`);\n",
            "await client.query(`SET LOCAL app.tenant_id = '${tenantId}'`);\n",
        ],
        "good": [
            "await client.query(`UPDATE ${name} SET ${column} = ${column} WHERE ${column} = $1`, [shopB]);\n",
            "const { rows } = await pool.query('SELECT id, email FROM users WHERE email = $1', [email]);\n",
            "await prisma.$queryRaw`SELECT id FROM orders WHERE status = ${status}`;\n",
            "const rows = await db.execute(sql`SELECT id FROM orders WHERE user_id = ${userId}`);\n",
            "const rows = await db.execute(sql<{ id: string }>`SELECT id FROM orders WHERE user_id = ${userId}`);\n",
            "const SORTS = { created: 'created_at', total: 'total_cents' } as const;\n"
            "if (!Object.hasOwn(SORTS, sortKey)) throw new Error('bad sort');\n"
            "const col = SORTS[sortKey as keyof typeof SORTS];\n"
            "await pool.query(`SELECT id FROM orders WHERE user_id = $1 ORDER BY ${col} DESC LIMIT $2`, [userId, limit]);\n",
            "await knex.raw('?? = ?', [column, value]);\n",
            # a quoted constant earlier in the statement, then a clause that carries its own placeholders
            "const rows = db.prepare(`\n  SELECT t.id FROM coupons ci JOIN bills t ON t.id = ci.bill_id\n  WHERE ci.id = ? AND ci.status = 'redeemed' AND ${scope.clause}\n`).all(id, ...scope.args);\n",
            "const found = await client.query(`SELECT 1 FROM pg_roles WHERE rolname='${RUNTIME_ROLE}'`);\n",
            "const FIRST = '(SELECT id FROM orgs ORDER BY id LIMIT 1)';\nawait db.query(`SELECT role FROM members WHERE org_id=${FIRST} AND user_id=$1`, [userId]);\n",
            "const marks = ids.map((_, i) => `$${i + 1}`).join(', ');\nawait pool.query(`SELECT id FROM users WHERE id IN (${marks})`, ids);\n",
            "await pool.query(`UPDATE users SET name = $1 WHERE id = $${params.length}`, params);\n",
            "await tx.execute(sql.raw(`rollback to savepoint ${savepointName}`));\n",
            "logger.info(`deleted from ${table}: id = '${id}'`);\n",
            "const url = `${base}/items?select=${field}`;\nconst all = await Promise.all([fetchPage(`${url}&page=1`)]);\n",
            "const q = sql`SELECT id FROM users WHERE name = ${name}`;\n",
            "await repo.createQueryBuilder('u').where('u.name = :name', { name }).getMany();\n",
        ],
    },
    {
        "id": "js-shell-injection",
        "rule": "S1",
        "level": "fix",
        "langs": JS_TS,
        "check": shell_injection,
        "requires": r"\bchild_process\b|\bshelljs\b|\bexeca\b",
        "message": "Shell command line built from a value (exec, execSync): command injection",
        "fix": "execFile(file, [args], { timeout, maxBuffer }) from node:child_process: no shell; put '--' before paths that come from users",
        "ref": REF,
        "bad": [
            _EXEC_IMPORT + "exec(`git log -n 20 ${filePath}`, cb);\n",
            "const { execSync } = require('child_process');\nexecSync('tar czf ' + archive + ' ' + dir);\n",
            "import { exec } from 'node:child_process';\nimport { promisify } from 'node:util';\nconst execAsync = promisify(exec);\n"
            "export async function convert(input: string) {\n  const { stdout } = await execAsync(\n    `ffmpeg -i ${input} out.mp4`,\n  );\n  return stdout;\n}\n",
            _EXEC_IMPORT + "const cmd = `ping -c 1 ${host}`;\nexec(cmd, (err, stdout) => done(stdout));\n",
            "const cp = require('child_process');\napp.post('/run', (req, res) => {\n  cp.exec(req.body.command, () => res.end());\n});\n",
            "const shell = require('shelljs');\nshell.exec('convert ' + src + ' ' + dst);\n",
        ],
        "good": [
            _SPAWN_IMPORT + "execFile('git', ['log', '-n', '20', '--', filePath], { timeout: 10_000 }, cb);\n",
            _EXEC_IMPORT + "const sha = execSync('git rev-parse HEAD', { encoding: 'utf8' });\n",
            _EXEC_IMPORT + "const m = /^user-(\\d+)$/.exec(input);\n",
            _SPAWN_IMPORT + "class Cmd {\n  async exec(args: string[]) {\n    return args;\n  }\n}\n",
            _EXEC_IMPORT + "const command = 'getconf GNU_LIBC_VERSION';\nexec(command, (err, out) => done(out));\n",
            _EXEC_IMPORT + "execSync(`node ${BUILD_SCRIPT} --prod`, { stdio: 'inherit' });\n",
            _EXEC_IMPORT + "logger.info(`would run exec(${cmd})`);\n",
        ],
    },
    {
        "id": "js-spawn-shell-true",
        "rule": "S1",
        "level": "check",
        "langs": JS_TS,
        "check": spawn_with_shell,
        "requires": r"\bchild_process\b|\bexeca\b",
        "message": "spawn / execFile with shell: true and a non-literal command or argument: shell injection",
        "fix": "drop shell: true and keep the argument array; for npm on Windows run process.execPath with the CLI's .js file",
        "ref": REF,
        "bad": [
            _SPAWN_IMPORT + "spawn('convert', [src, dst], { shell: true });\n",
            _SPAWN_IMPORT + "const child = spawn('convert', args, {\n  cwd: dir,\n  shell: true,\n});\n",
            _SPAWN_IMPORT + "spawn(`tail -f ${file}`, { shell: '/bin/bash' });\n",
        ],
        "good": [
            _SPAWN_IMPORT + "spawn('npm', ['run', 'build'], { shell: true });\n",
            _SPAWN_IMPORT + "spawn('convert', [src, dst], { stdio: 'inherit' });\n",
            _SPAWN_IMPORT + "spawn('convert', args, { shell: false });\n",
            _SPAWN_IMPORT + "spawn('npm run build', { shell: true, stdio: 'inherit' });\n",
        ],
    },
    {
        "id": "js-dynamic-code-exec",
        "rule": "S1",
        "level": "fix",
        "langs": JS_ALL,
        "check": dynamic_code_exec,
        "message": "Dynamic code execution (eval, new Function, string timer, or import of request data)",
        "fix": "JSON.parse for data; a constant map from name to function or module for behaviour; a parser library (expr-eval-fork, mathjs) for formulas",
        "ref": REF,
        "bad": [
            "const out = eval(expr);\n",
            "const fn = new Function('x', userFormula);\n",
            "setTimeout(`notify(${userId})`, 1000);\n",
            "const mod = await import(req.query.plugin);\n",
            "const value = window.eval('(' + text + ')');\n",
            "app.get('/r', (req, res) => {\n  const { name } = req.query;\n  const report = require(`./reports/${name}`);\n  res.json(report);\n});\n",
        ],
        "good": [
            "const data = JSON.parse(raw);\n",
            "setTimeout(() => notify(userId), 1000);\n",
            "const m = model.eval();\n",
            "const mod = await import('./plugins/' + ALLOWED_PLUGINS[key]);\n",
            "const text = await page.$eval('#total', (el) => el.textContent);\n",
            "interface LuaClient {\n  eval(script: string, keys: number, ...args: string[]): Promise<unknown>;\n}\n",
            "const messages = await import(`../messages/${locale}.json`);\n",
            "const root = new Function('return this')();\n",
        ],
    },
    {
        "id": "js-vm-not-a-sandbox",
        "rule": "S1",
        "level": "check",
        "langs": JS_TS,
        "check": vm_as_sandbox,
        "requires": r"['\"](?:node:)?vm['\"]",
        "message": "node:vm runs code that is not a literal: it is not a sandbox, the code can reach the process",
        "fix": "for code of others use isolated-vm or a separate process / container without secrets; for data use JSON.parse",
        "ref": REF,
        "bad": [
            "import vm from 'node:vm';\nconst r = vm.runInNewContext(userCode, {});\n",
            "const vm = require('vm');\nconst script = new vm.Script(rule.source);\nscript.runInContext(ctx);\n",
        ],
        "good": [
            "import vm from 'node:vm';\nvm.runInNewContext('1 + 1');\n",
            "const vm = require('node:vm');\nvm.runInContext(fs.readFileSync(path.join(root, 'lessons.js'), 'utf8'), ctx);\n",
            "const r = vm.runInNewContext(code);\n",
        ],
    },
    {
        "id": "js-nosql-injection",
        "rule": "S1",
        "level": "fix",
        "langs": JS_TS,
        "check": nosql_injection,
        "message": "MongoDB filter taken whole from the request, or $where built from data: operator or JS injection",
        "fix": "build the filter field by field from a parsed schema: { email: z.string().parse(req.body.email) }; replace $where with $expr or plain operators",
        "ref": REF,
        "bad": [
            "const user = await users.findOne(req.body);\n",
            "const docs = await orders.find(req.query).limit(20).toArray();\n",
            "const hits = await users.find({ $where: `this.name == '${name}'` }).toArray();\n",
            "const docs = await Product.find({ ...req.query });\n",
            "const docs = await db.collection('logs').find(JSON.parse(req.query.filter)).toArray();\n",
            "Model.find({ '$where': 'this.owner == \"' + owner + '\"' });\n",
        ],
        "good": [
            "const parsed = QuerySchema.parse(req.query);\nconst docs = await orders.find({ status: parsed.status }).limit(20).toArray();\n",
            "const user = await users.findOne({ email: String(parsed.email) });\n",
            "const item = items.find((x) => x.id === req.params.id);\n",
            "const page = await this.ordersService.find(req.query);\n",
            "const ops = { $or: $or, $where: $where };\n",
            "// never users.findOne(req.body)\nconst note = 'users.findOne(req.body)';\n",
        ],
    },
    {
        "id": "js-nosql-operator-value",
        "rule": "S1",
        "level": "check",
        "langs": JS_TS,
        "check": nosql_operator_value,
        "message": "Request value in a MongoDB filter without a cast: { \"$ne\": null } arrives as an operator",
        "fix": "cast or parse it first: { email: String(req.body.email) } or a zod schema; with Mongoose also mongoose.set('sanitizeFilter', true)",
        "ref": REF,
        "bad": [
            "const user = await User.findOne({ email: req.body.email, password: req.body.password });\n",
            "app.post('/login', async (req, res) => {\n  const { email, password } = req.body;\n  const user = await User.findOne({ email });\n  res.json(user);\n});\n",
            "await db.collection('resets').deleteOne({ token: req.query.token });\n",
        ],
        "good": [
            "const user = await User.findOne({ email: String(req.body.email) });\n",
            "const { email } = LoginSchema.parse(req.body);\nconst user = await User.findOne({ email });\n",
            "const user = await User.findOne({ where: { email: req.body.email } });\n",
            "const post = await Post.findOne({ slug: req.params.slug });\n",
            "app.get('/u/:name', async (req, res) => {\n  const { name } = req.params;\n  res.json(await User.findOne({ name }));\n});\n",
            "const { email } = req.body;\nif (typeof email !== 'string' || !isEmail(email)) return res.sendStatus(400);\nconst user = await User.findOne({ email });\n",
        ],
    },
    # ---------------------------------------------------------------- S3 ---
    {
        "id": "js-reflected-xss-send",
        "rule": "S3",
        "level": "fix",
        "langs": JS_TS,
        "check": reflected_xss_send,
        "message": "HTML response built from request data: reflected XSS (Express sends strings as text/html)",
        "fix": "render through an auto-escaping template (res.render('page', { name })) or send JSON (res.json({ name }))",
        "ref": REF,
        "bad": [
            "res.send(`<h1>Hello ${req.query.name}</h1>`);\n",
            "res.write('<p>Search: ' + req.params.term + '</p>');\n",
            "app.get('/hi', (req, res) => {\n  const { name } = req.query;\n  res.send(`<h1>Hello ${name}</h1>`);\n});\n",
            "res\n  .status(404)\n  .send(`User ${req.params.id} not found`);\n",
            "app.get('/s', (c) => c.html(`<p>${c.req.query('q')}</p>`));\n",
            "return new Response(`<h1>${searchParams.get('title')}</h1>`, {\n  headers: { 'Content-Type': 'text/html' },\n});\n",
        ],
        "good": [
            "res.render('hello', { name: String(req.query.name ?? '').slice(0, 80) });\n",
            "res.json({ name: String(req.query.name ?? '') });\n",
            "res.type('text/plain');\nres.send(`Hello ${req.query.name}`);\n",
            "res.send(`<h1>Hello ${escapeHtml(String(req.query.name ?? ''))}</h1>`);\n",
            "reply.code(404).send(`User ${request.params.id} not found`);\n",
            "res.status(404).json({ error: `User ${req.params.id} not found` });\n",
            "return new Response(`not found: ${searchParams.get('id')}`, { status: 404 });\n",
            "app.get('/hi', (req, res) => {\n  const { name } = req.query;\n  res.send(`<h1>Hello ${escape(name)}</h1>`);\n});\n",
        ],
    },
    {
        "id": "js-dom-xss-sink",
        "rule": "S3",
        "level": "check",
        "langs": JS_ALL,
        "check": dom_xss_sink,
        "message": "Raw HTML sink given a value that is not escaped or sanitized: DOM XSS",
        "fix": "use textContent or framework interpolation; if HTML is required, DOMPurify.sanitize(html); JSON in a script: .replace(/</g, '\\\\u003c')",
        "ref": REF_CLIENT,
        "bad": [
            "el.innerHTML = `<p>${userBio}</p>`;\n",
            "container.insertAdjacentHTML('beforeend', responseHtml);\n",
            "return <div dangerouslySetInnerHTML={{ __html: article.body }} />;\n",
            "this.trusted = this.sanitizer.bypassSecurityTrustHtml(rawHtml);\n",
            "list.innerHTML = items\n  .map((item) => `<li>${item.title}</li>`)\n  .join('');\n",
            "row.innerHTML = '<td>' + user.name + '</td>';\n",
            "return (\n  <div\n    dangerouslySetInnerHTML={{\n      __html: post.html,\n    }}\n  />\n);\n",
            "$('#results').html(data.message);\n",
            "document.getElementById('q').innerHTML = new URLSearchParams(location.search).get('q');\n",
            "<script type=\"application/ld+json\" dangerouslySetInnerHTML={{ __html: JSON.stringify(jsonLd) }} />;\n",
        ],
        "good": [
            "el.textContent = userBio;\n",
            "el.innerHTML = '';\n",
            "el.innerHTML = DOMPurify.sanitize(userBio);\n",
            "return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(article.body) }} />;\n",
            "return <script dangerouslySetInnerHTML={{ __html: JSON.stringify(data).replace(/</g, '\\\\u003c') }} />;\n",
            "if (node.innerHTML === blankHtml) return;\n",
            "panel.innerHTML = `\n  <header>\n    <h2>Settings</h2>\n  </header>\n`;\n",
            "button.innerHTML = `${icons.plus} Add field`;\n",
            "list.innerHTML = items.map((item) => `<li>${escapeHtml(item.title)}</li>`).join('');\n",
            "badge.innerHTML = `<b>${items.length}</b> of ${Number(total)}`;\n",
            "const THEME = `document.documentElement.dataset.theme = 'dark'`;\nreturn <script dangerouslySetInnerHTML={{ __html: THEME }} />;\n",
            "tab.innerHTML = `<i class=\"${open ? 'up' : 'down'}\"></i>`;\n",
            "// el.innerHTML = userBio\n",
            "return <div dangerouslySetInnerHTML={{ __html: sanitizedComment }} />;\n",
            "return (\n  <style\n    dangerouslySetInnerHTML={{\n      __html: Object.entries(THEMES).map(([t, prefix]) => `${prefix} [data-chart=${id}] {}`).join(''),\n    }}\n  />\n);\n",
            "avatar.innerHTML = message.role === 'assistant' ? 'A' : 'U';\n",
            "toggle.innerHTML = collapsed ? icons.chevronUp : icons.chevronDown;\n",
            "function a(btn) {\n  const orig = btn.innerHTML;\n  btn.innerHTML = `${icons.check}<span>Copied</span>`;\n  later(() => { btn.innerHTML = orig; });\n}\nfunction b(x) {\n  const orig = x.value;\n  return orig;\n}\n",
            "const orig = btn.innerHTML;\nbtn.innerHTML = 'Saved';\nsetTimeout(() => { btn.innerHTML = orig; }, 1500);\n",
            "const text = $('#title').html();\n",
        ],
    },
    {
        "id": "js-vue-v-html",
        "rule": "S3",
        "level": "check",
        "langs": ["vue"],
        "view": "code",
        "pattern": r"\bv-html\s*=\s*(?:\"\s*(?!\s*['`][^'`\"$\n]{0,200}['`]\s*\"|\$?t\(\s*'[^'\n]{0,80}'\s*\)\s*\")[^\"\n]{1,200}\"?|'\s*[A-Za-z_$][^'\n]{0,200}')",
        "unless": r"DOMPurify|[sS]anitiz|[pP]urify|[eE]scape",
        "sample_name": "Article.vue",
        "message": "Vue v-html renders raw HTML from an expression: XSS if the value is not sanitized",
        "fix": "use {{ value }} for text, or bind a computed that returns DOMPurify.sanitize(html)",
        "ref": REF_CLIENT,
        "bad": [
            "<template><div v-html=\"userComment\"></div></template>\n",
            "<template><section v-html=\"article.body\"></section></template>\n",
            "<template>\n  <p\n    class=\"bio\"\n    v-html=\"`<b>${user.bio}</b>`\"\n  />\n</template>\n",
        ],
        "good": [
            "<template><div>{{ userComment }}</div></template>\n",
            "<template><div v-html=\"DOMPurify.sanitize(userComment)\"></div></template>\n",
            "<template><div v-html=\"'<b>static</b>'\"></div></template>\n",
            "<template><p v-html=\"$t('terms.notice')\"></p></template>\n",
            "<template><!-- <div v-html=\"userComment\"></div> --><div /></template>\n",
        ],
    },
    {
        "id": "js-svelte-raw-html",
        "rule": "S3",
        "level": "check",
        "langs": ["svelte"],
        "view": "code",
        "pattern": r"\{@html\s+(?!(?:'[^']*'|\"[^\"]*\")\s*\})[^}\n]{1,160}\}",
        "unless": r"DOMPurify|[sS]anitiz|[pP]urify|[eE]scape",
        "sample_name": "Article.svelte",
        "message": "Svelte {@html ...} inserts unescaped HTML: XSS if the value contains untrusted input",
        "fix": "use {value} interpolation for text, or pass the markup through DOMPurify.sanitize(html) first",
        "ref": REF_CLIENT,
        "bad": [
            "<div class=\"bio\">{@html userBio}</div>\n",
            "<article>{@html post.htmlContent}</article>\n",
            "<article>{@html marked(post.body)}</article>\n",
        ],
        "good": [
            "<div class=\"bio\">{userBio}</div>\n",
            "<article>{@html DOMPurify.sanitize(post.htmlContent)}</article>\n",
            "<div>{@html '<strong>Notice</strong>'}</div>\n",
            "<article>{@html sanitizedBody}</article>\n",
        ],
    },
    {
        "id": "js-ejs-hbs-unescaped",
        "rule": "S3",
        "level": "check",
        "langs": ["html"],
        "paths": r"\.(?:ejs|hbs|handlebars)$",
        "sample_name": "views/page.ejs",
        "pattern": (
            r"<%-\s*(?!(?:await\s+)?(?:include|partial|block|contentFor|yield)\s*\(|(?:body|style|script)\s*-?%>|['\"][^'\"]*['\"]\s*-?%>)[A-Za-z_$][^%\n]{0,120}%>"
            r"|\{\{\{\s*(?!['\"]|(?:body|yield|block)\b)[A-Za-z_$][^}\n]{0,120}\}\}\}"
        ),
        "unless": r"DOMPurify|[sS]anitiz|[pP]urify|[eE]scape",
        "message": "Unescaped template output (<%- %> in EJS or {{{ }}} in Handlebars): XSS on untrusted data",
        "fix": "use auto-escaped <%= value %> (EJS) or {{ value }} (Handlebars); if HTML is required, clean it with sanitize-html",
        "ref": REF,
        "bad": [
            "<h1>Hello <%- user.name %></h1>\n",
            "<div class=\"comment\">{{{ comment.body }}}</div>\n",
            "<script>const data = <%- JSON.stringify(user) %>;</script>\n",
        ],
        "good": [
            "<h1>Hello <%= user.name %></h1>\n",
            "<%- include('partials/header') %>\n",
            "<div class=\"comment\">{{ comment.body }}</div>\n",
            "<div><%- sanitizeHtml(article.body) %></div>\n",
            "<main>{{{body}}}</main>\n",
            "<main><%- body %></main>\n",
        ],
    },
    # ---------------------------------------------------------------- S4 ---
    {
        "id": "js-unsafe-parser",
        "rule": "S4",
        "level": "fix",
        "langs": JS_TS,
        "view": "nostr",
        "pattern": (
            r"\bnoent\s*:\s*true\b|\bprocessEntities\s*:\s*\{[^}\n]{0,200}\bmaxTotalExpansions\s*:\s*Infinity"
            r"|\bXML_PARSE_NOENT\b|\bschema\s*:\s*[\w$.]{0,40}\bDEFAULT_FULL_SCHEMA\b|\b(?:serialize|nodeSerialize|node_serialize|serializer)\.unserialize\s*\("
        ),
        "message": "Parser mode that runs code or resolves external entities from the input (XXE, object injection)",
        "fix": "JSON.parse for data; js-yaml load() with its default schema; libxmljs2 / libxml2-wasm without NOENT; fast-xml-parser defaults",
        "ref": REF,
        "bad": [
            "const serialize = require('node-serialize');\nconst profile = serialize.unserialize(cookie);\n",
            "const doc = libxmljs.parseXml(req.body, { noent: true });\n",
            "const config = yaml.load(text, { schema: yaml.DEFAULT_FULL_SCHEMA });\n",
            "const doc = XmlDocument.fromString(xml, { option: ParseOption.XML_PARSE_NOENT });\n",
        ],
        "good": [
            "const doc = libxmljs.parseXml(req.body, { noent: false, nonet: true });\n",
            "const config = yaml.load(text);\n",
            "const note = 'noent: true opens XXE';\n",
            "const profile = JSON.parse(cookie);\n",
        ],
    },
    # ---------------------------------------------------------------- S5 ---
    {
        "id": "js-path-traversal",
        "rule": "S5",
        "level": "fix",
        "langs": JS_TS,
        "check": path_traversal,
        "message": "Request data used in a file path without a containment check: path traversal",
        "fix": "target = path.resolve(BASE, name); refuse unless target.startsWith(BASE + path.sep); store uploads as randomUUID(), never .originalname",
        "ref": REF,
        "bad": [
            "app.get('/f/:name', (req, res) => {\n  fs.createReadStream(path.join(UPLOADS, req.params.name)).pipe(res);\n});\n",
            "app.get('/dl', (req, res) => {\n  res.sendFile(req.query.file);\n});\n",
            "const dest = path.join(UPLOAD_DIR, req.file.originalname);\n",
            "app.get('/dl/:file', async (req, res) => {\n  const { file } = req.params;\n  const full = path.join(__dirname, 'files', file);\n  res.sendFile(full);\n});\n",
            "const storage = multer.diskStorage({\n  filename: (req, file, cb) => cb(null, path.join(dir, file.originalname)),\n});\n",
            "await req.files.avatar.mv('./uploads/' + req.files.avatar.name);\n",
            "const text = await readFile(`./docs/${searchParams.get('doc')}`, 'utf8');\n",
        ],
        "good": [
            "const target = path.resolve(UPLOADS, req.params.name);\n"
            "if (!target.startsWith(UPLOADS + path.sep)) return res.status(400).end();\n"
            "fs.createReadStream(target).pipe(res);\n",
            "const dest = path.join(UPLOAD_DIR, `${randomUUID()}.pdf`);\n",
            "const safeName = path.basename(req.file.originalname);\n",
            "const ext = path.extname(req.file.originalname);\nconst dest = path.join(UPLOAD_DIR, randomUUID() + ext);\n",
            "res.sendFile(req.params.name, { root: PUBLIC_DIR, dotfiles: 'deny' });\n",
            "app.get('/dl/:id', async (req, res) => {\n  const { id } = req.params;\n  if (!/^[a-f0-9-]{36}$/.test(id)) return res.sendStatus(400);\n  res.sendFile(path.join(FILES, id));\n});\n",
            "const label = [req.params.first, req.params.last].join(' ');\n",
            "console.log('path.join(dir, req.params.name)');\n",
        ],
    },
    # ---------------------------------------------------------------- S6 ---
    {
        "id": "js-ssrf-request-url",
        "rule": "S6",
        "level": "check",
        "langs": JS_TS,
        "check": ssrf_request_url,
        "message": "A URL from the request is fetched with no host check: SSRF",
        "fix": "allowlist scheme and host, check the resolved IP in an undici Agent connect.lookup, redirect: 'manual', AbortSignal.timeout(ms)",
        "ref": REF,
        "bad": [
            "const resp = await fetch(req.query.url, { signal: AbortSignal.timeout(5000) });\n",
            "const { data } = await axios.get(req.body.webhookUrl, { timeout: 5000 });\n",
            "app.post('/preview', async (req, res) => {\n  const { url } = req.body;\n  if (!url) return res.sendStatus(400);\n  const page = await fetch(url, { signal });\n  res.send(await page.text());\n});\n",
            "export async function GET(request: Request) {\n  const { searchParams } = new URL(request.url);\n  const target = searchParams.get('url');\n  const upstream = await fetch(target!, { signal });\n  return new Response(upstream.body);\n}\n",
            "const r = await axios({ method: 'get', url: req.query.url, responseType: 'stream', timeout: 5000 });\n",
            "await page.goto(req.query.url, { waitUntil: 'networkidle0' });\n",
        ],
        "good": [
            "const ALLOWED_HOSTS = new Set(['hooks.partner.example']);\n"
            "if (!ALLOWED_HOSTS.has(new URL(req.body.url).hostname)) throw new Error('blocked');\n"
            "const resp = await fetch(req.body.url, { dispatcher: guarded, redirect: 'manual', signal: AbortSignal.timeout(5000) });\n",
            "const resp = await fetch('https://api.example.com/v1/items', { signal: AbortSignal.timeout(5000) });\n",
            "const { data } = await axios.post(\n  `${process.env.ACCOUNT_API}/v1/oauth/token`,\n  req.body,\n  { timeout: 5000 },\n);\n",
            "const r = await fetch(`https://api.example.com/users/${req.params.id}`, { signal });\n",
            "const { url } = req.body;\nawait assertPublicUrl(url);\nconst r = await fetch(url, { signal });\n",
        ],
    },
    # ---------------------------------------------------------------- S7 ---
    {
        "id": "js-jwt-alg-none",
        "rule": "S7",
        "level": "fix",
        "langs": JS_TS,
        "view": "code",
        "flags": "i",
        "pattern": r"\balg(?:orithms?)?['\"]?\s*:\s*(?:\[[^\]\n]{0,80}['\"]none['\"]|['\"]none['\"])|\bnew\s+UnsecuredJWT\s*\(",
        "message": "JWT algorithm 'none': anyone can write a token that passes",
        "fix": "jwt.verify(token, key, { algorithms: ['RS256'], issuer, audience }) with exactly the algorithm you sign with",
        "ref": REF,
        "bad": [
            _JWT_IMPORT + "const claims = jwt.verify(token, '', { algorithms: ['none'] });\n",
            _JWT_IMPORT + "const claims = jwt.verify(token, key, { algorithms: ['HS256', 'none'] });\n",
            _JWT_IMPORT + "const t = jwt.sign(payload, '', { algorithm: 'none' });\n",
        ],
        "good": [
            _JWT_IMPORT + "const claims = jwt.verify(token, key, { algorithms: ['HS256'] });\n",
            "const compression = { algorithm: 'gzip', level: 'none' };\n",
            "if (header.alg === 'none') throw new Error('unsigned');\n",
        ],
    },
    {
        "id": "js-jwt-misuse",
        "rule": "S7",
        "level": "check",
        "langs": JS_TS,
        "check": jwt_misuse,
        "requires": r"\b(?:jsonwebtoken|jose)\b",
        "message": "JWT verified, decoded or signed without a required guard",
        "fix": "jwtVerify(t, key, { algorithms: ['RS256'], issuer, audience }); never authenticate with decode(); jwt.sign(..., { expiresIn: '15m' })",
        "ref": REF,
        "bad": [
            _JWT_IMPORT + "const claims = jwt.verify(token, publicKey);\n",
            "import { decodeJwt } from 'jose';\nconst claims = decodeJwt(token);\n",
            _JWT_IMPORT + "const tok = jwt.sign({ sub: user.id }, SECRET);\n",
            "const jwt = require('jsonwebtoken');\njwt.verify(token, process.env.JWT_SECRET, (err, user) => {\n  if (err) return res.sendStatus(403);\n  req.user = user;\n  next();\n});\n",
            "import { verify } from 'jsonwebtoken';\nconst claims = verify(token, SECRET) as Claims;\n",
            "const { jwtVerify } = require('jose');\nconst { payload } = await jwtVerify(token, secret, { issuer });\n",
            _JWT_IMPORT + "const user = jwt.decode(req.headers.authorization.slice(7));\n",
        ],
        "good": [
            "import { jwtVerify } from 'jose';\nconst { payload } = await jwtVerify(token, jwks, { algorithms: ['RS256'], issuer, audience });\n",
            _JWT_IMPORT + "const claims = jwt.verify(token, key, { algorithms: ['RS256'], issuer, audience });\n",
            _JWT_IMPORT + "const tok = jwt.sign({ sub: user.id }, SECRET, { algorithm: 'HS256', expiresIn: '15m' });\n",
            _JWT_IMPORT + "const claims = jwt.verify(token, key, verifyOptions);\n",
            _JWT_IMPORT + "const exp = Math.floor(Date.now() / 1000) + 900;\nconst tok = jwt.sign({ sub: user.id, exp }, SECRET, { algorithm: 'HS256' });\n",
            _JWT_IMPORT + "const { header } = jwt.decode(token, { complete: true });\nconst claims = jwt.verify(token, keys[header.kid], { algorithms: ['RS256'] });\n",
            "const ok = crypto.verify('sha256', data, publicKey, signature); // not jsonwebtoken\n",
        ],
    },
    {
        "id": "js-session-cookie-flags",
        "rule": "S7",
        "level": "check",
        "langs": JS_TS,
        "check": session_cookie_flags,
        "message": "Session or token cookie without httpOnly or secure",
        "fix": "res.cookie('sid', id, { httpOnly: true, secure: true, sameSite: 'lax', path: '/' })",
        "ref": REF,
        "bad": [
            "res.cookie('token', token);\n",
            "res\n  .status(200)\n  .cookie('session_id', sid, { maxAge: 86400000 })\n  .json({ ok: true });\n",
            "(await cookies()).set('auth-token', jwt, { path: '/', secure: true });\n",
            "res.cookie('refreshToken', rt, { httpOnly: true, secure: false });\n",
            "document.cookie = `token=${data.token}; path=/`;\n",
        ],
        "good": [
            "res.cookie('sid', id, { httpOnly: true, secure: true, sameSite: 'lax' });\n",
            "res.cookie('theme', 'dark');\n",
            "res.cookie('token', token, cookieOptions);\n",
            "res.cookie('XSRF-TOKEN', csrf, { secure: true, sameSite: 'lax' });\n",
            "res.clearCookie('token');\n",
            "document.cookie = 'token=; Max-Age=0; path=/';\n",
            "res.cookie('sid', id, { ...BASE_COOKIE, maxAge });\n",
        ],
    },
    # ---------------------------------------------------------------- S8 ---
    {
        "id": "js-mass-assignment",
        "rule": "S8",
        "level": "check",
        "langs": JS_TS,
        "check": mass_assignment,
        "message": "The whole request body reaches a write or an object merge: mass assignment, prototype pollution",
        "fix": "const { name, email } = z.strictObject({ ... }).parse(req.body), then write only those fields by name",
        "ref": REF,
        "bad": [
            "await User.create(req.body);\n",
            "await prisma.user.update({ where: { id }, data: req.body });\n",
            "await users.updateOne({ _id: id }, { $set: req.body });\n",
            "Object.assign(user, req.body);\n",
            "const user = await User.findByIdAndUpdate(\n  req.params.id,\n  req.body,\n  { new: true },\n);\n",
            "export async function POST(request: Request) {\n  const body = await request.json();\n  const user = await prisma.user.create({ data: body });\n  return Response.json(user);\n}\n",
            "const post = await prisma.post.create({ data: { ...req.body, authorId } });\n",
            "const user = new User(req.body);\nawait user.save();\n",
            "await db.insert(users).values(req.body);\n",
            "const config = _.merge({}, defaults, req.body);\n",
        ],
        "good": [
            "const { displayName, email } = UpdateProfile.parse(req.body);\nawait prisma.user.update({ where: { id }, data: { displayName, email } });\n",
            "await User.create({ email: input.email, name: input.name });\n",
            "Object.assign(target, { name: parsed.name });\n",
            "crypto.createHash('sha256').update(req.body.token).digest('hex');\n",
            "const expected = createHmac('sha256', secret).update(req.body).digest('hex');\n",
            "hmac.update(req.body);\n",
            "const { data } = await axios.patch(url, req.body, { timeout: 5000 });\n",
            "const copy = Object.assign({}, req.body);\n",
            "const body = await request.json();\nconst input = CreateUser.parse(body);\nawait prisma.user.create({ data: input });\n",
            "const dto = new CreateUserDto(req.body);\n",
            "cache.set(key, req.body);\n",
        ],
    },
    # ---------------------------------------------------------------- S9 ---
    {
        "id": "js-password-fast-hash",
        "rule": "S9",
        "level": "fix",
        "langs": JS_TS,
        "view": "nostr",
        "multiline": (
            r"\bcreateHash\s*\([^()\n]{0,40}\)\s*\.update\s*\([^()\n]{0,80}"
            r"(?<![A-Za-z0-9])(?:(?:user|plain|raw|new|clear)_?)?(?:[pP]assword|passwd|pwd|passphrase)(?:Str|Bytes|Plain|Raw|\d)?(?![A-Za-z0-9_])"
            r"|(?<![\w.$])(?:md5|sha1|sha256|sha512|CryptoJS\.(?:MD5|SHA1|SHA256|SHA512))\s*\(\s*(?:[\w$]+\.){0,3}(?:(?:user|plain|raw|new)_?)?(?:[pP]assword|passwd|pwd)\b(?![\w$])"
            r"|\bbcrypt(?:js)?\.(?:hash|hashSync)\s*\([^()\n,]{1,80},\s*[1-9]\s*[,)]|\bbcrypt(?:js)?\.genSalt(?:Sync)?\s*\(\s*[1-9]\s*[,)]"
        ),
        "unless_near": (r"argon2|\bscrypt|pbkdf2|pwned|hibp", 3),
        "message": "Password hashed with a fast digest or a bcrypt cost below 10: cheap to brute-force once leaked",
        "fix": "argon2.hash(password) / argon2.verify(hash, password), or bcrypt.hash(password, 12); never createHash",
        "ref": REF,
        "bad": [
            "const hash = crypto.createHash('sha256').update(password).digest('hex');\n",
            "const digest = createHash('md5').update(salt + user.password).digest('hex');\n",
            "const hash = crypto\n  .createHash('sha512')\n  .update(password + salt)\n  .digest('hex');\n",
            "const stored = md5(req.body.password);\n",
            "const hash = CryptoJS.SHA256(password).toString();\n",
            "const hash = await bcrypt.hash(password, 8);\n",
            "const h = createHash('sha256').update(plainPassword).digest('hex');\n",
        ],
        "good": [
            "const hash = await argon2.hash(password, { type: argon2.argon2id });\n",
            "const tokenHash = createHash('sha256').update(passwordResetToken).digest('hex');\n",
            "const prefix = createHash('sha1').update(password).digest('hex').slice(0, 5);\n"
            "const url = 'https://api.pwnedpasswords.com/range/' + prefix;\n",
            "const hash = await bcrypt.hash(password, 12);\n",
            "const etag = createHash('sha256').update(body).digest('base64url');\n",
            "// createHash('sha256').update(password) is not enough\n",
        ],
    },
    # --------------------------------------------------------------- S10 ---
    {
        "id": "js-math-random-secret",
        "rule": "S10",
        "level": "fix",
        "langs": JS_ALL,
        "check": math_random_for_secret,
        "message": "A token, password, code or key comes from a predictable random generator (Math.random())",
        "fix": "crypto.randomBytes(32).toString('base64url'), crypto.randomUUID() or crypto.randomInt(100000, 1000000); in browsers crypto.getRandomValues()",
        "ref": REF,
        "bad": [
            "const resetToken = Math.random().toString(36).slice(2);\n",
            "function makeOtp() {\n  return String(Math.floor(100000 + Math.random() * 900000));\n}\n",
            "const session = { csrfToken: Math.random().toString(16).slice(2) };\n",
            "const code = Math.floor(100000 + Math.random() * 900000);\n",
            "export function generateToken(length = 32) {\n  const chars = 'abcdef0123456789';\n  let result = '';\n  for (let i = 0; i < length; i++) {\n    result += chars.charAt(Math.floor(Math.random() * chars.length));\n  }\n  return result;\n}\n",
            "const generatePassword = () => Array.from({ length: 12 }, () => CHARS[Math.floor(Math.random() * CHARS.length)]).join('');\n",
            "user.otp = Math.floor(1000 + Math.random() * 9000).toString();\n",
            "const pin = `${Math.floor(1000 + Math.random() * 9000)}`;\n",
        ],
        "good": [
            "const resetToken = randomBytes(32).toString('base64url');\n",
            "const jitterMs = Math.floor(Math.random() * 500);\n",
            "const passwordLength = 12 + Math.floor(Math.random() * 8);\n",
            "const statusCode = codes[Math.floor(Math.random() * codes.length)];\n",
            "async function refreshToken() {\n  const delay = 100 + Math.random() * 200;\n  await sleep(delay);\n}\n",
            "const tempId = 'row-' + Math.random().toString(36).slice(2);\n",
            "function pickTokenColor() {\n  return COLORS[Math.floor(Math.random() * COLORS.length)];\n}\n",
        ],
    },
    {
        "id": "js-tls-verify-off",
        "rule": "S10",
        "level": "fix",
        "langs": JS_TS,
        "check": tls_verify_off,
        "message": "TLS certificate verification is off: anyone on the path can read and change the traffic",
        "fix": "keep verification on; for a private CA pass ca: fs.readFileSync('/path/ca.pem') or set NODE_EXTRA_CA_CERTS",
        "ref": REF,
        "bad": [
            "const agent = new https.Agent({ rejectUnauthorized: false });\n",
            "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';\n",
            "const client = new Pool({ ssl: { rejectUnauthorized: false } });\n",
            "const pool = new Pool({\n  connectionString: process.env.DATABASE_URL,\n  ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false,\n});\n",
            "process.env['NODE_TLS_REJECT_UNAUTHORIZED'] = 0;\n",
            "options.rejectUnauthorized = false;\n",
            "spawn(bin, args, { env: { ...process.env, NODE_TLS_REJECT_UNAUTHORIZED: '0' } });\n",
        ],
        "good": [
            "const agent = new https.Agent({ ca: fs.readFileSync('/etc/ssl/private-ca.pem') });\n",
            "const client = new Pool({ ssl: { rejectUnauthorized: true } });\n",
            "const note = 'never set rejectUnauthorized: false';\n",
            "const strictSsl = secureEndpoint ? !!options.rejectUnauthorized : false;\n",
            "if (process.env.NODE_TLS_REJECT_UNAUTHORIZED === '0') throw new Error('TLS checks are off');\n",
            "if (options.rejectUnauthorized === false) warn();\n",
        ],
    },
    {
        "id": "js-weak-cipher",
        "rule": "S10",
        "level": "fix",
        "langs": JS_TS,
        "check": weak_cipher,
        "message": "Broken encryption: ECB, DES / RC4, a constant IV, or the removed createCipher()",
        "fix": "const iv = randomBytes(12); createCipheriv('aes-256-gcm', key, iv); store iv + getAuthTag() with the ciphertext",
        "ref": REF,
        "bad": [
            "const cipher = crypto.createCipher('aes-256-cbc', password);\n",
            "const cipher = crypto.createCipheriv('aes-256-ecb', key, null);\n",
            "const cipher = createCipheriv('des-ede3-cbc', key, iv);\n",
            "const cipher = crypto.createCipheriv(\n  'aes-256-cbc',\n  key,\n  Buffer.alloc(16, 0),\n);\n",
            "const cipher = crypto.createCipheriv('aes-256-cbc', KEY, '1234567890123456');\n",
        ],
        "good": [
            "const iv = randomBytes(12);\nconst cipher = createCipheriv('aes-256-gcm', key, iv);\n",
            "const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(iv, 'base64'));\n",
            "const cipher = createCipheriv('aes-256-gcm', key, randomBytes(12));\n",
            "const text = \"crypto.createCipher('aes', pw)\";\n",
            "const box = this.createCipher(password);\n",
        ],
    },
    {
        "id": "js-secret-compare",
        "rule": "S10",
        "level": "check",
        "langs": JS_TS,
        "check": secret_compare,
        "message": "A secret is compared with ===: the response time leaks how much of it matches",
        "fix": "timingSafeEqual(h(a), h(b)) with h = (s) => createHash('sha256').update(s).digest(): equal lengths, so it cannot throw",
        "ref": REF,
        "bad": [
            "const expected = crypto.createHmac('sha256', secret).update(raw).digest('hex');\nif (signature !== expected) return res.sendStatus(401);\n",
            "if (req.headers.authorization !== `Bearer ${process.env.CRON_SECRET}`) {\n  return new Response('Unauthorized', { status: 401 });\n}\n",
            "if (req.headers['x-api-key'] === process.env.API_KEY) return next();\n",
            "const hmac = createHmac('sha256', key).update(body).digest('hex');\nreturn hmac === req.get('x-hub-signature-256');\n",
        ],
        "good": [
            "const ok = a.length === b.length && timingSafeEqual(a, b);\n",
            "import crypto from 'node:crypto';\nif (signature === undefined || signature.length !== 64) return false;\n",
            "if (typeof process.env.API_KEY === 'undefined') throw new Error('API_KEY is missing');\n",
            "if (process.env.API_KEY === undefined) throw new Error('API_KEY is missing');\n",
            "const sameOverload = nodeA.signature === nodeB.signature;\n",
            "import crypto from 'node:crypto';\nconst id = crypto.randomUUID();\nif (sig === lastRef.current) return;\n",
            "const h = createHmac('sha256', key);\nif (this.disableBodySigning === true && signerClass === V4) return;\n",
            "import crypto from 'node:crypto';\nif (header.signature === '') return false;\n",
        ],
    },
    # --------------------------------------------------------------- S11 ---
    {
        "id": "js-public-env-secret",
        "rule": "S11",
        "level": "fix",
        "langs": JS_ALL,
        "view": "code",
        "pattern": (
            r"\b(?:process\.env|import\.meta\.env)(?:\.|\[\s*['\"])"
            r"(?!\w*(?:MAPBOX|CESIUM|POSTHOG|MIXPANEL|SENTRY|SEGMENT|CLIENT_TOKEN|PUBLIC_TOKEN|PUBLISHABLE|SITE_KEY|CSRF|RECAPTCHA|_(?:URL|URI|ENDPOINT|NAME|ADDRESS|CONTRACT|SYMBOL|DECIMALS|LENGTH|TTL|EXPIRY|EXPIRES_IN|EXPIRATION|ENABLED|PATH|HEADER|COOKIE|TYPE|LIMIT)\b))"
            r"(?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|GATSBY|PUBLIC)_[A-Z0-9_]{0,60}?"
            r"(?:SECRET|PRIVATE_KEY|PASSWORD|PASSWD|TOKEN|SERVICE_ROLE|(?:OPENAI|ANTHROPIC|CLAUDE|GROQ|MISTRAL|DEEPSEEK|OPENROUTER|RESEND|SENDGRID)_(?:API_)?KEY)(?:_[A-Z0-9_]{0,40})?\b"
        ),
        "message": "Secret in a variable with a public prefix (NEXT_PUBLIC_, VITE_, ...): it is shipped to every browser",
        "fix": "drop the public prefix, read it only in server code (Next.js: import 'server-only'; SvelteKit: $env/static/private), and rotate the value",
        "ref": REF,
        "bad": [
            "const key = process.env.NEXT_PUBLIC_API_SECRET;\n",
            "const tok = import.meta.env.VITE_ADMIN_TOKEN;\n",
            "const pw = process.env.REACT_APP_DB_PASSWORD;\n",
            "const openai = new OpenAI({ apiKey: process.env.NEXT_PUBLIC_OPENAI_API_KEY });\n",
            "const db = createClient(url, process.env['NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY']!);\n",
        ],
        "good": [
            "const key = process.env.API_SECRET;\n",
            "const url = process.env.NEXT_PUBLIC_API_URL;\n",
            "const pk = import.meta.env.VITE_STRIPE_PUBLISHABLE_KEY;\n",
            "mapboxgl.accessToken = process.env.NEXT_PUBLIC_MAPBOX_ACCESS_TOKEN;\n",
            "const url = import.meta.env.VITE_PASSWORD_RESET_URL;\n",
            "// never process.env.NEXT_PUBLIC_API_SECRET\n",
            "const addr = process.env.NEXT_PUBLIC_TOKEN_CONTRACT_ADDRESS;\n",
        ],
    },
    {
        "id": "js-session-literal-secret",
        "rule": "S11",
        "level": "fix",
        "langs": JS_TS,
        "call": {
            "callee": r"(?<![\w.$])(?:session|cookieSession|expressSession|jwt|expressjwt|expressJwt)|\bjwt\.(?:sign|verify)|\.register",
            "args_match": (
                r"\b(?:secret|keys)\s*:\s*(?:\[\s*)?(?:process\.env(?:\.\w+|\[[^\]\n]{1,60}\])\s*(?:\|\||\?\?)\s*)?['\"][^'\"\n]{3,200}['\"]"
                r"|\A(?:[^,{}()]{1,200}|\s*\{[^{}]{0,400}\}\s*),\s*(?:process\.env\.\w+\s*(?:\|\||\?\?)\s*)?['\"][^'\"\n]{3,200}['\"]\s*(?:,|\Z)"
            ),
        },
        "requires": r"\b(?:express-session|cookie-session|express-jwt|jsonwebtoken)\b|@fastify/(?:secure-)?(?:session|jwt)\b",
        "unless": r"\A\.register\([^{]{0,80}\{\s*prefix|\$\{|<[A-Za-z_ -]+>",
        "mask_excerpt": True,
        "message": "Signing secret for sessions or JWTs written as a literal in source",
        "fix": "read it from process.env, refuse to start when it is missing (no || 'fallback'), and rotate the leaked value",
        "ref": REF,
        "bad": [
            "import session from 'express-session';\napp.use(session({ secret: 'keyboard cat', resave: false, saveUninitialized: false }));\n",
            "const cookieSession = require('cookie-session');\napp.use(cookieSession({ name: 'sid', keys: ['super-secret-1'] }));\n",
            "const session = require('express-session');\napp.use(\n  session({\n    secret: process.env.SESSION_SECRET || 'dev-secret',\n    resave: false,\n  }),\n);\n",
            _JWT_IMPORT + "const token = jwt.sign({ id: user.id }, 'my-secret-key', { expiresIn: '1h' });\n",
            "import fastifyJwt from '@fastify/jwt';\nfastify.register(fastifyJwt, { secret: 'supersecret' });\n",
        ],
        "good": [
            "import session from 'express-session';\napp.use(session({ secret: env.SESSION_SECRET, resave: false, saveUninitialized: false }));\n",
            "import session from 'express-session';\napp.use(session({ secret: process.env.SESSION_SECRET! }));\n",
            _JWT_IMPORT + "const token = jwt.sign({ id: user.id }, env.JWT_SECRET, { algorithm: 'HS256', expiresIn: '1h' });\n",
            _JWT_IMPORT + "app.register(routes, { prefix: '/api/v1' });\n",
        ],
    },
    {
        "id": "js-storage-secret-token",
        "rule": "S11",
        "level": "check",
        "langs": JS_ALL,
        "check": storage_secret,
        "message": "Auth token or secret kept in localStorage / sessionStorage: readable by any injected script",
        "fix": "let the server set the session as a cookie with httpOnly, secure and sameSite; keep a short-lived access token in memory only",
        "ref": REF_CLIENT,
        "bad": [
            "localStorage.setItem('access_token', data.token);\n",
            "sessionStorage.setItem('jwt', response.jwt);\n",
            "window.localStorage.setItem(\n  TOKEN_KEY,\n  token,\n);\n",
            "localStorage.setItem('user', JSON.stringify({ id, accessToken }));\n",
            "localStorage.token = data.token;\n",
        ],
        "good": [
            "localStorage.setItem('theme', 'dark');\n",
            "sessionStorage.setItem('draftComment', text);\n",
            "localStorage.setItem('max_tokens', String(limit));\n",
            "localStorage.removeItem('access_token');\n",
            "localStorage.setItem('push_token_asked', '1');\n",
            "console.log(\"localStorage.setItem('token', t)\");\n",
        ],
    },
    # --------------------------------------------------------------- S13 ---
    {
        "id": "js-dynamic-regexp",
        "rule": "S13",
        "level": "check",
        "langs": JS_TS,
        "check": dynamic_regexp,
        "message": "RegExp built from request data: a hostile pattern can freeze the event loop (ReDoS)",
        "fix": "use text.includes(q) for literal search, RegExp.escape(q) (Node 24+), or run foreign patterns in the re2 package (new RE2(pat))",
        "ref": REF,
        "bad": [
            "const re = new RegExp(req.query.search, 'i');\n",
            "const matcher = new RegExp('^' + req.body.pattern);\n",
            "app.get('/s', async (req, res) => {\n  const { q } = req.query;\n  const re = new RegExp(q, 'i');\n  res.json(rows.filter((r) => re.test(r.name)));\n});\n",
            "const docs = await Product.find({ name: { $regex: req.query.q, $options: 'i' } }).limit(20);\n",
        ],
        "good": [
            "const ok = title.toLowerCase().includes(String(req.query.search ?? '').toLowerCase());\n",
            "const re = new RegExp(escapeRegExp(String(req.query.search ?? '')), 'i');\n",
            "const re = new RegExp(`^${prefix}-\\\\d+$`);\n",
            "const re = new RegExp(req.query.q.replace(/[.*+?^${}()|[\\]\\\\]/g, '\\\\$&'), 'i');\n",
        ],
    },
    {
        "id": "js-multer-no-limits",
        "rule": "S13",
        "level": "check",
        "langs": JS_TS,
        "view": "nostr",
        "call": {
            "callee": r"(?<![\w.$])multer",
            "args_match": r"\A\s*(?:\{[\s\S]*\}\s*)?\Z",
            "args_missing": r"\blimits\b|\.\.\.",
        },
        "requires": r"['\"]multer['\"]",
        "message": "multer() without limits: one request can fill the memory or the disk",
        "fix": "multer({ storage, limits: { fileSize: 5 * 1024 * 1024, files: 1 } })",
        "ref": REF,
        "bad": [
            "const multer = require('multer');\nconst upload = multer({ dest: 'uploads/' });\n",
            "import multer from 'multer';\nconst upload = multer({\n  storage: multer.memoryStorage(),\n  fileFilter,\n});\n",
            "import multer from 'multer';\nconst upload = multer();\n",
        ],
        "good": [
            "import multer from 'multer';\nconst upload = multer({ dest: 'uploads/', limits: { fileSize: 5_000_000 } });\n",
            "import multer from 'multer';\nconst upload = multer(uploadOptions);\n",
            "import multer from 'multer';\nconst storage = multer.memoryStorage();\n",
        ],
    },
    # --------------------------------------------------------------- S15 ---
    {
        "id": "js-cors-wildcard-credentials",
        "rule": "S15",
        "level": "fix",
        "langs": JS_TS,
        "check": cors_wildcard_or_reflect,
        "message": "CORS echoes every origin, or allows all of them with credentials: any site can act as the user",
        "fix": "an explicit allowlist: cors({ origin: ['https://app.example.com'], credentials: true })",
        "ref": REF,
        "bad": [
            "app.use(cors({ origin: true, credentials: true }));\n",
            "app.use(cors({ credentials: true, origin: '*' }));\n",
            "res.setHeader('Access-Control-Allow-Origin', req.headers.origin);\n",
            "app.enableCors({\n  origin: true,\n  credentials: true,\n});\n",
            "app.use(\n  cors({\n    origin: (origin, callback) => callback(null, true),\n    credentials: true,\n  }),\n);\n",
            "const io = new Server(server, { cors: { origin: '*', credentials: true } });\n",
            "const origin = req.headers.origin;\nres.header('Access-Control-Allow-Origin', origin);\nres.header('Access-Control-Allow-Credentials', 'true');\n",
        ],
        "good": [
            "app.use(cors({ origin: ['https://app.example.com'], credentials: true }));\n",
            "app.use(cors({ origin: '*' }));\n",
            "if (ALLOWED_ORIGINS.has(req.headers.origin)) {\n  res.setHeader('Access-Control-Allow-Origin', req.headers.origin);\n}\n",
            "const allowedOrigins = env.ORIGINS;\nif (allowedOrigins.includes(req.headers.origin)) res.setHeader('Access-Control-Allow-Origin', req.headers.origin);\n",
            "app.use(cors({ origin: env.WEB_ORIGIN, credentials: true }));\n",
            "res.setHeader('Access-Control-Allow-Origin', 'https://app.example.com');\n",
        ],
    },
    {
        "id": "js-open-redirect",
        "rule": "S15",
        "level": "check",
        "langs": JS_ALL,
        "check": open_redirect,
        "message": "Redirect target comes from the request unchecked: open redirect",
        "fix": "const base = new URL(APP_URL), u = new URL(next, base); go to u only when u.origin === base.origin, else to '/'",
        "ref": REF,
        "bad": [
            "app.get('/login', (req, res) => {\n  res.redirect(req.query.next);\n});\n",
            "return reply.redirect(302, request.body.returnUrl);\n",
            "return NextResponse.redirect(new URL(searchParams.get('callbackUrl')!, request.url));\n",
            "app.get('/out', (req, res) => {\n  const { url } = req.query;\n  res.status(302).redirect(url);\n});\n",
            "const next = searchParams.get('redirect') || '/';\nwindow.location.href = next;\n",
            "router.push(searchParams.get('next') ?? '/');\n",
        ],
        "good": [
            "const target = ALLOWED_REDIRECTS.get(String(req.query.next)) ?? '/dashboard';\nres.redirect(target);\n",
            "res.redirect('/dashboard');\n",
            "return NextResponse.redirect(new URL('/login', request.url));\n",
            "res.redirect(`/orders/${req.params.id}`);\n",
            "const next = searchParams.get('next') ?? '/';\nrouter.push(next.startsWith('/') && !next.startsWith('//') ? next : '/');\n",
            "router.push(`/search?q=${encodeURIComponent(searchParams.get('q') ?? '')}`);\n",
        ],
    },
    {
        "id": "js-postmessage-origin",
        "rule": "S15",
        "level": "check",
        "langs": JS_ALL,
        "check": postmessage_origin_check,
        "message": "postMessage uses '*' targetOrigin or a 'message' listener ignores event.origin",
        "fix": "postMessage(data, 'https://app.example.com'); in the listener: if (event.origin !== EXPECTED_ORIGIN) return;",
        "ref": REF_CLIENT,
        "bad": [
            "iframe.contentWindow.postMessage({ token }, '*');\n",
            "window.addEventListener('message', (event) => {\n  handleCommand(event.data);\n});\n",
            "window.parent.postMessage(\n  { type: 'SAVED', id },\n  '*',\n);\n",
            "function onMessage(e) {\n  render(e.data.html);\n}\nwindow.addEventListener('message', onMessage);\n",
        ],
        "good": [
            "iframe.contentWindow.postMessage({ action: 'ping' }, 'https://app.example.com');\n",
            "window.addEventListener('message', (event) => {\n  if (event.origin !== 'https://app.example.com') return;\n  handleCommand(event.data);\n});\n",
            "worker.postMessage(payload);\n",
            "self.addEventListener('message', (event) => {\n  if (event.data === 'skipWaiting') self.skipWaiting();\n});\n",
            "window.addEventListener('message', (event) => {\n  if (event.source !== frame.contentWindow) return;\n  handle(event.data);\n});\n",
            "addEventListener('message', ({ data }) => postMessage(compute(data)));\n",
        ],
    },
    # --------------------------------------------------------------- S16 ---
    {
        "id": "js-error-stack-response",
        "rule": "S16",
        "level": "fix",
        "langs": JS_TS,
        "view": "nostr",
        "call": {
            "callee": r"\b(?:res|response|reply)" + _RES_CHAIN + r"(?:json|send|end|write)|\b(?:c|ctx|NextResponse|Response)\.(?:json|text|html)|\bnew\s+(?:Next)?Response",
            "args_match": r"\b(?:\w*[eE]rr(?:or)?|e|ex|exception)\??\.stack\b",
        },
        "unless": _DEV_ONLY,
        "message": "Error stack trace sent to the HTTP client: leaks file paths, versions and code structure",
        "fix": "log err on the server; answer res.status(500).json({ error: 'internal', requestId })",
        "ref": REF,
        "bad": [
            "res.status(500).json({ error: err.message, stack: err.stack });\n",
            "reply.code(500).send(error.stack);\n",
            "res\n  .status(err.statusCode || 500)\n  .json({\n    message: err.message,\n    stack: err.stack,\n  });\n",
            "return NextResponse.json({ error: (error as Error).message, trace: error.stack }, { status: 500 });\n",
            "return new Response(e.stack, { status: 500 });\n",
        ],
        "good": [
            "log.error({ err, requestId }, 'request failed');\nres.status(500).json({ error: 'internal', requestId });\n",
            "console.error(err.stack);\n",
            "res.status(500).json({ message, stack: process.env.NODE_ENV === 'production' ? undefined : err.stack });\n",
            "res.status(500).json({ error: 'err.stack is in the log' });\n",
        ],
    },
    {
        "id": "js-error-detail-response",
        "rule": "S16",
        "level": "check",
        "langs": JS_TS,
        "view": "nostr",
        "call": {
            "callee": (
                r"\b(?:res|response|reply)(?:\s*\.\s*(?:type|set|header)\s*\([^()\n]{0,60}\)){0,2}\s*\.\s*(?:status|code)\s*"
                r"\(\s*(?:5\d\d|\w{0,40}\.?INTERNAL_SERVER_ERROR)\s*\)\s*\.\s*(?:json|send|end)"
            ),
            "args_match": r"\A\s*(?:err|error|e|ex)\s*\Z|\b(?:err|error|e|ex)\??\.(?:message|toString|sqlMessage|detail)\b|[{,:]\s*(?:err|error|e)\s*(?=[,}])",
        },
        "unless": _DEV_ONLY,
        "message": "The text of an internal error is sent to the client: SQL, paths and host names leak",
        "fix": "log err with a requestId on the server; answer res.status(500).json({ error: 'internal', requestId })",
        "ref": REF,
        "bad": [
            "res.status(500).json({ error: err.message });\n",
            "res\n  .status(500)\n  .send(error);\n",
            "return res.status(500).json({ message: 'Failed', error });\n",
        ],
        "good": [
            "res.status(500).json({ error: 'internal', requestId });\n",
            "res.status(400).json({ error: err.message });\n",
            "res.status(500).json({ error: 'error' });\n",
            "logger.error(err.message);\n",
        ],
    },
    # --------------------------------------------------------------- S20 ---
    {
        "id": "js-llm-dangerously-allow-browser",
        "rule": "S11",
        "level": "fix",
        "langs": JS_ALL,
        "view": "nostr",
        "pattern": r"\bdangerouslyAllowBrowser\s*:\s*true\b",
        "message": "LLM SDK client in the browser (dangerouslyAllowBrowser: true): every visitor can read the API key",
        "fix": "call the SDK in a server route that authenticates the user and limits usage; the browser calls that route",
        "ref": REF_LLM,
        "bad": [
            "const client = new OpenAI({ apiKey, dangerouslyAllowBrowser: true });\n",
            "const anthropic = new Anthropic({\n  apiKey: key,\n  dangerouslyAllowBrowser: true,\n});\n",
        ],
        "good": [
            "const client = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });\n",
            "const client = new OpenAI({ apiKey, dangerouslyAllowBrowser: false });\n",
            "// dangerouslyAllowBrowser: true would ship the key\n",
        ],
    },
    # ---------------------------------------------------------------- P6 ---
    {
        "id": "js-await-in-loop",
        "rule": "P6",
        "level": "check",
        "langs": JS_TS,
        "check": await_in_loop,
        "excludes": _CONCURRENCY_CAP,
        "max_per_file": 5,
        "message": "Database or HTTP call inside a loop: one round trip per item (N+1)",
        "fix": "one query with IN / include / createMany, then a Map by id; for HTTP a batch endpoint or p-limit with Promise.all",
        "ref": REF,
        "bad": [
            "for (const order of orders) {\n  order.items = await prisma.orderItem.findMany({ where: { orderId: order.id } });\n}\n",
            "for (const id of userIds) {\n  const { rows } = await pool.query('SELECT name FROM users WHERE id = $1', [id]);\n}\n",
            "const full = await Promise.all(\n  orders.map(async (order) => {\n    const user = await prisma.user.findUnique({ where: { id: order.userId } });\n    return { ...order, user };\n  }),\n);\n",
            "for (const [id, qty] of Object.entries(cart)) {\n  const product = await this.productRepository\n    .findOneBy({ id });\n  total += product.price * qty;\n}\n",
            "for (const id of ids) await db.delete(items).where(eq(items.id, id));\n",
            "for (let i = 0; i < users.length; i++) {\n  const res = await axios.get(`${API}/users/${users[i].id}`);\n  out.push(res.data);\n}\n",
        ],
        "good": [
            "const orders = await prisma.order.findMany({ where: { userId }, take: 50, include: { items: true } });\n",
            "for (const batch of chunks) {\n  await prisma.item.createMany({ data: batch });\n}\n",
            "for (;;) {\n  const page = await listOrdersAfter(tenantId, after, 1000);\n  if (page.length === 0) break;\n}\n",
            "for (let attempt = 0; attempt < 3; attempt++) {\n  const res = await fetch(url, { signal });\n  if (res.ok) return res;\n}\n",
            "for (const file of files) {\n  const text = await readFile(file, 'utf8');\n  out.push(text);\n}\n",
            "for (const item of items) {\n  total += item.price;\n}\nawait db.query('UPDATE carts SET total = $1', [total]);\n",
            "const rows = await Promise.all(names.map(async (name) => render(name)));\n",
            "for (const row of rows) {\n  await this.write(event, items.get(row.key)!, row.quantity);\n}\n",
            "for (const key of keys) {\n  const flag = await flagMap.get(key);\n  out.push(flag);\n}\n",
        ],
    },
    # ---------------------------------------------------------------- P7 ---
    {
        "id": "js-unbounded-find",
        "rule": "P7",
        "level": "check",
        "langs": JS_TS,
        "check": unbounded_find,
        "message": "Reads the whole table or collection: no filter and no limit",
        "fix": "add a bound: findMany({ take: 50, cursor, orderBy: { id: 'asc' } }), Model.find().sort({ _id: 1 }).limit(50)",
        "ref": "references/data-access.md",
        "bad": [
            "const users = await prisma.user.findMany();\n",
            "const posts = await prisma.post.findMany({\n  include: { author: true },\n  orderBy: { createdAt: 'desc' },\n});\n",
            "const products = await Product.find({}).sort({ createdAt: -1 });\nres.json(products);\n",
            "return this.userRepository.find();\n",
        ],
        "good": [
            "const users = await prisma.user.findMany({ take: 50, orderBy: { id: 'asc' } });\n",
            "const orders = await prisma.order.findMany({ where: { userId } });\n",
            "const products = await Product.find({})\n  .sort({ _id: 1 })\n  .limit(50);\n",
            "const posts = await prisma.post.findMany(args);\n",
            "return this.usersService.findAll();\n",
            "return this.roleRepository.findAll();\n",
        ],
    },
    # ---------------------------------------------------------------- P9 ---
    {
        "id": "js-foreach-async",
        "rule": "P9",
        "level": "fix",
        "langs": JS_ALL,
        "view": "nostr",
        "multiline": r"\.forEach\s*\(\s*async\b",
        "message": "forEach(async ...) does not wait: all items start at once, and a rejection goes unhandled",
        "fix": "for (const x of xs) { await f(x) }, or await Promise.all(xs.map((x) => limit(() => f(x)))) with p-limit",
        "ref": REF,
        "bad": [
            "items.forEach(async (item) => {\n  await save(item);\n});\n",
            "users.forEach(async function (u) { await notify(u); });\n",
            "await ids.forEach(\n  async (id) => {\n    await remove(id);\n  },\n);\n",
        ],
        "good": [
            "await saveMany(items);\n",
            "const limit = pLimit(8);\nawait Promise.allSettled(users.map((u) => limit(() => notify(u))));\n",
            "items.forEach((item) => counts.set(item.id, item.qty));\n",
            "items.forEach(asyncHandler);\n",
            "// items.forEach(async (item) => save(item))\n",
        ],
    },
    {
        "id": "js-sync-in-handler",
        "rule": "P9",
        "level": "check",
        "langs": JS_TS,
        "check": sync_in_handler,
        "max_per_file": 5,
        "message": "Synchronous I/O or crypto in a request handler or async function: it blocks the event loop",
        "fix": "the async form: fs/promises readFile, execFile, await bcrypt.compare, promisify(scrypt); CPU work in a worker (piscina)",
        "ref": REF,
        "bad": [
            "app.get('/report', (req, res) => {\n  const data = fs.readFileSync(reportPath, 'utf8');\n  res.send(data);\n});\n",
            "async function verifyLogin(password: string, salt: Buffer) {\n  return crypto.scryptSync(password, salt, 64);\n}\n",
            "@Injectable()\nexport class AuthService {\n  async login(dto: LoginDto) {\n    const ok = bcrypt.compareSync(dto.password, user.hash);\n    return ok;\n  }\n}\n",
            "exports.download = (req: Request, res: Response): void => {\n  res.json(JSON.parse(fs.readFileSync(FILE, 'utf8')));\n};\n",
            "class ReportController {\n  show(req, res) {\n    const html = fs.readFileSync('report.html');\n    res.end(html);\n  }\n}\n",
        ],
        "good": [
            "app.get('/report', async (req, res) => {\n  const data = await fs.promises.readFile(reportPath, 'utf8');\n  res.type('text/plain').send(data);\n});\n",
            "const config = JSON.parse(fs.readFileSync('./config.json', 'utf8'));\n",
            "const text = cache.get(name, () => {\n  return fs.readFileSync(name, 'utf8');\n});\n",
            "async function build() {\n  const src = fs.readFileSync('in.css', 'utf8');\n  return src;\n}\n",
        ],
    },
    # --------------------------------------------------------------- P11 ---
    {
        "id": "js-fetch-no-timeout",
        "rule": "P11",
        "level": "check",
        "langs": JS_TS,
        "check": fetch_no_timeout,
        "max_per_file": 5,
        "message": "fetch() without a signal: no total time limit when the other side stalls",
        "fix": "fetch(url, { signal: AbortSignal.timeout(5000) }); with a caller's signal: AbortSignal.any([signal, AbortSignal.timeout(5000)])",
        "ref": REF,
        "bad": [
            "const res = await fetch('https://api.example.com/orders');\n",
            "const res = await fetch(url, {\n  method: 'POST',\n  body: JSON.stringify(payload),\n});\n",
            "return globalThis.fetch(`${BASE}/items`, { headers });\n",
        ],
        "good": [
            "const res = await fetch('https://api.example.com/orders', { signal: AbortSignal.timeout(5_000) });\n",
            "const res = await fetch(url, { method: 'POST', body, signal: controller.signal });\n",
            "const res = await fetch(url, requestInit);\n",
            "class Client {\n  fetch(...args: unknown[]) { return args; }\n}\n",
            "event.respondWith(fetch(event.request));\n",
            "const blob = await (await fetch(dataUrl)).blob();\n",
            "const wasm = await fetch(new URL('./mod.wasm', import.meta.url));\n",
            "const rows = await repo.fetch(query);\n",
        ],
    },
    {
        "id": "js-axios-no-timeout",
        "rule": "P11",
        "level": "check",
        "langs": JS_TS,
        "check": axios_no_timeout,
        "requires": r"['\"]axios['\"]",
        "excludes": r"\btimeout\b|\bsignal\s*:",
        "message": "axios used in a file that sets no timeout: axios waits forever by default",
        "fix": "const http = axios.create({ baseURL, timeout: 5000 }) once, and use that client everywhere",
        "ref": REF,
        "bad": [
            "import axios from 'axios';\nconst { data } = await axios.get(`${API}/orders`);\n",
            "import axios from 'axios';\nexport const http = axios.create({\n  baseURL: env.API_URL,\n});\n",
            "const axios = require('axios');\nconst r = await axios({ method: 'post', url, data });\n",
        ],
        "good": [
            "import axios from 'axios';\nexport const http = axios.create({ baseURL: env.API_URL, timeout: 5000 });\n",
            "import axios from 'axios';\nconst { data } = await axios.get(url, { timeout: 3000 });\n",
            "import axios from 'axios';\nif (axios.isAxiosError(err)) report(err);\n",
            "import type { AxiosInstance } from 'axios';\nexport const f = (http: AxiosInstance) => http.get('/x');\n",
        ],
    },
    # --------------------------------------------------------------- P15 ---
    {
        "id": "js-useeffect-no-deps",
        "rule": "P15",
        "level": "check",
        "langs": JS_TS,
        "check": useeffect_no_deps,
        "message": "useEffect() without a dependency array sets state or fetches: runs on every render and can loop",
        "fix": "pass the dependency array: useEffect(() => { ... }, [dep1, dep2]), or [] to run once after mount",
        "ref": REF_CLIENT,
        "bad": [
            "useEffect(() => {\n  fetch('/api/me', { signal }).then((r) => r.json()).then(setUser);\n});\n",
            "React.useEffect(() => {\n  setCount(items.length);\n});\n",
            "useEffect(() => {\n  axios.get('/api/items', { timeout: 5000 }).then((r) => setItems(r.data));\n});\n",
        ],
        "good": [
            "useEffect(() => {\n  fetch('/api/me', { signal }).then((r) => r.json()).then(setUser);\n}, [signal]);\n",
            "useEffect(() => {\n  document.title = pageTitle;\n});\n",
            "useEffect(() => {\n  const t = setTimeout(measure, 0);\n  return () => clearTimeout(t);\n});\n",
            "useEffect(() => {\n  ref.current.setAttribute('data-ready', '1');\n});\n",
        ],
    },
]
