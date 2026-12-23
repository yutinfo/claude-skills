#!/usr/bin/env python3
"""SQL tripwires for self_check.py (language key: sql).

Contract: scripts/tripwires/README.md.
Test this pack alone:
  python3 scripts/self_check.py --self-test --pack sql
Exit codes (through the engine): 0 = clean, 1 = FIX findings, 2 = usage / I/O error.

Most rules read statements, not lines: _model(ctx) splits the file once into
statements (also inside $$ bodies), and lists the tables that the file creates
with their columns, and the actions of every ALTER TABLE.
"""
from __future__ import annotations

import re

REF = "references/data-access.md"

# ---------------------------------------------------------------------------
# A small SQL reader. Tolerant: what it cannot decide it leaves out.
# ---------------------------------------------------------------------------

_I = re.I
_PG = re.compile(
    r"\b(?:timestamptz|jsonb|bytea|bigserial|smallserial|serial|plpgsql|pg_catalog|pg_trgm|gin_trgm_ops|gen_random_uuid"
    r"|uuidv7|tsvector|citext|inet|cidr|int4range|tstzrange|CONCURRENTLY|BYPASSRLS|NOCREATEROLE|NOSUPERUSER"
    r"|ROW\s+LEVEL\s+SECURITY|VALIDATE\s+CONSTRAINT|NOT\s+VALID|current_setting)\b"
    r"|\b(?:text|uuid|int|bigint)\[\]|::[a-z_]|\$[a-z_]*\$"
    r"|\bUSING\s+(?:GIN|GIST|BRIN|SPGIST)\b|\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?ONLY\b"
    r"|\bSET\s+(?:LOCAL\s+)?(?:lock_timeout|statement_timeout|search_path)\b"
    r"|\bGENERATED\s+(?:ALWAYS|BY\s+DEFAULT)\s+AS\s+IDENTITY\b", _I)
_MYSQL = re.compile(
    r"\b(?:AUTO_INCREMENT|ENGINE\s*=\s*\w+|ALGORITHM\s*=\s*(?:INSTANT|INPLACE|COPY)|UNSIGNED|TINYINT|MEDIUMINT|LONGTEXT|utf8mb4)\b|`", _I)
_SQLITE = re.compile(r"\b(?:AUTOINCREMENT|WITHOUT\s+ROWID|PRAGMA|sqlite_master)\b", _I)
_TSQL = re.compile(r"\b(?:NVARCHAR|DATETIME2|UNIQUEIDENTIFIER|sp_executesql)\b|\bIDENTITY\s*\(|^[ \t]*GO[ \t]*$|\[dbo\]|\bdbo\.", _I | re.M)

_NAME = r"(?:[\"`\[]?[\w$]+[\"`\]]?[ \t]*\.[ \t]*){0,2}(?:\"[^\"\n]{1,80}\"|`[^`\n]{1,80}`|\[[^\]\n]{1,80}\]|[A-Za-z_#@][\w$#]*)"
_BREAK = re.compile(r";|\$[A-Za-z_]*\$|^[ \t]*GO[ \t]*$", _I | re.M)
_NEXT = re.compile(
    r"\b(?:BEGIN|THEN|ELSE|LOOP|ATOMIC|AS)\s+(?=(?:UPDATE|DELETE|INSERT|EXEC|EXECUTE|ALTER|DROP|TRUNCATE|RETURN|PREPARE|SET)\b|SELECT\s+@|\w+\s*:=)"
    r"|\n[ \t]*(?=SET\s+@\w+\s*\+?=|EXEC(?:UTE)?\s*\(\s*@)", _I)
_MATCHED = re.compile(r"\bWHEN\s+(?:NOT\s+)?MATCHED\b", _I)
_CREATE = re.compile(
    r"^\s*CREATE\s+(?:OR\s+REPLACE\s+)?((?:GLOBAL\s+|LOCAL\s+)?(?:TEMP|TEMPORARY)\s+|UNLOGGED\s+)?(?:FOREIGN\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(" + _NAME + ")", _I)
_CREATE_ANY = re.compile(
    r"\bCREATE\s+(?:OR\s+REPLACE\s+)?(?:TEMP\s+|TEMPORARY\s+|UNLOGGED\s+)?(?:TABLE|MATERIALIZED\s+VIEW)\s+(?:IF\s+NOT\s+EXISTS\s+)?(" + _NAME + ")", _I)
_ALTER = re.compile(r"^\s*ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?(" + _NAME + r")\s+", _I)
_DOWN_LINE = re.compile(
    r"^[ \t]*(?:--|#|/\*)[ \t+@-]*(?:goose[ \t]+down|(?:db)?migrate:?[ \t]*down|migration[ \t]+down|(?:migrate[ \t]+)?down(?:[ \t]+migration)?|rollback|revert|undo)\b[ \t:*/-]*$", _I)
_UP_LINE = re.compile(r"^[ \t]*(?:--|#|/\*)[ \t+@-]*(?:goose[ \t]+up|(?:db)?migrate:?[ \t]*up|(?:migrate[ \t]+)?up(?:[ \t]+migration)?)\b[ \t:*/-]*$", _I)
_DOWN_PATH = re.compile(r"(?:^|[/._-])(?:down|rollback|rollbacks|revert|undo)(?:[/._-]|$)", _I)
_BULK_PATH = re.compile(
    r"(?:^|[/._-])(?:neutrali[sz]e|anonymi[sz]e|sanitize|seeds?|seeders?|fixtures?|reset|clean(?:up)?|teardown|truncate|uninstall|drop(?:_?all)?|sandbox|demo)(?:[/._-]|$)", _I)


class _Stmt(object):
    """One statement: code and nostr text, offset in the file, head (offset of the first word)."""
    __slots__ = ("start", "end", "code", "nostr", "body", "down")

    def __init__(self, start, end, code, nostr, body):
        self.start = start
        self.end = end
        self.code = code
        self.nostr = nostr
        self.body = body        # inside a $$ body
        self.down = False       # in the rollback part of a migration


def _ident(name):
    """Last part of a possibly quoted, schema-qualified name, in lower case."""
    return re.sub(r"[\"`\[\]\s]", "", name).rsplit(".", 1)[-1].lower()


def _split(nostr, start, end, sep=","):
    """(start, end) of the parts between separators outside parentheses."""
    out = []
    depth = 0
    at = start
    for m in re.compile(r"[()]|" + re.escape(sep)).finditer(nostr, start, end):
        ch = m.group()
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif depth <= 0:
            out.append((at, m.start()))
            at = m.end()
    out.append((at, end))
    return out


_PARENS = re.compile(r"[()]")


def _close(nostr, at, limit=None):
    """Offset of the parenthesis that closes the one at `at`, or -1."""
    depth = 0
    for m in _PARENS.finditer(nostr, at, len(nostr) if limit is None else min(len(nostr), at + limit)):
        depth += 1 if m.group() == "(" else -1
        if depth == 0:
            return m.start()
    return -1


def _flat(text):
    """The text without the contents of parentheses."""
    out = []
    depth = 0
    at = 0
    for m in _PARENS.finditer(text):
        if depth == 0:
            out.append(text[at:m.start() + 1])
        depth = depth + 1 if m.group() == "(" else max(0, depth - 1)
        at = m.start() if depth == 0 else at
    if depth == 0:
        out.append(text[at:])
    return "".join(out)


class _Table(object):
    __slots__ = ("name", "temp", "items", "stmt", "tail")


class _Model(object):
    def __init__(self, ctx):
        self.code = code = ctx.code
        self.nostr = nostr = ctx.nostr
        self.line_of = ctx.line_of
        self.memo = {}
        self.pg = bool(_PG.search(code))
        self.mysql = not self.pg and bool(_MYSQL.search(code))
        self.sqlite = bool(_SQLITE.search(code))
        self.tsql = not self.pg and not self.mysql and bool(_TSQL.search(code))
        self.down_path = bool(_DOWN_PATH.search(ctx.rel))
        self.bulk_path = bool(_BULK_PATH.search(ctx.rel))
        self.stmts = []
        at = 0
        tag = None
        for m in _BREAK.finditer(nostr):
            t = m.group()
            if t[:1] == "$" and tag not in (None, t):
                continue
            self._add(at, m.start(), tag is not None)
            at = m.end()
            if t[:1] == "$":
                tag = t if tag is None else None
        self._add(at, len(nostr), tag is not None)
        self._mark_down(ctx)
        self.created = {}
        for m in _CREATE_ANY.finditer(code):
            self.created.setdefault(_ident(m.group(1)), m.start())
        self.tables = [t for t in (self._table(s) for s in self.stmts) if t is not None]
        self.temp = set(t.name for t in self.tables if t.temp or t.name.startswith(("#", "tmp", "temp", "_tmp")))
        self.alters = []        # (statement, table, [(start, end) of each action])
        for s in self.stmts:
            m = _ALTER.match(s.code)
            if m:
                self.alters.append((s, _ident(m.group(1)), _split(nostr, s.start + m.end(), s.end)))

    def _add(self, start, end, body):
        nostr = self.nostr
        if not nostr[start:end].strip():
            return
        cuts = [start]
        if not _MATCHED.search(nostr, start, end):
            cuts += [m.end() for m in _NEXT.finditer(nostr, start, end)]
        cuts.append(end)
        for a, b in zip(cuts, cuts[1:]):
            text = nostr[a:b]
            a += len(text) - len(text.lstrip())
            if a < b:
                self.stmts.append(_Stmt(a, b, self.code[a:b], nostr[a:b], body))

    def _mark_down(self, ctx):
        spans = []
        pos = 0
        for ln in ctx.lines:
            if "--" in ln or "#" in ln or "/*" in ln:
                if _DOWN_LINE.match(ln[:200]):
                    spans.append((pos, True))
                elif _UP_LINE.match(ln[:200]):
                    spans.append((pos, False))
            pos += len(ln) + 1
        if self.down_path:
            for s in self.stmts:
                s.down = True
        elif spans:
            k = 0
            cur = False
            for s in self.stmts:
                while k < len(spans) and spans[k][0] <= s.start:
                    cur = spans[k][1]
                    k += 1
                s.down = cur

    def _table(self, s):
        m = _CREATE.match(s.code)
        if m is None:
            return None
        t = _Table()
        t.name = _ident(m.group(2))
        t.temp = bool(m.group(1)) and "unlog" not in m.group(1).lower()
        t.stmt = s
        t.items = []
        a = self.nostr.find("(", s.start + m.end(), s.end)
        if a < 0 or self.nostr[s.start + m.end():a].strip():
            t.tail = s.nostr[m.end():]
            return t
        b = _close(self.nostr, a)
        if b < 0 or b > s.end:
            b = s.end
        t.items = _split(self.nostr, a + 1, b)
        t.tail = self.nostr[b:s.end]
        return t

    def line(self, start):
        """Line of the first character that is not blank at or behind start."""
        n = len(self.nostr)
        while start < n and self.nostr[start] in " \t\r\n":
            start += 1
        return self.line_of(min(start, n - 1))

    def new(self, table):
        """The file itself creates this table: it is empty, or it is a dump."""
        return table in self.created


def _model(ctx):
    m = ctx.__dict__.get("_sql_model")
    if m is None:
        m = ctx._sql_model = _Model(ctx)
    return m


# ---------------------------------------------------------------------------
# S1: dynamic SQL
# ---------------------------------------------------------------------------

_EXEC = re.compile(
    r"\bEXEC(?:UTE)?\s+IMMEDIATE\s+|\bEXEC(?:UTE)?\s+(?:(?:master|sys)?\.{0,2}(?:sys\.)?sp_executesql\s+(?:@stmt\s*=\s*)?)"
    r"|\bEXEC(?:UTE)?\s*(?=[('\s])(?!\s*(?:ON|FUNCTION|PROCEDURE)\b)\s*|\bPREPARE\s+\w+\s+FROM\s+", _I)
_EXEC_END = re.compile(r"\b(?:USING|INTO|LOOP|AT)\b", _I)
_ASSIGN = re.compile(r"^(?:SET\s+|SELECT\s+|DECLARE\s+)?(@?[A-Za-z_]\w*)\s*(?:N?VARCHAR\s*\(\s*\w+\s*\)\s*|text\s*|varchar\s*)?(?::=|\+?=)\s*", _I)
_BARE = re.compile(r"^[@:]?[A-Za-z_]\w*(?:\.\w+)?(?:\[\w+\])?(?:::(?:text|varchar|name))?$")
_WRAPPED = re.compile(r"^(?:COALESCE|LOWER|UPPER|TRIM|BTRIM|LTRIM|RTRIM|ISNULL|IFNULL|REPLACE|CONCAT|ARRAY_TO_STRING|STRING_AGG|CAST|CONVERT)\s*\(", _I)
_QUOTES = re.compile(r"\b(?:quote_ident|quote_literal|quote_nullable|QUOTENAME|QUOTE|format|STRING_ESCAPE|DBMS_ASSERT)\b|::(?:regclass|regproc|int|bigint)", _I)
_NOT_DATA = re.compile(r"^(?:TG_\w+|current_\w+|session_user|chr|char|crlf|newline|nl|null|CONCAT|\w*(?:_quoted|_ident|_literal))$", _I)
_SAFE_TYPE = r"(?:int|integer|bigint|smallint|tinyint|bit|boolean|regclass|regproc|regtype|oid|date|datetime2?|timestamp|timestamptz|uuid|uniqueidentifier|numeric|decimal)\b"


def _is_safe_name(md, name):
    name = name.split("::")[0]
    memo = md.memo.setdefault("safe", {})
    if name not in memo:
        memo[name] = _safe_name(md, name)
    return memo[name]


def _safe_name(md, name):
    """Declared with a type that cannot hold SQL, counted by a loop, or made by a quoting function."""
    if _NOT_DATA.match(name):
        return True
    n = r"(?<!\w)" + re.escape(name)
    return bool(
        re.search(n + r"\s+(?:AS\s+|CONSTANT\s+)?" + _SAFE_TYPE, md.nostr, _I)
        or re.search(r"\bFOR\s+" + re.escape(name) + r"\s+IN\s+(?:REVERSE\s+)?\d", md.nostr, _I)
        or re.search(n + r"\s*(?::=|=)\s*[^;]{0,60}?\b(?:quote_ident|quote_literal|quote_nullable|QUOTENAME|format)\s*\(", md.nostr, _I))


def _operands(md, a, b):
    """(start, end) of the parts of a string concatenation in [a, b)."""
    nostr = md.nostr
    while True:
        text = nostr[a:b]
        a += len(text) - len(text.lstrip())
        b = a + len(nostr[a:b].rstrip())
        if a < b and nostr[a] == "(" and _close(nostr, a) == b - 1:
            a += 1
            b -= 1
            continue
        break
    m = re.match(r"CONCAT\s*(?=\()", nostr[a:b], _I)
    if m and _close(nostr, a + m.end()) == b - 1:
        return _split(nostr, a + m.end() + 1, b - 1)
    parts = _split(nostr, a, b, "||")
    if len(parts) == 1:
        parts = _split(nostr, a, b, "+")
    return parts


def _pasted(md, a, b):
    """Offset of the first operand that puts raw data into the SQL text, or -1."""
    parts = _operands(md, a, b)
    if len(parts) < 2 or not any("'" in md.nostr[x:y] for x, y in parts):
        return -1
    for x, y in parts:
        text = md.nostr[x:y].strip()
        if _BARE.match(text):
            if not _is_safe_name(md, text):
                return x
        elif _WRAPPED.match(text) and not _QUOTES.search(text):
            inner = re.findall(r"[@:]?[A-Za-z_]\w*(?!\w*\s*\()", text[text.index("("):])
            if re.search(r"\bAS\s+" + _SAFE_TYPE, text, _I) or not inner:
                continue
            first = [n for n in inner if not re.match(r"(?:as|n?varchar|text|max|char|n)$", n, _I)]
            if first and not all(_is_safe_name(md, n) for n in first):
                return x
    return -1


def dynamic_exec_concat(ctx):
    """S1: EXECUTE / EXEC / PREPARE of SQL text that data was pasted into."""
    md = _model(ctx)
    if not re.search(r"\b(?:EXEC|EXECUTE|PREPARE)\b", md.nostr, _I):
        return
    ran = set(m.group(1).lower() for m in re.finditer(
        r"\b(?:EXEC(?:UTE)?(?:\s+IMMEDIATE)?(?:\s+(?:sys\.)?sp_executesql)?|PREPARE\s+\w+\s+FROM)\s*\(?\s*(?:@stmt\s*=\s*)?(@?[A-Za-z_]\w*)", md.nostr, _I))
    for s in md.stmts:
        for m in _EXEC.finditer(s.nostr):
            a = s.start + m.end()
            e = _EXEC_END.search(md.nostr, a, s.end)
            b = e.start() if e else s.end
            if "sp_executesql" in m.group().lower():
                b = _split(md.nostr, a, b)[0][1]
            at = _pasted(md, a, b)
            if at >= 0:
                yield md.line(at), None
                break
        else:
            m = _ASSIGN.match(s.nostr)
            if m and m.group(1).lower() in ran:
                at = _pasted(md, s.start + m.end(), s.end)
                if at >= 0:
                    yield md.line(at), None


_FORMAT = re.compile(r"\bformat\s*\(", _I)


def format_percent_s(ctx):
    """S1: EXECUTE format('... %s ...', x): %s pastes the value as it is."""
    md = _model(ctx)
    ran = set(m.group(1).lower() for m in re.finditer(r"\bEXECUTE\s+(\w+)", md.nostr, _I))
    for s in md.stmts:
        m = _ASSIGN.match(s.nostr)
        if not re.search(r"\bEXECUTE\b", s.nostr, _I) and not (m and m.group(1).lower() in ran):
            continue
        for f in _FORMAT.finditer(s.nostr):
            a = s.start + f.end() - 1
            b = _close(md.nostr, a)
            if b < 0:
                continue
            args = _split(md.nostr, a + 1, b)
            spec = re.findall(r"%(?:\d+\$)?-?\d*([sIL%])", md.code[args[0][0]:args[0][1]])
            spec = [c for c in spec if c != "%"]
            if len(spec) != len(args) - 1:
                continue                        # positional or built formats: cannot be matched up
            for c, (x, y) in zip(spec, args[1:]):
                text = md.nostr[x:y].strip()
                if c == "s" and _BARE.match(text) and not _is_safe_name(md, text):
                    yield md.line(x), None
                    break


_OS_COMMAND = (
    r"\bEXEC(?:UTE)?\s+(?:master\s*\.{1,2}\s*)?(?:dbo\s*\.\s*)?xp_cmdshell\b"
    r"|\bsp_configure\s+N?'xp_cmdshell'\s*,\s*1\b"
    r"|\bCOPY\s+[^;]{1,300}\b(?:FROM|TO)\s+PROGRAM\b")


# ---------------------------------------------------------------------------
# S8 / S11 / S19: roles, grants, row-level security
# ---------------------------------------------------------------------------

_GRANT = re.compile(r"\bGRANT\s+([^;]{1,300}?)\s+TO\s+([^;]{1,200})", _I)
_DEFAULTS = re.compile(r"^ALTER\s+DEFAULT\s+PRIVILEGES\b", _I)
_ADMIN = re.compile(r"^[\"'`\[]?(?:postgres|root|sa|\w*(?:owner|admin|migrat|ddl|dba|deploy|superuser|definer)\w*|current_user|session_user|current_role)\b", _I)


def _grants(md):
    for s in md.stmts:
        m = _GRANT.search(s.code) if s.body or _DEFAULTS.match(s.nostr) else _GRANT.match(s.code)
        if m and re.search(r"\bON\b", m.group(1), _I):
            yield s, m, [g.strip() for g in re.split(r"\bWITH\b|\bIDENTIFIED\b", m.group(2), 1, _I)[0].split(",")]


def grant_all(ctx):
    """S19: GRANT ALL ON ... to a role that is not an owner or an admin."""
    md = _model(ctx)
    for s, m, to in _grants(md):
        if not re.match(r"ALL\b", m.group(1), _I) or s.down:
            continue
        if any(re.match(r"PUBLIC\b", g, _I) for g in to) or all(_ADMIN.match(g) for g in to):
            continue
        yield md.line(s.start + m.start()), None


def grant_public(ctx):
    """S19: a grant to every role."""
    md = _model(ctx)
    for s, m, to in _grants(md):
        if any(re.match(r"PUBLIC\b", g, _I) for g in to):
            yield md.line(s.start + m.start()), None


_ROLE_POWER = re.compile(
    r"^(?:CREATE|ALTER)\s+(?:ROLE|USER)\s+(\S+)[^;]{0,300}?\b(SUPERUSER|CREATEROLE|BYPASSRLS)\b"
    r"|^ALTER\s+SERVER\s+ROLE\s+\[?sysadmin\]?\s+ADD\s+MEMBER\s+(\S+)", _I)


def role_excessive(ctx):
    """S19: a role that skips the permission checks."""
    md = _model(ctx)
    for s in md.stmts:
        m = _ROLE_POWER.match(s.nostr)
        if m and not _ADMIN.match(re.sub(r"\s", "", s.code[m.start(1):m.end(1)] if m.group(1) else m.group(3))):
            yield md.line(s.start + (m.start(2) if m.group(2) else 0)), None


_ROLE_PASSWORD = (
    r"\b(?:CREATE|ALTER)\s+(?:ROLE|USER|LOGIN)\b[^;]{1,200}?"
    r"\b(?:PASSWORD\s*=?|IDENTIFIED\s+(?:WITH\s+[\"'`]?\w{1,60}[\"'`]?\s+)?(?:BY|AS)(?:\s+PASSWORD)?)\s*N?(?:'[^'\n]{1,200}'|\"[^\"\n]{1,200}\")"
    r"|\bSET\s+PASSWORD\s+(?:FOR\s+[^;=]{1,100})?=\s*(?:PASSWORD\s*\(\s*)?'[^'\n]{1,200}'")
_PLACEHOLDER = (
    r"(?:PASSWORD\s*=?|BY|AS|=|\()\s*N?[\"'](?:\$\{[^}\n]*\}|\{\{[^\n]{1,80}?\}\}|\{\w*\}|<[^>\n]{1,80}>|\$\(\w+\)|:\w+|%\(?\w*\)?s|@\w+@|__\w+__|\$\w+)[\"']")

_FN = re.compile(r"\b(CREATE|ALTER)\s+(?:OR\s+(?:REPLACE|ALTER)\s+)?(?:FUNCTION|PROCEDURE)\s+(?:IF\s+NOT\s+EXISTS\s+)?(" + _NAME + ")", _I)
_FN_STOP = re.compile(r";|\$[A-Za-z_]*\$")
_DEFINER = re.compile(r"\bSECURITY\s+DEFINER\b", _I)
_PINNED = re.compile(r"\bSET\s+\"?search_path\"?(?:\s|=)", _I)


def _functions(md):
    """(kind, name, start, text of the statement without its $$ body)."""
    nostr = md.nostr
    for m in _FN.finditer(md.code):
        at = m.end()
        text = []
        for _i in range(6):
            e = _FN_STOP.search(nostr, at, at + 20000)
            if e is None:
                text.append((at, min(len(nostr), at + 2000)))
                break
            text.append((at, e.start()))
            if e.group() == ";":
                break
            b = nostr.find(e.group(), e.end())
            if b < 0:
                break
            at = b + len(e.group())
        yield m.group(1).upper(), _ident(m.group(2)), text


def security_definer_no_search_path(ctx):
    """S19: SECURITY DEFINER without a pinned search_path (PostgreSQL)."""
    md = _model(ctx)
    if md.mysql or not _DEFINER.search(md.nostr):
        return
    found = []
    pinned = set()
    for kind, name, text in _functions(md):
        pin = any(_PINNED.search(md.code, a, b) for a, b in text)
        if pin and kind == "ALTER":
            pinned.add(name)
        if pin:
            continue
        for a, b in text:
            m = _DEFINER.search(md.nostr, a, b)
            if m and not re.search(r"(?<!LANGUAGE)\s+SQL\s+$", md.nostr[max(0, m.start() - 24):m.start()], _I):
                found.append((name, m.start()))
                break
    for name, at in found:
        if name not in pinned:
            yield md.line(at), None


_POLICY = re.compile(r"^(?:CREATE|ALTER)\s+POLICY\b", _I)
_OPEN_USING = re.compile(r"\b(?:USING|WITH\s+CHECK)\s*\(\s*\(?\s*(?:true|1\s*=\s*1)\s*\)?\s*\)", _I)
_NO_RLS = re.compile(r"\b(?:DISABLE|NO\s+FORCE)\s+ROW\s+LEVEL\s+SECURITY\b", _I)


def rls_weak(ctx):
    """S8: row-level security off, or a policy that lets every role see or write every row."""
    md = _model(ctx)
    last = {}
    for s, table, actions in md.alters:
        if re.match(r"\s*(?:ENABLE|FORCE)\s+ROW\b", md.nostr[actions[0][0]:actions[0][1]], _I):
            last[table] = s.start
    for s in md.stmts:
        if s.down:
            continue
        m = _NO_RLS.search(s.code)
        if m:
            t = _ALTER.match(s.code)
            if t and last.get(_ident(t.group(1)), 0) > s.start:
                continue                        # lifted for one backfill, then on again
            yield md.line(s.start + m.start()), None
            continue
        if not _POLICY.match(s.code):
            continue
        m = _OPEN_USING.search(s.nostr)
        if m is None or re.search(r"\bAS\s+RESTRICTIVE\b", s.nostr, _I):
            continue
        to = re.search(r"\bTO\s+([\w\", ]{1,200}?)\s*(?:\bUSING\b|\bWITH\b|$)", s.code, _I)
        if to and not re.search(r"\b(?:public|anon|authenticated)\b", to.group(1), _I):
            continue                            # open for one named service role only
        yield md.line(s.start + m.start()), None


# ---------------------------------------------------------------------------
# S9 / S14
# ---------------------------------------------------------------------------

_FAST_HASH = re.compile(r"\b(?:md5|sha1?|sha2|sha224|sha256|sha384|sha512|HASHBYTES|digest|STANDARD_HASH)\s*(?=\()", _I)
_PASS_WORD = re.compile(r"(?<![A-Za-z])(?:password|passwd|pwd|passphrase)(?!_?(?:reset|token|changed|updated|set_at|at\b|policy|id\b))|(?<![A-Za-z0-9])(?:p_|v_|in_|@)?pass\b", _I)
_PASS_TARGET = re.compile(r"(?<![A-Za-z])(?:password|passwd|pwd|passphrase)(?:_?(?:hash|hashed|digest))?[\"`\]]?\s*:?=\s*(?:encode\s*\(\s*|CONVERT\s*\([^()\n]{1,40},\s*|LOWER\s*\(\s*|UPPER\s*\(\s*)*$", _I)
_WEAK_SALT = re.compile(r"\bgen_salt\s*\(\s*'(?:md5|des|xdes)'", _I)


def weak_password_hash(ctx):
    """S9: a password that goes through a fast hash."""
    md = _model(ctx)
    for m in _FAST_HASH.finditer(md.nostr):
        b = _close(md.nostr, m.end(), 400)
        if b < 0:
            continue
        if _PASS_WORD.search(md.nostr, m.end(), b) or _PASS_TARGET.search(md.nostr[max(0, m.start() - 120):m.start()]):
            yield md.line_of(m.start()), None
    for m in _WEAK_SALT.finditer(md.code):
        yield md.line_of(m.start()), None


_FLOAT_COL = re.compile(
    r"(?:^|[\s,(])[\"`\[@]?([A-Za-z_]\w{0,60})[\"`\]]?[ \t]+(?:FLOAT\d?|REAL|DOUBLE(?:[ \t]+PRECISION)?|BINARY_FLOAT|BINARY_DOUBLE)\b(?!\s*\[)", _I | re.M)
_MONEY = frozenset("amount amt price balance total subtotal fee fees cost costs payout refund salary wage revenue tax vat discount deposit commission surcharge tip debit credit".split())
_NOT_MONEY = frozenset(
    "rate ratio percent pct percentage weight score time duration energy distance qty quantity count load hours hour minutes seconds secs ms"
    " bytes size points point volume area length height width depth temperature rainfall memory cpu gpu power kwh calories tokens index factor"
    " avg mean stddev variance probability loss latency lat lng km miles steps runtime usage used samples calls exec elapsed kcal kg cosine query planner".split())


def float_money(ctx):
    """S14: money in a binary floating point column."""
    md = _model(ctx)
    for m in _FLOAT_COL.finditer(md.code):
        words = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", m.group(1)).lower().split("_")
        if _MONEY.intersection(words) and not _NOT_MONEY.intersection(words):
            yield md.line_of(m.start(1)), None


_KEY_COL = re.compile(r"^\s*[\"`\[]?(email|email_address|user_email|slug|idempotency_key|external_id)[\"`\]]?\s+(?:n?(?:var)?char|character|text|citext|uuid|string|bytea|bigint|binary|varbinary)\b", _I)
_LOGIN_COL = re.compile(r"^\s*[\"`\[]?(?:issuer|subject|sub|provider\w*|oidc\w*|firebase_uid|google_\w+|line_user\w*|user_?name|login)[\"`\]]?\s", _I)
_PEOPLE = re.compile(r"(?:^|_)(?:users?|accounts?|members?|customers?|identit(?:y|ies)|logins?|people|persons?|profiles?|admins?|subscribers?|staff|employees?)$", _I)
_COPY_TABLE = re.compile(r"(?:^|_)(?:logs?|history|histories|audits?|events?|archives?|archived|staging|stg|import|imports|queue|outbox|snapshots?|versions?|attempts?|invit\w*|deliver\w*|backup)(?:_|$)", _I)


def missing_unique_key(ctx):
    """S14: a natural key that the database does not keep unique."""
    md = _model(ctx)
    cols = []
    other = set()           # rows are identified by an identity provider or a user name: email is contact data
    for t in md.tables:
        if any(_LOGIN_COL.match(md.code[a:b]) for a, b in t.items):
            other.add(t.name)
        if not t.temp:
            cols += [(t.name, a, b) for a, b in t.items]
    for s, table, actions in md.alters:
        for a, b in actions:
            m = _ADD_COLUMN.match(md.code[a:b])
            if m and not s.down:
                cols.append((table, a + m.start(1), b))
    for table, a, b in cols:
        m = _KEY_COL.match(md.code[a:b])
        if m is None or _COPY_TABLE.search(table) or re.search(r"\b(?:UNIQUE|PRIMARY\s+KEY|REFERENCES)\b", md.nostr[a:b], _I):
            continue
        col = m.group(1).lower()
        if "email" in col and (table in other or not _PEOPLE.search(table)):
            continue
        if not _unique_on(md, table, col):
            yield md.line(a), "Column %s of %s has no UNIQUE constraint or index here: two requests can insert it twice" % (col, table[:30])


def _unique_on(md, table, col):
    """A UNIQUE constraint or index in a statement that names the table covers the column."""
    memo = md.memo.setdefault("unique", {})
    if (table, col) not in memo:
        if "" not in memo:
            memo[""] = [s for s in md.stmts if re.search(r"\b(?:UNIQUE|PRIMARY\s+KEY)\b", s.nostr, _I)]
        rx = re.compile(r"\b(?:UNIQUE|PRIMARY\s+KEY)\b[^;]{0,300}?\([^;]{0,200}?\b" + re.escape(col) + r"\b", _I)
        name = re.compile(r"\b" + re.escape(table) + r"\b", _I)
        memo[(table, col)] = any(name.search(s.code) and rx.search(s.code) for s in memo[""])
    return memo[(table, col)]


# ---------------------------------------------------------------------------
# P7: migrations
# ---------------------------------------------------------------------------

_ADD_COLUMN = re.compile(
    r"^\s*ADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?(?!(?:CONSTRAINT|CHECK|FOREIGN|PRIMARY|UNIQUE|INDEX|KEY|FULLTEXT|SPATIAL|PARTITION|VALUE|GENERATED|PERIOD)\b)"
    r"([\"`\[]?\w+[\"`\]]?)\s+(?=\w|\()", _I)
_INDEX = re.compile(
    r"^CREATE\s+(?:UNIQUE\s+)?INDEX\s+(CONCURRENTLY\s+)?(?:IF\s+NOT\s+EXISTS\s+)?(?:(?!ON\b)" + _NAME + r"\s+)?ON\s+(ONLY\s+)?(" + _NAME + ")", _I)
_ADD_UNIQUE = re.compile(r"^\s*ADD\s+(?:CONSTRAINT\s+\S+\s+)?(?:UNIQUE|PRIMARY\s+KEY)\s*(?:NULLS\s+NOT\s+DISTINCT\s*)?\(", _I)


def pg_index_not_concurrent(ctx):
    """P7: an index build that blocks writes on a table that exists already."""
    md = _model(ctx)
    if not md.pg:
        return
    for s in md.stmts:
        m = _INDEX.match(s.code)
        if m and not m.group(1) and not m.group(2) and not s.down and not md.new(_ident(m.group(3))):
            yield md.line(s.start), None
    for s, table, actions in md.alters:
        for a, b in actions:
            if _ADD_UNIQUE.match(md.code[a:b]) and not s.down and not md.new(table):
                yield md.line(a), "ADD UNIQUE / PRIMARY KEY builds its index while reads and writes of the table wait"


def pg_constraint_not_valid(ctx):
    """P7: a constraint that is checked against all rows under a lock."""
    md = _model(ctx)
    if not md.pg:
        return
    for s, table, actions in md.alters:
        if s.down or md.new(table):
            continue
        for a, b in actions:
            if re.match(r"\s*ADD\s+(?:CONSTRAINT\s+\S+\s+)?(?:FOREIGN\s+KEY|CHECK)\b", md.code[a:b], _I) \
                    and not re.search(r"\bNOT\s+VALID\b", md.nostr[a:b], _I):
                yield md.line(a), None


_FILLED = re.compile(r"\b(?:DEFAULT|GENERATED|IDENTITY|AUTO_INCREMENT|AS)\b|\b(?:BIG|SMALL)?SERIAL\b|\bROWVERSION\b", _I)


def add_column_not_null(ctx):
    """P7: ADD COLUMN ... NOT NULL with nothing to put into the rows that exist."""
    md = _model(ctx)
    emptied = set(_ident(m.group(1)) for s in md.stmts for m in [_EMPTIES.match(s.code)] if m)
    for s, table, actions in md.alters:
        if md.new(table) or table in emptied or s.down:
            continue
        for a, b in actions:
            text = _flat(md.nostr[a:b])
            if _ADD_COLUMN.match(md.code[a:b]) and re.search(r"\bNOT\s+NULL\b", text, _I) and not _FILLED.search(text):
                yield md.line(a), None


_EMPTIES = re.compile(r"^(?:TRUNCATE(?:\s+TABLE)?|DELETE\s+FROM)\s+(?:ONLY\s+)?(" + _NAME + r")\s*(?:CASCADE|RESTART\s+IDENTITY|$)", _I)
_SET_NOT_NULL = re.compile(r"^\s*ALTER\s+(?:COLUMN\s+)?([\"`]?\w+[\"`]?)\s+SET\s+NOT\s+NULL\b", _I)


def set_not_null(ctx):
    """P7: SET NOT NULL reads the whole table under ACCESS EXCLUSIVE."""
    md = _model(ctx)
    if re.search(r"\bVALIDATE\s+CONSTRAINT\b|\bIS\s+NOT\s+NULL\b[^;]{0,60}\bNOT\s+VALID\b", md.nostr, _I):
        return
    for s, table, actions in md.alters:
        if md.new(table) or s.down:
            continue
        for a, b in actions:
            if _SET_NOT_NULL.match(md.code[a:b]):
                yield md.line(a), None


_TYPE = re.compile(r"^\s*ALTER\s+(?:COLUMN\s+)?[\"`]?\w+[\"`]?\s+(?:SET\s+DATA\s+)?TYPE\s+([\w ]{1,40}\(?)", _I)


def alter_column_type(ctx):
    """P7: a type change that rewrites the table."""
    md = _model(ctx)
    for s, table, actions in md.alters:
        if md.new(table) or s.down:
            continue
        for a, b in actions:
            m = _TYPE.match(md.code[a:b])
            if m and not re.match(r"(?:text|varchar|character\s+varying)\s*(?:USING\b|COLLATE\b|$)", m.group(1).strip(), _I):
                yield md.line(a), None


_DROP_TABLE = re.compile(r"^DROP\s+(TEMP(?:ORARY)?\s+)?TABLE\s+(?:IF\s+EXISTS\s+)?([^;]{1,400})", _I)
_DROP_COL = re.compile(
    r"^\s*DROP\s+(?:COLUMN\s+)?(?:IF\s+EXISTS\s+)?"
    r"(?!(?:CONSTRAINT|INDEX|KEY|PRIMARY|FOREIGN|CHECK|DEFAULT|NOT|RULE|TRIGGER|EXPRESSION|IDENTITY|PARTITION|PERIOD|SYSTEM)\b)([\"`\[]?\w+)", _I)
_RENAME = re.compile(r"^\s*RENAME\s+(?!(?:CONSTRAINT|INDEX|KEY)\b)(?:COLUMN\s+)?(?:(TO|AS)\s+(" + _NAME + r")|([\"`\[]?\w+))", _I)
_CHANGE = re.compile(r"^\s*CHANGE\s+(?:COLUMN\s+)?([\"`]?\w+[\"`]?)\s+([\"`]?\w+[\"`]?)\s", _I)


def destructive_ddl(ctx):
    """P7: a table or column that running code still uses goes away."""
    md = _model(ctx)
    if md.bulk_path:
        return
    renamed = set()
    added = set()
    for s, table, actions in md.alters:
        for a, b in actions:
            m = _RENAME.match(md.code[a:b])
            if m and m.group(1):
                renamed.add(_ident(m.group(2)))
            m = _ADD_COLUMN.match(md.code[a:b])
            if m:
                added.add((table, _ident(m.group(1))))
    for s in md.stmts:
        m = _DROP_TABLE.match(s.code)
        if m is None or s.down or m.group(1):
            continue
        names = [_ident(re.sub(r"\s+(?:CASCADE|RESTRICT)\b.*", "", x, 0, _I | re.S)) for x in m.group(2).split(",")]
        if any(not (md.new(n) or n in renamed or re.match(r"#|_?te?mp_|.*(?:_te?mp|_old|_bak|_backup)$", n)) for n in names):
            yield md.line(s.start), "DROP TABLE: instances of the old release that still run lose the table, and the data is gone"
    for s, table, actions in md.alters:
        if s.down or md.new(table) or re.match(r"#|_?te?mp_", table):
            continue
        for a, b in actions:
            text = md.code[a:b]
            m = _DROP_COL.match(text)
            c = _CHANGE.match(text)
            if (m and (table, _ident(m.group(1))) not in added) or _RENAME.match(text) \
                    or (c and _ident(c.group(1)) != _ident(c.group(2))):
                yield md.line(a), None
                break


_TX_OPEN = re.compile(r"^(?:BEGIN|START\s+TRANSACTION)(?:\s+(?:WORK|TRANSACTION|ISOLATION|READ)\b[^;]*)?\s*$", _I)
_TX_END = re.compile(r"^(?:COMMIT|ROLLBACK|END)(?:\s+(?:WORK|TRANSACTION))?\s*$", _I)
_NO_TX = re.compile(r"^(?:(?:CREATE\s+(?:UNIQUE\s+)?|DROP\s+)INDEX\s+CONCURRENTLY|REINDEX\s+[^;]{0,80}\bCONCURRENTLY|VACUUM|CREATE\s+DATABASE|ALTER\s+SYSTEM)\b", _I)


def concurrently_in_transaction(ctx):
    """P7: a command that PostgreSQL refuses inside BEGIN ... COMMIT."""
    md = _model(ctx)
    if not md.pg:
        return
    open_tx = False
    for s in md.stmts:
        if s.body:
            continue
        if _TX_OPEN.match(s.nostr):
            open_tx = True
        elif _TX_END.match(s.nostr):
            open_tx = False
        elif open_tx and _NO_TX.match(s.nostr):
            yield md.line(s.start), None


_LOCKING = re.compile(
    r"^(?:VACUUM\s+(?:\(\s*[^()]{0,60}\bFULL\b|FULL\b)|CLUSTER\s+(?:VERBOSE\s+)?[\"\w.]+\s+USING\b"
    r"|REINDEX\s+(?:\([^()]{0,80}\)\s*)?(?:TABLE|INDEX|SCHEMA|DATABASE)\s+(?!CONCURRENTLY\b)(" + _NAME + r")"
    r"|REFRESH\s+MATERIALIZED\s+VIEW\s+(?!CONCURRENTLY\b)(" + _NAME + "))", _I)


def exclusive_maintenance(ctx):
    """P7: maintenance commands that lock readers or writers out."""
    md = _model(ctx)
    for s in md.stmts:
        m = _LOCKING.match(s.code)
        if m and not (m.group(2) and md.new(_ident(m.group(2)))) and not re.search(r"\bWITH\s+NO\s+DATA\b", s.nostr, _I):
            yield md.line(s.start), None


# ---------------------------------------------------------------------------
# P6 / P7: statements
# ---------------------------------------------------------------------------

_CTE = re.compile(r"^WITH\s+(?:RECURSIVE\s+)?", _I)
_CTE_NAME = re.compile(r"(?:\bWITH\s+(?:RECURSIVE\s+)?|,\s*)([\"\w]+)\s*(?:\([^()]{0,300}\)\s*)?AS\s+(?:NOT\s+MATERIALIZED\s+|MATERIALIZED\s+)?\(", _I)


def _main(md, s):
    """Offset of the main statement behind WITH ... AS (...)."""
    m = _CTE.match(s.nostr)
    if m is None:
        return s.start
    at = s.start + m.end()
    for _i in range(200):
        a = md.nostr.find("(", at, s.end)
        if a < 0:
            return s.start
        b = _close(md.nostr, a)
        if b < 0 or b >= s.end:
            return s.start
        rest = re.compile(r"\s*(?:,|(AS\b\s*(?:NOT\s+)?(?:MATERIALIZED\s*)?\())?", _I).match(md.nostr, b + 1, s.end)
        text = rest.group().strip()
        if not text:
            return rest.end()
        at = rest.end() - 1 if rest.group(1) else rest.end()
    return s.start


_UPDATE = re.compile(r"\s{0,20}UPDATE\s+(?:LOW_PRIORITY\s+|IGNORE\s+|ONLY\s+)?(" + _NAME + r")\s+(?:(?:AS\s+)?(?!SET\b)\w+\s+)?SET\b", _I)
_DELETE = re.compile(r"\s{0,20}DELETE\s+(?:FROM\s+)?(?:ONLY\s+)?(" + _NAME + r")(?=\s|$)", _I)
_SCOPED = re.compile(r"\b(?:WHERE|LIMIT|JOIN|TOP|USING|CURRENT\s+OF)\b", _I)


def unscoped_delete(ctx):
    """P7: DELETE without WHERE."""
    md = _model(ctx)
    if md.bulk_path:
        return
    for s in md.stmts:
        a = _main(md, s)
        m = _DELETE.match(md.code, a, s.end)
        if m is None or s.down or _SCOPED.search(md.nostr, a, s.end):
            continue
        name = _ident(m.group(1))
        if name in ("from", "top") or name in md.temp or md.new(name) or re.match(r"#|_?te?mp_", name):
            continue
        yield md.line(a), None


def unscoped_update(ctx):
    """P7: UPDATE without WHERE that is not the backfill of a column added here."""
    md = _model(ctx)
    if md.bulk_path:
        return
    added = set()
    for _s, table, actions in md.alters:
        for x, y in actions:
            m = _ADD_COLUMN.match(md.code[x:y]) or _CHANGE.match(md.code[x:y])
            if m:
                added.add((table, _ident(m.group(m.lastindex))))
    for s in md.stmts:
        a = _main(md, s)
        m = _UPDATE.match(md.code, a, s.end)
        if m is None or s.down or _SCOPED.search(md.nostr, a, s.end):
            continue
        name = _ident(m.group(1))
        if name in md.temp or md.new(name):
            continue
        cols = [re.match(r"\s*(?:\w+\.)?([\"`\[]?\w+)", md.code[x:y]) for x, y in _split(md.nostr, m.end(), s.end)]
        if cols and all(c and (name, _ident(c.group(1))) in added for c in cols):
            continue
        yield md.line(a), None


_STAR = re.compile(r"\bSELECT\s+(?:DISTINCT\s+|ALL\s+|TOP\s+\(?\d+\)?\s+)?(?:([\"`\w]+)\.)?\*\s*(?:,[^;()]{0,200}?)?(FROM\b\s*(" + _NAME + r")?\s*(\()?|INTO\b)?", _I)


def select_star(ctx):
    """P6: SELECT * from a table (not from a subquery, a CTE or a function)."""
    md = _model(ctx)
    for s in md.stmts:
        if re.match(r"(?:CREATE\s+(?:\w+\s+){0,2}TABLE|EXPLAIN)\b", s.nostr, _I) or not re.search(r"\bSELECT\b", s.nostr, _I):
            continue
        ctes = set(_ident(m.group(1)) for m in _CTE_NAME.finditer(s.code))
        for m in _STAR.finditer(s.code):
            if s.nostr[m.start():m.start() + 6].upper() != "SELECT" or not (m.group(2) or m.group(1)):
                continue
            if (m.group(2) or "").upper().startswith("INTO") or m.group(4) or (m.group(2) and not m.group(3)):
                continue
            if m.group(3) and (_ident(m.group(3)) in ctes or re.match(r"(?:pg_|information_schema\b|sqlite_|sys\.)", m.group(3), _I)):
                continue
            if re.search(r"\b(?:EXISTS|PERFORM)\s*\(?\s*$", s.nostr[max(0, m.start() - 20):m.start()], _I):
                continue
            yield md.line_of(s.start + m.start()), None


_LIKE = re.compile(r"\bI?LIKE\s+(?:(?:LOWER|UPPER)\s*\(\s*)?(?:N?E?'%(?=[^'\n]*[^%'\n])|N?'%'\s*(?:\|\||\+)|CONCAT\s*\(\s*N?'%)", _I)
_CATALOG = re.compile(r"\b(?:information_schema|pg_\w+|sqlite_master|sqlite_schema|sys\.\w+)\b", _I)


def like_leading_wildcard(ctx):
    """P7: LIKE '%x' as a filter on a table."""
    md = _model(ctx)
    if re.search(r"\b(?:gin_trgm_ops|gist_trgm_ops)\b", md.code, _I):
        return
    for s in md.stmts:
        for m in _LIKE.finditer(s.code):
            if s.nostr[m.start()] not in "iIlL" or _CATALOG.search(s.code):
                continue
            before = s.nostr[:m.start()]
            if not re.search(r"\b(?:WHERE|AND|OR|ON|HAVING)\b(?![\s\S]*\b(?:WHEN|IF|CHECK)\b)", before[-400:], _I):
                continue                        # CASE WHEN x LIKE ..., CHECK (x LIKE ...)
            if not re.search(r"\b(?:FROM|UPDATE|JOIN|DELETE)\b", before, _I):
                continue
            yield md.line_of(s.start + m.start()), None


_RANDOM = re.compile(r"\bORDER\s+BY\s+(?:RANDOM|RAND|NEWID|gen_random_uuid|DBMS_RANDOM\.VALUE)\b", _I)


def order_by_random(ctx):
    """P7: sort of the whole result by a random value."""
    md = _model(ctx)
    for s in md.stmts:
        m = _RANDOM.search(s.nostr)
        if m and not re.search(r"\bTABLESAMPLE\b", s.nostr, _I):
            yield md.line_of(s.start + m.start()), None


def _required(md):
    """Columns that a CREATE TABLE of the file declares NOT NULL or PRIMARY KEY."""
    got = md.memo.get("required")
    if got is None:
        got = md.memo["required"] = set()
        for t in md.tables:
            for a, b in t.items:
                m = re.match(r"\s*([\"`\[]?\w+)", md.code[a:b])
                if m and re.search(r"\b(?:NOT\s+NULL|PRIMARY\s+KEY)\b", md.nostr[a:b], _I):
                    got.add(_ident(m.group(1)))
    return got


_NOT_IN = re.compile(r"\bNOT\s+IN\s*(\()\s*SELECT\s+(?:DISTINCT\s+)?([\"`\w.]+)", _I)


def not_in_subquery(ctx):
    """P7: NOT IN over a column that can hold NULL."""
    md = _model(ctx)
    for m in _NOT_IN.finditer(md.code):
        if md.nostr[m.start():m.start() + 3].upper() != "NOT":
            continue
        b = _close(md.nostr, m.start(1), 4000)
        inner = md.code[m.start(1):b if b > 0 else m.end() + 400]
        col = _ident(m.group(2))
        if col in ("id", "min", "max") or re.search(r"\bIS\s+NOT\s+NULL\b|\bCOALESCE\b", inner, _I) or _CATALOG.search(inner):
            continue
        if col in _required(md):
            continue
        yield md.line_of(m.start()), None


_REF_COL = re.compile(r"^\s*([\"`\[]?\w+[\"`\]]?)\s+[^;]{1,300}?\bREFERENCES\b", _I)
_REF_ITEM = re.compile(r"^\s*(?:CONSTRAINT\s+\S+\s+)?FOREIGN\s+KEY\s*(?:\w+\s*)?\(([^()]{1,300})\)", _I)
_KEY_ITEM = re.compile(r"^\s*(?:CONSTRAINT\s+\S+\s+)?(?:PRIMARY\s+KEY|UNIQUE(?:\s+NULLS\s+NOT\s+DISTINCT)?|(?:UNIQUE\s+)?(?:KEY|INDEX))\s*(?:[\"`\w]+\s*)?\(([^;]{1,300})\)", _I)
_INDEX_COLS = re.compile(r"\s{0,20}(?:USING\s+\w+\s*)?\(([^;]{1,400})", _I)
_TENANT = frozenset("tenant_id org_id organization_id workspace_id account_id shop_id company_id project_id".split())
_AUDIT = re.compile(r"_by(?:_\w*id)?$|_code$|^currency|_type(?:_id)?$|^status(?:_id)?$|^country(?:_id)?$|^language(?:_id)?$", _I)


def _cols(text):
    return [_ident(re.split(r"[\s()]", c.strip(), 1)[0]) for c in text.split(",") if c.strip()]


def fk_no_index(ctx):
    """P7: PostgreSQL does not index the referencing side of a foreign key."""
    md = _model(ctx)
    if md.mysql or not re.search(r"\bREFERENCES\b", md.nostr, _I):
        return
    keys = {}
    refs = {}

    def item(table, a, b):
        text = md.code[a:b]
        flat = md.nostr[a:b]
        m = _KEY_ITEM.match(text)
        if m:
            keys.setdefault(table, []).append(_cols(m.group(1)))
            return
        m = _REF_ITEM.match(text)
        if m:
            refs.setdefault(table, []).append((a, _cols(m.group(1))))
            return
        m = _REF_COL.match(text)
        if m and not re.match(r"\s*(?:CONSTRAINT|CHECK|EXCLUDE|LIKE)\b", text, _I):
            col = [_ident(m.group(1))]
            if re.search(r"\b(?:PRIMARY\s+KEY|UNIQUE)\b", flat, _I):
                keys.setdefault(table, []).append(col)
            else:
                refs.setdefault(table, []).append((a, col))

    for t in md.tables:
        if not t.temp:
            for a, b in t.items:
                item(t.name, a, b)
    for s, table, actions in md.alters:
        if s.down:
            continue
        for a, b in actions:
            if md.pg and not md.new(table) and _REF_ITEM.match(re.sub(r"^\s*ADD\s+", "", md.code[a:b], 1, _I)) \
                    and not re.search(r"\bNOT\s+VALID\b", md.nostr[a:b], _I):
                continue                        # sql-pg-constraint-not-valid reports this line
            m = _ADD_COLUMN.match(md.code[a:b]) or re.match(r"\s*ADD\s+(?=CONSTRAINT|FOREIGN|PRIMARY|UNIQUE)", md.code[a:b], _I)
            if m:
                item(table, a + (m.start(1) if m.lastindex else m.end()), b)
    for s in md.stmts:
        m = _INDEX.match(s.code)
        c = _INDEX_COLS.match(s.code, m.end()) if m else None
        if c:
            keys.setdefault(_ident(m.group(3)), []).append(_cols(c.group(1)) + [""])   # "": an index of its own
    for table in sorted(refs, key=lambda n: refs[n][0][0]):
        miss = []
        for a, cols in refs[table]:
            own = [c for c in cols if c not in _TENANT] or cols
            if any(_AUDIT.search(c) for c in own):
                continue
            if any(k and (k[0] in own or (len(k) > 1 and k[1] in own and (k[0] in _TENANT or k[-1] == ""))) for k in keys.get(table, ())):
                continue
            miss.append((a, own[-1]))
        if miss:
            names = [n for i, (_a, n) in enumerate(miss) if n not in [x for _b, x in miss[:i]]]
            text = ", ".join(names[:3]) + (" and %d more" % (len(names) - 3) if len(names) > 3 else "")
            msg = "Foreign key without an index in this file: %s.%s" % (table, text)
            yield md.line(miss[0][0]), msg if len(msg) <= 110 else None


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------

def _rule(rid, rule, level, fn, message, fix, bad, good, **more):
    d = {"id": rid, "rule": rule, "level": level, "langs": ["sql"],
         "message": message, "fix": fix, "ref": REF, "bad": bad, "good": good}
    if fn is not None:
        d["check"] = fn
    d.update(more)
    return d


RULES = [
    # ---------------------------------------------------------------- S1 ---
    _rule(
        "sql-dynamic-exec-concat", "S1", "fix", dynamic_exec_concat,
        "SQL text built with a value spliced in (EXECUTE, EXEC, PREPARE): SQL injection",
        "values: EXECUTE '... $1' USING v; sp_executesql with parameters; PREPARE with ?. Names: format('%I', n), QUOTENAME(@n)",
        bad=[
            "CREATE FUNCTION find_user(p_email text) RETURNS SETOF users AS $$\nBEGIN\n  RETURN QUERY EXECUTE 'SELECT id FROM users WHERE email = ''' || p_email || '''';\nEND;\n$$ LANGUAGE plpgsql;\n",
            "EXEC('SELECT id, name FROM users WHERE name = ''' + @name + '''');\n",
            "SET @q = CONCAT('SELECT id FROM orders WHERE status = ''', p_status, '''');\nPREPARE stmt FROM @q;\nEXECUTE stmt;\n",
            "DECLARE @sql nvarchar(max) = N'SELECT id FROM orders WHERE 1 = 1';\nSET @sql += N' AND status = ''' + @status + '''';\nEXEC sp_executesql @sql;\n",
            "CREATE FUNCTION purge(tbl text) RETURNS void AS $$\nDECLARE q text;\nBEGIN\n  q := 'DELETE FROM ' || tbl\n    || ' WHERE created_at < now() - interval ''30 days''';\n  EXECUTE q;\nEND $$ LANGUAGE plpgsql;\n",
            "EXECUTE 'SELECT count(*) FROM ' || quote_ident(p_table) || ' WHERE owner = ' || p_owner INTO n;\n",
            "CREATE PROCEDURE find @term nvarchar(50) AS\nBEGIN\n  DECLARE @sql nvarchar(max)\n  SET @sql = 'SELECT id FROM p WHERE name = ''' + @term + ''''\n  EXEC(@sql)\nEND\n",
            "EXECUTE IMMEDIATE 'UPDATE t SET v = ''' || p_value || ''' WHERE id = 1';\n",
        ],
        good=[
            "CREATE FUNCTION find_user(p_email text) RETURNS SETOF users AS $$\nBEGIN\n  RETURN QUERY EXECUTE 'SELECT id FROM users WHERE email = $1' USING p_email;\nEND;\n$$ LANGUAGE plpgsql;\n",
            "EXECUTE format('SELECT id FROM %I WHERE id = $1', p_table) USING p_id;\n",
            "EXECUTE 'ALTER TABLE edges DROP CONSTRAINT ' || quote_ident(cname);\n",
            "EXEC sp_executesql N'SELECT id FROM users WHERE name = @name', N'@name nvarchar(100)', @name = @input;\n",
            "SELECT first_name || ' ' || last_name AS full_name FROM users;\n",
            "DO $$\nBEGIN\n  FOR counter IN 0..127 LOOP\n    EXECUTE 'CREATE TABLE p' || counter || ' PARTITION OF t FOR VALUES WITH (MODULUS 128, REMAINDER ' || counter || ')';\n  END LOOP;\nEND $$;\n",
            "SET @sql = N'DROP INDEX ' + QUOTENAME(@index) + N' ON dbo.orders';\nEXEC sp_executesql @sql;\n",
            "GRANT EXECUTE ON FUNCTION find_user(text) TO app_rw;\nCREATE TRIGGER t AFTER INSERT ON a FOR EACH ROW EXECUTE FUNCTION audit();\n",
        ],
    ),
    _rule(
        "sql-format-percent-s", "S1", "check", format_percent_s,
        "format() pastes this value with %s into SQL that is executed: no quoting, SQL injection",
        "%I for a table or column name, %L for a literal, or $1 with USING; declare a table argument as regclass",
        bad=[
            "CREATE FUNCTION cnt(tbl text) RETURNS bigint AS $$\nDECLARE n bigint;\nBEGIN\n  EXECUTE format('SELECT count(*) FROM %s', tbl) INTO n;\n  RETURN n;\nEND $$ LANGUAGE plpgsql;\n",
            "q := format('SELECT id FROM %I WHERE status = ''%s''', p_table, p_status);\nRETURN QUERY EXECUTE q;\n",
        ],
        good=[
            "EXECUTE format('SELECT count(*) FROM %I WHERE status = %L', tbl, p_status) INTO n;\n",
            "CREATE FUNCTION rls_on(target regclass) RETURNS void AS $$\nBEGIN\n  EXECUTE format('ALTER TABLE %s ENABLE ROW LEVEL SECURITY', target);\nEND $$ LANGUAGE plpgsql;\n",
            "RAISE NOTICE '%', format('done with %s', tbl);\n",
            "EXECUTE format('SELECT 1 FROM t WHERE a LIKE ''%%x'' AND b = %s', quote_literal(v));\n",
        ],
    ),
    _rule(
        "sql-os-command", "S1", "check", None,
        "SQL starts an operating-system command on the database server: one injection becomes a shell",
        "run the program outside the database and load its output with COPY ... FROM STDIN (psql \\copy); keep xp_cmdshell at 0",
        view="code", flags="i", multiline=_OS_COMMAND,
        bad=[
            "EXEC master..xp_cmdshell 'dir C:\\backup';\n",
            "COPY import_rows FROM PROGRAM 'curl -s https://files.example.com/rows.csv' WITH (FORMAT csv);\n",
            "EXEC sp_configure 'xp_cmdshell', 1;\nRECONFIGURE;\n",
        ],
        good=[
            "EXEC sp_configure 'xp_cmdshell', 0;\n",
            "COPY import_rows FROM STDIN WITH (FORMAT csv);\n",
            "CREATE TABLE copy_program (id bigint PRIMARY KEY, program text);\n",
        ],
    ),
    # ------------------------------------------------- S8 / S11 / S19 ---
    _rule(
        "sql-grant-all", "S19", "check", grant_all,
        "GRANT ALL to an application role: a bug or an injection can also truncate tables or change the schema",
        "grant what the code uses: GRANT SELECT, INSERT, UPDATE ON orders TO app_rw; keep DDL for the migration role",
        bad=[
            "GRANT ALL PRIVILEGES ON DATABASE app TO app_user;\n",
            "GRANT ALL ON ALL TABLES IN SCHEMA public TO app_web;\n",
            "GRANT ALL PRIVILEGES\n  ON `shop`.*\n  TO 'shop'@'%';\n",
            "ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON TABLES TO anon;\n",
        ],
        good=[
            "GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE orders TO app_web;\n",
            "REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;\n",
            "GRANT ALL ON SCHEMA public TO postgres;\nGRANT ALL ON SCHEMA app TO app_migrator;\n",
            "COMMENT ON ROLE app_rw IS 'never GRANT ALL ON anything TO app_rw';\n",
        ],
    ),
    _rule(
        "sql-grant-public", "S19", "check", grant_public,
        "Privilege granted TO PUBLIC: every role of the database gets it, also the ones created later",
        "grant to a named role (TO app_readonly) and take the default back: REVOKE ALL ON ... FROM PUBLIC",
        bad=[
            "GRANT SELECT ON users TO PUBLIC;\n",
            "GRANT EXECUTE ON FUNCTION reset_account(bigint)\n  TO public;\n",
            "GRANT ALL ON SCHEMA public TO PUBLIC;\n",
        ],
        good=[
            "GRANT SELECT ON users TO app_readonly;\n",
            "REVOKE ALL ON SCHEMA public FROM PUBLIC;\n",
            "GRANT USAGE ON SCHEMA public TO app_rw;\n",
        ],
    ),
    _rule(
        "sql-role-excessive-priv", "S19", "check", role_excessive,
        "Role gets SUPERUSER, CREATEROLE, BYPASSRLS or sysadmin: permission checks no longer hold it back",
        "application roles: NOSUPERUSER NOCREATEROLE NOBYPASSRLS; keep such rights on a separate admin account that no service uses",
        bad=[
            "CREATE ROLE app_web LOGIN SUPERUSER;\n",
            "ALTER ROLE app_service\n  WITH BYPASSRLS;\n",
            "CREATE USER reporting WITH PASSWORD :'pw' CREATEDB CREATEROLE;\n",
            "ALTER SERVER ROLE sysadmin ADD MEMBER [shop_app];\n",
        ],
        good=[
            "CREATE ROLE app_web LOGIN NOSUPERUSER NOCREATEROLE NOBYPASSRLS;\n",
            "ALTER ROLE app_web SET statement_timeout = '5s';\n",
            "CREATE ROLE db_admin LOGIN SUPERUSER;\n",
            "COMMENT ON ROLE app_web IS 'must never be SUPERUSER';\n",
        ],
    ),
    _rule(
        "sql-role-password-literal", "S11", "fix", None,
        "Password of a database account written into the SQL file",
        "psql -v pw=\"$DB_PASSWORD\" with PASSWORD :'pw', or create the role without one and set it from the secret manager",
        view="code", flags="i", mask_excerpt=True, multiline=_ROLE_PASSWORD, unless=_PLACEHOLDER,
        bad=[
            "CREATE ROLE app_web WITH LOGIN PASSWORD 'super-secret-pass';\n",
            "ALTER USER 'app'@'%' IDENTIFIED BY 'P@ssw0rd123!';\n",
            "CREATE USER 'app'@'%'\n  IDENTIFIED WITH mysql_native_password BY 'P@ssw0rd123!';\n",
            "CREATE LOGIN shop_app WITH PASSWORD = N'P@ssw0rd123!';\n",
            "SET PASSWORD FOR 'app'@'localhost' = 'P@ssw0rd123!';\n",
        ],
        good=[
            "CREATE ROLE app_web WITH LOGIN NOSUPERUSER;\n",
            "ALTER USER app_web IDENTIFIED WITH auth_socket;\n",
            "CREATE ROLE app_web WITH LOGIN PASSWORD '${DB_PASSWORD}';\n",
            "CREATE ROLE app_web WITH LOGIN PASSWORD :'app_password';\n",
            "ALTER ROLE app_web PASSWORD NULL;\nCREATE LOGIN shop WITH PASSWORD = '$(SHOP_PASSWORD)';\n",
            "UPDATE users SET password_hash = $1 WHERE id = $2;\n",
        ],
    ),
    _rule(
        "sql-security-definer-no-search-path", "S19", "fix", security_definer_no_search_path,
        "SECURITY DEFINER without SET search_path: a caller can put own objects first and run code as the owner",
        "add SET search_path = '' and write schema-qualified names (public.users); if a path is needed, put pg_temp last",
        bad=[
            "CREATE OR REPLACE FUNCTION get_secret(p_id bigint) RETURNS text\nLANGUAGE plpgsql SECURITY DEFINER AS $$\nBEGIN\n  RETURN 'ok';\nEND;\n$$;\n",
            "CREATE FUNCTION audit_write() RETURNS trigger AS $$\nBEGIN\n  RETURN NEW;\nEND;\n$$ LANGUAGE plpgsql SECURITY DEFINER;\n",
            "SET search_path = app;\nCREATE FUNCTION who() RETURNS text LANGUAGE sql STABLE\nSECURITY DEFINER\nAS $$ SELECT name FROM accounts LIMIT 1 $$;\n",
            "ALTER FUNCTION app.close_shift(uuid) SECURITY DEFINER;\n",
            "CREATE FUNCTION n() RETURNS bigint LANGUAGE sql SECURITY DEFINER AS 'SELECT count(*) FROM accounts';\n",
        ],
        good=[
            "CREATE OR REPLACE FUNCTION get_secret(p_id bigint) RETURNS text\nLANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $$\nBEGIN\n  RETURN 'ok';\nEND;\n$$;\n",
            "CREATE FUNCTION f() RETURNS int AS $$ SELECT 1 $$ LANGUAGE sql SECURITY DEFINER\n  SET \"search_path\" TO 'app', 'pg_temp';\n",
            "CREATE FUNCTION g() RETURNS int LANGUAGE sql SECURITY DEFINER AS $$ SELECT 1 $$;\nALTER FUNCTION g() SET search_path = app, pg_temp;\n",
            "CREATE FUNCTION read_public() RETURNS int LANGUAGE sql SECURITY INVOKER AS $$ SELECT 1; $$;\n",
            "CREATE DEFINER=`root`@`localhost` SQL SECURITY DEFINER VIEW v AS SELECT id FROM t;\n",
        ],
    ),
    _rule(
        "sql-rls-weak", "S8", "check", rls_weak,
        "Row-level security is switched off, or a policy lets every role through with (true)",
        "ENABLE and FORCE ROW LEVEL SECURITY; policy with a real test: tenant_id = current_setting('app.tenant_id')::bigint",
        bad=[
            "ALTER TABLE invoices DISABLE ROW LEVEL SECURITY;\n",
            "CREATE POLICY allow_all ON invoices FOR SELECT USING (true);\n",
            "CREATE POLICY ins ON invoices FOR INSERT TO authenticated\n  WITH CHECK (true);\n",
            "ALTER TABLE invoices NO FORCE ROW LEVEL SECURITY;\n",
        ],
        good=[
            "ALTER TABLE invoices ENABLE ROW LEVEL SECURITY;\nALTER TABLE invoices FORCE ROW LEVEL SECURITY;\n",
            "CREATE POLICY tenant_iso ON invoices USING (tenant_id = current_setting('app.tenant_id')::bigint);\n",
            "ALTER TABLE tenants NO FORCE ROW LEVEL SECURITY;\nSELECT seed(id) FROM tenants;\nALTER TABLE tenants FORCE ROW LEVEL SECURITY;\n",
            "CREATE POLICY lookup ON device_tokens FOR SELECT TO app_definer USING (true);\n",
            "-- +goose Up\nALTER TABLE a ENABLE ROW LEVEL SECURITY;\n-- +goose Down\nALTER TABLE a DISABLE ROW LEVEL SECURITY;\n",
        ],
    ),
    # ---------------------------------------------------------------- S9 ---
    _rule(
        "sql-weak-password-hash", "S9", "fix", weak_password_hash,
        "Password hashed with a fast digest (MD5, SHA, DES crypt): a leaked table is cracked offline",
        "hash in the application with Argon2id, bcrypt or scrypt; inside PostgreSQL: crypt(pw, gen_salt('bf', 12))",
        bad=[
            "INSERT INTO users (email, password_hash) VALUES ($1, md5(p_password));\n",
            "SELECT id FROM users WHERE password_hash = sha1(new_password);\n",
            "UPDATE users SET password_hash = crypt(p_pass, gen_salt('md5')) WHERE id = $1;\n",
            "SELECT id FROM users WHERE email = p_email AND pwd = MD5(CONCAT(p_pwd, salt));\n",
            "UPDATE users SET password = SHA2('changeme', 256) WHERE id = 1;\n",
            "INSERT INTO users (login, password_hash) VALUES (@login, HASHBYTES('SHA2_256', @password));\n",
            "INSERT INTO users (email, pw) VALUES ($1, encode(digest(p_password || v_salt, 'sha256'), 'hex'));\n",
        ],
        good=[
            "UPDATE users SET password_hash = crypt(p_pass, gen_salt('bf', 12)) WHERE id = $1;\n",
            "SELECT md5(payload::text) AS checksum FROM webhooks;\n",
            "INSERT INTO users (email, password_hash) VALUES ($1, $2);\n",
            "SELECT id FROM resets WHERE token_hash = sha256(p_password_reset_token);\n",
            "INSERT INTO notes (body) VALUES ('md5(password) is not a password hash');\n",
        ],
    ),
    # --------------------------------------------------------------- S14 ---
    _rule(
        "sql-float-money", "S14", "fix", float_money,
        "Money in a FLOAT / REAL / DOUBLE column: 0.1 has no exact value there, sums and comparisons drift",
        "NUMERIC(19, 4) / DECIMAL(19, 4), or integer minor units (price_cents BIGINT), plus a currency column",
        bad=[
            "CREATE TABLE orders (\n  id bigint PRIMARY KEY,\n  total_amount DOUBLE PRECISION NOT NULL\n);\n",
            "ALTER TABLE products ADD COLUMN unit_price FLOAT NOT NULL DEFAULT 0;\n",
            "CREATE TABLE ledger (balance REAL NOT NULL);\n",
            "CREATE TABLE `bills` (\n  `id` int NOT NULL,\n  `net_sales_amount` double(10,2) DEFAULT NULL,\n  `amount_paid` float\n);\n",
        ],
        good=[
            "CREATE TABLE orders (\n  id bigint PRIMARY KEY,\n  total_amount NUMERIC(19, 4) NOT NULL,\n  price_cents BIGINT NOT NULL\n);\n",
            "CREATE TABLE metrics (tax_rate DOUBLE PRECISION, total_count FLOAT, latitude REAL);\n",
            "CREATE TABLE runs (total_score real, total_duration_ms double precision, total_weight float);\n",
            "CREATE TABLE coffee (id int, feedback_score float, surprise real);\n",
        ],
    ),
    _rule(
        "sql-missing-unique-key", "S14", "check", missing_unique_key,
        "Column that identifies a row (email, slug, idempotency_key, external_id) has no UNIQUE constraint or index",
        "UNIQUE (email), or per tenant UNIQUE (tenant_id, slug); then INSERT ... ON CONFLICT instead of check and insert",
        bad=[
            "CREATE TABLE users (\n  id bigint PRIMARY KEY,\n  email text NOT NULL\n);\n",
            "CREATE TABLE payments (\n  id bigint PRIMARY KEY,\n  idempotency_key varchar(128) NOT NULL\n);\n",
            "ALTER TABLE articles\n  ADD COLUMN title text,\n  ADD COLUMN slug varchar(200);\n",
            "CREATE TABLE \"User\" (\"id\" TEXT NOT NULL, \"email\" TEXT NOT NULL, CONSTRAINT \"User_pkey\" PRIMARY KEY (\"id\"));\n",
        ],
        good=[
            "CREATE TABLE users (\n  id bigint PRIMARY KEY,\n  tenant_id bigint NOT NULL,\n  email text NOT NULL,\n  UNIQUE (tenant_id, email)\n);\n",
            "CREATE TABLE payments (\n  id bigint PRIMARY KEY,\n  idempotency_key varchar(128) NOT NULL UNIQUE\n);\n",
            "CREATE TABLE posts (\n  id bigint PRIMARY KEY,\n  slug text NOT NULL\n);\nCREATE UNIQUE INDEX posts_slug_uidx ON posts (slug);\n",
            "CREATE TABLE users (id bigint PRIMARY KEY, email text);\nCREATE UNIQUE INDEX ON users (lower(email));\n",
            "CREATE TABLE invoices (id bigint PRIMARY KEY, email text NOT NULL);\n",
            "CREATE TABLE users (\n  id uuid PRIMARY KEY,\n  issuer text NOT NULL,\n  subject text NOT NULL,\n  email text,\n  UNIQUE (issuer, subject)\n);\n",
            "CREATE TABLE payment_logs (id bigint PRIMARY KEY, external_id text);\n",
        ],
    ),
    # ---------------------------------------------------------------- P7 ---
    _rule(
        "sql-pg-index-not-concurrent", "P7", "check", pg_index_not_concurrent,
        "CREATE INDEX without CONCURRENTLY on an existing table: every write waits until the build ends",
        "CREATE [UNIQUE] INDEX CONCURRENTLY outside a transaction; for a constraint then ADD CONSTRAINT ... UNIQUE USING INDEX",
        bad=[
            "SET lock_timeout = '5s';\nCREATE INDEX users_email_idx ON users (email);\n",
            "ALTER TABLE orders ADD COLUMN meta jsonb;\nCREATE UNIQUE INDEX orders_ext_uidx ON orders (external_id);\n",
            "CREATE INDEX IF NOT EXISTS docs_tags_idx\n  ON public.docs USING gin (tags);\n",
            "SET lock_timeout = '5s';\nALTER TABLE users ADD CONSTRAINT users_email_key UNIQUE (email);\n",
        ],
        good=[
            "SET lock_timeout = '5s';\nCREATE INDEX CONCURRENTLY users_email_idx ON users (email);\n",
            "CREATE TABLE users (id bigserial PRIMARY KEY, email text);\nCREATE INDEX users_email_idx ON users (email);\n",
            "ALTER TABLE users ADD CONSTRAINT users_email_key UNIQUE USING INDEX users_email_uidx;\nSET lock_timeout = '5s';\n",
            "CREATE INDEX idx_name ON `products` (`name`);\n",
            "SET lock_timeout = '5s';\nCREATE INDEX m_ts_idx ON ONLY measurements (ts);\n",
        ],
    ),
    _rule(
        "sql-concurrently-in-transaction", "P7", "fix", concurrently_in_transaction,
        "CONCURRENTLY or VACUUM between BEGIN and COMMIT: PostgreSQL refuses it and the migration fails",
        "put the statement in its own migration that runs without a transaction (no BEGIN / COMMIT around it)",
        bad=[
            "BEGIN;\nCREATE INDEX CONCURRENTLY orders_user_idx ON orders (user_id);\nCOMMIT;\n",
            "BEGIN TRANSACTION;\nALTER TABLE orders ADD COLUMN note text;\nDROP INDEX CONCURRENTLY orders_old_idx;\nCOMMIT;\n",
        ],
        good=[
            "CREATE INDEX CONCURRENTLY orders_user_idx ON orders (user_id);\n",
            "BEGIN;\nALTER TABLE orders ADD COLUMN note text;\nCOMMIT;\nCREATE INDEX CONCURRENTLY orders_note_idx ON orders (note);\n",
            "DO $$ BEGIN PERFORM 1; END $$;\nCREATE INDEX CONCURRENTLY a_idx ON a (b);\n",
        ],
    ),
    _rule(
        "sql-add-column-not-null-no-default", "P7", "check", add_column_not_null,
        "ADD COLUMN ... NOT NULL without DEFAULT: fails when the table has rows (MySQL fills in '' or 0 instead)",
        "give a constant DEFAULT, or add the column nullable, backfill in batches, then set NOT NULL in a later step",
        bad=[
            "ALTER TABLE users ADD COLUMN role text NOT NULL;\n",
            "ALTER TABLE orders ADD tenant_id bigint NOT NULL;\n",
            "ALTER TABLE users\n  ADD COLUMN active boolean NOT NULL DEFAULT true,\n  ADD COLUMN role text NOT NULL;\n",
        ],
        good=[
            "ALTER TABLE users ADD COLUMN role text NOT NULL DEFAULT 'member';\n",
            "ALTER TABLE users ADD COLUMN full_name text;\n",
            "CREATE TABLE users (id bigint PRIMARY KEY, role text NOT NULL);\n",
            "ALTER TABLE orders ADD CONSTRAINT orders_done CHECK (status <> 'done' OR done_at IS NOT NULL);\n",
            "ALTER TABLE users ADD COLUMN age int CHECK (age IS NOT NULL OR true);\n",
            "ALTER TABLE users ADD COLUMN seq bigint GENERATED ALWAYS AS IDENTITY NOT NULL;\n",
        ],
    ),
    _rule(
        "sql-set-not-null", "P7", "check", set_not_null,
        "SET NOT NULL reads the whole table while every read and write waits",
        "CHECK (col IS NOT NULL) NOT VALID, then VALIDATE CONSTRAINT, then SET NOT NULL (skips the scan), drop the check",
        bad=[
            "ALTER TABLE orders ALTER COLUMN tenant_id SET NOT NULL;\n",
            "UPDATE orders SET region = 'eu' WHERE region IS NULL;\nALTER TABLE orders\n  ALTER region SET NOT NULL;\n",
        ],
        good=[
            "ALTER TABLE orders ADD CONSTRAINT t_nn CHECK (tenant_id IS NOT NULL) NOT VALID;\nALTER TABLE orders VALIDATE CONSTRAINT t_nn;\nALTER TABLE orders ALTER COLUMN tenant_id SET NOT NULL;\n",
            "ALTER TABLE orders ALTER COLUMN note DROP NOT NULL;\n",
            "CREATE TABLE a (id bigint);\nALTER TABLE a ALTER COLUMN id SET NOT NULL;\n",
        ],
    ),
    _rule(
        "sql-alter-column-type", "P7", "check", alter_column_type,
        "ALTER COLUMN ... TYPE usually rewrites the table and its indexes while every read and write waits",
        "add a new column, write both, backfill in batches, switch the reads, drop the old column in a later release",
        bad=[
            "ALTER TABLE users ALTER COLUMN age TYPE bigint;\n",
            "ALTER TABLE \"orders\" ALTER COLUMN \"total\" SET DATA TYPE numeric(19, 4);\n",
            "ALTER TABLE orders\n  ALTER COLUMN placed_at TYPE timestamptz USING placed_at AT TIME ZONE 'UTC';\n",
        ],
        good=[
            "ALTER TABLE users ALTER COLUMN status SET DEFAULT 'active';\n",
            "ALTER TABLE users ADD COLUMN age_v2 bigint;\n",
            "ALTER TABLE users ALTER COLUMN name TYPE text;\n",
            "ALTER TYPE order_status ADD VALUE 'refunded';\n",
        ],
    ),
    _rule(
        "sql-pg-constraint-not-valid", "P7", "check", pg_constraint_not_valid,
        "FOREIGN KEY / CHECK added without NOT VALID: all rows are checked while writes to the table wait",
        "add the constraint with NOT VALID, then run ALTER TABLE ... VALIDATE CONSTRAINT as a second statement",
        bad=[
            "SET lock_timeout = '5s';\nALTER TABLE orders ADD CONSTRAINT orders_user_fk FOREIGN KEY (user_id) REFERENCES users (id);\n",
            "SET lock_timeout = '5s';\nALTER TABLE orders ADD CONSTRAINT orders_qty_chk CHECK (qty >= 0);\n",
            "SET lock_timeout = '5s';\nALTER TABLE \"orders\" ADD CONSTRAINT \"orders_u\" FOREIGN KEY (\"userId\") REFERENCES \"users\" (\"id\");\n",
            "ALTER TABLE ONLY public.orders\n  ADD FOREIGN KEY (user_id) REFERENCES public.users (id) ON DELETE CASCADE;\n",
        ],
        good=[
            "SET lock_timeout = '5s';\nALTER TABLE orders ADD CONSTRAINT orders_user_fk FOREIGN KEY (user_id) REFERENCES users (id) NOT VALID;\nALTER TABLE orders VALIDATE CONSTRAINT orders_user_fk;\n",
            "CREATE TABLE orders (id bigserial PRIMARY KEY, user_id bigint);\nALTER TABLE orders ADD CONSTRAINT orders_user_fk FOREIGN KEY (user_id) REFERENCES users (id);\n",
            "ALTER TABLE `orders` ADD CONSTRAINT `fk` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`);\n",
        ],
    ),
    _rule(
        "sql-destructive-ddl", "P7", "check", destructive_ddl,
        "DROP COLUMN or RENAME: instances of the old release that still run fail on the missing name",
        "expand and contract: release code that no longer uses the old name first, drop or rename it in a later release",
        bad=[
            "ALTER TABLE users DROP COLUMN legacy_name;\n",
            "ALTER TABLE users RENAME COLUMN name TO full_name;\n",
            "DROP TABLE old_sessions;\n",
            "ALTER TABLE `orders`\n  DROP `point_burn`,\n  DROP `point_earn`;\n",
            "ALTER TABLE `orders` CHANGE `qty` `quantity` int NOT NULL;\n",
        ],
        good=[
            "ALTER TABLE users ADD COLUMN full_name text;\n",
            "ALTER TABLE users DROP CONSTRAINT old_check;\n",
            "DROP TEMPORARY TABLE tmp_stage;\n",
            "-- Up Migration\nCREATE TABLE a (id bigint);\n\n-- Down Migration\nDROP TABLE b;\nALTER TABLE c DROP COLUMN d;\n",
            "DROP TABLE IF EXISTS `shops`;\nCREATE TABLE `shops` (`id` int NOT NULL);\n",
            "CREATE TABLE new_users (id integer PRIMARY KEY);\nINSERT INTO new_users SELECT id FROM users;\nDROP TABLE users;\nALTER TABLE new_users RENAME TO users;\n",
            "ALTER TABLE `orders` CHANGE `qty` `qty` int NOT NULL;\nALTER TABLE t ALTER COLUMN a DROP DEFAULT, ALTER COLUMN a DROP NOT NULL;\n",
        ],
    ),
    _rule(
        "sql-exclusive-maintenance", "P7", "check", exclusive_maintenance,
        "VACUUM FULL, CLUSTER, REINDEX or REFRESH without CONCURRENTLY: other sessions wait until it ends",
        "plain VACUUM (ANALYZE); REINDEX INDEX CONCURRENTLY i; REFRESH MATERIALIZED VIEW CONCURRENTLY v (needs a unique index)",
        bad=[
            "VACUUM FULL orders;\n",
            "REFRESH MATERIALIZED VIEW daily_sales;\n",
            "REINDEX TABLE public.orders;\n",
            "VACUUM (FULL, ANALYZE) orders;\n",
        ],
        good=[
            "VACUUM (ANALYZE) orders;\n",
            "REINDEX INDEX CONCURRENTLY orders_user_idx;\n",
            "REFRESH MATERIALIZED VIEW CONCURRENTLY daily_sales;\n",
            "CREATE MATERIALIZED VIEW mv AS SELECT 1 AS a WITH NO DATA;\nREFRESH MATERIALIZED VIEW mv;\n",
        ],
    ),
    _rule(
        "sql-unscoped-delete", "P7", "fix", unscoped_delete,
        "DELETE without WHERE removes every row of the table",
        "add WHERE with the key or the expiry (WHERE expires_at < now()); for a table that must be emptied write TRUNCATE",
        bad=[
            "DELETE FROM sessions;\n",
            "delete from `carts`\n;\n",
            "CREATE PROCEDURE purge() LANGUAGE plpgsql AS $$\nBEGIN\n  DELETE FROM app.outbox;\nEND $$;\n",
            "WITH x AS (SELECT 1 WHERE true) DELETE FROM sessions;\n",
        ],
        good=[
            "DELETE FROM sessions WHERE expires_at < now();\n",
            "CREATE TABLE items (user_id bigint REFERENCES users (id) ON DELETE CASCADE);\n",
            "CREATE TEMP TABLE stage (id bigint);\nDELETE FROM stage;\n",
            "DELETE s FROM sessions s JOIN users u ON u.id = s.user_id AND u.disabled;\n",
            "DELETE FROM sessions ORDER BY id LIMIT 1000;\n",
            "INSERT INTO help (body) VALUES ('DELETE FROM sessions; removes all');\n",
        ],
    ),
    _rule(
        "sql-unscoped-update", "P7", "check", unscoped_update,
        "UPDATE without WHERE changes every row in one transaction: long row locks, and no way back",
        "add WHERE; for a backfill update ranges of the primary key (WHERE id BETWEEN $1 AND $2) and commit each one",
        bad=[
            "UPDATE users SET active = false;\n",
            "update `shifts` set checkout_name = `name`;\n",
            "BEGIN;\nUPDATE accounts AS a\n   SET balance = 0;\nCOMMIT;\n",
        ],
        good=[
            "UPDATE users SET active = false WHERE id = $1 AND tenant_id = $2;\n",
            "INSERT INTO stock (sku, qty) VALUES ($1, $2) ON CONFLICT (sku) DO UPDATE SET qty = EXCLUDED.qty;\n",
            "ALTER TABLE users ADD COLUMN region text;\nUPDATE users SET region = 'eu';\n",
            "MERGE INTO stock s USING src ON s.sku = src.sku WHEN MATCHED THEN UPDATE SET qty = src.qty;\n",
            "SELECT id FROM jobs ORDER BY id LIMIT 1 FOR UPDATE SKIP LOCKED;\n",
        ],
    ),
    _rule(
        "sql-select-star", "P6", "check", select_star,
        "SELECT * reads and sends every column: also large and private ones, and any that is added later",
        "list the columns that the caller uses",
        bad=[
            "SELECT * FROM users WHERE tenant_id = $1 LIMIT 20;\n",
            "CREATE VIEW active_orders AS SELECT o.* FROM orders o WHERE o.status = 'open';\n",
            "SELECT\n  *\nFROM public.orders\nWHERE id = $1;\n",
        ],
        good=[
            "SELECT id, email, created_at FROM users WHERE tenant_id = $1 LIMIT 20;\n",
            "SELECT COUNT(*) FROM orders WHERE tenant_id = $1;\n",
            "SELECT u.id FROM users u WHERE EXISTS (\n  SELECT * FROM memberships m WHERE m.user_id = u.id);\n",
            "WITH due AS (SELECT id, at FROM jobs WHERE at < now()) SELECT * FROM due;\n",
            "SELECT * FROM (SELECT id, rank() OVER (ORDER BY n) AS r FROM t) x WHERE r <= 3;\n",
            "SELECT `new`.* FROM(SELECT 1 AS a) AS `new`;\n",
            "SELECT * FROM account_shops($1);\n",
        ],
    ),
    _rule(
        "sql-large-offset", "P7", "check", None,
        "Large OFFSET: the server reads and throws away all rows before it, each deeper page is slower",
        "keyset pagination: WHERE (created_at, id) < ($1, $2) ORDER BY created_at DESC, id DESC LIMIT 20",
        view="nostr", flags="i",
        pattern=r"\bOFFSET\s+[1-9]\d{3,9}\b|\bLIMIT\s+[1-9]\d{3,9}\s{0,4},\s{0,4}\d",
        bad=[
            "SELECT id, title FROM posts WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT 20 OFFSET 200000;\n",
            "SELECT id FROM events ORDER BY id LIMIT 100000, 50;\n",
            "SELECT id FROM events ORDER BY id OFFSET 5000 ROWS FETCH NEXT 50 ROWS ONLY;\n",
        ],
        good=[
            "SELECT id, title FROM posts WHERE tenant_id = $1 AND (created_at, id) < ($2, $3) ORDER BY created_at DESC, id DESC LIMIT 21;\n",
            "SELECT id, title FROM posts ORDER BY id LIMIT 20 OFFSET 40;\n",
            "SELECT id FROM posts ORDER BY id LIMIT 5000;\n",
        ],
    ),
    _rule(
        "sql-like-leading-wildcard", "P7", "check", like_leading_wildcard,
        "LIKE pattern starts with %: no B-tree index helps, every row is read",
        "'term%' where a prefix is enough; else a trigram index (USING gin (name gin_trgm_ops)) or full-text search",
        bad=[
            "SELECT id, name FROM products WHERE name LIKE '%widget%' LIMIT 20;\n",
            "SELECT id FROM users\nWHERE active\n  AND lower(email) LIKE lower('%@example.com') LIMIT 20;\n",
            "SELECT id FROM users WHERE name ILIKE '%' || $1 || '%' LIMIT 20;\n",
            "SELECT id FROM users WHERE name LIKE CONCAT('%', ?, '%') LIMIT 20;\n",
        ],
        good=[
            "SELECT id, name FROM products WHERE name LIKE 'widget%' LIMIT 20;\n",
            "SELECT id, name FROM products WHERE name LIKE $1 ESCAPE '!' LIMIT 20;\n",
            "CREATE INDEX products_name_trgm ON products USING GIN (name gin_trgm_ops);\nSELECT id FROM products WHERE name ILIKE '%widget%' LIMIT 20;\n",
            "SELECT conname FROM pg_constraint WHERE pg_get_constraintdef(oid) LIKE '%status%';\n",
            "SELECT CASE WHEN name LIKE '%x' THEN 1 ELSE 0 END FROM products WHERE id = $1;\n",
            "SELECT id FROM t WHERE code LIKE '%';\n",
        ],
    ),
    _rule(
        "sql-order-by-random", "P7", "check", order_by_random,
        "ORDER BY random(): every matching row gets a number and all of them are sorted to return a few",
        "WHERE id >= $1 ORDER BY id LIMIT 1 with a random $1 from the application, or TABLESAMPLE SYSTEM (1)",
        bad=[
            "SELECT id, title FROM products ORDER BY RANDOM() LIMIT 5;\n",
            "SELECT id FROM quotes\nORDER BY\n  RAND() LIMIT 1;\n",
            "SELECT TOP 1 id FROM quotes ORDER BY NEWID();\n",
        ],
        good=[
            "SELECT id, title FROM products TABLESAMPLE SYSTEM (1) ORDER BY random() LIMIT 5;\n",
            "SELECT id, title FROM products ORDER BY created_at DESC, id DESC LIMIT 5;\n",
            "SELECT random() AS r FROM generate_series(1, 5) ORDER BY 1;\n",
        ],
    ),
    _rule(
        "sql-not-in-subquery", "P7", "check", not_in_subquery,
        "NOT IN (SELECT ...): one NULL in the subquery makes the whole result empty",
        "NOT EXISTS (SELECT 1 FROM bans b WHERE b.user_id = u.id)",
        bad=[
            "SELECT id FROM users WHERE id NOT IN (SELECT user_id FROM bans);\n",
            "DELETE FROM orders WHERE customer_id NOT IN (\n  SELECT customer_id FROM active_customers\n);\n",
            "SELECT id FROM a WHERE code not in (select distinct b.code from b);\n",
        ],
        good=[
            "SELECT u.id FROM users u WHERE NOT EXISTS (SELECT 1 FROM bans b WHERE b.user_id = u.id);\n",
            "SELECT id FROM orders WHERE status NOT IN ('void', 'cancelled');\n",
            "SELECT id FROM users WHERE id NOT IN (SELECT user_id FROM bans WHERE user_id IS NOT NULL);\n",
            "DELETE FROM items WHERE order_id NOT IN (SELECT id FROM orders);\n",
        ],
    ),
    _rule(
        "sql-fk-no-index", "P7", "check", fk_no_index,
        "Foreign key column without an index in this file: joins and parent deletes scan the child table",
        "CREATE INDEX ON orders (user_id), or one that starts with the tenant: (tenant_id, user_id)",
        bad=[
            "CREATE TABLE orders (\n  id bigserial PRIMARY KEY,\n  user_id bigint NOT NULL REFERENCES users (id)\n);\n",
            "CREATE TABLE items (\n  id bigserial PRIMARY KEY,\n  order_id bigint NOT NULL,\n  FOREIGN KEY (order_id) REFERENCES orders (id)\n);\n",
            "CREATE TABLE notes (id uuid PRIMARY KEY, user_id uuid REFERENCES users (id), body text);\n",
            "ALTER TABLE orders ADD COLUMN branch_id uuid REFERENCES branches (id);\n",
        ],
        good=[
            "CREATE TABLE orders (\n  id bigserial PRIMARY KEY,\n  user_id bigint NOT NULL REFERENCES users (id)\n);\nCREATE INDEX orders_user_id_idx ON orders (user_id);\n",
            "CREATE TABLE profiles (\n  user_id bigint PRIMARY KEY REFERENCES users (id),\n  bio text\n);\n",
            "CREATE TABLE orders (\n  id BIGINT AUTO_INCREMENT PRIMARY KEY,\n  user_id BIGINT NOT NULL,\n  FOREIGN KEY (user_id) REFERENCES users (id)\n) ENGINE=InnoDB;\n",
            "CREATE TABLE members (\n  shop_id uuid REFERENCES shops (id),\n  user_id uuid REFERENCES users (id),\n  PRIMARY KEY (shop_id, user_id),\n  UNIQUE (user_id, shop_id)\n);\n",
            "CREATE TABLE a (id uuid PRIMARY KEY, created_by uuid REFERENCES users (id));\n",
            "CREATE TABLE parts (\n  suite_id uuid,\n  parent_id uuid REFERENCES parts (id)\n);\nCREATE INDEX parts_tree ON parts (suite_id, parent_id, position);\n",
            "CREATE TABLE runs (\n  tenant_id uuid NOT NULL,\n  case_id uuid NOT NULL,\n  FOREIGN KEY (tenant_id, case_id) REFERENCES cases (tenant_id, id)\n);\nCREATE INDEX runs_case_idx ON runs (tenant_id, case_id);\n",
        ],
    ),
]
