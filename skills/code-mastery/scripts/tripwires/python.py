#!/usr/bin/env python3
"""Python tripwires for self_check.py (language key: python).

The exemplar pack: every other pack copies this layout. Contract: README.md.
Test it alone with:  python3 ../self_check.py --self-test --pack python
Exit codes (through the engine): 0 = clean, 1 = FIX findings, 2 = usage / I/O error.

House rules
  * Precision over recall. "fix" = wrong in application code at least 9 times
    in 10; "check" = worth a second look at least 6 times in 10. If a shape
    cannot reach that bar, tighten it or leave it out.
  * Write the "good" samples first: the nearest safe look-alikes (bound
    parameters, the safe option, a literal-only argument, the same word in a
    comment or a message string). Then make the rule tell them apart.
  * Every gap in a regex is bounded ({0,200}, never .* across lines).
  * message = what is wrong here; fix = the exact API to write instead.
"""
from __future__ import annotations

import re

REF = "references/lang/python.md"

# --- shared regex pieces ---------------------------------------------------
_Q = r"(?:\"\"\"|'''|\"|')"                      # any string delimiter
_LIT = r"[rRbBuU]{0,2}" + _Q + r"[ \n]*" + _Q    # nostr view: a plain literal (content blanked)
# nostr view: the first argument is literal text only. One flat class, not a repeated group:
# (?:LIT\s*)+ is exponential on a long run of quotes. Brackets, names and operators end it.
_ONLY_LITERALS = r"\(\s*(?:args\s*=\s*|cmd\s*=\s*)?[rRbBuU]{0,2}[\"'][\"'\s\\]*(?:[rRbBuU]{1,2}[\"'][\"'\s\\]*)*[,)]"
# the first argument is one ALL_CAPS constant: written by the author, not request data
_ONLY_CONSTANT = r"\(\s*(?:args\s*=\s*|cmd\s*=\s*)?[A-Z][A-Z0-9_]+\s*[,)]"
_FSTR = r"(?<![\w\"'])(?:[fF][rR]?|[rR][fF])"    # f-string prefix

# an operand that carries no data: a translated literal, or an ALL_CAPS constant
_FIXED_HTML = r"(?:(?:self\.env\.)?_[lt]{0,2}\(|gettext(?:_lazy)?\(|[A-Z][A-Z0-9_]+\b(?![.\[(]))"

_SQL_START = (
    r"(?:(?:SELECT|select)\s(?:(?!\1)[\s\S]){0,400}?\s(?:FROM|from)\s"
    r"|(?:INSERT|insert)\s+(?:INTO|into)\s"
    r"|(?:UPDATE|update)\s+[\w.`\[\]{}]{1,80}\s+(?:SET|set)\s"
    r"|(?:DELETE|delete)\s+(?:FROM|from)\s)"
)
_SQL_CONTEXT = (
    r"(?:\b(?:FROM|from)\s+[\w.`\"]+\s|\b(?:UPDATE|update)\s+[\w.`\"]+\s+(?:SET|set)\s"
    r"|\b(?:INSERT|insert)\s+(?:INTO|into)\s|\bWHERE\b|\bAND\b|\bOR\b|\bSET\b|\bVALUES\b|\bwhere\s)"
)
_CMP = r"(?:[=<>]|\b(?:LIKE|like|ILIKE|ilike)\b)"
_NOT_SQL_LINE = (
    r"\b(?:log|logger|logging)\.\w+\(|\bprint\(|\braise\b|\bassert\b"
    r"|\b(?:warn|warning|debug|info|error|exception)\(|help=|description="
)
_ALLOWLIST_NEARBY = (
    r"\b(?:ALLOWED\w*|ALLOWLIST\w*|WHITELIST\w*|SORTABLE\w*|SORTS|SORT_\w+|\w*_COLUMNS|COLUMNS|TABLES|\w*_TABLES"
    r"|allowed_\w+|allowlist\w*|whitelist\w*|isidentifier|quote_ident|quote_name)\b|sql\.Identifier"
)
_SQL_NAME_SLOT = r"(?:FROM|from|JOIN|join|INTO|into|UPDATE|update|TABLE|table|BY|by|SELECT|select)\s+\{"
# constants, class attributes and the object's own query-building methods are not request data
_AUTHOR_NAME = (r"\s*(?:[A-Z][A-Z0-9_]*|(?:self|cls)\.[\w.]+(?:\(\s*\))?|[\w.]+\._meta\.db_table"
                r"|[\w.]+\.__tablename__)\s*\}")

_ANY_ORIGIN = (r"(?:allow_origins\s*=\s*[\[(]\s*[\"']\*[\"']\s*,?\s*[\])]"
               r"|allow_origin_regex\s*=\s*r?[\"']\^?(?:https\?://)?\.\*\$?[\"'])")


# --- check functions -------------------------------------------------------
_RANDOM_CALL = re.compile(
    r"\brandom\.(?:choice|choices|randint|randrange|random|sample|getrandbits|randbytes)\s*\(|\buuid\.uuid1\s*\(")
_SECRET_NAME = re.compile(
    r"(?:^|_)(?:otp|passcode|nonce|salt|secret|token|password|passwd|csrf|api_?key"
    r"|(?:verification|verify|confirm|confirmation|reset|auth|sms|invite|activation|login|security|recovery|backup|access|pin)_code"
    r"|session_(?:id|key)|(?:secret|signing|private|encryption|reset|activation|license)_key)"
    r"(?:_value|_str|_string|_bytes|_hex|_b64|_plain|_raw|_for_\w+|_?\d+)?$", re.I)
_CODE_NAME = re.compile(r"(?:^|_)code$", re.I)
_OTP_SHAPE = re.compile(r"randint\(\s*10{3,7}\s*,\s*9{4,8}\s*\)|string\.digits|[\"']0123456789[\"']")
_PICK_ONE = re.compile(r"\brandom\.choice\s*\(|\brandom\.choices\s*\((?!.*\bk\s*=)")
_BUILDS = re.compile(r"\bjoin\s*\(|\bfor\b|\+=")
_TARGET = re.compile(r"(?<![\w.])([A-Za-z_][\w.]*)\s*(?::\s*[\w\[\], .]{1,40})?\+?=(?!=)")
_DICT_KEY = re.compile(r"[\"']([A-Za-z_]\w*)[\"']\s*(?::|\]\s*=(?!=))")   # "key": value  or  d["key"] = value
_DEF = re.compile(r"^(\s*)(?:async\s+)?def\s+(\w+)")


def _indent(line):
    return len(line) - len(line.lstrip(" \t"))


def _net_brackets(line):
    return sum(line.count(c) for c in "([{") - sum(line.count(c) for c in ")]}")


def secret_from_random(ctx):
    """S10: a token / password / OTP built with the random module. The secret
    name must be in the same statement: the assignment target, a keyword or
    dict key on the line, or the enclosing function for a return statement."""
    lines = ctx.nostr_lines
    for i, line in enumerate(lines):
        m = _RANDOM_CALL.search(line)
        if m is None:
            continue
        statement_col = line.rfind(";", 0, m.start()) + 1
        names = _TARGET.findall(line[statement_col:m.start()])
        names += _DICT_KEY.findall(ctx.code_lines[i][statement_col:m.start()])
        start = i
        depth = 0
        for j in range(i - 1, max(-1, i - 9), -1):     # statement opened on an earlier line
            if statement_col:
                break
            depth += _net_brackets(lines[j])
            if depth > 0:
                start = j
                col = lines[j].rfind(";") + 1
                names += _TARGET.findall(lines[j][col:])
                break
        if re.match(r"\s*(?:return|yield)\b", lines[start]):
            for j in range(start - 1, max(-1, start - 80), -1):
                d = _DEF.match(lines[j])
                if d and _indent(lines[j]) < _indent(lines[start]):
                    names.append(d.group(2))
                    break
        # token = random.choice(candidates) picks an existing value, it does not make one
        if _PICK_ONE.search(line) and not _BUILDS.search(" ".join(lines[start:i + 2])):
            continue
        for name in names:
            last = name.split(".")[-1]
            if _SECRET_NAME.search(last) or (_CODE_NAME.search(last) and _OTP_SHAPE.search(ctx.code_lines[i])):
                yield i + 1, None
                break


_VERIFY_SIGNATURE_OFF = re.compile(r"[\"']verify_signature[\"']\s*:\s*False\b")
_VERIFY_OFF = re.compile(r"\bverify\s*=\s*False\b")


def jwt_verify_off(ctx):
    """S7: the option in real code, not in a docstring that warns about it:
    in the nostr view a string delimiter survives, the inside of one is blank."""
    for m in _VERIFY_SIGNATURE_OFF.finditer(ctx.code):
        if ctx.nostr[m.start()] in "\"'":
            yield ctx.line_of(m.start()), None
    for line, _callee, args in ctx.calls(r"\bjwt\.decode"):
        if _VERIFY_OFF.search(args):
            yield line, None


_ASYNC_DEF = re.compile(r"^\s*async\s+def\s+\w+")
_SYNC_DEF = re.compile(r"^\s*def\s+\w+")
_BLOCKING = re.compile(
    r"\b(time\.sleep|requests\.(?:get|post|put|patch|delete|head|request)|urllib\.request\.urlopen)\s*\(")


def blocking_in_async(ctx):
    """P9: time.sleep() or a requests call directly inside an async def body
    (nested sync functions are skipped: they may run in a thread)."""
    lines = ctx.nostr_lines
    seen = set()
    for i, line in enumerate(lines):
        if not _ASYNC_DEF.match(line):
            continue
        block = ctx.block_after(i + 1)
        if block is None:
            continue
        skip_to = 0
        for n in range(block[0], block[1] + 1):
            if n <= skip_to or n in seen:
                continue
            if _SYNC_DEF.match(lines[n - 1]):
                inner = ctx.block_after(n)
                skip_to = inner[1] if inner else n
                continue
            m = _BLOCKING.search(lines[n - 1])
            if m:
                seen.add(n)
                yield n, "%s() blocks the event loop inside async def" % m.group(1)


_FOR = re.compile(r"^\s*(?:async\s+)?for\s+(.{1,80}?)\s+in\s+(.{1,200}?):\s*$")
_NOT_PER_ITEM = re.compile(
    r"\b(?:batch\w*|chunk\w*|page\w*|shard\w*|tenant\w*|migration\w*|statement\w*|stmt\w*|schema\w*|table\w*"
    r"|attempt\w*|retry|retries|quer(?:y|ies)|sql\w*|databases?|connections?|dbs?)\b"
    r"|\brange\(\s*\d{1,2}\s*\)|\b(?:chunked|batched)\(", re.I)
_QUERY = re.compile(
    r"\.objects\.(?:get|filter|exclude|create|get_or_create|update_or_create|count)\s*\("
    r"|\b(?:cursor|cur|conn|connection|db|session)\.(?:execute|query|scalar|scalars)\s*\("
    # SQLAlchemy session.get(User, id); not requests.Session().get(url) and not dict.get(key)
    r"|\b(?:db|session)\.get\s*\(\s*(?:\w+\.)?[A-Z]\w*\s*,")
_QUERY_IN_COMPREHENSION = re.compile(
    r"\.objects\.(?:get|filter)\s*\([^\n]{0,120}\)[\w.()]{0,40}\s+for\s+\w+\s+in\s")

_BROAD_EXCEPT = re.compile(
    r"^[ \t]*except(?:[ \t]+(?:Base)?Exception|[ \t]*\([ \t]*(?:Base)?Exception[ \t]*,?[ \t]*\))?(?:[ \t]+as[ \t]+\w+)?[ \t]*:[ \t]*(.*)$")


def swallowed_exception(ctx):
    """Only report a broad handler whose entire body is pass / continue / ...."""
    for i, line in enumerate(ctx.nostr_lines):
        match = _BROAD_EXCEPT.match(line)
        if match is None:
            continue
        inline = match.group(1).strip()
        if inline:
            if inline in ("pass", "continue", "..."):
                yield i + 1, None
            continue
        block = ctx.block_after(i + 1)
        if block is not None:
            body = [s.strip() for s in ctx.nostr_lines[block[0] - 1:block[1]] if s.strip()]
            if len(body) == 1 and body[0] in ("pass", "continue", "..."):
                yield i + 1, None


def query_in_loop(ctx):
    """P6: a database call per item of a for loop or a comprehension. Loops
    over batches, pages, tables, statements and retries are not per-item."""
    lines = ctx.nostr_lines
    seen = set()
    for i, line in enumerate(lines):
        if _QUERY_IN_COMPREHENSION.search(line) and i + 1 not in seen:
            seen.add(i + 1)
            yield i + 1, None
        m = _FOR.match(line)
        if m is None or _NOT_PER_ITEM.search(m.group(1) + " " + m.group(2)):
            continue
        block = ctx.block_after(i + 1)
        if block is None:
            continue
        for n in range(block[0], block[1] + 1):
            if n not in seen and _QUERY.search(lines[n - 1]):
                seen.add(n)
                yield n, None


RULES = [
    # ---------------------------------------------------------------- S1 ---
    {
        "id": "py-sql-fstring",
        "rule": "S1",
        "level": "fix",
        "langs": ["python"],
        # matcher kind 1 of 4: "multiline" - one regex over the whole view, every gap bounded
        "multiline": (
            _FSTR + r"(\"\"\"|'''|\"|')\s*" + _SQL_START + r"(?:(?!\1)[\s\S]){0,800}?"
            r"(?:" + _CMP + r"\s*|'%?)\{(?!\{)[^{}\n]{1,80}\}(?!\.)"
        ),
        # the interpolated thing is a number cast or a placeholder list, not a value
        "unless": r"\{\s*(?:int|float|len|bool)\([^{}]{0,70}\}\Z"
                  r"|\{\s*[\w.]*(?:placeholder|param_?style|marker|qmark|bind)\w*\s*\}\Z|\{\s*ph\s*\}\Z",
        "message": "SQL text built with a value spliced in (f-string): SQL injection",
        "fix": "bind values with cur.execute(sql, params); take column names from an allowlist dict",
        "ref": REF,
        "bad": [
            "cur.execute(f\"SELECT id, email FROM users WHERE name = '{name}'\")\n",
            'query = f"""\n    SELECT * FROM orders\n    WHERE status = {status} AND total > 0\n"""\n',
            'sql = f"UPDATE accounts SET balance = {amount} WHERE id = %s"\n',
            "db.execute(f\"DELETE FROM sessions WHERE token LIKE '%{q}%'\")\n",
        ],
        "good": [
            'cur.execute("SELECT id, email FROM users WHERE name = %s", (name,))\n',
            'cur.execute(f"SELECT id FROM orders WHERE status = %s ORDER BY {column} DESC LIMIT %s", (status, limit))\n',
            'cur.execute(f"SELECT * FROM items WHERE id IN ({placeholders})", ids)\n',
            'logger.info(f"Update {name}: value = {value}")\n',
            'cur.execute(f"SELECT * FROM items WHERE id = {int(item_id)}")\n',
        ],
    },
    {
        "id": "py-sql-format-concat",
        "rule": "S1",
        "level": "fix",
        "langs": ["python"],
        # matcher kind 2 of 4: "pattern" - one regex per line of the view
        "pattern": (
            _SQL_CONTEXT + r"[^\n]{0,200}?(?:"
            # a quoted placeholder: with bound parameters the driver adds the quotes itself
            r"(?:[=<(,]|(?<!-)(?<!->)>|\b(?:LIKE|like|IN|in)\b)\s*'%{0,2}(?:%s|%\(\w+\)s|\{\w*\})%{0,2}'"
            # "... = %s" % value
            r"|" + _CMP + r"\s*(?:%[sd]|%\(\w+\)[sd])[^\"'\n]{0,200}[\"']{1,3}\s*%(?!=)\s*[\w(\[]"
            # "... = {}".format(value)
            r"|" + _CMP + r"\s*\{[\w.]*\}[^\"'\n]{0,200}[\"']{1,3}\s*\.format\s*\("
            # "... = " + value
            r"|" + _CMP + r"\s*'?%?\s*[\"']{1,3}\s*\+\s*(?![\"'])[\w(]"
            r")"
        ),
        # a log line, or a value that is an ALL_CAPS constant of the module
        "unless": _NOT_SQL_LINE + r"|[\"']\s*[%+]\s*\(?[A-Z][A-Z0-9_]{2,}\s*(?:[,)+]|$)",
        "message": "SQL text built with a value spliced in (%, .format() or +): SQL injection",
        "fix": "keep the SQL constant and bind values: cur.execute(\"... WHERE name = %s\", (name,)); no quotes around placeholders",
        "ref": REF,
        "bad": [
            "cur.execute(\"SELECT * FROM users WHERE name = '%s'\" % name)\n",
            'cur.execute("SELECT * FROM users WHERE id = %s" % user_id)\n',
            'sql = "SELECT * FROM users WHERE id = {}".format(user_id)\n',
            'query = "SELECT * FROM users WHERE email = \'" + email + "\'"\n',
            "rows = db.execute(\"INSERT INTO logs (msg, lvl) VALUES ('{}', '{}')\".format(msg, lvl))\n",
            "sql += \" AND name LIKE '%\" + term + \"%'\"\n",
        ],
        "good": [
            'cur.execute("SELECT * FROM users WHERE name = %s", (name,))\n',
            'cur.execute("SELECT * FROM users WHERE " + " AND ".join(clauses), params)\n',
            'cur.execute("SELECT * FROM %s WHERE id = %%s" % TABLE, (item_id,))\n',
            "logger.info(\"no row where id = '%s'\" % item_id)\n",
            "cur.execute(\"SELECT * FROM events WHERE at > now() - interval '7 days' AND kind = %s\", (kind,))\n",
            "index = \"(company_id, code) WHERE code = '%s'\" % DOCUMENT_CODE\n",
            "clause = \"AND prefix >= LEFT(a.code->>'%(root_id)s', 3)\"   # a JSON key, bound by the driver\n",
        ],
    },
    {
        "id": "py-sql-fstring-identifier",
        "rule": "S1",
        "level": "check",
        "langs": ["python"],
        # matcher kind 3 of 4: "call" - callee regex plus tests on the balanced argument text
        "call": {
            "callee": r"\.(?:execute|executemany|raw|extra)|(?<![\w.])text|\bsa\.text|\b(?:RawSQL|read_sql|read_sql_query)",
            "args_match": r"^\s*(?:[fF][rR]?|[rR][fF])(\"\"\"|'''|\"|')(?:(?!\1)[\s\S]){0,800}?\b" + _SQL_NAME_SLOT
            + r"(?!\{|" + _AUTHOR_NAME + r")",
        },
        # an allowlist lookup close by is the correct form
        "unless_near": (_ALLOWLIST_NEARBY, 8),
        "message": "Table or column name interpolated into SQL: placeholders cannot carry identifiers",
        "fix": "map the request value through a fixed dict (SORTS[key]) or use psycopg.sql.Identifier; unknown key -> 400",
        "ref": REF,
        "bad": [
            'cur.execute(f"SELECT * FROM {table} WHERE id = %s", (item_id,))\n',
            'rows = session.execute(text(f"SELECT id, name FROM users ORDER BY {sort} {direction}"))\n',
            'qs = Order.objects.raw(\n    f"SELECT * FROM orders ORDER BY {request.GET[\'sort\']}"\n)\n',
            'cr.execute(f"SELECT {self._columns()} FROM {table}")\n',
        ],
        "good": [
            'SORTS = {"created": "created_at", "total": "total_cents"}\ncolumn = SORTS[sort_key]\n'
            'cur.execute(f"SELECT id FROM orders WHERE status = %s ORDER BY {column} DESC", (status,))\n',
            'cur.execute(f"SELECT * FROM {TABLE_NAME} WHERE id = %s", (item_id,))\n',
            'cur.execute(f"SELECT * FROM {self.table} WHERE id = %s", (item_id,))\n',
            'cur.execute("SELECT * FROM orders ORDER BY created_at DESC LIMIT %s", (limit,))\n',
            'cr.execute(f"CREATE VIEW {self._table} AS (SELECT {self._select()} FROM {self._from()})")\n',
        ],
    },
    {
        "id": "py-subprocess-shell",
        "rule": "S1",
        "level": "fix",
        "langs": ["python"],
        "view": "nostr",   # string contents are blanked, so a literal command is only quotes and spaces
        "call": {
            "callee": r"(?<![\w.])(?:subprocess\.|sp\.)?(?:run|call|check_call|check_output|Popen)",
            "args_match": r"\bshell\s*=\s*True\b",
        },
        "unless": _ONLY_LITERALS + "|" + _ONLY_CONSTANT,
        "message": "Shell command line built from a value (shell=True): command injection",
        "fix": "pass an argv list and no shell: subprocess.run([prog, \"--\", arg], check=True, timeout=30)",
        "ref": REF,
        "bad": [
            'subprocess.run(f"convert {src} {dst}", shell=True)\n',
            "out = subprocess.check_output(cmd, shell=True, text=True)\n",
            'subprocess.Popen(\n    "grep " + pattern + " app.log",\n    shell=True,\n    stdout=subprocess.PIPE,\n)\n',
        ],
        "good": [
            'subprocess.run(["convert", src, dst], check=True, timeout=30)\n',
            'subprocess.run("ls -la | wc -l", shell=True, check=True)\n',
            "subprocess.run(cmd, shell=False, check=True)\n",
            '# subprocess.run(cmd, shell=True)\nprint("never use shell=True")\n',
            "subprocess.run(BUILD_COMMAND, shell=True, check=True)\n",
        ],
    },
    {
        "id": "py-os-system",
        "rule": "S1",
        "level": "fix",
        "langs": ["python"],
        "view": "nostr",
        "call": {
            "callee": r"\bos\.(?:system|popen)|\bsubprocess\.(?:getoutput|getstatusoutput)"
                      r"|\basyncio\.create_subprocess_shell",
        },
        "unless": (
            _ONLY_LITERALS + "|" + _ONLY_CONSTANT
            # os.system("cls" if os.name == "nt" else "clear")
            + r"|\(\s*" + _LIT + r"\s*if\s[^()\"'\n]{1,60}(?:" + _LIT + r")?\s*else\s*" + _LIT + r"\s*\)"
        ),
        "message": "Shell command line built from a value (os.system, os.popen, getoutput): command injection",
        "fix": "run the program directly: subprocess.run([prog, \"--\", arg], check=True, timeout=30); no shell string",
        "ref": REF,
        "bad": [
            'os.system("ping -c 1 " + host)\n',
            'os.system(f"tar czf {name}.tgz {folder}")\n',
            "text = os.popen(command).read()\n",
        ],
        "good": [
            'os.system("clear")\n',
            'subprocess.run(["ping", "-c", "1", host], check=True, timeout=10)\n',
            'proc = await asyncio.create_subprocess_exec("ping", "-c", "1", host)\n',
            'os.system("cls" if os.name == "nt" else "clear")\n',
        ],
    },
    {
        "id": "py-eval-dynamic",
        "rule": "S1",
        "level": "check",
        "langs": ["python"],
        "view": "nostr",
        "call": {"callee": r"(?<![\w.])(?:eval|exec)"},
        "excludes": r"^def (?:eval|exec)\(|^\s*from [\w.]+ import [^\n]{0,200}\b(?:eval|exec)\b",   # another eval
        "unless": _ONLY_LITERALS,
        "message": "eval() / exec() on a value that is not a literal: data runs as code",
        "fix": "ast.literal_eval(text) for literals, json.loads for data, a dict of allowed callables for dispatch",
        "ref": REF,
        "bad": [
            "result = eval(expression)\n",
            'value = eval(request.args["q"])\n',
            "exec(code, namespace)\n",
        ],
        "good": [
            "value = ast.literal_eval(text)\n",
            'two = eval("1 + 1")\n',
            "model.eval()\n",
            "class Node:\n    def eval(self, env):\n        return env[self.name]\n",
            "from odoo.tools.safe_eval import safe_eval as eval\nvalue = eval(expression)\n",
        ],
    },
    # ---------------------------------------------------------------- S3 ---
    {
        "id": "py-unescaped-markup",
        "rule": "S3",
        "level": "fix",
        "langs": ["python"],
        "view": "nostr",
        "call": {
            "callee": r"(?<![\w.])(?:mark_safe|Markup|render_template_string)|\bmarkupsafe\.Markup"
                      r"|\bflask\.render_template_string",
            "args_match": r"^\s*(?:[fF][rR]?|[rR][fF])" + _Q + r"[^\"']{0,400}\{"
                          r"|" + _Q + r"\s*(?:%(?!=)\s*[\w(\[]|\+\s*(?!" + _FIXED_HTML + r")[\w(])|\.format\s*\("
                          r"|^\s*(?!" + _FIXED_HTML + r")[\w.]+\s*\+",
        },
        "unless": r"\b(?:escape|conditional_escape|bleach\.clean|nh3\.clean|format_html|urlencode|quote)\s*\(",
        "message": "HTML or template source built from data and marked safe: XSS or template injection",
        "fix": "pass data as values: format_html(\"<b>{}</b>\", name), Markup(\"<b>{}</b>\").format(name), render_template(\"page.html\", name=name)",
        "ref": REF,
        "bad": [
            'return mark_safe(f"<b>{user.name}</b>")\n',
            'html = Markup("<a href=\'%s\'>link</a>" % url)\n',
            'return render_template_string("<h1>Hello " + name + "</h1>")\n',
            'label = mark_safe("<span>{}</span>".format(title))\n',
        ],
        "good": [
            'return format_html("<b>{}</b>", user.name)\n',
            'html = Markup("<a href=\'{}\'>link</a>").format(url)\n',
            'return render_template_string("<h1>Hello {{ name }}</h1>", name=name)\n',
            'icon = mark_safe("<i class=\'icon\'></i>")\n',
            'label = mark_safe("<span>%s</span>" % escape(title))\n',
            'line = Markup("<li>{}: " + _("Received") + " {}</li>").format(name, qty)\n',
        ],
    },
    # ---------------------------------------------------------------- S4 ---
    {
        "id": "py-yaml-load",
        "rule": "S4",
        "level": "fix",
        "langs": ["python"],
        "call": {
            "callee": r"\byaml\.(?:load|load_all|unsafe_load|unsafe_load_all|full_load|full_load_all)",
            # a safe loader, or a loader class of the project (its base class decides)
            "args_missing": r"(?:Safe|Base)Loader\b|,\s*(?:Loader\s*=\s*)?(?!(?:yaml\.)?C?(?:Full|Unsafe)?Loader\b)(?!Loader\s*=)[\w.]+\s*,?\s*$",
        },
        "requires": r"^\s*(?:import (?:[\w., ]{1,80},\s*)?yaml\b|from yaml import\b)",   # PyYAML is imported in this file
        "excludes": r"\bruamel\b|\bYAML\(",                        # ruamel.yaml: yaml = YAML(); yaml.load() is safe
        "message": "PyYAML object-capable loader used instead of safe_load / SafeLoader",
        "fix": "yaml.safe_load(stream), or yaml.load(stream, Loader=yaml.SafeLoader)",
        "ref": REF,
        "bad": [
            "import yaml\nconfig = yaml.load(stream)\n",
            "import yaml\nconfig = yaml.load(stream, Loader=yaml.FullLoader)\n",
            "import yaml\ndata = yaml.unsafe_load(body)\n",
            "import yaml\nconfig = yaml.load(stream, yaml.CLoader)\n",
        ],
        "good": [
            "import yaml\nconfig = yaml.safe_load(stream)\n",
            "import yaml\nconfig = yaml.load(stream, Loader=yaml.SafeLoader)\n",
            "from ruamel.yaml import YAML\nyaml = YAML()\nconfig = yaml.load(stream)\n",
            "config = yaml.load(stream)  # no PyYAML import here: another object named yaml\n",
            "import yaml\nclass StrictLoader(yaml.SafeLoader):\n    pass\nconfig = yaml.load(stream, Loader=StrictLoader)\n",
        ],
    },
    {
        "id": "py-pickle-load",
        "rule": "S4",
        "level": "check",
        "langs": ["python"],
        "view": "nostr",
        "call": {
            "callee": r"\b(?:pickle|cPickle|_pickle|dill|cloudpickle|marshal)\.loads?|\bpickle\.Unpickler"
                      r"|\bshelve\.open|\bjoblib\.load|\bjsonpickle\.decode|\b(?:pd|pandas)\.read_pickle",
        },
        "message": "Native deserializer (pickle family): bytes that an outsider can change can run code",
        "fix": "use json / msgpack for anything you did not write yourself; keep pickle for your own files and say so",
        "ref": REF,
        "bad": [
            "obj = pickle.loads(payload)\n",
            'with open(path, "rb") as fh:\n    model = pickle.load(fh)\n',
            "model = joblib.load(model_path)\n",
        ],
        "good": [
            "obj = json.loads(payload)\n",
            "blob = pickle.dumps(obj)\n",
            'note = "pickle.loads(data) is unsafe"\n',
        ],
    },
    # ---------------------------------------------------------------- S5 ---
    {
        "id": "py-tar-extractall",
        "rule": "S5",
        "level": "check",
        "langs": ["python"],
        "call": {"callee": r"\.extractall", "args_missing": r"\bfilter\s*="},
        "requires": r"\btarfile\b",
        "unless_near": (r"[Zz]ip|py7zr|rarfile", 6),   # zipfile.extractall has no filter and strips ".." itself
        "message": "tarfile extractall without filter=: members can write outside the target (before Python 3.14)",
        "fix": "tar.extractall(dest, filter=\"data\") after checking the member count and total size",
        "ref": REF,
        "bad": [
            'import tarfile\nwith tarfile.open(path) as tar:\n    tar.extractall(dest)\n',
            'import tarfile\ntar = tarfile.open(fileobj=upload)\ntar.extractall(path=dest)\n',
        ],
        "good": [
            'import tarfile\nwith tarfile.open(path) as tar:\n    tar.extractall(dest, filter="data")\n',
            'import zipfile\nwith zipfile.ZipFile(path) as zf:\n    zf.extractall(dest)\n',
            'import tarfile, zipfile\nwith zipfile.ZipFile(path) as archive:\n    archive.extractall(dest)\n',
        ],
    },
    {
        "id": "py-upload-filename-path",
        "rule": "S5",
        "level": "fix",
        "langs": ["python"],
        "pattern": (
            r"\bos\.path\.join\s*\([^()\n]{0,200}\.filename\b"
            r"|[\w)\]]\s*/\s*[\w.]+\.filename\b"
            r"|\bopen\s*\(\s*[\w.]+\.filename\b"
            r"|\.save\s*\(\s*[\w.]+\.filename\b"
            r"|\{[^{}\n]{1,60}\}/\{\s*[\w.]+\.filename\s*\}"
            r"|\bPath\s*\([^()\n]{1,100},\s*[\w.]+\.filename\b"
            r"|(?:\bopen|\.save)\s*\(\s*[\"'][^\"'\n]{0,100}[\"']\s*\+\s*[\w.]+\.filename\b"
            r"|(?:\bopen|\.save)\s*\(\s*[fF][\"'][^\"'{}\n]{0,100}\{\s*[\w.]+\.filename\s*\}"
        ),
        "requires": r"\bUploadFile\b|\brequest\.files\b|\bFileStorage\b|\brequest\.FILES\b",
        "unless": r"secure_filename|basename|uuid|sanitiz|safe_",
        "message": "The client's upload file name is used in a path: path traversal, overwritten files",
        "fix": "save under a server-made name: dest = base / f\"{uuid.uuid4().hex}{suffix}\", suffix from an allowlist; keep .filename as data only",
        "ref": REF,
        "bad": [
            'f = request.files["doc"]\nf.save(os.path.join(app.config["UPLOAD_FOLDER"], f.filename))\n',
            "async def upload(file: UploadFile):\n    dest = UPLOAD_DIR / file.filename\n",
            'async def upload(file: UploadFile):\n    with open(f"{UPLOAD_DIR}/{file.filename}", "wb") as out:\n        pass\n',
            'f = request.files["doc"]\nf.save("/srv/uploads/" + f.filename)\n',
            'async def upload(file: UploadFile):\n    with open(f"uploads/{file.filename}", "wb") as out:\n        pass\n',
        ],
        "good": [
            "async def upload(file: UploadFile):\n    dest = UPLOAD_DIR / f\"{uuid.uuid4().hex}.pdf\"\n",
            'f = request.files["doc"]\nf.save(os.path.join(folder, secure_filename(f.filename)))\n',
            "async def upload(file: UploadFile):\n    log.info(\"got %s\", file.filename)\n",
            "dest = os.path.join(out_dir, args.filename)   # a CLI argument, no upload in this file\n",
        ],
    },
    # ---------------------------------------------------------------- S7 ---
    {
        "id": "py-jwt-verify-off",
        "rule": "S7",
        "level": "fix",
        "langs": ["python"],
        "check": jwt_verify_off,
        "message": "Token claims are read without checking the signature: anyone can forge them",
        "fix": "jwt.decode(token, key, algorithms=[\"RS256\"], audience=AUD, issuer=ISS, options={\"require\": [\"exp\", \"iat\"]})",
        "ref": REF,
        "bad": [
            'claims = jwt.decode(token, options={"verify_signature": False})\n',
            "claims = jwt.decode(token, key, verify=False)\n",
            "claims = jwt.decode(\n    token,\n    key,\n    verify=False,\n)\n",
        ],
        "good": [
            'claims = jwt.decode(token, key, algorithms=["RS256"], audience=AUD, issuer=ISS)\n',
            "header = jwt.get_unverified_header(token)\n",
            '# options={"verify_signature": False} is never acceptable\n',
            '"""\nNever pass options={"verify_signature": False} here.\n"""\n',
        ],
    },
    {
        "id": "py-jwt-no-algorithms",
        "rule": "S7",
        "level": "fix",
        "langs": ["python"],
        "call": {
            "callee": r"\bjwt\.decode",
            # algorithms=..., a third positional argument, **kwargs, or verification off (py-jwt-verify-off)
            "args_missing": r"\balgorithms\s*=|^[^,()]+,(?:[^,()]|\([^()]{0,200}\)){1,300},\s*(?!\w+\s*=)[\w.\[]|\*\*|verify_signature|\bverify\s*=",
        },
        "requires": r"^\s*(?:import (?:[\w., ]{1,80},\s*)?jwt\b|from jose\b|import jose\b)",
        "message": "jwt.decode without pinned algorithms=: verified decoding requires an explicit algorithm allowlist",
        "fix": "pin the algorithm: jwt.decode(token, key, algorithms=[\"RS256\"], audience=AUD, issuer=ISS)",
        "ref": REF,
        "bad": [
            "import jwt\nclaims = jwt.decode(token, SECRET)\n",
            "from jose import jwt\nclaims = jwt.decode(\n    token,\n    key,\n    audience=AUD,\n)\n",
        ],
        "good": [
            'import jwt\nclaims = jwt.decode(token, SECRET, algorithms=["HS256"])\n',
            'import jwt\nclaims = jwt.decode(token, SECRET, ["HS256"])\n',
            "import jwt\nclaims = jwt.decode(token, SECRET, **decode_options)\n",
            'import jwt\nclaims = jwt.decode(token, signing_key(token).key, ["RS256"])\n',
        ],
    },
    # ---------------------------------------------------------- S9 / S10 ---
    {
        "id": "py-password-fast-hash",
        "rule": "S9",
        "level": "fix",
        "langs": ["python"],
        "view": "nostr",   # the name must be an identifier, not a word inside a string
        "call": {
            "callee": r"\bhashlib\.(?:md5|sha1|sha224|sha256|sha384|sha512|sha3_256|sha3_512|blake2b|blake2s|new)",
            "args_match": r"(?<![A-Za-z0-9])(?:password|passwd|pwd|passphrase)(?:_bytes|_str|_raw|_plain|_text|\d)?(?![A-Za-z0-9_])",
        },
        # a pre-hash before bcrypt, the k-anonymity lookup of a breach API, HTTP digest auth (the protocol says MD5)
        "unless_near": (r"bcrypt|argon2|scrypt|pbkdf2|pwned|hibp|PasswordHasher|pwdlib|\brealm\b", 3),
        "message": "Password hashed with a fast digest (hashlib): a leaked table is cracked offline",
        "fix": "argon2.PasswordHasher().hash(password) and .verify(stored, password) (argon2-cffi), or Django make_password / check_password",
        "ref": REF,
        "bad": [
            "hashed = hashlib.sha256(password.encode()).hexdigest()\n",
            'digest = hashlib.md5((salt + user.password).encode("utf-8")).hexdigest()\n',
            "stored = hashlib.sha512(\n    new_password.encode()\n).hexdigest()\n",
        ],
        "good": [
            "hashed = argon2.PasswordHasher().hash(password)\n",
            "token_hash = hashlib.sha256(password_reset_token.encode()).hexdigest()\n",
            "checksum = hashlib.sha256(data).hexdigest()\n",
            "digest = hashlib.sha256(password.encode()).digest()\nhashed = bcrypt.hashpw(base64.b64encode(digest), bcrypt.gensalt())\n",
            'prefix = hashlib.sha1(password.encode()).hexdigest().upper()[:5]\nurl = "https://api.pwnedpasswords.com/range/" + prefix\n',
            'ha1 = hashlib.md5(f"{user}:{realm}:{password}".encode()).hexdigest()\n',
        ],
    },
    {
        "id": "py-random-for-secret",
        "rule": "S10",
        "level": "fix",
        "langs": ["python"],
        # matcher kind 4 of 4: "check" - a function check(ctx) that yields (line, message_or_None)
        "check": secret_from_random,
        "unless": r"vocab|logits|probs|probabilit|weights\s*=|corpus|\bwords\b|sentence",
        "message": "A token, password, code or key comes from a predictable random generator (random module)",
        "fix": "use secrets: secrets.token_urlsafe(32), secrets.token_hex(16), secrets.choice(alphabet), f\"{secrets.randbelow(10**6):06d}\"",
        "ref": REF,
        "bad": [
            'token = "".join(random.choices(string.ascii_letters + string.digits, k=32))\n',
            "def generate_otp():\n    return str(random.randint(100000, 999999))\n",
            'user.reset_token = "".join(\n    random.choice(ALPHABET) for _ in range(40)\n)\n',
            "code = random.randint(100000, 999999)\n",
            'session["csrf_token"] = "%032x" % random.getrandbits(128)\n',
        ],
        "good": [
            "token = secrets.token_urlsafe(32)\n",
            "delay = random.uniform(0.5, 1.5)\nwinner = random.choice(players)\n",
            "password_length = random.randint(12, 16)\n",
            "next_token = random.choices(vocab, weights=probs)[0]\n",
            "status_code = random.choice([200, 404, 500])\n",
            "token = secrets.token_urlsafe(32); player = random.choice(players)\n",
            "token = secrets.token_urlsafe(32); player = (\n    random.choice(players)\n)\n",
            "next_token = random.choice(candidates)\n",
        ],
    },
    {
        "id": "py-tls-verify-off",
        "rule": "S10",
        "level": "fix",
        "langs": ["python"],
        "view": "nostr",
        # self.check_hostname / self.verify_mode: a class that implements a context, not a caller
        "pattern": (
            r"\bverify(?:_ssl)?\s*=\s*False\b(?![ \t]+if\b)|\bssl\._create_unverified_context\b"
            r"|\bcert_reqs\s*=\s*(?:ssl\.)?CERT_NONE\b|(?<!\bself)\.verify_mode\s*=\s*(?:ssl\.)?CERT_NONE\b"
            r"|(?<!\bself)\.check_hostname\s*=\s*False\b|\bTCPConnector\s*\([^\n]{0,200}\bssl\s*=\s*False\b"
        ),
        "requires": r"^\s*(?:import|from)\s+(?:requests|httpx|aiohttp|urllib3|urllib|ssl|websockets?|grpc|boto3"
                    r"|botocore|httplib2|elasticsearch|opensearchpy|docker|kubernetes|hvac|ldap3|smtplib)\b",
        "unless": r"\bjwt\.|\bdecode\s*\(|\bcert_verify\s*\(",
        "message": "TLS certificate verification is off: anyone on the path can read and change the traffic",
        "fix": "keep verification on; for a private CA pass verify=\"/path/ca.pem\" or ssl.create_default_context(cafile=...)",
        "ref": REF,
        "bad": [
            "import requests\nr = requests.get(url, verify=False, timeout=10)\n",
            "import ssl\nctx = ssl._create_unverified_context()\n",
            "import ssl\nctx = ssl.create_default_context()\nctx.check_hostname = False\nctx.verify_mode = ssl.CERT_NONE\n",
            "import aiohttp\nconnector = aiohttp.TCPConnector(ssl=False)\n",
        ],
        "good": [
            'import requests\nr = requests.get(url, verify="/etc/ssl/private-ca.pem", timeout=10)\n',
            "import requests\nverify = True\nr = requests.get(url, verify=verify, timeout=10)\n",
            'import requests\nprint("never pass verify=False")\n',
            "result = schema.check(document, verify=False)   # no HTTP or TLS library in this file\n",
            "import requests\nverify = False if settings.INSECURE else CA_FILE\n",
        ],
    },
    # --------------------------------------------------------------- S11 ---
    {
        "id": "py-log-secret",
        "rule": "S11",
        "level": "check",
        "langs": ["python"],
        "view": "nostr",   # a word inside the message text does not count; an interpolated name does
        "flags": "i",
        "call": {
            "callee": r"\b_?log(?:ger|ging)?\.(?:debug|info|warning|warn|error|exception|critical|log)|(?<![\w.])print",
            "args_match": (
                r"(?<![A-Za-z0-9])(?:password|passwd|secret|api_?key|access_token|refresh_token|auth_token|id_token"
                r"|bearer_token|private_key|client_secret|authorization|cvv|card_number|credit_card)(?![A-Za-z0-9_(])"
                r"|(?<![A-Za-z0-9_])token(?![A-Za-z0-9_(])"
            ),
        },
        "unless": r"\b(?:len|bool|type|mask\w*|redact\w*|hash\w*|obfuscate\w*)\s*\(",
        "excludes": r"tokeniz|\bnltk\b|\bspacy\b|\b[Ll]exer\b|\b[Pp]arser\b|\bast\b|sqlparse|pygments|tiktoken",
        "max_per_file": 5,
        "message": "A password, token or key is written to the log",
        "fix": "log who or what, never the value: logger.info(\"token issued for user %s\", user.id); redact with a logging.Filter",
        "ref": REF,
        "bad": [
            'logger.info("login for %s with password %s", username, password)\n',
            'print(f"Using API key {api_key}")\n',
            'logging.debug(\n    "token refreshed: %s",\n    token,\n)\n',
        ],
        "good": [
            'logger.info("password reset requested for user %s", user.id)\n',
            'logger.debug("token length %d", len(token))\n',
            'print("Enter your password:")\n',
            'logger.info("tokens used: %d of %d", usage.total_tokens, max_tokens)\n',
        ],
    },
    {
        "id": "py-secret-key-literal",
        "rule": "S11",
        "level": "fix",
        "langs": ["python"],
        "pattern": (
            r"^\s*(?:[\w.]+\.)?(?:SECRET_KEY|JWT_SECRET(?:_KEY)?|secret_key)\s*(?::\s*str\s*)?=\s*[rbu]?[\"'][^\"'\n]{8,}[\"']\s*$"
            r"|\[\s*[\"'](?:SECRET_KEY|JWT_SECRET_KEY)[\"']\s*\]\s*=\s*[\"'][^\"'\n]{8,}[\"']"
        ),
        # a template placeholder, or the NAME of a variable, not a value
        "unless": r"\{\{|\$\{|<[A-Za-z_ -]+>|=\s*[\"'][A-Z]+(?:_[A-Z]+)+[\"']",
        "mask_excerpt": True,                    # never echo the secret back
        "message": "Signing secret written as a literal in the source",
        "fix": "read it at startup: SECRET_KEY = os.environ[\"SECRET_KEY\"] (a missing key stops the start); rotate the leaked value",
        "ref": REF,
        "bad": [
            'SECRET_KEY = "django-insecure-4h^2k#q9x!w7z$e1r5t8y0u3i6o"\n',
            'app.secret_key = "super-secret-key-123"\n',
            'app.config["SECRET_KEY"] = "dev-secret-do-not-use"\n',
        ],
        "good": [
            'SECRET_KEY = os.environ["SECRET_KEY"]\n',
            'app.secret_key = os.environ["FLASK_SECRET_KEY"]\n',
            'SECRET_KEY = "<your-secret-key>"\n',
            'SECRET_KEY_ENV = "DJANGO_SECRET_KEY"\n',
            'JWT_SECRET = "JWT_SECRET"   # the name of the setting\n',
        ],
    },
    # --------------------------------------------------------------- S15 ---
    {
        "id": "py-cors-wildcard-credentials",
        "rule": "S15",
        "level": "fix",
        "langs": ["python"],
        "call": {
            "callee": r"\badd_middleware|\bCORSMiddleware",
            "args_match": (
                _ANY_ORIGIN + r"[\s\S]{0,400}allow_credentials\s*=\s*True"
                r"|allow_credentials\s*=\s*True[\s\S]{0,400}" + _ANY_ORIGIN
            ),
        },
        "message": "CORS allows every origin together with credentials: any site can act as the user",
        "fix": "list exact origins: allow_origins=[\"https://app.example.com\"]; keep allow_credentials=True only with that list",
        "ref": REF,
        "bad": [
            'app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)\n',
            'app.add_middleware(\n    CORSMiddleware,\n    allow_credentials=True,\n    allow_origins=["*"],\n    allow_methods=["*"],\n)\n',
            'app.add_middleware(CORSMiddleware, allow_origin_regex=".*", allow_credentials=True)\n',
        ],
        "good": [
            'app.add_middleware(CORSMiddleware, allow_origins=["https://app.example.com"], allow_credentials=True)\n',
            'app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["GET"])\n',
            "app.add_middleware(CORSMiddleware, allow_origins=settings.cors_origins, allow_credentials=True)\n",
        ],
    },
    {
        "id": "py-django-cors-allow-all",
        "rule": "S15",
        "level": "fix",
        "langs": ["python"],
        "pattern": r"^CORS_(?:ALLOW_ALL_ORIGINS|ORIGIN_ALLOW_ALL)\s*=\s*True\b",
        "requires": r"^CORS_ALLOW_CREDENTIALS\s*=\s*True\b",   # only the combination is the defect
        "message": "CORS allows every origin together with credentials: any site can act as the user",
        "fix": "CORS_ALLOWED_ORIGINS = [\"https://app.example.com\"]; remove CORS_ALLOW_ALL_ORIGINS",
        "ref": REF,
        "bad": [
            "CORS_ALLOW_ALL_ORIGINS = True\nCORS_ALLOW_CREDENTIALS = True\n",
            "CORS_ALLOW_CREDENTIALS = True\nCORS_ORIGIN_ALLOW_ALL = True\n",
        ],
        "good": [
            'CORS_ALLOWED_ORIGINS = ["https://app.example.com"]\nCORS_ALLOW_CREDENTIALS = True\n',
            "CORS_ALLOW_ALL_ORIGINS = True   # public, read-only API without cookies\n",
        ],
    },
    # --------------------------------------------------------- S16 / S19 ---
    {
        "id": "py-except-pass",
        "rule": "S16",
        "level": "check",
        "langs": ["python"],
        "check": swallowed_exception,
        "message": "Broad catch with an empty body: the failure disappears",
        "fix": "catch the specific exception; log it with logger.exception(\"...\") or re-raise; when a check fails, deny",
        "ref": REF,
        "bad": [
            "try:\n    charge(order)\nexcept Exception:\n    pass\n",
            "for item in items:\n    try:\n        sync(item)\n    except:\n        continue\n",
            "try:\n    verify(token)\nexcept Exception as exc:  # ignore\n\n    pass\n",
            "try:\n    charge(order)\nexcept BaseException: pass\n",
            "try:\n    charge(order)\nexcept (Exception):\n    pass\n",
        ],
        "good": [
            "try:\n    charge(order)\nexcept PaymentError:\n    pass\n",
            'try:\n    charge(order)\nexcept Exception:\n    logger.exception("charge failed")\n    raise\n',
            "try:\n    os.remove(path)\nexcept FileNotFoundError:\n    pass\n",
            "try:\n    charge(order)\nexcept Exception:\n    pass\n    recover(order)\n",
            "try:\n    charge(order)\nexcept Exception: pass; recover(order)\n",
        ],
    },
    {
        "id": "py-flask-debug-run",
        "rule": "S19",
        "level": "check",
        "langs": ["python"],
        "view": "nostr",
        "call": {"callee": r"\b(?:app|application|flask_app|server)\.run", "args_match": r"\bdebug\s*=\s*True\b"},
        "message": "app.run(debug=True): the Werkzeug debugger executes code for anyone who reaches the port",
        "fix": "drop debug=True; take it from the environment for local runs and serve production with gunicorn / uvicorn",
        "ref": REF,
        "bad": [
            'if __name__ == "__main__":\n    app.run(debug=True)\n',
            'app.run(\n    host="0.0.0.0",\n    port=5000,\n    debug=True,\n)\n',
        ],
        "good": [
            'if __name__ == "__main__":\n    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")\n',
            'app.run(host="127.0.0.1", port=5000)\n',
            "trainer.run(debug=True)\n",
        ],
    },
    {
        "id": "py-django-debug-true",
        "rule": "S19",
        "level": "check",
        "langs": ["python"],
        "pattern": r"^DEBUG\s*=\s*True\b",
        # only the settings modules that production loads; dev.py / local.py / test.py may say True
        "paths": r"(?:^|/)settings\.py$|(?:^|/)settings/(?:__init__|base|common|prod|production)\.py$",
        "sample_name": "config/settings.py",   # the samples need a path that "paths" accepts
        "message": "DEBUG = True in a settings module that production loads: tracebacks and settings reach the client",
        "fix": "DEBUG = os.environ.get(\"DJANGO_DEBUG\") == \"1\"; verify with: python manage.py check --deploy",
        "ref": REF,
        "bad": [
            "DEBUG = True\nALLOWED_HOSTS = []\n",
            'import os\n\nDEBUG = True  # TODO turn off\n',
        ],
        "good": [
            'DEBUG = os.environ.get("DJANGO_DEBUG") == "1"\n',
            "DEBUG = False\n",
            "# DEBUG = True\nTEMPLATE_DEBUG = True\n",
        ],
    },
    # ---------------------------------------------------------------- P6 ---
    {
        "id": "py-query-in-loop",
        "rule": "P6",
        "level": "check",
        "langs": ["python"],
        "check": query_in_loop,
        "max_per_file": 5,
        "message": "Database call inside a loop: one round trip per item (N+1)",
        "fix": "fetch once before the loop: filter(id__in=ids), in_bulk, select_related / prefetch_related; write with bulk_create / executemany",
        "ref": REF,
        "bad": [
            "for order in orders:\n    customer = Customer.objects.get(id=order.customer_id)\n    send(customer)\n",
            'for user_id in user_ids:\n    cur.execute("SELECT name FROM users WHERE id = %s", (user_id,))\n',
            "names = [User.objects.get(pk=i).name for i in ids]\n",
            "async for row in stream:\n    result = await session.execute(select(Item).where(Item.id == row.item_id))\n",
            "for order in orders:\n    user = session.get(User, order.user_id)\n",
        ],
        "good": [
            "customers = Customer.objects.in_bulk([o.customer_id for o in orders])\nfor order in orders:\n    send(customers[order.customer_id])\n",
            "for batch in chunked(rows, 1000):\n    cur.executemany(INSERT_SQL, batch)\n    cur.execute(TOUCH_SQL, (len(batch),))\n",
            "for statement in MIGRATION_STATEMENTS:\n    cursor.execute(statement)\n",
            "for attempt in range(3):\n    try:\n        return session.execute(stmt)\n    except OperationalError:\n        time.sleep(0.2)\n",
            "for url in urls:\n    response = session.get(url, timeout=5)\n",
            "for name in names:\n    count = cur.get(name)\n",
        ],
    },
    # ---------------------------------------------------------------- P9 ---
    {
        "id": "py-blocking-in-async",
        "rule": "P9",
        "level": "fix",
        "langs": ["python"],
        "check": blocking_in_async,
        "unless": r"to_thread|run_in_executor|\blambda\b",
        "in_tests": True,   # an async test that blocks the loop is the same bug
        "message": "Blocking call inside async def: it stalls every other task on the event loop",
        "fix": "await asyncio.sleep(n); httpx.AsyncClient for HTTP; await asyncio.to_thread(fn, *args) for a blocking library",
        "ref": REF,
        "bad": [
            "async def poll(job):\n    while not job.done:\n        time.sleep(1)\n",
            "async def fetch_profile(user_id):\n    resp = requests.get(f\"{API}/users/{user_id}\", timeout=5)\n    return resp.json()\n",
        ],
        "good": [
            "async def poll(job):\n    while not job.done:\n        await asyncio.sleep(1)\n",
            "def poll(job):\n    time.sleep(1)\n",
            "async def fetch(url):\n    def _get():\n        return requests.get(url, timeout=5)\n    return await asyncio.to_thread(_get)\n",
            "async def fetch(url):\n    return await loop.run_in_executor(None, lambda: requests.get(url, timeout=5))\n",
        ],
    },
    # --------------------------------------------------------------- P11 ---
    {
        "id": "py-requests-no-timeout",
        "rule": "P11",
        "level": "fix",
        "langs": ["python"],
        "call": {
            "callee": r"\brequests\.(?:get|post|put|patch|delete|head|options|request)",
            "args_missing": r"\btimeout\s*=",
        },
        "requires": r"^\s*(?:import (?:[\w., ]{1,80},\s*)?requests\b|from requests\b)",
        "unless": r"\*\*(?![^{}]{0,400}\})",   # timeout may arrive through **kwargs; json={**a} carries none
        "message": "requests call without timeout=: it waits forever when the server stalls",
        "fix": "pass a connect and a read timeout: requests.get(url, timeout=(3.05, 10))",
        "ref": REF,
        "bad": [
            "import requests\nresp = requests.get(url)\n",
            "import json, requests\nresp = requests.get(url)\n",
            'import requests\nresp = requests.post(\n    url,\n    json=payload,\n    headers={"X-Key": key},\n)\n',
            'import requests\nresp = requests.post(url, json={**base, "id": 1})\n',
        ],
        "good": [
            "import requests\nresp = requests.get(url, timeout=10)\n",
            "import requests\nresp = requests.post(\n    url,\n    json=payload,\n    timeout=(3.05, 10),\n)\n",
            "import requests\nresp = requests.get(url, **request_options)\n",
            "import requests\nsession = requests.Session()\n",
        ],
    },
]
