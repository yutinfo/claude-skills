#!/usr/bin/env python3
"""Dart and Flutter tripwires for self_check.py (language key: dart).

Contract: scripts/tripwires/README.md.
Test this pack alone:
  python3 scripts/self_check.py --self-test --pack dart
Exit codes (through the engine): 0 = clean, 1 = FIX findings, 2 = usage / I/O error.
"""
from __future__ import annotations

import re

REF = "references/lang/dart-flutter.md"

# --- text helpers ------------------------------------------------------------
# The nostr view keeps ${expr} but blanks a bare $ident, so rules about
# interpolation read the code view through _template().
_OPENER = re.compile(r"(?<![\w$])r(?='|\")|'''|\"\"\"|'|\"")
_IDENT_AT = re.compile(r"[A-Za-z_]\w*")
_NOT_BLANK = re.compile(r"[^\s+()]")


def _span_end(text, op, limit):
    """Offset of the bracket that closes text[op], or -1. text is a nostr view."""
    depth = 0
    for k in range(op, min(len(text), op + limit)):
        ch = text[k]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                return k
    return -1


def _template(code):
    """(text, exprs, literal): the string built by a Dart expression.
    Each interpolated or concatenated expression becomes \\x01 in text and an
    entry of exprs. literal is False when the expression has no string literal."""
    out = []
    exprs = []
    literal = False
    i = 0
    n = len(code)
    while i < n:
        m = _OPENER.search(code, i)
        gap = code[i:m.start() if m else n]
        if _NOT_BLANK.search(gap):
            out.append("\x01")
            exprs.append(gap.strip(" \t\n+"))
        if m is None:
            break
        literal = True
        j = m.end()
        quote = m.group()
        raw = quote == "r"
        if raw:
            quote = code[j:j + 3] if code[j:j + 3] in ("'''", '"""') else code[j]
            j += len(quote)
        while j < n:
            ch = code[j]
            if ch == quote[0] and code.startswith(quote, j):
                j += len(quote)
                break
            if ch == "\\" and not raw:
                out.append(code[j + 1:j + 2])
                j += 2
                continue
            if ch == "$" and not raw:
                if code[j + 1:j + 2] == "{":
                    end = _span_end(code, j + 1, 600)
                    if end > 0:
                        out.append("\x01")
                        exprs.append(code[j + 2:end])
                        j = end + 1
                        continue
                name = _IDENT_AT.match(code, j + 1)
                if name:
                    out.append("\x01")
                    exprs.append(name.group())
                    j = name.end()
                    continue
            out.append(ch)
            j += 1
        i = j
    return "".join(out), exprs, literal


def _split(nostr_args):
    """[(start, end)] of the top-level arguments."""
    parts = []
    depth = 0
    start = 0
    for k, ch in enumerate(nostr_args):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append((start, k))
            start = k + 1
    if nostr_args[start:].strip():
        parts.append((start, len(nostr_args)))
    return parts


_NAMED = re.compile(r"([A-Za-z_]\w{0,60})\s{0,4}:(?!:)")


def _arguments(code, nostr):
    """(positional, named): lists / dict of (code text, nostr text)."""
    positional = []
    named = {}
    for a, b in _split(nostr):
        a += len(nostr[a:b]) - len(nostr[a:b].lstrip())
        b = a + len(nostr[a:b].rstrip())
        m = _NAMED.match(nostr, a, b)
        if m:
            named[m.group(1)] = (code[m.end():b].strip(), nostr[m.end():b].strip())
        else:
            positional.append((code[a:b], nostr[a:b]))
    return positional, named


def _calls(ctx, callee):
    """(line, callee, code arguments, nostr arguments)."""
    for (line, name, code), (_l, _n, nostr) in zip(ctx.calls(callee, "code"), ctx.calls(callee, "nostr")):
        yield line, name, code, nostr


def _offsets(ctx):
    starts = [0]
    for ln in ctx.nostr_lines:
        starts.append(starts[-1] + len(ln) + 1)
    return starts


def _expr_end(nostr, pos, limit=3000):
    """End of the expression that starts at pos: "," ";" or a closer at depth 0."""
    depth = 0
    stop = min(len(nostr), pos + limit)
    for k in range(pos, stop):
        ch = nostr[k]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth < 0:
                return k
        elif ch in ";," and depth == 0:
            return k
    return stop


_PLAIN_NAME = re.compile(r"\s{0,4}[A-Za-z_]\w{0,60}!?\s{0,4}\Z")


def _assigned(ctx, name, end, window=6000):
    """(offset, code text) of the last "name = expr" before offset end."""
    rx = re.compile(r"(?<![\w.$])" + re.escape(name) + r"\s{0,80}=(?![=>])")
    last = None
    for m in rx.finditer(ctx.nostr, max(0, end - window), end):
        last = m
    if last is None:
        return None
    stop = _expr_end(ctx.nostr, last.end())
    return last.start(), ctx.code[last.end():stop].strip()


def _words(name):
    return [w.lower() for w in _CAMEL_SPLIT.split(name) if w]


# --- names of secrets --------------------------------------------------------
_CAMEL_SPLIT = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])|[^A-Za-z0-9]+")
_SECRET_WORDS = frozenset("""
token tokens password passwd passphrase passcode secret jwt apikey accesstoken refreshtoken
authtoken idtoken bearertoken sessiontoken privatekey signingkey clientsecret
""".split())
_SECRET_PAIRS = frozenset([
    ("api", "key"), ("private", "key"), ("signing", "key"), ("encryption", "key"),
    ("secret", "key"), ("session", "id"), ("session", "key"), ("pin", "code"),
])
# A push token addresses a device and a cancel token is an object: neither is a credential.
_HARMLESS_BEFORE_TOKEN = frozenset("""
fcm push device apns firebase messaging notification registration cancel cancellation page next
continuation design color theme max min num total abort sync
""".split())


def _is_secret_name(name, pin=False):
    words = _words(name)
    if words and words[0] in ("k", "show", "has", "is", "use", "did", "need", "needs", "hide", "forgot"):
        if words[0] != "k":
            return False
        words = words[1:]
    if not words:
        return False
    if words[-1] in ("token", "tokens") and len(words) > 1 and words[-2] in _HARMLESS_BEFORE_TOKEN:
        return False
    if words[-1] in _SECRET_WORDS or (pin and words[-1] == "pin"):
        return True
    return len(words) > 1 and (words[-2], words[-1]) in _SECRET_PAIRS


# --- S1: SQL -----------------------------------------------------------------
_SQL_CALLEE = (
    r"\.(?:rawQuery|rawInsert|rawUpdate|rawDelete|customSelect|customStatement|customUpdate|customInsert"
    r"|execute|select|prepare|query|update|delete)"
)
_SQL_ANY_TEXT = frozenset([
    ".rawQuery", ".rawInsert", ".rawUpdate", ".rawDelete", ".customSelect", ".customStatement",
    ".customUpdate", ".customInsert",
])
_SQL_DDL = re.compile(r"\s{0,80}(?:CREATE|DROP|ALTER|PRAGMA|VACUUM|ATTACH|REINDEX)\b", re.I)
_SQL_DML = re.compile(
    r"\s{0,80}(?:SELECT\b[\s\S]{0,1000}?\bFROM\b|INSERT\b[\s\S]{0,40}?\bINTO\b|REPLACE\s+INTO\b"
    r"|UPDATE\b[\s\S]{0,200}?\bSET\b|DELETE\s+FROM\b|WITH\s)", re.I)
_SQL_SLOT = re.compile(
    r"(?:[=<>]|\b(?:LIKE|GLOB|MATCH|IN|BETWEEN|VALUES)\b)\s*\(?\s*['\"]?%?(\x01)"
    r"|'%?(\x01)%?'"
    r"|\bVALUES\s*\([^()\x01]{0,300}(\x01)", re.I)
_PLACEHOLDER_NAME = re.compile(r"(?i)place_?holders?|question_?marks?|\bq?marks\b|\bqs\b|\bbinds?\b|wildcards?")
_CONST_EXPR = re.compile(r"\s{0,80}_?(?:k[A-Z]\w*|[A-Z]\w*(?:\.\w+){1,3})\s{0,80}\Z")
_NUMBER_EXPR = re.compile(r"\.(?:index|length|toInt\(\)|millisecondsSinceEpoch|microsecondsSinceEpoch)\s{0,80}\Z|\bint\.parse\(")
_CONST_NAME = re.compile(r"\bconst\b[^=;(\n]{0,60}?\b(\w+)\s*=")
_ANY_ASSIGN = re.compile(r"(?<![\w.$])([A-Za-z_]\w*)\s*=(?![=>])")
_QUESTION = re.compile(r"['\"]\s*\(?\?")


def _safe_names(ctx):
    """Names of the file that hold a constant or a generated "?,?,?" list."""
    names = set(_CONST_NAME.findall(ctx.code))
    for m in _ANY_ASSIGN.finditer(ctx.code):
        if _QUESTION.search(ctx.code[m.end():m.end() + 200].split(";", 1)[0]):
            names.add(m.group(1))
    return names


def _is_bound_or_const(names, expr):
    """True when no data can break out of the SQL through this expression."""
    if _QUESTION.search(expr) or _PLACEHOLDER_NAME.search(expr):
        return True
    if _CONST_EXPR.match(expr) or _NUMBER_EXPR.search(expr):
        return True
    return expr.strip(" \t\n!") in names


def _sql_slot(names, code, any_text):
    text, exprs, literal = _template(code)
    if not literal or not exprs or _SQL_DDL.match(text):
        return False
    if not any_text and not _SQL_DML.match(text):
        return False
    for m in _SQL_SLOT.finditer(text):
        at = m.end(m.lastindex)
        expr = exprs[text.count("\x01", 0, at) - 1]
        if not _is_bound_or_const(names, expr):
            return True
    return False


def sql_interpolation(ctx):
    """S1: sqflite / drift / sqlite3 / postgres SQL text with a value spliced in."""
    if "\x01" in ctx.code:
        return
    starts = None
    names = None
    seen = set()
    for line, callee, code, nostr in _calls(ctx, _SQL_CALLEE):
        if names is None:
            names = _safe_names(ctx)
        positional, named = _arguments(code, nostr)
        where = named.get("where")
        if where is not None and callee in (".query", ".update", ".delete"):
            if _sql_slot(names, where[0], True) and line not in seen:
                seen.add(line)
                yield line, "The where: text contains a value instead of a ? placeholder: SQL injection"
            continue
        if not positional:
            continue
        sql = positional[0][0]
        if _PLAIN_NAME.match(sql):
            if starts is None:
                starts = _offsets(ctx)
            found = _assigned(ctx, sql.strip(" \t\n!"), starts[line])
            if found is None:
                continue
            line, sql = ctx.line_of(found[0]), found[1]
        if line not in seen and _sql_slot(names, sql, callee in _SQL_ANY_TEXT):
            seen.add(line)
            yield line, None


# --- S1: processes -----------------------------------------------------------
_SHELL_NAME = re.compile(r"\s{0,80}r?['\"](?:/(?:usr/)?bin/)?(?:sh|bash|zsh|cmd|cmd\.exe|powershell|pwsh)['\"]\s{0,80}\Z")
_SHELL_FLAG = re.compile(r"\s{0,80}(?:const\s*)?(?:<String>\s*)?\[\s*['\"](?:-l?i?c|/c|/C|-Command)['\"]\s*,")
_SHELL_TRUE = re.compile(r"\s{0,80}true\s{0,80}\Z")
_NOT_LITERAL = re.compile(r"[A-Za-z_]")


def _is_dynamic(code, nostr):
    """True when an argument holds anything but literals."""
    bare = re.sub(r"\bconst\b|<String>|(?<![\w$])r(?=['\"])", " ", nostr)
    return _NOT_LITERAL.search(bare) is not None or bool(_template(code)[1] and "$" in code)


def process_shell(ctx):
    """S1: a shell runs text that holds a variable."""
    for line, _callee, code, nostr in _calls(ctx, r"\bProcess\.(?:run|runSync|start)"):
        positional, named = _arguments(code, nostr)
        if not positional:
            continue
        shell = "runInShell" in named and _SHELL_TRUE.match(named["runInShell"][1])
        if shell and any(_is_dynamic(c, s) for c, s in positional):
            yield line, None
        elif len(positional) > 1 and _SHELL_NAME.match(positional[0][0]) and _SHELL_FLAG.match(positional[1][0]):
            commands = _split(positional[1][1].strip()[1:-1])
            body_code = positional[1][0].strip()[1:-1]
            body = positional[1][1].strip()[1:-1]
            # Only the command text matters: later items are "$1", "$2" of the script.
            if len(commands) > 1 and _is_dynamic(body_code[commands[1][0]:commands[1][1]],
                                                 body[commands[1][0]:commands[1][1]]):
                yield line, None


# --- S3: web views and links -------------------------------------------------
_JS_SAFE = re.compile(r"(?i)json_?encode|\bjson\.encode|encodeComponent|encodeFull|base64|\.toInt\(|\.toDouble\(|\.index\b")
_JS_TEXTY = re.compile(r"(?i)\.text\b|(?:name|title|message|query|input|expr|text|comment|user(?:Id)?|token|body|content)\s*!?\Z")
_JS_JSON_NAME = re.compile(r"(?i)json|encoded|escaped|sanitized")


def _js_unsafe(ctx, code):
    text, exprs, literal = _template(code)
    if not literal:
        return False
    k = 0
    for at, ch in enumerate(text):
        if ch != "\x01":
            continue
        expr = exprs[k]
        k += 1
        if _JS_SAFE.search(expr) or _JS_JSON_NAME.search(expr) or _CONST_EXPR.match(expr):
            continue
        # Inside a JavaScript string an unescaped value breaks out of the quotes.
        before = text[max(0, at - 400):at].rsplit("\n", 1)[-1]
        quoted = any(before.count(q) % 2 for q in "'\"`")
        if quoted or _JS_TEXTY.search(expr.strip()):
            return True
    return False


def webview_js(ctx):
    """S3: values spliced into JavaScript source."""
    starts = None
    for line, _callee, code, nostr in _calls(
            ctx, r"\.\s*(?:runJava[Ss]cript(?:ReturningResult)?|evaluateJava[Ss]cript)"):
        positional, named = _arguments(code, nostr)
        arg = named.get("source") or (positional[0] if positional else None)
        if arg is None:
            continue
        js = arg[0]
        if _PLAIN_NAME.match(js):
            starts = starts or _offsets(ctx)
            found = _assigned(ctx, js.strip(" \t\n!"), starts[line])
            if found is None:
                continue
            line, js = ctx.line_of(found[0]), found[1]
        if _js_unsafe(ctx, js):
            yield line, None


_LITERAL_SCHEME = re.compile(r"\s{0,80}(?:const\s+)?r?['\"]{1,3}\s*[a-zA-Z][\w+.-]{1,20}:")
_LITERAL_URI = re.compile(r"\s{0,80}(?:const\s+|await\s+)?(?:Uri|WebUri)\s*(?:\.(?:try)?[pP]arse|\.uri)?\s*\(\s*(?=\S)")
_URI_BUILDER = re.compile(r"\s{0,80}(?:const\s+)?Uri(?:\.https?\s*\(|\s*\(\s*scheme\s*:\s*['\"])")
_STATIC_MEMBER = re.compile(r"\s{0,80}_?[A-Z]\w*\.\w+\s*!?\s{0,80}\Z|\s*_?k[A-Z]\w*\s{0,80}\Z")


def _is_fixed_url(ctx, code, end, depth=0):
    """True when the scheme of the URL is written in this file (or a named constant)."""
    if _URI_BUILDER.match(code) or _LITERAL_SCHEME.match(code) or _STATIC_MEMBER.match(code):
        return True
    m = _LITERAL_URI.match(code)
    if m:
        return depth < 4 and _is_fixed_url(ctx, code[m.end():].rstrip().rstrip(")!").rstrip(" \t\n,"), end, depth + 1)
    if _PLAIN_NAME.match(code) and depth < 4:
        name = code.strip(" \t\n!")
        found = _assigned(ctx, name, end)
        if found is None:
            found = _assigned(ctx, name, len(ctx.code), len(ctx.code))
        return found is not None and _is_fixed_url(ctx, found[1], found[0], depth + 1)
    return False


_NAV_DELEGATE = re.compile(r"\bNavigationDelegate\b|\bnavigationDelegate\s*:|\bshouldOverrideUrlLoading\b")
_JS_ON = re.compile(r"\bJava[Ss]criptMode\.unrestricted\b")


def webview_any_url(ctx):
    """S3: JavaScript on, a URL from a variable, no navigation filter in the file."""
    m = _JS_ON.search(ctx.nostr)
    if m is None or _NAV_DELEGATE.search(ctx.nostr):
        return
    starts = _offsets(ctx)
    urls = []
    for line, _callee, code, nostr in _calls(ctx, r"\.\s*loadRequest"):
        positional, _named = _arguments(code, nostr)
        if positional:
            urls.append((line, positional[0][0]))
    for line, _callee, code, nostr in _calls(ctx, r"(?<![\w.])WebView"):
        named = _arguments(code, nostr)[1]
        if "initialUrl" in named:
            urls.append((line, named["initialUrl"][0]))
    if any(not _is_fixed_url(ctx, url, starts[line]) for line, url in urls):
        yield ctx.line_of(m.start()), None


_TYPED_PARAMS = re.compile(r"\s{0,80}(?:final\s+|required\s+)?[A-Z]\w*\??\s+\w")
_DECLARES = re.compile(r"\s{0,80}(?:static\s+|external\s+)*(?:Future\b|FutureOr\b|bool\b|void\b)")
_SCHEME_CHECK = re.compile(
    r"\.scheme\b|\bisScheme\s*\(|(?i:allowed|allowlist|whitelist|trusted)\w*|\.host\b"
    r"|startsWith\s*\(\s*['\"](?:https?|tel|mailto)")


def launch_url_unvalidated(ctx):
    """S3: launchUrl on a URL whose scheme nobody checked."""
    has_pkg = ctx.has(r"package:url_launcher")
    callee = r"(?<![\w.])(?:launchUrl(?:String)?%s)" % ("|launch" if has_pkg else "")
    code_lines = ctx.code_lines
    starts = None
    for line, _callee, code, nostr in _calls(ctx, callee):
        if _TYPED_PARAMS.match(nostr) or _DECLARES.match(ctx.nostr_lines[line - 1]):
            continue
        positional = _arguments(code, nostr)[0]
        if not positional:
            continue
        near = code_lines[max(0, line - 13):line + 3]
        if any(_SCHEME_CHECK.search(ln) for ln in near):
            continue
        starts = starts or _offsets(ctx)
        if not _is_fixed_url(ctx, positional[0][0], starts[line]):
            yield line, None


_HTML_LOAD = r"\.\s*(?:loadHtmlString|loadData)"
_HTML_TAG = re.compile(r"<\s*[a-zA-Z!]")
_HTML_SAFE = re.compile(r"(?i)htmlescape|escapeHtml|\bescape\w*\(|\.convert\(|sanitiz|color|size|width|height|font|css|style|scale|base64")


def webview_html(ctx):
    """S3: values spliced into HTML that a WebView renders."""
    starts = None
    for line, _callee, code, nostr in _calls(ctx, _HTML_LOAD):
        positional, named = _arguments(code, nostr)
        arg = named.get("data") or (positional[0] if positional else None)
        if arg is None:
            continue
        html = arg[0]
        if _PLAIN_NAME.match(html):
            starts = starts or _offsets(ctx)
            found = _assigned(ctx, html.strip(" \t\n!"), starts[line])
            if found is None:
                continue
            line, html = ctx.line_of(found[0]), found[1]
        text, exprs, literal = _template(html)
        if literal and _HTML_TAG.search(text) and any(not _HTML_SAFE.search(e) for e in exprs):
            yield line, None


# --- S10: TLS, randomness, hashes --------------------------------------------
_BAD_CERT = re.compile(
    r"\b(?:badCertificateCallback|onBadCertificate)\s*[=:]\s*(?:\(\s*)?\(([^()]{0,160})\)\s*(=>\s*true\s*[;,)]|\{)"
    r"|\bonSslAuthError\s*[=:]\s*\(([^()]{0,80})\)\s*(=>\s*\w+\.proceed\s*\(|\{\s*\w+\.proceed\s*\()"
    r"|\bServerTrustAuthResponseAction\.PROCEED\b")
_RETURN = re.compile(r"\breturn\b\s*([^;]{0,80})")
_BRANCH = re.compile(r"\b(?:if|switch)\s*\(|\?")
_DEBUG_ONLY = re.compile(r"\bkDebugMode\b|\bkReleaseMode\b|\bassert\s*\(")


def trust_all(ctx):
    """S10: a certificate callback that accepts everything."""
    nostr = ctx.nostr
    lines = ctx.nostr_lines
    for m in _BAD_CERT.finditer(nostr):
        line = ctx.line_of(m.start())
        if any(_DEBUG_ONLY.search(ln) for ln in lines[max(0, line - 4):line]):
            continue
        if m.group().endswith("PROCEED"):
            if any(_BRANCH.search(ln) for ln in lines[max(0, line - 12):line]):
                continue
        elif m.group(2) == "{":
            end = _span_end(nostr, m.end() - 1, 3000)
            body = nostr[m.end():end] if end > 0 else ""
            returns = _RETURN.findall(body)
            if not returns or _BRANCH.search(body) or any(r.strip() != "true" for r in returns):
                continue
        yield line, None


_RANDOM_NEW = re.compile(r"\bRandom\s*\(")
_RANDOM_VAR = re.compile(r"\b([A-Za-z_]\w*)\s*=\s*(?:\w+\.)?Random\s*(\.\s*secure\s*)?\(")
_RAND_SECRETS = frozenset("""
otp passcode nonce salt secret token password passwd passphrase csrf apikey sessionid jwt
""".split())
_RAND_PAIRS = frozenset([
    ("api", "key"), ("session", "id"), ("session", "key"), ("secret", "key"), ("signing", "key"),
    ("private", "key"), ("encryption", "key"), ("activation", "key"), ("license", "key"),
    ("verification", "code"), ("verify", "code"), ("confirm", "code"), ("confirmation", "code"),
    ("reset", "code"), ("auth", "code"), ("sms", "code"), ("invite", "code"), ("activation", "code"),
    ("login", "code"), ("security", "code"), ("recovery", "code"), ("backup", "code"),
    ("access", "code"), ("pin", "code"),
])
_RAND_TAIL = frozenset(["string", "str", "bytes", "byte", "value", "hex", "chars", "digits", "list"])
_OTP_HINT = re.compile(r"\b[19]0{4,6}\b|\b9{4,6}\b")
_TARGET = re.compile(r"\b([A-Za-z_]\w{0,60})\s{0,4}(?:\?\?=|\+=|=)(?![=>])")
_MAP_KEY = re.compile(r"['\"]([A-Za-z_]\w*)['\"]\s*:")
_ARG_NAME = re.compile(r"(?:^|[(,{])\s*([A-Za-z_]\w*)\s*:")
_JITTER = re.compile(r"\bDuration\s*\(|(?i:delay|jitter|backoff)|\b(?:Value)?Key\s*\(")
_VALUE_FUNC = re.compile(
    r"^[ \t]*(?:static[ \t]+)?(?:Future<(?:String|List<int>|Uint8List|int)>|String|List<int>|Uint8List|int)\??"
    r"[ \t]+(?:get[ \t]+)?([A-Za-z_]\w*)[ \t]*(?:\(|=>|\{)")


def _is_random_secret(name, stmt):
    words = _words(name)
    while len(words) > 1 and words[-1] in _RAND_TAIL:
        words = words[:-1]
    if not words:
        return False
    if words[-1] in _RAND_SECRETS or (len(words) > 1 and (words[-2], words[-1]) in _RAND_PAIRS):
        return not (words[-1] == "token" and len(words) > 1 and words[-2] in ("cancel", "design"))
    if words[-1] == "code" and (words[0] == "otp" or (len(words) == 1 and _OTP_HINT.search(stmt))):
        return True
    return False


def secret_from_random(ctx):
    """S10: Random() where Random.secure() is needed."""
    nostr = ctx.nostr
    if _RANDOM_NEW.search(nostr) is None:
        return
    weak = set()
    strong = set()
    made = set()
    for m in _RANDOM_VAR.finditer(nostr):
        end = _span_end(nostr, m.end() - 1, 300)
        if end > 0 and nostr[end + 1:end + 3].lstrip().startswith("."):
            continue                     # x = Random().nextInt(9): x is the value
        made.add(m.end())
        (strong if m.group(2) else weak).add(m.group(1))
    weak -= strong
    uses = [m.start() for m in _RANDOM_NEW.finditer(nostr) if m.end() not in made]
    if weak:
        rx = re.compile(r"(?<![\w.])(?:%s)\s*\.\s*next(?:Int|Bool|Double)\s*\(" % "|".join(
            re.escape(w) for w in sorted(weak)))
        uses.extend(m.start() for m in rx.finditer(nostr))
    lines = ctx.nostr_lines
    seen = set()
    for at in sorted(uses):
        line = ctx.line_of(at)
        if line in seen:
            continue
        low = max(0, at - 1200)
        begin = max(nostr.rfind(c, low, at) for c in ";{}") + 1 or low
        # A map literal: {'token': Random()...}
        stmt = nostr[begin:at]
        if _JITTER.search(stmt):
            continue
        names = _TARGET.findall(stmt)
        code_stmt = ctx.code[begin:at]
        names += _MAP_KEY.findall(code_stmt)[-1:]
        names += _ARG_NAME.findall(stmt)[-1:]
        first = ctx.line_of(begin + len(stmt) - len(stmt.lstrip()))
        # The function that returns the value: "String generateOtp() {".
        for j in range(line, max(0, line - 25), -1):
            fm = _VALUE_FUNC.match(lines[j - 1])
            if fm is None:
                continue
            block = ctx.block_after(j)
            if j >= first or (block is not None and block[0] <= line <= block[1]):
                names.append(fm.group(1))
            break
        tail = nostr[at:at + 80]
        if any(_is_random_secret(n, stmt + tail) for n in names):
            seen.add(line)
            yield line, None


_PASSWORD_HASH = (
    r"(?<![\w.])(?:\w+\.)?(?:(?:md5|sha1|sha224|sha256|sha384|sha512)\.convert|(?:Sha1|Sha224|Sha256|Sha384|Sha512)\s*\(\s*\)\.hash)"
)
_PASSWORD_TAIL = frozenset(["bytes", "byte", "str", "string", "raw", "plain", "text", "data", "controller"])
_REAL_KDF = re.compile(r"(?i)argon2|bcrypt|scrypt|pbkdf2|pwned|hibp|substring\s*\(\s*0\s*,\s*5\s*\)")
_IDENT = re.compile(r"[A-Za-z_]\w*")


def _names_password(code, nostr):
    names = _IDENT.findall(nostr)
    for expr in _template(code)[1]:
        names.extend(_IDENT.findall(expr))
    for name in names:
        words = _words(name)
        while len(words) > 1 and words[-1] in _PASSWORD_TAIL:
            words = words[:-1]
        if words and words[-1] in ("password", "passwd", "pwd", "passphrase"):
            return True
    return False


def password_fast_hash(ctx):
    """S9: md5 / sha of a password."""
    starts = None
    for line, _callee, code, nostr in _calls(ctx, _PASSWORD_HASH):
        near = ctx.code_lines[max(0, line - 4):line + 3]
        if any(_REAL_KDF.search(ln) for ln in near):
            continue
        if _PLAIN_NAME.match(nostr):
            starts = starts or _offsets(ctx)
            found = _assigned(ctx, nostr.strip(" \t\n!"), starts[line], 800)
            if found is not None:
                # An expression in the code view only: string contents name no variable.
                stop = found[0] + 1
                code = found[1]
                nostr = ctx.nostr[ctx.nostr.find("=", stop) + 1:][:len(code)]
        if _names_password(code, nostr):
            yield line, None


# --- S11: storage and logs ---------------------------------------------------
_PREFS = r"\bSharedPreferences(?:Async|WithCache)?\b|\bGetStorage\b|\bHive\b|\bBox\b|package:(?:hive\w*|get_storage|shared_preferences)/"
_EMPTY_VALUE = re.compile(r"\s{0,80}(?:(?:const\s+)?['\"]{2}|true|false|null|\d+)\s{0,80}\Z")
_KEY_TAIL = frozenset(["key", "pref", "prefs", "name", "storage", "field"])
_LAST_NAME = re.compile(r"(?:\w{1,40}\.){0,4}(\w{1,40})\Z")


def insecure_storage_secret(ctx):
    """S11: a credential in SharedPreferences, GetStorage or an unencrypted Hive box."""
    if not ctx.has(_PREFS + r"|\bprefs\w*\s*\.set(?:String|Int)"):
        return
    encrypted = ctx.has(r"\bencryptionCipher\s*:|\bHiveAesCipher\b")
    has_box = ctx.has(r"\bGetStorage\b|\bHive\b|\bBox\b|package:(?:hive|get_storage)")
    for line, callee, code, nostr in _calls(ctx, r"\.\s*(?:setString|setStringList|setInt|write|put)"):
        if callee.endswith(("write", "put")) and (encrypted or not has_box):
            continue
        positional = _arguments(code, nostr)[0]
        if len(positional) < 2 or _EMPTY_VALUE.match(positional[1][0]):
            continue
        key = positional[0][0]
        text, exprs, literal = _template(key)
        if literal:
            name = text.replace("\x01", " ").strip()
        else:
            m = _LAST_NAME.match(key)
            if m is None:
                continue
            words = _words(m.group(1))
            while len(words) > 1 and words[-1] in _KEY_TAIL and not _is_secret_name("_".join(words)):
                words = words[:-1]
            name = "_".join(words)
        if len(name) <= 64 and _is_secret_name(name, pin=True):
            yield line, None


_LOG_CALLEE = (
    r"(?<![\w.])(?:print|debugPrint|(?:developer\.|dev\.)?log)"
    r"|(?<![\w.])_?(?:\w*[lL]og(?:ger)?|Logger\s*\(\s*\)|Log)\.(?:d|i|w|e|v|f|t|debug|info|warning|error|fine|severe|shout|log)"
)
_COMPARED = re.compile(r"[!=]=|\?(?!\?|\.)|\b(?:is|isNot)\b|(?i:mask|redact|hash|obfuscat|encrypt|substring|\blength\b)")
_CALL_IN_EXPR = re.compile(r"\w\s*\(")
_TEXT_CALL = re.compile(r"\.(?:toString|trim|toUpperCase|toLowerCase)\s*\(\s*\)")
_PATH_IN_EXPR = re.compile(r"(?<![\w.$])[A-Za-z_]\w*(?:\s*[!?]?\.\s*[A-Za-z_]\w*)*")
_LANGUAGE_TOOL = r"\bclass\s+\w*(?:Lexer|Tokenizer|Parser)\b|\bTokenType\b"


def _logs_secret(expr):
    if _COMPARED.search(expr):
        return False
    expr = _TEXT_CALL.sub("", expr)
    if _CALL_IN_EXPR.search(expr):
        return False
    for path in _PATH_IN_EXPR.findall(expr):
        parts = [p.strip(" \t\n!?") for p in path.split(".")]
        if parts[-1] in ("text", "value") and len(parts) > 1:
            parts = parts[:-1]
        name = re.sub(r"(?:TextEditing)?(?:Controller|Field|Ctrl)\Z", "", parts[-1])
        if _is_secret_name(name):
            return True
    return False


def log_secret(ctx):
    """S11: print / debugPrint / logger with a credential."""
    if ctx.has(_LANGUAGE_TOOL):
        return
    lines = ctx.nostr_lines
    for line, _callee, code, nostr in _calls(ctx, _LOG_CALLEE):
        if _TYPED_PARAMS.match(nostr) or _DECLARES.match(lines[line - 1]):
            continue
        if any(_DEBUG_ONLY.search(ln) for ln in lines[max(0, line - 4):line]):
            continue
        for part, _nostr in _arguments(code, nostr)[0]:
            if any(_logs_secret(e) for e in _template(part)[1]):
                yield line, None
                break


_FALSE = re.compile(r"\s{0,80}false\s{0,80}\Z")


def dio_logger(ctx):
    """S11: an HTTP logger that prints headers or bodies in release builds.
    dio's own LogInterceptor prints inside assert() unless logPrint: is given."""
    lines = ctx.nostr_lines
    for line, callee, code, nostr in _calls(ctx, r"\b(?:LogInterceptor|PrettyDioLogger)"):
        named = _arguments(code, nostr)[1]
        if any(_DEBUG_ONLY.search(ln) for ln in lines[max(0, line - 6):line]) or _DEBUG_ONLY.search(nostr):
            continue
        def on(name, default):
            return not _FALSE.match(named[name][1]) if name in named else default
        if callee == "LogInterceptor":
            if "logPrint" not in named:
                continue
            leaks = on("requestHeader", True) or on("requestBody", False) or on("responseBody", False)
        else:
            if not on("enabled", True):
                continue
            leaks = on("requestHeader", False) or on("requestBody", False)
        if leaks:
            yield line, None


# --- S16: errors -------------------------------------------------------------
_EMPTY_CATCH = re.compile(
    r"\}\s*(?:on\s+([A-Za-z_]\w*)\s*)?(?:catch\s*\(([^()\n]{1,60})\)\s*)?\{(\s*)\}"
    r"|\.catchError\s*\(\s*\([^()\n]{0,40}\)\s*(?:async\s*)?\{(\s*)\}\s*\)")
_CATCH_WORD = re.compile(r"\}\s*(?:on|catch)\b|\.catchError")
_BROAD = frozenset(["Object", "Exception", "Error", "dynamic"])
# Best-effort calls whose failure changes nothing.
_BEST_EFFORT = re.compile(
    r"\b(?:jumpTo|animateTo|precacheImage|dispose|close|cancel|deleteSync|delete|stop|kill|unfocus"
    r"|setCurrentScreen|logEvent|vibrate|lightImpact|selectionClick)\s*\(")
_COMMENT_REASON = re.compile(r"//\s*(?!.*\b(?:TODO|FIXME)\b).*?\w+\W+\w+\W+\w+", re.I)


def empty_catch(ctx):
    """S16: a broad catch with an empty body."""
    nostr = ctx.nostr
    for m in _EMPTY_CATCH.finditer(nostr):
        if _CATCH_WORD.match(m.group()) is None:
            continue
        if m.group(1) is not None and m.group(1) not in _BROAD:
            continue
        if _COMMENT_REASON.search(ctx.text, m.start(), m.end()):
            continue
        if not m.group().startswith("."):
            depth = 0
            low = max(0, m.start() - 1500)
            for k in range(m.start(), low, -1):
                ch = nostr[k]
                if ch == "}":
                    depth += 1
                elif ch == "{":
                    depth -= 1
                    if depth == 0:
                        body = nostr[k + 1:m.start()]
                        break
            else:
                body = ""
            if body.count(";") <= 1 and _BEST_EFFORT.search(body):
                continue
        at = m.start() + (len(m.group()) - len(m.group().lstrip("} \t\n")))
        yield ctx.line_of(at), None


_JSON_BANG = re.compile(
    r"((?<![\w.])(?:json\w*|data|map|body|decoded|payload)|\b(?:json\.decode|jsonDecode)\s*\([^()\n]{1,80}\)"
    r"|\((?:json\.decode|jsonDecode)\s*\([^()\n]{1,80}\)\s*as\s[^()\n]{1,60}\))\s*\[\s*(['\"][^'\"\n]{1,60}['\"])\s*\]!(?!=)")


def json_bang(ctx):
    """S16: json['key']! with no check of that key just above."""
    decodes = ctx.has(r"\bfromJson\b|\bfromMap\b|\bjsonDecode\b|\bjson\.decode\b")
    lines = ctx.code_lines
    for i, line in enumerate(lines):
        for m in _JSON_BANG.finditer(line):
            name = m.group(1)
            if not name.startswith(("json", "(")) and not decodes:
                continue
            if name.startswith("json") and not re.match(r"json(?:Map|Data|Body|Obj|Object|Decode|\.decode|Response)?\b", name):
                continue
            key = m.group(2)[1:-1]
            above = "\n".join(lines[max(0, i - 6):i] + [line[:m.start()]])
            guard = r"['\"]%s['\"]\s*(?:\]\s*(?:!=\s*null|==\s*null|is\b)|\))" % re.escape(key)
            if re.search(guard, above):
                continue
            yield i + 1, None
            break


_CATCH_VAR = re.compile(r"\bcatch\s*\(\s*(\w+)\s*(?:,\s*\w+\s*)?\)\s*\{")
_SHOW_ERROR = r"\b(?:SnackBar|AlertDialog|showSnackBar|showToast)"


def error_text_shown(ctx):
    """S16: the exception text in a SnackBar, dialog or toast."""
    nostr = ctx.nostr
    spans = []
    for m in _CATCH_VAR.finditer(nostr):
        end = _span_end(nostr, m.end() - 1, 6000)
        if end > 0:
            spans.append((ctx.line_of(m.start()), ctx.line_of(end), m.group(1)))
    if not spans:
        return
    seen = set()
    for line, _callee, code, _nostr in _calls(ctx, _SHOW_ERROR):
        for a, b, var in spans:
            if not a <= line <= b or line in seen:
                continue
            texts = (var, var + ".toString()")
            if any(e.strip() in texts for e in _template(code)[1]) or re.search(
                    r"(?:^|[(:,])\s{0,40}%s\.toString\(\)" % re.escape(var), code):
                seen.add(line)
                yield line, None


# --- P13 / P15: build methods and lists --------------------------------------
_WIDGET_METHOD = re.compile(r"\bWidget\??\s+\w+\s*\(")
_BUILD_METHOD = re.compile(r"\bWidget\s+build\s*\(\s*BuildContext\b")


def _method_spans(ctx, rx):
    """[(first offset, end offset, name)] of the bodies of the matching methods."""
    nostr = ctx.nostr
    spans = []
    for m in rx.finditer(nostr):
        op = nostr.find("(", m.start())
        cl = _span_end(nostr, op, 2000)
        if cl < 0:
            continue
        k = cl + 1
        while k < len(nostr) and nostr[k] in " \t\n":
            k += 1
        if nostr.startswith("{", k):
            end = _span_end(nostr, k, 60000)
            if end > 0:
                spans.append((k + 1, end))
        elif nostr.startswith("=>", k):
            spans.append((k + 2, _expr_end(nostr, k + 2, 30000)))
    return spans


_SAFE_FINAL_CALL = re.compile(
    r"(?:^|[.\s])(?:value|sync|error|empty|runOnce|watch|select|putIfAbsent|asBroadcastStream|authStateChanges"
    r"|idTokenChanges|userChanges|of)\s*(?:<[^()]{0,60}>)?\s{0,80}\Z")


def builder_call_in_build(ctx):
    """P13: FutureBuilder(future: load()) starts the work again on every rebuild."""
    spans = None
    for line, _callee, code, nostr in _calls(ctx, r"\b(?:FutureBuilder|StreamBuilder)(?:<[^()\n]{1,120}>)?"):
        named = _arguments(code, nostr)[1]
        arg = named.get("future") or named.get("stream")
        if arg is None:
            continue
        expr = arg[1].strip()
        if not expr.endswith(")") or "=" in re.sub(r"=>|[!=]=", "", expr) or expr.startswith("("):
            continue
        # The last call of the chain decides: ref.watch(p.future) is cached, api.load() is not.
        depth = 0
        for k in range(len(expr) - 1, -1, -1):
            if expr[k] in ")]}":
                depth += 1
            elif expr[k] in "([{":
                depth -= 1
                if depth == 0:
                    break
        if _SAFE_FINAL_CALL.search(expr[:k]):
            continue
        if spans is None:
            spans = [(ctx.line_of(a), ctx.line_of(b)) for a, b in _method_spans(ctx, _WIDGET_METHOD)]
        if any(a <= line <= b for a, b in spans):
            yield line, None


_SCOPE_TOKEN = re.compile(r"\bsetState\s*\(|=>|[()\[\]{},;]")
_CONTROL = re.compile(r"(?:^|[^\w.])(?:if|for|while|switch|catch)\s{0,80}\Z")


def setstate_in_build(ctx):
    """P13: setState() that runs during build, outside every callback."""
    nostr = ctx.nostr
    if "setState" not in nostr:
        return
    for start, end in _method_spans(ctx, _BUILD_METHOD):
        stack = []       # (closer, opens a function body)
        arrows = []      # depth at which an arrow body began
        group_open = -1  # offset of the "(" of the last closed parenthesis
        opens = []
        for m in _SCOPE_TOKEN.finditer(nostr, start, end):
            tok = m.group()
            if tok.startswith("setState"):
                if not arrows and not any(fn for fn in stack):
                    yield ctx.line_of(m.start()), None
                stack.append(True)      # its argument is a callback
                opens.append(m.end() - 1)
            elif tok == "=>":
                arrows.append(len(stack))
            elif tok in "([":
                stack.append(False)
                opens.append(m.start())
            elif tok == "{":
                before = nostr[max(start, m.start() - 12):m.start()].rstrip()
                before = re.sub(r"\b(?:async|sync)\*?\Z", "", before).rstrip()
                is_fn = before.endswith(")") and _CONTROL.search(
                    nostr[max(start - 1, group_open - 12):group_open]) is None
                stack.append(is_fn)
                opens.append(m.start())
            else:
                if tok in ")]}":
                    if stack:
                        stack.pop()
                        op = opens.pop()
                        if tok == ")":
                            group_open = op
                    while arrows and arrows[-1] > len(stack):
                        arrows.pop()
                else:
                    while arrows and arrows[-1] >= len(stack):
                        arrows.pop()


_FIXED_SOURCE = re.compile(
    r"\.values\b|^\s{0,80}(?:const\b|<\w+>\s*)?\s*\[|\b_?k[A-Z]\w*|(?i:tabs?|menus?|options?|settings|sections?|actions?|filters?|steps?|buttons?|days|months|languages?|locales?)\s{0,80}\Z")
_MAP_CALL = re.compile(r"\.\s*map(?:Indexed)?\s*(?:<[^()]{1,40}>)?\s*\(")
_GENERATE = re.compile(r"(?:^|\.\.\.)\s*List(?:<[^()]{1,40}>)?\.generate\s*\(\s*([^,]{1,80}),")
_FOR_ELEMENT = re.compile(r"(?:^|\.\.\.\s*\[)\s*for\s*\(\s*(?:final\s+|var\s+)?[^()]{1,80}?\bin\s+([^()]{1,120}?(?:\(\))?)\)")
_LIST_OPEN = re.compile(r"\s{0,80}(?:const\s*)?(?:<Widget>\s*)?\[")


def _map_source(text):
    """(text before the first top-level .map(, text after it), or None."""
    depth = 0
    for k, ch in enumerate(text):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "." and depth == 0:
            m = _MAP_CALL.match(text, k)
            if m:
                return text[:k].strip(" \t\n!?"), text[m.end():]
    return None


def _grows(children):
    """True when a children: expression makes one widget per item of a data list."""
    m = _LIST_OPEN.match(children)
    if m:
        inner = children[m.end():].rstrip()
        inner = inner[:-1] if inner.endswith("]") else inner
        items = [inner[a:b] for a, b in _split(inner)]
    else:
        items = [children]
    for item in items:
        item = item.strip()
        f = _FOR_ELEMENT.match(item)
        if f and not _FIXED_SOURCE.search(f.group(1).strip()):
            return True
        mapped = _map_source(item[3:].lstrip("?") if item.startswith("...") else item)
        if mapped and not _FIXED_SOURCE.search(mapped[0]):
            return True
        g = _GENERATE.match(item)
        if g and re.search(r"\.length\b|(?i:count|total)\b", g.group(1)):
            return True
    return False


_COLUMN = re.compile(r"\bColumn\s*\(")


def eager_list_children(ctx):
    """P15: one eager child per data item in a scrolling list."""
    seen = set()
    for line, _callee, code, nostr in _calls(ctx, r"\b(?:ListView|GridView(?:\.count|\.extent)?)"):
        children = _arguments(code, nostr)[1].get("children")
        if children and _grows(children[1]) and line not in seen:
            seen.add(line)
            yield line, None
    for line, _callee, code, nostr in _calls(ctx, r"\bSingleChildScrollView"):
        for m in _COLUMN.finditer(nostr):
            end = _span_end(nostr, m.end() - 1, 4000)
            if end < 0:
                continue
            args = nostr[m.end():end]
            children = _arguments(args, args)[1].get("children")
            if children and _grows(children[1]) and line not in seen:
                seen.add(line)
                yield line, "SingleChildScrollView + Column builds one widget per item up front"
                break


_LAZY_LIST = r"\b(?:ListView|GridView)\.(?:builder|separated|custom)"
_SMALL_COUNT = re.compile(r"\s{0,80}1?\d\s{0,80}\Z")


def shrinkwrap_in_scrollview(ctx):
    """P15: shrinkWrap turns a lazy builder list into an eager one inside another scroll view."""
    if not ctx.has(r"\bshrinkWrap\s*:\s*true\b"):
        return
    outer = []
    for line, _callee, _code, nostr in _calls(
            ctx, r"\b(?:SingleChildScrollView|CustomScrollView|ListView(?:\.\w+)?)"):
        outer.append((line, line + nostr.count("\n")))
    for line, _callee, code, nostr in _calls(ctx, _LAZY_LIST):
        named = _arguments(code, nostr)[1]
        shrink = named.get("shrinkWrap")
        if shrink is None or shrink[1].strip() != "true":
            continue
        if "scrollDirection" in named and "vertical" not in named["scrollDirection"][1]:
            continue
        if "itemCount" in named and _SMALL_COUNT.match(named["itemCount"][1]):
            continue
        last = line + nostr.count("\n")
        nested = "physics" in named and "NeverScrollableScrollPhysics" in named["physics"][1]
        if nested or any(a <= line and last <= b and (a, b) != (line, last) for a, b in outer) or (
                sum(1 for a, b in outer if a == line) > 1):
            yield line, None


_ITEM_BUILDER = re.compile(r"\bitemBuilder\s*:\s*\(")
_NET_IMAGE = re.compile(r"\b(?:Image\.network|NetworkImage)\s*\(")


def image_network_in_builder(ctx):
    """P15: network images decoded at full size in a list row."""
    nostr = ctx.nostr
    if _NET_IMAGE.search(nostr) is None:
        return
    spans = []
    for m in _ITEM_BUILDER.finditer(nostr):
        cl = _span_end(nostr, m.end() - 1, 400)
        if cl > 0:
            spans.append((cl, _expr_end(nostr, cl + 1, 12000)))
    for m in _NET_IMAGE.finditer(nostr):
        if not any(a <= m.start() <= b for a, b in spans):
            continue
        if "ResizeImage" in nostr[max(0, m.start() - 60):m.start()]:
            continue
        end = _span_end(nostr, m.end() - 1, 2000)
        if end > 0 and re.search(r"\bcache(?:Width|Height)\s*:", nostr[m.end():end]) is None:
            yield ctx.line_of(m.start()), None


# --- P6 / P9: loops and fan-out ----------------------------------------------
_LOOP = re.compile(
    r"(?<!await )\bfor\s*\(\s*(?:(?:final|var)\s+)?(?:[\w<>?, ]{1,40}\s)?(\w+)\s+in\s+([^;{}]{1,160}?)\)\s*(?=[{\w])"
    r"|\bfor\s*\(\s*(?:var|int)\s+(\w+)\s*=\s*0\s*;\s*\w+\s*<\s*([\w.!?]{1,80}\.length)\s*;\s*(?:\w+\+\+|\+\+\w+)\s*\)\s*(?=[{\w])"
    r"|\bFuture\.forEach\s*(?:<\w+>)?\s*\(\s*([\w.]{1,80})\s*,\s*\([^()]{0,60}\)\s*async\s*(?=\{)()")
_NOT_PER_ITEM = re.compile(
    r"(?i)batch|chunk|page|shard|migration|statement|table|attempt|retr(?:y|ies)|quer(?:y|ies)|database|queue|outbox|pending"
    r"|mirror|fallback|candidate|endpoint")
_AWAIT_IO = re.compile(
    r"\bawait\s+([\w.!?]{1,80}(?:\([^()]{0,80}\)[\w.!?]{0,60}){0,3})\.\s*(\w+)\s*\(")
_IO_RECEIVER = re.compile(r"(?i)https?\b|dio|api|client|db\b|database|txn|repo|dao\b|service|firestore|collection|supabase|remote|backend")
_IO_VERB = re.compile(r"(?:get|post|put|patch|delete|head|query|insert|update|execute|set|add|request)\Z|(?:get|fetch|load|delete|update|create|save|raw|custom)[A-Z]\w*\Z")
_LEAVES_LOOP = re.compile(r"\breturn\b|\bbreak\b")


def await_in_loop(ctx):
    """P6: one awaited request or statement per item."""
    nostr = ctx.nostr
    seen = set()
    for m in _LOOP.finditer(nostr):
        source = " ".join(g for g in m.groups() if g)
        if _NOT_PER_ITEM.search(source):
            continue
        if nostr.startswith("{", m.end()):
            end = _span_end(nostr, m.end(), 6000)
        else:
            end = nostr.find(";", m.end(), m.end() + 600)
        if end < 0:
            continue
        body = nostr[m.end():end]
        if _LEAVES_LOOP.search(body):
            continue
        for a in _AWAIT_IO.finditer(body):
            if re.search(r"=>[^;,]{0,80}\Z|\basync\s*\{[^}]{0,400}\Z", body[:a.start()]):
                continue
            if not _IO_RECEIVER.search(a.group(1)) or not _IO_VERB.match(a.group(2)):
                continue
            line = ctx.line_of(m.end() + a.start())
            if line not in seen:
                seen.add(line)
                yield line, None


_FAN_FOR = re.compile(r"(?:<[^\[\]]{0,40}>\s*)?\[\s*for\s*\([^()]{0,80}?\bin\s+([^()]{1,120})\)")
_FAN_WAIT = re.compile(r"\bawait\s+\(?([\w.!?]{1,80})\.map\s*\(")
_BOUNDED = re.compile(
    r"\.values\b|^\s{0,80}(?:const\s*)?(?:<\w+>\s*)?\[|\.\s*(?:take|sublist|getRange|slices)\s*\(|\b_?k[A-Z]"
    r"|(?i:chunk|batch|slice|page|window|group|language|locale)(?:e?s)?\s{0,80}\Z")
_FAN_IO = re.compile(
    r"(?i)(?:\bhttps?|dio|api|client|repo|repository|service|firestore|supabase|remote|backend)\w*\s*[!?]?\.\s*\w+"
    r"|\b_?(?:fetch|download|upload)\w*")


def unbounded_future_wait(ctx):
    """P9: one request per item, all at the same time."""
    nostr = ctx.nostr
    if re.search(r"\bPool\s*\(|\bSemaphore\b|\bpackage:pool/", ctx.code):
        return
    seen = set()
    for line, _callee, code, nostr_args in _calls(ctx, r"\bFuture\.wait(?:<[^()\n]{1,40}>)?"):
        parts = _split(nostr_args)
        if not parts:
            continue
        first = nostr_args[parts[0][0]:parts[0][1]].strip()
        m = _FAN_FOR.match(first)
        mapped = (m.group(1), first[m.end():]) if m else _map_source(first)
        if mapped and not _BOUNDED.search(mapped[0]) and _FAN_IO.search(mapped[1]):
            seen.add(line)
            yield line, None
    for m in _FAN_WAIT.finditer(nostr):
        end = _span_end(nostr, m.end() - 1, 2000)
        line = ctx.line_of(m.start())
        if end < 0 or line in seen or not re.match(r"\s{0,80}\)?\s*\.wait\b", nostr[end + 1:end + 40]):
            continue
        if not _BOUNDED.search(m.group(1)) and _FAN_IO.search(nostr[m.end():end]):
            yield line, None


# --- P15: resources of a State -----------------------------------------------
_STATE_CLASS = re.compile(r"\bclass\s+\w+(?:<[^{}]{1,60}>)?\s+extends\s+(?:Consumer)?State\s*<")
_OWNED = r"(?:AnimationController|TextEditingController|ScrollController|PageController|TabController|FocusNode)"
_FIELD = re.compile(
    r"^\s{0,80}(?!static\b)(?:late\s+)?(?:final\s+|var\s+)?(?:(" + _OWNED + r"|StreamSubscription(?:<[^=;]{1,60}>)?|Timer)\s*\??\s+)?"
    r"([A-Za-z_]\w*)\s*(;|=(?!=))")
_NEW_OWNED = re.compile(r"\s{0,80}(?:" + _OWNED + r"|Timer(?:\.periodic)?)\s*\(")
_LOST_TIMER = re.compile(r"^\s{0,80}Timer\.periodic\s*\(")
_DISPOSE = re.compile(r"\bvoid\s+(?:dispose|deactivate)\s*\(\s*\)|\bFuture<void>\s+dispose\s*\(\s*\)")
_CALLED = re.compile(r"(?<![\w.])(\w+)\s*\(\s*\)")


def undisposed_state_resource(ctx):
    """P15: a controller, focus node, subscription or timer that outlives its State."""
    nostr = ctx.nostr
    lines = ctx.nostr_lines
    for cm in _STATE_CLASS.finditer(nostr):
        op = nostr.find("{", cm.end(), cm.end() + 400)
        end = _span_end(nostr, op, 200000) if op >= 0 else -1
        if end < 0:
            continue
        body = nostr[op:end + 1]
        released = ""
        for start, stop in _method_spans_in(nostr, _DISPOSE, op, end):
            released += nostr[start:stop] + "\n"
        # Helpers that dispose() calls, and the helpers of those helpers.
        known = set()
        for _round in range(4):
            new = sorted(set(_CALLED.findall(released)) - known)[:40]
            if not new:
                break
            known.update(new)
            hrx = re.compile(r"\bvoid\s+(?:%s)\s{0,80}\(\s*\)" % "|".join(re.escape(h) for h in new))
            for start, stop in _method_spans_in(nostr, hrx, op, end):
                released += nostr[start:stop] + "\n"
        depth = 0
        first = ctx.line_of(op)
        for n in range(first, ctx.line_of(end) + 1):
            ln = lines[n - 1]
            if n == first:
                ln = ln[ln.rfind("{") + 1:] if ln.rstrip().endswith("{") else ""
                depth = 1
            if depth == 1:
                fm = _FIELD.match(ln)
                if fm and _owns(fm, ln, body):
                    name = fm.group(2)
                    if not _is_released(name, fm.group(1) or ln, released, body):
                        yield n, "%s is created in this State but dispose() never releases it" % name
            elif _LOST_TIMER.match(ln) and ".cancel" not in _call_text(nostr, body, op, ln):
                yield n, "Timer.periodic without a stored handle: nothing can cancel it when the State goes away"
            for ch in ln:
                if ch in "([{":
                    depth += 1
                elif ch in ")]}":
                    depth -= 1


def _method_spans_in(nostr, rx, low, high):
    """Bodies of the methods that match rx between two offsets."""
    for m in rx.finditer(nostr, low, high):
        k = m.end()
        while k < high and nostr[k] in " \t\n":
            k += 1
        if nostr.startswith("async", k):
            k += 5
            while k < high and nostr[k] in " \t\n":
                k += 1
        if nostr.startswith("{", k):
            end = _span_end(nostr, k, 20000)
            if end > 0:
                yield k, end
        elif nostr.startswith("=>", k):
            yield k, _expr_end(nostr, k + 2)


def _call_text(nostr, body, base, line_text):
    at = body.find(line_text)
    if at < 0:
        return ""
    op = nostr.find("(", base + at)
    end = _span_end(nostr, op, 4000)
    return nostr[op:end] if end > 0 else ""


def _owns(field, line_text, body):
    """True when the State itself creates the object of this field."""
    name = field.group(2)
    if field.group(3) == "=":
        return _NEW_OWNED.match(line_text[field.end():]) is not None
    if field.group(1) is None:
        return False
    if field.group(1).startswith("StreamSubscription"):
        made = r"\s{0,80}(?:\?\?)?=(?!=)[^;{}=]{1,300}?\.\s*listen\s*\("
    else:
        made = r"\s{0,80}(?:\?\?)?=\s*(?:%s|Timer(?:\.periodic)?)\s*\(" % _OWNED
    return re.search(r"(?<![\w.])" + re.escape(name) + made, body) is not None


def _is_released(name, kind, released, body):
    if re.search(r"(?<![\w.])" + re.escape(name) + r"\b", released):
        return True
    if "Timer" in kind or kind.startswith("StreamSubscription"):
        return False
    return re.search(r"(?<![\w.])" + re.escape(name) + r"\s{0,80}[!?]?\s*\.\.?\s*dispose\s*\(", body) is not None


# --- P11: timeouts -----------------------------------------------------------
_HTTP_ALIAS = re.compile(r"import\s+['\"]package:http/http\.dart['\"]\s*(?:as\s+(\w+))?")
_HTTP_CLIENT_VAR = re.compile(r"\b(?:http\.)?Client\??\s+(\w+)\s*[;=]|\b(\w+)\s*=\s*(?:\w+\.)?Client\s*\(\s*\)")
_HTTP_REQUEST_VAR = re.compile(r"\b(\w+)\s*=\s*\w+\.(?:Multipart|Streamed)?Request\s*\(")
_BOUND_WRAPPER = re.compile(r"(?i)time_?out|deadline|abort")
_ASSIGNED_TO = re.compile(r"(\w+)\s*=\s*(?:await\s+)?\Z")


def http_no_timeout(ctx):
    """P11: package:http without a deadline."""
    alias = _HTTP_ALIAS.search(ctx.code)
    if alias is None or ctx.has(r"\bconnectionTimeout\s*="):
        return
    nostr = ctx.nostr
    names = [alias.group(1)] if alias.group(1) else []
    names += [a or b for a, b in _HTTP_CLIENT_VAR.findall(nostr)]
    names += _HTTP_REQUEST_VAR.findall(nostr)
    if not names:
        return
    rx = re.compile(r"(?<![\w.])(?:%s)\s*[!?]?\.\s*(?:get|post|put|patch|delete|head|read|readBytes|send)\s*\("
                    % "|".join(re.escape(n) for n in sorted(set(names))))
    for m in rx.finditer(nostr):
        end = _span_end(nostr, m.end() - 1, 6000)
        if end < 0:
            continue
        begin = max(nostr.rfind(c, max(0, m.start() - 400), m.start()) for c in ";{}") + 1
        stop = nostr.find(";", end, end + 400)
        tail = nostr[end:stop if stop > 0 else end + 200]
        if _BOUND_WRAPPER.search(nostr[begin:m.start()]) or _BOUND_WRAPPER.search(tail):
            continue
        kept = _ASSIGNED_TO.search(nostr[begin:m.start()])
        if kept and re.search(r"\b" + re.escape(kept.group(1)) + r"\s{0,80}\.\s*timeout\s*\(", nostr[end:end + 1500]):
            continue
        yield ctx.line_of(m.start()), None


def dio_no_timeout(ctx):
    """P11: dio without connectTimeout and receiveTimeout."""
    lines = ctx.nostr_lines
    if ctx.has(r"\bconnectTimeout\b", "nostr") and ctx.has(r"\breceiveTimeout\b", "nostr"):
        return
    for line, callee, _code, nostr in _calls(ctx, r"(?<![\w.])(?:BaseOptions|Dio)"):
        if callee == "Dio" and (nostr.strip() or any(
                re.search(r"\.options\s*=", ln) for ln in lines[line - 1:line + 6])):
            continue
        yield line, None


def _state(body, fields=""):
    """A State class around the statements of a build method, for the samples."""
    return ("class _S extends State<W> {\n%s  @override\n  Widget build(BuildContext context) {\n%s\n  }\n}\n"
            % (fields, body))


RULES = [
    # ---------------------------------------------------------------- S1 ---
    {
        "id": "dart-sql-interpolation",
        "rule": "S1",
        "level": "fix",
        "langs": ["dart"],
        "check": sql_interpolation,
        "message": "SQL text built with a value spliced in ($ or +): SQL injection",
        "fix": "write ? and pass the value: db.rawQuery(sql, [id]), query(where: 'id = ?', whereArgs: [id]), customSelect(sql, variables: [Variable(id)])",
        "ref": REF,
        "bad": [
            "final rows = await db.rawQuery(\"SELECT * FROM notes WHERE title LIKE '%$q%'\");\n",
            "await db.rawDelete('DELETE FROM sessions WHERE id = ${session.id}');\n",
            "await db.customSelect('SELECT * FROM users WHERE email = \\'' + email + '\\'').get();\n",
            "await db.execute(\"UPDATE accounts SET balance = $amount WHERE id = $id\");\n",
            "final res = await _database\n    .rawQuery('SELECT * FROM products WHERE barcode = \"$barcode\"');\n",
            "await txn.rawUpdate(\n  'UPDATE orders SET status = ? '\n  'WHERE id IN (${ids.join(',')})',\n  [status],\n);\n",
            "final sql = \"SELECT * FROM users WHERE name = '$name'\";\nfinal rows = await db.rawQuery(sql);\n",
            "await database.execute('''\n  DELETE FROM cart\n  WHERE user_id = $userId\n''');\n",
            "final r = await db.query('users', where: \"email = '$email'\");\n",
            "await db.update('users', values, where: 'id = ${user.id}');\n",
            "final rs = sqlite.select('SELECT * FROM users WHERE id = $id');\n",
            'await db.delete(\'t\', where: "name = \'$n\'");\n',
            "final q = 'DELETE FROM a WHERE b = ' + b;\nawait db.execute(q);\n",
            "await db.delete('users', where: 'id = $id');\n",
        ],
        "good": [
            "final rows = await db.rawQuery('SELECT * FROM notes WHERE title LIKE ?', ['%$q%']);\n",
            "await db.customSelect('SELECT * FROM users WHERE email = ?', variables: [Variable.withString(email)]).get();\n",
            "await useCase.execute('hello $name');\n",
            "final rows = await db.rawQuery(r'SELECT * FROM t WHERE price = $10');\n",
            "await db.execute('CREATE TABLE $tableUsers ($colId INTEGER PRIMARY KEY, $colName TEXT)');\n",
            "await db.rawQuery('$_baseSelect WHERE id = ?', [id]);\n",
            "final ph = List.filled(ids.length, '?').join(',');\nawait db.rawQuery('SELECT * FROM t WHERE id IN ($ph)', ids);\n",
            "final r = await db.query('users', where: '$columnId = ?', whereArgs: [id]);\n",
            "await db.rawQuery('SELECT COUNT(*) FROM ' + tableName);\n",
            "await db.rawQuery('SELECT * FROM t WHERE kind = ${Kind.order.index} LIMIT $_pageSize');\n",
        ],
    },
    {
        "id": "dart-process-shell",
        "rule": "S1",
        "level": "fix",
        "langs": ["dart"],
        "check": process_shell,
        "message": "Shell command line built from a value (sh -c, runInShell): command injection",
        "fix": "start the program itself: Process.run('git', ['log', '--', path]) without runInShell and without sh -c",
        "ref": REF,
        "bad": [
            "await Process.run('git', ['log', path], runInShell: true);\n",
            "await Process.start('convert $src $dst', [], runInShell: true);\n",
            "final result = await Process.run(\n  'cmd',\n  ['/c', 'start', url],\n  runInShell: true,\n);\n",
            "await Process.run('sh', ['-c', 'tar xf $file']);\n",
            "await Process.run('/bin/bash', ['-c', command]);\n",
        ],
        "good": [
            "await Process.run('git', ['log', '--', path]);\n",
            "await Process.run('git', ['log', path], runInShell: false);\n",
            "await Process.run('npm', const <String>['install', '--silent'], runInShell: true);\n",
            "await Process.run('flutter', ['pub', 'get'], workingDirectory: dir, runInShell: true);\n",
            "await Process.run('sh', ['-c', 'tar xf \"\\$1\"', 'sh', file]);\n",
        ],
    },
    # --------------------------------------------------------- S3 / S15 ---
    {
        "id": "dart-webview-eval-js",
        "rule": "S3",
        "level": "fix",
        "langs": ["dart"],
        "check": webview_js,
        "message": "JavaScript source for a WebView is built from a raw value: a quote in the value runs as script",
        "fix": "encode every value as a literal: runJavaScript('setName(${jsonEncode(name)})') with jsonEncode from dart:convert",
        "ref": REF,
        "bad": [
            "await controller.runJavaScript(\"showName('$name')\");\n",
            "await webView.evaluateJavascript('window.setUser(' + userId + ')');\n",
            "await controller.evaluateJavascript(source: \"document.title = '${title}'\");\n",
            "_webViewController!.runJavascript(\n  '''\n  window.user = \"$name\";\n  ''',\n);\n",
            "final js = \"login('$user')\";\nawait c.runJavaScriptReturningResult(js);\n",
            'final js = "login(\'$user\')";\nawait c.runJavaScript(js);\n',
        ],
        "good": [
            "await controller.runJavaScript('window.scrollTo(0, 0)');\n",
            "await controller.runJavaScript(r'console.log(\"$price\")');\n",
            "await controller.runJavaScript('window.setUser(${jsonEncode(user)})');\n",
            "await controller.runJavaScript('setName(' + jsonEncode(name) + ')');\n",
            "await controller.runJavaScript('setHeight($height)');\n",
        ],
    },
    {
        "id": "dart-webview-html",
        "rule": "S3",
        "level": "check",
        "langs": ["dart"],
        "check": webview_html,
        "message": "HTML for a WebView is built from a raw value: markup in the value is rendered and can run script",
        "fix": "escape text with const HtmlEscape().convert(value) from dart:convert; keep JavaScriptMode.disabled for this view",
        "ref": REF,
        "bad": [
            "controller.loadHtmlString('<html><body><h1>$title</h1></body></html>');\n",
            "final html = '''\n<html>\n<body>${article.body}</body>\n</html>\n''';\nawait controller.loadHtmlString(html);\n",
            "await c.loadData(data: '<p>' + comment.text + '</p>');\n",
        ],
        "good": [
            "controller.loadHtmlString('<html><body><h1>Terms</h1></body></html>');\n",
            "controller.loadHtmlString('<p>${const HtmlEscape().convert(comment)}</p>');\n",
            "controller.loadHtmlString('<body style=\"font-size:${fontSize}px\">Hi</body>');\n",
        ],
    },
    {
        "id": "dart-webview-unrestricted-no-delegate",
        "rule": "S3",
        "level": "check",
        "langs": ["dart"],
        "check": webview_any_url,
        "message": "WebView runs JavaScript on a URL from a variable and the file has no NavigationDelegate",
        "fix": "check scheme and host first and add setNavigationDelegate(NavigationDelegate(onNavigationRequest: ...)) with an https host allowlist",
        "ref": REF,
        "bad": [
            "final c = WebViewController()\n  ..setJavaScriptMode(JavaScriptMode.unrestricted)\n  ..loadRequest(Uri.parse(linkUrl));\n",
            "controller.setJavaScriptMode(JavaScriptMode.unrestricted);\ncontroller.loadRequest(targetUri);\n",
            "WebView(initialUrl: widget.url, javascriptMode: JavascriptMode.unrestricted)\n",
        ],
        "good": [
            "final c = WebViewController()\n  ..setJavaScriptMode(JavaScriptMode.disabled)\n  ..loadRequest(Uri.parse(linkUrl));\n",
            "final c = WebViewController()\n  ..setJavaScriptMode(JavaScriptMode.unrestricted)\n  ..setNavigationDelegate(NavigationDelegate(onNavigationRequest: _check))\n  ..loadRequest(Uri.parse(linkUrl));\n",
            "final c = WebViewController()\n  ..setJavaScriptMode(JavaScriptMode.unrestricted)\n  ..loadRequest(\n    Uri.parse('https://help.example.com/a?b=1'),\n  );\n",
            "final c = WebViewController()\n  ..setJavaScriptMode(JavaScriptMode.unrestricted)\n  ..loadRequest(Uri.https('example.com', '/x'));\n",
            "const kTerms = 'https://example.com/terms';\nfinal c = WebViewController()\n  ..setJavaScriptMode(JavaScriptMode.unrestricted)\n  ..loadRequest(\n    Uri.parse('https://example.com/terms'),\n  );\n",
        ],
    },
    {
        "id": "dart-webview-file-access",
        "rule": "S15",
        "level": "fix",
        "langs": ["dart"],
        "view": "nostr",
        "pattern": r"\ballow(?:File|Universal)AccessFromFileURLs\s*[:=]\s*true\b|\bsetAllow(?:File|Universal)AccessFromFileURLs\s*\(\s*true\b",
        "message": "WebView pages loaded from file:// may read other files or any origin",
        "fix": "remove the setting; ship local pages with loadFlutterAsset() or WebViewAssetLoader instead of file:// URLs",
        "ref": REF,
        "bad": [
            "InAppWebViewSettings(allowUniversalAccessFromFileURLs: true)\n",
            "final s = InAppWebViewSettings(\n  javaScriptEnabled: true,\n  allowFileAccessFromFileURLs: true,\n);\n",
        ],
        "good": [
            "InAppWebViewSettings(allowUniversalAccessFromFileURLs: false)\n",
            "// allowFileAccessFromFileURLs: true\nawait controller.loadFlutterAsset('assets/help.html');\n",
        ],
    },
    {
        "id": "dart-launch-url-unvalidated",
        "rule": "S3",
        "level": "check",
        "langs": ["dart"],
        "check": launch_url_unvalidated,
        "message": "launchUrl() on a URL from a variable with no scheme check nearby: it can open any app or file scheme",
        "fix": "if (uri.scheme != 'https') return; before launchUrl(uri); also allowlist uri.host when the URL comes from other users",
        "ref": REF,
        "bad": [
            "await launchUrl(Uri.parse(article.url));\n",
            "await launchUrl(targetUri, mode: LaunchMode.externalApplication);\n",
            "if (await canLaunchUrl(Uri.parse(url))) {\n  await launchUrl(Uri.parse(url));\n}\n",
            "await launchUrlString(message.link);\n",
        ],
        "good": [
            "if (uri.scheme == 'https') {\n  await launchUrl(uri);\n}\n",
            "if (uri.isScheme('https')) await launchUrl(uri);\n",
            "await launchUrl(Uri.parse('https://docs.flutter.dev'));\n",
            "await launchUrl(Uri.https('example.com', '/terms'));\n",
            "final Uri uri =\n    Uri.parse('https://example.com/help');\nif (!await launchUrl(uri)) {\n  throw 'x';\n}\n",
            "await launchUrl(Uri.parse('tel:$phone'));\n",
            "final uri = Uri(scheme: 'mailto', path: email);\nawait launchUrl(uri);\n",
            "await launchUrl(Uri.parse(AppUrls.terms));\n",
            "const _url = 'https://flutter.dev';\nFuture<void> open() async {\n  await launchUrl(Uri.parse(_url));\n}\n",
            "await launchUrl(Uri.parse('https://wa.me/$phone'));\n",
            "await launchUrl(Uri(scheme: 'tel', path: phone));\n",
            "final uri = Uri.parse('https://lin.ee/abc');\nif (!await launchUrl(uri)) {\n  throw 'x';\n}\n",
        ],
    },
    # ---------------------------------------------------------- S9 / S10 ---
    {
        "id": "dart-bad-cert-true",
        "rule": "S10",
        "level": "fix",
        "langs": ["dart"],
        "check": trust_all,
        "message": "TLS certificate verification is off: anyone on the path can read and change the traffic",
        "fix": "delete the callback; for a private CA use HttpClient(context: SecurityContext(withTrustedRoots: false)..setTrustedCertificatesBytes(pem))",
        "ref": REF,
        "bad": [
            "HttpClient()..badCertificateCallback = (cert, host, port) => true;\n",
            "client.badCertificateCallback =\n    ((X509Certificate cert, String host, int port) => true);\n",
            "c.badCertificateCallback = (cert, host, port) {\n  debugPrint('bad cert $host');\n  return true;\n};\n",
            "await SecureSocket.connect(host, 443, onBadCertificate: (_) => true);\n",
            "NavigationDelegate(onSslAuthError: (err) => err.proceed());\n",
            "onReceivedServerTrustAuthRequest: (controller, challenge) async {\n  return ServerTrustAuthResponse(action: ServerTrustAuthResponseAction.PROCEED);\n},\n",
            'MqttServerClient c;\nc.onBadCertificate = (dynamic a) => true;\n',
            "(dio.httpClientAdapter as IOHttpClientAdapter).createHttpClient = () {\n  final c = HttpClient();\n  c.badCertificateCallback = (cert, host, port) {\n    debugPrint('bad cert $host');\n    return true;\n  };\n  return c;\n};\n",
        ],
        "good": [
            "HttpClient()..badCertificateCallback = (cert, host, port) => false;\n",
            "HttpClient()..badCertificateCallback = (cert, host, port) => _verifyPin(cert, host);\n",
            "client.badCertificateCallback = (cert, host, port) {\n  if (sha256.convert(cert.der).toString() == pin) {\n    return true;\n  }\n  return false;\n};\n",
            "if (kDebugMode) {\n  client.badCertificateCallback = (cert, host, port) => true;\n}\n",
            # dio calls validateCertificate only after the normal check has passed.
            "final a = IOHttpClientAdapter(validateCertificate: (cert, host, port) => true);\n",
        ],
    },
    {
        "id": "dart-random-for-secret",
        "rule": "S10",
        "level": "fix",
        "langs": ["dart"],
        "check": secret_from_random,
        "message": "A token, password, code or key comes from a predictable random generator (Random())",
        "fix": "use Random.secure() from dart:math: List<int>.generate(32, (_) => rng.nextInt(256)) with final rng = Random.secure()",
        "ref": REF,
        "bad": [
            "final token = List.generate(32, (_) => Random().nextInt(256));\n",
            "String generateOtp() {\n  return (100000 + Random().nextInt(900000)).toString();\n}\n",
            "final rng = Random();\nfinal sessionId = rng.nextInt(1 << 31).toRadixString(16);\n",
            "import 'dart:math' as math;\nfinal otpCode = math.Random().nextInt(999999).toString().padLeft(6, '0');\n",
            "final salt = List<int>.generate(\n  16,\n  (_) => Random().nextInt(256),\n);\n",
            "final Random _rnd = Random();\nString randomPassword() =>\n    String.fromCharCodes(Iterable.generate(8, (_) => _chars.codeUnitAt(_rnd.nextInt(_chars.length))));\n",
            "class A {\n  final _random = Random();\n  String createSessionId() {\n    final values = List<int>.generate(16, (i) => _random.nextInt(256));\n    return base64Url.encode(values);\n  }\n}\n",
        ],
        "good": [
            "final rng = Random.secure();\nfinal token = List.generate(32, (_) => rng.nextInt(256));\n",
            "final delayMs = Random().nextInt(500);\n",
            "final statusCode = Random().nextBool() ? 200 : 500;\n",
            "final winner = players[Random().nextInt(players.length)];\n",
            "final key = ValueKey(Random().nextInt(100));\n",
            "Future<String> refreshToken() async {\n  await Future.delayed(Duration(milliseconds: Random().nextInt(300)));\n  return api.refresh();\n}\n",
        ],
    },
    {
        "id": "dart-password-weak-hash",
        "rule": "S9",
        "level": "fix",
        "langs": ["dart"],
        "check": password_fast_hash,
        "message": "Password hashed with a fast digest (MD5, SHA): a leaked table is cracked offline",
        "fix": "send the password over TLS and hash on the server: Argon2id(parallelism: 1, memory: 19456, iterations: 2, hashLength: 32), package:cryptography",
        "ref": REF,
        "bad": [
            "final digest = md5.convert(utf8.encode(password)).toString();\n",
            "final digest = sha1.convert(utf8.encode(user.password)).toString();\n",
            "final bytes = utf8.encode(newPassword);\nfinal digest = sha256.convert(bytes);\n",
            "final h = sha512.convert(utf8.encode('$salt$password'));\n",
            "final digest = await Sha256().hash(utf8.encode(password));\n",
            'final d = sha256.convert(utf8.encode(newPassword));\n',
            'final bytes = utf8.encode(password);\nfinal digest = sha1.convert(bytes);\n',
        ],
        "good": [
            "final checksum = sha256.convert(fileBytes).toString();\n",
            "final h = sha256.convert(utf8.encode(passwordResetToken));\n",
            "final prefix = sha1.convert(utf8.encode(password)).toString().substring(0, 5);\n",
            "final key = await Argon2id(parallelism: 1, memory: 19456, iterations: 2, hashLength: 32).deriveKeyFromPassword(password: password, nonce: salt);\n",
            'final prefix = sha1.convert(utf8.encode(password)).toString().substring(0, 5); // hibp range api\n',
        ],
    },
    {
        "id": "dart-http-base-url",
        "rule": "S10",
        "level": "check",
        "langs": ["dart"],
        "view": "code",
        "multiline": (
            r"(?:\b\w{0,40}(?:[uU]rl|URL|Uri|[eE]ndpoint)\s{0,4}[:=]\s{0,20}|\bUri\.(?:tryP|p)arse\s*\(\s{0,40})['\"]http://"
            r"(?!localhost\b|127\.|10\.0\.[23]\.2\b|0\.0\.0\.0\b|www\.w3\.org|schemas?\.)[A-Za-z0-9-]{1,63}\.(?!local\b)[A-Za-z0-9.-]{1,100}"
            r"|\bUri\.http\s*\(\s{0,40}['\"](?!localhost\b|127\.|10\.0\.[23]\.2\b|0\.0\.0\.0\b)[A-Za-z0-9-]{1,63}\.(?!local\b)[A-Za-z0-9.-]{1,100}"
        ),
        "message": "Cleartext http:// endpoint: dart:io sends it even when Android or iOS blocks cleartext traffic",
        "fix": "use https:// (or Uri.https(host, path)); keep a development address behind --dart-define=API_BASE_URL",
        "ref": REF,
        "bad": [
            "final opts = BaseOptions(baseUrl: 'http://api.myservice.com');\n",
            "final uri = Uri.http('api.myservice.com', '/v1/orders');\n",
            "static const String apiUrl = 'http://203.0.113.10:8080';\n",
            "final u = Uri.parse(\n  'http://api.shop.com/x',\n);\n",
            'const apiUrl = "http://api.myshop.com";\n',
        ],
        "good": [
            "final opts = BaseOptions(baseUrl: 'https://api.myservice.com');\n",
            "final uri = Uri.parse('http://localhost:8080/api');\n",
            "final uri = Uri.http('127.0.0.1:8080', '/health');\n",
            "final uri = Uri.parse('http://10.0.2.2:3000');\n",
            "const ns = 'http://www.w3.org/2000/svg';\nfinal u = Uri.parse('http://schemas.xmlsoap.org/soap/envelope/');\n",
            "final u = Uri.parse('http://$host/print');\n",
            "if (Uri.parse('http://x').scheme == 'http') {}\n",
            "final u = Uri.parse('http://schemas.xmlsoap.org/soap/envelope/');\n",
        ],
    },
    {
        "id": "dart-ecb-or-static-iv",
        "rule": "S10",
        "level": "fix",
        "langs": ["dart"],
        "view": "code",
        "pattern": (
            r"\bAESMode\.ecb\b|\bECBBlockCipher\b|\b(?:Padded)?BlockCipher\s*\(\s*['\"][\w-]{2,12}/ECB\b|\bIV\.allZerosOfLength\s*\("
            r"|\bIV\.from(?:Utf8|Base64|Base16|64)\s*\(\s*['\"][^'\"$\n]{1,64}['\"]\s*\)"
            r"|\bIV\s*\(\s*Uint8List(?:\s*\(\s*\d+\s*\)|\.fromList\s*\(\s*List(?:<int>)?\.filled\s*\(\s*\d+\s*,\s*0\s*\)\s*\))"
            r"|\bnonce\s*:\s*(?:List(?:<int>)?\.filled\s*\(\s*\d+\s*,\s*0\s*\)|Uint8List\s*\(\s*\d+\s*\)|(?:const\s*)?\[\s*(?:0\s*,\s*){7,20})"
        ),
        "message": "AES in ECB mode, or a constant IV or nonce: equal plaintexts show, and a reused GCM nonce breaks the key",
        "fix": "use AesGcm.with256bits().encrypt(data, secretKey: key) from package:cryptography: it draws a fresh nonce per message",
        "ref": REF,
        "bad": [
            "final enc = Encrypter(AES(key, mode: AESMode.ecb));\n",
            "final iv = IV.allZerosOfLength(16);\n",
            "final iv = encrypt.IV.fromUtf8('my 16 char vect!');\n",
            "final cipher = PaddedBlockCipher('AES/ECB/PKCS7');\n",
            "final iv = IV(Uint8List.fromList(List.filled(16, 0)));\n",
            "final box = await AesGcm.with256bits().encrypt(data, secretKey: key, nonce: List.filled(12, 0));\n",
            "final cipher = BlockCipher('AES/ECB');\n",
        ],
        "good": [
            "final box = await AesGcm.with256bits().encrypt(data, secretKey: key);\n",
            "final iv = IV.fromSecureRandom(16);\n",
            "final iv = IV.fromLength(16);\n",
            "final iv = IV.fromBase64(payload.iv);\n",
            "throw StateError('AES/ECB/PKCS7 is not allowed');\n",
        ],
    },
    # --------------------------------------------------------------- S11 ---
    {
        "id": "dart-insecure-storage-secret",
        "rule": "S11",
        "level": "fix",
        "langs": ["dart"],
        "check": insecure_storage_secret,
        "message": "Credential saved in SharedPreferences, GetStorage or a plain Hive box: a readable file on the device",
        "fix": "await const FlutterSecureStorage().write(key: 'refresh_token', value: token) from package:flutter_secure_storage",
        "ref": REF,
        "bad": [
            "await prefs.setString('refresh_token', token);\n",
            "import 'package:get_storage/get_storage.dart';\nawait GetStorage().write('api_key', key);\n",
            "import 'package:hive/hive.dart';\nawait box.put('jwt', token);\n",
            "final prefs = await SharedPreferences.getInstance();\nawait prefs.setString(\n  'accessToken',\n  response.accessToken,\n);\n",
            "import 'package:shared_preferences/shared_preferences.dart';\nawait _prefs.setString(kAccessTokenKey, token);\n",
            "import 'package:shared_preferences/shared_preferences.dart';\nawait _prefs.setString(PrefKeys.refreshToken, t);\n",
            "import 'package:shared_preferences/shared_preferences.dart';\nawait prefs.setStringList('tokens', [a, b]);\n",
            "import 'package:shared_preferences/shared_preferences.dart';\nawait prefs.setString(PrefKeys.refreshToken, t);\n",
            "import 'package:shared_preferences/shared_preferences.dart';\nstatic const _tokenKey = 'auth_token';\nFuture<void> save(SharedPreferences prefs, String t) async => prefs.setString(_tokenKey, t);\n",
        ],
        "good": [
            "await prefs.setString('theme_mode', 'dark');\n",
            "await prefs.setString('token_expires_at', iso);\n",
            "await prefs.setString('maxTokens', '100');\n",
            "await tokenStore.write(key: 'refresh_token', value: token);\n",
            "await prefs.setString('fcm_token', t);\n",
            "await prefs.setString('token', '');\n",
            "import 'package:hive/hive.dart';\nfinal box = await Hive.openBox('auth', encryptionCipher: HiveAesCipher(key));\nawait box.put('token', t);\n",
            "import 'package:shared_preferences/shared_preferences.dart';\nawait prefs.setString('token', '');\n",
            "import 'package:shared_preferences/shared_preferences.dart';\nawait prefs.setString('fcm_token', t);\n",
        ],
    },
    {
        "id": "dart-from-environment-secret",
        "rule": "S11",
        "level": "check",
        "langs": ["dart"],
        "view": "code",
        "flags": "i",
        "multiline": (
            r"(?:\bString\.fromEnvironment\s*\(\s{0,40}|\bdotenv\.(?:env\s*\[|get\s*\()\s{0,40})['\"]"
            r"\w{0,40}(?:secret|password|passwd|passphrase|private_?key|signing_?key|encryption_?key)(?:_?(?:key|token|value))?['\"]"
        ),
        "message": "A secret read from --dart-define or a bundled .env file: it ships inside the app and can be extracted",
        "fix": "keep the secret on your backend and call the provider from there; pass only public configuration to the app",
        "ref": REF,
        "bad": [
            "const paymentSecret = String.fromEnvironment('PAYMENT_SECRET');\n",
            "const key = String.fromEnvironment('API_PRIVATE_KEY', defaultValue: '');\n",
            "static const String clientSecret = String.fromEnvironment(\n  'CLIENT_SECRET',\n);\n",
            "final secret = dotenv.env['STRIPE_SECRET_KEY']!;\n",
        ],
        "good": [
            "const apiBaseUrl = String.fromEnvironment('API_BASE_URL');\n",
            "const secretary = String.fromEnvironment('SECRETARY_EMAIL');\n",
            "const u = String.fromEnvironment('PASSWORD_RESET_URL');\n",
            "final k = dotenv.env['STRIPE_PUBLISHABLE_KEY'];\n",
            "const policy = String.fromEnvironment('PRIVATE_LABEL');\n",
        ],
    },
    {
        "id": "dart-log-secret",
        "rule": "S11",
        "level": "check",
        "langs": ["dart"],
        "check": log_secret,
        "max_per_file": 5,
        "message": "A password, token or key is written to the log",
        "fix": "log an id or token.length instead, or remove the line; other diagnostics go inside if (kDebugMode) { ... }",
        "ref": REF,
        "bad": [
            "print('Access token: $accessToken');\n",
            "debugPrint('Password: ${user.password}');\n",
            "log(apiKey);\n",
            "logger.d(\n  'login password=$password',\n);\n",
            "developer.log('pw $password');\n",
            "Logger().i(user.password);\n",
            "print('pw: ${_passwordController.text}');\n",
        ],
        "good": [
            "print('Enter your password:');\n",
            "debugPrint('Token length: ${token.length}');\n",
            "logger.info('Password reset requested for ${user.id}');\n",
            "void log(String token) {}\n",
            "debugPrint('has token: ${token != null}');\n",
            "print('FCM token: $fcmToken');\n",
            "if (kDebugMode) {\n  print('token $token');\n}\n",
            "print('token: ${token == null ? 'none' : 'set'}');\n",
        ],
    },
    {
        "id": "dart-dio-log-interceptor-unguarded",
        "rule": "S11",
        "level": "check",
        "langs": ["dart"],
        "check": dio_logger,
        "message": "HTTP logger prints headers or bodies in release builds: tokens and personal data reach the device log",
        "fix": "add it only if (kDebugMode), with requestHeader: false and requestBody: false",
        "ref": REF,
        "bad": [
            "dio.interceptors.add(PrettyDioLogger(requestHeader: true, requestBody: true));\n",
            "dio.interceptors.add(\n  LogInterceptor(\n    requestBody: true,\n    logPrint: (o) => debugPrint(o.toString()),\n  ),\n);\n",
            "dio.interceptors.add(LogInterceptor(logPrint: print));\n",
        ],
        "good": [
            "if (kDebugMode) {\n  dio.interceptors.add(LogInterceptor(requestBody: true, logPrint: print));\n}\n",
            # The default logPrint of dio 5.x prints inside assert(): nothing in release.
            "dio.interceptors.add(LogInterceptor(requestHeader: true, requestBody: true));\n",
            "dio.interceptors.add(PrettyDioLogger(requestHeader: true, enabled: kDebugMode));\n",
            "dio.interceptors.add(LogInterceptor(requestHeader: false, logPrint: log));\n",
        ],
    },
    # --------------------------------------------------------- S16 / S19 ---
    {
        "id": "dart-empty-catch",
        "rule": "S16",
        "level": "check",
        "langs": ["dart"],
        "check": empty_catch,
        "message": "Broad catch with an empty body: the failure disappears",
        "fix": "catch the expected type, or report it: catch (e, st) { FlutterError.reportError(FlutterErrorDetails(exception: e, stack: st)); }",
        "ref": REF,
        "bad": [
            "try { await sync(); } catch (e) {}\n",
            "try {\n  await verify();\n} catch (_) {\n  // ignore\n}\n",
            "try { parse(); } on Exception catch (e) {}\n",
            "try {\n  await save();\n} catch (error) {\n  // TODO: handle the error here\n}\n",
            "await save().catchError((_) {});\n",
            'try { x(); } on Exception {}\n',
            'try { x(); } on Exception { }\n',
        ],
        "good": [
            "try { await sync(); } catch (e, st) { reporter.record(e, st); }\n",
            "try { file.deleteSync(); } on FileSystemException catch (_) {}\n",
            "try {\n  _scroll.jumpTo(0);\n} catch (_) {}\n",
            "try {\n  await warmUp();\n} catch (_) {\n  // the first real request loads the cache again\n}\n",
        ],
    },
    {
        "id": "dart-error-text-shown",
        "rule": "S16",
        "level": "check",
        "langs": ["dart"],
        "check": error_text_shown,
        "message": "The exception text is shown to the user: it can hold URLs, SQL, file paths or a server body",
        "fix": "show a fixed message and send the exception to the crash reporter",
        "ref": REF,
        "bad": [
            "try {\n  await pay();\n} catch (e) {\n  ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Error: $e')));\n}\n",
            "try {\n  await pay();\n} catch (error, stack) {\n  showDialog(\n    context: context,\n    builder: (_) => AlertDialog(\n      content: Text(error.toString()),\n    ),\n  );\n}\n",
        ],
        "good": [
            "try {\n  await pay();\n} catch (e, st) {\n  report(e, st);\n  ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('Payment failed')));\n}\n",
            "try {\n  await pay();\n} on ApiFailure catch (e) {\n  showSnackBar(SnackBar(content: Text(l10n.messageFor(e))));\n}\n",
        ],
    },
    {
        "id": "dart-json-bang",
        "rule": "S16",
        "level": "check",
        "langs": ["dart"],
        "check": json_bang,
        "message": "json['key']! without a check of that key: a missing field throws a TypeError where nobody expects it",
        "fix": "final v = json['key']; if (v is! String) throw const FormatException('key'); or @JsonSerializable(checked: true)",
        "ref": REF,
        "bad": [
            "final name = json['name']! as String;\n",
            "final id = jsonDecode(body)['id']!;\n",
            "final n = (jsonDecode(body) as Map<String, dynamic>)['x']!;\n",
            "factory A.fromJson(Map<String, dynamic> map) => A(\n  id: map['id']!,\n);\n",
            "final v = map['id']! as int;\nfinal n = (jsonDecode(body) as Map<String, dynamic>)['x']!;\n",
        ],
        "good": [
            "final name = json['name'];\nif (name is! String) throw const FormatException('missing name');\n",
            "final id = int.parse(state.pathParameters['id']!);\n",
            "name: json['name'] != null\n    ? NameExt.fromJson(json['name']!)\n    : null,\n",
            "if (json.containsKey('a')) a = json['a']!;\n",
            "if (json['a'] != null) {\n  a = A.fromJson(json['a']!);\n}\n",
        ],
    },
    {
        "id": "dart-webview-debugging",
        "rule": "S19",
        "level": "check",
        "langs": ["dart"],
        "view": "nostr",
        "pattern": r"\b(?:AndroidWebViewController\.enableDebugging|setWebContentsDebuggingEnabled)\s*\(\s*true\b|\bisInspectable\s*[:=]\s*true\b",
        "unless_near": (r"\bkDebugMode\b|\bkReleaseMode\b|\bassert\s*\(", 4),
        "message": "WebView debugging is switched on in every build: anyone with the device can attach and read its pages",
        "fix": "pass kDebugMode instead of true: AndroidWebViewController.enableDebugging(kDebugMode)",
        "ref": REF,
        "bad": [
            "AndroidWebViewController.enableDebugging(true);\n",
            "final settings = InAppWebViewSettings(isInspectable: true);\n",
        ],
        "good": [
            "AndroidWebViewController.enableDebugging(kDebugMode);\n",
            "if (kDebugMode) {\n  await InAppWebViewController.setWebContentsDebuggingEnabled(true);\n}\n",
        ],
    },
    # --------------------------------------------------------- P13 / P15 ---
    {
        "id": "dart-future-stream-builder-in-build",
        "rule": "P13",
        "level": "fix",
        "langs": ["dart"],
        "check": builder_call_in_build,
        "message": "FutureBuilder / StreamBuilder gets a call made during build: every rebuild starts the work again",
        "fix": "create it once: late final _orders = widget.api.fetchOrders(); in the State, then FutureBuilder(future: _orders, ...)",
        "ref": REF,
        "bad": [
            _state("    return FutureBuilder(future: api.fetchProfile(), builder: (_, s) => const SizedBox());"),
            "class S extends StatelessWidget {\n  @override\n  Widget build(BuildContext context) => StreamBuilder(stream: repo.watchOrders(), builder: (_, s) => const SizedBox());\n}\n",
            _state("    return Scaffold(\n      body: FutureBuilder<List<Order>>(\n        future: fetchOrders(widget.id),\n        builder: (c, s) => const SizedBox(),\n      ),\n    );"),
            _state("    return StreamBuilder<QuerySnapshot<Map<String, dynamic>>>(\n      stream: FirebaseFirestore.instance.collection('x').snapshots(),\n      builder: (c, s) => const SizedBox(),\n    );"),
            _state("    return FutureBuilder(\n      future: http.get(url).then((r) => r.body),\n      builder: (c, s) => const SizedBox(),\n    );"),
        ],
        "good": [
            _state("    return FutureBuilder(future: _profile, builder: (_, s) => const SizedBox());",
                   "  late final _profile = widget.api.fetchProfile();\n"),
            _state("    return StreamBuilder(stream: _controller.stream, builder: (c, s) => const SizedBox());"),
            _state("    return FutureBuilder(future: _memo.runOnce(load), builder: (c, s) => const SizedBox());"),
            _state("    return FutureBuilder(future: _future ??= load(), builder: (c, s) => const SizedBox());"),
            _state("    return FutureBuilder(future: ref.watch(ordersProvider.future), builder: (c, s) => const SizedBox());"),
            'class _S extends State<W> {\n  \n  @override\n  Widget build(BuildContext context) {\n    return StreamBuilder<User?>(stream: FirebaseAuth.instance.authStateChanges(), builder: (c, s) => const SizedBox());\n  }\n}\n',
        ],
    },
    {
        "id": "dart-setstate-in-build",
        "rule": "P13",
        "level": "fix",
        "langs": ["dart"],
        "check": setstate_in_build,
        "message": "setState() runs during build(): Flutter throws 'setState() or markNeedsBuild() called during build'",
        "fix": "compute the value in build without setState, or change the state in initState, didUpdateWidget or an event callback",
        "ref": REF,
        "bad": [
            _state("    setState(() { ready = true; });\n    return const SizedBox();"),
            _state("    if (items.isEmpty) {\n      setState(() => loading = true);\n    }\n    return const SizedBox();"),
            _state("    if (widget.loading != _l) setState(() => _l = widget.loading);\n    return const SizedBox();"),
        ],
        "good": [
            _state("    return ElevatedButton(onPressed: () => setState(() => count++), child: const Text('+'));"),
            _state("    return TextField(onChanged: (v) {\n      setState(() => query = v);\n    });"),
            _state("    WidgetsBinding.instance.addPostFrameCallback((_) {\n      setState(() => ready = true);\n    });\n    return const SizedBox();"),
            _state("    void toggle() {\n      setState(() => on = !on);\n    }\n    return Switch(value: on, onChanged: (_) => toggle());"),
            _state("    return Y(onDone: (Map<String, int Function(int)> v) { setState(() { a = 1; }); });"),
        ],
    },
    {
        "id": "dart-eager-list-children",
        "rule": "P15",
        "level": "check",
        "langs": ["dart"],
        "check": eager_list_children,
        "message": "A scrolling list builds one widget per data item up front, also for the rows nobody sees",
        "fix": "use ListView.builder(itemCount: items.length, itemBuilder: ...) or GridView.builder; add itemExtent when rows are equal",
        "ref": REF,
        "bad": [
            "Widget buildList(List<Order> orders) => ListView(children: orders.map((o) => OrderRow(order: o)).toList());\n",
            "Widget buildCol(List<Order> orders) => SingleChildScrollView(child: Column(children: [for (final o in orders) OrderRow(order: o)]));\n",
            _state("    return ListView(\n      children: <Widget>[\n        const Header(),\n        for (final o in orders) OrderTile(o),\n      ],\n    );"),
            _state("    return ListView(\n      children: [\n        const Header(),\n        ...orders.map((o) => OrderTile(o)),\n      ],\n    );"),
            _state("    return GridView.count(\n      crossAxisCount: 2,\n      children: List<Widget>.generate(products.length, (i) => P(products[i])),\n    );"),
            'class _S extends State<W> {\n  \n  @override\n  Widget build(BuildContext context) {\n    return ListView(children: state.items.where((i) => i.ok).map((i) => Tile(i)).toList());\n  }\n}\n',
            'class _S extends State<W> {\n  \n  @override\n  Widget build(BuildContext context) {\n    return ListView(\n      children: <Widget>[\n        for (final o in orders) OrderTile(o),\n      ],\n    );\n  }\n}\n',
        ],
        "good": [
            "Widget buildList(List<Order> orders) => ListView.builder(itemCount: orders.length, itemBuilder: (_, i) => OrderRow(order: orders[i]));\n",
            "Widget buildMenu() => ListView(children: const [HeaderTile(), SettingsTile(), LogoutTile()]);\n",
            _state("    return ListView(children: [\n      for (final language in AppLanguage.values)\n        Tile(language),\n    ]);"),
            _state("    return ListView(children: List.generate(3, (i) => Skeleton()));"),
            _state("    return ListView(children: [Card(child: Row(children: tags.map((t) => Chip(t)).toList()))]);"),
            'class _S extends State<W> {\n  \n  @override\n  Widget build(BuildContext context) {\n    return ListView(children: ThemeMode.values.map((m) => Tile(m)).toList());\n  }\n}\n',
            'class _S extends State<W> {\n  \n  @override\n  Widget build(BuildContext context) {\n    return ListView(children: [for (final l in AppLanguage.values) Tile(l)]);\n  }\n}\n',
        ],
    },
    {
        "id": "dart-shrinkwrap-in-scrollview",
        "rule": "P15",
        "level": "check",
        "langs": ["dart"],
        "check": shrinkwrap_in_scrollview,
        "message": "shrinkWrap: true on a builder list inside a scroll view lays out every row, so nothing is lazy",
        "fix": "use one CustomScrollView with SliverToBoxAdapter for the header and SliverList.builder / SliverGrid.builder for the rows",
        "ref": REF,
        "bad": [
            "SingleChildScrollView(child: Column(children: [ListView.builder(shrinkWrap: true, itemCount: n, itemBuilder: b)]));\n",
            "ListView(children: [Header(), ListView.builder(shrinkWrap: true, itemCount: n, itemBuilder: b)]);\n",
            _state("    return Column(children: [\n      ListView.separated(\n        shrinkWrap: true,\n        physics: const NeverScrollableScrollPhysics(),\n        itemCount: items.length,\n        itemBuilder: b,\n        separatorBuilder: s,\n      ),\n    ]);"),
            'class _S extends State<W> {\n  \n  @override\n  Widget build(BuildContext context) {\n    return Column(children: [ListView.builder(\n  shrinkWrap: true,\n  physics: const NeverScrollableScrollPhysics(),\n  itemCount: items.length, itemBuilder: b)]);\n  }\n}\n',
        ],
        "good": [
            "CustomScrollView(slivers: [SliverToBoxAdapter(child: Header()), SliverList.builder(itemCount: n, itemBuilder: b)]);\n",
            "AlertDialog(content: ListView(shrinkWrap: true, children: const [ListTile(title: Text('One'))]));\n",
            _state("    return Dialog(child: ListView.builder(shrinkWrap: true, itemCount: n, itemBuilder: b));")
            + "Widget other() => SingleChildScrollView(child: Text('x'));\n",
            "ListView(children: [SizedBox(height: 40, child: ListView.builder(scrollDirection: Axis.horizontal, shrinkWrap: true, itemCount: n, itemBuilder: b))]);\n",
            'class _S extends State<W> {\n  \n  @override\n  Widget build(BuildContext context) {\n    return Row(children: [Expanded(child: ListView.builder(scrollDirection: Axis.horizontal, shrinkWrap: true, itemBuilder: b)), ListView(children: const [])]);\n  }\n}\n',
            "class _S extends State<W> {\n  \n  @override\n  Widget build(BuildContext context) {\n    return Dialog(child: ListView.builder(shrinkWrap: true, itemCount: 4, itemBuilder: b));\n  }\n  Widget other() {\n    return SingleChildScrollView(child: Text('x'));\n  }\n}\n",
        ],
    },
    {
        "id": "dart-image-network-no-cache-size",
        "rule": "P15",
        "level": "check",
        "langs": ["dart"],
        "check": image_network_in_builder,
        "message": "A network image in a list row is decoded at full size: memory grows with the photo, not the thumbnail",
        "fix": "pass cacheWidth: (size * MediaQuery.devicePixelRatioOf(context)).round(), or ResizeImage(NetworkImage(url), width: ...)",
        "ref": REF,
        "bad": [
            "ListView.builder(itemCount: items.length, itemBuilder: (ctx, i) => Image.network(items[i].url, width: 64, height: 64));\n",
            "GridView.builder(gridDelegate: d, itemBuilder: (ctx, i) {\n  return Card(child: Image.network(items[i].photo));\n});\n",
            "SliverList.builder(itemBuilder: (context, i) => CircleAvatar(backgroundImage: NetworkImage(users[i].avatar)));\n",
            'class _S extends State<W> {\n  \n  @override\n  Widget build(BuildContext context) {\n    return SliverList.builder(itemBuilder: (context, i) => CircleAvatar(backgroundImage: NetworkImage(users[i].avatar)));\n  }\n}\n',
        ],
        "good": [
            "ListView.builder(itemCount: items.length, itemBuilder: (ctx, i) => Image.network(items[i].url, width: 64, cacheWidth: 192));\n",
            "Widget hero(String url) => Image.network(url);\n",
            "ListView.builder(itemBuilder: (c, i) => Image(image: ResizeImage(NetworkImage(u[i]), width: 200)));\n",
        ],
    },
    {
        "id": "dart-undisposed-resource",
        "rule": "P15",
        "level": "fix",
        "langs": ["dart"],
        "check": undisposed_state_resource,
        "message": "A controller, focus node, subscription or timer created in a State is never released",
        "fix": "override dispose(): call .dispose() on it (.cancel() for a Timer or StreamSubscription), then super.dispose()",
        "ref": REF,
        "bad": [
            "class _LoginState extends State<Login> {\n  final _email = TextEditingController();\n  @override\n  Widget build(BuildContext context) => TextField(controller: _email);\n}\n",
            "class _SearchState extends State<Search> {\n  Timer? _debounce;\n  void onChanged(String q) {\n    _debounce?.cancel();\n    _debounce = Timer(const Duration(milliseconds: 300), () {});\n  }\n  @override\n  void dispose() {\n    super.dispose();\n  }\n}\n",
            "class _FeedState extends State<Feed> {\n  StreamSubscription<int>? _sub;\n  @override\n  void initState() {\n    super.initState();\n    _sub = stream.listen((_) {});\n  }\n}\n",
            "class _S extends State<W> with TickerProviderStateMixin {\n  late final TabController _tabs = TabController(length: 2, vsync: this);\n  @override\n  void dispose() {\n    super.dispose();\n  }\n}\n",
            "class _S extends ConsumerState<W> {\n  late TextEditingController nameController;\n  @override\n  void initState() {\n    super.initState();\n    nameController = TextEditingController(text: widget.name);\n  }\n}\n",
            "class _S extends State<W> {\n  @override\n  void initState() {\n    super.initState();\n    Timer.periodic(const Duration(seconds: 1), (_) => setState(() {}));\n  }\n}\n",
            'class _S extends State<W> {\n  final PageController _p = PageController();\n}\n',
        ],
        "good": [
            "class _LoginState extends State<Login> {\n  final _email = TextEditingController();\n  @override\n  void dispose() {\n    _email.dispose();\n    super.dispose();\n  }\n}\n",
            "class _SearchState extends State<Search> {\n  Timer? _debounce;\n  void onChanged(String q) {\n    _debounce?.cancel();\n    _debounce = Timer(const Duration(milliseconds: 300), () {});\n  }\n  @override\n  void dispose() {\n    _debounce?.cancel();\n    super.dispose();\n  }\n}\n",
            "class _S extends State<W> {\n  final _c = TextEditingController();\n  StreamSubscription<int>? _sub;\n  void go() {\n    _sub = s.listen((_) {});\n  }\n  @override\n  void dispose() {\n    _disposeAll();\n    super.dispose();\n  }\n  void _disposeAll() {\n    _c.dispose();\n    _sub?.cancel();\n  }\n}\n",
            "class _S extends State<W> {\n  Timer? _t;\n  void show() {\n    _t ??= Timer(d, () {});\n  }\n  void _stop() {\n    _t?.cancel();\n  }\n  void _clear() {\n    _stop();\n  }\n  @override\n  void dispose() {\n    _clear();\n    super.dispose();\n  }\n}\n",
            "class _S extends State<W> {\n  void ask() {\n    final c = TextEditingController();\n    showDialog(context: context, builder: (_) => D(c)).then((_) => c.dispose());\n  }\n}\n",
            "class _S extends State<W> {\n  final _c = TextEditingController();\n  @override\n  void dispose() => _c.dispose();\n}\n",
            "class _S extends State<W> {\n  late ScrollController _sc;\n  @override\n  void initState() {\n    super.initState();\n    _sc = widget.controller;\n  }\n}\n",
            'class _S extends State<W> {\n  StreamSubscription<int>? _sub;\n  void go() {\n    _sub = s.listen((_) {});\n  }\n  @override\n  Future<void> dispose() async {\n    await _sub?.cancel();\n    super.dispose();\n  }\n}\n',
            'class _S extends State<W> {\n  final _c = TextEditingController();\n  @override\n  void dispose() {\n    _disposeAll();\n    super.dispose();\n  }\n  void _disposeAll() {\n    _c.dispose();\n  }\n}\n',
        ],
    },
    # ------------------------------------------------------ P6 / P9 / P11 ---
    {
        "id": "dart-await-in-loop",
        "rule": "P6",
        "level": "check",
        "langs": ["dart"],
        "check": await_in_loop,
        "message": "Database or HTTP call inside a loop: one round trip per item (N+1)",
        "fix": "one batch endpoint or WHERE id IN (?, ?); for sqflite: final b = db.batch(); b.insert(...); await b.commit(noResult: true)",
        "ref": REF,
        "bad": [
            "for (final id in userIds) {\n  profiles.add(await api.fetchProfile(id));\n}\n",
            "for (final row in rows) {\n  await db.rawInsert('INSERT INTO items(name) VALUES(?)', [row.name]);\n}\n",
            "for (var i = 0; i < ids.length; i++) {\n  final r = await dio.get('/users/${ids[i]}');\n  out.add(r.data);\n}\n",
            "for (final Product p in products) {\n  await db.insert('products', p.toMap());\n}\n",
            "await Future.forEach(ids, (id) async {\n  await api.deleteItem(id);\n});\n",
            "for (final item in items) {\n  await FirebaseFirestore.instance.collection('x').doc(item.id).set(item.toJson());\n}\n",
            'for (final order in orders)\n  await http.post(url, body: order.toJson());\n',
        ],
        "good": [
            "for (var i = 0; i < ids.length; i += 6) {\n  out.addAll(await Future.wait(ids.skip(i).take(6).map(api.fetchThumb)));\n}\n",
            "for (final batch in batches) {\n  await db.execute('INSERT INTO items VALUES(?)', batch);\n}\n",
            "for (final p in products) {\n  batch.insert('products', p.toMap());\n}\nawait batch.commit(noResult: true);\n",
            "for (final id in ids) {\n  tasks.add(() async => await api.get(id));\n}\n",
            "for (final host in hosts) {\n  final r = await client.get(host);\n  if (r.statusCode == 200) return r;\n}\n",
            'for (final f in files) {\n  await f.delete();\n}\n',
        ],
    },
    {
        "id": "dart-unbounded-future-wait",
        "rule": "P9",
        "level": "check",
        "langs": ["dart"],
        "check": unbounded_future_wait,
        "message": "Future.wait starts one request per item at the same time: a long list exhausts sockets and memory",
        "fix": "work in chunks: for (var i = 0; i < ids.length; i += 6) await Future.wait(ids.skip(i).take(6).map(load));",
        "ref": REF,
        "bad": [
            "final results = await Future.wait(ids.map((id) => api.fetchItem(id)));\n",
            "await Future.wait(\n  urls.map(client.get),\n);\n",
            "final all = await Future.wait(\n  products.map((p) async {\n    return dio.get('/stock/${p.id}');\n  }),\n);\n",
            "await Future.wait([for (final id in ids) api.fetchItem(id)]);\n",
            "final all = await ids.map((id) => api.fetchItem(id)).wait;\n",
            'await ids.map((id) => api.fetch(id)).wait;\n',
        ],
        "good": [
            "final results = await Future.wait([api.fetchProfile(), api.fetchSettings()]);\n",
            "final results = await Future.wait(ids.skip(i).take(6).map(api.fetchItem));\n",
            "final results = await Future.wait(chunk.map(api.fetchItem));\n",
            "await Future.wait(subscriptions.map((s) => s.cancel()));\n",
            "await Future.wait(AppLocale.values.map((l) => l.load()));\n",
            "await Future.wait(['a', 'b'].map(loadAsset));\n",
            'await Future.wait(controllers.map((c) => c.close()));\n',
            'await Future.wait(subs.map((s) => s.cancel()));\n',
        ],
    },
    {
        "id": "dart-blocking-sleep",
        "rule": "P9",
        "level": "fix",
        "langs": ["dart"],
        "view": "nostr",
        "pattern": r"(?<![\w.])(?:io\.)?sleep\s*\(\s*(?:const\s+)?Duration\s*\(",
        "message": "sleep() from dart:io stops the whole isolate: no timers, no I/O and, in Flutter, no frames",
        "fix": "await Future<void>.delayed(const Duration(seconds: 1));",
        "ref": REF,
        "bad": [
            "import 'dart:io';\nvoid retry() {\n  sleep(const Duration(seconds: 1));\n}\n",
            "Future<void> poll() async {\n  sleep(Duration(milliseconds: 200));\n}\n",
        ],
        "good": [
            "Future<void> poll() async {\n  await Future<void>.delayed(const Duration(milliseconds: 200));\n}\n",
            "await clock.sleep(const Duration(seconds: 1));\n",
        ],
    },
    {
        "id": "dart-http-no-timeout",
        "rule": "P11",
        "level": "check",
        "langs": ["dart"],
        "check": http_no_timeout,
        "message": "package:http request with no deadline: the package sets none, so a stalled server hangs the caller",
        "fix": "add .timeout(const Duration(seconds: 10)); to stop the request as well, send an AbortableRequest with abortTrigger:",
        "ref": REF,
        "bad": [
            "import 'package:http/http.dart' as http;\nFuture<void> load(Uri url) async {\n  final res = await http.get(url);\n}\n",
            "import 'package:http/http.dart' as http;\nFuture<void> send(Uri url, String body) async {\n  await http.post(\n    url,\n    body: body,\n  );\n}\n",
            "import 'package:http/http.dart' as http;\nFuture<List<Album>> f() async {\n  final response = await http\n      .get(Uri.parse('https://x'));\n  return p(response.body);\n}\n",
            "import 'package:http/http.dart' as http;\nfinal _client = http.Client();\nFuture<void> f() async {\n  final r = await _client.get(url);\n}\n",
            "import 'package:http/http.dart' as httpClient;\nfinal r = await httpClient.get(u);\n",
        ],
        "good": [
            "import 'package:http/http.dart' as http;\nFuture<void> load(Uri url) async {\n  final res = await http.get(url).timeout(const Duration(seconds: 10));\n}\n",
            "import 'package:http/http.dart' as http;\nFuture<http.Response> f() {\n  return withTimeout(() => http.get(u));\n}\n",
            "import 'package:http/http.dart' as http;\nfinal f = http.get(u);\nfinal r = await f.timeout(const Duration(seconds: 5));\n",
        ],
    },
    {
        "id": "dart-dio-no-timeout",
        "rule": "P11",
        "level": "check",
        "langs": ["dart"],
        "check": dio_no_timeout,
        "message": "dio without both connectTimeout and receiveTimeout: it sets none, so a stalled server hangs the call",
        "fix": "Dio(BaseOptions(connectTimeout: const Duration(seconds: 10), receiveTimeout: const Duration(seconds: 15)))",
        "ref": REF,
        "bad": [
            "final dio = Dio();\nfinal res = await dio.get(url);\n",
            "final dio = Dio(BaseOptions(baseUrl: 'https://api.example.com'));\n",
            "final opts = BaseOptions(connectTimeout: const Duration(seconds: 10));\n",
            "Dio createDio() => Dio()..interceptors.add(AuthInterceptor());\n",
        ],
        "good": [
            "final dio = Dio(BaseOptions(\n  baseUrl: 'https://api.example.com',\n  connectTimeout: const Duration(seconds: 10),\n  receiveTimeout: const Duration(seconds: 15),\n));\n",
            "final dio = Dio()..options.connectTimeout = const Duration(seconds: 10)..options.receiveTimeout = const Duration(seconds: 15);\n",
            "final dio = Dio(sharedOptions);\n",
            "final dio = Dio();\ndio.options = buildOptions();\n",
        ],
    },
]
