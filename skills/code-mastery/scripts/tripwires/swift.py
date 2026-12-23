#!/usr/bin/env python3
"""Swift tripwires for self_check.py (language keys: swift, xml for Info.plist).

Contract: scripts/tripwires/README.md.
Test this pack alone:
  python3 scripts/self_check.py --self-test --pack swift
Exit codes (through the engine): 0 = clean, 1 = FIX findings, 2 = usage / I/O error.
"""
from __future__ import annotations

import re

REF = "references/lang/swift.md"

# --- text helpers ------------------------------------------------------------
_OPENER = re.compile(r'(#{0,3})("""|")')
_NOT_BLANK = re.compile(r"[^\s+()]")
_TERNARY = re.compile(r"^:$|\s\?$")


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
    """(text, exprs, literal): the string built by a Swift expression.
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
        if _NOT_BLANK.search(gap) and not _TERNARY.search(gap.strip()):
            out.append("\x01")
            exprs.append(gap.strip(" \t\n+"))
        if m is None:
            break
        literal = True
        escape = "\\" + m.group(1)
        quote = m.group(2)
        close = quote + m.group(1)
        j = m.end()
        while j < n:
            ch = code[j]
            if ch == '"' and code.startswith(close, j):
                j += len(close)
                break
            if ch == "\n" and len(quote) == 1:
                break
            if ch == "\\" and code.startswith(escape, j):
                j += len(escape)
                if code[j:j + 1] == "(":
                    end = _span_end(code, j, 600)
                    if end > 0:
                        out.append("\x01")
                        exprs.append(code[j + 1:end].strip())
                        j = end + 1
                        continue
                out.append(code[j:j + 1])
                j += 1
                continue
            out.append(ch)
            j += 1
        i = j
    return "".join(out), exprs, literal


_LABEL = re.compile(r"([A-Za-z_]\w{0,60})\s{0,4}:")


def _arguments(code, nostr):
    """[(label or "", code text, nostr text)] of the top-level arguments."""
    out = []
    depth = 0
    start = 0
    cuts = []
    for k, ch in enumerate(nostr):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            cuts.append((start, k))
            start = k + 1
    if nostr[start:].strip():
        cuts.append((start, len(nostr)))
    for a, b in cuts:
        a += len(nostr[a:b]) - len(nostr[a:b].lstrip())
        b = a + len(nostr[a:b].rstrip())
        m = _LABEL.match(nostr, a, b)
        if m:
            out.append((m.group(1), code[m.end():b].strip(), nostr[m.end():b].strip()))
        else:
            out.append(("", code[a:b], nostr[a:b]))
    return out


def _calls(ctx, callee):
    """(line, callee, [(label, code, nostr)])."""
    for (line, name, code), (_l, _n, nostr) in zip(ctx.calls(callee, "code"), ctx.calls(callee, "nostr")):
        yield line, name, _arguments(code, nostr)


def _offsets(ctx):
    starts = [0]
    for ln in ctx.nostr_lines:
        starts.append(starts[-1] + len(ln) + 1)
    return starts


_GOES_ON = re.compile(r"\s{0,200}(?:\.\w|\+|\?\?|\?\s|:\s|as\b|\|)")
_UNFINISHED = tuple("=+(,[{?:|&")


def _expr_end(nostr, pos, limit=4000):
    """End of the expression that starts at pos. A new line ends it, unless the
    line cannot stand alone; a triple-quoted string may span lines."""
    depth = 0
    triple = False
    stop = min(len(nostr), pos + limit)
    k = pos
    while k < stop:
        ch = nostr[k]
        if ch == '"' and nostr.startswith('"""', k):
            triple = not triple
            k += 3
            continue
        if not triple:
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth -= 1
                if depth < 0:
                    return k
            elif ch in ";," and depth == 0:
                return k
            elif ch == "\n" and depth == 0:
                before = nostr[pos:k].rstrip()
                if before and not before.endswith(_UNFINISHED) and _GOES_ON.match(nostr, k + 1) is None:
                    return k
        k += 1
    return stop


_PLAIN_NAME = re.compile(r"(?:self\.)?[A-Za-z_]\w{0,60}[!?]?\Z")


def _bare(expr):
    return expr.strip(" \t\n!?").replace("self.", "", 1).strip()


def _assigned(ctx, name, end, window=6000):
    """(offset, code text, nostr text) of the last "name = expr" before offset end."""
    rx = re.compile(r"(?<![\w.$])(?:self\.)?" + re.escape(name)
                    + r"\s{0,20}(?::\s{0,4}[\w.<>\[\]?!: ]{1,60}?)?\s{0,20}=(?!=)")
    last = None
    for m in rx.finditer(ctx.nostr, max(0, end - window), max(0, end)):
        last = m
    if last is None:
        return None
    stop = _expr_end(ctx.nostr, last.end())
    return last.start(), ctx.code[last.end():stop].strip(), ctx.nostr[last.end():stop].strip()


def _resolve(ctx, line, code, starts):
    """(line, code) of the text that a plain variable name was given above line."""
    if _PLAIN_NAME.match(code) is None:
        return line, code
    found = _assigned(ctx, _bare(code), starts[line])
    if found is None:
        return line, ""
    return ctx.line_of(found[0]), found[1]


# Constants: Keys.owner, #keyPath(..), kOwner, Self.table. No data can come through them.
_CONST_EXPR = re.compile(
    r"(?:#(?:keyPath|function|file|line)\b|(?:Self|[A-Z]\w*)(?:\.\w+){1,4}(?:\.rawValue)?\Z|k[A-Z]\w*\Z)")
_NUMBER_EXPR = re.compile(
    r"^\s{0,40}(?:U?Int(?:8|16|32|64)?|Double|Float|CGFloat|Bool)\s*\(|\.(?:count|rawValue|hashValue)\s{0,40}\Z")
_DEBUG_IF = re.compile(r"^\s*#(if|elseif|else|endif)\b(.*)")


def _debug_lines(ctx):
    """1-based numbers of the lines inside #if DEBUG ... #else / #endif."""
    out = set()
    stack = []
    if "#if" not in ctx.nostr:
        return out
    for i, ln in enumerate(ctx.nostr_lines):
        m = _DEBUG_IF.match(ln) if "#" in ln else None
        if m:
            word, cond = m.group(1), m.group(2)
            debug = "DEBUG" in cond and "!" not in cond
            if word == "if":
                stack.append(debug)
            elif stack and word == "endif":
                stack.pop()
            elif stack:
                stack[-1] = debug
        elif any(stack):
            out.add(i + 1)
    return out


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
# A push token addresses a device; a page token or a parser token is no credential either.
_HARMLESS_BEFORE_TOKEN = frozenset("""
device push apns fcm registration activity cancel cancellation page next continuation observer
notification observation sync change history max min num total design color kvo current last first peek
""".split())


def _words(name):
    return [w.lower() for w in _CAMEL_SPLIT.split(name) if w]


def _is_secret_name(name, pin=False):
    words = _words(name)
    if words and words[0] == "k":
        words = words[1:]
    if not words or words[0] in ("show", "has", "is", "use", "did", "need", "needs", "hide", "forgot", "should"):
        return False
    if words[-1] in ("token", "tokens") and len(words) > 1 and words[-2] in _HARMLESS_BEFORE_TOKEN:
        return False
    if words[-1] in _SECRET_WORDS or (pin and words[-1] == "pin"):
        return True
    return len(words) > 1 and (words[-2], words[-1]) in _SECRET_PAIRS


# --- S1 ----------------------------------------------------------------------
def predicate_format(ctx):
    """S1: NSPredicate(format:) with a value inside the format text."""
    starts = None
    for line, _callee, args in _calls(ctx, r"\bNSPredicate"):
        if not args or args[0][0] != "format":
            continue
        starts = starts or _offsets(ctx)
        at, code = _resolve(ctx, line, args[0][1], starts)
        text, exprs, literal = _template(code)
        if literal and any(not _CONST_EXPR.match(e) and not _NUMBER_EXPR.search(e) for e in exprs):
            yield at, None


_SQL_CALLEE = (
    r"\bsqlite3_(?:exec|prepare|prepare_v2|prepare_v3)"
    r"|\.\s*(?:executeQuery|executeUpdate|executeStatements|fetchAll|fetchOne|fetchCursor|fetchSet|execute"
    r"|run|prepare|scalar|raw|makeStatement|cachedStatement)|\bSQLRequest|\bSQL|\bPostgresQuery"
)
_SQL_DDL = re.compile(r"\s{0,80}(?:CREATE|DROP|ALTER|PRAGMA|VACUUM|ATTACH|REINDEX)\b", re.I)
_SQL_DML = re.compile(
    r"\s{0,80}(?:SELECT\b[\s\S]{0,1000}?\bFROM\b|INSERT\b[\s\S]{0,40}?\bINTO\b|REPLACE\s+INTO\b"
    r"|UPDATE\b[\s\S]{0,200}?\bSET\b|DELETE\s+FROM\b|WITH\s)", re.I)
_SQL_SLOT = re.compile(
    r"(?:[=<>]|\b(?:LIKE|GLOB|MATCH|IN|BETWEEN|VALUES)\b)\s*\(?\s*['\"]?%?(\x01)"
    r"|['\"]%?(\x01)%?['\"]"
    r"|\bVALUES\s*\([^()\x01]{0,300}(\x01)", re.I)
_PLACEHOLDERS = re.compile(r"(?i)\"\s*\(?\?|place_?holders?|question_?marks?|\bq?marks\b|\bqs\b|databaseQuestionMarks")
_SQLKIT_BOUND = re.compile(r"\s{0,20}(?:bind|binds|ident|idents|literal)\s*:")
_SQLKIT_RAW = re.compile(r"\s{0,20}(?:unsafeRaw|raw|unescaped)\s*:\s*(?!\")")
_LET_LITERAL = re.compile(r"\blet\s+(\w+)\s*(?::\s*String\s*)?=\s*\"[^\"\\\n]*\"\s*$", re.M)
_ANY_LET = re.compile(r"\blet\s+(\w+)\s*(?::\s*String\s*)?=\s*([^\n]{1,200})")


def _fixed_names(ctx):
    """Names that hold a literal or a generated "?,?,?" list."""
    names = set(_LET_LITERAL.findall(ctx.code))
    names.update(name for name, value in _ANY_LET.findall(ctx.code) if _PLACEHOLDERS.search(value))
    return names


def sql_interpolation(ctx):
    """S1: a value spliced into SQL text. GRDB literal: and SQLKit bind: are safe."""
    starts = None
    fixed = None
    seen = set()
    for line, callee, args in _calls(ctx, _SQL_CALLEE):
        labels = dict((a[0], a[1]) for a in args if a[0])
        name = callee.strip(". \t\n")
        any_text = True
        if name.startswith("sqlite3_"):
            if len(args) < 2:
                continue
            sql = args[1][1]
        elif "sql" in labels:
            sql = labels["sql"]
        elif "unsafeSQL" in labels:
            sql = labels["unsafeSQL"]
        elif args and not args[0][0] and name not in ("SQL", "SQLRequest", "PostgresQuery"):
            sql = args[0][1]
            any_text = name.startswith("execute") and name != "execute"
        else:
            continue
        if starts is None:
            starts = _offsets(ctx)
            fixed = _fixed_names(ctx)
        at, sql = _resolve(ctx, line, sql, starts)
        text, exprs, literal = _template(sql)
        if not literal or not exprs or at in seen or _SQL_DDL.match(text):
            continue
        if not any_text and not _SQL_DML.match(text):
            continue
        if name == "raw":
            bad = any(_SQLKIT_RAW.match(e) for e in exprs)
        else:
            bad = False
            for m in _SQL_SLOT.finditer(text):
                expr = exprs[text.count("\x01", 0, m.end(m.lastindex)) - 1]
                if not (_CONST_EXPR.match(expr) or _NUMBER_EXPR.search(expr) or _PLACEHOLDERS.search(expr)
                        or _SQLKIT_BOUND.match(expr) or _bare(expr) in fixed):
                    bad = True
                    break
        if bad:
            seen.add(at)
            yield at, None


_SHELL_PATH = re.compile(r"\"/(?:usr/)?bin/(?:ba|z|da|k)?sh\"|\"(?:ba|z)?sh\"\s*,")
_PROGRAM = re.compile(r"\"/(?:[\w.-]{1,40}/){1,6}[\w.-]{1,40}\"")
_SHELL_FLAG = re.compile(r"\[\s*(?:\"(?:/usr/bin/env|(?:/bin/)?(?:ba|z|da)?sh)\"\s*,\s*)?\"-(?:l|i|e){0,3}c\"\s*(,|\])")


def process_shell(ctx):
    """S1: sh -c with a command text that holds a variable."""
    code = ctx.code
    if _SHELL_PATH.search(code) is None:
        return
    lines = ctx.code_lines
    for m in _SHELL_FLAG.finditer(code):
        line = ctx.line_of(m.start())
        # The program is named just before the arguments, or a few lines after them.
        near = lines[max(0, line - 9):line + 1][::-1] + lines[line + 1:line + 8]
        named = [ln for ln in near if _PROGRAM.search(ln)]
        if not named or _SHELL_PATH.search(named[0]) is None and "/env\"" not in named[0]:
            continue
        if m.group(1) == ",":
            end = m.end() + 1
            stop = _expr_end(ctx.nostr, end)
        else:
            end = m.end()
            if not re.match(r"\s*\+", code[end:end + 20]):
                continue
            stop = _expr_end(ctx.nostr, end)
        _text, exprs, literal = _template(code[end:stop].rstrip(" \t\n])"))
        if exprs:
            yield line, None


# --- S3: web views -----------------------------------------------------------
_JS_SAFE = re.compile(r"(?i)json|encoded|escaped|sanitized|base64|\bInt\(|\bDouble\(|\.rawValue\b|\.count\b")
_JS_TEXTY = re.compile(
    r"(?i)\.text\b|(?:name|title|message|query|input|text|comment|user(?:Id)?|token|body|content)\s*[!?]?\Z")


def _spliced_js(code):
    text, exprs, literal = _template(code)
    if not literal:
        return False
    k = 0
    for at, ch in enumerate(text):
        if ch != "\x01":
            continue
        expr = exprs[k]
        k += 1
        if _JS_SAFE.search(expr) or _CONST_EXPR.match(expr):
            continue
        # Inside a JavaScript string an unescaped value breaks out of the quotes.
        before = text[max(0, at - 400):at].rsplit("\n", 1)[-1]
        if any(before.count(q) % 2 for q in "'\"`") or _JS_TEXTY.search(expr.strip()):
            return True
    return False


def webview_js(ctx):
    """S3: values spliced into JavaScript source."""
    starts = None
    for line, callee, args in _calls(ctx, r"\.\s*(?:evaluateJavaScript|callAsyncJavaScript)|\bWKUserScript"):
        if callee == "WKUserScript":
            args = [a for a in args if a[0] == "source"]
        if not args:
            continue
        starts = starts or _offsets(ctx)
        at, code = _resolve(ctx, line, args[0][1], starts)
        if _spliced_js(code):
            yield at, None


_HTML_TAG = re.compile(r"<\s*[a-zA-Z!]")
_HTML_SAFE = re.compile(r"(?i)escap|sanitiz|encod|colou?r|size|width|height|font|css|style|scale|margin|base64")


def webview_html(ctx):
    """S3: values spliced into HTML that a WKWebView renders."""
    starts = None
    for line, _callee, args in _calls(ctx, r"\.\s*loadHTMLString"):
        if not args:
            continue
        starts = starts or _offsets(ctx)
        at, code = _resolve(ctx, line, args[0][1], starts)
        text, exprs, literal = _template(code)
        if literal and _HTML_TAG.search(text) and any(
                not _HTML_SAFE.search(e) and not _CONST_EXPR.match(e) for e in exprs):
            yield at, None


# --- S16: traps and swallowed errors -----------------------------------------
_TRY_DECODE = re.compile(
    r"\btry!\s*(?:[\w.]{0,60}?(?:[dD]ecoder|JSONSerialization|PropertyListSerialization)\w*\s{0,4}(?:\(\s*\))?\s{0,80}\.\s*"
    r"(?:decode|jsonObject|propertyList)\s*[(<])")
_SAMPLE = re.compile(r"\bBundle\b|#Preview|PreviewProvider|(?i:\bsample|\bmock|\bstub|\bfixture|preview)")


def try_bang_decode(ctx):
    """S16: try! on decoding."""
    lines = ctx.nostr_lines
    for m in _TRY_DECODE.finditer(ctx.nostr):
        line = ctx.line_of(m.start())
        if not any(_SAMPLE.search(ln) for ln in lines[max(0, line - 5):line + 2]):
            yield line, None


_TRY_IO = re.compile(
    r"\btry!\s*(?:await\s+)?(?:FileManager\.default\s{0,40}\.\s*\w+|FileHandle\s*\(|(?:String|Data|NSString)\s*\(\s*contentsOf\w{0,4}\s*:"
    r"|(NSRegularExpression|Regex)\s*(?:<[^()]{1,40}>)?\s*\(|(?:DatabaseQueue|DatabasePool|Connection|ModelContainer|NSPersistentContainer)\s*\("
    r"|[\w.]{1,60}\s{0,40}\.\s*(?:write|execute|prepare|run|fetch|fetchAll|fetchOne|read|save|removeItem|createDirectory)\s*[({])")
_LITERAL_PATTERN = re.compile(r"(?:pattern\s*:\s*)?#{0,3}\"")
_LITERAL_ONLY = re.compile(r"(?:pattern\s*:\s*)?#{0,3}\"[^\"]*\"#{0,3}\s*(?:,|\Z)")


def try_bang_io(ctx):
    """S16: try! on files, patterns from data and databases."""
    nostr = ctx.nostr
    lines = ctx.nostr_lines
    for m in _TRY_IO.finditer(nostr):
        line = ctx.line_of(m.start())
        op = m.end() - 1
        if m.group(1):
            end = _span_end(nostr, op, 2000)
            args = nostr[op + 1:end].strip() if end > 0 else ""
            if _LITERAL_ONLY.match(args):
                continue                 # a constant pattern fails in the first test run
            name = args.replace("pattern:", "").strip()
            if _PLAIN_NAME.match(name):
                found = _assigned(ctx, _bare(name), m.start())
                if found is not None and _LITERAL_PATTERN.match(found[2]) and not _template(found[1])[1]:
                    continue
        elif any(_SAMPLE.search(ln) for ln in lines[max(0, line - 5):line + 1]):
            continue
        yield line, None


_URL_CALL = re.compile(r"\bURL(?:\s*\.\s*init)?\s*\(")
_AFTER_BANG = re.compile(r"\s{0,4}!(?!=)")


def force_unwrap_url(ctx):
    """S16: URL(string: data)! traps on a malformed string."""
    nostr = ctx.nostr
    code = ctx.code
    fixed = {}
    for m in _URL_CALL.finditer(nostr):
        end = _span_end(nostr, m.end() - 1, 800)
        if end < 0 or _AFTER_BANG.match(nostr, end + 1) is None:
            continue
        args = _arguments(code[m.end():end], nostr[m.end():end])
        if not args or args[0][0] != "string":
            continue
        _text, exprs, _literal = _template(args[0][1])
        risky = [e for e in exprs if not _CONST_EXPR.match(e) and not _NUMBER_EXPR.search(e)]
        if len(risky) == 1 and _PLAIN_NAME.match(risky[0]):
            name = _bare(risky[0])
            if name not in fixed:
                found = _assigned(ctx, name, len(code), len(code))
                _t, inner, literal = _template(found[1] if found else "")
                fixed[name] = literal and not inner
            if fixed[name]:
                continue                 # a constant of this file
        if risky:
            yield ctx.line_of(m.start()), None


_EMPTY_CATCH = re.compile(r"\}\s{0,80}catch\s{0,80}\{(\s*)\}")
_BEST_EFFORT = re.compile(r"\b(?:removeItem|sleep|setActive|setCategory|cancel|close|invalidate|createDirectory|stop)\s*\(")
_COMMENT_REASON = re.compile(r"//\s*(?![^\n]{0,200}\b(?:TODO|FIXME)\b)[^\n]{0,200}?\w+\W+\w+\W+\w+", re.I)


def empty_catch(ctx):
    """S16: catch {} hides the error."""
    nostr = ctx.nostr
    for m in _EMPTY_CATCH.finditer(nostr):
        if _COMMENT_REASON.search(ctx.text, m.start(1), m.end(1)):
            continue
        depth = 0
        body = ""
        for k in range(m.start(), max(0, m.start() - 1500), -1):
            ch = nostr[k]
            if ch == "}":
                depth += 1
            elif ch == "{":
                depth -= 1
                if depth == 0:
                    body = nostr[k + 1:m.start()]
                    break
        if len(re.findall(r"\btry\b", body)) <= 1 and _BEST_EFFORT.search(body):
            continue
        yield ctx.line_of(m.start() + m.group().index("catch")), None


# --- S10 ---------------------------------------------------------------------
_TRUST_ALL = re.compile(
    r"\bURLCredential\s*\(\s*trust\s*:"
    r"|\bDisabledTrustEvaluator\s*\("
    r"|\bsec_protocol_options_set_verify_block\s*\([^{}]{0,120}\{[^{}]{0,120}?\bin\s+(?:\w+)\s*\(\s*true\s*\)\s*\}")
_TRUST_CHECK = (
    r"\bSecTrustEvaluate\w*|\bSecTrustCopy\w+|\bSecCertificateCopy\w+|\bSecTrustGetCertificateAtIndex\b"
    r"|\bSecTrustSetAnchorCertificates\b|(?i:pinned|pinning|\w*validator|\w*evaluator\s*\.\s*evaluate|fingerprint)")


def trust_all(ctx):
    """S10: a server trust that nobody evaluated is accepted."""
    checked = None
    debug = None
    for m in _TRUST_ALL.finditer(ctx.nostr):
        if m.group().startswith("URLCredential"):
            if checked is None:
                checked = ctx.has(_TRUST_CHECK, "nostr") or not ctx.has(r"\.useCredential\b", "nostr")
            if checked:
                continue
        debug = debug if debug is not None else _debug_lines(ctx)
        line = ctx.line_of(m.start())
        if line not in debug:
            yield line, None


_ATS_HTTP = re.compile(
    r"<key>\s*NS(?:Temporary|ThirdParty)?ExceptionAllowsInsecureHTTPLoads\s*</key>\s*<true\s*(?:/>|>\s*</true>)")
_KEY = re.compile(r"<key>\s*([^<\s]{1,200})\s*</key>\s*<dict>")
_LOCAL_HOST = re.compile(r"localhost|127\.|0\.0\.0\.0|::1|.*\.(?:local|test|localhost)\Z")


def ats_exception(ctx):
    """S10: a cleartext exception for a host that is not this machine."""
    code = ctx.code
    for m in _ATS_HTTP.finditer(code):
        hosts = _KEY.findall(code[max(0, m.start() - 1200):m.start()])
        if hosts and _LOCAL_HOST.match(hosts[-1]):
            continue
        yield ctx.line_of(m.start()), None


_FAST_HASH = r"\b(?:Insecure\s*\.\s*(?:MD5|SHA1)|SHA256|SHA384|SHA512)\s*\.\s*hash|\bCC_(?:MD5|SHA1|SHA256|SHA384|SHA512)"
_REAL_KDF = re.compile(r"(?i)bcrypt|argon2|scrypt|pbkdf2|pwned|hibp")
_IDENT = re.compile(r"[A-Za-z_]\w*")
_PASSWORD_TAIL = frozenset(["data", "bytes", "str", "string", "raw", "plain", "text", "buffer", "ptr", "utf8"])


def _names_password(code):
    names = []
    for expr in _template(code)[1]:
        names.extend(_IDENT.findall(re.sub(r"\"[^\"\n]*\"", " ", expr)))
    for name in names:
        words = _words(name)
        while len(words) > 1 and words[-1] in _PASSWORD_TAIL:
            words = words[:-1]
        if words and words[-1] in ("password", "passwd", "pwd", "passphrase"):
            return True
    return False


def password_fast_hash(ctx):
    """S9: one round of MD5 / SHA over a password."""
    starts = None
    lines = ctx.code_lines
    for line, _callee, args in _calls(ctx, _FAST_HASH):
        if not args or any(_REAL_KDF.search(ln) for ln in lines[max(0, line - 4):line + 3]):
            continue
        code = args[0][1]
        if _names_password(code):
            yield line, None
        elif _PLAIN_NAME.match(code):
            starts = starts or _offsets(ctx)
            found = _assigned(ctx, _bare(code), starts[line - 1], 1500)
            if found is not None and _names_password(found[1]):
                yield line, None


_WEAK_HASH = re.compile(r"\bInsecure\s*\.\s*(?:MD5|SHA1)\b|\bCC_(?:MD5|SHA1)(?:_Init)?\s*\(")
_NOT_SECURITY = re.compile(
    r"(?i)cache|etag|file_?name|thumb|dedup|avatar|gravatar|totp|hotp|\botp|pwned|hibp|websocket|content-?md5|namespace|uuid")


def weak_hash(ctx):
    """S10: MD5 / SHA-1, except for cache names, ETag and one-time passwords."""
    lines = ctx.code_lines
    seen = set()
    for m in _WEAK_HASH.finditer(ctx.nostr):
        line = ctx.line_of(m.start())
        if line in seen:
            continue
        seen.add(line)
        near = lines[max(0, line - 6):line + 2]
        if any(_NOT_SECURITY.search(ln) for ln in near):
            continue
        if any(re.search(r"(?<![A-Za-z])(?i:password|passwd|pwd|passphrase)", ln) for ln in lines[line - 1:line + 1]):
            continue                     # swift-password-fast-hash reports it
        yield line, None


_STATIC_IV = re.compile(
    r"\bkCCOptionECBMode\b|\bblockMode\s*:\s*ECB\s*\(|\bCBC\s*\(\s*iv\s*:\s*(?:Array\s*\(\s*)?(?:\"[^\"\\\n]{1,64}\"|\[\s*(?:0x)?[0-9a-fA-F]{1,2}\s*,)"
    r"|\b(?:AES\.GCM|ChaChaPoly)\.Nonce\s*\(\s*data\s*:\s*(?:Data\s*\(\s*(?:repeating\s*:|count\s*:|\[[\s0-9a-fA-Fx,]{1,120}\])|\"[^\"\\\n]{1,64}\")"
    r"|\bnonce\s*:\s*(?:try!?\s+)?\.init\s*\(\s*data\s*:\s*(?:Data\s*\(\s*(?:repeating\s*:|count\s*:)|\"[^\"\\\n]{1,64}\")")
_ZERO_IV = re.compile(
    r"\b(let|var)\s+(iv|IV|nonce|initVector|initializationVector)\s*(?::\s*[\w<>\[\]]{1,20}\s*)?="
    r"\s*(?:Data\s*\(\s*(?:count\s*:|repeating\s*:)|\[UInt8\]\s*\(\s*repeating\s*:|\"[^\"\\\n]{8,32}\")")


def ecb_or_static_iv(ctx):
    """S10: ECB, or an IV / nonce that is the same every time."""
    code = ctx.code
    nostr = ctx.nostr
    seen = set()
    for m in _STATIC_IV.finditer(code):
        line = ctx.line_of(m.start())
        if line not in seen and nostr[m.start():m.start() + 2] == code[m.start():m.start() + 2]:
            seen.add(line)
            yield line, None
    for m in _ZERO_IV.finditer(code):
        line = ctx.line_of(m.start())
        if line in seen:
            continue
        # var iv = [UInt8](repeating: 0, ...) is normally the buffer that gets the random bytes.
        after = nostr[m.end():m.end() + 1200]
        if re.search(r"&\s*%s\b|\b%s\s*\.\s*withUnsafeMutableBytes" % (m.group(2), m.group(2)), after):
            continue
        yield line, None


_EQ = re.compile(r"(?<![=!<>&|+*/-])\s([!=]=)\s(?!=)")
_EQ_LEFT = re.compile(r"(?:^|[\s(!&|,{\[])((?:[A-Za-z_]\w*[!?]?\.){0,4}[A-Za-z_]\w*[!?]?|\w{1,40}(?:\.\w{1,40}){0,3}\([^()]{0,80}\))\Z")
_EQ_RIGHT = re.compile(r"((?:[A-Za-z_]\w*[!?]?\.){0,4}[A-Za-z_]\w*[!?]?|\"[^\"]{2,200}\")(\s*\()?")
_EQ_CREDENTIAL = frozenset(["signature", "hmac", "mac", "digest", "secret"])
_OLD_NEW = re.compile(r"^(?:old|new|previous|prev|last|cached|current|local|lhs|rhs|other|empty)(?![a-z])|^[ab]\Z")
_OPERATOR_FUNC = re.compile(r"\bfunc\s*==|\bcase\b|\bassert|#expect|\bXCTAssert")


def _is_mac_name(name, mac_file):
    words = _words(name)
    if not words or _OLD_NEW.match(name.split(".")[-1]):
        return False
    if words[-1] == "digest":
        return mac_file
    if words[-1] in _EQ_CREDENTIAL:
        return words[-2:-1] != ["is"]
    return _is_secret_name(name.split(".")[-1]) and words[-1] in ("token", "key", "apikey", "secret")


def secret_equality(ctx):
    """S10: == on a MAC, signature, API key or token."""
    if ctx.has(r"\b(?:class|struct|enum|actor)\s+\w*(?:Lexer|Tokenizer|Parser|Token)\b", "nostr"):
        return
    mac_file = None
    for i, ln in enumerate(ctx.nostr_lines):
        if "==" not in ln and "!=" not in ln or _OPERATOR_FUNC.search(ln):
            continue
        for m in _EQ.finditer(ln):
            left = _EQ_LEFT.search(ln, max(0, m.start() - 200), m.start())
            right = _EQ_RIGHT.match(ln, m.end())
            if right is None or (left is None and "authenticationCode" not in ln[:m.start()]):
                continue
            l_name = re.sub(r"\(.*", "", left.group(1)).strip("!?") if left else "computedMAC"
            r_name = right.group(1).strip("!?")
            if r_name in ("nil", "true", "false") or l_name in ("nil", "true", "false") or r_name.startswith('"'):
                continue
            if _CONST_EXPR.match(r_name) and not right.group(2) or _OLD_NEW.match(r_name.split(".")[-1]):
                continue
            if _OLD_NEW.match(l_name.split(".")[-1]) or l_name.startswith("lhs"):
                continue
            if mac_file is None:
                mac_file = ctx.has(r"\bHMAC\b|\bCCHmac\b", "nostr")
            if _is_mac_name(l_name, mac_file) or _is_mac_name(r_name, mac_file):
                yield i + 1, None
                break


# --- S11 ---------------------------------------------------------------------
_KEY_TAIL = frozenset(["key", "name", "pref", "field"])
_DEFAULTS = re.compile(r"\bUserDefaults\b|[dD]efaults\Z|\bdefaults\Z")
_DEFAULTS_VAR = re.compile(r"\b(?:let|var)\s+(\w+)\s*(?::\s*UserDefaults\??\s*)?(?:=\s*UserDefaults\b|:\s*UserDefaults\b)|\b(\w+)\s*:\s*UserDefaults\b")
_SET_CALL = re.compile(r"\.\s*(?:set|setValue)\s*\(")
_APP_STORAGE = re.compile(r"@(?:AppStorage|SceneStorage)\s*\(\s*([^),\n]{1,80})[^)\n]{0,80}\)([^\n]{0,120})")
_EMPTY_VALUE = re.compile(r"(?:nil|true|false|\"\"|\d+)\Z")
_NOT_TEXT = re.compile(r":\s*(?:Bool|Int|Double|Date)\b|=\s*(?:true|false|\d+)\b")


def _storage_key(code):
    text, _exprs, literal = _template(code)
    if literal:
        return text.replace("\x01", " ").strip()
    words = _words(code.strip().replace(".rawValue", "").split(".")[-1])
    while len(words) > 1 and words[-1] in _KEY_TAIL and not _is_secret_name("_".join(words)):
        words = words[:-1]
    return "_".join(words)


def userdefaults_secret(ctx):
    """S11: a credential in UserDefaults or @AppStorage."""
    nostr = ctx.nostr
    code = ctx.code
    if "UserDefaults" not in nostr and "AppStorage" not in nostr and "efaults" not in nostr:
        return
    owners = set(a or b for a, b in _DEFAULTS_VAR.findall(nostr))
    for m in _SET_CALL.finditer(nostr):
        end = _span_end(nostr, m.end() - 1, 3000)
        if end < 0:
            continue
        before = nostr[max(0, m.start() - 160):m.start()].rstrip()
        tail = re.split(r"[;{}=\n]", before)[-1] if before[-1:] not in (")", "?") else before[-120:]
        name = re.search(r"(\w+)\s*[!?]?\Z", before)
        if not _DEFAULTS.search(tail if "UserDefaults" in tail else (name.group(1) if name else "")) and (
                name is None or name.group(1) not in owners):
            continue
        args = _arguments(code[m.end():end], nostr[m.end():end])
        keys = [a[1] for a in args if a[0] in ("forKey", "forKeyPath")]
        if not keys or _EMPTY_VALUE.match(args[0][1]):
            continue
        key = _storage_key(keys[0])
        if len(key) <= 64 and _is_secret_name(key, pin=True):
            yield ctx.line_of(m.start()), None
    for m in _APP_STORAGE.finditer(code):
        if nostr[m.start()] == "@" and _is_secret_name(_storage_key(m.group(1)), pin=True) and not _NOT_TEXT.search(m.group(2)):
            yield ctx.line_of(m.start()), None


_LOG_CALLEE = (
    r"(?<![\w.])(?:print|debugPrint|NSLog|os_log)"
    r"|(?<![\w])\w*(?:[lL]og(?:ger)?|LOG|Logger(?:\s*\.\s*\w+)?)\s*\.\s*(?:debug|info|notice|warning|error|critical|fault|log|trace)"
)
_COMPARED = re.compile(r"[!=]=|(?<!\?)\?\s|\b(?:is|as\?)\s|(?i:mask|redact|hash|obfuscat|encrypt|prefix|suffix|\bcount\b|isEmpty)")
_CALL_IN_EXPR = re.compile(r"\w\s*\(")
_PATH_IN_EXPR = re.compile(r"(?<![\w.$])[A-Za-z_]\w*(?:\s*[!?]?\.\s*[A-Za-z_]\w*)*")
_PRIVACY = re.compile(r"\bprivacy\s*:\s*\.\s*(\w+)")
_PUBLIC_FORMAT = re.compile(r"%\{public\}[@sdl]")


def _logs_secret(expr):
    if _COMPARED.search(expr):
        return False
    expr = re.sub(r"\"[^\"\n]*\"", " ", expr)
    expr = re.sub(r",\s*(?:privacy|align|format)\s*:.*", "", expr, flags=re.S)
    if _CALL_IN_EXPR.search(re.sub(r"String\s*\(\s*(?:describing\s*:)?", "(", expr)):
        return False
    for path in _PATH_IN_EXPR.findall(expr):
        parts = [p.strip(" \t\n!?") for p in path.split(".")]
        if parts[-1] in ("text", "value", "stringValue", "wrappedValue") and len(parts) > 1:
            parts = parts[:-1]
        name = re.sub(r"(?:TextField|Field|Input|Box)\Z", "", parts[-1])
        if _is_secret_name(name):
            return True
    return False


def _log_calls(ctx):
    """(line, callee, secret logged, explicitly public) for each log call."""
    if ctx.has(r"\b(?:class|struct|enum|actor)\s+\w*(?:Lexer|Tokenizer|Parser)\b|\bTokenKind\b", "nostr"):
        return
    debug = None
    for line, callee, args in _calls(ctx, _LOG_CALLEE):
        secret = public = False
        shown = args and any(_PUBLIC_FORMAT.search(a[1]) for a in args)
        for _label, code, _nostr in args:
            for expr in _template(code)[1]:
                if not _logs_secret(expr):
                    continue
                level = _PRIVACY.search(expr)
                if level is not None and level.group(1) != "public":
                    continue
                secret = True
                public = public or shown or level is not None
        if secret:
            debug = debug if debug is not None else _debug_lines(ctx)
            if line not in debug:
                yield line, callee, public


def logger_public_secret(ctx):
    """S11: a credential marked public in the unified log."""
    for line, _callee, public in _log_calls(ctx):
        if public:
            yield line, None


def log_secret(ctx):
    """S11: a credential in print, NSLog or a logger that does not redact.
    The os Logger redacts strings unless privacy: .public is given."""
    redacts = ctx.has(r"\bimport\s+(?:os|OSLog)\b", "nostr") or not ctx.has(r"\bimport\s+Logging\b", "nostr")
    for line, callee, public in _log_calls(ctx):
        if public or (redacts and callee not in ("print", "debugPrint", "NSLog")):
            continue
        yield line, None


# --- P9 ----------------------------------------------------------------------
_ASYNC_BODY = re.compile(
    r"\)\s{0,80}async\b(?:\s+(?:re)?throws\b(?:\([^()\n]{0,60}\))?)?(?:\s*->\s*[^{}\n]{1,160}?)?\s{0,80}\{"
    r"|(?<![\w.])Task(?:\s*\.\s*detached)?\s*(?:<[^<>\n]{0,40}>)?\s*(?:\([^(){}]{0,120}\)\s*)?\{"
    r"|\.\s*addTask(?:UnlessCancelled)?\s*(?:\([^(){}]{0,120}\)\s*)?\{")
_NOT_COOPERATIVE = re.compile(
    r"\.\s*async(?:After)?\s*(?:\([^{}\n]{0,120}\)?\s*)?\{|\bThread\s*(?:\.\s*detachNewThread\s*)?\{|\bThread\s*\([^{}\n]{0,80}\{"
    r"|\bfunc\s+\w+[^{}]{0,300}?\{|\.\s*(?:addOperation|perform|schedule)\s*(?:\([^{}\n]{0,120}\)?\s*)?\{")
_BLOCKING = re.compile(
    r"\bThread\s*\.\s*sleep\s*\(|(?<![\w.])(?:Darwin\.)?(?:sleep|usleep)\s*\(|(?<![\w.])([A-Za-z_]\w*)\s*[?!]?\.\s*wait\s*\(")
_SEM_VAR = re.compile(r"\b([A-Za-z_]\w*)\s*(?::\s*Dispatch(?:Semaphore|Group)\b|=\s*Dispatch(?:Semaphore|Group)\s*\()")


def blocking_in_async(ctx):
    """P9: a blocked thread inside async code."""
    nostr = ctx.nostr
    if _BLOCKING.search(nostr) is None:
        return
    waits = set(_SEM_VAR.findall(nostr))
    spans = []
    for m in _ASYNC_BODY.finditer(nostr):
        end = _span_end(nostr, m.end() - 1, 30000)
        if end > 0:
            spans.append((m.end(), end))
    if not spans:
        return
    escapes = []
    for m in _NOT_COOPERATIVE.finditer(nostr):
        if m.group().startswith("func") and re.search(r"\basync\b", m.group()):
            continue
        end = _span_end(nostr, m.end() - 1, 30000)
        if end > 0:
            escapes.append((m.end(), end))
    seen = set()
    for m in _BLOCKING.finditer(nostr):
        at = m.start()
        inside = [s for s in spans if s[0] <= at < s[1]]
        if not inside:
            continue
        inner = max(inside)
        if any(e[0] > inner[0] and e[0] <= at < e[1] for e in escapes):
            continue
        if m.group(1) is not None and (
                m.group(1) not in waits or re.search(r"\bawait\s+(?:self\.)?\Z", nostr[max(0, at - 20):at])):
            continue
        line = ctx.line_of(at)
        if line not in seen:
            seen.add(line)
            yield line, None


_MAIN_SYNC = re.compile(r"\bDispatchQueue\s*\.\s*main\s*\.\s*sync\b(?!\w)")


def main_queue_sync(ctx):
    """P9: DispatchQueue.main.sync with no Thread.isMainThread test above it."""
    lines = ctx.nostr_lines
    for m in _MAIN_SYNC.finditer(ctx.nostr):
        line = ctx.line_of(m.start())
        if not any("isMainThread" in ln for ln in lines[max(0, line - 10):line]):
            yield line, None


_REMOTE_NAME = re.compile(
    r"(?i)(?<![A-Za-z])(?:remote|api|server|web|http|endpoint|feed|avatar|photo|poster)_?URL\Z")
_REMOTE_LITERAL = re.compile(r"URL(?:\s*\.\s*init)?\s*\(\s*string\s*:")
_LOCAL_ORIGIN = re.compile(r"\binfo\s*\[|\bfile\b|fileURL|(?i:cache|temp|local|bundle|picker|documents)")


def sync_network_contents_of(ctx):
    """P9: Data(contentsOf:) / String(contentsOf:) on a remote URL."""
    starts = None
    for line, callee, args in _calls(ctx, r"(?<![\w.])(?:Data|String|NSData|NSString)"):
        if not args or args[0][0] != "contentsOf":
            continue
        url = args[0][1].strip()
        if not _REMOTE_LITERAL.match(url):
            if _PLAIN_NAME.match(url) is None and not _REMOTE_NAME.search(url.strip("!?")):
                continue
            starts = starts or _offsets(ctx)
            found = _assigned(ctx, _bare(url), starts[line], 3000) if _PLAIN_NAME.match(url) else None
            if found is not None:
                if not _REMOTE_LITERAL.match(found[1]) or "file:" in found[1]:
                    continue
            elif not _REMOTE_NAME.search(url.strip("!?")) or any(
                    _LOCAL_ORIGIN.search(ln) for ln in ctx.nostr_lines[max(0, line - 4):line]):
                continue
        elif "file:" in url:
            continue
        yield line, "%s(contentsOf:) on a remote URL blocks the thread until the server answers" % callee


# --- P15: SwiftUI ------------------------------------------------------------
_SWIFTUI = r"\bimport\s+SwiftUI\b|\bvar\s+body\s*:\s*some\s+View\b"
_POSITION = re.compile(r"(?:0\s*\.\.<\s*[\w.$]+\.count\b|[\w.$]+\.indices\b)")
_ENUMERATED = re.compile(r"\.\s*enumerated\s*\(\s*\)")


def foreach_indices(ctx):
    """P15: row identity is the position."""
    if not ctx.has(_SWIFTUI):
        return
    for line, _callee, args in _calls(ctx, r"(?<![\w.])(?:ForEach|List)"):
        if not args:
            continue
        ident = [a[1].strip() for a in args if a[0] == "id"]
        if _POSITION.match(args[0][2]) and (not ident or ident[0] == "\\.self"):
            yield line, None
        elif _ENUMERATED.search(args[0][2]) and ident and ident[0] in ("\\.offset", "\\.0"):
            yield line, None


_STACK = re.compile(r"(?<!\w)(ScrollView|LazyVStack|LazyHStack|LazyVGrid|LazyHGrid|VStack|HStack|ZStack|List|Grid|ForEach)\s*(?=[({])")
_FIXED_ROWS = re.compile(r"(?:\d+\s*\.\.[.<]\s*\d{1,2}\b|[\w.]+\.allCases\b|\[\s*[\"\d.]|[A-Z]\w*\.\w+\s{0,20}(?:,|\Z)|\.constant\b)")


def eager_stack_in_scrollview(ctx):
    """P15: VStack / HStack with a data-driven ForEach directly in a ScrollView."""
    if not ctx.has(_SWIFTUI) or not ctx.has(r"\bScrollView\b", "nostr"):
        return
    nostr = ctx.nostr
    spans = []
    for m in _STACK.finditer(nostr):
        pos = m.end()
        args = ""
        if nostr[pos] == "(":
            end = _span_end(nostr, pos, 2000)
            if end < 0:
                continue
            args = nostr[pos + 1:end]
            pos = end + 1
            while pos < len(nostr) and nostr[pos] in " \t\n":
                pos += 1
        if nostr[pos:pos + 1] != "{":
            continue
        close = _span_end(nostr, pos, 30000)
        if close < 0:
            continue
        spans = [s for s in spans if s[2] > m.start()]
        kinds = [s[0] for s in spans]
        if m.group(1) == "ForEach" and "ScrollView" in kinds and not _FIXED_ROWS.match(args.strip()):
            inner = kinds[len(kinds) - 1 - kinds[::-1].index("ScrollView") + 1:]
            stacks = [k for k in inner if k in ("VStack", "HStack")]
            if stacks and not any(k.startswith("Lazy") or k in ("ForEach", "List", "Grid", "ZStack") for k in inner):
                owner = [s for s in spans if s[0] in ("VStack", "HStack")][-1]
                yield ctx.line_of(owner[1]), None
        spans.append((m.group(1), m.start(), close))


_ANYVIEW = re.compile(r"\bAnyView\s*\(")
_BRANCHES = re.compile(r"\breturn\s+AnyView\b|\?\s*AnyView\b|:\s*AnyView\s*\(|\bcase\b[^\n]*:\s*AnyView|\bdefault\s*:\s*AnyView|^\s*AnyView\s*\(", re.M)


def anyview_branches(ctx):
    """P15: AnyView used to return different views from the branches of one function."""
    if not ctx.has(_SWIFTUI):
        return
    lines = ctx.nostr_lines
    hits = [i for i, ln in enumerate(lines) if _ANYVIEW.search(ln)]
    done = -100
    for i in hits:
        if i < done or not _BRANCHES.search(lines[i]):
            continue
        near = [k for k in hits if i <= k <= i + 12]
        count = sum(len(_ANYVIEW.findall(lines[k])) for k in near)
        if count >= 2 or re.search(r"\breturn\s+AnyView\b", lines[i]) and any(
                re.search(r"\b(?:switch|if)\b", ln) for ln in lines[max(0, i - 4):i + 1]):
            done = near[-1] + 1
            yield i + 1, None


_FORMATTER = re.compile(r"\b(?:DateFormatter|NumberFormatter|ISO8601DateFormatter|RelativeDateTimeFormatter|MeasurementFormatter)\s*\(\s*\)")
_ROW_SCOPE = re.compile(
    r"\bvar\s+body\s*:\s*some\s+View\s*\{|\bcellForRowAt\b[^{}]{0,120}\{|\bcellForItemAt\b[^{}]{0,120}\{")


def formatter_per_row(ctx):
    """P15: a formatter created while a view or a cell is built."""
    nostr = ctx.nostr
    if _FORMATTER.search(nostr) is None:
        return
    spans = []
    for m in _ROW_SCOPE.finditer(nostr):
        end = _span_end(nostr, m.end() - 1, 30000)
        if end > 0:
            spans.append((m.end(), end))
    for m in _FORMATTER.finditer(nostr):
        if any(a <= m.start() < b for a, b in spans):
            yield ctx.line_of(m.start()), None


# --- P3: retain cycles -------------------------------------------------------
_TYPE_DECL = re.compile(r"\b(class|struct|enum|actor|extension)\s+[A-Z]\w*[^{}\n]{0,200}\{")
_ASSIGN_ON_SELF = re.compile(r"\.\s*assign\s*\(\s*to\s*:[^,\n]{1,60},\s*on\s*:\s*self\s*\)")
_TARGET_TIMER = re.compile(r"\bscheduledTimer\s*\(\s*(?:timeInterval|withTimeInterval)[^{}]{0,120}?\btarget\s*:\s*self\b[^{}]{0,200}?\brepeats\s*:\s*true")
_RETAIN_API = re.compile(
    r"\bTimer\s*\.\s*scheduledTimer\s*\(|\.\s*addObserver\s*\(\s*forName\s*:|\.\s*sink\s*[({]")
_CAPTURE_SAFE = re.compile(r"\s{0,200}\[[^\]]{0,120}\b(?:weak|unowned)(?:\(\w+\))?\s+(?:\w+\s*=\s*)?self\b")
_SELF_REF = re.compile(r"(?<![.\w])self\b(?!\s*=)")


def retain_cycle(ctx):
    """P3: a stored closure that holds self."""
    nostr = ctx.nostr
    types = []
    for m in _TYPE_DECL.finditer(nostr):
        end = _span_end(nostr, m.end() - 1, 200000)
        types.append((m.start(), end if end > 0 else len(nostr), m.group(1)))

    def in_class(at):
        around = [t for t in types if t[0] <= at < t[1]]
        return bool(around) and max(around)[2] in ("class", "extension", "actor")

    seen = set()
    for rx, text in ((_ASSIGN_ON_SELF, "assign(to:on: self) keeps self alive as long as the stored subscription: a retain cycle"),
                     (_TARGET_TIMER, "A repeating Timer keeps its target self alive until invalidate(): deinit never runs")):
        for m in rx.finditer(nostr):
            line = ctx.line_of(m.start())
            if in_class(m.start()) and line not in seen:
                seen.add(line)
                yield line, text
    for m in _RETAIN_API.finditer(nostr):
        line = ctx.line_of(m.start())
        if line in seen or not in_class(m.start()):
            continue
        at = m.end() - 1
        end = _span_end(nostr, at, 6000)
        if end < 0:
            continue
        spans = []
        if nostr[at] == "(":
            args = nostr[at + 1:end]
            if "Timer" in m.group() and re.search(r"\brepeats\s*:\s*false\b", args):
                continue
            k = args.find("{")
            while k >= 0:
                close = _span_end(args, k, 6000)
                if close < 0:
                    break
                spans.append(args[k + 1:close])
                k = args.find("{", close)
            tail = re.match(r"\s{0,40}\{", nostr[end + 1:end + 60])
            if tail:
                at = end + tail.end()
                end = _span_end(nostr, at, 6000)
                if end > 0:
                    spans.append(nostr[at + 1:end])
        else:
            spans.append(nostr[at + 1:end])
        if any(_SELF_REF.search(s) and not _CAPTURE_SAFE.match(s) for s in spans):
            seen.add(line)
            yield line, None


# --- S19 ---------------------------------------------------------------------
_INSPECTABLE = re.compile(r"\.\s*isInspectable\s*=\s*true\b")


def webview_inspectable(ctx):
    """S19: Safari can attach to the web view of a release build."""
    debug = None
    for m in _INSPECTABLE.finditer(ctx.nostr):
        debug = debug if debug is not None else _debug_lines(ctx)
        line = ctx.line_of(m.start())
        if line not in debug:
            yield line, None


_SESSION_CALL = (
    r"\bURLSession\s*\.\s*shared\s*\.\s*(?:data|dataTask|dataTaskPublisher|bytes|download|downloadTask|upload|uploadTask)")
_DEFAULT_SESSION = re.compile(r"\bURLSession\s*\(\s*configuration\s*:\s*(?:URLSessionConfiguration)?\s*\.\s*(?:default|ephemeral)\s*[),]")
_HAS_TIMEOUT = r"\btimeoutInterval(?:ForRequest|ForResource)?\b|\bwithTimeout\b"


def urlsession_default_timeout(ctx):
    """P11: requests that run with the default limits."""
    if ctx.has(_HAS_TIMEOUT, "nostr"):
        return
    seen = set()
    lines = [line for line, _c, _a in _calls(ctx, _SESSION_CALL)]
    lines.extend(ctx.line_of(m.start()) for m in _DEFAULT_SESSION.finditer(ctx.nostr))
    for line in sorted(lines):
        if line not in seen:
            seen.add(line)
            yield line, None


def cors_any_origin(ctx):
    """S15: Vapor reflects every Origin and allows cookies."""
    if not ctx.has(r"\bCORSMiddleware\b", "nostr"):
        return
    for line, _callee, args in _calls(ctx, r"\bCORSMiddleware\s*\.\s*Configuration|(?<!\w)\.init"):
        given = dict((a[0], a[2].strip()) for a in args)
        if given.get("allowCredentials") == "true" and given.get("allowedOrigin", "").endswith(".originBased"):
            yield line, None


def _view(body):
    """A SwiftUI view around body, for the samples."""
    return "import SwiftUI\nstruct S: View {\n  var body: some View {\n%s\n  }\n}\n" % body


def _model(body):
    """A class with stored subscriptions around body, for the samples."""
    return ("import Combine\nfinal class M {\n  var bag = Set<AnyCancellable>()\n  var timer: Timer?\n"
            "  func go() {\n%s\n  }\n}\n" % body)


RULES = [
    # ---------------------------------------------------------------- S1 ---
    {
        "id": "swift-nspredicate-interpolation",
        "rule": "S1",
        "level": "fix",
        "langs": ["swift"],
        "check": predicate_format,
        "message": "A value is part of the NSPredicate format text: it can change the query, or crash the parser",
        "fix": "NSPredicate(format: \"name == %@\", name); a column name goes in as %K; with SwiftData use #Predicate",
        "ref": REF,
        "bad": [
            'let pred = NSPredicate(format: "name == \'\\(name)\'")\n',
            'request.predicate = NSPredicate(\n    format: "age > \\(minAge) AND role == \'\\(role)\'"\n)\n',
            'let p = NSPredicate(format: "name == " + query)\n',
            'let f = "name == \'\\(name)\'"\nrequest.predicate = NSPredicate(format: f)\n',
            'let p = NSPredicate(format: "SELF MATCHES \\"\\(regex)\\"")\n',
            'let p = NSPredicate(format: "name BEGINSWITH \'" + prefix + "\'")\n',
            'let p = NSPredicate(format: String(format: "name == \'%@\'", name))\n',
        ],
        "good": [
            'let pred = NSPredicate(format: "name == %@", name)\n',
            'let pred = NSPredicate(format: "name == %@", "\\(first) \\(last)")\n',
            'let pred = NSPredicate(format: "%K == %@", keyPath, value)\n',
            'let p = NSPredicate(format: "\\(#keyPath(Item.name)) == %@", name)\n',
            'let p = NSPredicate(format: "\\(Keys.owner) == %@", owner)\n',
            'let p = NSPredicate(format: "a == 1 " + "AND b == 2")\n',
            '// NSPredicate(format: "name == \\(name)")\nlet p = NSPredicate(format: "a == 1 " + "AND b == 2")\n',
        ],
    },
    {
        "id": "swift-sql-interpolation",
        "rule": "S1",
        "level": "fix",
        "langs": ["swift"],
        "check": sql_interpolation,
        "message": "SQL text built with a value spliced in (\\( ) or +): SQL injection",
        "fix": "write ? and bind: fetchAll(db, sql: \"... WHERE id = ?\", arguments: [id]), sqlite3_bind_text, GRDB literal:, SQLKit \\(bind: v)",
        "ref": REF,
        "bad": [
            'let rows = try Player.fetchAll(db, sql: "SELECT * FROM player WHERE team = \'\\(team)\'")\n',
            'try db.execute(sql: "DELETE FROM sessions WHERE id = \\(sessionId)")\n',
            'sqlite3_prepare_v2(db, "SELECT * FROM users WHERE email = \'" + email + "\'", -1, &stmt, nil)\n',
            'let rs = fmDb.executeQuery("SELECT * FROM notes WHERE title LIKE \'%\\(q)%\'", withArgumentsIn: [])\n',
            'let row = try await sql.raw("SELECT * FROM notes WHERE id = \'\\(unsafeRaw: id)\'").first(decoding: Note.self)\n',
            'let sql = "SELECT * FROM users WHERE name = \'\\(name)\'"\nguard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { return }\n',
            'let q = """\n SELECT * FROM users\n WHERE email = \'\\(email)\'\n """\nsqlite3_exec(db, q, nil, nil, nil)\n',
            'try db.run("DELETE FROM users WHERE id = \\(id)")\n',
            'let row = try Row.fetchOne(db, sql: "SELECT * FROM t WHERE name = \\"\\(name)\\"")\n',
            'let stmt = "UPDATE t SET name = \'" + name + "\' WHERE id = 1"\nsqlite3_exec(db, stmt, nil, nil, nil)\n',
            'db.prepare("SELECT name FROM user WHERE id = \\(uid)")\n',
        ],
        "good": [
            'let rows = try Player.fetchAll(db, sql: "SELECT * FROM player WHERE team = ?", arguments: [team])\n',
            'let rows = try Player.fetchAll(db, literal: "SELECT * FROM player WHERE team = \\(team)")\n',
            'try db.execute(literal: "DELETE FROM sessions WHERE id = \\(sessionId)")\n',
            'let rows = try Player.fetchAll(db, sql: "SELECT * FROM player WHERE team = ? ORDER BY \\(column) DESC", arguments: [team])\n',
            'let row = try await sql.raw("SELECT * FROM notes WHERE id = \\(bind: id)").first(decoding: Note.self)\n',
            'sqlite3_exec(db, "PRAGMA user_version = \\(version)", nil, nil, nil)\n',
            'try db.execute(sql: "SELECT * FROM t WHERE id IN (\\(ids.map { _ in "?" }.joined(separator: ",")))", arguments: StatementArguments(ids))\n',
            'try await client.query("SELECT * FROM t WHERE id = \\(id)")\n',
        ],
    },
    {
        "id": "swift-process-shell",
        "rule": "S1",
        "level": "fix",
        "langs": ["swift"],
        "check": process_shell,
        "message": "Shell command line built from a value (sh -c): command injection",
        "fix": "start the program itself: p.executableURL = URL(filePath: \"/usr/bin/git\"); p.arguments = [\"log\", \"--\", path]",
        "ref": REF,
        "bad": [
            'let p = Process()\np.executableURL = URL(fileURLWithPath: "/bin/sh")\np.arguments = ["-c", "git log \\(path)"]\n',
            'let p = Process()\np.launchPath = "/bin/bash"\np.arguments = ["-c", userCommand]\n',
            'let task = Process()\ntask.launchPath = "/bin/zsh"\ntask.arguments = [\n    "-c",\n    "ls \\(dir)"\n]\n',
            'try Process.run(URL(fileURLWithPath: "/bin/bash"), arguments: ["-lc", command])\n',
            'let p = Process()\np.launchPath = "/usr/bin/env"\np.arguments = ["bash", "-c", cmd]\n',
            'let p = Process()\np.executableURL = URL(filePath: "/bin/sh")\np.arguments = ["-c"] + [cmd]\n',
        ],
        "good": [
            'let p = Process()\np.executableURL = URL(fileURLWithPath: "/usr/bin/git")\np.arguments = ["log", "--", path]\n',
            'let p = Process()\np.executableURL = URL(fileURLWithPath: "/bin/sh")\np.arguments = ["-c", "echo ready"]\n',
            'let p = Process()\np.executableURL = URL(fileURLWithPath: "/usr/bin/python3")\np.arguments = ["-c", code]\n',
            'let p = Process()\np.launchPath = "/bin/sh"\np.arguments = ["-c", "tar xf \\"$1\\"", "sh", path]\n',
            'let kShell = "/bin/zsh"\nlet p = Process()\np.executableURL = URL(fileURLWithPath: "/usr/bin/wc")\np.arguments = ["-c", file]\n',
        ],
    },
    # ---------------------------------------------------------------- S3 ---
    {
        "id": "swift-webview-eval-js",
        "rule": "S3",
        "level": "fix",
        "langs": ["swift"],
        "check": webview_js,
        "message": "JavaScript for a web view is built from a raw value: a quote in the value runs as script",
        "fix": "try await webView.callAsyncJavaScript(\"showName(name)\", arguments: [\"name\": name], in: nil, contentWorld: .page)",
        "ref": REF,
        "bad": [
            'webView.evaluateJavaScript("showName(\'\\(name)\')")\n',
            'webView.evaluateJavaScript(\n    "window.applyToken(\'" + token + "\')"\n)\n',
            'let js = "login(\'\\(user)\')"\nwebView.evaluateJavaScript(js)\n',
            'let script = """\n  window.user = "\\(user)";\n  """\ntry await web.evaluateJavaScript(script)\n',
            'let s = WKUserScript(source: "window.token = \'\\(token)\'", injectionTime: .atDocumentStart, forMainFrameOnly: true)\n',
        ],
        "good": [
            'webView.evaluateJavaScript("document.title") { _, _ in }\n',
            '_ = try await webView.callAsyncJavaScript("showName(name)", arguments: ["name": name], in: nil, contentWorld: .page)\n',
            'webView.evaluateJavaScript("setHeight(\\(Int(height)))")\n',
            'webView.evaluateJavaScript("window.receive(\\(jsonString))")\n',
            'webView.evaluateJavaScript("a();" + "b();")\n',
        ],
    },
    {
        "id": "swift-webview-html",
        "rule": "S3",
        "level": "check",
        "langs": ["swift"],
        "check": webview_html,
        "message": "HTML for a web view is built from a raw value: markup in the value is rendered and can run script",
        "fix": "escape & < > \" ' in every value first, and set defaultWebpagePreferences.allowsContentJavaScript = false for this view",
        "ref": REF,
        "bad": [
            'webView.loadHTMLString("<h1>\\(title)</h1>", baseURL: nil)\n',
            'let html = """\n<html><body>\\(article.body)</body></html>\n"""\nwebView.loadHTMLString(html, baseURL: nil)\n',
            'webView.loadHTMLString("<p>" + comment.text + "</p>", baseURL: nil)\n',
        ],
        "good": [
            'webView.loadHTMLString("<h1>Terms</h1>", baseURL: nil)\n',
            'webView.loadHTMLString("<h1>\\(escapeHTML(title))</h1>", baseURL: nil)\n',
            'webView.loadHTMLString("<body style=\\"font-size: \\(fontSize)px\\">Hi</body>", baseURL: nil)\n',
        ],
    },
    # --------------------------------------------------------- S4 / S16 ---
    {
        "id": "swift-insecure-unarchiver",
        "rule": "S4",
        "level": "fix",
        "langs": ["swift"],
        "view": "nostr",
        "multiline": (
            r"\bNSKeyedUnarchiver\s{0,80}\.\s{0,4}unarchive(?:Object|TopLevelObjectWithData)\s{0,4}\("
            r"|\brequir(?:ing|es)SecureCoding\s{0,4}[:=]\s{0,4}false\b"
        ),
        "message": "Keyed archive without secure coding: a crafted archive can instantiate classes you did not expect",
        "fix": "try NSKeyedUnarchiver.unarchivedObject(ofClass: T.self, from: data) and requiringSecureCoding: true, or JSONDecoder",
        "ref": REF,
        "bad": [
            "let obj = NSKeyedUnarchiver.unarchiveObject(with: data)\n",
            "let data = try NSKeyedArchiver.archivedData(withRootObject: obj, requiringSecureCoding: false)\n",
            "unarchiver.requiresSecureCoding = false\n",
            "let o = try NSKeyedUnarchiver\n    .unarchiveTopLevelObjectWithData(d)\n",
        ],
        "good": [
            "let obj = try NSKeyedUnarchiver.unarchivedObject(ofClass: Settings.self, from: data)\n",
            "let data = try NSKeyedArchiver.archivedData(withRootObject: obj, requiringSecureCoding: true)\n",
            'let msg = "requiringSecureCoding: false"\n',
        ],
    },
    {
        "id": "swift-try-bang-decode",
        "rule": "S16",
        "level": "fix",
        "langs": ["swift"],
        "check": try_bang_decode,
        "message": "try! on decoding: one malformed document terminates the process",
        "fix": "do { value = try JSONDecoder().decode(T.self, from: data) } catch { log the error and show or return a failure }",
        "ref": REF,
        "bad": [
            "let user = try! JSONDecoder().decode(User.self, from: data)\n",
            "let json = try! JSONSerialization.jsonObject(with: data)\n",
            "return try! self.jsonDecoder.decode(T.self, from: data)\n",
            "let v = try! JSONDecoder()\n    .decode(V.self, from: data)\n",
        ],
        "good": [
            "let user = try JSONDecoder().decode(User.self, from: data)\n",
            "let user = try? JSONDecoder().decode(User.self, from: data)\n",
            '#Preview {\n    Row(item: try! JSONDecoder().decode(Item.self, from: sample))\n}\n',
            'let url = Bundle.main.url(forResource: "seed", withExtension: "json")!\nlet seed = try! JSONDecoder().decode(Seed.self, from: Data(contentsOf: url))\n',
        ],
    },
    {
        "id": "swift-try-bang-io",
        "rule": "S16",
        "level": "check",
        "langs": ["swift"],
        "check": try_bang_io,
        "message": "try! on a file, database or variable pattern: a full disk or a bad value terminates the process",
        "fix": "use try and handle the error in do / catch, or let the function throw; a constant pattern can be a /regex/ literal",
        "ref": REF,
        "bad": [
            "let rx = try! NSRegularExpression(pattern: pattern)\n",
            "let files = try! FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil)\n",
            "let db = try! DatabaseQueue(path: dbPath)\n",
            "let s = try! String(contentsOfFile: path, encoding: .utf8)\n",
            "try! data.write(to: url)\n",
            "let container = try! ModelContainer(for: Item.self)\n",
            'let c = try! Connection(path)\n',
            'let rows = try! db.prepare(query)\n',
        ],
        "good": [
            "let rx = try NSRegularExpression(pattern: pattern)\n",
            "let db = try DatabaseQueue(path: dbPath)\n",
            'private static let rx = try! NSRegularExpression(pattern: "^[a-z]+$")\n',
            'let rx = try! NSRegularExpression(pattern: #"\\d+"#, options: [.caseInsensitive])\n',
            'let rx = try! NSRegularExpression(\n    pattern: "abc")\n',
            'let rx = try! Regex("[0-9]+")\n',
        ],
    },
    {
        "id": "swift-force-unwrap-url",
        "rule": "S16",
        "level": "check",
        "langs": ["swift"],
        "check": force_unwrap_url,
        "message": "URL(string:)! on a value that is not a constant: an empty or malformed string crashes the app",
        "fix": "guard let url = URL(string: raw), url.scheme == \"https\" else { return }; build paths with URLComponents",
        "ref": REF,
        "bad": [
            "let url = URL(string: rawURL)!\n",
            'let endpoint = URL(string: "https://\\(host)/api/v1")!\n',
            "let target = URL(string: user.website, relativeTo: base)!\n",
            'let u = URL(\n    string: "https://api.x.com/users/\\(name)"\n)!\n',
            "let u = URL.init(string: s)!\n",
        ],
        "good": [
            'let url = URL(string: "https://api.example.com/v1")!\n',
            "guard let url = URL(string: rawURL) else { throw APIError.invalidURL }\n",
            "let u = URL(string: UIApplication.openSettingsURLString)!\n",
            'let base = "https://a.com"\nlet u = URL(string: base)!\n',
            'private let s = "https://a.com"\nvar u: URL { URL(string: s)! }\n',
            'let u = URL(string: "https://a.com/\\(Self.version)/x")!\n',
            'enum K { static let base = "https://a.com" }\nlet u = URL(string: K.base)!\n',
        ],
    },
    {
        "id": "swift-force-cast-json",
        "rule": "S16",
        "level": "check",
        "langs": ["swift"],
        "view": "code",
        "multiline": (
            r"\bJSONSerialization\s{0,40}\.\s{0,4}jsonObject\b[^\n;{}]{0,160}\bas!"
            r"|\b(?:json|JSON|dict|payload|response|userInfo|object|result)\w{0,20}[!?]?(?:\s?\[\s?\"[^\"\n]{1,60}\"\s?\][!?]?){1,3}\s{1,4}as!"
            r"|\bas!\s{1,4}\[\s?\[?\s?String\s?:\s?Any\s?\]"
        ),
        "message": "as! on a value from JSON: another type than expected crashes the app",
        "fix": "decode a Decodable struct with JSONDecoder, or guard let v = json[\"id\"] as? Int else { throw ... }",
        "ref": REF,
        "bad": [
            "let dict = try JSONSerialization.jsonObject(with: data) as! [String: Any]\n",
            'let total = json["total"] as! Int\n',
            "let rows = parsed as! [[String: Any]]\n",
            'let name = dict["name"] as! String\n',
            'let id = response["data"]!["id"] as! Int\n',
            'let d = try JSONSerialization.jsonObject(with: x, options: .mutableContainers) as! NSDictionary\n',
            'let a = json["a"]! as! [String]\n',
            'let arr = try JSONSerialization.jsonObject(with: data, options: []) as! NSArray\n',
        ],
        "good": [
            "guard let dict = try JSONSerialization.jsonObject(with: data) as? [String: Any] else { return }\n",
            'let cell = tableView.dequeueReusableCell(withIdentifier: "Row", for: indexPath) as! OrderCell\n',
            "let fd = notification.userInfo?[UIResponder.keyboardFrameEndUserInfoKey] as! NSValue\n",
        ],
    },
    {
        "id": "swift-empty-catch",
        "rule": "S16",
        "level": "check",
        "langs": ["swift"],
        "check": empty_catch,
        "message": "Broad catch with an empty body: the failure disappears",
        "fix": "log it and decide the outcome: catch { logger.error(\"save failed: \\(error)\"); showSaveFailed() }",
        "ref": REF,
        "bad": [
            "do { try save() } catch {}\n",
            "do {\n    try await api.verify(receipt)\n} catch {\n    // ignore\n}\n",
            "do {\n    try context.save()\n} catch {\n    // TODO: handle this error properly\n}\n",
        ],
        "good": [
            'do { try save() } catch { logger.error("save failed: \\(error)") }\n',
            "do { try FileManager.default.removeItem(at: tmp) } catch {}\n",
            "do {\n    try cache.warm()\n} catch {\n    // the first real request loads the cache again\n}\n",
        ],
    },
    # ---------------------------------------------------------- S9 / S10 ---
    {
        "id": "swift-urlsession-trust-all",
        "rule": "S10",
        "level": "fix",
        "langs": ["swift"],
        "check": trust_all,
        "message": "TLS certificate verification is off: anyone on the path can read and change the traffic",
        "fix": "delete the delegate method (default TLS checks apply); pin with NSPinnedDomains in Info.plist; trust a test CA on the device",
        "ref": REF,
        "bad": [
            "completionHandler(.useCredential, URLCredential(trust: challenge.protectionSpace.serverTrust!))\n",
            "let cred = URLCredential(trust: trust)\ncompletionHandler(.useCredential, cred)\n",
            "return (.useCredential, URLCredential(trust: trust))\n",
            'let m = ServerTrustManager(evaluators: ["api.x.com": DisabledTrustEvaluator()])\n',
            "sec_protocol_options_set_verify_block(opts, { _, _, done in done(true) }, q)\n",
            'let handler: ServerTrustManager = ServerTrustManager(evaluators: ["api.x.com": DisabledTrustEvaluator()])\n',
            'completionHandler(\n    URLSession.AuthChallengeDisposition.useCredential,\n    URLCredential(\n        trust: challenge.protectionSpace.serverTrust!))\n',
        ],
        "good": [
            "completionHandler(.performDefaultHandling, nil)\n",
            "var err: CFError?\nguard SecTrustEvaluateWithError(trust, &err) else { completionHandler(.cancelAuthenticationChallenge, nil); return }\ncompletionHandler(.useCredential, URLCredential(trust: trust))\n",
            "let t = URLCredential(user: u, password: p, persistence: .none)\ncompletionHandler(.useCredential, t)\n",
            "let ok = pinnedHashes.contains(hash(of: t))\nif ok { cb(.useCredential, URLCredential(trust: t)) }\n",
            'let pinned = pinnedHashes.contains(hash(of: t))\nif pinned { cb(.useCredential, URLCredential(trust: t)) }\n',
            'guard validator.evaluate(t, host: h) else { return }\ncb(.useCredential, URLCredential(trust: t))\n',
        ],
    },
    {
        "id": "swift-ats-arbitrary-loads",
        "rule": "S10",
        "level": "fix",
        "langs": ["xml"],
        "paths": r"(?:^|/)[^/]{0,80}\.plist$",
        "sample_name": "App/Info.plist",
        "multiline": r"<key>\s{0,80}NSAllowsArbitraryLoads\s{0,80}</key>\s{0,200}<true\s{0,4}(?:/>|>\s{0,4}</true>)",
        "message": "App Transport Security is switched off forevery host: cleartext HTTP and weak TLS are allowed",
        "fix": "delete the key and use https; for one legacy host add a domain under NSExceptionDomains, for LAN use NSAllowsLocalNetworking",
        "ref": REF,
        "bad": [
            "<plist><dict>\n  <key>NSAppTransportSecurity</key>\n  <dict><key>NSAllowsArbitraryLoads</key><true/></dict>\n</dict></plist>\n",
            "<dict>\n  <key>NSAllowsArbitraryLoads</key>\n  <true />\n</dict>\n",
            "<dict><key>NSAllowsArbitraryLoads</key>\n\n<true></true></dict>\n",
        ],
        "good": [
            "<dict>\n  <key>NSAllowsArbitraryLoads</key>\n  <false/>\n</dict>\n",
            "<dict>\n  <!-- <key>NSAllowsArbitraryLoads</key><true/> -->\n  <key>CFBundleName</key><string>App</string>\n</dict>\n",
            "<dict><key>NSAllowsArbitraryLoadsInWebContent</key><true/><key>NSAllowsLocalNetworking</key><true/></dict>\n",
        ],
    },
    {
        "id": "swift-ats-exception-http",
        "rule": "S10",
        "level": "check",
        "langs": ["xml"],
        "paths": r"(?:^|/)[^/]{0,80}\.plist$",
        "sample_name": "App/Info.plist",
        "check": ats_exception,
        "message": "Info.plist allows cleartext HTTP to this domain",
        "fix": "serve the domain over https and delete NSExceptionAllowsInsecureHTTPLoads",
        "ref": REF,
        "bad": [
            "<dict><key>NSExceptionAllowsInsecureHTTPLoads</key><true/></dict>\n",
            "<dict>\n  <key>NSTemporaryExceptionAllowsInsecureHTTPLoads</key>\n  <true />\n</dict>\n",
            "<dict>\n<key>api.x.com</key>\n<dict>\n<key>NSExceptionAllowsInsecureHTTPLoads</key>\n<true/>\n</dict></dict>\n",
        ],
        "good": [
            "<dict><key>NSExceptionAllowsInsecureHTTPLoads</key><false/></dict>\n",
            "<dict><key>NSPinnedDomains</key><dict/></dict>\n",
            "<dict><key>localhost</key><dict><key>NSExceptionAllowsInsecureHTTPLoads</key><true/></dict></dict>\n",
        ],
    },
    {
        "id": "swift-password-fast-hash",
        "rule": "S9",
        "level": "fix",
        "langs": ["swift"],
        "check": password_fast_hash,
        "message": "Password hashed with a fast digest (MD5, SHA): a leaked table is cracked offline",
        "fix": "hash on the server: try await req.password.async.hash(password) (Vapor, bcrypt); the app sends the password over TLS",
        "ref": REF,
        "bad": [
            "let digest = Insecure.MD5.hash(data: passwordData)\n",
            "let digest = SHA256.hash(data: Data(password.utf8))\n",
            "CC_SHA1(passwordBytes, len, &out)\n",
            "let h = SHA256.hash(data: Data((password + salt).utf8))\n",
            'let h = SHA256.hash(data: "\\(salt)\\(password)".data(using: .utf8)!)\n',
            "let data = Data(password.utf8)\nlet h = SHA256.hash(data: data)\n",
            'let h = SHA256.hash(data: Data(newPassword.utf8))\n',
        ],
        "good": [
            "let digest = SHA256.hash(data: fileData)\n",
            "let tokenHash = SHA256.hash(data: Data(resetToken.utf8))\n",
            "let h = SHA256.hash(data: Data(passwordResetToken.utf8))\n",
            "let hash = try await req.password.async.hash(password)\n",
        ],
    },
    {
        "id": "swift-weak-hash",
        "rule": "S10",
        "level": "check",
        "langs": ["swift"],
        "check": weak_hash,
        "message": "MD5 or SHA-1: collisions are practical, so it proves neither integrity nor identity",
        "fix": "SHA256.hash(data:) or HMAC<SHA256> from CryptoKit; MD5 only where a foreign protocol demands it",
        "ref": REF,
        "bad": [
            "let digest = Insecure.SHA1.hash(data: payload)\n",
            "let tag = Insecure.MD5.hash(data: body)\n",
            "CC_MD5(bytes, CC_LONG(data.count), &digest)\n",
            "let mac = HMAC<Insecure.SHA1>.authenticationCode(for: d, using: k)\n",
        ],
        "good": [
            "let digest = SHA256.hash(data: payload)\n",
            "let mac = HMAC<SHA256>.authenticationCode(for: body, using: key)\n",
            "let cacheKey = Insecure.MD5.hash(data: Data(url.absoluteString.utf8))\n",
            "case .totp: return HMAC<Insecure.SHA1>.authenticationCode(for: counter, using: secret)\n",
            'let etag = Insecure.MD5.hash(data: body).hex\n',
        ],
    },
    {
        "id": "swift-ecb-or-static-iv",
        "rule": "S10",
        "level": "fix",
        "langs": ["swift"],
        "check": ecb_or_static_iv,
        "message": "ECB mode, or an IV or nonce that is the same every time: equal plaintexts show, and GCM loses its key",
        "fix": "try AES.GCM.seal(plaintext, using: key).combined from CryptoKit, without a nonce argument: it makes a fresh one",
        "ref": REF,
        "bad": [
            "let status = CCCrypt(op, alg, CCOptions(kCCOptionECBMode), key, kLen, nil, src, len, dst, cap, &out)\n",
            "let box = try AES.GCM.seal(plaintext, using: key, nonce: AES.GCM.Nonce(data: Data(repeating: 0, count: 12)))\n",
            'let nonce = try ChaChaPoly.Nonce(data: "123456789012".data(using: .utf8)!)\n',
            "let s = try AES.GCM.seal(d, using: k, nonce: .init(data: Data(count: 12)))\n",
            "let iv = [UInt8](repeating: 0, count: kCCBlockSizeAES128)\n",
            "let aes = try AES(key: key, blockMode: ECB(), padding: .pkcs7)\n",
            'let aes = try AES(key: key, blockMode: CBC(iv: Array("1234567890123456".utf8)))\n',
            'let iv = Data(count: 16)\n',
            'let n = try AES.GCM.Nonce(data: Data(count: 12))\n',
        ],
        "good": [
            "let box = try AES.GCM.seal(plaintext, using: key)\n",
            "let box = try ChaChaPoly.seal(plaintext, using: key, authenticating: context)\n",
            "let nonce = try AES.GCM.Nonce(data: receivedNonceBytes)\n",
            "var iv = [UInt8](repeating: 0, count: 16)\nlet st = SecRandomCopyBytes(kSecRandomDefault, 16, &iv)\n",
        ],
    },
    {
        "id": "swift-secret-equality",
        "rule": "S10",
        "level": "check",
        "langs": ["swift"],
        "check": secret_equality,
        "message": "A secret is compared with ==: the response time leaks how much of it matches",
        "fix": "HMAC<SHA256>.isValidAuthenticationCode(received, authenticating: body, using: key); for tokens compare SHA256.hash(data:) of both",
        "ref": REF,
        "bad": [
            "if computedMAC == receivedMAC { accept() }\n",
            "if Data(HMAC<SHA256>.authenticationCode(for: body, using: key)) == receivedMAC { accept() }\n",
            "guard webhookSignature == expectedSignature else { throw Abort(.unauthorized) }\n",
            'guard req.apiKey == Environment.get("API_KEY") else { throw Abort(.unauthorized) }\n',
            "return hmac == provided\n",
        ],
        "good": [
            "let valid = HMAC<SHA256>.isValidAuthenticationCode(receivedMAC, authenticating: body, using: key)\n",
            "if token == nil || token == \"\" { return }\n",
            "if token == .eof { break }\n",
            "if macAddress == otherMacAddress { return }\n",
            "static func == (lhs: A, rhs: A) -> Bool { lhs.token == rhs.token }\n",
            "if digest == cachedDigest { return cached }\n",
            "if signature.count != 64 { return false }\n",
            'if pageToken != nextPageToken { load() }\n',
            'if currentToken == Token.leftParen { }\n',
        ],
    },
    {
        "id": "swift-http-url-literal",
        "rule": "S10",
        "level": "check",
        "langs": ["swift"],
        "view": "code",
        "multiline": (
            r"(?:\bURL(?:Components|\.init)?\s{0,4}\(\s{0,80}string\s{0,4}:|\b\w{0,40}(?:[uU]rl|URL|[eE]ndpoint|[bB]ase|[hH]ost)\s{0,4}(?::\s{0,4}String\s{0,4})?=)"
            r"\s{0,80}\"http://(?!localhost\b|127\.|0\.0\.0\.0\b|www\.w3\.org|schemas?\.|www\.apple\.com/DTDs)"
            r"[A-Za-z0-9-]{1,63}\.(?!local\b)[A-Za-z0-9.-]{1,100}"
        ),
        "message": "Cleartext http:// endpoint: App Transport Security blocks it, or an exception lets others read it",
        "fix": "use https:// for the endpoint",
        "ref": REF,
        "bad": [
            'let url = URL(string: "http://api.myservice.com/v1/orders")\n',
            'let url = URL(string: "http://10.0.1.5:8080/health")\n',
            'let base = "http://api.shop.com"\nlet u = URL(string: base)\n',
            'var c = URLComponents(\n    string: "http://api.shop.com")!\n',
        ],
        "good": [
            'let url = URL(string: "https://api.myservice.com/v1/orders")\n',
            'let url = URL(string: "http://localhost:8080/api")\n',
            'let url = URL(string: "http://127.0.0.1:3000/test")\n',
            'let u = URL(string: "http://www.w3.org/1999/xhtml")!\n',
            'let u = URL(string: "http://printer.local:9100")!\n',
        ],
    },
    # --------------------------------------------------------------- S11 ---
    {
        "id": "swift-userdefaults-secret",
        "rule": "S11",
        "level": "fix",
        "langs": ["swift"],
        "check": userdefaults_secret,
        "message": "Credential saved in UserDefaults or @AppStorage: an unencrypted plist that is part of backups",
        "fix": "store it in the Keychain: SecItemAdd with kSecAttrAccessible: kSecAttrAccessibleWhenUnlockedThisDeviceOnly",
        "ref": REF,
        "bad": [
            'UserDefaults.standard.set(refreshToken, forKey: "refreshToken")\n',
            '@AppStorage("apiKey") var apiKey = ""\n',
            'defaults.set(jwt, forKey: "user.session_token")\n',
            "UserDefaults.standard.set(token, forKey: Keys.authToken)\n",
            'UserDefaults.standard.set(\n    accessToken,\n    forKey: "accessToken"\n)\n',
            'UserDefaults.standard.setValue(password, forKey: "password")\n',
            'let ud = UserDefaults.standard\nud.set(pw, forKey: "password")\n',
            'UserDefaults(suiteName: "group.x")?.set(jwt, forKey: "jwt")\n',
            '@AppStorage(StorageKey.apiKey) var k = ""\n',
            'UserDefaults.standard.set(try? encoder.encode(session), forKey: "sessionToken")\n',
        ],
        "good": [
            'UserDefaults.standard.set(true, forKey: "darkMode")\n',
            'UserDefaults.standard.set(expiresAt, forKey: "tokenExpiresAt")\n',
            'UserDefaults.standard.set(12, forKey: "maxTokens")\n',
            '@AppStorage("pinColor") var pinColor = "red"\n',
            'UserDefaults.standard.set(deviceToken, forKey: "deviceToken")\n',
            'UserDefaults.standard.set(nil, forKey: "token")\n',
            'let defaults = UserDefaults.standard\nkeychain.set(token, forKey: "token")\n',
            'UserDefaults.standard.set(true, forKey: "usePin")\n',
            'UserDefaults.standard.set(true, forKey: "didMigrateToken")\n',
        ],
    },
    {
        "id": "swift-keychain-always-accessible",
        "rule": "S11",
        "level": "fix",
        "langs": ["swift"],
        "view": "nostr",
        "pattern": r"\bkSecAttrAccessibleAlways(?:ThisDeviceOnly)?\b",
        "message": "kSecAttrAccessibleAlways (deprecated): the Keychain item can be read while the device is locked",
        "fix": "kSecAttrAccessibleWhenUnlockedThisDeviceOnly, or kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly for background work",
        "ref": REF,
        "bad": [
            "query[kSecAttrAccessible as String] = kSecAttrAccessibleAlways\n",
            "let attrs: [String: Any] = [kSecAttrAccessible as String: kSecAttrAccessibleAlwaysThisDeviceOnly]\n",
        ],
        "good": [
            "query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly\n",
            "query[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly\n",
        ],
    },
    {
        "id": "swift-logger-public-secret",
        "rule": "S11",
        "level": "fix",
        "langs": ["swift"],
        "check": logger_public_secret,
        "message": "A credential is marked public in the unified log: every log reader and sysdiagnose shows it",
        "fix": "remove the value from the log call; to correlate entries use \\(token, privacy: .private(mask: .hash))",
        "ref": REF,
        "bad": [
            'logger.info("Auth token: \\(accessToken, privacy: .public)")\n',
            'logger.debug("Using key \\(apiKey, privacy: .public)")\n',
            'Logger.auth.debug("refresh=\\(session.refreshToken, privacy: .public)")\n',
            'os_log("jwt %{public}@", log: l, jwt)\n',
        ],
        "good": [
            'logger.info("Token refreshed for user \\(userId, privacy: .public)")\n',
            'logger.debug("Token hash \\(accessToken, privacy: .private(mask: .hash))")\n',
            'logger.info("Token length \\(accessToken.count, privacy: .public)")\n',
            'logger.info("user \\(userId, privacy: .public), token \\(token, privacy: .private)")\n',
            'logger.info("token valid: \\(token != nil, privacy: .public)")\n',
        ],
    },
    {
        "id": "swift-log-secret",
        "rule": "S11",
        "level": "check",
        "langs": ["swift"],
        "check": log_secret,
        "max_per_file": 5,
        "message": "A password, token or key is written to the log",
        "fix": "remove it, or log an id; in an app use Logger from OSLog with \\(value, privacy: .private(mask: .hash))",
        "ref": REF,
        "bad": [
            'print("Logged in with token: \\(accessToken)")\n',
            'NSLog("Password is %@", password)\n',
            "debugPrint(apiKey)\n",
            'print("password=\\(passwordField.text ?? "")")\n',
            'import Logging\nlogger.debug("secret \\(clientSecret)")\n',
        ],
        "good": [
            'print("Enter your password:")\n',
            'logger.info("Password reset requested for user \\(userId)")\n',
            'import OSLog\nlogger.debug("token \\(token)")\n',
            'print("token length: \\(token.count)")\n',
            'print("token is nil: \\(token == nil)")\n',
            '#if DEBUG\nprint("token \\(token)")\n#endif\n',
            'print(token.kind)\n',
            'logger.debug("token \\(token)")\n',
        ],
    },
    # -------------------------------------------- S7 / S15 / S17 / S19 ---
    {
        "id": "swift-biometric-bool-only",
        "rule": "S7",
        "level": "check",
        "langs": ["swift"],
        "view": "nostr",
        "call": {"callee": r"\.\s{0,4}evaluatePolicy"},
        "requires": r"\bLAContext\b",
        "excludes": r"\bSecAccessControlCreateWithFlags\b|\bkSecAttrAccessControl\b|\bkSecUseAuthenticationContext\b|\bLARight\w*",
        "message": "Face ID / Touch ID answers with a Bool only: a patched app skips it, and no secret is protected",
        "fix": "guard a Keychain item with SecAccessControlCreateWithFlags(..., .biometryCurrentSet, ...) and read it with kSecUseAuthenticationContext",
        "ref": REF,
        "bad": [
            'let ctx = LAContext()\nif try await ctx.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: "Unlock") { unlock() }\n',
            'LAContext().evaluatePolicy(.deviceOwnerAuthentication, localizedReason: "Verify") { ok, _ in if ok { openVault() } }\n',
        ],
        "good": [
            "var err: NSError?\nlet ok = LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err)\n",
            'let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .biometryCurrentSet, nil)\nlet ctx = LAContext()\nlet ok = try await ctx.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: "Open")\n',
        ],
    },
    {
        "id": "swift-webview-file-access",
        "rule": "S15",
        "level": "fix",
        "langs": ["swift"],
        "view": "code",
        "multiline": (
            r"\.\s{0,4}setValue\s{0,4}\(\s{0,80}(?:true|1|NSNumber\s{0,4}\(\s{0,4}value\s{0,4}:\s{0,4}true\s{0,4}\))\s{0,4},"
            r"\s{0,80}forKey\s{0,4}:\s{0,4}\"allow(?:File|Universal)AccessFromFileURLs\""
        ),
        "message": "Pages loaded from file:// may read other local files, or any origin",
        "fix": "delete the call; load local pages with loadFileURL(_:allowingReadAccessTo:) and a small folder, or a WKURLSchemeHandler",
        "ref": REF,
        "bad": [
            'config.preferences.setValue(true, forKey: "allowFileAccessFromFileURLs")\n',
            'webView.configuration.setValue(true, forKey: "allowUniversalAccessFromFileURLs")\n',
            'config.setValue(\n    NSNumber(value: true),\n    forKey: "allowUniversalAccessFromFileURLs")\n',
            'prefs.setValue(1, forKey: "allowFileAccessFromFileURLs")\n',
            'web.configuration.preferences.setValue(\n    true,\n    forKey: "allowFileAccessFromFileURLs")\n',
        ],
        "good": [
            'config.preferences.setValue(false, forKey: "allowFileAccessFromFileURLs")\n',
            'prefs.setValue(true, forKey: "developerExtrasEnabled")\n',
        ],
    },
    {
        "id": "swift-cors-any-origin-credentials",
        "rule": "S15",
        "level": "fix",
        "langs": ["swift"],
        "check": cors_any_origin,
        "message": "CORS allows every origin together with credentials: any site can act as the user",
        "fix": "allowedOrigin: .any([\"https://app.example.com\"]) with the exact origins of your front ends",
        "ref": REF,
        "bad": [
            "let c = CORSMiddleware.Configuration(allowedOrigin: .originBased, allowedMethods: [.GET, .POST], allowedHeaders: [.accept], allowCredentials: true)\n",
            "app.middleware.use(CORSMiddleware(configuration: .init(allowedOrigin: .originBased, allowedMethods: [.GET], allowedHeaders: [], allowCredentials: true)))\n",
            "let c = CORSMiddleware.Configuration(\n    allowedOrigin: .originBased,\n    allowedMethods: [.GET],\n    allowedHeaders: [.authorization],\n    allowCredentials: true\n)\n",
        ],
        "good": [
            'let c = CORSMiddleware.Configuration(allowedOrigin: .any(["https://app.example.com"]), allowedMethods: [.GET], allowedHeaders: [], allowCredentials: true)\n',
            "let c = CORSMiddleware.Configuration(allowedOrigin: .originBased, allowedMethods: [.GET], allowedHeaders: [])\n",
        ],
    },
    {
        "id": "swift-uiwebview",
        "rule": "S17",
        "level": "fix",
        "langs": ["swift"],
        "view": "nostr",
        "pattern": r"\bUIWebView(?:Delegate)?\b",
        "message": "UIWebView is deprecated and no longer maintained: the App Store rejects apps that use it",
        "fix": "use WKWebView with WKNavigationDelegate from WebKit (WebView in SwiftUI on iOS 26+)",
        "ref": REF,
        "bad": [
            "let webView = UIWebView(frame: .zero)\n",
            "final class LegacyBrowser: UIViewController, UIWebViewDelegate {}\n",
        ],
        "good": [
            "let webView = WKWebView(frame: .zero)\n",
            '// Migrate away from UIWebView\nlet note = "UIWebView was removed"\n',
        ],
    },
    {
        "id": "swift-webview-inspectable",
        "rule": "S19",
        "level": "check",
        "langs": ["swift"],
        "check": webview_inspectable,
        "message": "isInspectable = true outside #if DEBUG: Safari can attach to the page of the released app",
        "fix": "wrap it: #if DEBUG, webView.isInspectable = true, #endif",
        "ref": REF,
        "bad": [
            "webView.isInspectable = true\n",
            "if #available(iOS 16.4, *) {\n    self.web.isInspectable = true\n}\n",
        ],
        "good": [
            "#if DEBUG\nif #available(iOS 16.4, *) {\n    webView.isInspectable = true\n}\n#endif\n",
            "webView.isInspectable = false\n",
        ],
    },
    # ---------------------------------------------------------- P9 / P11 ---
    {
        "id": "swift-main-queue-sync",
        "rule": "P9",
        "level": "check",
        "langs": ["swift"],
        "check": main_queue_sync,
        "message": "DispatchQueue.main.sync crashes with a deadlock when this code runs on the main thread",
        "fix": "await MainActor.run { ... } in async code, or DispatchQueue.main.async { ... }",
        "ref": REF,
        "bad": [
            "DispatchQueue.main.sync { self.label.text = value }\n",
            "let title = DispatchQueue.main.sync { view.title }\n",
            "DispatchQueue.main\n    .sync { b() }\n",
            'let q = DispatchQueue\n    .main.sync { v }\n',
        ],
        "good": [
            "await MainActor.run { self.label.text = value }\n",
            "if Thread.isMainThread {\n    update()\n} else {\n    DispatchQueue.main.sync { update() }\n}\n",
            "queue.sync { x += 1 }\n",
            'guard !Thread.isMainThread else {\n    work()\n    return\n}\nlet a = 1\nlet b = 2\nDispatchQueue.main.sync { work() }\n',
        ],
    },
    {
        "id": "swift-blocking-in-async",
        "rule": "P9",
        "level": "fix",
        "langs": ["swift"],
        "check": blocking_in_async,
        "message": "A blocking wait or sleep inside async code holds a thread of the small shared pool",
        "fix": "try await Task.sleep(for: .seconds(1)); instead of wait() await the work itself, or use withTaskGroup",
        "ref": REF,
        "bad": [
            "func load() async {\n    let sem = DispatchSemaphore(value: 0)\n    sem.wait()\n}\n",
            "func retry() async {\n    Thread.sleep(forTimeInterval: 1.0)\n}\n",
            "Task {\n    sleep(2)\n}\n",
            "func f(\n    a: Int\n) async throws -> Int {\n    let g = DispatchGroup()\n    g.enter()\n    g.wait()\n    return 1\n}\n",
            "await withTaskGroup(of: Void.self) { group in\n    group.addTask { Thread.sleep(forTimeInterval: 1) }\n}\n",
        ],
        "good": [
            "func retry() async throws {\n    try await Task.sleep(for: .seconds(1))\n}\n",
            "func syncHelper() {\n    let sem = DispatchSemaphore(value: 0)\n    sem.wait()\n}\n",
            "func load() async {\n    DispatchQueue.global().async {\n        Thread.sleep(forTimeInterval: 0.1)\n    }\n}\n",
            "protocol P {\n    func a() async\n}\nfunc b() {\n    sleep(1)\n}\n",
            "func f() async {\n    await sem.wait()\n    defer { sem.signal() }\n}\nlet sem = DispatchSemaphore(value: 1)\n",
            'func a() async {\n    Thread {\n        sleep(1)\n    }.start()\n}\n',
            'func f() async {\n    await sem.wait()\n    defer { sem.signal() }\n}\nlet g = DispatchGroup()\n',
        ],
    },
    {
        "id": "swift-sync-network-contents-of",
        "rule": "P9",
        "level": "fix",
        "langs": ["swift"],
        "check": sync_network_contents_of,
        "message": "contentsOf: on a remote URL blocks the thread until the server answers",
        "fix": "let (data, response) = try await URLSession.shared.data(from: url), then check the status code",
        "ref": REF,
        "bad": [
            'let data = try Data(contentsOf: URL(string: "https://api.example.com/feed.json")!)\n',
            "let text = try String(contentsOf: remoteURL, encoding: .utf8)\n",
            'let url = URL(string: "https://x.com/a.json")!\nlet d = try Data(contentsOf: url)\n',
            "guard let url = URL(string: link), let s = try? String(contentsOf: url) else { return }\n",
        ],
        "good": [
            "let data = try Data(contentsOf: fileURL)\n",
            "let text = try String(contentsOf: URL(fileURLWithPath: path), encoding: .utf8)\n",
            "let (data, _) = try await session.data(from: remoteURL)\n",
            'let url = FileManager.default.temporaryDirectory.appendingPathComponent("a")\nlet d = try Data(contentsOf: url)\n',
            "guard let imageURL = info[.imageURL] as? URL, let d = try? Data(contentsOf: imageURL) else { return }\n",
        ],
    },
    {
        "id": "swift-urlsession-shared-no-timeout",
        "rule": "P11",
        "level": "check",
        "langs": ["swift"],
        "check": urlsession_default_timeout,
        "max_per_file": 3,
        "message": "Default limits: 60 s without data and 7 days for the whole transfer, so a slow server holds the request",
        "fix": "one shared URLSession from a URLSessionConfiguration with timeoutIntervalForRequest = 15 and timeoutIntervalForResource = 60",
        "ref": REF,
        "bad": [
            "let (data, _) = try await URLSession.shared.data(from: url)\n",
            "URLSession.shared.dataTask(with: request) { data, _, _ in handle(data) }.resume()\n",
            "let (d, r) = try await URLSession.shared\n    .data(for: req)\n",
            "let s = URLSession(configuration: .default)\nlet (d, _) = try await s.data(from: u)\n",
            'URLSession.shared.dataTaskPublisher(for: url)\n',
        ],
        "good": [
            "let cfg = URLSessionConfiguration.default\ncfg.timeoutIntervalForRequest = 15\ncfg.timeoutIntervalForResource = 60\nlet session = URLSession(configuration: cfg)\nlet (data, _) = try await session.data(from: url)\n",
            "var req = URLRequest(url: url, timeoutInterval: 15)\nlet (data, _) = try await URLSession.shared.data(for: req)\n",
        ],
    },
    # --------------------------------------------------------- P15 / P3 ---
    {
        "id": "swift-foreach-indices",
        "rule": "P15",
        "level": "check",
        "langs": ["swift"],
        "check": foreach_indices,
        "message": "Row identity is the position: an insert or delete re-renders other rows and mixes up their state",
        "fix": "make the element Identifiable and write ForEach(items) { item in ... }, or ForEach($items) { $item in ... } to edit",
        "ref": REF,
        "bad": [
            _view("    ForEach(rows.indices, id: \\.self) { i in Text(rows[i].name) }"),
            _view("    List(0..<items.count, id: \\.self) { i in Row(items[i]) }"),
            _view("    ForEach(Array(items.enumerated()), id: \\.offset) { i, x in Row(x) }"),
        ],
        "good": [
            _view("    ForEach(rows) { row in Text(row.name) }"),
            _view("    ForEach(0..<5, id: \\.self) { i in Star(i) }"),
            _view("    ForEach(Array(items.enumerated()), id: \\.element.id) { i, x in Row(x) }"),
        ],
    },
    {
        "id": "swift-uuid-computed-id",
        "rule": "P15",
        "level": "fix",
        "langs": ["swift"],
        "view": "nostr",
        "multiline": r"\bvar\s{1,4}id\s{0,4}:\s{0,4}(?:UUID|String|some\s{1,4}Hashable)\s{0,4}\{\s{0,80}(?:return\s{1,4})?UUID\s{0,4}\(\s{0,4}\)(?:\s{0,4}\.\s{0,4}uuidString)?\s{0,80}\}",
        "message": "id returns a new UUID on every read: SwiftUI rebuilds every row and loses its state each time",
        "fix": "store it: let id = UUID() or, better, the id of the record from the server",
        "ref": REF,
        "bad": [
            "struct Item: Identifiable {\n    var id: UUID { UUID() }\n}\n",
            "struct Item: Identifiable {\n    var id: String {\n        return UUID().uuidString\n    }\n}\n",
        ],
        "good": [
            "struct Item: Identifiable {\n    let id = UUID()\n}\n",
            "struct Item: Identifiable {\n    var id: UUID { record.id }\n}\n",
        ],
    },
    {
        "id": "swift-anyview",
        "rule": "P15",
        "level": "check",
        "langs": ["swift"],
        "check": anyview_branches,
        "max_per_file": 3,
        "message": "AnyView hides which view each branch returns: a change of branch rebuilds the subtree and drops its state",
        "fix": "mark the function or property @ViewBuilder, return some View and write the views in the branches without return",
        "ref": REF,
        "bad": [
            _view("    flag ? AnyView(A()) : AnyView(B())"),
            _view("    if a { return AnyView(A()) }\n    return AnyView(B())"),
            "import SwiftUI\nfunc icon(_ k: Kind) -> AnyView {\n  switch k { case .a: return AnyView(A()) }\n}\n",
        ],
        "good": [
            "import SwiftUI\nstruct S: View { @ViewBuilder var body: some View { if flag { A() } else { B() } } }\n",
            "import SwiftUI\nlet routes: [Route] = [Route(view: AnyView(Home()))]\n",
        ],
    },
    {
        "id": "swift-vstack-foreach-in-scrollview",
        "rule": "P15",
        "level": "check",
        "langs": ["swift"],
        "check": eager_stack_in_scrollview,
        "message": "VStack / HStack in a ScrollView builds a view forevery item at once, also for those off screen",
        "fix": "use LazyVStack / LazyHStack in the ScrollView, or List",
        "ref": REF,
        "bad": [
            _view("    ScrollView {\n      VStack {\n        ForEach(rows) { row in RowView(row: row) }\n      }\n    }"),
            _view("    ScrollView(.horizontal) {\n      HStack {\n        ForEach(cards) { card in CardView(card: card) }\n      }\n    }"),
            _view("    ScrollView(showsIndicators: false) {\n      VStack(alignment: .leading, spacing: 8) {\n        Header()\n        ForEach(vm.items) { i in Row(i) }\n      }\n    }"),
        ],
        "good": [
            _view("    ScrollView {\n      LazyVStack {\n        ForEach(rows) { row in RowView(row: row) }\n      }\n    }"),
            _view("    ScrollView {\n      VStack {\n        HeaderView()\n        FooterView()\n      }\n    }"),
            _view("    ScrollView {\n      LazyVStack {\n        ForEach(items) { i in\n          HStack {\n            ForEach(i.tags) { Text($0) }\n          }\n        }\n      }\n    }"),
            _view("    ScrollView {\n      VStack {\n        ForEach(Tab.allCases) { t in Row(t) }\n      }\n    }"),
            'import SwiftUI\nstruct S: View {\n  var body: some View {\n    ScrollView {\n      VStack {\n        Text("x")\n        LazyVStack {\n          ForEach(items) { Row($0) }\n        }\n      }\n    }\n  }\n}\n',
        ],
    },
    {
        "id": "swift-formatter-per-row",
        "rule": "P15",
        "level": "check",
        "langs": ["swift"],
        "check": formatter_per_row,
        "message": "A formatter is created each time the view or cell is built: costly while scrolling",
        "fix": "Text(date, format: .dateTime.day().month()) or value.formatted(...); in UIKit keep one static let formatter",
        "ref": REF,
        "bad": [
            _view("    let f = DateFormatter()\n    return Text(f.string(from: date))"),
            "func tableView(_ t: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {\n    let f = NumberFormatter()\n    return cell\n}\n",
        ],
        "good": [
            _view("    Text(date, format: .dateTime.day().month())"),
            "enum Fmt {\n    static let day: DateFormatter = {\n        let f = DateFormatter()\n        return f\n    }()\n}\n",
        ],
    },
    {
        "id": "swift-closure-retain-cycle",
        "rule": "P3",
        "level": "check",
        "langs": ["swift"],
        "check": retain_cycle,
        "message": "A stored Timer, notification or Combine closure holds self strongly: the object is never freed",
        "fix": "start the closure with [weak self] in, use assign(to: &$items) for Combine, and invalidate or cancel when done",
        "ref": REF,
        "bad": [
            _model("    timer = Timer.scheduledTimer(withTimeInterval: 5, repeats: true) { _ in\n      self.refresh()\n    }"),
            _model("    publisher.sink { value in self.items = value }.store(in: &bag)"),
            _model("    publisher.assign(to: \\.items, on: self).store(in: &bag)"),
            _model("    NotificationCenter.default.addObserver(forName: .x, object: nil, queue: .main) { _ in\n      self.reload()\n    }"),
            _model("    p.receive(on: DispatchQueue.main)\n      .sink(receiveCompletion: { _ in }, receiveValue: { v in self.items = v })\n      .store(in: &bag)"),
            _model("    timer = Timer.scheduledTimer(timeInterval: 1, target: self, selector: #selector(t), userInfo: nil, repeats: true)"),
            'import Combine\nfinal class M {\n  var bag = Set<AnyCancellable>()\n  var timer: Timer?\n  func go() {\n    service.publisher\n      .receive(on: DispatchQueue.main)\n      .sink(receiveCompletion: { _ in }, receiveValue: { v in self.items = v })\n      .store(in: &bag)\n  }\n}\n',
        ],
        "good": [
            _model("    timer = Timer.scheduledTimer(withTimeInterval: 5, repeats: true) { [weak self] _ in\n      self?.refresh()\n    }"),
            _model("    publisher.assign(to: &$items)"),
            _model("    Timer.scheduledTimer(withTimeInterval: 1, repeats: false) { _ in self.done() }"),
            _model("    NotificationCenter.default.addObserver(forName: .x, object: nil, queue: .main) { note in\n      log(note)\n    }"),
            'import SwiftUI\nclass A {}\nstruct V: View {\n  func go() {\n    Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in self.n += 1 }\n  }\n}\n',
        ],
    },
]
