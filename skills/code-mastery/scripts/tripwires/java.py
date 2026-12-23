#!/usr/bin/env python3
"""Java tripwires for self_check.py (java, plus MyBatis mapper XML, Thymeleaf HTML, Spring config).

Contract: scripts/tripwires/README.md.
Test alone: python3 scripts/self_check.py --self-test --pack java
Exit codes (through the engine): 0 = clean, 1 = FIX findings, 2 = usage / I/O error.

The first helper block is shared with kotlin.py by copy: a pack cannot import another file.
"""
from __future__ import annotations

import re

REF = "references/lang/java.md"

# --- shared helpers --------------------------------------------------------

_BRACKET = re.compile(r"[(){}\[\]]")
_CLOSE = {")": "(", "}": "{", "]": "["}
_memo = [None, {}]


def _cached(ctx, key, make):
    """One value per scanned file: several rules need the same facts."""
    if _memo[0] is not ctx:
        _memo[0], _memo[1] = ctx, {}
    if key not in _memo[1]:
        _memo[1][key] = make(ctx)
    return _memo[1][key]


def _make_pairs(ctx):
    pairs, stack = {}, []
    for m in _BRACKET.finditer(ctx.nostr):
        c = m.group()
        if c in "({[":
            stack.append((c, m.start()))
        elif stack and stack[-1][0] == _CLOSE[c]:
            pairs[stack.pop()[1]] = m.start()
        elif any(o == _CLOSE[c] for o, _ in stack[-6:]):
            while stack[-1][0] != _CLOSE[c]:
                stack.pop()
            pairs[stack.pop()[1]] = m.start()
    return pairs


def _pairs(ctx):
    """Offset of every opening bracket -> offset of its closing one."""
    return _cached(ctx, "pairs", _make_pairs)


def _calls(ctx, rx, limit=6000):
    """(start, offset of "(", offset of ")") of each call; rx ends at the "("."""
    pairs = _pairs(ctx)
    for m in rx.finditer(ctx.nostr):
        close = pairs.get(m.end() - 1)
        if close is not None and close - m.end() <= limit:
            yield m.start(), m.end() - 1, close


def _split_top(ns, sep):
    """(start, end) slices of ns between the separators outside brackets."""
    out, start, depth = [], 0, 0
    for i, ch in enumerate(ns):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == sep and depth <= 0:
            out.append((start, i))
            start = i + 1
    out.append((start, len(ns)))
    return out


def _args(ctx, op, cl):
    """[(start, end)] offsets in the file of the arguments between two brackets."""
    ns = ctx.nostr[op + 1:cl]
    return [(op + 1 + a, op + 1 + b) for a, b in _split_top(ns, ",") if ns[a:b].strip()]


def _words(name):
    """camelCase or snake_case identifier -> lowercase words."""
    return [w.lower() for w in re.findall(r"[A-Z]+(?=[A-Z][a-z]|\d|_|$)|[A-Z]?[a-z]+|\d+", name)]


_SECRET_SINGLE = frozenset("otp passcode nonce salt secret token password passwd csrf".split())
_SECRET_CODE_PREFIX = frozenset(
    "verification verify confirm confirmation reset auth sms invite activation login security recovery backup access pin".split()
)
_SECRET_KEY_PREFIX = frozenset("api secret signing private encryption reset activation license session".split())
_NOT_THE_SECRET = frozenset(
    "length len count size max min field label name prompt header index pos expiry expires expiration ttl delay jitter"
    " timeout millis seconds minutes ms interval type status policy strength".split()
)
_GENERATE = frozenset("generate gen create new make build random issue next".split())
_OTP_SHAPE = re.compile(r"\b(?:1000|9999|10000|90000|99999|100000|900000|999999|1000000)\b|%0[4-8]d|\"0123456789\"")
_PAUSE = re.compile(r"(?i)sleep|delay|jitter|backoff|ttl|expir|duration|seconds|millis|timeout")


def _is_secret_name(name, otp_shape=False):
    words = _words(name)
    if not words or words[-1] in _NOT_THE_SECRET:
        return False
    have = set(words)
    return bool(
        have & _SECRET_SINGLE
        or ("session" in have and have & {"id", "key"})
        or ("key" in have and have & _SECRET_KEY_PREFIX)
        or ("code" in have and (have & _SECRET_CODE_PREFIX or otp_shape))
    )


def _makes_secret(fn_name, otp_shape):
    """generateOtp, newToken, otp: yes. refreshToken, validatePassword: no."""
    words = _words(fn_name)
    return bool(words) and (words[0] in _GENERATE or words[0] in _SECRET_SINGLE or "random" in words) \
        and _is_secret_name(fn_name, otp_shape)


_LOG_LAST = frozenset("password passwd pwd passcode secret token otp cvv cvc ssn jwt authorization".split())
_LOG_LAST2 = frozenset([("api", "key"), ("private", "key"), ("secret", "key"), ("access", "key"), ("card", "number"),
                        ("signing", "key"), ("encryption", "key")])
_LOG_HARMLESS = frozenset(
    "is has no invalid missing expired total max num count next page continuation cursor sync cancellation push device"
    " fcm lexer current previous last first prev".split()
)
_READS = frozenset("get generate create new api access private secret card client".split())
_IDENT_TAIL = re.compile(r"(?<![\w])([A-Za-z_]\w*)(\(\))?(?!\w)[ \t]*([!=]=|[.(\[]|\?\.)?")
_VALUE_CALL = re.compile(r"(?:toString|trim|getTokenValue|valueOf|format|orEmpty)\Z")


def _names_secret(name, call=False):
    if name.isupper():
        return False
    words = _words(name)
    if call and len(words) > 1 and words[0] not in _READS:
        return False
    if len(words) > 1 and words[0] == "get":
        words = words[1:]
    if not words or words[0] in _LOG_HARMLESS:
        return False
    return words[-1] in _LOG_LAST or tuple(words[-2:]) in _LOG_LAST2


def _logs_secret(ns):
    """True when the text of a log argument prints a value with a secret name.

    A name that is only an argument of another call (mask(token), find(token)), that is compared
    (token != null) or of which a member is read (token.type) does not print the secret."""
    out, depth, keep = [], 0, []
    for i, ch in enumerate(ns):
        if ch == "(":
            word = re.search(r"\w*\Z", ns[max(0, i - 40):i]).group()
            keep.append(not word or bool(_VALUE_CALL.search(word)))
            depth += 0 if keep[-1] else 1
            out.append(ch)
        elif ch == ")":
            if keep and not keep.pop():
                depth -= 1
            out.append(ch)
        elif depth <= 0:
            out.append(ch)
    for m in _IDENT_TAIL.finditer("".join(out)):
        if m.group(3) in (None, "") and _names_secret(m.group(1), bool(m.group(2))):
            return True
    return False


_WEAK_TRANSFORMATION = re.compile(
    r"(?:AES|AES/ECB(?:/.*)?|(?:DES|DESede|TripleDES|RC2|RC4|ARCFOUR|Blowfish)(?:/.*)?)\Z", re.I
)
_PASSWORD_VALUE = re.compile(
    r"(?<![A-Za-z0-9_])(?:(?:raw|user|new|plain|clear|login|input)_?)?(?:password|passwd|pwd|passphrase)(?![A-Za-z0-9_])"
    r"|\bget(?:Raw|Plain|New)?Password\b",
    re.I,
)
_PASSWORD_KDF = re.compile(r"pwned|hibp|bcrypt|argon2|scrypt|pbkdf2", re.I)
_WEAK_ENCODER = re.compile(r"\b(?:NoOp|MessageDigest|Md5|Standard|LdapSha)PasswordEncoder\b")
_DIGEST_GET = re.compile(r"\bMessageDigest\s*\.\s*getInstance\s*\(")
_DIGEST_FEED = re.compile(r"(?<!\w)(?:digest|update)\s*\(")
_HASH_UTIL = re.compile(
    r"\bDigestUtils\s*\.\s*(?:md5|sha)\w*\s*\(|\bHashing\s*\.\s*(?:md5|sha1|sha256|sha512|murmur3_\w+)\s*\(\s*\)\s*\.\s*hash\w+\s*\("
)
_IMPORT = re.compile(r"^\s*import\b")


def _weak_password_hash(ctx):
    """S9: a fast digest over a password, or an obsolete Spring PasswordEncoder."""
    if _PASSWORD_KDF.search(ctx.code) is None:
        for op, cl in ((o, c) for _, o, c in _calls(ctx, _HASH_UTIL)):
            if _PASSWORD_VALUE.search(ctx.nostr, op, cl):
                yield ctx.line_of(op), "Fast hash (DigestUtils / Hashing) applied to a password: brute-forced offline"
        for start, op, cl in _calls(ctx, _DIGEST_GET):
            alg = ctx.code[op + 1:cl].strip().strip('"')
            end = min(len(ctx.nostr), cl + 700)
            pairs = _pairs(ctx)
            for m in _DIGEST_FEED.finditer(ctx.nostr, cl, end):
                stop = pairs.get(m.end() - 1)
                if stop is not None and _PASSWORD_VALUE.search(ctx.nostr, m.end(), stop):
                    shown = alg if re.match(r"[\w-]{2,12}\Z", alg) else "digest"
                    yield ctx.line_of(start), \
                        "MessageDigest %s applied to a password: a fast hash is brute-forced offline" % shown
                    break
    if ctx.has(r"\bDelegatingPasswordEncoder\b"):
        return      # the old encoder is one entry of the map that only verifies legacy hashes
    for i, line in enumerate(ctx.nostr_lines):
        if _WEAK_ENCODER.search(line) and not _IMPORT.match(line):
            yield i + 1, "Plaintext or obsolete PasswordEncoder: stored passwords are recovered easily"


_TRY_CLOSE_ONLY = re.compile(r"\A[\w.?]{1,60}\s*\.\s*(?:close\w*|shutdown\w*|disconnect|release|quit)\s*\([^()]{0,40}\)\s*;?\Z")
# try { x = Integer.parseInt(s); } catch (Exception e) { } followed by a default value
_TRY_PARSE_ONLY = re.compile(r"\A(?:return\b|[\w.\t ]{1,60}=)?\s*[\w.]{1,60}\b(?:parse\w*|valueOf|to(?:Int|Long|Double))\s*\([^;]{0,120}\)\s*;?\Z")
_TRACE_ONLY = re.compile(r"\A\w+\s*\.\s*printStackTrace\s*\(\s*\)\s*;?\Z")
_NO_REASON = re.compile(r"\A\W*(?:todo|fixme|xxx|auto-generated)\b", re.I)


def _gives_reason(comment):
    """True for a comment of four words or more that is not a TODO."""
    return any(len(re.findall(r"[^\W\d_]{2,}", x)) >= 4 and not _NO_REASON.match(x) for x in comment.split("\n"))


def _swallowed(ctx, catch_rx):
    """S16: a broad catch whose body is empty or only prints the stack trace.

    Not reported: a comment that gives the reason, and a try that only closes something."""
    ns = ctx.nostr
    pairs = _pairs(ctx)
    openers = None
    for m in catch_rx.finditer(ns):
        op = m.end() - 1
        cl = pairs.get(op)
        if cl is None:
            continue
        body = ns[op + 1:cl].strip()
        trace = bool(_TRACE_ONLY.match(body))
        if body and not trace:
            continue
        if not trace and _gives_reason(ctx.text[op + 1:cl]):
            continue
        prev = ns.rfind("}", 0, m.start() + 1)
        if openers is None:
            openers = {c: o for o, c in pairs.items()}
        first = openers.get(prev)
        tried = ns[first + 1:prev].strip() if first is not None else ""
        if _TRY_CLOSE_ONLY.match(tried) or not trace and _TRY_PARSE_ONLY.match(tried):
            continue
        yield ctx.line_of(m.start()), \
            "Broad catch that only prints the stack trace: the caller goes on as if it had worked" if trace else None


_SQL_HEAD = (
    r"(?:SELECT|select|INSERT\s+INTO|insert\s+into|UPDATE|update|DELETE\s+FROM|delete\s+from|MERGE\s+INTO|REPLACE\s+INTO"
    r"|WITH|(?:CREATE|DROP|ALTER|TRUNCATE)\s+(?:TABLE|INDEX|VIEW|SCHEMA|DATABASE|USER|ROLE))\b"
)
_SQL_TEXT = re.compile(
    r"(?:(?:SELECT|select)\s[\s\S]{1,2500}?\b(?:FROM|from)\b|(?:INSERT|insert)\s+(?:INTO|into)\b"
    r"|(?:UPDATE|update)\s[\s\S]{1,200}?\s(?:SET|set)\b|(?:DELETE|delete)\s+(?:FROM|from)\b|(?:MERGE|REPLACE)\s+INTO\b"
    r"|WITH\s+\w+\s+AS\b|(?:CREATE|DROP|ALTER|TRUNCATE)\s+(?:TABLE|INDEX|VIEW|SCHEMA|DATABASE|USER|ROLE)\b)"
)
_SQL_WORD = re.compile(r"\b(?:AND|OR|WHERE|LIKE|ILIKE|SET|VALUES|HAVING|ON|IN)\b", re.I)
_QUOTE_SLOT = re.compile(r"(?:=|<|>|\bLIKE|\(|,|\|\|)\s*'%?\Z", re.I)
_IN_QUOTES = re.compile(r"'%?\Z")
_ORDER_SLOT = re.compile(r"\b(?:ORDER|GROUP)\s+BY\s+(?:\w+\.)?\Z", re.I)
# Names of SQL text that the program wrote itself. They count as safe outside quotes only.
_FRAGMENT = re.compile(
    r"(?i)(?:sql|jpql|hql|clauses?|placeholders?|marks|binds|columns|cols|fields|conditions?|predicates?|criteria|wheres?|joins?"
    r"|(?:table|schema|entity)(?:name)?)\Z|\A(?:(?:base|select|count)?query|in)\Z"
)
_CONST = re.compile(r"_*[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*\Z")
_ONE_LITERAL = re.compile(r"(?:\"\"\"\s*\"\"\"|\"[ \t]*\"|'[ ]*')\Z")


def _is_literal(ns):
    """True for one string or char literal (or nothing) in the nostr view."""
    ns = ns.strip()
    return not ns or _ONE_LITERAL.match(ns) is not None


def _is_sql(code):
    """True when the text of an expression starts like an SQL statement."""
    return _SQL_TEXT.match(code.lstrip("\"' \t\n")) is not None


# --- Java: values and where they come from ---------------------------------

_NUMBER = re.compile(r"\A[-+]?\d[\w.]*\Z")
_NUM_TYPE = re.compile(
    r"(?:int|long|short|byte|double|float|boolean|Integer|Long|Short|Double|Float|Boolean|BigDecimal|BigInteger|UUID"
    r"|LocalDate|LocalDateTime|Instant|OffsetDateTime|ObjectId|Duration)\Z"
)
_NUM_EXPR = re.compile(
    r"\A(?:\((?:int|long|short|double)\)|(?:Integer|Long|Double|Math|UUID|Instant|LocalDate|LocalDateTime|Short)\s*\.\s*\w+\s*\()"
    r"|\A.*\.\s*(?:size|length|ordinal|intValue|longValue|getAsInt|count|getSimpleName|getTableName|getEntityName)\s*\(\s*\)\Z"
    r"|\A.*\.\s*length\Z",
    re.S,
)
_DOTTED = re.compile(r"\A(?:this\s*\.\s*)?[A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*(?:\s*\(\s*\))?)*\Z")
_LOOKUP = re.compile(r"\A(?:[A-Z][A-Z0-9_]*|\w*(?:[aA]llow|[cC]olumn|[sS]ort|[fF]ield|[mM]ap)\w*)\s*\.\s*(?:get|getOrDefault)\s*\(")
_FMT_SPEC = re.compile(r"%(?:(\d+)\$)?[-#+ 0,(]*\d*(?:\.\d+)?([a-zA-Z%])")
_FORMAT = re.compile(r"(?:(?<!\s)\s*)?String\s*\.\s*format\s*\(")
_FORMATTED = re.compile(r"(?:(?<!\s)\s*)?(?:\"\"\"\s*\"\"\"|\"[ \t]*\")\s*\.\s*formatted\s*\(")


_DECLARED = re.compile(r"(?<![\w.])([A-Za-z_][\w.]*)(?:<[^;(){}\n]{0,80}>)?(?:\[\])*[ \t\n]+([A-Za-z_]\w*)[ \t]*(?=[,)=;:])")
_ASSIGNED = re.compile(r"(?:(?<![\w.])|\bthis\.)([A-Za-z_]\w*)[ \t]*\+?=(?!=)")
_VALUE_END = re.compile(r"[(){}\[\];,]")


def _index(rx, name_group):
    def make(ctx):
        out = {}
        for m in rx.finditer(ctx.nostr):
            out.setdefault(m.group(name_group), []).append(m)
        return out
    return make


_make_declared = _index(_DECLARED, 2)
_make_assigned = _index(_ASSIGNED, 1)


def _decl_type(ctx, name, before):
    """Type of the last declaration of name above offset before, or ''."""
    found = ""
    for m in _cached(ctx, "declared", _make_declared).get(name, ())[:200]:
        if m.start() >= before:
            break
        if m.group(1) not in ("return", "new", "else", "case", "throw"):
            found = m.group(1).split(".")[-1]
    return found


def _value_end(ctx, a):
    """(end, delimiter) of the expression that starts at a: the next ; or , outside brackets."""
    depth = 0
    for t in _VALUE_END.finditer(ctx.nostr, a, a + 4000):
        c = t.group()
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth < 0:
                return t.start(), c
        elif depth == 0:
            return t.start(), c
    return a, ""


def _assigned(ctx, name, before, reach=6000):
    """The last few [(start, end)] of the values assigned to name above offset before."""
    found = [m for m in _cached(ctx, "assigned", _make_assigned).get(name, ()) if before - reach <= m.start() < before]
    return [(m.end(), _value_end(ctx, m.end())[0]) for m in found[-6:]]


def _string_of(ctx, a, b, depth=0):
    """The text of a constant String expression, or None."""
    text = ""
    for x, y in _split_top(ctx.nostr[a:b], "+"):
        code = ctx.code[a + x:a + y].strip()
        if len(code) > 1 and code[0] == '"' and code[-1] == '"' and _is_literal(ctx.nostr[a + x:a + y]):
            text += code.strip('"')
        elif depth < 2 and re.match(r"(?:\w+\.)?\w+\Z", code):
            name = code.split(".")[-1]
            values = _assigned(ctx, name, len(ctx.nostr), len(ctx.nostr))
            got = _string_of(ctx, values[0][0], values[0][1], depth + 1) if len(values) == 1 else None
            if got is None:
                return None
            text += got
        else:
            return None
    return text


def _safe(ctx, a, b, depth=0, fragment=True):
    """True when the expression at ctx.nostr[a:b] cannot carry text from outside:
    a literal, a constant, a number, an allowlist lookup or SQL text built by the program."""
    ns = ctx.nostr
    while a < b and ns[a].isspace():
        a += 1
    while b > a and ns[b - 1].isspace():
        b -= 1
    t = ns[a:b]
    if _is_literal(t) or _NUMBER.match(t):
        return True
    if t[0] == "(" and _pairs(ctx).get(a) == b - 1:
        return _safe(ctx, a + 1, b - 1, depth, fragment)
    q = _split_top(t, "?")
    if len(q) == 2:
        rest = _split_top(t[q[1][0]:], ":")
        base = a + q[1][0]
        return len(rest) == 2 and all(_safe(ctx, base + x, base + y, depth, fragment) for x, y in rest)
    plus = _split_top(t, "+")
    if len(plus) > 1:
        return all(_safe(ctx, a + x, a + y, depth, fragment) for x, y in plus)
    if any(len(_split_top(t, op)) > 1 for op in "*/%") or re.search(r"\w\s*-\s*\w", t) and "(" not in t:
        return True         # arithmetic: a number
    if _NUM_EXPR.match(t) or t.startswith(("switch", "String.join")) or _LOOKUP.match(t):
        return True
    call = re.match(r"(?:\w+\.)*(\w+)\s*\(", t)
    if fragment and call and (_FRAGMENT.search(call.group(1)) or re.match(r"quote\w*(?:Ident|Name|Column|Table)", call.group(1))):
        return True         # buildTableName(..), whereClause(..), quoteIdentifier(..)
    if "nCopies" in t or '"?"' in ctx.code[a:b]:
        return True
    if not _DOTTED.match(t):
        return False
    last = re.sub(r"[\s()]", "", t).split(".")[-1]
    if _CONST.match(last) and len(last) > 1:
        return True
    if "." in t and not t.startswith("this") and last in ("sql", "getSql", "column", "getColumn", "clause", "orderBy", "toSql"):
        return True     # sort.sql: an enum constant that carries its own SQL
    if fragment and _FRAGMENT.search(last):
        return True
    if "." in t or depth > 2:
        return False
    if _NUM_TYPE.match(_decl_type(ctx, t, a)):
        return True
    values = _assigned(ctx, t, a)
    return bool(values) and all(_safe(ctx, x, y, depth + 1, fragment) for x, y in values)


def _format_unsafe(ctx, fmt, values, quoted_only=False):
    """fmt and values: slices. True when a %s receives an unsafe value."""
    text = ctx.code[fmt[0]:fmt[1]]
    n = 0
    for m in _FMT_SPEC.finditer(text):
        if m.group(2) in "%n":
            continue
        k = int(m.group(1)) - 1 if m.group(1) else n
        n += 1
        if m.group(2) not in "sS" or k >= len(values):
            continue
        quoted = bool(_IN_QUOTES.search(text[:m.start()]))
        if (quoted or not quoted_only) and not _safe(ctx, values[k][0], values[k][1], 0, not quoted):
            return True
    return False


def _unsafe_text(ctx, a, b, slots_only=False):
    """True when the String expression at [a:b] splices an unsafe value into its literals.

    slots_only: count only a value inside quotes or after ORDER BY (used for fragments of SQL)."""
    ns, code = ctx.nostr, ctx.code
    before, literal = "", False
    parts = _split_top(ns[a:b], "+")
    if len(parts) == 1:
        m = _FORMAT.match(ns, a, b)
        pairs = _pairs(ctx)
        if m:
            args = _args(ctx, m.end() - 1, pairs.get(m.end() - 1, b))
            if args and not ns[args[0][0]:args[0][1]].strip().startswith('"') and len(args) > 1:
                args = args[1:]     # the Locale
            return bool(args) and '"' in ns[args[0][0]:args[0][1]] and _format_unsafe(ctx, args[0], args[1:])
        m = _FORMATTED.match(ns, a, b)
        if m:
            op = m.end() - 1
            return _format_unsafe(ctx, (a, op), _args(ctx, op, pairs.get(op, b)))
        return False
    for x, y in parts:
        x, y = a + x, a + y
        if _is_literal(ns[x:y]):
            before = code[x:y].strip().strip('"')
            literal = True
            continue
        if _FORMAT.match(ns, x, y) or _FORMATTED.match(ns, x, y):
            if _unsafe_text(ctx, x, y):
                return True
        else:
            quoted = bool(_IN_QUOTES.search(before))
            slot = quoted and _QUOTE_SLOT.search(before) or _ORDER_SLOT.search(before)
            if (slot or not slots_only) and (literal or '"' in ns[y:b]) and not _safe(ctx, x, y, 0, not quoted):
                return True
        before = ""
    return False


_DECL = re.compile(
    r"(?:^|[;{}])[ \t]*(?:@\w+(?:\([^()\n]{0,80}\))?\s{0,40})*"
    r"(?:(?:public|protected|private|static|final|synchronized|default)\s+)*"
    r"([A-Za-z_][\w.]*(?:<[^;{}()=\n]{0,120}>)?(?:\[\])*)[ \t]+(\w+)[ \t]*\(",
    re.M,
)
_AFTER_PARAMS = re.compile(r"(?:(?<!\s)\s*)?(?:throws\s+[\w.,\s]{1,200})?\{")


def _make_methods(ctx):
    out, pairs = [], _pairs(ctx)
    for m in _DECL.finditer(ctx.nostr):
        if m.group(1) in ("return", "new", "else", "throw", "case", "assert"):
            continue
        op = m.end() - 1
        cl = pairs.get(op)
        body = _AFTER_PARAMS.match(ctx.nostr, cl + 1) if cl is not None else None
        end = pairs.get(body.end() - 1) if body else None
        if end is not None:
            out.append((m.group(1), m.group(2), op, cl, body.end() - 1, end))
    return out


def _methods(ctx):
    """[(return type, name, "(", ")", "{", "}")] of the methods with a body."""
    return _cached(ctx, "methods", _make_methods)


def _method_at(ctx, off):
    best = None
    for m in _methods(ctx):
        if m[4] < off < m[5]:
            best = m
    return best


_LOOP = re.compile(r"\b(for|while)\s*\(")
_LAMBDA = re.compile(r"\.\s*(forEach|forEachOrdered|map|flatMap|mapToObj|peek)\s*\(\s*(?:\w+|\([^()\n]{0,60}\))\s*->\s*")
_STREAM = re.compile(r"\b(?:stream|parallelStream|IntStream|Stream|LongStream)\b")
_BATCHED = re.compile(
    r"(?i)partition|chunk|batches|pages\b|page\w*\s*[=!.<+]|hasNextPage|attempt|retr(?:y|ies)|\b(?:List|Collection|Set|Page|Slice|Iterable)\s*<[^:;]*:"
    r"|\+=\s*(?!1\b)|migration|statement|stmt|shard"
)


def _make_loops(ctx):
    out, ns, pairs = [], ctx.nostr, _pairs(ctx)
    for m in _LOOP.finditer(ns):
        cl = pairs.get(m.end() - 1)
        if cl is None:
            continue
        head = ns[m.end():cl]
        body = re.compile(r"\s*").match(ns, cl + 1).end()
        end = pairs.get(body) if ns[body:body + 1] == "{" else ns.find(";", body, body + 600)
        if end is None or end <= body:
            continue
        per_item = m.group(1) == "for" or re.search(r"\.\s*(?:hasNext\w*|next|readLine)\s*\(", head)
        out.append((body, end, bool(per_item and not _BATCHED.search(head))))
    for m in _LAMBDA.finditer(ns):
        cl = pairs.get(ns.find("(", m.start(1)))
        if cl is None:
            continue
        chain = re.split(r"[;{}]", ns[max(0, m.start() - 500):m.start()])[-1]
        if m.group(1).startswith("forEach") or _STREAM.search(chain):
            out.append((m.end(), cl, not _BATCHED.search(chain)))
    return out


def _in_loops(ctx, rx, per_item=True):
    """Offsets where rx matches in the body of a loop over single items."""
    seen, budget = set(), 400000
    for a, b, single in _cached(ctx, "loops", _make_loops):
        if per_item and not single:
            continue
        budget -= b - a
        if budget < 0:
            return
        for m in rx.finditer(ctx.nostr, a, b):
            if m.start() not in seen:
                seen.add(m.start())
                yield m


_REQUEST_VALUE = re.compile(r"\.\s*(?:getParameter|getHeader|getQueryString|getPathInfo)\s*\(")
_REQUEST_VAR = re.compile(r"\b(\w+)\s*=\s*\w+\s*\.\s*(?:getParameter|getHeader|getQueryString|getPathInfo)\s*\([^()\n]*\)\s*;")
_REQUEST_PARAM = re.compile(
    r"@(?:RequestParam|PathVariable|RequestHeader|QueryParam|PathParam)\b(?:\s*\([^()]{0,160}\))?\s*(?:final\s+)?"
    r"(?:@\w+(?:\([^()]{0,80}\))?\s*){0,4}String\s+(\w+)"
)


def _request_vars(ctx, method=None):
    """Names that hold an unchecked request string (in one method, or in the whole file)."""
    a, b = (method[2], method[5]) if method else (0, len(ctx.nostr))
    return set(m.group(1) for m in _REQUEST_VAR.finditer(ctx.nostr, a, b)) \
        | set(m.group(1) for m in _REQUEST_PARAM.finditer(ctx.nostr, a, b))


def _uses(names, text):
    return any(re.search(r"(?<![\w.])%s(?!\w)" % re.escape(n), text) for n in names)


# --- S1 --------------------------------------------------------------------

_SQL_CALL = re.compile(
    r"\.\s*(createQuery|createNativeQuery|createSQLQuery|createMutationQuery|createSelectionQuery|createNativeMutationQuery"
    r"|prepareStatement|prepareCall|executeQuery|executeUpdate|executeLargeUpdate|queryForObject|queryForList|queryForMap"
    r"|queryForRowSet|queryForStream|execute|addBatch|batchUpdate|query|update|sql|fetch|createUpdate)[ \t]*\("
)
_SQL_ONLY = re.compile(r"(?:create\w*Query|prepare\w+|executeQuery|executeUpdate|executeLargeUpdate|queryFor\w+)\Z")
_SQL_ASSIGN = re.compile(r"(?:\w\s*=|\breturn\b)\s*(?=(?:String\s*\.\s*format\s*\(\s*)?\"{1,3}\s*" + _SQL_HEAD + ")")
_FRAGMENT_ADD = re.compile(r"\w\s*\+=\s*(?=[^;\n]{0,300}\")")
_APPEND = re.compile(r"\.\s*append\s*\(")


def sql_concat(ctx):
    """S1: an unsafe value inside SQL / JPQL text: in the call, in a variable, or appended."""
    ns, code = ctx.nostr, ctx.code
    lines = set()
    for m_start, op, cl in _calls(ctx, _SQL_CALL):
        args = _args(ctx, op, cl)
        if not args:
            continue
        a, b = args[0]
        name = re.search(r"\w+", ns[m_start:op]).group()
        first = code[a:b].strip()
        text = re.sub(r"^String\s*\.\s*format\s*\(\s*", "", first)
        if (_SQL_ONLY.match(name) and '"' in first or _is_sql(text)) and _unsafe_text(ctx, a, b):
            lines.add(ctx.line_of(m_start + ns[m_start:op].find(name)))
    for m in _SQL_ASSIGN.finditer(code):
        if ns[m.start()] == " ":
            continue        # inside a string literal
        a = m.end()
        b, end = _value_end(ctx, a)
        text = re.sub(r"^String\s*\.\s*format\s*\(\s*", "", code[a:b])
        if end == ";" and _is_sql(text) and _unsafe_text(ctx, a, b):
            lines.add(ctx.line_of(m.start()))
    if re.search(_SQL_HEAD + r"|\b(?:from|FROM)\s+\w", code):
        adds = [(m.start(), m.end(), None) for m in _FRAGMENT_ADD.finditer(ns)]
        adds += [(s, op + 1, cl) for s, op, cl in _calls(ctx, _APPEND, 2000)]
        for start, a, b in adds:
            if b is None:
                b = ns.find(";", a, a + 2000)
                if b < 0:
                    continue
            literal = code[a:b]
            if not (_SQL_WORD.search(literal) or _ORDER_SLOT.search(literal.strip().strip('"'))):
                continue
            if _unsafe_text(ctx, a, b, True):
                lines.add(ctx.line_of(start))
                continue
            only = literal.strip()
            if b < len(ns) and ns[b] == ")" and _is_literal(ns[a:b]) and \
                    (_QUOTE_SLOT.search(only.strip('"')) or _ORDER_SLOT.search(only.strip('"'))):
                nxt = _APPEND.match(ns, re.compile(r"\s*").match(ns, b + 1).end())
                close = _pairs(ctx).get(nxt.end() - 1) if nxt else None
                if close is not None and not _safe(ctx, nxt.end(), close, 0, False):
                    lines.add(ctx.line_of(start))
    for line in sorted(lines):
        yield line, None


_MYBATIS = re.compile(r"\$\{\s*([A-Za-z_][\w.\[\]]{0,80})\s*(?:,[^{}\n]{0,60})?\}")
_MYBATIS_SQL = re.compile(r"@(?:Select|Update|Insert|Delete)\s*\(")


def mybatis_dollar(ctx):
    """S1: ${x} in mapper XML or in a MyBatis annotation; not a <property> of an <include>."""
    fixed = set(re.findall(r"<property\s+name\s*=\s*\"(\w+)\"", ctx.code)) if ctx.lang == "xml" else set()
    if ctx.lang == "xml":
        spans = [(0, len(ctx.code))]
    else:
        spans = [(op, cl) for _, op, cl in _calls(ctx, _MYBATIS_SQL)]
    for a, b in spans:
        for m in _MYBATIS.finditer(ctx.code, a, b):
            if m.group(1) not in fixed and not m.group(1).startswith("ew."):
                yield ctx.line_of(m.start()), None


_EXEC = re.compile(r"\b(?:Runtime\s*\.\s*getRuntime\s*\(\s*\)|rt|runtime)\s*\.\s*exec\s*\(")
_BUILDER = re.compile(r"\bnew\s+ProcessBuilder\s*\(|\.\s*command\s*\(")
_LIST = re.compile(r"(?:(?<!\s)\s*)?(?:(?:java\.util\.)?(?:List\s*\.\s*of|Arrays\s*\.\s*asList)\s*(\()|new\s+String\s*\[\s*\]\s*(\{))")
_SHELL = re.compile(r"\"(?:/usr)?(?:/bin/)?(?:(?:ba|z|da|k|a)?sh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh)\"\Z", re.I)
_SHELL_FLAG = re.compile(r"\"(?:-\w*c|/[ck]|-command)\"\Z", re.I)


def _commands(ctx):
    """(offset, kind, slice): kind "text" = one command string, "shell" = the script given to a shell."""
    has_builder = "ProcessBuilder" in ctx.nostr
    for rx in (_EXEC, _BUILDER):
        for start, op, cl in _calls(ctx, rx):
            if rx is _BUILDER and not has_builder:
                continue
            args = _args(ctx, op, cl)
            m = _LIST.match(ctx.nostr, op + 1, cl)
            if m:
                inner = m.end() - 1
                args = _args(ctx, inner, _pairs(ctx).get(inner, cl))
            elif rx is _EXEC and args:
                yield start, "text", args[0]
                continue
            if len(args) > 2 and _SHELL.match(ctx.code[args[0][0]:args[0][1]].strip()) \
                    and _SHELL_FLAG.match(ctx.code[args[1][0]:args[1][1]].strip()):
                yield start, "shell", args[2]


def _is_built(ctx, a, b):
    """True for "cmd " + x, String.format(..., x), or a variable that holds one."""
    if _unsafe_text(ctx, a, b):
        return True
    name = ctx.nostr[a:b].strip()
    return bool(re.match(r"\w+\Z", name)) and any(_unsafe_text(ctx, x, y) for x, y in _assigned(ctx, name, a))


def exec_built_command(ctx):
    """S1: a command line glued together from data."""
    for start, kind, (a, b) in _commands(ctx):
        if _is_built(ctx, a, b):
            yield ctx.line_of(start), "Shell script text built from data: command injection" if kind == "shell" else None


def shell_nonliteral(ctx):
    """S1: a shell runs a string that is not a constant."""
    for start, kind, (a, b) in _commands(ctx):
        if kind == "shell" and not _safe(ctx, a, b, 0, False) and not _is_built(ctx, a, b):
            yield ctx.line_of(start), None


_EVAL = (
    (r"\bexpression\.(?:spel|Expression)|\bSpelExpressionParser\b|\bExpressionParser\b", re.compile(r"\.\s*parse(?:Expression|Raw)\s*\("), "SpEL parseExpression()"),
    (r"\bScriptEngine\b", re.compile(r"\.\s*eval\s*\("), "ScriptEngine.eval()"),
    (r"\bGroovyShell\b", re.compile(r"\.\s*(?:evaluate|parse)\s*\("), "GroovyShell"),
    (r"\bimport\s+org\.mvel2\b", re.compile(r"\bMVEL\s*\.\s*(?:eval\w*|compileExpression|executeExpression)\s*\("), "MVEL"),
    (r"\bimport\s+(?:static\s+)?ognl\b", re.compile(r"\bOgnl\s*\.\s*(?:getValue|parseExpression)\s*\("), "OGNL"),
)


def expression_eval(ctx):
    """S1: an expression language runs a string that is not a constant.

    Skipped: aspects that read the expression from an annotation, and SimpleEvaluationContext."""
    if ctx.has(r"\b(?:ProceedingJoinPoint|MethodBasedEvaluationContext|SimpleEvaluationContext|TemplateParserContext)\b"):
        return
    for present, rx, what in _EVAL:
        if not ctx.has(present):
            continue
        for start, op, cl in _calls(ctx, rx):
            args = _args(ctx, op, cl)
            if not args or re.search(r"Reader\b|\bPath\b|getResource|\bnew\s+File\b", ctx.nostr[args[0][0]:args[0][1]]):
                continue
            if not _safe(ctx, args[0][0], args[0][1], 0, False):
                yield ctx.line_of(ctx.nostr.find(".", start)), "%s runs a string that is not a constant: code injection" % what


# --- S3 --------------------------------------------------------------------

_WRITER = re.compile(r"(?:\bgetWriter\s*\(\s*\)|\b(?:out|writer|pw|w))\s*(?:\.\s*append\s*\([^()\n]{0,120}\)\s*)?\.\s*(?:write|print|println|append|printf|format)\s*\(")
_ENCODED = re.compile(r"(?i)\b(?:encode\w*|escape\w*|sanitize\w*|html_?escape\w*|clean)\s*\(|\bEncode\s*\.|\bparse(?:Int|Long)\s*\(")


def writer_xss(ctx):
    """S3: a request value written to the servlet response without encoding."""
    if not ctx.has(r"\bgetWriter\s*\(") or ctx.has(r"application/(?:problem\+)?json|text/(?:plain|csv)|APPLICATION_JSON"):
        return
    names = _request_vars(ctx)
    for start, op, cl in _calls(ctx, _WRITER):
        text = ctx.nostr[op:cl]
        if (_REQUEST_VALUE.search(text) or _uses(names, text)) and not _ENCODED.search(text):
            yield ctx.line_of(op), None


# --- S4 --------------------------------------------------------------------

_DEFAULT_TYPING = re.compile(r"\.\s*(?:enableDefaultTyping|activateDefaultTyping(?:AsProperty)?)\s*\(")
_CLASS_TYPING = re.compile(r"@JsonTypeInfo\s*\([^()]{0,300}\bId\s*\.\s*(?:CLASS|MINIMAL_CLASS)\b")
_XML_DECODER = re.compile(r"\bnew\s+(?:java\.beans\.)?XMLDecoder\s*\(")


def unsafe_deserializer(ctx):
    """S4: Jackson class-name typing, XMLDecoder, XStream without allowTypes."""
    ns = ctx.nostr
    narrow = ctx.has(r"\.\s*allowIf(?:SubType|BaseType)\s*\(\s*(?:\"[\w.]+\"|(?!Object\b)\w+\.class)")
    if not narrow:
        for m in _DEFAULT_TYPING.finditer(ns):
            yield ctx.line_of(m.end()), "Jackson default typing: the JSON names the class to instantiate (gadget chains)"
    for m in _CLASS_TYPING.finditer(ns):
        yield ctx.line_of(m.start()), "@JsonTypeInfo with a class name: the JSON chooses the class to instantiate"
    for m in _XML_DECODER.finditer(ns):
        yield ctx.line_of(m.start()), "XMLDecoder runs the method calls that the XML describes"
    if ctx.has(r"\bnew\s+XStream\s*\(") and not ctx.has(r"\.\s*(?:allowTypes\w*|allowTypeHierarchy|addPermission)\s*\("):
        for m in re.finditer(r"\.\s*fromXML\s*\(", ns):
            yield ctx.line_of(m.start()), "XStream.fromXML() without allowTypes: remote code execution before 1.4.18"


_XML_FACTORY = re.compile(
    r"\b(DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactory|SchemaFactory)\s*\.\s*new(?:Default)?(?:NS)?(?:Instance|Factory)\s*\("
    r"|\bnew\s+(SAXBuilder|SAXReader)\s*\(|\b(XMLReaderFactory)\s*\.\s*createXMLReader\s*\("
)


def xxe_factory(ctx):
    """S4: an XML parser that reads input in a file with no hardening call."""
    parses = ctx.has(r"\.\s*(?:parse|unmarshal)\s*\(")
    makes = ctx.has(r"\.\s*newDocument\s*\(")
    source = ctx.has(r"\b(?:StreamSource|SAXSource)\s*\(")
    for m in _XML_FACTORY.finditer(ctx.nostr):
        kind = m.group(1) or m.group(2) or m.group(3)
        if kind == "TransformerFactory" and not source:
            continue        # it only writes a DOM that the program built
        if kind == "SchemaFactory" and not (source and ctx.has(r"\.\s*validate\s*\(")):
            continue
        if kind == "DocumentBuilderFactory" and makes and not parses:
            continue
        yield ctx.line_of(m.start()), None


# --- S5, S6 ----------------------------------------------------------------

_CLIENT_NAME = re.compile(r"\b(?:getOriginalFilename|getSubmittedFileName)\s*\(\s*\)")
_PATH_BUILD = re.compile(
    r"\bnew\s+(?:java\.io\.)?(?:File|FileInputStream|FileOutputStream|FileSystemResource|FileReader|FileWriter)\s*\("
    r"|\b(?:Paths\s*\.\s*get|Path\s*\.\s*of)\s*\(|(?:\)|\b(?!\w*(?:[rR]esolver|[sS]ervice)\b)\w+)\s*\.\s*resolve\s*\("
)
_BASENAME = re.compile(r"\bgetFileName\s*\(|\bFilenameUtils\s*\.|(?i:extension|getExt|sanitize|safeName|slug|uuid)\w*\s*\(|\.\s*replaceAll\s*\(")
_CONTAINED = re.compile(
    r"\.\s*startsWith\s*\(|\bgetParent\s*\(\s*\)\s*\.\s*equals|\.\s*matches\s*\(|\bcontains\s*\(\s*\"\.\.\"|\bUUID\s*\.\s*fromString"
    r"|(?i:\b(?:validate|check|assert|ensure|safe|allowed)\w*)\s*\("
)


def _path_uses(ctx, names, direct, a, b):
    """Offsets of path-building calls between a and b that receive one of the names, or the direct call."""
    files = ctx.has(r"\b(?:Paths?|Files|toPath|FileSystemResource|UrlResource)\b")
    for start, op, cl in _cached(ctx, "paths", lambda c: list(_calls(c, _PATH_BUILD, 600))):
        if not files and ctx.nostr[start:op].rstrip().endswith("resolve"):
            continue        # DNS, templates, locales
        if a <= start < b:
            text = ctx.nostr[op + 1:cl]
            if (_uses(names, text) or direct is not None and direct.search(text)) and not _BASENAME.search(text):
                yield start


def upload_name_in_path(ctx):
    """S5: the client's file name decides where the upload is stored."""
    names = set()
    for m in re.finditer(r"\b(\w+)\s*=(?!=)([^;{}]{0,200})", ctx.nostr):
        if _CLIENT_NAME.search(m.group(2)) and not _BASENAME.search(m.group(2)):
            names.add(m.group(1))
    if not names and _CLIENT_NAME.search(ctx.nostr) is None:
        return
    last = 0
    for start in _path_uses(ctx, names, _CLIENT_NAME, 0, len(ctx.nostr)):
        line = ctx.line_of(start)
        method = _method_at(ctx, start)
        a, b = (method[4], method[5]) if method else (max(0, start - 600), start + 600)
        if line != last and not _CONTAINED.search(ctx.code, a, b):
            last = line
            yield line, None


_ENTRY = re.compile(r"\b(?:ZipEntry|JarEntry|ZipArchiveEntry|TarArchiveEntry|ArchiveEntry)\s+(\w+)\b")


def zip_slip(ctx):
    """S5: the name of an archive entry is joined to a path without a containment check."""
    entries = set(_ENTRY.findall(ctx.nostr))
    if not entries:
        return
    call = re.compile(r"\b(?:%s)\s*\.\s*getName\s*\(\s*\)" % "|".join(sorted(re.escape(e) for e in entries)))
    names = set()
    for m in re.finditer(r"\b(\w+)\s*=(?!=)([^;{}]{0,200})", ctx.nostr):
        if call.search(m.group(2)) and not _BASENAME.search(m.group(2)) and not _PATH_BUILD.search(m.group(2)):
            names.add(m.group(1))
    for start in _path_uses(ctx, names, call, 0, len(ctx.nostr)):
        if not _CONTAINED.search(ctx.code, max(0, start - 500), start + 900):
            yield ctx.line_of(start), None


def path_from_request(ctx):
    """S5: a request string becomes part of a path and the method has no containment check."""
    if not _request_vars(ctx) and _REQUEST_VALUE.search(ctx.nostr) is None:
        return
    for method in _methods(ctx):
        names = _request_vars(ctx, method)
        if _CONTAINED.search(ctx.code, method[4], method[5]):
            continue
        for start in _path_uses(ctx, names, _REQUEST_VALUE, method[4], method[5]):
            yield ctx.line_of(start), None
    if not _methods(ctx) and _CONTAINED.search(ctx.code) is None:
        for start in _path_uses(ctx, _request_vars(ctx), _REQUEST_VALUE, 0, len(ctx.nostr)):
            yield ctx.line_of(start), None


_NEW_URL = re.compile(r"\bnew\s+(?:java\.net\.)?UR[LI]\s*\(|\bURI\s*\.\s*create\s*\(")
_URL_OPENED = re.compile(r"(?:(?<!\s)\s*)?(?:\)\s*)?(?:\.\s*toURL\s*\(\s*\)\s*)?\.\s*(?:openStream|openConnection|getContent)\s*\(")


def url_open(ctx):
    """S6: new URL(x).openStream() on a value that is not fixed by the program."""
    ns = ctx.nostr
    if ctx.has(r"\bstatic\s+void\s+main\s*\(") or not ctx.has(r"\b(?:openStream|openConnection|getContent)\s*\(") \
            or ctx.has(r"\.\s*get(?:Host|Protocol|Scheme)\s*\(\s*\)"):
        return
    for start, op, cl in _calls(ctx, _NEW_URL):
        args = _args(ctx, op, cl)
        if len(args) != 1 or _safe(ctx, args[0][0], args[0][1], 0, False):
            continue
        a, b = args[0]
        if len(_split_top(ns[a:b], "+")) > 1:
            continue        # "https://api.example.com/" + id: the host is fixed
        name = ns[a:b].strip()
        if re.match(r"\w+\Z", name) and any(len(_split_top(ns[x:y], "+")) > 1 for x, y in _assigned(ctx, name, a)):
            continue
        var = re.search(r"\b(\w+)\s*=\s*\Z", ns[max(0, start - 80):start])
        later = var and re.compile(r"\b%s\s*\.\s*(?:openStream|openConnection)\s*\(" % var.group(1)).search(ns, cl, cl + 1500)
        if _URL_OPENED.match(ns, cl + 1) or later:
            yield ctx.line_of(start), None


# --- S7 --------------------------------------------------------------------

_PERMIT_ALL = re.compile(
    r"\.\s*(?:any(?:Request|Exchange)\s*\(\s*\)"
    r"|(?:requestMatchers|antMatchers|mvcMatchers|pathMatchers)\s*\(\s*\"/\*\*\"\s*\))\s*\.\s*permitAll\s*\(\s*\)"
)


def permit_all(ctx):
    """S7: the catch-all rule lets everybody in; a chain limited by securityMatcher() may do that."""
    for m in _PERMIT_ALL.finditer(ctx.code):
        if ctx.nostr[m.start()] == "." and not re.search(r"\bsecurityMatchers?\s*\(", ctx.nostr[max(0, m.start() - 500):m.start()]):
            yield ctx.line_of(m.start()), None


_JWT_UNSIGNED = re.compile(
    r"\.\s*(?:parseUnsecuredClaims|parseUnsecuredContent|parseClaimsJwt|parsePlaintextJwt|unsecured)\s*\(|\bAlgorithm\s*\.\s*none\s*\("
)
_JWT_DECODE = re.compile(r"\bJWT\s*\.\s*decode\s*\(|\b(?:SignedJWT|JWTParser)\s*\.\s*parse\s*\(")
_JWT_PART = re.compile(r"\.\s*decode\s*\(\s*\w+(?:\s*\.\s*split\s*\(\s*\"\\\\\.\"[^()\n]{0,12}\))?\s*\[\s*1\s*\]")
_JWT_HARMLESS = re.compile(r"(?:(?<!\s)\s*)?\.\s*(?:getKeyId|getHeader\w*|getExpiresAt\w*|getAlgorithm|getIssuer)\s*\(")


def jwt_unverified(ctx):
    """S7: claims read from a token whose signature nobody checked."""
    for m in _JWT_UNSIGNED.finditer(ctx.nostr):
        yield ctx.line_of(m.end()), None
    if ctx.has(r"\.\s*verify\s*\(|\bJWT\s*\.\s*require\s*\(|\bJWTProcessor\b|\bJwtDecoder\b|\bverifyWith\s*\(|\bMac\s*\.\s*getInstance"):
        return
    for start, op, cl in _calls(ctx, _JWT_DECODE):
        if not _JWT_HARMLESS.match(ctx.nostr, cl + 1):
            yield ctx.line_of(start), None
    if ctx.has(r"(?i)jwt|token|claims") and "split" in ctx.nostr:
        for m in _JWT_PART.finditer(ctx.code):
            if re.search(r"split\w*\s*\(\s*(?:\"(?:\\\\\.|\[\.\])\"|'\.')", ctx.code[max(0, m.start() - 600):m.end()]):
                yield ctx.line_of(m.start()), None


# --- S10 -------------------------------------------------------------------

_CIPHER = re.compile(r"\bCipher\s*\.\s*getInstance\s*\(")
_IV_SPEC = re.compile(r"\bnew\s+(IvParameterSpec|GCMParameterSpec)\s*\(")
_FIXED_BYTES = re.compile(r"new\s+byte\s*\[\s*(?:\w+\s*\]|\]\s*\{)|\{|(?:\"[ ]*\"|[A-Z][A-Z0-9_]*)\s*\.\s*getBytes\s*\(")


def weak_cipher(ctx):
    """S10: ECB or a broken cipher, also through a constant; an IV that is always the same."""
    ns = ctx.nostr
    for start, op, cl in _calls(ctx, _CIPHER):
        args = _args(ctx, op, cl)
        name = _string_of(ctx, args[0][0], args[0][1]) if args else None
        if name is not None and _WEAK_TRANSFORMATION.match(name.strip()):
            yield ctx.line_of(start), None
    for start, op, cl in _calls(ctx, _IV_SPEC):
        args = _args(ctx, op, cl)
        k = 1 if "GCM" in ns[start:op] else 0
        if len(args) <= k:
            continue
        a, b = args[k]
        text = ns[a:b].strip()
        fixed = bool(_FIXED_BYTES.match(text))
        if re.match(r"\w+\Z", text):
            values = _assigned(ctx, text, a)
            if values:
                x, y = values[-1]
                fixed = bool(_FIXED_BYTES.match(ns[x:y].strip())) and not _uses([text], ns[y:start])
        if fixed:
            yield ctx.line_of(start), "Constant IV or nonce: the same key and IV pair repeats, which breaks the cipher"


_RANDOM_USE = re.compile(
    r"\bnew\s+(?:java\.util\.)?Random\s*\([^()\n]{0,60}\)\s*\.\s*(?:next\w+|ints|longs)\s*\(|\bMath\s*\.\s*random\s*\("
    r"|\bThreadLocalRandom\s*\.\s*current\s*\(\s*\)\s*\.\s*(?:next\w+|ints|longs)\s*\("
    r"|\bRandomStringUtils\s*\.\s*(?:random\w*|insecure)\s*\(|\bRandomUtils\s*\.\s*next\w+\s*\("
    r"|\b(\w+)\s*\.\s*(?:next(?:Int|Long|Bytes|Double|Float|Gaussian)|ints|longs)\s*\("
)
_RANDOM_VAR = re.compile(r"\bRandom\s+(\w+)\s*(?==(?!\s*new\s+(?:java\.security\.)?SecureRandom|\s*SecureRandom)|[;,)])|\bvar\s+(\w+)\s*=\s*new\s+Random\s*\(")
_TARGET = re.compile(r"\b([A-Za-z_]\w*)\s*(?:\[[^\[\]\n]{0,40}\]\s*)?=(?!=)|\.\s*set([A-Z]\w*)\s*\(")


def random_for_secret(ctx):
    """S10: a predictable generator makes a token, code, password, nonce or key."""
    ns = ctx.nostr
    weak = set(a or b for a, b in _RANDOM_VAR.findall(ns)) - set(re.findall(r"\bSecureRandom\s+(\w+)", ns))
    seen = set()
    for m in _RANDOM_USE.finditer(ns):
        if m.group(1) is not None and m.group(1) not in weak:
            continue
        line = ctx.line_of(m.start())
        if line in seen:
            continue
        head = re.split(r"[;{}]", ns[max(0, m.start() - 400):m.start()])[-1]
        stmt = ctx.code[m.start() - len(head):m.end() + 60]
        shape = bool(_OTP_SHAPE.search(stmt))
        targets = [a or b for a, b in _TARGET.findall(head)]
        hit = any(_is_secret_name(t, shape) for t in targets)
        if not hit and not _PAUSE.search(head):
            method = _method_at(ctx, m.start())
            hit = method is not None and _makes_secret(method[1], shape or bool(_OTP_SHAPE.search(ctx.code, method[4], method[5])))
        if hit:
            seen.add(line)
            yield line, "RandomStringUtils makes a secret: it used java.util.Random before commons-lang3 3.16" \
                if "RandomStringUtils" in m.group() else None


_TRUST_NAME = re.compile(
    r"\b(?:NoopHostnameVerifier|TrustAllStrategy|TrustSelfSignedStrategy|AllowAllHostnameVerifier|ALLOW_ALL_HOSTNAME_VERIFIER"
    r"|InsecureTrustManagerFactory)\b"
)
_TRUST_LAMBDA = re.compile(
    r"(?:[hH]ostnameVerifier\s*\(|\bHostnameVerifier\s+\w+\s*=|\bTrustStrategy\s+\w+\s*=|\bloadTrustMaterial\s*\([^;{}()]{0,80},)"
    r"\s*\([^;{}()]{0,100}\)\s*->\s*(?:true\b|\{\s*return\s+true\s*;)"
)


def tls_trust_all(ctx):
    """S10: certificate or host name verification switched off."""
    for i, line in enumerate(ctx.nostr_lines):
        if _TRUST_NAME.search(line) and not _IMPORT.match(line):
            yield i + 1, None
    for m in _TRUST_LAMBDA.finditer(ctx.nostr):
        yield ctx.line_of(m.start()), "TLS check replaced by a lambda that always returns true"
    for kind, name, op, cl, a, b in _methods(ctx):
        body = ctx.nostr[a + 1:b].strip()
        if name == "checkServerTrusted" and body in ("", "return;"):
            yield ctx.line_of(op), "Empty checkServerTrusted(): every TLS certificate is accepted"
        elif name == "verify" and body == "return true;" and "SSLSession" in ctx.nostr[op:cl]:
            yield ctx.line_of(op), "HostnameVerifier.verify() always returns true: no TLS host name check"


_EQUALS = re.compile(r"\bArrays\s*\.\s*equals\s*\(|(?<![\w.])((?:\w+(?:\(\))?\.){0,4}\w+(?:\(\))?)\s*\.\s*equals(?:IgnoreCase)?\s*\(")
_AUTH_FILE = r"(?i)hmac|\bMac\b|getHeader|@RequestHeader|webhook|expected_?sig|api_?key|x-[\w-]*(?:signature|token|key)"


def _compared_secret(name):
    words = _words(name)
    return bool(words) and not name.isupper() and (
        words[-1] in ("signature", "hmac", "mac", "sig") or tuple(words[-2:]) == ("api", "key")
        or (words[-1] == "token" and len(words) > 1 and words[-2] in ("csrf", "api", "reset", "expected", "stored", "secret", "webhook"))
    )


def secret_equals(ctx):
    """S10: a MAC, signature or key compared with equals(), which stops at the first difference."""
    if not ctx.has(_AUTH_FILE):
        return
    ns = ctx.nostr
    for start, op, cl in _calls(ctx, _EQUALS, 300):
        args = _args(ctx, op, cl)
        m = _EQUALS.match(ns, start)
        sides = [m.group(1)] if m.group(1) else []
        sides += [ns[a:b].strip() for a, b in args]
        if len(sides) != 2 or any('"' in s and "(" not in s for s in sides) or ns[:start].endswith('"'):
            continue
        last = [re.sub(r"\([^()]*\)\s*\Z", "", s).split(".")[-1].strip() for s in sides]
        if any(_CONST.match(x) for x in last) or all(s.endswith("getSignature()") for s in sides):
            continue
        if any(_compared_secret(x) for x in last):
            yield ctx.line_of(start), None


# --- S11 -------------------------------------------------------------------

_LOG = re.compile(r"\b_?(?:log|logger|LOG|LOGGER)\s*\.\s*(?:trace|debug|info|warn|error)\s*\(|\bSystem\s*\.\s*(?:out|err)\s*\.\s*print(?:ln|f)?\s*\(")


def log_secret(ctx):
    """S11: the value of a password, token or key goes to a log."""
    for start, op, cl in _calls(ctx, _LOG, 1500):
        if _logs_secret(ctx.nostr[op + 1:cl]):
            yield ctx.line_of(start), None


# --- S15, S16 --------------------------------------------------------------

_CORS_BORDER = re.compile(r"\baddMapping\s*\(|\bnew\s+CorsConfiguration\s*\(|\bnew\s+CorsRegistration\s*\(")
_CORS_ANY = re.compile(r"\b(?:set|add)?[aA]llowedOrigin(?:Pattern)?s?\s*\(\s*(?:[\w.]+\s*\(\s*)?\"\*\"")
_CORS_CREDENTIALS = re.compile(r"\b(?:setA|a)llowCredentials\s*\(\s*(?:true|Boolean\.TRUE)\s*\)")
_CROSS_ORIGIN = re.compile(r"@CrossOrigin\s*\(")


def cors_credentials(ctx):
    """S15: any origin plus cookies, in the same mapping or configuration object."""
    code = ctx.code
    borders = [m.start() for m in _CORS_BORDER.finditer(code)]

    def part(off):
        return sum(1 for b in borders if b <= off)

    with_cookies = set(part(m.start()) for m in _CORS_CREDENTIALS.finditer(code)) if ctx.has(_CORS_ANY.pattern) else ()
    for m in _CORS_ANY.finditer(code) if with_cookies else ():
        if part(m.start()) in with_cookies:
            yield ctx.line_of(m.start()), None
    for start, op, cl in _calls(ctx, _CROSS_ORIGIN, 800):
        text = code[op:cl]
        if re.search(r"allowCredentials\s*=\s*\"true\"", text) and re.search(r"(?:origins|originPatterns|value)\s*=\s*\{?\s*\"\*\"", text):
            yield ctx.line_of(start), None


_CSRF_OFF = re.compile(
    r"\.\s*csrf\s*\(\s*(?:\)\s*\.\s*disable\s*\(\s*\)|[\w.<>]+\s*::\s*disable\s*\)"
    r"|(\w+)\s*->\s*\{?\s*\w+\s*\.\s*disable\s*\(\s*\))"
)


def csrf_disabled(ctx):
    """S15: CSRF off in a configuration that does not declare itself stateless."""
    if ctx.has(r"\bSTATELESS\b") and not ctx.has(r"\b(?:formLogin|httpBasic|rememberMe|oauth2Login)\s*\((?!\s*[\w.<>]+\s*::\s*disable|\s*\w+\s*->\s*\w+\s*\.\s*disable)"):
        return
    for m in _CSRF_OFF.finditer(ctx.nostr):
        yield ctx.line_of(ctx.nostr.find("csrf", m.start())), None


_REDIRECT_TEXT = re.compile(r"\"redirect:\"\s*\+\s*")
_SEND_REDIRECT = re.compile(r"\.\s*sendRedirect\s*\(")
_REDIRECT_NAME = re.compile(r"(?i)(?:return|redirect|next|target|continue|callback|back|dest|destination|goto|forward)(?:_?(?:url|uri|to|path|page))?\Z")


def open_redirect(ctx):
    """S15: the redirect target comes from the request."""
    ns = ctx.nostr
    names = _request_vars(ctx)
    spots = [(s, op + 1, cl) for s, op, cl in _calls(ctx, _SEND_REDIRECT)]
    for m in _REDIRECT_TEXT.finditer(ctx.code):
        if ns[m.start()] == '"':
            end = re.compile(r"[;,)\n]|\Z").search(ns, m.end()).start()
            if ns[end:end + 1] == ")" and "(" in ns[m.end():end]:
                end += 1
            spots.append((m.start(), m.end(), end))
    for start, a, b in spots:
        text = ns[a:b].strip()
        name = text if re.match(r"\w+\Z", text) else None
        if name is None:
            if not (_REQUEST_VALUE.search(text) and text.count("+") == 0):
                continue
        elif name in names or (_REDIRECT_NAME.match(name) and not _assigned(ctx, name, a) and '"' == ns[start]):
            guard = r"\b%s\b\s*\.\s*(?:startsWith|equals|matches)\b|\b(?:contains(?:Key)?|equals|\w*(?:[aA]llow|[vV]alid|[sS]afe)\w*)\s*\(\s*%s\b" % (name, name)
            if re.search(guard, ns):
                continue
        else:
            continue
        yield ctx.line_of(start), None


_BROAD_CATCH = re.compile(
    r"\bcatch\s*\(\s*(?:final\s+)?[\w.|\s]{0,120}\b(?:Exception|Throwable|RuntimeException|InterruptedException)\b[\w.|\s]{0,120}\)\s*\{"
)


def swallowed(ctx):
    """S16: see _swallowed."""
    return _swallowed(ctx, _BROAD_CATCH)


_RESPONSE_BODY = re.compile(
    r"\.\s*(?:body|entity|sendError)\s*\(|\bnew\s+ResponseEntity\s*(?:<[^()\n]{0,60}>)?\s*\(|\bgetWriter\s*\(\s*\)\s*\.\s*(?:write|print|println)\s*\("
)
_EX_TEXT = re.compile(r"\b(\w+)\s*\.\s*(?:getMessage|getLocalizedMessage|getStackTrace|toString)\s*\(\s*\)")
_EX_NAME = re.compile(r"\A(?:e|ex|exc|t|th|err|cause|\w*[eE]xception|throwable)\Z")
_INTERNAL_EX = re.compile(r"\A(?:Exception|Throwable|RuntimeException|IOException|SQLException|\w*(?:DataAccess|DataIntegrity|Persistence|Hibernate|NullPointer)\w*|)\Z")


def exception_text(ctx):
    """S16: the message of an unexpected exception is sent to the client."""
    for start, op, cl in _calls(ctx, _RESPONSE_BODY, 1500):
        for m in _EX_TEXT.finditer(ctx.nostr, op, cl):
            if _EX_NAME.match(m.group(1)) and _INTERNAL_EX.match(_decl_type(ctx, m.group(1), start)):
                yield ctx.line_of(start + 1), None
                break


# --- S19 -------------------------------------------------------------------

_ACTUATOR_KEY = re.compile(r"^\s*management\.endpoints\.web\.exposure\.include\s*[:=]\s*(.*)$")
_YAML_INCLUDE = re.compile(r"^(\s*)include\s*:\s*(.*)$")
_STAR = re.compile(r"\A[\[\s]*[\"']?\*[\"']?[\]\s]*\Z")


def actuator_all(ctx):
    """S19: every Actuator endpoint is reachable over HTTP."""
    lines = ctx.code_lines
    for i, line in enumerate(lines):
        m = _ACTUATOR_KEY.match(line)
        if m:
            if _STAR.match(m.group(1)):
                yield i + 1, None
            continue
        m = _YAML_INCLUDE.match(line)
        if not m or ctx.lang != "yaml":
            continue
        indent, path, width = len(m.group(1)), [], len(m.group(1))
        for up in lines[max(0, i - 60):i][::-1]:
            s = up.lstrip()
            if s and len(up) - len(s) < width:
                width = len(up) - len(s)
                path.append(s.split(":")[0].strip())
        if ".".join(path[::-1]).endswith("endpoints.web.exposure"):
            value = m.group(2)
            if not value.strip() and i + 1 < len(lines) and lines[i + 1].strip().startswith("-"):
                value = lines[i + 1].strip()[1:]
            if _STAR.match(value) and value.strip() and indent >= 0:
                yield i + 1, None


# --- performance -----------------------------------------------------------

_HEAVY = re.compile(r"\bnew\s+(?:ObjectMapper|JsonMapper|Gson)\s*\(\s*\)|\b(?:Pattern\s*\.\s*compile|new\s+SimpleDateFormat)\s*\(\s*(?:\"[ ]*\"|[A-Z][A-Z0-9_]+)\s*[,)]")
_GROW = re.compile(r"(?<![\w.])(\w+)\s*(?:\+=|=\s*(\w+)\s*\+(?!\+))")


def alloc_in_loop(ctx):
    """P4: the same costly object, or a growing String, once per item."""
    for m in _in_loops(ctx, _HEAVY, False):
        yield ctx.line_of(m.start()), None
    strings = set(re.findall(r"\bString\s+(\w+)\s*=\s*\"", ctx.nostr))
    if strings:
        done = set()
        for m in _in_loops(ctx, _GROW, False):
            end = _value_end(ctx, m.end())[0]
            if m.group(1) in strings - done and m.group(2) in (None, m.group(1)) and not _is_literal(ctx.nostr[m.end():end]):
                done.add(m.group(1))
                yield ctx.line_of(m.start()), "String grown with += in a loop: every pass copies the whole text again"


_DB_NAME = r"(?:\w*(?:Repository|Repo|Dao|DAO)|em|\w*[eE]ntityManager|\w*[jJ]dbcTemplate|\w*[jJ]dbcClient|jdbc|\w*[mM]ongoTemplate)"
_DB_CALL = re.compile(
    r"\b%s\s*\.\s*(?:find(?!AllById\b|\w*In\s*\()\w*|getReferenceById|getById|getOne|get|load|query(?:For\w+)?|count\w*|exists\w*"
    r"|save|saveAndFlush|insert|deleteById|deleteBy\w+|update(?!\w*Builder\b)\w*)\s*\("
    r"|\b\w*Mapper\s*\.\s*(?:select|insert|deleteBy|updateBy)\w*\s*\(" % _DB_NAME
)
_DB_REF = re.compile(
    r"\.\s*(?:forEach|map|flatMap)\s*\(\s*(?:this\s*\.\s*)?%s\s*::\s*(?:find|save|get|delete|exists|count|insert)(?!AllById\b|All\b)\w*\s*\)" % _DB_NAME
)


def query_in_loop(ctx):
    """P6: one round trip per item. The query in the head of the loop is not one."""
    for m in _in_loops(ctx, _DB_CALL):
        yield ctx.line_of(m.start()), None
    for m in _DB_REF.finditer(ctx.nostr):
        chain = re.split(r"[;{}]", ctx.nostr[max(0, m.start() - 500):m.start()])[-1]
        if "forEach" in m.group() or _STREAM.search(chain):
            yield ctx.line_of(m.start()), None


_BLOCK = re.compile(r"\.\s*block(?:First|Last|Optional)?\s*\(")


def reactor_block(ctx):
    """P9: block() in a method that returns Mono or Flux. In a servlet application block() is allowed."""
    for kind, name, op, cl, a, b in _methods(ctx):
        if re.match(r"(?:[\w.]*\.)?(?:Mono|Flux|Publisher)\b", kind):
            for m in _BLOCK.finditer(ctx.nostr, a, b):
                yield ctx.line_of(m.start()), None


_CLIENTS = (
    (re.compile(r"\bnew\s+RestTemplate\s*\(\s*\)"), "new RestTemplate()",
     r"(?i)\w*ConnectTimeout|\w*ReadTimeout|\bsetRequestFactory\b|\bRestTemplateBuilder\b|RequestFactory\b"),
    (re.compile(r"\bRestClient\s*\.\s*create\s*\("), "RestClient.create()", r"(?i)\w*ConnectTimeout|\w*ReadTimeout|RequestFactory\b"),
    (re.compile(r"\bHttpClient\s*\.\s*(?:newHttpClient\s*\(\s*\)|newBuilder\s*\()"), "java.net.http.HttpClient",
     r"\.\s*(?:connectTimeout|timeout|orTimeout)\s*\(|\.\s*get\s*\(\s*\w+\s*,|HttpClientBuilder"),
    (re.compile(r"\bHttpClients\s*\.\s*createDefault\s*\("), "HttpClients.createDefault()", r"(?i)timeout"),
    (re.compile(r"\.\s*openConnection\s*\("), "URLConnection", r"\bextends\s+URL|\bset(?:Connect|Read)Timeout\s*\(|\bJarURLConnection\b"),
)


def http_no_timeout(ctx):
    """P11: an HTTP client in a file that sets no timeout at all."""
    for rx, what, handled in _CLIENTS:
        if rx.search(ctx.nostr) and not ctx.has(handled):
            for m in rx.finditer(ctx.nostr):
                yield ctx.line_of(m.end() - 1), "%s with no timeout set in this file: a stalled server holds the thread" % what


# --- RULES -----------------------------------------------------------------

RULES = [
    # ---------------------------------------------------------------- S1 ---
    {
        "id": "java-sql-concat",
        "rule": "S1",
        "level": "fix",
        "langs": ["java"],
        "check": sql_concat,
        "message": "SQL text built with a value spliced in (+, String.format, append): SQL injection",
        "fix": "bind values: PreparedStatement ?, JdbcClient.param(), JPQL :name with setParameter; take sort columns from an enum or a Map",
        "ref": REF,
        "bad": [
            'stmt.executeQuery("SELECT id, name FROM users WHERE email = \'" + email + "\'");\n',
            'em.createQuery("SELECT o FROM Order o WHERE o.status = \'" + status + "\'");\n',
            'jdbcTemplate.queryForList(String.format("SELECT * FROM items WHERE sku = \'%s\'", sku));\n',
            'jdbc.sql("SELECT * FROM accounts WHERE id = %s".formatted(id)).query().list();\n',
            'String sql = "SELECT id, name FROM users WHERE email = \'" + email + "\'";\nResultSet rs = stmt.executeQuery(sql);\n',
            'List<User> l = jdbcTemplate.query(\n    "SELECT * FROM users WHERE name LIKE \'%" + q + "%\'",\n    mapper);\n',
            'StringBuilder sql = new StringBuilder("SELECT * FROM orders WHERE 1=1");\nif (status != null) {\n    sql.append(" AND status = \'").append(status).append("\'");\n}\n',
            'String sql = "SELECT id FROM t WHERE a = ?";\nif (name != null) sql += " AND name = \'" + name + "\'";\n',
            'Map<String, Object> m = jdbcTemplate.queryForMap("SELECT * FROM users WHERE login = \'" + login + "\'");\n',
            'session.createSQLQuery("SELECT * FROM t WHERE code = \'" + code + "\'").list();\n',
            'String hql = String.format("select u from User u where u.name = \'%s\'", name);\nreturn em.createQuery(hql, User.class).getResultList();\n',
            'client.sql("SELECT * FROM item WHERE name = \'" + name + "\'").fetch().all();\n',
            'String sql = "SELECT id FROM customer ORDER BY " + sortBy + " " + dir;\n',
            'jdbcTemplate.batchUpdate("UPDATE stock SET note = \'" + note + "\' WHERE id = 1");\n',
            'return "SELECT * FROM users WHERE email = \'" + email + "\'";\n',
        ],
        "good": [
            'PreparedStatement ps = conn.prepareStatement("SELECT id FROM users WHERE email = ?");\nps.setString(1, email);\n',
            'em.createQuery("SELECT o FROM Order o WHERE o.status = :status", Order.class).setParameter("status", status);\n',
            'jdbc.sql("SELECT id, name FROM customer " + "WHERE tenant_id = :tenant LIMIT :size").param("tenant", tid);\n',
            'jdbc.sql("SELECT id FROM customer WHERE tenant_id = :t ORDER BY " + sort.sql + " LIMIT :n").param("t", tid);\n',
            'logger.info("Querying user " + email);\n',
            'String sql = "SELECT id FROM users WHERE id IN (" + placeholders + ")";\nPreparedStatement ps = c.prepareStatement(sql);\n',
            'String in = String.join(",", Collections.nCopies(ids.size(), "?"));\nPreparedStatement ps = c.prepareStatement("SELECT id FROM users WHERE id IN (" + in + ")");\n',
            'private static final String TABLE = "users";\nPreparedStatement ps = c.prepareStatement("SELECT " + COLUMNS + " FROM " + TABLE + " WHERE " + Cols.ID + " = ?");\n',
            'String column = SORTS.get(sortKey);\nif (column == null) throw new BadRequest();\nreturn jdbcTemplate.query("SELECT id FROM t ORDER BY " + column + " LIMIT ?", mapper, limit);\n',
            'void f(int limit) throws Exception {\n    ps = c.prepareStatement("SELECT id FROM t ORDER BY id LIMIT " + limit);\n}\n',
            'String sql = String.format("SELECT id FROM %s WHERE id = ?", TABLE);\nPreparedStatement ps = c.prepareStatement(sql);\n',
            'interface R { @Query("SELECT u FROM User u WHERE u.status = \'" + Status.ACTIVE_VALUE + "\' AND u.id = :id")\nUser find(long id); }\n',
            'interface R { @Query("select u from User u " + BASE_FILTER)\nList<User> find(); }\n',
            'log.debug("SELECT * FROM users WHERE id = " + id);\n',
            'String dir = asc ? "ASC" : "DESC";\nPreparedStatement ps = c.prepareStatement("SELECT id FROM t ORDER BY id " + dir);\n',
            'String sql = "SELECT * FROM t WHERE " + String.join(" AND ", conditions);\njdbcTemplate.query(sql, args, mapper);\n',
            'cache.update("where is " + name);\nexecutor.execute(() -> run("select " + x));\n',
            'throw new IllegalStateException("UPDATE of the record from " + name + " failed");\n',
            'String cmd = "DELETE FROM " + buildTableName(dbmd, catalog, schema, table);\nstmt.executeUpdate(cmd);\n',
        ],
    },
    {
        "id": "java-mybatis-dollar",
        "rule": "S1",
        "level": "fix",
        "langs": ["xml", "java"],
        "requires": r"<mapper\s+namespace\s*=|\borg\.apache\.ibatis\b|\bcom\.baomidou\b",
        "check": mybatis_dollar,
        "sample_name": "mappers/UserMapper.xml",
        "message": "MyBatis ${...} pastes raw text into the SQL instead of binding a parameter",
        "fix": "use #{param} to bind values; for a sort column pass an enum constant that holds the column name",
        "ref": REF,
        "bad": [
            '<mapper namespace="com.acme.UserMapper">\n  <select id="find" resultType="User">\n    SELECT * FROM users WHERE name = \'${name}\'\n  </select>\n</mapper>\n',
            '<!DOCTYPE mapper PUBLIC "-//mybatis.org//DTD Mapper 3.0//EN" "http://mybatis.org/dtd/mybatis-3-mapper.dtd">\n<mapper namespace="OrderMapper">\n  <select id="list">SELECT * FROM orders ORDER BY ${sort}</select>\n</mapper>\n',
            '<mapper\n    namespace="a.B">\n<select id="x">SELECT * FROM t WHERE id IN (${ids})</select>\n</mapper>\n',
            '<mapper namespace="a.B">\n<update id="x">UPDATE t SET ${field} = #{v}</update>\n</mapper>\n',
        ],
        "good": [
            '<mapper namespace="com.acme.UserMapper">\n  <select id="find" resultType="User">\n    SELECT * FROM users WHERE name = #{name}\n  </select>\n</mapper>\n',
            '<mapper namespace="com.acme.UserMapper">\n  <!-- never use ${name} here -->\n  <select id="find">SELECT * FROM users WHERE id = #{id}</select>\n</mapper>\n',
            '<project><version>${project.version}</version></project>\n',
            '<mapper namespace="a.B">\n<sql id="cols">${alias}.id, ${alias}.name</sql>\n<select id="x">SELECT <include refid="cols"><property name="alias" value="t1"/></include> FROM t t1</select>\n</mapper>\n',
            '<mapper namespace="a.B">\n<select id="x">SELECT * FROM t ${ew.customSqlSegment}</select>\n</mapper>\n',
            '<beans><property name="url" value="${db.url}"/></beans>\n',
        ],
    },
    {
        "id": "java-exec-shell",
        "rule": "S1",
        "level": "fix",
        "langs": ["java"],
        "check": exec_built_command,
        "message": "Shell command line built from a value (Runtime.exec, sh -c): command injection",
        "fix": "pass separate arguments and no shell: new ProcessBuilder(\"/usr/bin/tool\", \"--\", path.toString())",
        "ref": REF,
        "bad": [
            'Runtime.getRuntime().exec("convert " + src + " " + dst);\n',
            'Runtime.getRuntime().exec(String.format("ping -c 1 %s", host));\n',
            'new ProcessBuilder("sh", "-c", "pdftotext " + fileName + " out.txt").start();\n',
            'Runtime.getRuntime().exec(new String[]{"/bin/sh", "-c", "ping -c 1 " + host});\n',
            'ProcessBuilder pb = new ProcessBuilder(List.of("bash", "-c", "tar xf " + name));\n',
            'String cmd = "ffmpeg -i " + input + " " + output;\nProcess p = Runtime.getRuntime().exec(cmd);\n',
            'Runtime rt = Runtime.getRuntime();\nrt.exec("nslookup " + domain);\n',
            'ProcessBuilder pb = new ProcessBuilder();\npb.command("sh", "-c", "ls " + dir);\n',
            'ProcessBuilder pb = new ProcessBuilder(\n    "bash",\n    "-c",\n    String.format("convert %s out.png", file)\n);\n',
        ],
        "good": [
            'new ProcessBuilder("/usr/bin/pdftotext", inPath.toString(), outPath.toString()).start();\n',
            'Runtime.getRuntime().exec(new String[]{"/usr/bin/convert", src, dst});\n',
            'Runtime.getRuntime().exec("uname -a");\n',
            'new ProcessBuilder("sh", "-c", "ls -la | wc -l").start();\n',
            'String script = "ls | wc -l";\nnew ProcessBuilder("sh", "-c", script).start();\n',
            'new ProcessBuilder("sh", "-c", CLEANUP_SCRIPT).start();\n',
            'new ProcessBuilder("git", "commit", "-m", "Release " + version).start();\n',
            'Runtime.getRuntime().exec(new String[]{"ping", "-c", "1", "host" + n});\n',
            'Runtime.getRuntime().exec("java -version" + " -v");\n',
        ],
    },
    {
        "id": "java-shell-nonliteral",
        "rule": "S1",
        "level": "check",
        "langs": ["java"],
        "check": shell_nonliteral,
        "message": "A shell (-c, /c) runs a string that is not a constant: whoever controls it runs commands",
        "fix": "start the program directly: new ProcessBuilder(\"/usr/bin/tool\", arg1, arg2); keep sh -c for constant scripts only",
        "ref": REF,
        "bad": [
            'new ProcessBuilder("sh", "-c", command).start();\n',
            'Runtime.getRuntime().exec(new String[]{"/bin/bash", "-c", cmd});\n',
            'new ProcessBuilder(Arrays.asList("cmd.exe", "/c", req.getCommand())).start();\n',
        ],
        "good": [
            'new ProcessBuilder("sh", "-c", "ls | wc -l").start();\n',
            'new ProcessBuilder("git", "-c", setting, "status").start();\n',
        ],
    },
    {
        "id": "java-spel-script-eval",
        "rule": "S1",
        "level": "fix",
        "langs": ["java"],
        "check": expression_eval,
        "message": "An expression or script engine runs a string that is not a constant: code injection",
        "fix": "map input to a fixed Map<String, Predicate<Row>>; if SpEL must stay, SimpleEvaluationContext.forReadOnlyDataBinding().build()",
        "ref": REF,
        "bad": [
            'ExpressionParser parser = new SpelExpressionParser();\nObject v = parser.parseExpression(userFilter).getValue();\n',
            'ScriptEngine engine = new ScriptEngineManager().getEngineByName("js");\nengine.eval(formula);\n',
            'import org.springframework.expression.spel.standard.SpelExpressionParser;\nclass A { Object f(String rule) { return new SpelExpressionParser().parseExpression(rule).getValue(); } }\n',
            'import groovy.lang.GroovyShell;\nclass A { Object f(String s) { return new GroovyShell().evaluate(s); } }\n',
            'ScriptEngine js = manager.getEngineByName("JavaScript");\nObject r = js.eval("var x = " + input + "; x * 2");\n',
            'import org.mvel2.MVEL;\nclass A { Object f(String s, Map m) { return MVEL.eval(s, m); } }\n',
        ],
        "good": [
            'ExpressionParser parser = new SpelExpressionParser();\nObject v = parser.parseExpression("items.size()").getValue(ctx);\n',
            'ScriptEngine engine = new ScriptEngineManager().getEngineByName("js");\nengine.eval("1 + 1");\n',
            'Object v = myCalculator.eval(formula);\n',
            '@Aspect\nclass LockAspect {\n  ExpressionParser parser = new SpelExpressionParser();\n  Object key(ProceedingJoinPoint pjp, Locked locked) { return parser.parseExpression(locked.key()).getValue(ctx); }\n}\n',
            'ExpressionParser parser = new SpelExpressionParser();\nEvaluationContext c = SimpleEvaluationContext.forReadOnlyDataBinding().build();\nparser.parseExpression(expr).getValue(c);\n',
            'ExpressionParser parser = new SpelExpressionParser();\nprivate static final String TOTAL = "items.size()";\nparser.parseExpression(TOTAL).getValue(ctx);\n',
            'ScriptEngine engine;\nengine.eval(new InputStreamReader(A.class.getResourceAsStream("/lib.js")));\n',
        ],
    },
    # ---------------------------------------------------------------- S3 ---
    {
        "id": "java-thymeleaf-utext",
        "rule": "S3",
        "level": "check",
        "langs": ["html"],
        "pattern": r"\b(?:data-)?th[:-]utext\s*=\s*[\"'](?!\s*#\{[^\"'$*]*\})|\[\(\s*[$*]\{",
        "unless": r"(?i)sanitiz",
        "sample_name": "templates/profile.html",
        "message": "Thymeleaf writes this value without escaping: XSS when it contains user input",
        "fix": "use th:text or [[${x}]]; for rich HTML clean it on the server with the OWASP Java HTML Sanitizer first",
        "ref": REF,
        "bad": [
            '<div th:utext="${user.bio}"></div>\n',
            '<p data-th-utext="${message.body}">placeholder</p>\n',
            '<div class="c" th:utext="*{content}"></div>\n',
            '<td\n  th:utext="${c.text}">x</td>\n',
            '<p>[(${comment.body})]</p>\n',
        ],
        "good": [
            '<div th:text="${user.bio}"></div>\n',
            '<!-- avoid th:utext="${user.bio}" -->\n<p th:text="${message.body}"></p>\n',
            '<p th:utext="#{home.welcome}">Hi</p>\n',
            '<p>[[${comment.body}]]</p>\n',
            '<p>use th:utext only for trusted text</p>\n',
        ],
    },
    {
        "id": "java-servlet-writer-xss",
        "rule": "S3",
        "level": "fix",
        "langs": ["java"],
        "check": writer_xss,
        "message": "Request value written to the servlet response without encoding: reflected XSS",
        "fix": "encode it: out.println(Encode.forHtml(value)) from OWASP Java Encoder, or render a template with th:text",
        "ref": REF,
        "bad": [
            'response.getWriter().println("<h1>Hello " + request.getParameter("name") + "</h1>");\n',
            'resp.getWriter().write(req.getParameter("q"));\n',
            'PrintWriter out = response.getWriter();\nout.println("<p>Hello " + request.getParameter("name") + "</p>");\n',
            'String name = request.getParameter("name");\nPrintWriter out = resp.getWriter();\nout.println("<h1>Hello " + name + "</h1>");\n',
            'String q = req.getParameter("q");\nresp.getWriter().append("Results for ").append(q);\n',
            'PrintWriter w = response.getWriter();\nw.printf("<b>%s</b>", request.getParameter("x"));\n',
        ],
        "good": [
            'response.getWriter().println(Encode.forHtml(request.getParameter("name")));\n',
            'response.getWriter().write(HtmlUtils.htmlEscape(req.getParameter("q")));\n',
            'response.getWriter().println("OK");\n',
            'String name = Encode.forHtml(request.getParameter("name"));\nPrintWriter out = resp.getWriter();\nout.println("<h1>Hello " + name + "</h1>");\n',
            'int page = Integer.parseInt(request.getParameter("page"));\nresp.getWriter().println("<p>Page " + page + "</p>");\n',
            'response.setContentType("application/json");\nString id = request.getParameter("id");\nresponse.getWriter().write("{\\"id\\":\\"" + id + "\\"}");\n',
            'String name = request.getParameter("name");\nresp.getWriter().println("<h1>Saved</h1>");\nsave(name);\n',
        ],
    },
    # ---------------------------------------------------------------- S4 ---
    {
        "id": "java-object-input-stream",
        "rule": "S4",
        "level": "fix",
        "langs": ["java"],
        "view": "nostr",
        "pattern": r"\bnew\s+(?:java\.io\.)?ObjectInputStream\s*\(",
        "unless_near": (r"\b(?:setObjectInputFilter|ObjectInputFilter|resolveClass|ObjectOutputStream)\b", 15),
        "message": "ObjectInputStream without an ObjectInputFilter: untrusted bytes can run gadget chains",
        "fix": "use JSON with closed types; legacy: in.setObjectInputFilter(ObjectInputFilter.Config.createFilter(\"com.acme.Type;!*\"))",
        "ref": REF,
        "bad": [
            'ObjectInputStream in = new ObjectInputStream(request.getInputStream());\nOrder o = (Order) in.readObject();\n',
            'try (var ois = new ObjectInputStream(socket.getInputStream())) {\n    return ois.readObject();\n}\n',
            'byte[] data = Base64.getDecoder().decode(cookie.getValue());\nObjectInputStream ois = new ObjectInputStream(\n    new ByteArrayInputStream(data));\nreturn ois.readObject();\n',
            'Object o = new java.io.ObjectInputStream(in).readObject();\n',
            'try (ObjectInputStream s = new ObjectInputStream(new FileInputStream(f))) { return (State) s.readObject(); }\n',
        ],
        "good": [
            'ObjectInputStream in = new ObjectInputStream(bytes);\nin.setObjectInputFilter(ObjectInputFilter.Config.createFilter("com.acme.Order;!*"));\nOrder o = (Order) in.readObject();\n',
            'Order o = jsonMapper.readValue(request.getInputStream(), Order.class);\n',
            'class SafeOis extends ObjectInputStream {\n    protected Class<?> resolveClass(ObjectStreamClass desc) { return Order.class; }\n}\n',
            'ByteArrayOutputStream bos = new ByteArrayOutputStream();\nObjectOutputStream oos = new ObjectOutputStream(bos);\noos.writeObject(src);\nreturn (T) new ObjectInputStream(new ByteArrayInputStream(bos.toByteArray())).readObject();\n',
            'ValidatingObjectInputStream in = new ValidatingObjectInputStream(raw);\nin.accept(Order.class);\n',
            '// new ObjectInputStream(in) is dangerous\nString s = "new ObjectInputStream(";\n',
        ],
    },
    {
        "id": "java-unsafe-deserializer",
        "rule": "S4",
        "level": "fix",
        "langs": ["java"],
        "check": unsafe_deserializer,
        "message": "Deserializer that lets the input choose the class to instantiate",
        "fix": "@JsonTypeInfo(use = JsonTypeInfo.Id.NAME) with @JsonSubTypes; XStream: allowTypes(new Class[]{X.class}); no XMLDecoder",
        "ref": REF,
        "bad": [
            'mapper.enableDefaultTyping();\n',
            'JsonMapper open = JsonMapper.builder().activateDefaultTyping(validator).build();\n',
            '@JsonTypeInfo(use = JsonTypeInfo.Id.CLASS, property = "@class")\ninterface Payload {}\n',
            'XMLDecoder dec = new XMLDecoder(in);\nObject o = dec.readObject();\n',
            'XStream xs = new XStream();\nOrder o = (Order) xs.fromXML(xml);\n',
            '@JsonTypeInfo(\n    use = JsonTypeInfo.Id.CLASS,\n    include = JsonTypeInfo.As.PROPERTY,\n    property = "@class")\npublic abstract class Event {}\n',
            'ObjectMapper om = new ObjectMapper();\nom.activateDefaultTyping(LaissezFaireSubTypeValidator.instance, ObjectMapper.DefaultTyping.NON_FINAL);\n',
            'XStream xstream = new XStream(new DomDriver());\nreturn (Cfg) xstream.fromXML(request.getInputStream());\n',
        ],
        "good": [
            '@JsonTypeInfo(use = JsonTypeInfo.Id.NAME, property = "type")\nsealed interface Payment permits Card {}\n',
            'XStream xs = new XStream();\nxs.addPermission(NoTypePermission.NONE);\nxs.allowTypes(new Class[]{Order.class});\nOrder o = (Order) xs.fromXML(xml);\n',
            'Order o = mapper.readValue(json, Order.class);\n',
            'PolymorphicTypeValidator ptv = BasicPolymorphicTypeValidator.builder()\n    .allowIfSubType("com.acme.events.").build();\nmapper.activateDefaultTyping(ptv, ObjectMapper.DefaultTyping.NON_FINAL);\n',
            'class Loader { Loader(XStream xs) { this.xs = xs; }\n Object load(String x) { return xs.fromXML(x); } }\n',
            'log.warn("activateDefaultTyping( is forbidden, XMLDecoder too");\n',
            'KryoPool p; // XStream\nreader.fromXML(x);\n',
        ],
    },
    {
        "id": "java-xxe-factory",
        "rule": "S4",
        "level": "check",
        "langs": ["java"],
        "excludes": (
            r"disallow-doctype-decl|external-general-entities|SUPPORT_DTD|supportDTD|ACCESS_EXTERNAL_|FEATURE_SECURE_PROCESSING"
            r"|IS_SUPPORTING_EXTERNAL_ENTITIES|setEntityResolver"
        ),
        "check": xxe_factory,
        "message": "XML parser created in a file that never turns DTDs or external entities off (XXE)",
        "fix": "setFeature(\"http://apache.org/xml/features/disallow-doctype-decl\", true); XMLInputFactory: setProperty(SUPPORT_DTD, false)",
        "ref": REF,
        "bad": [
            'DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();\nDocument doc = dbf.newDocumentBuilder().parse(in);\n',
            'XMLInputFactory xif = XMLInputFactory.newInstance();\nXMLStreamReader r = xif.createXMLStreamReader(in);\n',
            'SAXBuilder builder = new SAXBuilder();\n',
            'DocumentBuilder b = DocumentBuilderFactory\n    .newInstance()\n    .newDocumentBuilder();\nDocument d = b.parse(in);\n',
            'SAXReader reader = new SAXReader();\nDocument d = reader.read(request.getInputStream());\n',
            'SAXParser p = SAXParserFactory.newInstance().newSAXParser();\np.parse(in, handler);\n',
            'Transformer t = TransformerFactory.newInstance().newTransformer();\nt.transform(new StreamSource(in), new StreamResult(out));\n',
        ],
        "good": [
            'DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();\ndbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);\n',
            'XMLInputFactory xif = XMLInputFactory.newInstance();\nxif.setProperty(XMLInputFactory.SUPPORT_DTD, false);\n',
            'TransformerFactory tf = TransformerFactory.newInstance();\ntf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);\n',
            'Transformer t = TransformerFactory.newInstance().newTransformer();\nt.transform(new DOMSource(doc), new StreamResult(out));\n',
            'Document doc = DocumentBuilderFactory.newInstance().newDocumentBuilder().newDocument();\ndoc.appendChild(root);\n',
            'XMLInputFactory f = XMLInputFactory.newInstance();\nf.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, false);\nf.setProperty("javax.xml.stream.supportDTD", false);\n',
        ],
    },
    # ---------------------------------------------------------------- S5 ---
    {
        "id": "java-upload-filename-path",
        "rule": "S5",
        "level": "fix",
        "langs": ["java"],
        "check": upload_name_in_path,
        "message": "The client's upload file name is used in a path: path traversal, overwritten files",
        "fix": "store under UUID.randomUUID() + an allowlisted extension; keep the original name only as a database column",
        "ref": REF,
        "bad": [
            'Path dest = uploadDir.resolve(file.getOriginalFilename());\n',
            'File out = new File("/var/uploads", multipartFile.getOriginalFilename());\n',
            'Path p = Path.of(baseDir, upload.getOriginalFilename());\n',
            'String filename = file.getOriginalFilename();\nPath target = uploadDir.resolve(filename);\nFiles.copy(file.getInputStream(), target);\n',
            'String fileName = StringUtils.cleanPath(file.getOriginalFilename());\nPath p = Paths.get(UPLOAD_DIR + "/" + fileName);\nfile.transferTo(p);\n',
            'file.transferTo(new File(uploadPath + File.separator + file.getOriginalFilename()));\n',
            'File out = new File(\n    dir,\n    file.getOriginalFilename());\n',
            'Part part = request.getPart("file");\nFile out = new File(dir, part.getSubmittedFileName());\n',
            'public String store(MultipartFile file) throws IOException {\n    String filename = StringUtils.cleanPath(file.getOriginalFilename());\n    Files.copy(file.getInputStream(), this.rootLocation.resolve(filename));\n    return filename;\n}\n',
        ],
        "good": [
            'Path dest = uploadDir.resolve(UUID.randomUUID() + ".pdf").normalize();\n',
            'log.info("Received upload {}", file.getOriginalFilename());\n',
            'String displayName = file.getOriginalFilename();\n',
            'String ext = FilenameUtils.getExtension(file.getOriginalFilename());\nPath p = root.resolve(UUID.randomUUID() + "." + ext);\n',
            'Path p = root.resolve(UUID.randomUUID() + "." + FilenameUtils.getExtension(file.getOriginalFilename()));\n',
            'Path dest = root.resolve(Paths.get(file.getOriginalFilename())).normalize().toAbsolutePath();\nif (!dest.getParent().equals(root.toAbsolutePath())) throw new StorageException("outside");\n',
            'Path dest = root.resolve(file.getOriginalFilename()).normalize();\nif (!dest.startsWith(root)) throw new StorageException("outside");\n',
            'entity.setDisplayName(file.getOriginalFilename());\nPath p = root.resolve(entity.getId().toString());\n',
        ],
    },
    {
        "id": "java-zip-slip",
        "rule": "S5",
        "level": "fix",
        "langs": ["java"],
        "check": zip_slip,
        "message": "Archive entry name joined into a path with no containment check: zip slip",
        "fix": "Path t = root.resolve(entry.getName()).normalize(); if (!t.startsWith(root)) throw new IOException(\"zip slip\");",
        "ref": REF,
        "bad": [
            'ZipEntry entry = zis.getNextEntry();\nPath out = destDir.resolve(entry.getName());\nFiles.copy(zis, out);\n',
            'ZipEntry e = entries.nextElement();\nFile f = new File(targetDir, e.getName());\nwriteEntry(zipFile, e, f);\n',
            'ZipEntry entry;\nwhile ((entry = zis.getNextEntry()) != null) {\n    String name = entry.getName();\n    File f = new File(outDir, name);\n    copy(zis, f);\n}\n',
            'ZipEntry zipEntry = zis.getNextEntry();\nPath p = Paths.get(dest + File.separator + zipEntry.getName());\n',
            'TarArchiveEntry e = tar.getNextEntry();\nFile f = new File(dir, e.getName());\nIOUtils.copy(tar, new FileOutputStream(f));\n',
        ],
        "good": [
            'ZipEntry entry = zis.getNextEntry();\nPath out = destDir.resolve(entry.getName()).normalize();\nif (!out.startsWith(destDir)) throw new IOException("zip slip");\nFiles.copy(zis, out);\n',
            'ZipEntry e = entries.nextElement();\nFile f = new File(targetDir, e.getName());\nif (!f.getCanonicalPath().startsWith(targetDir.getCanonicalPath() + File.separator)) throw new IOException();\n',
            'Path out = dir.resolve(user.getName());\n',
            'ZipFile zip = new ZipFile(path);\nPath report = Paths.get(zip.getName() + ".txt");\n',
            'File newFile(File dir, ZipEntry entry) throws IOException {\n    File dest = new File(dir, entry.getName());\n    String root = dir.getCanonicalPath();\n    String p = dest.getCanonicalPath();\n    if (!p.startsWith(root + File.separator)) throw new IOException("outside");\n    return dest;\n}\n',
            'ZipEntry e = zis.getNextEntry();\nlog.info("entry {}", e.getName());\nPath out = dir.resolve(UUID.randomUUID().toString());\n',
        ],
    },
    {
        "id": "java-path-from-request",
        "rule": "S5",
        "level": "check",
        "langs": ["java"],
        "check": path_from_request,
        "message": "Request string used in a file path, no containment check in the method: path traversal",
        "fix": "Path p = root.resolve(name).normalize(); if (!p.startsWith(root)) answer 404; or look the file up by id",
        "ref": REF,
        "bad": [
            'Path p = base.resolve(request.getParameter("file"));\nreturn Files.readAllBytes(p);\n',
            '@GetMapping("/files/{name}")\nResource get(@PathVariable String name) {\n    Path file = Paths.get("uploads").resolve(name);\n    return new FileSystemResource(file);\n}\n',
            '@GetMapping("/download")\npublic ResponseEntity<Resource> download(@RequestParam("file") String fileName) throws IOException {\n    File f = new File("/data/files/" + fileName);\n    return ResponseEntity.ok(new FileSystemResource(f));\n}\n',
        ],
        "good": [
            '@GetMapping("/files/{name}")\nResource get(@PathVariable String name) {\n    Path file = root.resolve(name).normalize();\n    if (!file.startsWith(root)) throw new NotFound();\n    return new FileSystemResource(file);\n}\n',
            '@GetMapping("/files/{id}")\nResource get(@PathVariable UUID id) {\n    return new FileSystemResource(root.resolve(id + ".pdf"));\n}\n',
            '@GetMapping("/u/{name}")\nUser get(@PathVariable String name) {\n    return users.findByName(name);\n}\n',
            '@GetMapping("/orders/{id}")\npublic Order one(@PathVariable String id) {\n    return orders.resolve(id);\n}\n',
        ],
    },
    # ---------------------------------------------------------------- S6 ---
    {
        "id": "java-url-open-ssrf",
        "rule": "S6",
        "level": "check",
        "langs": ["java"],
        "check": url_open,
        "message": "URL that is not fixed by the program is opened on the server: SSRF, and file: URLs read local files",
        "fix": "allow only https and known hosts, block private addresses after DNS resolution, no redirects, set timeouts (S6 in the reference)",
        "ref": REF,
        "bad": [
            'InputStream in = new URL(imageUrl).openStream();\n',
            'HttpURLConnection c = (HttpURLConnection) new URL(request.getParameter("url")).openConnection();\nc.setConnectTimeout(1000);\n',
            'try (InputStream in = URI.create(dto.getAvatarUrl()).toURL().openStream()) { store(in); }\n',
        ],
        "good": [
            'InputStream in = new URL("https://api.example.com/x").openStream();\n',
            'InputStream in = new URL(STATUS_URL).openStream();\n',
            'InputStream in = getClass().getResource("/a.txt").openStream();\n',
        ],
    },
    # ---------------------------------------------------------------- S7 ---
    {
        "id": "java-security-permit-all",
        "rule": "S7",
        "level": "fix",
        "langs": ["java"],
        "check": permit_all,
        "message": "The catch-all rule is permitAll(): every route without its own rule is public",
        "fix": "end the chain with .anyRequest().authenticated() or .denyAll(); permit only the public paths by name",
        "ref": REF,
        "bad": [
            'SecurityFilterChain chain(HttpSecurity http) throws Exception {\n    return http.authorizeHttpRequests(a -> a.anyRequest().permitAll()).build();\n}\n',
            'http.authorizeRequests().antMatchers("/admin/**").hasRole("ADMIN").anyRequest().permitAll();\n',
            'http\n    .authorizeHttpRequests(auth -> auth\n        .requestMatchers("/admin/**").hasRole("ADMIN")\n        .anyRequest()\n        .permitAll());\nHttpSecurity http;\n',
            'SecurityWebFilterChain c(ServerHttpSecurity http) { return http.authorizeExchange(e -> e.anyExchange().permitAll()).build(); }\n',
            'HttpSecurity http;\nhttp.authorizeHttpRequests(a -> a.requestMatchers("/**").permitAll());\n',
        ],
        "good": [
            'SecurityFilterChain chain(HttpSecurity http) throws Exception {\n    return http.authorizeHttpRequests(a -> a.requestMatchers("/health").permitAll().anyRequest().denyAll()).build();\n}\n',
            'http.authorizeHttpRequests(a -> a.requestMatchers("/public/**").permitAll().anyRequest().authenticated());\n',
            'SecurityFilterChain docs(HttpSecurity http) throws Exception {\n    return http.securityMatcher("/docs/**")\n        .authorizeHttpRequests(a -> a.anyRequest().permitAll()).build();\n}\n',
            'http.authorizeHttpRequests(a -> a.requestMatchers("/css/**").permitAll()\n    .anyRequest().authenticated());\n',
            'HttpSecurity h; // anyRequest().permitAll() is wrong\nh.authorizeHttpRequests(a -> a.anyRequest().authenticated());\n',
        ],
    },
    {
        "id": "java-jwt-unsigned",
        "rule": "S7",
        "level": "fix",
        "langs": ["java"],
        "check": jwt_unverified,
        "message": "Token claims are read without checking the signature: anyone can forge them",
        "fix": "Jwts.parser().verifyWith(key).build().parseSignedClaims(jwt), or JWT.require(alg).withIssuer(iss).build().verify(jwt)",
        "ref": REF,
        "bad": [
            'Claims c = Jwts.parser().build().parseUnsecuredClaims(token).getPayload();\n',
            'DecodedJWT jwt = JWT.decode(authHeader);\nString sub = jwt.getSubject();\n',
            'Claims c = Jwts.parserBuilder().build().parseClaimsJwt(token).getBody();\n',
            'String payload = new String(Base64.getUrlDecoder().decode(token.split("\\\\.")[1]));\nJsonNode claims = mapper.readTree(payload);\n',
            'SignedJWT jwt = SignedJWT.parse(token);\nString user = jwt.getJWTClaimsSet().getSubject();\n',
            'String userId = JWT.decode(token)\n    .getClaim("userId").asString();\n',
            'Jwt jwt = Jwts.parser().unsecured().build().parse(token);\n',
        ],
        "good": [
            'Claims c = Jwts.parser().verifyWith(key).build().parseSignedClaims(token).getPayload();\n',
            'DecodedJWT jwt = JWT.require(Algorithm.HMAC256(secret)).withIssuer(iss).build().verify(token);\n',
            'DecodedJWT unverified = JWT.decode(token);\nDecodedJWT verified = verifier.verify(unverified);\n',
            'String kid = JWT.decode(token).getKeyId();\nAlgorithm alg = Algorithm.RSA256(keys.get(kid));\n',
            'Claims c = Jwts.parserBuilder().setSigningKey(key).build().parseClaimsJws(token).getBody();\n',
            'SignedJWT jwt = SignedJWT.parse(token);\nif (!jwt.verify(new MACVerifier(secret))) throw new AccessDenied();\n',
            'Date exp = JWT.decode(accessToken).getExpiresAt();\nif (exp.before(new Date())) refresh();\n',
            'String token;\nString[] parts = raw.split("\\\\s+");\nbyte[] in = Base64.getDecoder().decode(parts[1]);\n',
        ],
    },
    # ---------------------------------------------------------------- S9 ---
    {
        "id": "java-weak-password-encoder",
        "rule": "S9",
        "level": "fix",
        "langs": ["java"],
        "check": _weak_password_hash,
        "message": "Password stored in plain text or with a fast hash",
        "fix": "new BCryptPasswordEncoder(12) or Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8(); check with matches(raw, stored)",
        "ref": REF,
        "bad": [
            '@Bean PasswordEncoder encoder() { return NoOpPasswordEncoder.getInstance(); }\n',
            'PasswordEncoder enc = new StandardPasswordEncoder();\n',
            'MessageDigest md = MessageDigest.getInstance("SHA-1");\nbyte[] h = md.digest(password.getBytes(UTF_8));\n',
            'String hash = DigestUtils.md5Hex(password);\n',
            'String hash = DigestUtils.sha256Hex(user.getPassword() + salt);\n',
            'MessageDigest digest = MessageDigest.getInstance("SHA-256");\nbyte[] h = digest.digest(password.getBytes(StandardCharsets.UTF_8));\n',
            'user.setPassword(DigestUtils.md5DigestAsHex(dto.getPassword().getBytes()));\n',
            'MessageDigest md = MessageDigest.getInstance("MD5");\nmd.update(password.getBytes());\nbyte[] d = md.digest();\n',
        ],
        "good": [
            '@Bean PasswordEncoder encoder() { return new BCryptPasswordEncoder(12); }\n',
            'MessageDigest md = MessageDigest.getInstance("SHA-1");\nbyte[] checksum = md.digest(fileBytes);\n',
            'MessageDigest md = MessageDigest.getInstance("SHA-1");\nString prefix = hex(md.digest(password.getBytes())).substring(0, 5);\nString url = "https://api.pwnedpasswords.com/range/" + prefix;\n',
            'encoders.put("argon2", new Argon2PasswordEncoder(16, 32, 1, 19456, 2));\nencoders.put("noop", NoOpPasswordEncoder.getInstance());\nreturn new DelegatingPasswordEncoder("argon2", encoders);\n',
            'String etag(byte[] body, String password) throws Exception {\n    MessageDigest md = MessageDigest.getInstance("MD5");\n    return hex(md.digest(body));\n}\n',
            'MessageDigest md = MessageDigest.getInstance("SHA-256");\nbyte[] stored = md.digest(resetToken.getBytes(UTF_8));\n',
        ],
    },
    # --------------------------------------------------------------- S10 ---
    {
        "id": "java-weak-cipher",
        "rule": "S10",
        "level": "fix",
        "langs": ["java"],
        "check": weak_cipher,
        "message": "ECB mode (\"AES\" alone means ECB) or a broken cipher (DES, RC4, Blowfish)",
        "fix": "Cipher.getInstance(\"AES/GCM/NoPadding\") with a new 12-byte SecureRandom IV per message, or Google Tink Aead",
        "ref": REF,
        "bad": [
            'Cipher c = Cipher.getInstance("AES");\n',
            'Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");\n',
            'Cipher c = Cipher.getInstance("DESede/CBC/PKCS5Padding");\n',
            'IvParameterSpec iv = new IvParameterSpec("1234567890123456".getBytes(UTF_8));\n',
            'GCMParameterSpec spec = new GCMParameterSpec(128, new byte[]{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11});\n',
            'private static final String ALGORITHM = "AES";\nCipher cipher = Cipher.getInstance(ALGORITHM);\n',
            'Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");\ncipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(new byte[16]));\n',
            'private static final String IV = "abcdefghijklmnop";\nIvParameterSpec spec = new IvParameterSpec(IV.getBytes(StandardCharsets.UTF_8));\n',
            'Cipher c = Cipher.getInstance(\n    "DES/CBC/PKCS5Padding");\n',
            'byte[] iv = new byte[16];\nIvParameterSpec ivSpec = new IvParameterSpec(iv);\n',
        ],
        "good": [
            'Cipher c = Cipher.getInstance("AES/GCM/NoPadding");\nbyte[] iv = new byte[12];\nsecureRandom.nextBytes(iv);\nGCMParameterSpec spec = new GCMParameterSpec(128, iv);\n',
            'String note = "never use Cipher.getInstance(\\"AES\\")";\n',
            'IvParameterSpec iv = new IvParameterSpec(randomBytes);\n',
            'byte[] iv = new byte[12];\nnew SecureRandom().nextBytes(iv);\nc.init(Cipher.ENCRYPT_MODE, k, new GCMParameterSpec(128, iv));\n',
            'byte[] iv = new byte[12];\nbuffer.get(iv);\nc.init(Cipher.DECRYPT_MODE, k, new GCMParameterSpec(128, iv));\n',
            'SecretKeySpec key = new SecretKeySpec(raw, "AES");\nKeyGenerator kg = KeyGenerator.getInstance("AES");\n',
            'Cipher rsa = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");\n',
            'private static final String ALGO = "AES";\nprivate static final String TRANSFORM = "AES/GCM/NoPadding";\nCipher c = Cipher.getInstance(TRANSFORM);\n',
        ],
    },
    {
        "id": "java-random-for-secret",
        "rule": "S10",
        "level": "fix",
        "langs": ["java"],
        "check": random_for_secret,
        "message": "A token, password, code or key comes from a predictable random generator (Random, Math.random)",
        "fix": "private static final SecureRandom RANDOM = new SecureRandom(); byte[] b = new byte[32]; RANDOM.nextBytes(b); then Base64 URL-encode",
        "ref": REF,
        "bad": [
            'String resetToken = RandomStringUtils.randomAlphanumeric(32);\n',
            'int otp = 100000 + new Random().nextInt(900000);\n',
            'long apiKey = ThreadLocalRandom.current().nextLong();\n',
            'String generateSessionId() {\n    return Long.toHexString((long) (Math.random() * Long.MAX_VALUE));\n}\n',
            'public String generateOtp() {\n    Random random = new Random();\n    StringBuilder sb = new StringBuilder();\n    for (int i = 0; i < 6; i++) {\n        sb.append(random.nextInt(10));\n    }\n    return sb.toString();\n}\n',
            'private static final Random RANDOM = new Random();\nString createToken(int n) {\n    char[] buf = new char[n];\n    for (int i = 0; i < n; i++) buf[i] = CHARS.charAt(RANDOM.nextInt(CHARS.length()));\n    return new String(buf);\n}\n',
            'String code = String.format("%06d", new Random().nextInt(999999));\n',
            'String token =\n    RandomStringUtils.randomAlphanumeric(40);\n',
            'user.setResetToken(RandomStringUtils.randomAlphanumeric(20));\n',
        ],
        "good": [
            'byte[] raw = new byte[32];\nSECURE_RANDOM.nextBytes(raw);\nString resetToken = Base64.getUrlEncoder().withoutPadding().encodeToString(raw);\n',
            'String resetToken = RandomStringUtils.secure().nextAlphanumeric(32);\n',
            'int delayMs = ThreadLocalRandom.current().nextInt(100, 500);\n',
            'int statusCode = new Random().nextInt(3);\n',
            'private final SecureRandom random = new SecureRandom();\nString otp() {\n    int otp = random.nextInt(900000) + 100000;\n    return String.valueOf(otp);\n}\n',
            'private static final SecureRandom RANDOM = new SecureRandom();\nString generateToken() {\n    StringBuilder sb = new StringBuilder();\n    for (int i = 0; i < 32; i++) sb.append(CHARS.charAt(RANDOM.nextInt(CHARS.length())));\n    return sb.toString();\n}\n',
            'void refreshToken() throws Exception {\n    long delay = 100 + new Random().nextInt(200);\n    Thread.sleep(delay);\n    Thread.sleep(ThreadLocalRandom.current().nextInt(100));\n}\n',
            'long tokenTtlJitter = ThreadLocalRandom.current().nextLong(60);\n',
            'String color = COLORS[new Random().nextInt(COLORS.length)];\n',
        ],
    },
    {
        "id": "java-tls-trust-all",
        "rule": "S10",
        "level": "fix",
        "langs": ["java"],
        "check": tls_trust_all,
        "message": "TLS certificate verification is off: anyone on the path can read and change the traffic",
        "fix": "delete it and use the default SSLContext; for a private CA load its certificate into a KeyStore for a TrustManagerFactory",
        "ref": REF,
        "bad": [
            'X509TrustManager tm = new X509TrustManager() {\n    public void checkServerTrusted(X509Certificate[] c, String a) {}\n    public void checkClientTrusted(X509Certificate[] c, String a) {}\n    public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }\n};\n',
            'HttpsURLConnection.setDefaultHostnameVerifier((host, session) -> true);\n',
            'SSLConnectionSocketFactory f = new SSLConnectionSocketFactory(ctx, NoopHostnameVerifier.INSTANCE);\n',
            'SSLContext ctx = SSLContexts.custom().loadTrustMaterial(null, TrustAllStrategy.INSTANCE).build();\n',
            'TrustManager[] trustAll = new TrustManager[]{ new X509TrustManager() {\n    @Override\n    public void checkServerTrusted(X509Certificate[] chain, String authType)\n            throws CertificateException {\n        // trust everything\n    }\n}};\n',
            'SSLContext c = SSLContextBuilder.create().loadTrustMaterial(null, (chain, authType) -> true).build();\n',
            'OkHttpClient c = new OkHttpClient.Builder().hostnameVerifier((h, s) -> true).build();\n',
            'SslContext s = SslContextBuilder.forClient().trustManager(InsecureTrustManagerFactory.INSTANCE).build();\n',
            'conn.setHostnameVerifier(new HostnameVerifier() {\n    public boolean verify(final String hostname, final SSLSession session) {\n        return true;\n    }\n});\n',
            'HttpsURLConnection.setDefaultHostnameVerifier((hostname, session) -> { return true; });\n',
        ],
        "good": [
            'X509TrustManager tm = new X509TrustManager() {\n    public void checkServerTrusted(X509Certificate[] c, String a) throws CertificateException { delegate.checkServerTrusted(c, a); }\n};\n',
            'HostnameVerifier hv = HttpsURLConnection.getDefaultHostnameVerifier();\n',
            'SSLContext ctx = SSLContexts.custom().loadTrustMaterial(trustStore, null).build();\n',
            'log.warn("NoopHostnameVerifier and TrustAllStrategy are forbidden");\n',
            'HostnameVerifier v = (host, session) -> ALLOWED.contains(host);\n',
            'boolean verify(String host, SSLSession session) { return delegate.verify(host, session); }\n',
        ],
    },
    {
        "id": "java-secret-equals",
        "rule": "S10",
        "level": "check",
        "langs": ["java"],
        "check": secret_equals,
        "message": "A secret is compared with equals(): the response time leaks how much of it matches",
        "fix": "MessageDigest.isEqual(expected.getBytes(UTF_8), actual.getBytes(UTF_8))",
        "ref": REF,
        "bad": [
            'if (!signature.equals(expectedSignature)) throw new Forbidden();\n',
            'if (computedHmac.equals(request.getHeader("X-Signature"))) { ok(); }\n',
            'return Arrays.equals(expectedMac, mac);\n',
            'if (!apiKey.equals(props.getApiKey())) return unauthorized();\n',
        ],
        "good": [
            'if (!MessageDigest.isEqual(expectedMac, mac)) throw new Forbidden();\n',
            'if (method.getSignature().equals(other.getSignature())) return;\n',
            'if ("SHA256".equals(signatureAlgorithm)) use();\n',
            'if (token.equals("(")) depth++;\n',
            'if (signature.equals("")) return;\n',
        ],
    },
    # --------------------------------------------------------------- S11 ---
    {
        "id": "java-log-secret",
        "rule": "S11",
        "level": "check",
        "langs": ["java"],
        "check": log_secret,
        "max_per_file": 5,
        "message": "A password, token or key is written to the log",
        "fix": "log an identifier instead: log.info(\"login failed userId={}\", userId); never the secret",
        "ref": REF,
        "bad": [
            'log.info("Authenticating user {} with password {}", email, password);\n',
            'LOGGER.debug("Bearer token: {}", token);\n',
            'System.out.println("Using apiKey=" + apiKey);\n',
            'log.info("login {} {}", req.getUsername(), req.getPassword());\n',
            'logger.debug("Sending request with token " + token);\n',
            'log.info(\n    "Generated reset link for {} token={}",\n    user.getId(),\n    resetToken);\n',
            'System.out.println("Secret: " + clientSecret);\n',
        ],
        "good": [
            'log.info("Password reset requested for userId={}", user.getId());\n',
            'log.debug("Token length={}", token.length());\n',
            'log.info("Tokens consumed: {}", usage.totalTokens());\n',
            'log.info("Invalid password for user {}", userId);\n',
            'log.debug("token type {}", token.getType());\n',
            'log.info("has password: {}", password != null);\n',
            'log.info("user {}", userService.findByToken(token).getId());\n',
            'log.info("token {}", mask(token));\n',
            'log.info("tokenCount={} passwordPolicy={}", tokenCount, passwordPolicy);\n',
        ],
    },
    # --------------------------------------------------------------- S15 ---
    {
        "id": "java-cors-wildcard-credentials",
        "rule": "S15",
        "level": "fix",
        "langs": ["java"],
        "check": cors_credentials,
        "message": "CORS allows every origin together with credentials: any site can act as the user",
        "fix": "setAllowedOrigins(List.of(\"https://app.example.com\")) with setAllowCredentials(true); never \"*\"",
        "ref": REF,
        "bad": [
            'registry.addMapping("/api/**").allowedOriginPatterns("*").allowCredentials(true);\n',
            'CorsConfiguration cfg = new CorsConfiguration();\ncfg.setAllowCredentials(true);\ncfg.setAllowedOrigins(List.of("*"));\n',
            '@CrossOrigin(origins = "*", allowCredentials = "true")\n@RestController class Api {}\n',
            'CorsConfiguration config = new CorsConfiguration();\nconfig.addAllowedOriginPattern("*");\nconfig.addAllowedHeader("*");\nconfig.setAllowCredentials(true);\n',
            '@CrossOrigin(allowCredentials = "true", originPatterns = "*")\nclass A {}\n',
            'registry.addMapping("/**")\n    .allowedOriginPatterns("*")\n    .allowedMethods("GET", "POST")\n    .allowCredentials(true);\n',
            'config.setAllowedOriginPatterns(Collections.singletonList("*"));\nconfig.setAllowCredentials(Boolean.TRUE);\n',
        ],
        "good": [
            'registry.addMapping("/api/**").allowedOrigins("https://app.example.com").allowCredentials(true);\n',
            'CorsConfiguration cfg = new CorsConfiguration();\ncfg.setAllowedOrigins(List.of("*"));\ncfg.setAllowedMethods(List.of("GET"));\n',
            '@CrossOrigin(origins = "https://app.example.com", allowCredentials = "true")\n@RestController class Api {}\n',
            'registry.addMapping("/public/**").allowedOrigins("*");\nregistry.addMapping("/api/**").allowedOrigins("https://app.example.com").allowCredentials(true);\n',
            'cfg.setAllowedOriginPatterns(List.of("https://*.example.com"));\ncfg.setAllowCredentials(true);\n',
            'cfg.setAllowedHeaders(List.of("*"));\ncfg.setAllowedOrigins(props.getOrigins());\ncfg.setAllowCredentials(true);\n',
        ],
    },
    {
        "id": "java-csrf-disabled",
        "rule": "S15",
        "level": "check",
        "langs": ["java"],
        "check": csrf_disabled,
        "message": "CSRF protection disabled and no STATELESS session policy here: unsafe with cookies or Basic auth",
        "fix": "keep CSRF on for cookie sessions (csrf.spa() in Security 7); otherwise set SessionCreationPolicy.STATELESS and use bearer tokens",
        "ref": REF,
        "bad": [
            'http.csrf(AbstractHttpConfigurer::disable);\n',
            'http.csrf(c -> c.disable()).authorizeHttpRequests(a -> a.anyRequest().authenticated());\n',
            'http.csrf().disable();\n',
            'http\n    .csrf()\n    .disable()\n    .formLogin();\n',
            'http.csrf(csrf -> csrf.disable())\n    .formLogin(Customizer.withDefaults());\n',
            'http.csrf(ServerHttpSecurity.CsrfSpec::disable);\n',
            'http.csrf(csrf -> {\n    csrf.disable();\n});\n',
        ],
        "good": [
            'http.csrf(Customizer.withDefaults());\n',
            'http.csrf(csrf -> csrf.csrfTokenRepository(CookieCsrfTokenRepository.withHttpOnlyFalse()));\n',
            '// http.csrf(c -> c.disable());\n',
            'http.csrf(c -> c.disable())\n    .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))\n    .oauth2ResourceServer(o -> o.jwt(Customizer.withDefaults()));\n',
            'http.csrf(csrf -> csrf.ignoringRequestMatchers("/webhooks/**"));\n',
            'http.cors(c -> c.disable());\n',
        ],
    },
    {
        "id": "java-open-redirect",
        "rule": "S15",
        "level": "check",
        "langs": ["java"],
        "check": open_redirect,
        "message": "Redirect target comes from the request unchecked: open redirect",
        "fix": "redirect to a fixed path, or accept only a value found in a Set of known paths",
        "ref": REF,
        "bad": [
            'response.sendRedirect(request.getParameter("next"));\n',
            'return "redirect:" + returnUrl;\n',
            'return new ModelAndView("redirect:" + target);\n',
            'String next = request.getParameter("next");\nresponse.sendRedirect(next);\n',
        ],
        "good": [
            'return "redirect:/orders/" + id;\n',
            'response.sendRedirect("/login");\n',
            'response.sendRedirect(request.getContextPath() + "/home");\n',
            'return "redirect:" + HOME;\n',
        ],
    },
    # --------------------------------------------------------------- S16 ---
    {
        "id": "java-error-stacktrace",
        "rule": "S16",
        "level": "fix",
        "langs": ["ini", "yaml"],
        "flags": "i",
        "paths": r"^(?!.*[-_/](?:dev|development|local|test)\.(?:ya?ml|properties)$)",
        "pattern": (
            r"^\s*(?:server|spring\.web)\.error\.include-?stacktrace\s*[:=]\s*[\"']?(?:always|on[_-]param)\b"
            r"|^\s*include-?stacktrace\s*:\s*[\"']?(?:always|on[_-]param)\b"
        ),
        "sample_name": "application.properties",
        "message": "Spring Boot sends stack traces to clients (include-stacktrace: always or on_param)",
        "fix": "remove the line (default: never); the key is spring.web.error.include-stacktrace on Boot 4, server.error.* on Boot 3",
        "ref": REF,
        "bad": [
            'server.error.include-stacktrace=always\n',
            'spring.web.error.include-stacktrace=always\n',
            'server.error.include-stacktrace = ALWAYS\n',
        ],
        "good": [
            'server.error.include-stacktrace=never\n',
            'spring.web.error.include-stacktrace=never\n',
            '# server.error.include-stacktrace=always\n',
            'server.error.include-stacktrace=never # always in dev\n',
        ],
    },
    {
        "id": "java-empty-catch",
        "rule": "S16",
        "level": "check",
        "langs": ["java"],
        "check": swallowed,
        "max_per_file": 5,
        "message": "Broad catch with an empty body: the failure disappears",
        "fix": "catch the specific type, log with context or rethrow; InterruptedException: Thread.currentThread().interrupt()",
        "ref": REF,
        "bad": [
            'try {\n    charge(order);\n} catch (Exception e) {\n}\n',
            'try {\n    Thread.sleep(100);\n} catch (InterruptedException e) { /* ignore */ }\n',
            'try {\n    parse(body);\n} catch (RuntimeException ignored) {\n}\n',
            'try {\n    save(order);\n} catch (IOException | RuntimeException e) {\n    // TODO\n}\n',
            'try { notifyUser(u); } catch (Exception e) {}\n',
            'try {\n    sync();\n} catch (Exception e) {\n    e.printStackTrace();\n}\n',
        ],
        "good": [
            'try {\n    charge(order);\n} catch (Exception e) {\n    log.error("charge failed", e);\n    throw e;\n}\n',
            'try {\n    return Integer.parseInt(s);\n} catch (NumberFormatException e) {\n}\n',
            'try {\n    Thread.sleep(100);\n} catch (InterruptedException e) {\n    Thread.currentThread().interrupt();\n}\n',
            'try {\n    in.close();\n} catch (Exception e) {\n}\n',
            'try {\n    return Mode.valueOf(s);\n} catch (IllegalArgumentException e) {\n    // unknown mode\n}\nreturn DEFAULT;\n',
            'try {\n    warmCache();\n} catch (RuntimeException e) {\n    // the cache is optional: the next request loads the value again\n}\n',
            'try {\n    return Integer.parseInt(value);\n} catch (Exception e) {\n}\nreturn fallback;\n',
        ],
    },
    {
        "id": "java-exception-message-response",
        "rule": "S16",
        "level": "check",
        "langs": ["java"],
        "check": exception_text,
        "message": "The text of an internal error is sent to the client: SQL, paths and host names leak",
        "fix": "log the exception with an error id and return a ProblemDetail with a generic text and that id (@RestControllerAdvice)",
        "ref": REF,
        "bad": [
            'catch (Exception e) {\n    return ResponseEntity.status(500).body(e.getMessage());\n}\n',
            '} catch (Exception ex) {\n    return ResponseEntity.badRequest().body(Map.of("error", ex.getMessage()));\n}\n',
            'response.sendError(HttpServletResponse.SC_INTERNAL_SERVER_ERROR, e.getMessage());\n',
            'catch (SQLException e) {\n    return new ResponseEntity<>("Error: " + e.getMessage(), HttpStatus.INTERNAL_SERVER_ERROR);\n}\n',
        ],
        "good": [
            'log.error("failed: {}", e.getMessage(), e);\nreturn ResponseEntity.status(500).body("internal error");\n',
            'throw new OrderException(e.getMessage(), e);\n',
            'return ResponseEntity.ok(message.getMessage());\n',
        ],
    },
    # --------------------------------------------------------------- S19 ---
    {
        "id": "java-actuator-expose-all",
        "rule": "S19",
        "level": "check",
        "langs": ["ini", "yaml"],
        "paths": r"^(?!.*[-_/](?:dev|development|local|test)\.(?:ya?ml|properties)$)",
        "check": actuator_all,
        "sample_name": "application.properties",
        "message": "All Actuator endpoints are exposed over HTTP (*): env, loggers and others leak or change internals",
        "fix": "management.endpoints.web.exposure.include=health,prometheus, on a private management.server.port",
        "ref": REF,
        "bad": [
            'management.endpoints.web.exposure.include=*\n',
            'management.endpoints.web.exposure.include= "*"\n',
            'management.endpoints.web.exposure.include = *\n',
        ],
        "good": [
            'management.endpoints.web.exposure.include=health,prometheus\n',
            '# management.endpoints.web.exposure.include=*\n',
            'management.endpoints.jmx.exposure.include=*\n',
        ],
    },
    # ---------------------------------------------------------------- P4 ---
    {
        "id": "java-alloc-in-loop",
        "rule": "P4",
        "level": "check",
        "langs": ["java"],
        "check": alloc_in_loop,
        "max_per_file": 5,
        "message": "ObjectMapper, Gson, Pattern or SimpleDateFormat with the same settings created forevery item",
        "fix": "create it once: static final Pattern, one shared ObjectMapper / JsonMapper, DateTimeFormatter; StringBuilder for text",
        "ref": REF,
        "bad": [
            'for (String row : rows) {\n    ObjectMapper om = new ObjectMapper();\n    out.add(om.readValue(row, Item.class));\n}\n',
            'while (scanner.hasNextLine()) {\n    if (Pattern.compile("^[a-z]+$").matcher(scanner.nextLine()).matches()) count++;\n}\n',
            'rows.forEach(row -> {\n    ObjectMapper m = new ObjectMapper();\n    m.readValue(row, X.class);\n});\n',
            'for (int i = 0; i < n; i++) {\n    SimpleDateFormat f = new SimpleDateFormat("yyyy-MM-dd");\n    out.add(f.format(d[i]));\n}\n',
            'return lines.stream().map(l -> new Gson().fromJson(l, X.class)).toList();\n',
            'String csv = "";\nfor (Row r : rows) {\n    csv += r.name() + ",";\n}\n',
        ],
        "good": [
            'private static final Pattern LOWER = Pattern.compile("^[a-z]+$");\nfor (String row : rows) {\n    if (LOWER.matcher(row).matches()) count++;\n}\n',
            'ObjectMapper om = new ObjectMapper();\nfor (String row : rows) {\n    out.add(om.readValue(row, Item.class));\n}\n',
            'for (String p : patterns) {\n    compiled.add(Pattern.compile(p));\n}\n',
            'for (String f : FORMATS) {\n    formats.add(new SimpleDateFormat(f, Locale.US));\n}\n',
            'for (A a : list) use(a);\nObjectMapper m = new ObjectMapper();\n',
            'String pad = "";\nfor (int i = 0; i < depth; i++) {\n    pad += "  ";\n}\n',
        ],
    },
    # ---------------------------------------------------------------- P6 ---
    {
        "id": "java-query-in-loop",
        "rule": "P6",
        "level": "check",
        "langs": ["java"],
        "check": query_in_loop,
        "max_per_file": 5,
        "message": "Database call inside a loop: one round trip per item (N+1)",
        "fix": "load once before the loop (findAllById, findByIdIn, JOIN FETCH, @EntityGraph); write with saveAll or JdbcTemplate.batchUpdate",
        "ref": REF,
        "bad": [
            'for (Order order : orders) {\n    Customer c = customerRepository.findById(order.getCustomerId()).orElseThrow();\n    send(c);\n}\n',
            'ids.stream().map(id -> userRepo.findById(id)).toList();\n',
            'for (Item item : items) {\n    jdbcTemplate.update("UPDATE stock SET qty = ? WHERE id = ?", item.qty(), item.id());\n}\n',
            'orders.forEach(o -> {\n    Customer c = customerRepository.findById(o.getCustomerId()).orElseThrow();\n    send(c);\n});\n',
            'List<Dto> r = orders.stream()\n    .map(o -> new Dto(o, customerRepo.findById(o.cid()).orElse(null)))\n    .toList();\n',
            'for (int i = 0; i < ids.size(); i++) {\n    User u = entityManager.find(User.class, ids.get(i));\n}\n',
            'for (Item item : items)\n{\n    itemRepository.save(item);\n}\n',
            'items.forEach(itemRepository::save);\n',
        ],
        "good": [
            'var customers = customerRepository.findAllById(ids);\nfor (Order o : orders) { send(customers.get(0)); }\n',
            'for (List<Row> batch : batches) {\n    jdbcTemplate.batchUpdate(SQL, batch);\n}\n',
            'for (String s : list) {\n    if (matcher.find()) count++;\n}\n',
            'for (Order o : orderRepository.findByStatus(s)) {\n    send(o);\n}\n',
            'return userRepository.findById(id).map(u -> userRepository.save(u.with(n))).orElseThrow();\n',
            'return repository.findById(id)\n    .map(e -> {\n        e.setName(n.getName());\n        return repository.save(e);\n    });\n',
            'for (Order o : orders) {\n    orderMapper.updateFromDto(dto, o);\n    orderMapper.update(o, dto);\n    keyStore.load(null);\n}\n',
            'for (List<Long> part : Lists.partition(ids, 500)) {\n    out.addAll(repo.findByIdIn(part));\n}\n',
            'for (int i = 0; i < ids.size(); i += 500) {\n    out.addAll(repo.findByIdIn(ids.subList(i, Math.min(i + 500, ids.size()))));\n}\n',
            'while (true) {\n    List<Job> jobs = jobRepository.findTop100ByStatus(NEW);\n    if (jobs.isEmpty()) break;\n}\n',
            'for (Product p : products) {\n    bulk.add(productSearchRepository.updateRequestBuilder(p.getId(), fields));\n}\n',
        ],
    },
    # ---------------------------------------------------------------- P7 ---
    {
        "id": "java-findall-filter",
        "rule": "P7",
        "level": "check",
        "langs": ["java"],
        "view": "nostr",
        "multiline": (
            r"\.[ \t]*findAll\s*\(\s*\)\s*\.\s*(?:stream|parallelStream)\s*\(\s*\)\s*\.\s*filter\s*\("
        ),
        "message": "findAll() loads the whole table and filters it in memory",
        "fix": "let the database filter: repository.findByUserId(userId, PageRequest.of(0, 50)) with an index on the column",
        "ref": REF,
        "bad": [
            'return orderRepository.findAll().stream()\n    .filter(o -> o.getUserId().equals(userId))\n    .toList();\n',
            'return repo.findAll()\n    .stream()\n    .filter(Product::isActive).collect(Collectors.toList());\n',
            'Optional<User> u = userRepository.findAll().stream().filter(x -> x.getEmail().equals(email)).findFirst();\n',
        ],
        "good": [
            'return orderRepository.findAll().stream().map(mapper::toDto).toList();\n',
            'return orderRepository.findAll(spec, page).stream().filter(Objects::nonNull).toList();\n',
            'return orderRepository.findByUserId(userId).stream().filter(Order::isOpen).toList();\n',
        ],
    },
    {
        "id": "java-jpa-eager-fetch",
        "rule": "P7",
        "level": "check",
        "langs": ["java"],
        "view": "nostr",
        "pattern": r"\bfetch\s*=\s*(?:FetchType\.)?EAGER\b",
        "unless": r"@Basic\b",
        "message": "FetchType.EAGER loads the relation with every entity, needed or not, often as N+1 selects",
        "fix": "fetch = FetchType.LAZY; load it per query with JOIN FETCH, @EntityGraph or a DTO projection",
        "ref": REF,
        "bad": [
            '@OneToMany(mappedBy = "order", fetch = FetchType.EAGER)\nprivate List<LineItem> items;\n',
            '@ManyToOne(fetch = FetchType.EAGER)\nprivate Customer customer;\n',
            '@ManyToMany(\n    cascade = CascadeType.ALL,\n    fetch = FetchType.EAGER\n)\nSet<Tag> tags;\n',
            '@OneToMany(fetch=FetchType.EAGER, mappedBy="a")\nList<B> b;\n',
            '@ElementCollection(fetch = FetchType.EAGER) List<Address> a;\n',
        ],
        "good": [
            '@OneToMany(mappedBy = "order", fetch = FetchType.LAZY)\nprivate List<LineItem> items;\n',
            '@EntityGraph(attributePaths = "items")\nList<Order> findByTenantId(long tenantId);\n',
            '@Basic(fetch = FetchType.EAGER)\nString name;\n',
            '// fetch = FetchType.EAGER is bad\n@ManyToOne(fetch = FetchType.LAZY) A a;\n',
            'String s = "fetch = FetchType.EAGER";\n',
        ],
    },
    # ---------------------------------------------------------------- P9 ---
    {
        "id": "java-reactor-block",
        "rule": "P9",
        "level": "fix",
        "langs": ["java"],
        "check": reactor_block,
        "message": "block() in a method that returns Mono or Flux: it stalls or crashes the event-loop thread",
        "fix": "compose with map / flatMap and return the Mono; wrap a blocking call in Mono.fromCallable(..).subscribeOn(Schedulers.boundedElastic())",
        "ref": REF,
        "bad": [
            'import reactor.core.publisher.Mono;\nclass OrderController {\n    Mono<Order> get(String id) { Order o = repo.findById(id).block(); return Mono.just(o); }\n}\n',
            'import reactor.core.publisher.Mono;\n@RestController class C {\n    @GetMapping("/a")\n    public Mono<String> a() {\n        User u = client.get().retrieve().bodyToMono(User.class).block();\n        return Mono.just(u.name());\n    }\n}\n',
            'import reactor.core.publisher.Flux;\nclass C {\n    public Flux<Item> all(String id) {\n        List<Item> l = repo.find(id).collectList()\n            .block(Duration.ofSeconds(1));\n        return Flux.fromIterable(l);\n    }\n}\n',
            'import reactor.core.publisher.Mono;\nclass F implements WebFilter {\n    public Mono<Void> filter(ServerWebExchange e, WebFilterChain c) {\n        Boolean ok = auth.check(e).blockOptional().orElse(false);\n        return ok ? c.filter(e) : deny(e);\n    }\n}\n',
        ],
        "good": [
            'import reactor.core.publisher.Mono;\nclass OrderController {\n    Mono<Order> get(String id) { return repo.findById(id); }\n}\n',
            'import reactor.core.publisher.Mono;\nclass Cli {\n    public static void main(String[] args) { Mono.just(1).block(); }\n}\n',
            'String s = queue.block();\n',
            'import reactor.core.publisher.Mono;\n@Service class PriceClient {\n    Price price(String sku) {\n        return web.get().uri("/p/{s}", sku).retrieve().bodyToMono(Price.class).block(Duration.ofSeconds(3));\n    }\n}\n',
            'import reactor.core.publisher.Mono;\nclass C { Mono<A> a() { return Mono.fromCallable(() -> repo.load()).subscribeOn(Schedulers.boundedElastic()); } }\n',
            'import reactor.core.publisher.Mono;\nclass C { Mono<A> a() { log.info("never call .block() here"); return x; } }\n',
            'import reactor.core.publisher.Flux;\nclass FeedService {\n    List<Item> all() { return client.fetch().collectList().block(); }\n}\n',
        ],
    },
    # --------------------------------------------------------------- P11 ---
    {
        "id": "java-http-no-timeout",
        "rule": "P11",
        "level": "check",
        "langs": ["java"],
        "check": http_no_timeout,
        "message": "HTTP client with no timeout set in this file: a stalled server holds the thread",
        "fix": "HttpClient.newBuilder().connectTimeout(d) and HttpRequest timeout(d); RestTemplate: a request factory with connect and read timeouts",
        "ref": REF,
        "bad": [
            'RestTemplate rt = new RestTemplate();\nString body = rt.getForObject(url, String.class);\n',
            'HttpClient client = HttpClient.newHttpClient();\nHttpRequest req = HttpRequest.newBuilder(uri).GET().build();\n',
            'HttpURLConnection conn = (HttpURLConnection) url.openConnection();\nconn.getInputStream();\n',
            'RestClient client = RestClient.create();\nString s = client.get().uri(u).retrieve().body(String.class);\n',
            'HttpClient client = HttpClient.newBuilder().followRedirects(Redirect.NORMAL).build();\nclient.send(HttpRequest.newBuilder(u).build(), BodyHandlers.ofString());\n',
            'CloseableHttpClient c = HttpClients.createDefault();\nc.execute(new HttpGet(url));\n',
            'URLConnection c = new URL(cfg).openConnection();\nHttpURLConnection h = (HttpURLConnection) c;\n',
        ],
        "good": [
            'SimpleClientHttpRequestFactory f = new SimpleClientHttpRequestFactory();\nf.setConnectTimeout(2000);\nf.setReadTimeout(5000);\nRestTemplate rt = new RestTemplate(f);\n',
            'HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build();\nHttpRequest req = HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(5)).build();\n',
            'HttpURLConnection conn = (HttpURLConnection) url.openConnection();\nconn.setConnectTimeout(2000);\nconn.setReadTimeout(5000);\n',
            'RestTemplate t = new RestTemplate();\nt.setRequestFactory(factory);\n',
            'HttpClient http = HttpClient.newHttpClient();\nHttpRequest r = HttpRequest.newBuilder(u).timeout(Duration.ofSeconds(3)).build();\n',
            '// new RestTemplate()\nRestTemplate t = builder.connectTimeout(Duration.ofSeconds(1)).readTimeout(Duration.ofSeconds(2)).build();\n',
        ],
    },
]
