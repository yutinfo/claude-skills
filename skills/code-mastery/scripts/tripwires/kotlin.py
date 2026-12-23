#!/usr/bin/env python3
"""Kotlin tripwires for self_check.py (kotlin, plus AndroidManifest.xml and the Android network security config).

Contract: scripts/tripwires/README.md.
Test alone: python3 scripts/self_check.py --self-test --pack kotlin
Exit codes (through the engine): 0 = clean, 1 = FIX findings, 2 = usage / I/O error.

The first helper block is shared with java.py by copy: a pack cannot import another file.
"""
from __future__ import annotations

import re

REF = "references/lang/kotlin.md"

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
def _is_sql(code):
    """True when the text of an expression starts like an SQL statement."""
    return _SQL_TEXT.match(code.lstrip("\"' \t\n")) is not None


# --- Kotlin: values, templates, blocks -------------------------------------

_NUMBER = re.compile(r"\A[-+]?\d[\w.]*\Z")
_NUM_TYPE = re.compile(
    r"\A(?:Int|Long|Short|Byte|Double|Float|Boolean|UInt|ULong|BigDecimal|BigInteger|UUID|Uuid|LocalDate|LocalDateTime|Instant"
    r"|OffsetDateTime|Duration|ObjectId)\Z"
)
_NUM_EXPR = re.compile(
    r"\A(?:Instant|LocalDate|LocalDateTime|UUID|Clock\.System|System|Math)\.\w+\("
    r"|\.(?:size|length|ordinal|id\.value|simpleName|tableName|lastIndex)\Z"
    r"|\.(?:toInt|toLong|toShort|toDouble|toBigDecimal|toIntOrNull|toLongOrNull|count|coerceIn|coerceAtMost|coerceAtLeast|toUuid)\([^()]*\)\Z"
)
_DOTTED = re.compile(r"\A(?:this\.)?[A-Za-z_]\w*(?:\??\.[A-Za-z_]\w*(?:\(\))?)*(?:!!)?\Z")
_LOOKUP = re.compile(r"\A(?:[A-Z][A-Z0-9_]*|\w*(?:[aA]llow|[cC]olumn|[sS]ort|[fF]ield|[mM]ap)\w*)\s*(?:\[|\.\s*(?:get|getValue|getOrDefault)\s*\()")
_SLOT = re.compile(r"(?<!\\)\$(?:([A-Za-z_]\w*)|\{)")
_DECLARED = re.compile(r"\b([A-Za-z_]\w*)[ \t]*:[ \t]*([A-Z][\w.]*)")
_ASSIGNED = re.compile(r"(?:(?<![\w.$])|\bthis\.)([A-Za-z_]\w*)[ \t]*(?::[ \t]*[A-Z][^\n={}]{0,80})?[ \t]*\+?=(?![=])")
_VALUE_END = re.compile(r"\"\"\"|[(){}\[\];,\n]")
_GOES_ON = re.compile(r"(?:\??\.\s*\w|\?:|\+[^+]|&&|\|\||else\b|as\b)")
_OPEN_END = re.compile(r"(?:[-+*/=<>&|(,]|\?:|->|\belse|\bin|\bor)\s*\Z")


def _skip_ws(ns, i):
    while i < len(ns) and ns[i].isspace():
        i += 1
    return i


def _index(rx, name_group):
    def make(ctx):
        out = {}
        for m in rx.finditer(ctx.nostr):
            out.setdefault(m.group(name_group), []).append(m)
        return out
    return make


_make_declared = _index(_DECLARED, 1)
_make_assigned = _index(_ASSIGNED, 1)


def _decl_type(ctx, name, before):
    """Type of the last "name: Type" above offset before, or ''."""
    found = ""
    for m in _cached(ctx, "declared", _make_declared).get(name, ())[:200]:
        if m.start() >= before:
            break
        found = m.group(2).split(".")[-1]
    return found


def _value_end(ctx, a):
    """End of the expression that starts at a: a line break outside brackets where no operator continues it."""
    ns = ctx.nostr
    depth, raw = 0, False
    for t in _VALUE_END.finditer(ns, a, a + 6000):
        c = t.group()
        if c == '"""':
            raw = not raw
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth < 0:
                return t.start()
        elif depth > 0 or raw:
            continue
        elif c != "\n":
            return t.start()
        elif ns[a:t.start()].strip() and not _GOES_ON.match(ns, _skip_ws(ns, t.end())) and not _OPEN_END.search(ns, max(a, t.start() - 12), t.start()):
            return t.start()
    return min(len(ns), a + 6000)


def _assigned(ctx, name, before, reach=6000):
    """The last few [(start, end)] of the values assigned to name above offset before."""
    found = [m for m in _cached(ctx, "assigned", _make_assigned).get(name, ()) if before - reach <= m.start() < before]
    return [(m.end(), _value_end(ctx, m.end())) for m in found[-6:]]


def _slots(ctx, a, b):
    """(offset of $, start, end) of every template expression between a and b."""
    pairs = _pairs(ctx)
    skip = a
    for m in _SLOT.finditer(ctx.code, a, b):
        if m.start() < skip:
            continue
        if m.group(1):
            yield m.start(), m.start(1), m.end(1)
        else:
            close = pairs.get(m.end() - 1)
            if close is not None:
                skip = close
                yield m.start(), m.end(), close


def _with_names(ctx, a, b):
    """The nostr text of [a:b] plus the names used as $name in its strings."""
    return ctx.nostr[a:b] + "".join(" %s " % ctx.code[x:y] for d, x, y in _slots(ctx, a, b) if x == d + 1)


def _is_string(ns):
    ns = ns.strip()
    return len(ns) > 1 and ns[0] == '"' and ns[-1] == '"' and _split_quotes(ns)


def _split_quotes(ns):
    """True when ns is one string literal; code inside ${} may hold more of them."""
    depth, q = 0, 3 if ns.startswith('"""') else 1
    i, end = q, len(ns) - q
    while i < end:
        c = ns[i]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
        elif c == '"' and depth == 0:
            return False
        i += 1
    return True


_TRIM = re.compile(r"\s*\.\s*(?:trimIndent|trimMargin|trim|toString|lowercase|uppercase)\s*\([^()]{0,20}\)\s*\Z|\s*!!\s*\Z")


def _strip(ctx, a, b):
    ns = ctx.nostr
    while True:
        while a < b and ns[a].isspace():
            a += 1
        while b > a and ns[b - 1].isspace():
            b -= 1
        m = _TRIM.search(ns, max(a, b - 60), b)
        if not m or m.start() <= a:
            return a, b
        b = m.start()


def _string_of(ctx, a, b, depth=0):
    """The text of a constant String expression, or None."""
    text = ""
    for x, y in _split_top(ctx.nostr[a:b], "+"):
        x, y = _strip(ctx, a + x, a + y)
        name = ctx.nostr[x:y].split(".")[-1]
        if _is_string(ctx.nostr[x:y]):
            if _SLOT.search(ctx.code, x, y):
                return None
            text += ctx.code[x:y].strip('"')
        elif depth < 2 and re.match(r"\w+\Z", name):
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
    if ctx.code[a - 1:a] == "$":        # $name is blank in the nostr view
        return _safe_name(ctx, ctx.code[a:b], a, depth, fragment)
    a, b = _strip(ctx, a, b)
    ns = ctx.nostr
    t = ns[a:b]
    if not t or _NUMBER.match(t):
        return True
    if t[0] == "(" and _pairs(ctx).get(a) == b - 1:
        return _safe(ctx, a + 1, b - 1, depth, fragment)
    if t.startswith("if") and re.match(r"if\s*\(", t):
        close = _pairs(ctx).get(ns.find("(", a))
        els = re.compile(r"\belse\b").search(ns, close or b, b)
        if not close or not els:
            return False
        return all(_safe(ctx, x, y, depth, fragment) for x, y in (_unbrace(ctx, close + 1, els.start()), _unbrace(ctx, els.end(), b)))
    if re.match(r"when\b", t):
        branches = re.findall(r"->\s*([^\n]+)", t)
        return bool(branches) and all(_is_string(x) or re.match(r"(?:throw|error|return)\b", x) for x in branches)
    elvis = t.find("?:")
    if elvis > 0 and t[:elvis].count("(") == t[:elvis].count(")") and t[:elvis].count("{") == t[:elvis].count("}"):
        right = t[elvis + 2:].strip()
        return _safe(ctx, a, a + elvis, depth, fragment) and (
            re.match(r"(?:throw|error|return|badRequest)\b", right) is not None or _safe(ctx, a + elvis + 2, b, depth, fragment))
    plus = _split_top(t, "+")
    if len(plus) > 1:
        return all(_safe(ctx, a + x, a + y, depth, fragment) for x, y in plus)
    if _is_string(t):
        return all(_safe(ctx, x, y, depth + 1, fragment and not _IN_QUOTES.search(ctx.code, a, d)) for d, x, y in _slots(ctx, a, b))
    if any(len(_split_top(t, op)) > 1 for op in "*/%"):
        return True
    if _NUM_EXPR.search(t) or _LOOKUP.match(t) or '"?"' in ctx.code[a:b] or "nCopies" in t:
        return True
    call = re.match(r"(?:\w+\.)*(\w+)\s*\(", t)
    if fragment and call and (_FRAGMENT.search(call.group(1)) or re.match(r"quote\w*(?:Ident|Name|Column|Table)", call.group(1))):
        return True
    if fragment and re.search(r"\bjoinToString\s*[({]", t) and re.match(r"\w*(?i:cond|clause|where|column|field|predicate|part|filter)\w*\.", t):
        return True
    return _DOTTED.match(t) is not None and _safe_name(ctx, t, a, depth, fragment)


def _safe_name(ctx, t, at, depth, fragment):
    """_safe for a variable or a dotted name read at offset at."""
    last = re.sub(r"[()!]", "", t).split(".")[-1]
    if _CONST.match(last) and len(last) > 1:
        return True
    if "." in t and not t.startswith("this") and last in ("sql", "column", "clause", "orderBy", "tableName", "columnName"):
        return True
    if fragment and _FRAGMENT.search(last):
        return True
    if "." in t or depth > 3:
        return False
    if _NUM_TYPE.match(_decl_type(ctx, t, at)):
        return True
    values = _assigned(ctx, t, at)
    return bool(values) and all(_safe(ctx, x, y, depth + 1, fragment) for x, y in values)


def _unbrace(ctx, a, b):
    a, b = _strip(ctx, a, b)
    return (a + 1, b - 1) if ctx.nostr[a:a + 1] == "{" and _pairs(ctx).get(a) == b - 1 else (a, b)


def _unsafe_text(ctx, a, b, slots_only=False):
    """True when the String expression at [a:b] splices an unsafe value into its literals.

    slots_only: count only a value inside quotes or after ORDER BY (used for fragments of SQL)."""
    ns, code = ctx.nostr, ctx.code
    if '"' not in ns[a:b]:
        return False
    before = ""
    for x, y in _split_top(ns[a:b], "+"):
        x, y = _strip(ctx, a + x, a + y)
        if _is_string(ns[x:y]):
            for d, p, q in _slots(ctx, x, y):
                head = code[x:d].lstrip('"')
                quoted = bool(_IN_QUOTES.search(head))
                if (not slots_only or _QUOTE_SLOT.search(head) or _ORDER_SLOT.search(head)) and not _safe(ctx, p, q, 0, not quoted):
                    return True
            before = code[x:y].strip('"')
            continue
        quoted = bool(_IN_QUOTES.search(before))
        slot = _QUOTE_SLOT.search(before) if quoted else _ORDER_SLOT.search(before)
        if (slot or not slots_only) and not _safe(ctx, x, y, 0, not quoted):
            return True
        before = ""
    return False


_FUN = re.compile(r"((?:\b(?:override|private|public|internal|protected|open|final|abstract|inline|operator|suspend|tailrec|actual)\s+)*)"
                  r"\bfun\s+(?:<[^<>()\n]{0,80}>\s*)?(?:[\w.<>?*, ]{1,80}\.)?(\w+|`[^`\n]{1,120}`)\s*\(")
_FUN_BODY = re.compile(r"(?:(?<!\s)\s*)?(?::[^\n{=]{1,200}\s*)?([{=])")


def _make_functions(ctx):
    out, pairs, ns = [], _pairs(ctx), ctx.nostr
    for m in _FUN.finditer(ns):
        close = pairs.get(m.end() - 1)
        body = _FUN_BODY.match(ns, close + 1) if close is not None else None
        if body is None:
            continue        # interface or abstract: no body
        a = body.start(1)
        b = pairs.get(a) if body.group(1) == "{" else _value_end(ctx, a + 1)
        if b is not None:
            out.append(("suspend" in m.group(1), m.group(2), m.start(2), a, b))
    return out


def _functions(ctx):
    """[(is suspend, name, offset of the name, body start, body end)] of functions with a body."""
    return _cached(ctx, "functions", _make_functions)


def _suspend_bodies(ctx):
    return [(a, b) for sus, _, _, a, b in _functions(ctx) if sus]


def _function_at(ctx, off):
    best = None
    for f in _functions(ctx):
        if f[3] <= off <= f[4]:
            best = f
    return best


def _blocks(ctx, rx):
    """(match, "{", "}") of name(args) { ... } or name { ... }; rx ends after the name."""
    ns, pairs = ctx.nostr, _pairs(ctx)
    ws = re.compile(r"[ \t]*")
    for m in rx.finditer(ns):
        p = ws.match(ns, m.end()).end()
        if ns[p:p + 1] == "(":
            close = pairs.get(p)
            if close is None:
                continue
            p = ws.match(ns, close + 1).end()
        if ns[p:p + 1] == "{" and pairs.get(p) is not None:
            yield m, p, pairs[p]


def _inside(spans, off):
    return any(a < off < b for a, b in spans)


# --- S1 --------------------------------------------------------------------

_SQL_CALL = re.compile(
    r"(?:\.\s*|\b)(createQuery|createNativeQuery|createSQLQuery|createMutationQuery|createNativeMutationQuery|prepareStatement"
    r"|prepareCall|executeQuery|executeUpdate|queryForObject|queryForList|queryForMap|queryForRowSet|execute|batchUpdate|query"
    r"|update|sql|exec|execSQL|rawQuery|rawQueryWithFactory|compileStatement|SimpleSQLiteQuery|RoomRawQuery)[ \t]*\("
)
_SQL_ONLY = re.compile(
    r"(?:create\w*Query|prepare\w+|executeQuery|executeUpdate|queryFor\w+|execSQL|rawQuery\w*|compileStatement|SimpleSQLiteQuery|RoomRawQuery)\Z"
)
_SQL_START = re.compile(r"(?:=|\breturn\b|\bStringBuilder\s*\()\s*(?=\"{1,3}\s*" + _SQL_HEAD + ")")
_FRAGMENT_ADD = re.compile(r"\w\s*\+=\s*(?=[^;\n]{0,300}\")")
_APPEND = re.compile(r"\bappend\s*\(")
_SQLITE_CALL = re.compile(r"\.\s*(?:delete|update|query|updateWithOnConflict)\s*\(")


def sql_template(ctx):
    """S1: an unsafe value in SQL text: in the call, in a variable, appended, or in an SQLite where clause."""
    ns, code = ctx.nostr, ctx.code
    lines = set()
    for start, op, cl in _calls(ctx, _SQL_CALL):
        args = _args(ctx, op, cl)
        name = re.search(r"\w+", ns[start:op]).group()
        if ns[max(0, start - 4):start].endswith("fun ") or not args:
            continue
        a, b = args[0]
        if (_SQL_ONLY.match(name) and '"' in ns[a:b] or _is_sql(code[a:b])) and _unsafe_text(ctx, a, b):
            lines.add(ctx.line_of(start + ns[start:op].find(name)))
    for m in _SQL_START.finditer(code):
        if ns[m.start()] != " " and ns[m.end():m.end() + 1] == '"':
            end = _value_end(ctx, m.end())
            if _is_sql(code[m.end():end]) and _unsafe_text(ctx, m.end(), end):
                lines.add(ctx.line_of(m.start()))
    if re.search(_SQL_HEAD, code):
        adds = [(m.start(), m.end(), _value_end(ctx, m.end())) for m in _FRAGMENT_ADD.finditer(ns)]
        adds += [(s, op + 1, cl) for s, op, cl in _calls(ctx, _APPEND, 2000)]
        for start, a, b in adds:
            if _SQL_WORD.search(code, a, b) and _unsafe_text(ctx, a, b, True):
                lines.add(ctx.line_of(start))
    if ctx.has(r"\b(?:SQLiteDatabase|SupportSQLiteDatabase|SQLiteOpenHelper)\b"):
        for start, op, cl in _calls(ctx, _SQLITE_CALL):
            if any(_unsafe_text(ctx, a, b, True) for a, b in _args(ctx, op, cl)[1:]):
                lines.add(ctx.line_of(start))
    for line in sorted(lines):
        yield line, None


_EXEC = re.compile(r"\b(?:Runtime\s*\.\s*getRuntime\s*\(\s*\)|rt|runtime)\s*\.\s*exec\s*\(")
_BUILDER = re.compile(r"\bProcessBuilder\s*\(|\.\s*command\s*\(")
_LIST = re.compile(r"(?:(?<!\s)\s*)?(?:listOf|arrayOf|mutableListOf)\s*\(")
_SHELL = re.compile(r"\"(?:/usr)?(?:/bin/|/system/bin/)?(?:(?:ba|z|da|k|a)?sh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh|su)\"\Z", re.I)
_SHELL_FLAG = re.compile(r"\"(?:-\w*c|/[ck]|-command)\"\Z", re.I)


def exec_shell(ctx):
    """S1: a command line, or the script of sh -c, glued together from data."""
    for rx in (_EXEC, _BUILDER):
        if rx is _BUILDER and "ProcessBuilder" not in ctx.nostr:
            return
        for start, op, cl in _calls(ctx, rx):
            args = _args(ctx, op, cl)
            m = _LIST.match(ctx.nostr, op + 1, cl)
            if m:
                args = _args(ctx, m.end() - 1, _pairs(ctx).get(m.end() - 1, cl))
            if rx is _EXEC and args and not m:
                a, b = args[0]
            elif len(args) > 2 and _SHELL.match(ctx.code[args[0][0]:args[0][1]].strip()) \
                    and _SHELL_FLAG.match(ctx.code[args[1][0]:args[1][1]].strip()):
                a, b = args[2]
            else:
                continue
            name = ctx.nostr[a:b].strip()
            if _unsafe_text(ctx, a, b) or re.match(r"\w+\Z", name) and any(_unsafe_text(ctx, x, y) for x, y in _assigned(ctx, name, a)):
                yield ctx.line_of(start), None


# --- S2, S4, S5 ------------------------------------------------------------

_NOT_NULL = re.compile(
    r"\bcall\s*\.\s*(?:(parameters)|request\s*\.\s*(?:queryParameters|headers|cookies)|receiveParameters\s*\(\s*\))\s*\[([^\]\n]{1,80})\]\s*!!"
    r"|\bintent\s*\??\.\s*(?:get\w*Extra\s*\([^()\n]{1,80}\)|extras|data)\s*!!"
)


def not_null_input(ctx):
    """S2: !! on a value the client may leave out. A path parameter of the route is always there."""
    for m in _NOT_NULL.finditer(ctx.nostr):
        if m.group(1):
            key = ctx.code[m.start(2):m.end(2)].strip().strip('"')
            if re.search(r"\{%s(?:\.\.\.)?\}" % re.escape(key), ctx.code):
                continue
        yield ctx.line_of(m.start()), None


_DEFAULT_TYPING = re.compile(r"\b(?:enableDefaultTyping|activateDefaultTyping(?:AsProperty)?)\s*\(")
_CLASS_TYPING = re.compile(r"@JsonTypeInfo\s*\([^()]{0,300}\bId\s*\.\s*(?:CLASS|MINIMAL_CLASS)\b")


def jackson_typing(ctx):
    """S4: the JSON names the class to instantiate."""
    if not ctx.has(r"\.\s*allowIf(?:SubType|BaseType)\s*\(\s*(?:\"[\w.]+\"|(?!(?:Any|Object)\b)\w+::class)"):
        for m in _DEFAULT_TYPING.finditer(ctx.nostr):
            yield ctx.line_of(m.start()), None
    for m in _CLASS_TYPING.finditer(ctx.nostr):
        yield ctx.line_of(m.start()), None


_CLIENT_NAME = re.compile(r"\b(?:originalFile[nN]ame|submittedFileName|getOriginalFilename\s*\(\s*\)|getSubmittedFileName\s*\(\s*\))")
_PATH_BUILD = re.compile(
    r"(?<![\w.])(?:java\.io\.)?(?:File|FileOutputStream|FileInputStream|Path|FileSystemResource)\s*\(|\b(?:Paths\s*\.\s*get|Path\s*\.\s*of)\s*\("
    r"|(?:\)|\b(?!\w*(?:[rR]esolver|[sS]ervice)\b)\w+)\s*\.\s*resolve\s*\("
)
_BASENAME = re.compile(r"\.\s*fileName\b|\bgetFileName\s*\(|(?i:extension|getExt|sanitize|safeName|slug|uuid)|\.\s*replace\s*\(|\bsubstringAfterLast\b")
_CONTAINED = re.compile(r"\.\s*startsWith\s*\(|\bparent\w*\s*==|\bmatches\b|\bin\s+[A-Z][A-Z_]+\b|(?i:\b(?:validate|check|assert|ensure|safe|allowed)\w*)\s*\(")


def upload_name_in_path(ctx):
    """S5: the client's file name decides where the upload is stored."""
    ns = ctx.nostr
    if _CLIENT_NAME.search(ns) is None:
        return
    names = set()
    for name, found in _cached(ctx, "assigned", _make_assigned).items():
        for m in found[:20]:
            text = ns[m.end():_value_end(ctx, m.end())]
            if _CLIENT_NAME.search(text) and not _BASENAME.search(text) and not _PATH_BUILD.search(text):
                names.add(name)
    last = 0
    for start, op, cl in _calls(ctx, _PATH_BUILD, 600):
        text = _with_names(ctx, op, cl)
        if not (_CLIENT_NAME.search(text) or any(re.search(r"(?<![\w.])%s(?!\w)" % n, text) for n in names)):
            continue
        if _BASENAME.search(text) or re.match(r"\s*\.\s*(?:extension|name|nameWithoutExtension)\b", ns[cl + 1:cl + 40]):
            continue
        fn = _function_at(ctx, start)
        a, b = (fn[3], fn[4]) if fn else (max(0, start - 600), start + 600)
        line = ctx.line_of(start)
        if line != last and not _CONTAINED.search(ctx.code, a, b):
            last = line
            yield line, None


# --- S7 --------------------------------------------------------------------

_PERMIT_ALL = re.compile(
    r"\bauthorize\s*\(\s*(?:anyRequest|anyExchange|\"/\*\*\")\s*,\s*permitAll\s*\)"
    r"|\.\s*(?:any(?:Request|Exchange)\s*\(\s*\)|(?:requestMatchers|antMatchers|pathMatchers)\s*\(\s*\"/\*\*\"\s*\))\s*\.\s*permitAll\s*\(\s*\)"
)


def permit_all(ctx):
    """S7: the catch-all rule lets everybody in; a chain limited by securityMatcher() may do that."""
    for m in _PERMIT_ALL.finditer(ctx.code):
        if ctx.nostr[m.start()] != " " and not re.search(r"\bsecurityMatchers?\s*[({]", ctx.nostr[max(0, m.start() - 500):m.start()]):
            yield ctx.line_of(m.start()), None


_JWT_UNSIGNED = re.compile(r"\.\s*(?:parseUnsecuredClaims|parseUnsecuredContent|parseClaimsJwt|parsePlaintextJwt|unsecured)\s*\(|\bAlgorithm\s*\.\s*none\s*\(")
_JWT_DECODE = re.compile(r"\bJWT\s*\.\s*decode\s*\(|\b(?:SignedJWT|JWTParser)\s*\.\s*parse\s*\(")
_JWT_HARMLESS = re.compile(r"(?:(?<!\s)\s*)?\??\.\s*(?:keyId|header\w*|expiresAt\w*|algorithm|issuer)\b")


def jwt_unverified(ctx):
    """S7: a server reads claims from a token whose signature nobody checked."""
    for m in _JWT_UNSIGNED.finditer(ctx.nostr):
        yield ctx.line_of(m.end()), None
    if ctx.has(r"\.\s*verify\s*\(|\bJWT\s*\.\s*require\s*\(|\bJWTProcessor\b|\bJwtDecoder\b|\bverifyWith\s*\(|\bimport\s+androidx?\."):
        return
    for start, op, cl in _calls(ctx, _JWT_DECODE):
        if not _JWT_HARMLESS.match(ctx.nostr, cl + 1):
            yield ctx.line_of(start), None


# --- S10 -------------------------------------------------------------------

_TRUST_NAME = re.compile(
    r"\b(?:NoopHostnameVerifier|TrustAllStrategy|TrustSelfSignedStrategy|AllowAllHostnameVerifier|ALLOW_ALL_HOSTNAME_VERIFIER|InsecureTrustManagerFactory)\b"
)
_TRUST_LAMBDA = re.compile(r"\b[hH]ostnameVerifier\s*(?:[=(]\s*(?:HostnameVerifier\s*)?)?\{[^{}\n]{0,60}->\s*true\s*\}|\bTrustStrategy\s*\{[^{}\n]{0,60}->\s*true\s*\}")


def tls_trust_all(ctx):
    """S10: certificate or host name verification switched off."""
    for i, line in enumerate(ctx.nostr_lines):
        if _TRUST_NAME.search(line) and not _IMPORT.match(line):
            yield i + 1, None
    for m in _TRUST_LAMBDA.finditer(ctx.nostr):
        yield ctx.line_of(m.start()), "HostnameVerifier that always returns true: no TLS host name check"
    for _, name, at, a, b in _functions(ctx):
        body = ctx.nostr[a + 1:b].strip()
        if name == "checkServerTrusted" and body in ("", "Unit", "return"):
            yield ctx.line_of(at), "Empty checkServerTrusted(): every TLS certificate is accepted"
        elif name == "verify" and body in ("true", "return true") and "SSLSession" in ctx.nostr[at:a]:
            yield ctx.line_of(at), "HostnameVerifier that always returns true: no TLS host name check"


_RANDOM_USE = re.compile(
    r"\b(?:kotlin\.random\.|java\.util\.)?Random(?:\s*\([^()\n]{0,60}\)|\.Default)?\s*\.\s*(?:next\w+|ints)\s*\(|\bMath\s*\.\s*random\s*\("
    r"|\bThreadLocalRandom\s*\.\s*current\s*\(\s*\)\s*\.\s*next\w+\s*\(|\.\s*(?:random|shuffled)\s*\((?=\s*\))"
    r"|\b(\w+)\s*\.\s*next(?:Int|Long|Bytes|Double|Float)\s*\("
)
_RANDOM_VAR = re.compile(r"\bva[lr]\s+(\w+)\s*(?::\s*Random\s*)?=\s*(?:kotlin\.random\.|java\.util\.)?Random\b|\b(\w+)\s*:\s*(?:java\.util\.|kotlin\.random\.)?Random\b")


def random_for_secret(ctx):
    """S10: a predictable generator makes a token, code, password, nonce or key."""
    ns = ctx.nostr
    weak = set(a or b for a, b in _RANDOM_VAR.findall(ns)) - set(re.findall(r"\b(\w+)\s*(?::\s*\w+\s*)?=\s*SecureRandom\b", ns))
    spans = None
    seen = set()
    for m in _RANDOM_USE.finditer(ns):
        if m.group(1) is not None and m.group(1) not in weak:
            continue
        line = ctx.line_of(m.start())
        if line in seen:
            continue
        if spans is None:
            spans = [(n, x.end(), _value_end(ctx, x.end())) for n, f in _cached(ctx, "assigned", _make_assigned).items() for x in f[:40]]
        text = ctx.code[ns.rfind("\n", 0, m.start()) + 1:m.end() + 60]
        shape = bool(_OTP_SHAPE.search(text))
        names = [n for n, a, b in spans if a <= m.start() < b]
        names += re.findall(r"(\w+)\s*=(?!=)", ns[ns.rfind("\n", 0, m.start()) + 1:m.start()][-200:])   # user.token = .., token = ..
        close = _pairs(ctx).get(m.end() - 1)
        if "nextBytes" in m.group() and close:
            names.append(ns[m.end():close].strip())
        hit = any(_is_secret_name(n, shape) for n in names)
        if not hit and not _PAUSE.search(ns, ns.rfind("\n", 0, m.start()) + 1, m.start()):
            fn = _function_at(ctx, m.start())
            hit = fn is not None and _makes_secret(fn[1], shape or bool(_OTP_SHAPE.search(ctx.code, fn[3], fn[4])))
        if hit:
            seen.add(line)
            yield line, None


_CIPHER = re.compile(r"\bCipher\s*\.\s*getInstance\s*\(")
_IV_SPEC = re.compile(r"\b(?:IvParameterSpec|GCMParameterSpec)\s*\(")
_FIXED_BYTES = re.compile(r"\AByteArray\s*\(\s*\w+\s*\)\Z|\AbyteArrayOf\s*\(|\A(?:\"[ ]*\"|[A-Z][A-Z0-9_]*)\s*\.\s*(?:toByteArray|encodeToByteArray)\s*\(")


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
        text = ns[args[k][0]:args[k][1]].strip()
        fixed = bool(_FIXED_BYTES.match(text))
        if re.match(r"\w+\Z", text):
            values = _assigned(ctx, text, start)
            if values:
                x, y = values[-1]
                fixed = bool(_FIXED_BYTES.match(ns[x:y].strip())) and re.search(r"\b%s\b" % text, ns[y:start]) is None
        if fixed:
            yield ctx.line_of(start), "Constant IV or nonce: the same key and IV pair repeats, which breaks the cipher"


def ssl_error_proceed(ctx):
    """S10: the WebView goes on after a certificate error."""
    for _, name, at, a, b in _functions(ctx):
        if name == "onReceivedSslError" and not re.search(r"\.\s*cancel\s*\(", ctx.nostr[a:b]):
            m = re.search(r"\.\s*proceed\s*\(", ctx.nostr[a:b])
            if m:
                yield ctx.line_of(a + m.start()), None


# --- S11 -------------------------------------------------------------------

_LOG = re.compile(
    r"\bLog\s*\.\s*(?:v|d|i|w|e|wtf)\s*\(|\bTimber\s*(?:\.\s*tag\s*\([^()\n]{0,60}\)\s*)?\.\s*(?:v|d|i|w|e)\s*\(|(?<![\w.])println\s*\("
    r"|\b_?(?:log|logger|LOG|LOGGER)\s*\.\s*(?:trace|debug|info|warn|error)\s*[({]"
)


def log_secret(ctx):
    """S11: the value of a password, token or key goes to a log."""
    for start, op, cl in _calls(ctx, _LOG, 1500):
        plain = [ctx.code[x:y] for d, x, y in _slots(ctx, op, cl) if x == d + 1]
        if _logs_secret(ctx.nostr[op + 1:cl]) or any(_names_secret(n) for n in plain):
            yield ctx.line_of(start), None


_PUT_STRING = re.compile(r"\bputString\s*\(")


def prefs_secret(ctx):
    """S11: a token or password stored under a key of SharedPreferences."""
    for start, op, cl in _calls(ctx, _PUT_STRING):
        args = _args(ctx, op, cl)
        key = ctx.code[args[0][0]:args[0][1]].strip().strip('"').split(".")[-1] if args else ""
        if not re.match(r"[\w-]{2,60}\Z", key):
            continue
        words = _words(key.replace("-", "_"))
        if len(words) > 1 and words[-1] in ("key", "pref") and words[-2] != "api" and words[-2] in _LOG_LAST | {"pin"}:
            words = words[:-1]
        if not words or set(words) & {"fcm", "push", "device", "page", "sync"}:
            continue
        if words[-1] in _LOG_LAST or words[-1] == "pin" or tuple(words[-2:]) in _LOG_LAST2 | {("session", "id")}:
            yield ctx.line_of(start), None


# --- S15, S16, S19 ---------------------------------------------------------

_CORS_ANY = re.compile(r"\b(?:set|add)?[aA]llowedOrigin(?:Pattern)?s?\s*(?:\(\s*|=\s*)(?:\w+\s*\(\s*)?\"\*\"")
_CORS_CREDENTIALS = re.compile(r"\b(?:setA|a)llowCredentials\s*(?:\(\s*true\s*\)|=\s*true\b)")
_CORS_BLOCK = re.compile(r"\binstall(?=\s*\(\s*CORS\s*\))")
_CROSS_ORIGIN = re.compile(r"@CrossOrigin\s*\(")


def cors_credentials(ctx):
    """S15: any origin plus cookies: Ktor CORS plugin, Spring mapping, @CrossOrigin."""
    ns, code = ctx.nostr, ctx.code
    for m, a, b in _blocks(ctx, _CORS_BLOCK):
        any_host = re.search(r"\banyHost\s*\(\s*\)", ns[a:b])
        if any_host and re.search(r"\ballowCredentials\s*=\s*true\b", ns[a:b]):
            yield ctx.line_of(a + any_host.start()), None
    borders = [m.start() for m in re.finditer(r"\baddMapping\s*\(|\bCorsConfiguration\s*\(", ns)]
    parts = set(sum(1 for b in borders if b <= m.start()) for m in _CORS_CREDENTIALS.finditer(code))
    for m in _CORS_ANY.finditer(code):
        if sum(1 for b in borders if b <= m.start()) in parts:
            yield ctx.line_of(m.start()), None
    for start, op, cl in _calls(ctx, _CROSS_ORIGIN, 800):
        text = code[op:cl]
        if re.search(r"allowCredentials\s*=\s*\"true\"", text) and re.search(r"(?:origins|originPatterns|value)\s*=\s*\[\s*\"\*\"", text):
            yield ctx.line_of(start), None


_CSRF_OFF = re.compile(
    r"\bcsrf\s*(?:\{\s*(?:\w+\s*->\s*)?(?:\w+\s*\.\s*)?disable\s*\(\s*\)\s*\}|\(\s*\)\s*\.\s*disable\s*\(\s*\)|\(\s*[\w.<>]+\s*::\s*disable\s*\))"
)


def csrf_disabled(ctx):
    """S15: CSRF off in a configuration that does not declare itself stateless."""
    if ctx.has(r"\bSTATELESS\b") and not ctx.has(r"\b(?:formLogin|httpBasic|rememberMe|oauth2Login)\s*(?:\(\s*(?![\w.<>\s]+::\s*disable)|\{(?!\s*(?:\w+\s*\.\s*)?disable))"):
        return
    for m in _CSRF_OFF.finditer(ctx.nostr):
        yield ctx.line_of(m.start()), None


_BROAD = r"\bcatch\s*\(\s*(\w+)\s*:\s*(?:[\w.]*\.)?(?:Exception|Throwable|RuntimeException%s)\s*\)\s*\{"
_BROAD_CATCH = re.compile(_BROAD % "")
_BROAD_CATCH_INT = re.compile(_BROAD % "|InterruptedException")
_CANCEL_CLAUSE = re.compile(r"\bcatch\s*\(\s*\w+\s*:\s*(?:[\w.]*\.)?CancellationException\s*\)\s*\Z")


def _cancellation_catches(ctx):
    """Offsets of broad catches in suspend functions that swallow CancellationException."""
    ns, pairs = ctx.nostr, _pairs(ctx)
    bodies = _suspend_bodies(ctx)
    openers = {c: o for o, c in pairs.items()} if bodies else {}
    out = []
    for m in _BROAD_CATCH.finditer(ns):
        close = pairs.get(m.end() - 1)
        if close is None or not _inside(bodies, m.start()):
            continue
        if re.search(r"\bthrow\b|\bensureActive\b|\bCancellationException\b", ns[m.end():close]):
            continue
        end, handled = m.start(), False
        for _ in range(4):      # earlier clauses of the same try
            first = openers.get(ns.rfind("}", 0, end))
            if first is None:
                break
            tried = ns[first + 1:ns.rfind("}", 0, end)].strip()
            handled = _CANCEL_CLAUSE.search(ns, max(0, first - 200), first) is not None
            back = ns.rfind("catch", 0, first)
            if handled or back < 0 or not re.match(r"catch\s*\([^(){}]*\)\s*\Z", ns[back:first]):
                break
            end = back
        if not handled and not _TRY_PARSE_ONLY.match(tried if first is not None else "") and "(" in (tried if first is not None else "("):
            out.append(m.start())
    return out


def catch_cancellation(ctx):
    """S16: structured concurrency breaks when CancellationException is swallowed."""
    for off in _cached(ctx, "cancellation", _cancellation_catches):
        yield ctx.line_of(off), None


def swallowed(ctx):
    """S16: see _swallowed; a line that catch_cancellation reports is left to it."""
    taken = set(ctx.line_of(off) for off in _cached(ctx, "cancellation", _cancellation_catches))
    for line, text in _swallowed(ctx, _BROAD_CATCH_INT):
        if line not in taken:
            yield line, text


_RESPONSE = re.compile(r"\bcall\s*\.\s*respond(?:Text|Json)?\s*(?:<[^()\n]{0,40}>)?\s*\(|\.\s*(?:body|bodyValue|sendError)\s*\(|\bResponseEntity\s*(?:<[^()\n]{0,40}>)?\s*\(")
_EX_TEXT = re.compile(r"(?<![\w.])(\w+)\s*\??\.\s*(?:message|localizedMessage|stackTraceToString|toString)\b")
_EX_NAME = re.compile(r"\A(?:e|ex|exc|t|th|err|cause|\w*[eE]xception|throwable)\Z")
_INTERNAL_EX = re.compile(r"\A(?:Exception|Throwable|RuntimeException|IOException|SQLException|\w*(?:DataAccess|DataIntegrity|Persistence|NullPointer)\w*|)\Z")
_HANDLER = re.compile(r"\bexception\s*<\s*([\w.]+)\s*>\s*(?:\(\s*)?\{\s*\w+\s*,\s*(\w+)\s*->")


def exception_text(ctx):
    """S16: the message of an unexpected exception is sent to the client."""
    handlers = [(m.start(), m.group(2), m.group(1).split(".")[-1]) for m in _HANDLER.finditer(ctx.nostr)]
    for start, op, cl in _calls(ctx, _RESPONSE, 1500):
        names = _EX_TEXT.findall(ctx.nostr[op:cl]) + [ctx.code[x:y] for _, x, y in _slots(ctx, op, cl)]
        for name in names:
            if _EX_NAME.match(name):
                kind = ([k for at, n, k in handlers if n == name and at < start][-1:] or [_decl_type(ctx, name, start)])[0]
                if _INTERNAL_EX.match(kind):
                    yield ctx.line_of(start), None
                    break


_PENDING = re.compile(r"\bPendingIntent\s*\.\s*get(?:Activity|Activities|Broadcast|Service|ForegroundService)\s*\(")
_LITERAL_FLAGS = re.compile(r"\A(?:flags\s*=\s*)?(?:0|(?:\w+\.)*FLAG_\w+(?:\s+or\s+(?:\w+\.)*FLAG_\w+)*)\Z")


def pending_intent(ctx):
    """S19: the flags are written out and name neither FLAG_IMMUTABLE nor FLAG_MUTABLE."""
    for start, op, cl in _calls(ctx, _PENDING):
        args = _args(ctx, op, cl)
        if len(args) > 3:
            flags = ctx.nostr[args[3][0]:args[3][1]].strip()
            if _LITERAL_FLAGS.match(flags) and "MUTABLE" not in flags:
                yield ctx.line_of(start), None


_COMPONENT = re.compile(r"<(activity|activity-alias|service|receiver|provider)\b([^<>]{0,3000}?)(/?)>")
_EXPORTED = re.compile(r"\bandroid:exported\s*=\s*[\"']true[\"']")
_GUARDED = re.compile(r"\bandroid:(?:permission|readPermission|writePermission)\s*=|\btools:node\s*=\s*[\"']remove")


def manifest_exported(ctx):
    """S19: an exported component with no permission; not the launcher and not an app link."""
    code = ctx.code
    for m in _COMPONENT.finditer(code):
        if not _EXPORTED.search(m.group(2)) or _GUARDED.search(m.group(2)):
            continue
        if not m.group(3):
            end = code.find("</%s>" % m.group(1), m.end())
            inner = code[m.end():end if end > 0 else m.end()]
            if "android.intent.category.LAUNCHER" in inner or "android.intent.category.BROWSABLE" in inner:
                continue
        yield ctx.line_of(m.start()), None


_DOMAIN_CONFIG = re.compile(r"<(base-config|domain-config)\b[^<>]{0,200}\bcleartextTrafficPermitted\s*=\s*[\"']true[\"'][^<>]{0,200}>")
_USER_CERTS = re.compile(r"<certificates\b[^<>]{0,200}\bsrc\s*=\s*[\"']user[\"']")
_LOCAL_HOST = re.compile(r"\A\s*(?:localhost|10\.0\.[23]\.2|127\.0\.0\.1|\[?::1\]?|192\.168\.[\d.]+|\w+\.(?:local|test|localhost))\s*\Z")


def network_security(ctx):
    """S19: cleartext for a public host, or user-installed CAs, outside <debug-overrides>."""
    code = re.sub(r"<debug-overrides\b[\s\S]{0,4000}?</debug-overrides>", lambda m: re.sub(r"[^\n]", " ", m.group()), ctx.code)
    for m in _DOMAIN_CONFIG.finditer(code):
        end = code.find("</%s>" % m.group(1), m.end())
        hosts = re.findall(r"<domain\b[^<>]{0,120}>([^<>]{1,200})</domain>", code[m.end():end]) if end > 0 else []
        if not hosts or not all(_LOCAL_HOST.match(h) for h in hosts):
            yield ctx.line_of(m.start()), "Cleartext HTTP allowed in the network security config"
    for m in _USER_CERTS.finditer(code):
        yield ctx.line_of(m.start()), "User-installed CAs trusted in release builds: a proxy certificate can read the traffic"


# --- P6 --------------------------------------------------------------------

_LOOP = re.compile(r"\bfor\s*\(")
_ITERATE = re.compile(r"\.\s*(?:forEach|forEachIndexed|map|mapIndexed|mapNotNull|flatMap|onEach|associateWith|associate)(?=\s*\{)")
_BATCHED = re.compile(r"\b(?:chunked|windowed|partition|batches|pages)\b|\bstep\b|(?i:attempt|retr(?:y|ies))|\b(?:batch|chunk|page|shard)\w*\s+in\b")
_DB_CALL = re.compile(
    r"\b(?:\w*(?:Repository|Repo|Dao|DAO)|em|\w*[eE]ntityManager|\w*[jJ]dbcTemplate|\w*[jJ]dbcClient|jdbc|\w*[mM]ongoTemplate)\s*\.\s*"
    r"(?:find(?!AllById\b|\w*In\s*\()\w*|getReferenceById|getById|getOne|get(?:By\w+)?|load\w*|query(?:For\w+)?|count\w*|exists\w*"
    r"|save|saveAndFlush|insert|upsert|delete|deleteById|deleteBy\w+|update(?!\w*Builder\b)\w*|select\w*)\s*\("
    r"|\b[A-Z]\w+\s*\.\s*(?:insert|insertIgnore|insertAndGetId|upsert|deleteWhere)\s*[({]"
    r"|\b[A-Z]\w+\s*\.\s*(?:select|selectAll|update)\s*(?:\(\s*\)|\([^()\n]{0,200}\))?\s*(?:\.\s*where\s*)?\{"
)


def query_in_loop(ctx):
    """P6: one round trip per item. The query in the head of the loop is not one."""
    ns, pairs = ctx.nostr, _pairs(ctx)
    spans = []
    for m in _LOOP.finditer(ns):
        close = pairs.get(m.end() - 1)
        if close is None or _BATCHED.search(ns, m.end(), close):
            continue
        a = _skip_ws(ns, close + 1)
        spans.append((a, pairs.get(a, a) if ns[a:a + 1] == "{" else _value_end(ctx, a)))
    for m, a, b in _blocks(ctx, _ITERATE):
        chain = ns[max(0, m.start() - 200):m.start()].split("\n\n")[-1]
        if not _BATCHED.search(chain) and not re.search(r"OrNull\s*\([^()]*\)\s*\??\Z", chain):
            spans.append((a, b))
    seen = set()
    for a, b in spans[:400]:
        for m in _DB_CALL.finditer(ns, a, b):
            if m.start() not in seen:
                seen.add(m.start())
                yield ctx.line_of(m.start()), None


# --- P9, P11, P15 ----------------------------------------------------------

_KTOR = r"\bio\.ktor\.server\b|\bcall\s*\.\s*(?:respond\w*|receive\w*|parameters|request)\b"
_ROUTE = re.compile(r"(?<![\w.])(?:get|post|put|patch|delete|handle|webSocket)(?=\s*(?:\(\s*(?:\"[^\"\n]*\")?\s*\)\s*)?\{)")
_RUN_BLOCKING = re.compile(r"\brunBlocking\s*(?:<[\w<>?, ]{1,40}>)?\s*[({]")
_BUILDER_BLOCK = re.compile(r"\b(?:launch|async|flow|channelFlow|withContext|coroutineScope|supervisorScope|withTimeout)\b")
_SLEEP = re.compile(r"\bThread\s*\.\s*sleep\s*\(|\bTimeUnit\s*\.\s*[A-Z]+\s*\.\s*sleep\s*\(")
_PLAIN_THREAD = re.compile(r"(?<![\w.])(?:thread|Thread)\b|\.\s*(?:execute|submit|post|postDelayed)\b(?=\s*[({])")


def _coroutine_code(ctx):
    """Bodies that run in a coroutine: suspend functions, Ktor routes."""
    spans = _suspend_bodies(ctx)
    if ctx.has(_KTOR):
        spans += [(a, b) for _, a, b in _blocks(ctx, _ROUTE)]
    return spans


def run_blocking(ctx):
    """P9: runBlocking where the code is already in a coroutine."""
    m = _RUN_BLOCKING.search(ctx.nostr)
    if m is None:
        return
    spans = _coroutine_code(ctx)
    for m in _RUN_BLOCKING.finditer(ctx.nostr):
        if _inside(spans, m.start()):
            yield ctx.line_of(m.start()), None


def thread_sleep(ctx):
    """P9: Thread.sleep() in a coroutine."""
    if _SLEEP.search(ctx.nostr) is None:
        return
    spans = _coroutine_code(ctx) + [(a, b) for _, a, b in _blocks(ctx, _BUILDER_BLOCK)]
    plain = [(a, b) for _, a, b in _blocks(ctx, _PLAIN_THREAD)]
    for m in _SLEEP.finditer(ctx.nostr):
        if _inside(spans, m.start()) and not _inside(plain, m.start()):
            yield ctx.line_of(m.start()), None


_BLOCKING = re.compile(
    r"\.\s*(?:executeQuery|executeUpdate)\s*\(|\bDriverManager\s*\.\s*getConnection\s*\(|\bnewCall\s*\([^\n]{0,120}\)\s*\.\s*execute\s*\("
    r"|\bFiles\s*\.\s*(?:read\w*|write\w*|copy|move|lines|walk|list|newInputStream|newOutputStream)\s*\(|\b\w*[jJ]dbcTemplate\s*\.\s*\w+\s*\("
    r"|\b(?:File|URL)\s*\([^\n]{0,120}?\)\s*\.\s*(?:read\w+|write\w+|append\w+|copyTo|copyRecursively|openStream|inputStream|outputStream|bufferedReader|useLines|forEachLine)\s*\("
    r"|\b(\w+)\s*\.\s*(?:readText|readBytes|readLines|writeText|writeBytes|appendText|useLines|forEachLine|copyTo)\s*[({]"
)
_FILE_VALUE = re.compile(r"(?:(?<!\s)\s*)?(?:File|URL|Path|Paths\.get|Path\.of|createTempFile|File\.createTempFile|FileInputStream|FileOutputStream)\s*\(")
_OFFLOAD = re.compile(r"\b(?:withContext|launch|async|runInterruptible)\b(?=\s*\(\s*(?!Dispatchers\s*\.\s*(?:Main|Default|Unconfined)\b)[^\s)])|\brunInterruptible\b")


def blocking_in_suspend(ctx):
    """P9: blocking I/O in a suspend function, outside withContext(an I/O dispatcher)."""
    bodies = _suspend_bodies(ctx)
    if not bodies:
        return
    ns = ctx.nostr
    off = [(a, b) for _, a, b in _blocks(ctx, _OFFLOAD)] + [(a, b) for _, a, b in _blocks(ctx, _PLAIN_THREAD)]
    for m in _BLOCKING.finditer(ns):
        if not _inside(bodies, m.start()) or _inside(off, m.start()):
            continue
        name = m.group(1)
        if name is not None and _decl_type(ctx, name, m.start()) not in ("File", "Path", "URL", "InputStream", "OutputStream", "BufferedReader") \
                and not any(_FILE_VALUE.match(ns, a, b) for a, b in _assigned(ctx, name, m.start())):
            continue
        yield ctx.line_of(m.start() + len(m.group()) - len(m.group().lstrip(". \n\t"))), None


_FAN = re.compile(r"\.\s*(?:map|mapIndexed|mapNotNull|forEach|flatMap|onEach)(?=\s*\{)")
_ASYNC = re.compile(r"\basync\s*[({]")
_FEW = re.compile(r"\b(?:listOf|setOf|arrayOf|sequenceOf)\s*\([^\n]*\)\s*\Z|\(\s*\d+\s*(?:\.\.|until)\s*\d+\s*\)\s*\Z|\bentries\s*\Z")


def unbounded_fanout(ctx):
    """P9: one async per element of a collection whose size nobody limits."""
    ns = ctx.nostr
    if _ASYNC.search(ns) is None:
        return
    for m, a, b in _blocks(ctx, _FAN):
        if _ASYNC.search(ns, a, b) is None or _FEW.search(ns, max(0, m.start() - 300), m.start()):
            continue
        fn = _function_at(ctx, m.start())
        x, y = (fn[3], fn[4]) if fn else (max(0, m.start() - 800), b + 200)
        if not re.search(r"\b(?:Semaphore|withPermit|limitedParallelism|chunked|flatMapMerge|\.take|\w*[lL]imiter)\b", ns[x:y]) \
                and not (fn and re.search(r"\bSemaphore\b", ns)):
            yield ctx.line_of(m.start() + 1), None


_LIFECYCLE = re.compile(r"\blifecycleScope\s*\.\s*launch\b")


def lifecycle_collect(ctx):
    """P9: a flow collected for the whole life of the screen, also while it is in the background."""
    for m, a, b in _blocks(ctx, _LIFECYCLE):
        text = ctx.nostr[a:b]
        if re.search(r"\.\s*collect(?:Latest)?\s*[({]", text) and not re.search(r"\b(?:repeatOnLifecycle|flowWithLifecycle)\b", text):
            yield ctx.line_of(m.start()), None


_ITEMS = re.compile(r"(?<![\w.])items(?:Indexed)?\s*\(")


def lazy_no_key(ctx):
    """P15: list items without a key. A fixed count of placeholders needs none."""
    for start, op, cl in _calls(ctx, _ITEMS):
        args = _args(ctx, op, cl)
        texts = [ctx.nostr[a:b].strip() for a, b in args]
        if not texts or any(re.match(r"key\s*=", t) for t in texts) or len(texts) > 1 and texts[1].startswith("{"):
            continue
        first = re.sub(r"\A(?:items|count)\s*=\s*", "", texts[0])
        name = first.split(".")[-1]
        if texts[0].startswith("count") and not first.endswith(".size") or _NUMBER.match(first) or name.isupper() \
                or re.search(r"(?i)count\Z", name) or _decl_type(ctx, first, start) == "Int" or first.startswith("listOf"):
            continue
        if ctx.nostr[max(0, start - 5):start].strip().endswith("fun"):
            continue
        yield ctx.line_of(start), None


# --- RULES -----------------------------------------------------------------

RULES = [
    # ---------------------------------------------------------------- S1 ---
    {
        "id": "kt-sql-template-concat",
        "rule": "S1",
        "level": "fix",
        "langs": ["kotlin"],
        "check": sql_template,
        "message": "SQL text built with a value spliced in (string template or +): SQL injection",
        "fix": "bind values: Exposed DSL, Room :name, rawQuery(sql, arrayOf(x)), PreparedStatement ?; take sort columns from an enum or a Map",
        "ref": REF,
        "bad": [
            'fun find(status: String) = transaction {\n    exec("SELECT id FROM orders WHERE status = \'$status\'")\n}\n',
            'db.rawQuery("SELECT * FROM notes WHERE title = \'" + title + "\'", null)\n',
            'db.execSQL("DELETE FROM cache WHERE key = \'${req.key}\'")\n',
            'val q = SimpleSQLiteQuery("SELECT * FROM items WHERE tag = \'$tag\'")\n',
            'em.createNativeQuery("SELECT * FROM users WHERE email = \'$email\'")\n',
            'val sql = "SELECT id FROM users WHERE email = \'$email\'"\nval rs = stmt.executeQuery(sql)\n',
            'val rows = jdbcTemplate.query(\n    """\n    SELECT * FROM orders\n    WHERE status = \'$status\'\n    """.trimIndent(),\n    mapper,\n)\n',
            'TransactionManager.current().exec("DELETE FROM sessions WHERE token = \'$token\'")\n',
            'val db: SQLiteDatabase = helper.writableDatabase\ndb.delete("notes", "title = \'$title\'", null)\n',
            'val q = "SELECT * FROM items ORDER BY $sort"\nreturn em.createNativeQuery(q).resultList\n',
            'val sql = StringBuilder("SELECT * FROM t WHERE 1=1")\nif (name != null) sql.append(" AND name = \'$name\'")\n',
            'val sql = "SELECT * FROM t WHERE a = \'" + a + "\'"\n',
        ],
        "good": [
            'fun find(status: String) = transaction {\n    exec(stmt = "SELECT id FROM orders WHERE status = ?", args = listOf(TextColumnType() to status))\n}\n',
            'db.rawQuery("SELECT * FROM notes WHERE title = ?", arrayOf(title))\n',
            'val q = SimpleSQLiteQuery("SELECT * FROM items WHERE tag = ?", arrayOf(tag))\n',
            'Orders.select(Orders.id).where { Orders.status eq status }\n',
            'logger.info("Running query for $status")\n',
            'const val TABLE = "notes"\nconst val COL_ID = "id"\nval c = db.rawQuery("SELECT * FROM $TABLE WHERE $COL_ID = ?", arrayOf(id))\n',
            'db.execSQL("CREATE TABLE ${FeedEntry.TABLE_NAME} (${BaseColumns._ID} INTEGER PRIMARY KEY, ${FeedEntry.COLUMN_TITLE} TEXT)")\n',
            'fun recent(limit: Int) = db.rawQuery("SELECT * FROM notes ORDER BY id LIMIT $limit", null)\n',
            'val marks = ids.joinToString(",") { "?" }\nval ps = c.prepareStatement("SELECT id FROM t WHERE id IN ($marks)")\n',
            'val column = SORTS[key] ?: throw BadRequestException("sort")\nval ps = c.prepareStatement("SELECT id FROM t ORDER BY $column LIMIT ?")\n',
            'val dir = if (asc) "ASC" else "DESC"\nval ps = c.prepareStatement("SELECT id FROM t ORDER BY id $dir")\n',
            'log.info("SELECT * FROM users WHERE id = $id took $ms")\nval msg = "UPDATE failed for $name"\n',
            'fun byId(id: Long) = jdbc.sql("SELECT id FROM t WHERE id = $id").query()\n',
        ],
    },
    {
        "id": "kt-exec-shell",
        "rule": "S1",
        "level": "fix",
        "langs": ["kotlin"],
        "check": exec_shell,
        "message": "Shell command line built from a value (Runtime.exec, sh -c): command injection",
        "fix": "pass separate arguments and no shell: ProcessBuilder(\"cwebp\", \"-o\", dest.toString(), \"--\", src.toString())",
        "ref": REF,
        "bad": [
            'Runtime.getRuntime().exec("convert $src $dst")\n',
            'Runtime.getRuntime().exec(arrayOf("sh", "-c", "cwebp ${part.originalFileName} -o out.webp"))\n',
            'ProcessBuilder("bash", "-c", "grep " + pattern + " app.log").start()\n',
            'ProcessBuilder(listOf("sh", "-c", "convert $input out.png")).start()\n',
            'val cmd = "ping -c 1 $host"\nRuntime.getRuntime().exec(cmd)\n',
            'val pb = ProcessBuilder(\n    "/bin/bash",\n    "-c",\n    "tar xf ${file.name}",\n)\n',
            'Runtime.getRuntime().exec(arrayOf("sh", "-c", "grep " + term + " app.log"))\n',
        ],
        "good": [
            'ProcessBuilder("cwebp", "-o", dest.toString(), "--", src.toString()).start()\n',
            'Runtime.getRuntime().exec(arrayOf("/usr/bin/convert", src, dst))\n',
            'ProcessBuilder("sh", "-c", "ls -la | wc -l").start()\n',
            'val script = "ls | wc -l"\nProcessBuilder("sh", "-c", script).start()\n',
            'Runtime.getRuntime().exec(arrayOf("ping", "-c", "1", "host$n"))\n',
            'ProcessBuilder("git", "tag", "v$version").start()\n',
            'Runtime.getRuntime().exec("sh")\n',
        ],
    },
    # ---------------------------------------------------------------- S2 ---
    {
        "id": "kt-unsafe-not-null-input",
        "rule": "S2",
        "level": "check",
        "langs": ["kotlin"],
        "check": not_null_input,
        "message": "!! on request or Intent data the caller may leave out: a missing value crashes or answers 500",
        "fix": "val id = call.request.queryParameters[\"id\"]?.toLongOrNull() ?: throw BadRequestException(\"id\"); Intent extras: ?: return",
        "ref": REF,
        "bad": [
            'val id = call.parameters["id"]!!.toLong()\n',
            'val q = call.request.queryParameters["q"]!!\n',
            'val target = intent.getStringExtra("url")!!\n',
            'val name = call.receiveParameters()["name"]!!\n',
            'val auth = call.request.headers["Authorization"]!!.removePrefix("Bearer ")\n',
            'val id = intent.extras!!.getString("id")\n',
            'val page = call.request.queryParameters["page"]!!.toInt()\n',
        ],
        "good": [
            'val id = call.parameters["id"]?.toLongOrNull() ?: return@get call.respond(HttpStatusCode.BadRequest)\n',
            'val target = intent.getStringExtra("url") ?: return\n',
            'get("/users/{name}") {\n    val name = call.parameters["name"]!!\n    call.respond(repo.find(name))\n}\n',
            'val x = cache[key]!!\n',
            'val id = call.parameters["id"] ?: throw BadRequestException("id")\n',
        ],
    },
    # ---------------------------------------------------------------- S4 ---
    {
        "id": "kt-jackson-default-typing",
        "rule": "S4",
        "level": "fix",
        "langs": ["kotlin"],
        "check": jackson_typing,
        "message": "Jackson takes the class to instantiate from the JSON: gadget chains, remote code execution",
        "fix": "sealed interface with @JsonTypeInfo(use = JsonTypeInfo.Id.NAME) and @JsonSubTypes, or kotlinx.serialization sealed classes",
        "ref": REF,
        "bad": [
            'val mapper = jacksonObjectMapper().activateDefaultTyping(ptv)\n',
            '@JsonTypeInfo(use = JsonTypeInfo.Id.CLASS, property = "@class")\ninterface Event\n',
            '@JsonTypeInfo(\n    use = JsonTypeInfo.Id.CLASS,\n    include = JsonTypeInfo.As.PROPERTY,\n    property = "@class",\n)\nabstract class Event\n',
            'mapper.activateDefaultTyping(LaissezFaireSubTypeValidator.instance, ObjectMapper.DefaultTyping.EVERYTHING)\n',
            'val om = ObjectMapper().apply { enableDefaultTyping() }\n',
        ],
        "good": [
            '@JsonTypeInfo(use = JsonTypeInfo.Id.NAME, property = "type")\nsealed interface Event\n',
            'val json = Json { explicitNulls = false }\n',
            'val ptv = BasicPolymorphicTypeValidator.builder().allowIfSubType("com.acme.events.").build()\nmapper.activateDefaultTyping(ptv, ObjectMapper.DefaultTyping.NON_FINAL)\n',
            'log.warn("activateDefaultTyping( is forbidden .enableDefaultTyping()")\n',
            '@JsonTypeInfo(\n    use = JsonTypeInfo.Id.NAME,\n    property = "type",\n)\nsealed interface Event\n',
        ],
    },
    # ---------------------------------------------------------------- S5 ---
    {
        "id": "kt-upload-filename-path",
        "rule": "S5",
        "level": "fix",
        "langs": ["kotlin"],
        "check": upload_name_in_path,
        "message": "The client's upload file name is used in a path: path traversal, overwritten files",
        "fix": "store under \"${UUID.randomUUID()}.$ext\" with an allowlisted ext; keep the original name only as a database column",
        "ref": REF,
        "bad": [
            'val f = File(uploadDir, part.originalFileName!!)\n',
            'val name = part.originalFileName ?: "x"\nval f = File("uploads/$name")\n',
            'val target = root.resolve(file.originalFilename!!)\n',
            'file.transferTo(File("$uploadDir/${file.originalFilename}"))\n',
            'is PartData.FileItem -> {\n    val fileName = part.originalFileName as String\n    val file = File("uploads/$fileName")\n    part.provider().copyAndClose(file.writeChannel())\n}\n',
        ],
        "good": [
            'val ext = File(part.originalFileName!!).extension\nval f = File(uploadDir, "${UUID.randomUUID()}.$ext")\n',
            'val target = root.resolve(file.originalFilename!!).normalize()\nrequire(target.startsWith(root))\n',
            'log.info("upload {}", part.originalFileName)\n',
        ],
    },
    # ---------------------------------------------------------------- S7 ---
    {
        "id": "kt-security-permit-all",
        "rule": "S7",
        "level": "fix",
        "langs": ["kotlin"],
        "check": permit_all,
        "message": "The catch-all rule is permitAll: every route without its own rule is public",
        "fix": "end the chain with authorize(anyRequest, authenticated) or authorize(anyRequest, denyAll); permit public paths by name",
        "ref": REF,
        "bad": [
            'fun chain(http: HttpSecurity): SecurityFilterChain {\n    http { authorizeHttpRequests { authorize(anyRequest, permitAll) } }\n    return http.build()\n}\n',
            'fun chain(http: HttpSecurity) = http.authorizeHttpRequests { it.anyRequest().permitAll() }.build()\n',
            'fun chain(http: HttpSecurity) = http.authorizeHttpRequests {\n    it.requestMatchers("/admin/**").hasRole("ADMIN")\n        .anyRequest()\n        .permitAll()\n}.build()\n',
            'fun chain(http: ServerHttpSecurity) = http {\n    authorizeExchange { authorize(anyExchange, permitAll) }\n}\n',
            'fun chain(http: HttpSecurity) = http {\n    authorizeHttpRequests { authorize("/**", permitAll) }\n}\n',
        ],
        "good": [
            'fun chain(http: HttpSecurity): SecurityFilterChain {\n    http { authorizeHttpRequests { authorize("/health", permitAll); authorize(anyRequest, authenticated) } }\n    return http.build()\n}\n',
            'fun chain(http: HttpSecurity) = http.authorizeHttpRequests { it.anyRequest().denyAll() }.build()\n',
            'fun docs(http: HttpSecurity) = http {\n    securityMatcher("/docs/**")\n    authorizeHttpRequests { authorize(anyRequest, permitAll) }\n}\n',
            '// authorize(anyRequest, permitAll)\nfun a(http: HttpSecurity) = http { authorizeHttpRequests { authorize(anyRequest, denyAll) } }\n',
            'fun a(http: HttpSecurity) = http { authorizeHttpRequests { authorize("/css/**", permitAll)\n authorize(anyRequest, authenticated) } }\n',
        ],
    },
    {
        "id": "kt-jwt-unverified",
        "rule": "S7",
        "level": "fix",
        "langs": ["kotlin"],
        "check": jwt_unverified,
        "message": "Token claims are read without checking the signature: anyone can forge them",
        "fix": "JWT.require(algorithm).withIssuer(iss).withAudience(aud).build().verify(token), or Ktor authentication { jwt { verifier(..) } }",
        "ref": REF,
        "bad": [
            'val userId = JWT.decode(token).subject\n',
            'val claims = JWT.decode(call.request.headers["Authorization"].orEmpty().removePrefix("Bearer ")).claims\n',
            'val claims = Jwts.parser().build().parseUnsecuredClaims(token).payload\n',
        ],
        "good": [
            'val jwt = JWT.require(Algorithm.HMAC256(secret)).build().verify(token)\n',
            'import android.content.Context\nval exp = JWT.decode(token).expiresAt\n',
            'val kid = JWT.decode(token).keyId\n',
        ],
    },
    # ---------------------------------------------------------------- S9 ---
    {
        "id": "kt-password-weak-hash",
        "rule": "S9",
        "level": "fix",
        "langs": ["kotlin"],
        "check": _weak_password_hash,
        "message": "Password stored in plain text or with a fast hash",
        "fix": "Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8() or BCryptPasswordEncoder(12); check with matches(raw, stored)",
        "ref": REF,
        "bad": [
            'val md = MessageDigest.getInstance("SHA-1")\nval hash = md.digest(password.toByteArray())\n',
            'val enc: PasswordEncoder = NoOpPasswordEncoder.getInstance()\n',
            'fun hash(password: String) = MessageDigest.getInstance("SHA-256").digest(password.toByteArray()).toHex()\n',
            'val digest = MessageDigest.getInstance("MD5")\ndigest.update(user.password.toByteArray())\n',
            'user.passwordHash = DigestUtils.sha256Hex(request.password)\n',
        ],
        "good": [
            'val enc = Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8()\nval hash = enc.encode(password)\n',
            'val md = MessageDigest.getInstance("SHA-1")\nval checksum = md.digest(fileBytes)\n',
            'fun etag(body: ByteArray, password: String): String {\n    val md = MessageDigest.getInstance("MD5")\n    return md.digest(body).toHex()\n}\n',
            'val stored = MessageDigest.getInstance("SHA-256").digest(resetToken.toByteArray())\n',
            'val sha = MessageDigest.getInstance("SHA-1").digest(password.toByteArray()).toHex()\nval url = "https://api.pwnedpasswords.com/range/${sha.take(5)}"\n',
        ],
    },
    # --------------------------------------------------------------- S10 ---
    {
        "id": "kt-tls-trust-all",
        "rule": "S10",
        "level": "fix",
        "langs": ["kotlin"],
        "check": tls_trust_all,
        "message": "TLS certificate verification is off: anyone on the path can read and change the traffic",
        "fix": "delete it and keep the default checks; private CA: Android network_security_config, or a KeyStore for a TrustManagerFactory",
        "ref": REF,
        "bad": [
            'val tm = object : X509TrustManager {\n    override fun checkServerTrusted(c: Array<X509Certificate>, a: String) {}\n    override fun checkClientTrusted(c: Array<X509Certificate>, a: String) {}\n    override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()\n}\n',
            'val client = OkHttpClient.Builder().hostnameVerifier { _, _ -> true }.build()\n',
            'val hv = HostnameVerifier { host, session -> true }\n',
            'val trustAll = object : X509TrustManager {\n    override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit\n    override fun getAcceptedIssuers() = arrayOf<X509Certificate>()\n}\n',
            'val hv = object : HostnameVerifier {\n    override fun verify(hostname: String?, session: SSLSession?): Boolean = true\n}\n',
            'builder.hostnameVerifier { _, _ ->\n    true\n}\n',
            'override fun checkServerTrusted(\n    chain: Array<X509Certificate>,\n    authType: String,\n) {\n    // no-op\n}\n',
            '.trustManager(InsecureTrustManagerFactory.INSTANCE)\n',
            'conn.hostnameVerifier = HostnameVerifier { _, _ -> true }\n',
        ],
        "good": [
            'val tm = object : X509TrustManager {\n    override fun checkServerTrusted(c: Array<X509Certificate>, a: String) { defaultTm.checkServerTrusted(c, a) }\n}\n',
            'val client = OkHttpClient.Builder().build()\n',
            'val hv = HttpsURLConnection.getDefaultHostnameVerifier()\n',
            'log.warn("NoopHostnameVerifier is forbidden")\n',
            'builder.hostnameVerifier { host, _ -> host in allowed }\n',
            'items.filter { _ -> true }\n',
        ],
    },
    {
        "id": "kt-ssl-error-proceed",
        "rule": "S10",
        "level": "fix",
        "langs": ["kotlin"],
        "check": ssl_error_proceed,
        "message": "WebView continues after a TLS certificate error: anyone on the network can replace the page",
        "fix": "call handler.cancel() (the default) and show an error; trust a private CA through network_security_config",
        "ref": REF,
        "bad": [
            'override fun onReceivedSslError(view: WebView, handler: SslErrorHandler, error: SslError) {\n    handler.proceed()\n}\n',
            'override fun onReceivedSslError(v: WebView?, h: SslErrorHandler?, e: SslError?) { h?.proceed() }\n',
            'override fun onReceivedSslError(\n    view: WebView?,\n    handler: SslErrorHandler,\n    error: SslError?\n) = handler.proceed()\n',
        ],
        "good": [
            'override fun onReceivedSslError(view: WebView, handler: SslErrorHandler, error: SslError) {\n    handler.cancel()\n}\n',
            'override fun onReceivedSslError(view: WebView, handler: SslErrorHandler, error: SslError) {\n    // never handler.proceed()\n    handler.cancel()\n}\n',
            'fun next(chain: Chain) { chain.proceed() }\n',
        ],
    },
    {
        "id": "kt-random-for-secret",
        "rule": "S10",
        "level": "fix",
        "langs": ["kotlin"],
        "check": random_for_secret,
        "message": "A token, password, code or key comes from a predictable random generator (kotlin.random, java.util.Random)",
        "fix": "val bytes = ByteArray(32).also(SecureRandom()::nextBytes), then Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)",
        "ref": REF,
        "bad": [
            'val resetToken = (1..32).map { (\'a\'..\'z\').random() }.joinToString("")\n',
            'val otp = Random.nextInt(100000, 999999).toString()\n',
            'fun newSessionKey(): String = (\'a\'..\'z\').shuffled().take(24).joinToString("")\n',
            'fun generateToken(length: Int = 32): String {\n    val chars = (\'a\'..\'z\') + (\'0\'..\'9\')\n    return (1..length)\n        .map { chars.random() }\n        .joinToString("")\n}\n',
            'fun generateOtp(): String = (100000..999999).random().toString()\n',
            'val sessionId = List(16) { charPool.random() }.joinToString("")\n',
            'private val random = java.util.Random()\nfun newPassword(): String {\n    val sb = StringBuilder()\n    repeat(12) { sb.append(CHARS[random.nextInt(CHARS.length)]) }\n    return sb.toString()\n}\n',
            'val nonce = ByteArray(12)\nRandom.nextBytes(nonce)\n',
            'user.resetToken = Random.nextLong().toString()\n',
        ],
        "good": [
            'val token = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(32).also(secureRandom::nextBytes))\n',
            'val delayMs = Random.nextLong(100, 500)\n',
            'val winner = players.random()\n',
            'private val random = SecureRandom()\nfun newPassword(): String {\n    val sb = StringBuilder()\n    repeat(12) { sb.append(CHARS[random.nextInt(CHARS.length)]) }\n    return sb.toString()\n}\n',
            'suspend fun refreshToken() {\n    delay(Random.nextLong(100, 500))\n    api.refresh()\n}\n',
            'val tokenRefreshDelay = Random.nextLong(1000)\n',
            'val cardColor = colors.random()\nval deck = cards.shuffled()\n',
        ],
    },
    {
        "id": "kt-weak-cipher",
        "rule": "S10",
        "level": "fix",
        "langs": ["kotlin"],
        "check": weak_cipher,
        "message": "ECB mode (\"AES\" alone means ECB) or a broken cipher (DES, RC4, Blowfish)",
        "fix": "Cipher.getInstance(\"AES/GCM/NoPadding\") with a new 12-byte SecureRandom IV per message, or Google Tink Aead",
        "ref": REF,
        "bad": [
            'val cipher = Cipher.getInstance("AES")\n',
            'val cipher = Cipher.getInstance("AES/ECB/PKCS5Padding")\n',
            'val cipher = Cipher.getInstance("DES/CBC/PKCS5Padding")\n',
            'private const val ALGORITHM = "AES"\nval cipher = Cipher.getInstance(ALGORITHM)\n',
            'val cipher = Cipher.getInstance("AES/CBC/PKCS5Padding")\ncipher.init(Cipher.ENCRYPT_MODE, key, IvParameterSpec(ByteArray(16)))\n',
            'const val TRANSFORMATION = "AES/ECB/PKCS7Padding"\nval c = Cipher.getInstance(TRANSFORMATION)\n',
            'val spec = IvParameterSpec("1234567890123456".toByteArray())\n',
        ],
        "good": [
            'val cipher = Cipher.getInstance("AES/GCM/NoPadding")\n',
            'val msg = "never use Cipher.getInstance(\\"AES\\")"\n',
            'val iv = ByteArray(12).also(secureRandom::nextBytes)\ncipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, iv))\n',
            'val key = SecretKeySpec(raw, "AES")\n',
            'val rsa = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")\n',
        ],
    },
    # --------------------------------------------------------------- S11 ---
    {
        "id": "kt-android-prefs-secret",
        "rule": "S11",
        "level": "check",
        "langs": ["kotlin"],
        "requires": r"\b(?:SharedPreferences|getSharedPreferences|getPreferences|PreferenceManager)\b",
        "excludes": r"\b(?:AndroidKeyStore|KeyStore|AndroidKeysetManager|Aead\w*|EncryptedSharedPreferences)\b",
        "check": prefs_secret,
        "message": "Token or password stored in plain SharedPreferences",
        "fix": "encrypt it with a key from the Android Keystore (Tink Aead with AndroidKeysetManager) and exclude the file from backup",
        "ref": REF,
        "bad": [
            'val prefs = context.getSharedPreferences("auth", Context.MODE_PRIVATE)\nprefs.edit().putString("access_token", jwt).apply()\n',
            'fun save(prefs: SharedPreferences, s: String) {\n    prefs.edit().putString(KEY_REFRESH_TOKEN, s).apply()\n}\n',
            'val prefs = context.getSharedPreferences("auth", Context.MODE_PRIVATE)\nprefs.edit {\n    putString("access_token", token)\n}\n',
            'class S(private val prefs: SharedPreferences) {\n    fun save(t: String) = prefs.edit().putString(KEY_PASSWORD, t).apply()\n}\n',
            'val prefs: SharedPreferences = p\nprefs.edit()\n    .putString("refreshToken", t)\n    .apply()\n',
        ],
        "good": [
            'val prefs = context.getSharedPreferences("ui", Context.MODE_PRIVATE)\nprefs.edit().putString("theme", "dark").apply()\n',
            'val ks = KeyStore.getInstance("AndroidKeyStore")\nval prefs = context.getSharedPreferences("auth", Context.MODE_PRIVATE)\nprefs.edit().putString("access_token", sealed).apply()\n',
            'val prefs: SharedPreferences = p\nprefs.edit().putString("shipping_address", a).apply()\n',
            'val prefs: SharedPreferences = p\nprefs.edit().putString("last_refresh_time", a).apply()\nprefs.edit().putString("opinion", o).apply()\n',
            'val prefs = EncryptedSharedPreferences.create(c, "a", k, S, V)\nval p: SharedPreferences = prefs\np.edit().putString("token", t).apply()\n',
        ],
    },
    {
        "id": "kt-log-secret",
        "rule": "S11",
        "level": "check",
        "langs": ["kotlin"],
        "check": log_secret,
        "max_per_file": 5,
        "message": "A password, token or key is written to the log",
        "fix": "log an identifier instead: log.info(\"login failed userId={}\", userId); never the secret",
        "ref": REF,
        "bad": [
            'Log.d("Auth", "Received token=$token")\n',
            'Timber.i("Login attempt password=${req.password}")\n',
            'println("apiKey=" + apiKey)\n',
            'logger.info { "login with token=$token" }\n',
            'Log.i(TAG, "password: " + password)\n',
            'Timber.tag("auth").d("refresh token %s", refreshToken)\n',
            'log.debug(\n    "user {} secret {}",\n    user.id,\n    clientSecret,\n)\n',
        ],
        "good": [
            'Log.d("Auth", "Token refreshed for userId=$userId")\n',
            'Log.d("Auth", "Token length=${token.length}")\n',
            'println("Enter your password:")\n',
            'Log.d(TAG, "token type ${token.type}")\n',
            'Log.d(TAG, "hasToken=${token != null}")\n',
            'println("user ${repo.findByToken(token).id}")\n',
            'Log.d(TAG, "token=${mask(token)}")\n',
        ],
    },
    # --------------------------------------------------------------- S15 ---
    {
        "id": "kt-csrf-disabled",
        "rule": "S15",
        "level": "check",
        "langs": ["kotlin"],
        "check": csrf_disabled,
        "message": "CSRF protection disabled and no STATELESS session policy here: unsafe with cookies or Basic auth",
        "fix": "keep CSRF on for cookie sessions; otherwise set SessionCreationPolicy.STATELESS and use bearer tokens",
        "ref": REF,
        "bad": [
            'http {\n    csrf { disable() }\n    authorizeHttpRequests { authorize(anyRequest, authenticated) }\n}\n',
            'http.csrf { it.disable() }\n',
            'http {\n    csrf {\n        disable()\n    }\n    formLogin { }\n}\n',
            'http.csrf { csrf -> csrf.disable() }.formLogin { }\n',
            'http.csrf(CsrfConfigurer<HttpSecurity>::disable)\n',
        ],
        "good": [
            'http {\n    csrf {}\n    authorizeHttpRequests { authorize(anyRequest, authenticated) }\n}\n',
            '// csrf { disable() }\n',
            'http {\n    csrf { disable() }\n    sessionManagement { sessionCreationPolicy = SessionCreationPolicy.STATELESS }\n    oauth2ResourceServer { jwt { } }\n}\n',
            'http { cors { disable() } }\n',
            'http { csrf { ignoringRequestMatchers("/hooks/**") } }\n',
        ],
    },
    {
        "id": "kt-cors-any-host-credentials",
        "rule": "S15",
        "level": "fix",
        "langs": ["kotlin"],
        "check": cors_credentials,
        "message": "CORS allows every origin together with credentials: any site can act as the user",
        "fix": "allowHost(\"app.example.com\", schemes = listOf(\"https\")) in Ktor, allowedOrigins(\"https://app.example.com\") in Spring",
        "ref": REF,
        "bad": [
            'install(CORS) {\n    anyHost()\n    allowCredentials = true\n}\n',
            'install(CORS) {\n    allowCredentials = true\n    allowMethod(HttpMethod.Put)\n    anyHost()\n}\n',
            'registry.addMapping("/**").allowedOriginPatterns("*").allowCredentials(true)\n',
        ],
        "good": [
            'install(CORS) {\n    anyHost()\n    allowHeader("X-A")\n}\n',
            'install(CORS) {\n    allowHost("app.example.com", schemes = listOf("https"))\n    allowCredentials = true\n}\n',
            '// anyHost()\ninstall(CORS) { allowCredentials = true; allowHost("a.b") }\n',
        ],
    },
    {
        "id": "kt-webview-file-access",
        "rule": "S15",
        "level": "fix",
        "langs": ["kotlin"],
        "view": "nostr",
        "pattern": r"\b(?:allowFileAccessFromFileURLs|allowUniversalAccessFromFileURLs)\s*=\s*true\b|\bsetAllow(?:File|UniversalAccess|FileAccess|Universal)(?:Access)?FromFileURLs\s*\(\s*true\s*\)",
        "message": "WebView lets file:// pages read local files or other origins",
        "fix": "keep both flags false and serve local assets with androidx.webkit.WebViewAssetLoader",
        "ref": REF,
        "bad": [
            'webView.settings.allowUniversalAccessFromFileURLs = true\n',
            'webView.settings.setAllowFileAccessFromFileURLs(true)\n',
            'webView.settings.apply {\n    allowFileAccessFromFileURLs = true\n}\n',
            'settings.allowUniversalAccessFromFileURLs=true\n',
            'wv.getSettings().setAllowUniversalAccessFromFileURLs( true )\n',
        ],
        "good": [
            'webView.settings.allowFileAccessFromFileURLs = false\nwebView.settings.allowUniversalAccessFromFileURLs = false\n',
            'val loader = WebViewAssetLoader.Builder().build()\n',
            'settings.allowFileAccess = true\n',
            '// allowUniversalAccessFromFileURLs = true\n',
            'val doc = "allowUniversalAccessFromFileURLs = true"\n',
        ],
    },
    {
        "id": "kt-webview-js-interface",
        "rule": "S15",
        "level": "check",
        "langs": ["kotlin"],
        "view": "nostr",
        "requires": r"\baddJavascriptInterface\s*\(",
        "excludes": r"\bWebViewAssetLoader\b",
        "pattern": r"\bjavaScriptEnabled\s*=\s*true\b|\bsetJavaScriptEnabled\s*\(\s*true\s*\)",
        "message": "JavaScript and addJavascriptInterface() are on: every page in this WebView can call the Kotlin object",
        "fix": "load only fixed HTTPS origins, or use WebViewCompat.addWebMessageListener(view, name, setOf(\"https://app.example.com\"), listener)",
        "ref": REF,
        "bad": [
            'webView.settings.javaScriptEnabled = true\nwebView.addJavascriptInterface(Bridge(), "App")\n',
            'settings.setJavaScriptEnabled(true)\nwebView.addJavascriptInterface(bridge, "native")\n',
            'with(webView) {\n    settings.apply {\n        javaScriptEnabled = true\n    }\n    addJavascriptInterface(bridge, "Android")\n    loadUrl(url)\n}\n',
            'web.settings.javaScriptEnabled=true\nweb.addJavascriptInterface(\n    B(), "b")\n',
            'view.addJavascriptInterface(x, "y")\nview.settings.javaScriptEnabled = true\nview.loadUrl(intent.getStringExtra("u") ?: HOME)\n',
        ],
        "good": [
            'webView.settings.javaScriptEnabled = false\n',
            'webView.settings.javaScriptEnabled = true\nwebView.loadUrl("https://app.example.com")\n',
            'val assets = WebViewAssetLoader.Builder().build()\nweb.settings.javaScriptEnabled = true\nweb.addJavascriptInterface(B(), "b")\nweb.loadUrl("https://appassets.androidplatform.net/assets/index.html")\n',
            'web.settings.javaScriptEnabled = true\n// web.addJavascriptInterface(B(), "b")\n',
            'web.settings.javaScriptEnabled = true\nWebViewCompat.addWebMessageListener(web, "b", setOf("https://app.example.com"), l)\n',
        ],
    },
    # --------------------------------------------------------------- S16 ---
    {
        "id": "kt-catch-cancellation",
        "rule": "S16",
        "level": "check",
        "langs": ["kotlin"],
        "check": catch_cancellation,
        "message": "Broad catch in a suspend function also swallows CancellationException",
        "fix": "catch the specific type (IOException), or add catch (e: CancellationException) { throw e } before it",
        "ref": REF,
        "bad": [
            'suspend fun sync(id: Long): Data? {\n    return try { api.fetch(id) } catch (e: Exception) { log.warn("fail", e); null }\n}\n',
            'suspend fun refresh() {\n    try {\n        loadAll()\n    } catch (t: Throwable) {\n        emitError(t)\n    }\n}\n',
            'suspend fun load(): Result = withContext(Dispatchers.IO) {\n    try {\n        api.get()\n    } catch (ex: Exception) {\n        Log.e(TAG, "x", ex)\n        Result.Error\n    }\n}\n',
            'override suspend fun doWork(): Result {\n    return try {\n        sync()\n        Result.success()\n    } catch (e: Exception) {\n        Result.retry()\n    }\n}\n',
            'suspend fun load(id: Long): User? =\n    try { api.user(id) } catch (_: Throwable) { null }\n',
        ],
        "good": [
            'suspend fun sync(id: Long): Data? {\n    return try { api.fetch(id) } catch (e: IOException) { log.warn("fail", e); null }\n}\n',
            'suspend fun refresh() {\n    try {\n        loadAll()\n    } catch (e: CancellationException) {\n        throw e\n    } catch (e: Exception) {\n        currentCoroutineContext().ensureActive()\n        emitError(e)\n    }\n}\n',
            'fun syncBlocking(id: Long) {\n    try { work(id) } catch (e: Exception) { log.warn("fail", e) }\n}\n',
            'suspend fun load() {\n    try {\n        api.get()\n    } catch (e: CancellationException) {\n        throw e\n    } catch (e: Exception) {\n        log.warn("x", e)\n    }\n}\n',
            'suspend fun load() {\n    try { api.get() } catch (e: Exception) {\n        log.warn("x", e)\n        throw e\n    }\n}\n',
            'interface Api {\n    suspend fun load(): User\n    suspend fun save(u: User)\n}\nfun parse(s: String): Int {\n    try { return s.toInt() } catch (e: Exception) { return 0 }\n}\n',
            'suspend fun load() {\n    try { api.get() } catch (e: Exception) {\n        if (e is CancellationException) throw e\n        log.warn("x", e)\n    }\n}\n',
        ],
    },
    {
        "id": "kt-empty-catch",
        "rule": "S16",
        "level": "check",
        "langs": ["kotlin"],
        "check": swallowed,
        "max_per_file": 5,
        "message": "Broad catch with an empty body: the failure disappears",
        "fix": "catch the specific type, log it with context or rethrow; if ignoring is right, say why in a comment",
        "ref": REF,
        "bad": [
            'try {\n    save(o)\n} catch (e: Exception) {\n}\n',
            'try { save(o) } catch (_: Throwable) {}\n',
            'try {\n    save(o)\n} catch (e: Exception) {\n    e.printStackTrace()\n}\n',
        ],
        "good": [
            'try { input.close() } catch (e: Exception) {}\n',
            'try { n = s.toInt() } catch (e: NumberFormatException) {}\n',
            'try { warm() } catch (e: Exception) {\n    // the cache is optional: the next request loads it again\n}\n',
            'try {\n    printer?.closePort()\n} catch (e: Exception) {\n    e.printStackTrace()\n}\n',
        ],
    },
    {
        "id": "kt-exception-message-response",
        "rule": "S16",
        "level": "check",
        "langs": ["kotlin"],
        "check": exception_text,
        "message": "The text of an internal error is sent to the client: SQL, paths and host names leak",
        "fix": "log the exception with an error id and answer with a generic message and that id (Ktor StatusPages, @RestControllerAdvice)",
        "ref": REF,
        "bad": [
            '} catch (e: Exception) {\n    call.respond(HttpStatusCode.InternalServerError, e.message ?: "error")\n}\n',
            'exception<Throwable> { call, cause ->\n    call.respondText(text = "500: $cause", status = HttpStatusCode.InternalServerError)\n}\n',
            'return ResponseEntity.internalServerError().body(e.message)\n',
            'call.respond(HttpStatusCode.BadRequest, mapOf("error" to e.localizedMessage))\n',
        ],
        "good": [
            'log.error("x: ${e.message}", e)\ncall.respond(HttpStatusCode.InternalServerError, ErrorBody("internal"))\n',
            'call.respond(chat.message)\n',
            'call.respondText("hello $name")\n',
        ],
    },
    # --------------------------------------------------------------- S19 ---
    {
        "id": "kt-android-world-readable",
        "rule": "S19",
        "level": "fix",
        "langs": ["kotlin"],
        "view": "nostr",
        "pattern": r"\bMODE_WORLD_(?:READABLE|WRITEABLE)\b",
        "unless": r"^\s*import\b",
        "message": "MODE_WORLD_READABLE / WRITEABLE opens a private file to every app; since Android 7 it throws SecurityException",
        "fix": "use Context.MODE_PRIVATE and share single files with FileProvider.getUriForFile() and FLAG_GRANT_READ_URI_PERMISSION",
        "ref": REF,
        "bad": [
            'openFileOutput("cache.dat", Context.MODE_WORLD_READABLE)\n',
            'getSharedPreferences("prefs", MODE_WORLD_WRITEABLE)\n',
            'val prefs = ctx.getSharedPreferences(\n    "x",\n    Context.MODE_WORLD_READABLE\n)\n',
            'openFileOutput("a", MODE_WORLD_READABLE or MODE_WORLD_WRITEABLE)\n',
            'context.openFileOutput(name, android.content.Context.MODE_WORLD_WRITEABLE)\n',
        ],
        "good": [
            'openFileOutput("cache.dat", Context.MODE_PRIVATE)\n',
            'getSharedPreferences("prefs", Context.MODE_PRIVATE)\n',
            '// MODE_WORLD_READABLE is deprecated\nopenFileOutput("a", MODE_PRIVATE)\n',
            'val s = "MODE_WORLD_READABLE"\n',
            'import android.content.Context.MODE_WORLD_READABLE\n',
        ],
    },
    {
        "id": "kt-pending-intent-flag",
        "rule": "S19",
        "level": "fix",
        "langs": ["kotlin"],
        "check": pending_intent,
        "message": "PendingIntent with neither FLAG_IMMUTABLE nor FLAG_MUTABLE: throws when the app targets API 31+",
        "fix": "add PendingIntent.FLAG_IMMUTABLE and use an explicit Intent(context, Target::class.java)",
        "ref": REF,
        "bad": [
            'val pi = PendingIntent.getActivity(ctx, 0, intent, PendingIntent.FLAG_UPDATE_CURRENT)\n',
            'val pi = PendingIntent.getBroadcast(ctx, 1, intent, 0)\n',
            'PendingIntent.getActivity(\n    this, 0, Intent(this, MainActivity::class.java),\n    PendingIntent.FLAG_UPDATE_CURRENT\n)\n',
            'val p = PendingIntent.getService(ctx, REQ, i, PendingIntent.FLAG_CANCEL_CURRENT or PendingIntent.FLAG_ONE_SHOT)\n',
            'val p = PendingIntent.getForegroundService(ctx, 0, i, 0)\n',
        ],
        "good": [
            'val pi = PendingIntent.getActivity(ctx, 0, intent, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)\n',
            'val pi = PendingIntent.getService(ctx, 0, intent, PendingIntent.FLAG_IMMUTABLE)\n',
            'val flags = if (Build.VERSION.SDK_INT >= 31) {\n    PendingIntent.FLAG_MUTABLE\n} else 0\nval p = PendingIntent.getBroadcast(\n    ctx, 0, i, flags\n)\n',
            'val p = PendingIntent.getActivity(ctx, 0, i, pendingFlags())\n',
            'val p = PendingIntentCompat.getActivity(ctx, 0, i, PendingIntent.FLAG_UPDATE_CURRENT, false)\n',
        ],
    },
    {
        "id": "kt-android-manifest-insecure",
        "rule": "S19",
        "level": "fix",
        "langs": ["xml"],
        "paths": r"^(?!.*/(?:debug|profile|androidTest|test)/)(?:.*/)?AndroidManifest\.xml$",
        "pattern": r"\bandroid:(?:usesCleartextTraffic|debuggable)\s*=\s*[\"']true[\"']",
        "sample_name": "app/src/main/AndroidManifest.xml",
        "message": "Release manifest allows cleartext HTTP or is debuggable",
        "fix": "remove android:debuggable (the build type sets it) and android:usesCleartextTraffic; put local HTTP in src/debug/AndroidManifest.xml",
        "ref": REF,
        "bad": [
            '<manifest><application android:usesCleartextTraffic="true" /></manifest>\n',
            '<manifest><application android:debuggable="true" android:name=".App" /></manifest>\n',
            '<manifest>\n<application\n    android:name=".App"\n    android:usesCleartextTraffic="true"\n    android:label="x">\n</application>\n</manifest>\n',
            '<manifest><application android:label="x" android:debuggable = "true"/></manifest>\n',
            "<manifest><application android:usesCleartextTraffic='true'/></manifest>\n",
        ],
        "good": [
            '<manifest><application android:usesCleartextTraffic="false" android:networkSecurityConfig="@xml/network_security_config" /></manifest>\n',
            '<manifest><!-- never set android:debuggable="true" --><application android:name=".App" /></manifest>\n',
            '<manifest><application android:usesCleartextTraffic="${cleartext}"/></manifest>\n',
            '<manifest><application android:debuggable="false"/></manifest>\n',
        ],
    },
    {
        "id": "kt-android-manifest-exported",
        "rule": "S19",
        "level": "check",
        "langs": ["xml"],
        "paths": r"^(?!.*/(?:debug|profile|androidTest|test)/)(?:.*/)?AndroidManifest\.xml$",
        "check": manifest_exported,
        "sample_name": "app/src/main/AndroidManifest.xml",
        "message": "Exported Android component without a permission: any app on the device can start it",
        "fix": "android:exported=\"false\" unless other apps need it; otherwise add android:permission and validate every Intent extra",
        "ref": REF,
        "bad": [
            '<manifest><application>\n  <service android:name=".SyncService" android:exported="true" />\n</application></manifest>\n',
            '<manifest><application>\n  <receiver android:name=".CmdReceiver" android:exported="true">\n    <intent-filter><action android:name="com.acme.RUN"/></intent-filter>\n  </receiver>\n</application></manifest>\n',
            '<manifest><application>\n<activity\n    android:name=".TransferActivity"\n    android:exported="true"/>\n</application></manifest>\n',
            '<manifest><application>\n<provider android:name=".P" android:authorities="a" android:exported="true"/>\n</application></manifest>\n',
            '<manifest><application>\n<service android:exported="true" android:name=".S">\n<intent-filter><action android:name="com.a.RUN"/></intent-filter>\n</service>\n</application></manifest>\n',
        ],
        "good": [
            '<manifest><application>\n  <service android:name=".SyncService" android:exported="false" />\n</application></manifest>\n',
            '<manifest><application>\n  <service android:name=".SyncService" android:exported="true" android:permission="com.acme.PERM_SYNC" />\n</application></manifest>\n',
            '<manifest><application>\n  <activity android:name=".MainActivity" android:exported="true">\n    <intent-filter><action android:name="android.intent.action.MAIN"/><category android:name="android.intent.category.LAUNCHER"/></intent-filter>\n  </activity>\n</application></manifest>\n',
            '<manifest><application>\n<activity android:name=".MainActivity" android:exported="true">\n<intent-filter><action android:name="android.hardware.usb.action.USB_DEVICE_ATTACHED"/></intent-filter>\n<!-- long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment long comment -->\n<intent-filter>\n<action android:name="android.intent.action.MAIN"/>\n<category android:name="android.intent.category.LAUNCHER"/>\n</intent-filter>\n</activity>\n</application></manifest>\n',
            '<manifest><application>\n<activity android:name=".Link" android:exported="true">\n<intent-filter android:autoVerify="true"><action android:name="android.intent.action.VIEW"/><category android:name="android.intent.category.BROWSABLE"/><data android:scheme="https" android:host="a.b"/></intent-filter>\n</activity>\n</application></manifest>\n',
            '<manifest><application>\n<provider android:name=".P" android:exported="true" android:readPermission="a.R" android:writePermission="a.W"/>\n<receiver android:name="x.Y" android:exported="true" tools:node="remove"/>\n</application></manifest>\n',
        ],
    },
    {
        "id": "kt-android-network-security",
        "rule": "S19",
        "level": "check",
        "langs": ["xml"],
        "paths": r"^(?!.*/(?:debug|profile|androidTest|test)/).*\.xml$",
        "requires": r"<network-security-config\b",
        "check": network_security,
        "sample_name": "app/src/main/res/xml/network_security_config.xml",
        "message": "Network security config allows cleartext or user-installed CAs in release builds",
        "fix": "cleartextTrafficPermitted=\"false\" with <certificates src=\"system\"/>; put proxy CAs under <debug-overrides>",
        "ref": REF,
        "bad": [
            '<network-security-config>\n  <base-config cleartextTrafficPermitted="true" />\n</network-security-config>\n',
            '<network-security-config>\n  <base-config cleartextTrafficPermitted="false">\n    <trust-anchors><certificates src="system"/><certificates src="user"/></trust-anchors>\n  </base-config>\n</network-security-config>\n',
            '<network-security-config>\n<domain-config cleartextTrafficPermitted="true">\n<domain includeSubdomains="true">api.example.com</domain>\n</domain-config>\n</network-security-config>\n',
            '<network-security-config>\n<base-config>\n<trust-anchors>\n<certificates src="system"/>\n<certificates\n src="user"/>\n</trust-anchors>\n</base-config>\n</network-security-config>\n',
            '<network-security-config><base-config cleartextTrafficPermitted = "true"/></network-security-config>\n',
        ],
        "good": [
            '<network-security-config>\n  <base-config cleartextTrafficPermitted="false">\n    <trust-anchors><certificates src="system"/></trust-anchors>\n  </base-config>\n</network-security-config>\n',
            '<network-security-config>\n  <base-config cleartextTrafficPermitted="false" />\n  <debug-overrides><trust-anchors><certificates src="user"/></trust-anchors></debug-overrides>\n</network-security-config>\n',
            '<network-security-config>\n<domain-config cleartextTrafficPermitted="true">\n<domain includeSubdomains="false">10.0.2.2</domain>\n<domain>localhost</domain>\n</domain-config>\n</network-security-config>\n',
            '<network-security-config><!-- cleartextTrafficPermitted="true" --><base-config cleartextTrafficPermitted="false"/></network-security-config>\n',
        ],
    },
    # ---------------------------------------------------------------- P6 ---
    {
        "id": "kt-query-in-loop",
        "rule": "P6",
        "level": "check",
        "langs": ["kotlin"],
        "check": query_in_loop,
        "max_per_file": 5,
        "message": "Database call inside a loop: one round trip per item (N+1)",
        "fix": "load once before the loop (findAllById, Exposed inList, Room @Relation); write with saveAll, batchInsert or @Insert(List)",
        "ref": REF,
        "bad": [
            'for (id in orderIds) {\n    val order = orderRepository.findById(id)\n    process(order)\n}\n',
            'orderIds.map { id ->\n    Items.selectAll().where { Items.orderId eq id }.toList()\n}\n',
            'orders.forEach { o ->\n    val c = customerRepository.findById(o.customerId)\n    send(c)\n}\n',
            'val names = ids.map { userDao.findById(it).name }\n',
            'for (row in rows) {\n    Users.insert {\n        it[name] = row.name\n    }\n}\n',
        ],
        "good": [
            'val byOrder = Items.selectAll().where { Items.orderId inList orderIds }.groupBy { it[Items.orderId] }\nfor (id in orderIds) { process(byOrder[id]) }\n',
            'for (batch in rows.chunked(500)) {\n    Audit.batchInsert(batch) { this[message] = it.msg }\n}\n',
            'val list = Users.selectAll().map { it[Users.name] }\n',
            'orderRepository.findByStatus(s).forEach { send(it) }\nfor (o in orderRepository.findAll()) {\n    send(o)\n}\n',
            'val u = userRepository.findByIdOrNull(id)?.let { userRepository.save(it) }\n',
            'userDao.observeAll().map { rows -> rows.toUi() }\n',
        ],
    },
    # ---------------------------------------------------------------- P9 ---
    {
        "id": "kt-global-scope",
        "rule": "P9",
        "level": "fix",
        "langs": ["kotlin"],
        "view": "nostr",
        "multiline": r"\bGlobalScope\s*\.\s*(?:launch|async|produce|future)\b",
        "message": "GlobalScope: nothing cancels this coroutine and nothing waits for it",
        "fix": "launch in a scope with an owner: viewModelScope, lifecycleScope, coroutineScope { }, or an injected application scope",
        "ref": REF,
        "bad": [
            'GlobalScope.launch { sendEmail(user) }\n',
            'val job = GlobalScope.async(Dispatchers.IO) { fetchReport() }\n',
            'GlobalScope.launch(Dispatchers.IO) {\n    upload()\n}\n',
            'kotlinx.coroutines.GlobalScope.launch { a() }\n',
            'GlobalScope\n    .launch { a() }\n',
        ],
        "good": [
            'viewModelScope.launch { sendEmail(user) }\n',
            'appScope.launch { sendEmail(user) }\n',
            '// GlobalScope.launch { }\nscope.launch { a() }\n',
            'val s = "GlobalScope.launch"\n',
            'import kotlinx.coroutines.GlobalScope\n',
        ],
    },
    {
        "id": "kt-run-blocking-in-suspend",
        "rule": "P9",
        "level": "fix",
        "langs": ["kotlin"],
        "check": run_blocking,
        "message": "runBlocking inside a suspend function or Ktor route: it blocks the thread and can deadlock",
        "fix": "call the suspend function directly; use coroutineScope { } for parallel work and withContext(dispatcher) to change threads",
        "ref": REF,
        "bad": [
            'suspend fun loadUser(id: Long): User = runBlocking {\n    repo.fetch(id)\n}\n',
            'get("/orders/{id}") {\n    val o = runBlocking { service.get(1L) }\n    call.respond(o)\n}\n',
            'override suspend fun execute() {\n    val x = runBlocking(Dispatchers.IO) { load() }\n}\n',
            'route("/a") {\n    get {\n        val x = runBlocking { service.load() }\n        call.respond(x)\n    }\n}\n',
            'post("/a") {\n    call.respond(runBlocking { service.save(call.receive()) })\n}\n',
        ],
        "good": [
            'fun main() = runBlocking {\n    startServer()\n}\n',
            'suspend fun loadUser(id: Long): User = coroutineScope {\n    repo.fetch(id)\n}\n',
            'interface A {\n    suspend fun a(): Int\n}\nfun main() {\n    runBlocking { start() }\n}\n',
            '@GetMapping("/a")\nfun a(): String = runBlocking { service.load() }\n',
            '@Test\nfun t() = runBlocking { a() }\n',
        ],
    },
    {
        "id": "kt-thread-sleep-coroutine",
        "rule": "P9",
        "level": "fix",
        "langs": ["kotlin"],
        "check": thread_sleep,
        "message": "Thread.sleep() in a coroutine blocks the thread that other coroutines need",
        "fix": "use kotlinx.coroutines.delay(ms)",
        "ref": REF,
        "bad": [
            'suspend fun retryLater() {\n    Thread.sleep(1000)\n    poll()\n}\n',
            'scope.launch {\n    Thread.sleep(500)\n    refresh()\n}\n',
            'viewModelScope.launch(Dispatchers.IO) {\n    while (true) {\n        Thread.sleep(1000)\n        poll()\n    }\n}\n',
            'override suspend fun doWork(): Result {\n    TimeUnit.SECONDS.sleep(2)\n    return Result.success()\n}\n',
            'val x = async { Thread.sleep(100); 1 }\n',
        ],
        "good": [
            'suspend fun retryLater() {\n    delay(1000)\n    poll()\n}\n',
            'fun waitInCli() {\n    Thread.sleep(500)\n}\n',
            'interface P {\n    suspend fun poll()\n}\nclass Q {\n    fun waitABit() {\n        Thread.sleep(10)\n    }\n}\n',
            'scope.launch {\n    delay(10) // not Thread.sleep(10)\n}\n',
            'thread { Thread.sleep(10) }\n',
        ],
    },
    {
        "id": "kt-blocking-in-suspend",
        "rule": "P9",
        "level": "check",
        "langs": ["kotlin"],
        "check": blocking_in_suspend,
        "max_per_file": 5,
        "message": "Blocking I/O (JDBC, File, OkHttp execute) in a suspend function, not moved to an I/O dispatcher",
        "fix": "wrap it: withContext(Dispatchers.IO) { ... }, or a val db = Dispatchers.IO.limitedParallelism(poolSize) for JDBC",
        "ref": REF,
        "bad": [
            'suspend fun readConfig(file: File): String {\n    return file.readText()\n}\n',
            'suspend fun fetch(client: OkHttpClient, req: Request): Response {\n    return client.newCall(req).execute()\n}\n',
            'suspend fun load(id: Long): User {\n    val ps = conn.prepareStatement("SELECT 1")\n    return map(ps.executeQuery())\n}\n',
            'suspend fun load(): String {\n    val text = File(dir, "a.txt").readText()\n    return text\n}\n',
            'suspend fun save(path: Path, b: ByteArray) {\n    Files.write(path, b)\n}\n',
            'suspend fun get(url: String): String {\n    return URL(url).readText()\n}\n',
        ],
        "good": [
            'suspend fun readConfig(file: File): String = withContext(Dispatchers.IO) {\n    file.readText()\n}\n',
            'suspend fun load(id: Long) = withContext(dbDispatcher) {\n    stmt.executeQuery()\n}\n',
            'fun readSync(file: File): String = file.readText()\n',
            'suspend fun pump() {\n    for (frame in incoming) {\n        if (frame is Frame.Text) handle(frame.readText())\n    }\n}\n',
            'suspend fun load(): String {\n    return withContext(ioDispatcher) { File("a").readText() }\n}\n',
            'suspend fun load(f: File): String = withContext(dispatchers.io) {\n    f.readText()\n}\n',
            'suspend fun get(): ByteArray = client.get("/a").readBytes()\n',
            'interface A {\n    suspend fun a()\n}\nfun b(f: File): String {\n    return f.readText()\n}\n',
        ],
    },
    {
        "id": "kt-unbounded-async-fanout",
        "rule": "P9",
        "level": "check",
        "langs": ["kotlin"],
        "check": unbounded_fanout,
        "message": "One async per item with no limit: a large list floods the pool or the remote service",
        "fix": "val gate = Semaphore(8); async { gate.withPermit { ... } } from kotlinx.coroutines.sync, or chunked(8) with awaitAll()",
        "ref": REF,
        "bad": [
            'suspend fun enrich(ids: List<Long>) = coroutineScope {\n    ids.map { id ->\n        async { client.fetch(id) }\n    }.awaitAll()\n}\n',
            'suspend fun notifyAll(users: List<User>) = coroutineScope {\n    users.forEach { u ->\n        async { send(u) }\n    }\n}\n',
            'val r = coroutineScope { ids.map { async { api.get(it) } }.awaitAll() }\n',
            'val jobs = urls.map { url ->\n    scope.async(Dispatchers.IO) { download(url) }\n}\n',
            'ids.mapIndexed { i, id ->\n    async { api.get(id) }\n}.awaitAll()\n',
        ],
        "good": [
            'suspend fun enrich(ids: List<Long>) = coroutineScope {\n    val gate = Semaphore(8)\n    ids.map { id ->\n        async { gate.withPermit { client.fetch(id) } }\n    }.awaitAll()\n}\n',
            'suspend fun enrich(ids: List<Long>) = coroutineScope {\n    ids.chunked(8).flatMap { batch ->\n        batch.map { id -> async { client.fetch(id) } }.awaitAll()\n    }\n}\n',
            'val (a, b) = listOf(async { x() }, async { y() }).awaitAll()\n',
            'listOf("a", "b").map { async { load(it) } }.awaitAll()\n',
            'ids.map { id -> load(id) }\nval d = async { x() }\n',
        ],
    },
    {
        "id": "kt-lifecycle-flow-collect",
        "rule": "P9",
        "level": "check",
        "langs": ["kotlin"],
        "check": lifecycle_collect,
        "message": "Flow collected in lifecycleScope.launch: it keeps running while the screen is in the background",
        "fix": "wrap it: lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) { flow.collect { ... } }",
        "ref": REF,
        "bad": [
            'lifecycleScope.launch {\n    viewModel.uiState.collect { render(it) }\n}\n',
            'lifecycleScope.launch {\n    viewModel.events.collectLatest { handle(it) }\n}\n',
            'viewLifecycleOwner.lifecycleScope.launch {\n    vm.state.collect { s -> render(s) }\n}\n',
            'lifecycleScope.launch(Dispatchers.Main) {\n    vm.state\n        .map { it.items }\n        .collect { render(it) }\n}\n',
            'lifecycleScope.launch { vm.events.collect(::handle) }\n',
            'lifecycleScope.launch {\n    viewModel.uiState.collectLatest { render(it) }\n}\n',
        ],
        "good": [
            'lifecycleScope.launch {\n    repeatOnLifecycle(Lifecycle.State.STARTED) {\n        viewModel.uiState.collect { render(it) }\n    }\n}\n',
            'lifecycleScope.launch {\n    viewModel.uiState.flowWithLifecycle(lifecycle).collect { render(it) }\n}\n',
            'viewModelScope.launch {\n    repo.items.collect { state.value = it }\n}\n',
            'lifecycleScope.launch {\n    lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {\n        launch { vm.a.collect { r(it) } }\n    }\n}\n',
            'lifecycleScope.launch {\n    val items = rows.map { it.id }\n    show(items.toList())\n}\n',
        ],
    },
    # --------------------------------------------------------------- P11 ---
    {
        "id": "kt-ktor-client-no-timeout",
        "rule": "P11",
        "level": "check",
        "langs": ["kotlin"],
        "view": "nostr",
        "requires": r"\bimport\s+io\.ktor\.client\.",
        "excludes": r"\b(?:HttpTimeout|requestTimeoutMillis|connectTimeoutMillis|MockEngine)\b",
        "pattern": r"(?<![.\w:])(?<!: )HttpClient\s*(?:\(|\{)",
        "unless": r"^\s*import\b|\bclass\s+HttpClient\b",
        "message": "Ktor HttpClient without the HttpTimeout plugin: no limit is set in this file",
        "fix": "install(HttpTimeout) { connectTimeoutMillis = 2_000; requestTimeoutMillis = 5_000; socketTimeoutMillis = 5_000 }",
        "ref": REF,
        "bad": [
            'import io.ktor.client.HttpClient\nval client = HttpClient()\n',
            'import io.ktor.client.HttpClient\nval client = HttpClient(OkHttp) {\n    followRedirects = false\n}\n',
            'import io.ktor.client.HttpClient\nval client = HttpClient {\n    followRedirects = false\n}\n',
            'import io.ktor.client.*\nval client = HttpClient(CIO) {\n    install(ContentNegotiation) { json() }\n}\n',
            'import io.ktor.client.*\nclass A { private val http = HttpClient(Apache5) }\n',
            'import io.ktor.client.HttpClient\nval c by lazy { HttpClient() }\n',
        ],
        "good": [
            'import io.ktor.client.HttpClient\nimport io.ktor.client.plugins.HttpTimeout\nval client = HttpClient(OkHttp) {\n    install(HttpTimeout) { connectTimeoutMillis = 2_000; requestTimeoutMillis = 5_000; socketTimeoutMillis = 5_000 }\n}\n',
            'import io.ktor.client.HttpClient\nclass Api(private val client: HttpClient)\n',
            'val client = HttpClient()\n',
            'import io.ktor.client.*\nval c = HttpClient(MockEngine) { }\n',
            'import io.ktor.client.*\nfun f(client: HttpClient) { }\n',
            'import io.ktor.client.*\nval c = HttpClient(CIO) { defaults() }\nfun HttpClientConfig<*>.defaults() { install(HttpTimeout) { requestTimeoutMillis = 1000 } }\n',
            'import io.ktor.client.HttpClient\nfun provide(): HttpClient {\n    return shared\n}\n',
        ],
    },
    # --------------------------------------------------------------- P15 ---
    {
        "id": "kt-compose-lazy-no-key",
        "rule": "P15",
        "level": "check",
        "langs": ["kotlin"],
        "check": lazy_no_key,
        "message": "Lazy list items() without a key: inserts and moves lose item state and recompose the rest",
        "fix": "pass a stable unique key: items(list, key = { it.id }) { ... }",
        "ref": REF,
        "bad": [
            '@Composable fun Feed(rows: List<Item>) {\n    LazyColumn { items(rows) { ItemRow(it) } }\n}\n',
            '@Composable fun Strip(cards: List<Card>) {\n    LazyRow { itemsIndexed(cards) { idx, c -> CardView(c) } }\n}\n',
            'LazyColumn {\n    items(\n        items = users,\n    ) { u -> Row(u) }\n}\n',
            'LazyRow { items(vm.items) { Card(it) } }\n',
            'LazyColumn { itemsIndexed(users) { i, u -> R(u) } }\n',
        ],
        "good": [
            '@Composable fun Feed(rows: List<Item>) {\n    LazyColumn { items(rows, key = { it.id }) { ItemRow(it) } }\n}\n',
            '@Composable fun Strip(cards: List<Card>) {\n    LazyRow { itemsIndexed(cards, key = { _, c -> c.id }) { idx, c -> CardView(c) } }\n}\n',
            'LazyColumn { items(5) { Placeholder() } }\n',
            'LazyColumn { items(count = 3) { Placeholder() } }\n',
            'LazyColumn { items(users, { it.id }) { R(it) } }\n',
            'LazyColumn { items(users.size, key = { users[it].id }) { R(users[it]) } }\n',
        ],
    },
]
