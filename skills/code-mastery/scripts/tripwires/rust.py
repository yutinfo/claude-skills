#!/usr/bin/env python3
"""Rust tripwires for self_check.py (language keys: rust, toml for Cargo.toml).

Contract: scripts/tripwires/README.md.
Test alone with:  python3 scripts/self_check.py --self-test --pack rust
Exit codes (through the engine): 0 = clean, 1 = FIX findings, 2 = usage / I/O error.

Rust keeps unit tests inside the source file, so every rule goes through _outside_tests or
_calls, which leave out #[cfg(test)] modules, #[test] functions, tests.rs and benches/.
"""
from __future__ import annotations

import bisect
import re

REF = "references/lang/rust.md"

# --- test code and functions -----------------------------------------------
_TEST_FILE = re.compile(r"(?:^|/)(?:benches/|(?:[\w-]*_)?tests?(?:_\w+)?\.rs$|test_helpers?/)")
_TEST_ATTR = re.compile(r"^\s*#\[\s*(?:cfg\s*\([^\]\n]*\btest\b[^\]\n]*\)|(?:\w+::)*test\b[^\]\n]*|rstest\b[^\]\n]*|bench)\s*\]")
_NOT_TEST = re.compile(r"\bnot\s*\(\s*test\b")
_FN = re.compile(
    r"^[ \t]*(?:pub(?:\([^()\n]{0,40}\))?[ \t]+)?(?:default[ \t]+)?(?:const[ \t]+)?(async[ \t]+)?(?:unsafe[ \t]+)?"
    r"(?:extern[ \t]+(?:\"[^\"\n]*\"[ \t]+)?)?fn[ \t]+(\w+)",
    re.M,
)
_ASYNC_BLOCK = re.compile(r"\basync\s+(?:move\s+)?(\{)")
_OFFLOAD = re.compile(
    r"\b(?:spawn_blocking|block_in_place|web::block|thread::spawn|thread::Builder::new\(\)[^;\n]{0,80}\.spawn"
    r"|rayon::spawn|unblock|asyncify)\s*(\()"
)
_SERVER = re.compile(
    r"\b(?:axum|actix_web|actix_http|hyper|tonic|warp|rocket|poem|salvo|tide|tower_http|tokio_tungstenite"
    r"|HttpRequest|FromRequest|FromRequestParts|Multipart|TcpListener|TcpStream|WebSocket)\b"
)
_WEB_SERVER = re.compile(r"\b(?:axum|actix_web|actix_multipart|warp|rocket|poem|salvo|tide|hyper)\b")

# --- SQL -------------------------------------------------------------------
_SQL_CALL = (
    r"\b(?:query|query_as|query_scalar|query_with|query_as_with|query_scalar_with|raw_sql|sql_query|AssertSqlSafe)"
    r"(?:_unchecked)?(?:::<[^;{}\n]{1,120}>)?"
    r"|\bStatement::from_string|\bQueryBuilder(?:::<\w+>)?::new"
    r"|\.(?:execute_batch|execute_unprepared|execute|prepare_cached|prepare_typed|prepare|query_row|query_map|query_one"
    r"|query_opt|query_raw|batch_execute|simple_query|query|push_str|push)"
)
_SQL_CRATE = re.compile(r"\b(?:sqlx|diesel|sea_orm|rusqlite|tokio_postgres|deadpool_postgres|postgres|mysql_async|libsql)\b")
_SQL_TEXT = re.compile(
    r"\bSELECT\b[\s\S]{0,2000}?\bFROM\b|\bINSERT\s+(?:OR\s+\w+\s+)?INTO\b|\bUPDATE\b[\s\S]{0,200}?\bSET\b|\bDELETE\s+FROM\b"
    r"|\bWHERE\b|\bORDER\s+BY\b|\bVALUES\s*\(",
    re.I,
)
_SQL_AFTER_OP = re.compile(r"(?:[=<>]|\b(?:I?LIKE|VALUES\s*\())\s*$", re.I)
_SQL_QUOTED = re.compile(r"(?:=|\bI?LIKE|\()\s*'%?$", re.I)
_SQL_ORDER_POS = re.compile(r"\b(?:ORDER|GROUP)\s+BY\s+(?:[\w.\"]+(?:\s+(?:ASC|DESC))?\s*,?\s*)?$", re.I)
_SORT_NAME = re.compile(r"sort|order|\bdir\b|direction|column|\bcol\b|field", re.I)
_SAFE_SQL_EXPR = re.compile(
    r"placeholder|\bbinds?\b|marks\b|quote|escape|\.len\s*\(\)|\bas\s+[iu]\d|\.count\s*\(\)|(?:sql|query|expr|clause|cte|cols|columns)$", re.I
)
_FORMAT = re.compile(r"\bformat!\s*([(\[])")
_SLOT = re.compile(r"\{\{|\}\}|\{([A-Za-z_]\w*|\d*)(?::[^{}\n]*)?\}")
_STRING = re.compile(r"^\s*&?\s*r?(#*)\"([^\"]*)\"\1(?:\s*\.\s*(?:to_string|to_owned|into)\s*\(\s*\))?\s*$")
_TO_STRING = re.compile(r"(?:\.(?:as_str|as_ref|to_string|to_owned|into|clone|trim|as_bytes|as_slice)\s*\(\s*\))+\s*$")
_ALLOW = re.compile(r"\bmatch\b|allow(?:ed|list)|whitelist|\bmatches!|sortable|sort_col|\.contains(?:_key)?\s*\(|\benum\b", re.I)
_NUMBER = r"(?:&\s*)?(?:Option<\s*)?(?:[iu](?:8|16|32|64|128|size)|f32|f64|bool|Uuid|uuid::Uuid|DateTime\b|NaiveDate\w*|\w*Id\b)"

# --- secrets ---------------------------------------------------------------
_SECRET_IDENT = re.compile(
    r"(?:^|_)(?:otp|passcode|nonce|salt|secret|token|password|passwd|pwd|csrf"
    r"|api_key|session_id|session_key|signing_key|private_key|encryption_key|secret_key|invite_code|reset_code)"
    r"(?:_bytes|_str|_hex)?(?:_\d+|\d+)?$",
    re.I,
)
_COMPARE_IDENT = re.compile(r"(?:^|_)(?:token|signature|sig|mac|hmac|api_key|secret|secret_key|password|passcode|otp)\d?$")
_COMPARE_SIDE = re.compile(
    r"^(?:expected|stored|provided|given|got|want|valid|correct|admin|api|config|cfg|state|settings|computed|calculated|actual"
    r"|supplied|received|presented)(?:$|[_.])"
)
_COMPARE_FILE = re.compile(r"\b(?:axum|actix_web|warp|rocket|poem|salvo|hmac|Hmac|HeaderMap|tonic)\b")
_COMPARE = re.compile(
    r"(?<![\w.!<>&*:])[&*]{0,2}([a-z_]\w*(?:\.\w+){0,4})(\(\))?\s*(?:==|!=)\s*[&*]{0,2}([a-z_]\w*(?:\.\w+){0,4})(\(\))?(?![\w(.:\[!])"
)
_CONVERT = re.compile(r"\.(?:as_str|as_bytes|as_ref|as_slice|as_deref|trim|to_string|into_bytes)$")
_LEXER_FILE = re.compile(r"\b(?:TokenKind|TokenTree|TokenStream|proc_macro\w*|logos|Lexer|Tokenizer|Parser)\b")
_CONSTANT_TIME = re.compile(r"\b(?:ct_eq|verify_slice|constant_time\w*)\b")
_PASSWORD_ARG = re.compile(r"(?<![A-Za-z0-9])(?:\w+_)?(?:password|passwd|pwd|passphrase)(?:_bytes|_str|_raw|_plain)?(?![A-Za-z0-9_])")
_FAST_HASH_VAR = re.compile(r"\blet\s+mut\s+(\w+)(?:\s*:\s*\w+)?\s*=\s*(?:\w+::)*(?:Md5|Sha1|Sha256|Sha512|Sha3_256)::new\s*\(\s*\)")
_REAL_KDF = re.compile(r"argon2|bcrypt|scrypt|pbkdf2|pwned|hibp|breach", re.I)
_WEAK_RNG = re.compile(r"\b(?:SmallRng::|fastrand::|oorandom::|(?:Std|ChaCha\d+)Rng::seed_from_u64|Xoshiro\w*::|Pcg\w+::)")
_WEAK_VAR = re.compile(
    r"\blet\s+(?:mut\s+)?(\w+)(?:\s*:\s*[\w:]+)?\s*=\s*(?:\w+::)*(?:SmallRng|(?:Std|ChaCha\d+)Rng::seed_from_u64|fastrand::Rng"
    r"|oorandom::\w+|Xoshiro\w*|Pcg\w+)"
)
_NAMES_LEFT = re.compile(r"\blet\s+(?:mut\s+)?(\w+)|\b(\w+)\s*:\s*(?=[^:])|(?<![\w=!<>])(\w+)\s*=(?!=)")
_SECRET_FIELD = re.compile(
    r"^(?:password|passwd|password_hash|(?:\w+_)?secret|secret_key|api_key|private_key|signing_key|encryption_key"
    r"|access_token|refresh_token|auth_token|session_token|bearer_token|token)$"
)
_TOKEN_FIELD = re.compile(r"token$|^client_secret$|^api_key$")
_TEXT_TYPE = re.compile(
    r"^(?:Option\s*<\s*)?(?:std::string::)?(?:String\b|&\s*(?:'\w+\s+)?(?:str\b|\[u8)|Cow\s*<|Vec\s*<\s*u8|(?:Box|Arc|Rc)\s*<\s*str|\[\s*u8)"
)
_DERIVE = re.compile(r"#\[\s*derive\s*\(([^)]{1,300})\)\s*\]")
_STRUCT = re.compile(r"^\s*(?:pub(?:\([^()\n]{0,40}\))?\s+)?struct\s+(\w+)[^{;(\n]*\{?\s*$")
_FIELD = re.compile(r"^\s*(?:pub(?:\([^()\n]{0,40}\))?\s+)?(\w+)\s*:\s*(\S[^\n]*)$")
_SERDE_SKIP = re.compile(r"#\[\s*serde\s*\([^\]\n]*\b(?:skip|skip_serializing|serialize_with|with)\b(?!_if)")
_DEBUG_SKIP = re.compile(r"#\[\s*(?:derivative|debug|educe|derive_where)\s*\([^\]\n]*(?:ignore|skip|format_with|\")")
_DBG_OK = re.compile(r"(?:^|/)examples/")
_LOG_NAME = (
    r"(?:\w+_)?(?:password|passwd|passphrase|secret|api_key|access_token|refresh_token|auth_token|reset_token|private_key"
    r"|secret_key|client_secret|session_token|bearer_token)"
)
_LOG_VALUE = re.compile(r"(?<![A-Za-z0-9_\"])" + _LOG_NAME + r"(?![A-Za-z0-9_(.!]|\s*(?:=(?!=)|==|!=|::))")
_LOG_CAPTURE = re.compile(r"(?<!\{)\{" + _LOG_NAME + r"(?::[^{}\n]*)?\}(?!\})")
_LOG_SAFE = re.compile(r"\b(?:redact|mask|hash|fingerprint)\w*", re.I)

# --- web -------------------------------------------------------------------
_EXTRACTED = re.compile(r"\b(?:Path|Query|Form|Json)\(\s*\(?\s*((?:mut\s+)?\w+(?:\s*,\s*\w+)*)\s*\)?\s*\)\s*:\s*([^\n]{0,120})")
_EXTRACT_NUMERIC = re.compile(r"^(?:\w+::)*Path<\s*\(?\s*(?:[iu]\d+|usize|Uuid|uuid::Uuid|bool)(?:\s*,\s*(?:[iu]\d+|usize|Uuid|uuid::Uuid|bool))*\s*\)?\s*>")
_REQ_LET = re.compile(
    r"\blet\s+(?:mut\s+|Some\()?(\w+)\)?(?:\s*:\s*[\w:<>&]+)?\s*=\s*[^;]{0,120}?(?:\.match_info\s*\(\)|\.query_string\s*\(\)|\.file_name\s*\(\)"
    r"|\bheaders(?:\(\))?\s*\.get\s*\()"
)
_FIELD_NAME = re.compile(r"\bfield\w*\.file_name\s*\(")
_PATH_SAFE = re.compile(
    r"\bcanonicalize\b|\bComponent::|\.components\s*\(|\bcap_std\b|\benclosed_name\b|\bsanitize|\bsafe_\w+|\bis_valid|\bvalidate"
    r"|Path::new\s*\([^()\n]*\)\s*\.file_name\s*\(|\.contains\s*\(|\.chars\s*\(\)"
)
_FS_OPEN = r"\b(?:File::(?:open|create)|(?:std::|tokio::)?fs::(?:read|read_to_string|write|remove_file|create_dir_all)|NamedFile::open(?:_async)?|ServeFile::new)"
_REQ_UNWRAP = re.compile(
    r"\bheaders(?:\(\))?\s{0,80}\.get\s*\([^()\n]*(?:\([^()\n]*\))?[^()\n]*\)\s{0,80}\.(?:unwrap|expect)\s*\("
    r"|\b(?:params|query|form|cookies|jar)\s{0,80}\.get\s*\([^()\n]*\)\s{0,80}\.(?:unwrap|expect)\s*\("
    r"|\bserde_json::from_(?:slice|str)(?:::<[^()\n]{1,60}>)?\s*\(\s*&?(?:body|bytes|payload|raw)\w*(?:\.\w+\(\))?\s*\)\s{0,80}\.(?:unwrap|expect)\s*\("
    r"|\b(?:req|request)\s{0,80}\.(?:json|body|text|bytes|body_json|query)(?:::<[^()\n]{1,60}>)?\s*\(\s*\)\s{0,80}(?:\.await\s{0,80})?\.(?:unwrap|expect)\s*\("
    r"|\b(?:multipart|mp|payload)\s{0,80}\.next(?:_field)?\s*\(\s*\)\s{0,80}\.await\s{0,80}\.(?:unwrap|expect)\s*\("
    r"|\bfield\s{0,80}\.(?:name|file_name|content_type|text|bytes)\s*\(\s*\)\s{0,80}(?:\.await\s{0,80})?\.(?:unwrap|expect)\s*\("
    r"|\b(?:params|query|form|payload|input|body)\.\w+\s{0,80}\.parse(?:::<[^()\n]{1,40}>)?\s*\(\s*\)\s{0,80}\.(?:unwrap|expect)\s*\("
)
_RESPONSE_SIDE = re.compile(r"\b(?:res|resp|response|reply|upstream)\w*(?:\(\))?\s*\.\s*$")
_ERR_NAME = r"(?:e|err|error|\w+_err)"
_ERROR_LEAK = re.compile(
    r"\bStatusCode::(?:INTERNAL_SERVER_ERROR|BAD_GATEWAY|SERVICE_UNAVAILABLE|GATEWAY_TIMEOUT)\s*,[^;]{0,100}?"
    r"(?:\b" + _ERR_NAME + r"\.to_string\s*\(\s*\)|\bformat!\s*\(\s*\"[^\"\n]{0,120}\{" + _ERR_NAME + r"(?::[^{}\n]*)?\}"
    r"|\bformat!\s*\(\s*\"[^\"\n]{0,120}\{[^{}\n]{0,6}\}[^\"\n]{0,40}\"\s*,\s*" + _ERR_NAME + r"\s*\))"
    r"|\b(?:InternalServerError|BadGateway|ServiceUnavailable)\s*\(\s*\)\s*\.(?:body|json)\s*\([^;]{0,120}?"
    r"(?:\b" + _ERR_NAME + r"\.to_string\s*\(\s*\)|\bformat!\s*\(\s*\"[^\"\n]{0,120}\{" + _ERR_NAME + r"(?::[^{}\n]*)?\})"
)
_HTML_TAG = re.compile(r"<(?:/?[a-zA-Z][a-zA-Z0-9]*[\s>/{]|!DOCTYPE)")
_ESCAPED = re.compile(r"escape|ammonia|sanitiz|encode_text|encode_safe|\bclean\s*\(", re.I)
_REDIRECT_SAFE = re.compile(r"starts_with\s*\(|allow(?:ed|list)|is_relative|safe_|validate|\bmatch\b", re.I)
_CHANNEL = re.compile(
    r"\b(?:unbounded_channel|crossbeam_channel::unbounded|channel::unbounded|flume::unbounded|mpsc::unbounded|async_channel::unbounded)"
    r"(?:::<[^()\n]{1,80}>)?\s*\(\s*\)"
)
_CONTROL_CHANNEL = re.compile(r"cmd|command|shutdown|stop|signal|control|ctrl|notify|graceful|exit|\bdone|<\(\)>|conn_rx", re.I)
_NET_READ = re.compile(r"\b(?:stream|socket|sock|conn|connection|tcp|tls|body|req|request)\w*\s*\.(?:read_to_end|read_to_string)\s*\(")
_READ_CAP = re.compile(r"\.take\s*\(|\blimit|\bMaxBytes\b", re.I)
_CLIENT_NEW = re.compile(r"(?<![\w:])((?:reqwest::)?(?:Client|ClientBuilder)::(?:new|builder|default)|reqwest::get)\s*\(")
_REQWEST_CLIENT = re.compile(r"\buse\s+reqwest::(?:Client\b|ClientBuilder\b|\{[^}]*\bClient(?:Builder)?\b)")
_ANY_TIMEOUT = re.compile(r"(?<!connect_)\btimeout(?:_at)?\s*\(")

# --- async, unsafe ---------------------------------------------------------
_GUARD = re.compile(
    r"\blet\s+(?:mut\s+)?([a-z]\w*)\s*(?::[^={};\n]{1,60})?=\s*([^;{}]{1,200}?\.(?:lock|read|write)\s*\(\s*\)"
    r"(?:\s*\.(?:unwrap|expect|unwrap_or_else)\s*\((?:[^;{}()\n]|\([^()\n]*\)){0,60}\)|\s*\?)?)\s*;"
)
_LOOP = re.compile(r"^\s*(?:'\w+\s*:\s*)?(?:for\s+[^<]|while\s+let\b)")
_BARE_LOOP = re.compile(r"^\s*(?:'\w+\s*:\s*)?loop\s*\{")
_NUMERIC_RANGE = re.compile(r"\bin\s+\(?\s*\w+\s*\.\.|\bin\s+(?:\w+\.)*\w*(?:workers|shards|listeners|servers|services|threads)\b")
_SPAWN = re.compile(r"\btokio::(?:task::)?spawn\s*\(|\b(?:set|tasks|join_set|joinset|js)\.spawn\s*\(")
_SPAWN_BOUND = re.compile(
    r"\bSemaphore\b|\bacquire(?:_owned|_many)?\b|buffer_unordered|\bbuffered\b|for_each_concurrent|max_concurrent|\bworkers?\b|\blimit\b"
    r"|\.len\s*\(\)\s*>=?|\.chunks\s*\(|\bpermit",
    re.I,
)
_UNSAFE = re.compile(r"\bunsafe\s*(\{)|\bunsafe\s+(?:extern\s*(?:\"[^\"\n]*\"\s*)?)?(fn)\s+\w|\bunsafe\s+(impl)\b")
_SAFETY = re.compile(r"\b(?:safety|safe|sound)\b", re.I)
_TRAIT_IMPL = re.compile(r"^\s*(?:unsafe\s+)?impl\b[^{;]*\bfor\b")
_TRANSMUTE = re.compile(r"\bmem::transmute(?:_copy)?\b(?!\s*;)|(?<![\w.:])transmute(?:::<[^()\n]{1,120}>)?\s*\(|(?<!')\bstatic\s+mut\s+[A-Za-z_]\w*")


# --- helpers ---------------------------------------------------------------

_CACHE = {"ctx": None}


def _memo(ctx, key, build):
    """Compute a table once per file: many rules of the pack need the same one."""
    if _CACHE["ctx"] is not ctx:
        _CACHE.clear()
        _CACHE["ctx"] = ctx
    if key not in _CACHE:
        _CACHE[key] = build(ctx)
    return _CACHE[key]


def _starts(ctx):
    def build(c):
        out = [0]
        for ln in c.nostr_lines:
            out.append(out[-1] + len(ln) + 1)
        return out
    return _memo(ctx, "starts", build)


def _pairs(ctx):
    """{offset of "{" or "(": offset of its closer}; the two kinds are matched on their own."""
    def build(c):
        pairs = {}
        for op, cl in ("{}", "()"):
            stack = []
            for m in re.finditer("[" + re.escape(op + cl) + "]", c.nostr):
                if m.group() == op:
                    stack.append(m.start())
                elif stack:
                    pairs[stack.pop()] = m.start()
        return pairs
    return _memo(ctx, "pairs", build)


def _body(ctx, pos):
    """(open, close) of the first block after an item header at pos; None for a declaration."""
    t = ctx.nostr
    end = min(len(t), pos + 3000)
    while pos < end:
        ch = t[pos]
        if ch == "(":
            pos = _pairs(ctx).get(pos, end)
        elif ch == "{":
            close = _pairs(ctx).get(pos)
            return (pos, close) if close is not None else None
        elif ch == ";":
            return None
        pos += 1
    return None


def _tests(ctx):
    """Sorted [(first line, last line)] of the test code inside this file."""
    def build(c):
        n = len(c.nostr_lines)
        if _TEST_FILE.search(c.rel) or re.search(r"^\s*#!\[\s*cfg\s*\(\s*test", c.nostr, re.M):
            return [(1, n)]
        out = []
        last = 0
        for i, ln in enumerate(c.nostr_lines):
            if i + 1 <= last or "#[" not in ln or not _TEST_ATTR.match(ln) or _NOT_TEST.search(ln):
                continue
            b = _body(c, _starts(c)[i] + ln.rfind("]") + 1)
            if b is None:
                out.append((i + 1, i + 2))     # #[cfg(test)] on one statement
            else:
                last = c.line_of(b[1])
                out.append((i + 1, last))
        return out
    return _memo(ctx, "tests", build)


def _in_test(ctx, line):
    return any(a <= line <= b for a, b in _tests(ctx))


def _outside_tests(ctx, rx, view="nostr"):
    """(line, match) of every match of a compiled regex outside test code."""
    for m in rx.finditer(ctx.view(view)):
        line = ctx.line_of(m.start())
        if not _in_test(ctx, line):
            yield line, m


def _split(code, nostr, sep=","):
    """Split an expression on a separator outside brackets and strings: [(code, nostr)]."""
    out = []
    depth = 0
    start = 0
    for i, ch in enumerate(nostr):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == sep and depth == 0:
            out.append((code[start:i], nostr[start:i]))
            start = i + 1
    out.append((code[start:], nostr[start:]))
    return out


def _calls(ctx, callee):
    """(line, callee, [(code, nostr) of each argument]) outside test code."""
    pairs = zip(ctx.calls(callee, view="code"), ctx.calls(callee, view="nostr"))
    for (line, name, code), (_l, _n, nostr) in pairs:
        if not _in_test(ctx, line):
            yield line, name, _split(code, nostr)


def _fns(ctx):
    """[(first line, open, close, name, is async, header)] in source order."""
    def build(c):
        out = []
        for m in _FN.finditer(c.nostr):
            b = _body(c, m.end())
            if b:
                out.append((c.line_of(m.start(2)), b[0], b[1], m.group(2), bool(m.group(1)), c.nostr[m.start():b[0]]))
        return out
    return _memo(ctx, "fns", build)


def _fn_at(ctx, line):
    """The innermost function around `line`, or None."""
    fns = _fns(ctx)
    k = bisect.bisect_right([f[0] for f in fns], line) - 1
    while k >= 0:
        if line <= ctx.line_of(fns[k][2]):
            return fns[k]
        k -= 1
    return None


def _fn_text(ctx, line, view="code"):
    f = _fn_at(ctx, line)
    if f:
        return ctx.view(view)[_starts(ctx)[f[0] - 1]:f[2] + 1]
    return "\n".join(ctx.view_lines(view)[max(0, line - 10):line + 5])


def _literal(code, nostr):
    """The text of a string literal (also with .to_string() / .into()), or None."""
    m = _STRING.match(nostr)
    if m is None or m.group(2).strip():
        return None
    return code[m.start(2):m.end(2)]


def _format_holes(code, nostr, text):
    """The holes of the first format!(..) in an expression, after the literal text so far."""
    m = _FORMAT.search(nostr)
    depth = 0
    stop = len(nostr)
    for i in range(m.start(1), len(nostr)):
        if nostr[i] in "([{":
            depth += 1
        elif nostr[i] in ")]}":
            depth -= 1
            if depth == 0:
                stop = i
                break
    args = _split(code[m.end():stop], nostr[m.end():stop])
    fmt = _literal(*args[0])
    if fmt is None:
        return text, []
    named = {}
    for c, _n in args[1:]:
        k = re.match(r"\s*(\w+)\s*=(?!=)\s*([\s\S]*)$", c)
        if k:
            named[k.group(1)] = k.group(2).strip()
    holes = []
    nxt = 1
    last = 0
    for s in _SLOT.finditer(fmt):
        text += fmt[last:s.start()]
        last = s.end()
        if s.group(1) is None:
            continue
        name = s.group(1)
        if name == "" or name.isdigit():
            k = nxt if name == "" else int(name) + 1
            nxt += name == ""
            expr = args[k][0].strip() if k < len(args) else ""
        else:
            expr = named.get(name, name)
        holes.append((text, expr))
        text += "\x00"
    return text + fmt[last:], holes


def _holes(code, nostr):
    """(literal text, [(text before the hole, expression)]) of a string expression made of
    literals, + and format!."""
    text = ""
    holes = []
    for c, n in _split(code, nostr, "+"):
        lit = _literal(c, n)
        if lit is None:
            k = re.match(r"\s*(?:String::from|AssertSqlSafe|sqlx::AssertSqlSafe)\s*\(([\s\S]*)\)\s*$", n)
            lit = _literal(c[k.start(1):k.end(1)], n[k.start(1):k.end(1)]) if k else None
        if lit is not None:
            text += lit
        elif _FORMAT.search(n):
            text, more = _format_holes(c, n, text)
            holes += more
        else:
            holes.append((text, c.strip()))
            text += "\x00"
    return text, holes


def _assigned(ctx, name, line):
    """(line, code, nostr) of each value given to `name` earlier in the same function, also with
    name.push_str(value)."""
    f = _fn_at(ctx, line)
    if f is None:
        return
    stop = _starts(ctx)[line - 1]
    rx = re.compile(r"(?<![\w.])" + re.escape(name) + r"\s*(?:(?::[^=;\n]{1,60})?(?:\+=|=(?![=>]))|\.push_str\s*(\())\s*")
    t = ctx.nostr
    for m in rx.finditer(t, f[1], stop):
        i = m.end()
        if m.group(1):
            close = _pairs(ctx).get(m.start(1), i)
            yield ctx.line_of(m.start()), ctx.code[i:close], t[i:close]
            continue
        end = min(len(t), i + 4000)
        while i < end and t[i] != ";":
            i = _pairs(ctx).get(i, i) + 1
        yield ctx.line_of(m.start()), ctx.code[m.end():i], t[m.end():i]


def _is_number(ctx, expr, line):
    """True when the enclosing function declares expr with a type that cannot carry SQL or markup."""
    expr = _TO_STRING.sub("", expr.lstrip("&* "))
    if re.match(r"^\d+$", expr):
        return True
    if not re.match(r"^[a-z_]\w*$", expr):
        return False
    f = _fn_at(ctx, line)
    if f is None:
        return False
    rx = r"\b" + re.escape(expr) + r"\s*:\s*" + _NUMBER + r"|\bPath\(\s*" + re.escape(expr) + r"\s*\)\s*:\s*(?:\w+::)*Path<\s*" + _NUMBER
    if re.search(rx, f[5] + ctx.nostr[f[1]:f[2]]):
        return True
    return any(re.match(r"\s*\d+\s*$|[\s\S]*\.(?:len|clamp|min|max)\s*\([^()]*\)\s*$", n) for _l, _c, n in _assigned(ctx, expr, line))


def _is_const(ctx, expr, line):
    """True for SCREAMING_CASE, and for a local that only ever holds literals."""
    expr = _TO_STRING.sub("", expr.lstrip("&* "))
    if re.match(r"^(?:\w+::)*[A-Z][A-Z0-9_]*$", expr):
        return True
    if not re.match(r"^[a-z_]\w*$", expr):
        return False
    values = list(_assigned(ctx, expr, line))
    return bool(values) and all(_literal(c, n) is not None for _l, c, n in values)


def _request_vars(ctx, line):
    """Names in the enclosing function that carry request text."""
    f = _fn_at(ctx, line)
    if f is None:
        return set()
    table = _memo(ctx, "reqvars", lambda c: {})
    if f[0] not in table:
        names = set()
        for m in _EXTRACTED.finditer(f[5]):
            if not _EXTRACT_NUMERIC.match(m.group(2)):
                names.update(w for w in re.findall(r"\w+", m.group(1)) if w != "mut")
        body = ctx.nostr[f[1]:f[2]]
        names.update(m.group(1) for m in _REQ_LET.finditer(body))
        for m in re.finditer(r"\blet\s+(?:mut\s+)?(\w+)\s*=\s*&?(\w+)(?:\.\w+){0,2}(?:\(\))?\s*;", body):
            if m.group(2) in names:
                names.add(m.group(1))
        table[f[0]] = names
    return table[f[0]]


def _from_request(ctx, nostr, line):
    names = _request_vars(ctx, line)
    return bool(names) and any(w in names for w in re.findall(r"(?<![\w.])[a-z_]\w*", nostr))


def _async_spans(ctx):
    """[(open, close)] of async fn bodies and async blocks, without fn main."""
    def build(c):
        out = [(f[1], f[2]) for f in _fns(c) if f[4] and f[3] != "main"]
        for m in _ASYNC_BLOCK.finditer(c.nostr):
            close = _pairs(c).get(m.start(1))
            if close is not None:
                out.append((m.start(1), close))
        skip = [(m.start(1), _pairs(c).get(m.start(1), m.end())) for m in _OFFLOAD.finditer(c.nostr)]
        skip += [(f[1], f[2]) for f in _fns(c) if not f[4]]
        return out, skip
    return _memo(ctx, "async", build)


def _in_async(ctx, pos):
    """True when the innermost span around pos is async code, not a sync fn or an offloaded closure."""
    spans, skip = _async_spans(ctx)
    inner = max([a for a, b in spans if a < pos < b] or [-1])
    return inner >= 0 and not any(a < pos < b and a > inner for a, b in skip)


# --- check functions -------------------------------------------------------

def _sql_sites(ctx):
    """(line, position, expression) of every dynamic part of a SQL text that reaches a database call."""
    def build(c):
        out = []
        if not _SQL_CRATE.search(c.code):
            return out
        for line, callee, args in _calls(c, _SQL_CALL):
            piece = re.search(r"\.push(?:_str)?$", callee) is not None
            for code, nostr in args[:2]:
                cand = [(line, code, nostr)]
                name = _TO_STRING.sub("", nostr.strip().lstrip("&")).strip()
                if re.match(r"^[a-z_]\w*$", name) and not piece:
                    cand = list(_assigned(c, name, line))
                whole = " ".join(x[1] for x in cand)
                if not piece and not _SQL_TEXT.search(whole):
                    continue
                sofar = ""
                for at, cc, nn in cand:
                    text, holes = _holes(cc, nn)
                    prefix = sofar if re.match(r"\s*\w+\.push_str", c.nostr_lines[at - 1]) else ""
                    sofar = prefix + text
                    for before, expr in holes:
                        before = prefix + before
                        quoted = before.count("'") % 2 == 1
                        if piece and not (quoted and _SQL_QUOTED.search(before[-60:])):
                            continue
                        if before.endswith(("$", "?")) or not expr or expr == name:
                            continue
                        if not quoted and _SAFE_SQL_EXPR.search(_TO_STRING.sub("", expr)):
                            continue
                        if _is_const(c, expr, at) or _is_number(c, expr, at):
                            continue
                        if quoted or _SQL_AFTER_OP.search(before[-60:]):
                            out.append((at, "value", expr))
                        elif _SQL_ORDER_POS.search(before[-120:]):
                            out.append((at, "order", expr))
                break
        return out
    return _memo(ctx, "sql", build)


def check_sql_format(ctx):
    """S1: a value is formatted into the text of a SQL statement."""
    for line in sorted(set(s[0] for s in _sql_sites(ctx) if s[1] == "value")):
        yield line, None


def check_sql_order(ctx):
    """S1: a sort column or direction from a variable, with no allowlist in the function."""
    seen = set()
    for line, pos, expr in _sql_sites(ctx):
        if pos != "order" or line in seen or not (_SORT_NAME.search(expr) or _from_request(ctx, expr, line)):
            continue
        if _ALLOW.search(_fn_text(ctx, line)):
            continue
        seen.add(line)
        yield line, None


_SHELL_NEW = re.compile(r"\bCommand::new\s*\(\s*\"(?:(?:/(?:usr/)?bin/)?(?:ba|da|z|a|k)?sh|(?:cmd|powershell|pwsh)(?:\.exe)?)\"\s*\)", re.I)
_SHELL_FLAG = re.compile(r"\.arg\s*\(\s*\"(?:-[a-z]*c|/c|-command)\"\s*\)|\.args\s*\(\s*&?(?:vec!)?\[\s*\"(?:-[a-z]*c|/c|-command)\"\s*(,)", re.I)
_NEXT_ARG = re.compile(r"\.arg\s*(\()")


def check_command_shell(ctx):
    """S1: Command::new("sh") with -c and a string that is not a literal."""
    for line, m in _outside_tests(ctx, _SHELL_NEW, "code"):
        f = _fn_at(ctx, line)
        end = min(m.end() + 900, f[2] if f else len(ctx.code))
        flag = _SHELL_FLAG.search(ctx.code, m.end(), end)
        if flag is None or _SHELL_NEW.search(ctx.code, m.end(), flag.start()):
            continue
        if flag.group(1):
            a = flag.end()
            b = ctx.nostr.find("]", a, end)
        else:
            nxt = _NEXT_ARG.search(ctx.nostr, flag.end(), end)
            if nxt is None:
                continue
            a = nxt.end()
            b = _pairs(ctx).get(nxt.start(1), -1)
        if b < 0:
            continue
        code, nostr = _split(ctx.code[a:b], ctx.nostr[a:b])[0]
        if not nostr.strip() or _literal(code, nostr) is not None:
            continue
        holes = _holes(code, nostr)[1]
        if all(_is_const(ctx, e, line) or _is_number(ctx, e, line) for _t, e in holes):
            continue
        yield line, None


def check_path_join_request(ctx):
    """S5: a path built from request text with no containment check in the function."""
    if not _SERVER.search(ctx.code):
        return
    for line, callee, args in _calls(ctx, r"(?:\b\w+|\))\s*\.(?:join|push)|" + _FS_OPEN):
        nostr = args[0][1]
        code = args[0][0]
        opens = re.search(r"\.(?:join|push)$", callee) is None
        if opens and not _FORMAT.search(nostr):
            continue           # File::open(&path): the join that built it is reported
        if not opens and not re.search(r"\b\w*(?:path|dir|root|base|upload|folder|target)\w*\s*\.\w+$|\)\s*\.\w+$", callee, re.I):
            continue
        holes = [e for _t, e in _holes(code, nostr)[1]] or [nostr]
        if not any(_from_request(ctx, e, line) or _FIELD_NAME.search(e) for e in holes):
            continue
        if _PATH_SAFE.search(_fn_text(ctx, line)):
            continue
        yield line, None


_JWT_OFF = re.compile(
    r"\binsecure_disable_signature_validation\s*\(|\binsecure_decode(?:_claims)?\s*(?:::<[^(\n]{1,60}>)?\s*\("
    r"|\bdangerous_(?:insecure|unsafe)_decode\w*\s*(?:::<[^(\n]{1,60}>)?\s*\(|\bvalidate_exp\s*[:=]\s*false\b"
)


def check_jwt_insecure(ctx):
    """S7: jsonwebtoken with signature or expiry validation switched off."""
    for line, _m in _outside_tests(ctx, _JWT_OFF):
        yield line, None


_TLS_OFF = re.compile(
    r"\.(?:tls_)?danger_accept_invalid_(?:certs|hostnames)\s*\(\s*true\s*\)|\bset_verify\s*\(\s*(?:\w+::)*SslVerifyMode::NONE\b"
    r"|\bset_verify_hostname\s*\(\s*false\s*\)"
)


_OPT_IN = re.compile(r"\bif\s+[^\n]*(?:insecure|invalid|skip_|no_verify)", re.I)


def check_tls_danger(ctx):
    """S10: certificate or host name verification switched off."""
    for line, _m in _outside_tests(ctx, _TLS_OFF):
        if _OPT_IN.search("\n".join(ctx.nostr_lines[max(0, line - 3):line])):
            continue           # an explicit setting, like danger_accept_invalid_certs(cfg.insecure)
        yield line, None


def check_noncrypto_rng_secret(ctx):
    """S10: SmallRng / fastrand / a fixed seed makes a token, key, nonce or salt."""
    if not _WEAK_RNG.search(ctx.nostr):
        return
    for f in _fns(ctx):
        body = ctx.nostr[f[1]:f[2]]
        if not _WEAK_RNG.search(body) or _in_test(ctx, f[0]):
            continue
        weak = set(_WEAK_VAR.findall(body))
        use = re.compile(r"\b(?:" + "|".join(sorted(weak)) + r")\b") if weak else None
        lo, hi = ctx.line_of(f[1]), ctx.line_of(f[2])
        named = _SECRET_IDENT.search(f[3]) is not None
        for n in range(lo, hi + 1):
            ln = ctx.nostr_lines[n - 1]
            if _FN.match(ln):
                ln = ln[ln.find("{") + 1:]
            m = _WEAK_RNG.search(ln)
            if m is None and not (use and use.search(ln) and not re.search(r"\blet\s+mut\s+\w*rng", ln)):
                continue
            left = [w for t in _NAMES_LEFT.findall(ln) for w in t if w]
            if any(_SECRET_IDENT.search(w) for w in left) or (named and m is not None):
                yield n, None


def check_secret_compare(ctx):
    """S10: == / != on a secret instead of a constant-time comparison."""
    if _LEXER_FILE.search(ctx.code):
        return
    web = _COMPARE_FILE.search(ctx.code) is not None
    for i, ln in enumerate(ctx.nostr_lines):
        if ("==" not in ln and "!=" not in ln) or _CONSTANT_TIME.search(ln):
            continue
        for m in _COMPARE.finditer(ln):
            sides = []
            for text, call in ((m.group(1), m.group(2)), (m.group(3), m.group(4))):
                if call:
                    cut = _CONVERT.sub("", text)
                    if cut == text:
                        break
                    text = cut
                sides.append(text)
            if len(sides) != 2 or any(s in ("true", "false", "self") for s in sides):
                continue
            if not any(_COMPARE_IDENT.search(s.split(".")[-1]) for s in sides):
                continue
            if any(re.search(r"confirm|repeat|again", s) for s in sides):
                continue
            if not web and not any(_COMPARE_SIDE.match(s) for s in sides):
                continue
            if not _in_test(ctx, i + 1):
                yield i + 1, None
            break


_FAST_DIGEST = r"\bmd5::compute|\b(?:Md5|Sha1|Sha256|Sha512|Sha3_256)::digest"


def check_password_hash(ctx):
    """S9: a password goes through a fast hash."""
    hits = [line for line, _c, args in _calls(ctx, _FAST_DIGEST) if any(
        _PASSWORD_ARG.search(n) or _LOG_CAPTURE.search(c) and "password" in c for c, n in args)]
    hashes = set(_FAST_HASH_VAR.findall(ctx.nostr))
    if hashes:
        hits += [line for line, c, args in _calls(ctx, r"\b\w+\.(?:update|write_all|chain_update)")
                 if c.split(".")[0] in hashes and _PASSWORD_ARG.search(args[0][1])]
    for line in sorted(set(hits)):
        near = "\n".join(ctx.nostr_lines[max(0, line - 6):line + 6])
        if re.search(r"\bnonce\b|scramble|challenge", _fn_text(ctx, line)):
            continue           # a login protocol that is fixed by the server
        if not _REAL_KDF.search(near):
            yield line, None


def check_derive_secret_struct(ctx):
    """S11: derive(Debug) / derive(Serialize) on a struct with a plain-text secret field."""
    code = ctx.code_lines
    n = len(code)
    for m in re.finditer(r"^[ \t]*#\[\s*derive\b", ctx.code, re.M):
        first = ctx.line_of(m.start())
        if _in_test(ctx, first):
            continue
        j = first - 1
        head = []
        while j < n and j < first + 12 and not re.match(r"^\s*(?:pub\b|struct\b|enum\b|union\b|fn\b)", code[j]):
            head.append(code[j])
            j += 1
        s = _STRUCT.match(ctx.nostr_lines[j]) if j < n else None
        if s is None:
            continue
        derived = ",".join(_DERIVE.findall(" ".join(head)))
        debug = re.search(r"\bDebug\b", derived) is not None
        ser = re.search(r"\bSerialize\b", derived) is not None
        b = _body(ctx, _starts(ctx)[j]) if debug or ser else None
        if b is None:
            continue
        attrs = ""
        for k in range(ctx.line_of(b[0]) + 1, ctx.line_of(b[1])):
            ln = code[k - 1]
            if ln.lstrip().startswith("#["):
                attrs += ln
            f = _FIELD.match(re.sub(r"^\s*(?:#\[[^\]\n]*\]\s*)+", "", ln))
            if f is None:
                continue
            on = attrs
            attrs = ""
            name, kind = f.group(1), f.group(2)
            if not _SECRET_FIELD.match(name) or not _TEXT_TYPE.match(kind):
                continue
            bad_debug = debug and not _DEBUG_SKIP.search(on)
            # A token in a response, or a key in an outgoing request, is meant to be serialized.
            bad_ser = (ser and not _SERDE_SKIP.search(on) and not _TOKEN_FIELD.search(name)
                       and not re.search(r"Request|Req$|Params|Form|Login|Credentials|Config|Settings", s.group(1)))
            if bad_debug or bad_ser:
                yield k, "derive(%s) exposes the secret field '%s' in clear text" % (
                    "Debug, Serialize" if bad_debug and bad_ser else "Debug" if bad_debug else "Serialize", name[:40])
                break


def check_log_secret(ctx):
    """S11: a secret in a log or print macro, as an argument or captured in the format string."""
    for line, _callee, args in _calls(
            ctx, r"\b(?:(?:tracing|log)::)?(?:trace|debug|info|warn|error|println|eprintln|print|eprint|dbg)!"):
        code = ",".join(a[0] for a in args)
        nostr = ",".join(a[1] for a in args)
        if _LOG_SAFE.search(nostr):
            continue
        if _LOG_VALUE.search(nostr) or _LOG_CAPTURE.search(code):
            yield line, None


def check_to_bytes_max(ctx):
    """S13: to_bytes with a limit that is no limit."""
    for line, _callee, args in _calls(ctx, r"\bto_bytes(?:_limited)?"):
        if len(args) >= 2 and re.match(r"^\s*(?:std::)?(?:usize::MAX|u64::MAX as usize|usize::max_value\(\))\s*$", args[1][1]):
            yield line, None


_BODY_LIMIT_OFF = re.compile(r"\bDefaultBodyLimit::disable\s*\(\s*\)")


def check_body_limit_off(ctx):
    """S13: axum's body limit removed and nothing put in its place."""
    if re.search(r"\bRequestBodyLimitLayer\b|\bDefaultBodyLimit::max\b", ctx.nostr):
        return
    for line, _m in _outside_tests(ctx, _BODY_LIMIT_OFF):
        yield line, None


def check_unbounded_channel(ctx):
    """S13: an unbounded data channel in a server module."""
    if not _SERVER.search(ctx.code):
        return
    for line, _m in _outside_tests(ctx, _CHANNEL):
        if not _CONTROL_CHANNEL.search(ctx.nostr_lines[line - 1]):
            yield line, None


def check_unbounded_read_net(ctx):
    """S13: read_to_end / read_to_string on a network stream with no take(limit)."""
    if not _SERVER.search(ctx.code):
        return
    for line, _m in _outside_tests(ctx, _NET_READ):
        if not _READ_CAP.search("\n".join(ctx.code_lines[max(0, line - 6):line])):
            yield line, None


_CORS_ANY = (
    r"(?:\ballow_origin\s*\(\s*(?:\w+::)*(?:Any\b|AllowOrigin::(?:(?:any|mirror_request)\s*\(\s*\)|predicate\s*\(\s*\|[^|\n]{0,60}\|\s*true\b))|\ballow_any_origin\s*\(\s*\))"
)
_CORS_CRED = r"(?:\ballow_credentials\s*\(\s*true\b|\bsupports_credentials\s*\(\s*\))"
_CORS_WIDE = re.compile(
    r"\bCorsLayer::very_permissive\s*\(\s*\)|(?<!\w)Cors::permissive\s*\(\s*\)"
    r"|" + _CORS_ANY + r"[^;]{0,400}?" + _CORS_CRED + r"|" + _CORS_CRED + r"[^;]{0,400}?" + _CORS_ANY
)
_CORS_DEF = re.compile(r"\bfn\s+(?:very_)?permissive\b")      # the CORS library itself
_CORS_OPEN = re.compile(r"\bCorsLayer::permissive\s*\(\s*\)")


def check_cors_credentials(ctx):
    """S15: every origin together with credentials."""
    if _CORS_DEF.search(ctx.nostr):
        return
    for line, _m in _outside_tests(ctx, _CORS_WIDE):
        yield line, None


def check_cors_permissive(ctx):
    """S15: tower-http's permissive() (any origin, no credentials)."""
    if _CORS_DEF.search(ctx.nostr):
        return
    for line, _m in _outside_tests(ctx, _CORS_OPEN):
        yield line, None


def check_open_redirect(ctx):
    """S15: a redirect target taken from the request."""
    for line, _callee, args in _calls(ctx, r"\bRedirect::(?:to|temporary|permanent|see_other|found)"):
        code, nostr = args[0]
        if _FORMAT.search(nostr) or not _from_request(ctx, nostr, line) or _REDIRECT_SAFE.search(_fn_text(ctx, line)):
            continue
        yield line, None


def check_html_format(ctx):
    """S3: values formatted into an HTML response without escaping."""
    for line, _callee, args in _calls(ctx, r"(?<![\w!:])(?:(?:response|axum::response|content)::)?(?:Html|RawHtml)|\.body"):
        code, nostr = args[0]
        cand = [(line, code, nostr)]
        if re.match(r"^\s*\w+\s*$", nostr):
            cand += list(_assigned(ctx, nostr.strip(), line))
        for at, c, n in cand:
            if not _FORMAT.search(n):
                continue
            text, holes = _holes(c, n)
            if not _HTML_TAG.search(text.replace("\x00", "{")) or _ESCAPED.search(_fn_text(ctx, line)):
                continue
            if any(not (_is_const(ctx, e, at) or _is_number(ctx, e, at) or re.search(r"\.len\s*\(\)$", e)) for _t, e in holes):
                yield at, None
                break


def check_unwrap_on_request(ctx):
    """S16: unwrap / expect on something the client sent."""
    if not _WEB_SERVER.search(ctx.code):
        return
    for line, m in _outside_tests(ctx, _REQ_UNWRAP):
        if _RESPONSE_SIDE.search(ctx.nostr[max(0, m.start() - 60):m.start()]):
            continue
        yield line, None


def check_error_leak(ctx):
    """S16: the text of an internal error goes out with a 5xx status."""
    for line, _m in _outside_tests(ctx, _ERROR_LEAK, "code"):
        yield line, None


_DBG = re.compile(r"\bdbg!\s*\(")


def check_dbg_macro(ctx):
    """S16: dbg! left in application code."""
    if _DBG_OK.search(ctx.rel):
        return
    for line, _m in _outside_tests(ctx, _DBG):
        if "$" in ctx.nostr_lines[line - 1]:
            continue           # the body of a macro_rules! definition
        yield line, None


def _has_safety(ctx, line):
    """True when the comment (or doc comment) directly above the statement on `line` says why it
    is sound. Attributes, the start of the same statement and sibling unsafe impls may stand between."""
    raw = ctx.lines
    near = "\n".join(raw[max(0, line - 1):line + 2])
    com = [ln for ln in near.split("\n") if "//" in ln or "/*" in ln]
    if any(_SAFETY.search(ln[ln.find("/"):]) for ln in com):
        return True            # on the line itself or first thing inside the block
    k = line - 1               # index of the line above, counted from 1
    gap = 0
    while k >= 1 and gap <= 6 and k > line - 60:
        s = raw[k - 1].strip()
        if s.startswith(("//", "/*", "*")) or s.endswith("*/"):
            if _SAFETY.search(s):
                return True
            k -= 1
            continue
        if s.startswith(("#[", "#![")) or re.match(r"unsafe\s+impl\b", s):
            k -= 1
            continue
        if gap and (not s or s.endswith((";", "}"))):
            return False       # the statement before this one
        if not s or s.endswith((";", "}")):
            return False
        gap += 1
        if gap > 3:
            return False
        k -= 1
    return False


def _undocumented(ctx):
    """[(line, first, last)] of unsafe code outside tests that nothing explains."""
    def build(c):
        out = []
        covered = []
        for m in _UNSAFE.finditer(c.nostr):
            pos = m.start()
            line = c.line_of(pos)
            if any(a < pos < b for a, b in covered) or _in_test(c, line):
                continue
            span = None
            if m.group(1):
                close = _pairs(c).get(m.start(1))
                span = (m.start(1), close) if close is not None else None
            else:
                tail = c.nostr[max(0, pos - 2):pos]
                if m.group(2) and re.search(r"[:<(,=&]\s*$", tail):
                    continue   # a function pointer type
                span = _body(c, m.end())
                if m.group(2) and span is None:
                    continue   # a declaration in a trait or an extern block
            documented = _has_safety(c, line)
            if m.group(2) and not documented and _in_trait_impl(c, pos):
                covered.append(span)     # the trait documents the contract
                continue
            if documented and m.group(2):
                covered.append(span)
            if not documented:
                if span:
                    covered.append(span)
                out.append((line, line, c.line_of(span[1]) if span else line))
        return out
    return _memo(ctx, "unsafe", build)


def _in_trait_impl(ctx, pos):
    def build(c):
        out = []
        for i, ln in enumerate(c.nostr_lines):
            if "impl" in ln and re.match(r"^\s*(?:unsafe\s+)?impl\b", ln):
                b = _body(c, _starts(c)[i])
                if b and _TRAIT_IMPL.match(c.nostr[_starts(c)[i]:b[0]].replace("\n", " ")):
                    out.append(b)
        return out
    return any(a < pos < b for a, b in _memo(ctx, "impls", build))


def check_unsafe_no_safety(ctx):
    """S18: unsafe code without its SAFETY comment."""
    for line, _a, _b in _undocumented(ctx):
        yield line, None


def check_transmute_static_mut(ctx):
    """S18: transmute or static mut, unless the unsafe block around it is already reported."""
    undoc = [(a, b) for _l, a, b in _undocumented(ctx)]
    seen = set()
    for line, _m in _outside_tests(ctx, _TRANSMUTE):
        if line not in seen and not any(a <= line <= b for a, b in undoc):
            seen.add(line)
            yield line, None


_THREAD_SLEEP = re.compile(r"\bthread::sleep\s*\(|(?<![\w.:])sleep(?:_ms)?\s*\(")
_BARE_SLEEP = re.compile(r"\buse\s+std::(?:thread::sleep\b|thread::\{[^}]*\bsleep\b|\{[^;]*\bthread::sleep\b)")


def check_thread_sleep_in_async(ctx):
    """P9: std::thread::sleep on an async worker thread."""
    bare = _BARE_SLEEP.search(ctx.code) is not None
    for line, m in _outside_tests(ctx, _THREAD_SLEEP):
        if (m.group().startswith("thread") or bare) and _in_async(ctx, m.start()):
            yield line, None


_STD_FS = r"(?:read|read_to_string|write|metadata|read_dir|copy|rename|remove_file|remove_dir_all|create_dir|create_dir_all)\s*\("
_BLOCKING_FULL = re.compile(
    r"\bstd::fs::(?:" + _STD_FS + r"|File::(?:open|create)|OpenOptions::new)|\bstd::net::TcpStream::connect"
    r"|\breqwest::blocking::(?:get|Client)|\bstd::process::Command::new|\bureq::(?:get|post)\b"
)
_BLOCKING_FS = re.compile(r"(?<![\w:])fs::" + _STD_FS)
_BLOCKING_FILE = re.compile(r"(?<![\w:])File::(?:open|create)\s*\([^()\n]*(?:\([^()\n]*\)[^()\n]*)?\)(?!\s*\.await)")
_BLOCKING_CMD = re.compile(r"(?<![\w:])Command::new\s*\([^;]{0,400}?\.(?:output|status)\s*\(\s*\)(?!\s*\.\s*await)")
_USE_STD_CMD = re.compile(r"\buse\s+std::(?:process::(?:Command\b|\{[^}]*\bCommand\b)|\{[^;]*\bprocess::(?:Command\b|\{[^}]*\bCommand\b))")
_USE_STD_FS = re.compile(r"\buse\s+std::(?:fs\s*(?:;|::\{[^}]*\bself\b)|\{[^;]*\bfs\b\s*[,}])")
_USE_STD_FILE = re.compile(r"\buse\s+std::(?:fs::(?:File\b|\{[^}]*\bFile\b)|\{[^;]*\bfs::(?:File\b|\{[^}]*\bFile\b))")
_USE_TOKIO_FS = re.compile(r"\buse\s+tokio::(?:fs\b|\{[^;]*\bfs\b)")


def check_blocking_io_in_async(ctx):
    """P9: blocking file or network calls on an async worker thread."""
    rxs = [_BLOCKING_FULL]
    if _USE_STD_CMD.search(ctx.code):
        rxs.append(_BLOCKING_CMD)
    if not _USE_TOKIO_FS.search(ctx.code):
        if _USE_STD_FS.search(ctx.code):
            rxs.append(_BLOCKING_FS)
        if _USE_STD_FILE.search(ctx.code):
            rxs.append(_BLOCKING_FILE)
    seen = set()
    for rx in rxs:
        for line, m in _outside_tests(ctx, rx):
            if line not in seen and _in_async(ctx, m.start()):
                seen.add(line)
                yield line, None


_BLOCK_ON = re.compile(r"\bblock_on\s*\(")


def check_block_on_in_async(ctx):
    """P9: block_on inside async code."""
    for line, m in _outside_tests(ctx, _BLOCK_ON):
        if _in_async(ctx, m.start()) and not re.search(r"\bfn\s+$", ctx.nostr[max(0, m.start() - 8):m.start()]):
            yield line, None


def check_await_holding_lock(ctx):
    """P10: a blocking lock guard that is still alive at an .await."""
    t = ctx.nostr
    nonstd = re.search(r"\bparking_lot\b|\bspin::", ctx.code) is not None
    for line, m in _outside_tests(ctx, _GUARD):
        rhs = m.group(2).strip()
        if ".await" in rhs or rhs.startswith("*") or not _in_async(ctx, m.start()):
            continue
        if rhs.endswith("()") and not nonstd and not re.search(r"\.unwrap\s*\(\)$", rhs):
            continue           # tokio's lock() is a future, any read() can be a method
        if re.search(r"\b(?:std(?:in|out|err)|file|f|reader|writer|stream|socket)(?:\(\))?\s*\.(?:lock|read|write)\s*\(", m.group(2)):
            continue
        depth = 0
        pos = m.end()
        gone = re.compile(r"[{}]|\bdrop\s*\(\s*" + re.escape(m.group(1)) + r"\s*\)|\.await\b|\basync\s+(?:move\s+)?\{|\bspawn(?:_blocking)?\s*\(")
        while True:
            x = gone.search(t, pos)
            if x is None:
                break
            tok = x.group()
            pos = x.end()
            if tok == "{":
                depth += 1
            elif tok == "}":
                depth -= 1
                if depth < 0:
                    break
            elif tok == ".await":
                yield line, None
                break
            elif tok.startswith("drop"):
                if depth <= 0:
                    break
            elif tok.endswith("{"):
                pos = _pairs(ctx).get(x.end() - 1, x.end() - 1) + 1
            else:
                pos = _pairs(ctx).get(x.end() - 1, x.end() - 1) + 1


def check_unbounded_spawn_in_loop(ctx):
    """P9: one task per element, with nothing that limits them."""
    seen = set()
    for i, ln in enumerate(ctx.nostr_lines):
        accept = _BARE_LOOP.match(ln) is not None and ".accept()" in "".join(ctx.nostr_lines[i:i + 12])
        if not (accept or _LOOP.match(ln)) or _NUMERIC_RANGE.search(ln) or _in_test(ctx, i + 1):
            continue
        b = _body(ctx, _starts(ctx)[i])
        if b is None or _SPAWN_BOUND.search(_fn_text(ctx, i + 1, "nostr")):
            continue
        for m in _SPAWN.finditer(ctx.nostr, b[0], b[1]):
            n = ctx.line_of(m.start())
            if n not in seen:
                seen.add(n)
                yield n, None


def check_reqwest_no_timeout(ctx):
    """P11: an async reqwest client, or reqwest::get, in a file that sets no timeout."""
    if not re.search(r"\breqwest\b", ctx.code) or _ANY_TIMEOUT.search(ctx.nostr):
        return
    imported = _REQWEST_CLIENT.search(ctx.code) is not None
    for line, m in _outside_tests(ctx, _CLIENT_NEW):
        if m.group(1).startswith("reqwest::") or imported:
            yield line, None


_SECTION = re.compile(r"^\s*\[\s*([^\]]+?)\s*\]\s*$")
_SLOW_RELEASE = re.compile(r"^\s*(?:opt-level\s*=\s*\"?0\"?\s*$|debug-assertions\s*=\s*true\b)")


def check_cargo_release_profile(ctx):
    """P14: [profile.release] without optimization, or with debug assertions."""
    release = False
    for i, ln in enumerate(ctx.code_lines):
        m = _SECTION.match(ln)
        if m:
            release = m.group(1) == "profile.release"
        elif release and _SLOW_RELEASE.match(ln):
            yield i + 1, None


RULES = [
    # ---------------------------------------------------------------- S1 ---
    {
        "id": "rs-sql-format",
        "rule": "S1",
        "level": "fix",
        "langs": ["rust"],
        "check": check_sql_format,
        "message": "SQL text built with a value spliced in (format! or +): SQL injection",
        "fix": "bind it: sqlx::query(\"... WHERE id = $1\").bind(id), QueryBuilder::push_bind(v), or conn.execute(sql, params![v])",
        "ref": REF,
        "bad": [
            'async fn load(pool: &sqlx::PgPool, status: &str) {\n    let _ = sqlx::query(&format!("SELECT id FROM orders WHERE status = \'{status}\'")).fetch_all(pool).await;\n}\n',
            'async fn load(pool: &sqlx::PgPool, status: &str) {\n    let sql = format!("SELECT id FROM orders WHERE status = \'{status}\'");\n    let _ = sqlx::query_as::<_, Order>(sqlx::AssertSqlSafe(sql)).fetch_all(pool).await;\n}\n',
            'fn load(conn: &rusqlite::Connection, name: &str) {\n    let _ = conn.execute(&format!("DELETE FROM users WHERE name = \'{name}\'"), []);\n}\n',
            'async fn load(pool: &sqlx::PgPool, email: &str) -> sqlx::Result<Option<User>> {\n    sqlx::query_as::<_, (i64, String)>(&format!(\n        "SELECT id, email FROM users WHERE email = \'{}\'",\n        email\n    ))\n    .fetch_optional(pool)\n    .await\n}\n',
            'use tokio_postgres::Client;\nasync fn load(client: &Client, name: &str) -> Result<Vec<Row>, Error> {\n    let sql = "SELECT id FROM users WHERE name = \'".to_string() + name + "\'";\n    client.query(&sql, &[]).await\n}\n',
            'use sqlx::{Postgres, QueryBuilder};\nfn search(term: &str) {\n    let mut qb: QueryBuilder<Postgres> = QueryBuilder::new("SELECT id FROM items WHERE 1=1");\n    qb.push(format!(" AND name ILIKE \'%{term}%\'"));\n}\n',
            'use rusqlite::Connection;\nfn find(&self, user_id: &str) -> rusqlite::Result<i64> {\n    let query = format!("SELECT total FROM orders WHERE user_id = {user_id}");\n    let mut stmt = self.conn.prepare(&query)?;\n    stmt.query_row([], |r| r.get(0))\n}\n',
            'use sea_orm::{DbBackend, Statement};\nfn stmt(name: &str) -> Statement {\n    Statement::from_string(DbBackend::Postgres, format!("SELECT * FROM cake WHERE name = \'{name}\'"))\n}\n',
            'use rusqlite::Connection;\nfn f(conn: &Connection, name: &str) {\n    let mut sql = String::from("SELECT id FROM users WHERE name = \'");\n    sql.push_str(name);\n    sql.push_str("\'");\n    let _ = conn.prepare(&sql);\n}\n',
        ],
        "good": [
            'async fn load(pool: &sqlx::PgPool, status: &str) {\n    let _ = sqlx::query("SELECT id FROM orders WHERE status = $1").bind(status).fetch_all(pool).await;\n}\n',
            'async fn load(pool: &sqlx::PgPool, status: &str) {\n    let mut q = sqlx::QueryBuilder::new("SELECT id FROM orders WHERE status = ");\n    q.push_bind(status);\n    let _ = q.build().fetch_all(pool).await;\n}\n',
            'use sqlx::PgPool;\nconst COLUMNS: &str = "id, name";\nasync fn load(pool: &PgPool, id: i64) -> sqlx::Result<User> {\n    sqlx::query_as(&format!("SELECT {COLUMNS} FROM users WHERE id = $1")).bind(id).fetch_one(pool).await\n}\n',
            'use rusqlite::{params_from_iter, Connection};\nfn load(conn: &Connection, ids: &[i64]) -> rusqlite::Result<()> {\n    let marks = vec!["?"; ids.len()].join(",");\n    let mut stmt = conn.prepare(&format!("SELECT id FROM users WHERE id IN ({marks})"))?;\n    let _ = stmt.query(params_from_iter(ids));\n    Ok(())\n}\n',
            'use sqlx::PgPool;\nasync fn wait(pool: &PgPool, limit: i64, table: &str) {\n    tracing::error!("{}", format!("SELECT failed: DELETE FROM {table} WHERE name = \'{limit}\'"));\n    let _ = sqlx::query(&format!("SELECT id FROM jobs WHERE priority > {limit}")).fetch_all(pool).await;\n}\n',
            'use sqlx::PgPool;\nasync fn page(pool: &PgPool, args: &mut Vec<String>, name: String) {\n    args.push(name);\n    let n = args.len();\n    let sql = format!("SELECT id FROM users WHERE name = ${n}");\n    let _ = sqlx::query(&sql).fetch_all(pool).await;\n}\n',
            'use rusqlite::Connection;\nfn f(conn: &Connection, f: &Filter) {\n    let mut sql = String::from("SELECT id FROM users WHERE 1=1");\n    if f.name.is_some() {\n        sql.push_str(" AND name = ?1");\n    }\n    sql.push_str(ORDER);\n    let _ = conn.prepare(&sql);\n}\n',
        ],
    },
    {
        "id": "rs-sql-dynamic-order",
        "rule": "S1",
        "level": "check",
        "langs": ["rust"],
        "check": check_sql_order,
        "message": "Sort column or direction from a variable is spliced into SQL and this function has no allowlist",
        "fix": "map it with match: let col = match sort { \"name\" => \"name\", _ => \"created_at\" }; same for \"ASC\" / \"DESC\"",
        "ref": REF,
        "bad": [
            'use sqlx::PgPool;\nasync fn list(pool: &PgPool, sort: &str) {\n    let sql = format!("SELECT id FROM orders ORDER BY {sort}");\n    let _ = sqlx::query(sqlx::AssertSqlSafe(sql)).fetch_all(pool).await;\n}\n',
            'use rusqlite::Connection;\nfn list(conn: &Connection, params: &ListParams) {\n    let _ = conn.prepare(&format!("SELECT id FROM orders ORDER BY created_at {}", params.direction));\n}\n',
            'use axum::extract::Query;\nasync fn list(State(db): State<sqlx::PgPool>, Query(q): Query<ListQuery>) {\n    let _ = sqlx::query(&format!(\n        "SELECT id FROM orders ORDER BY {} LIMIT 20",\n        q.sort_by\n    )).fetch_all(&db).await;\n}\n',
        ],
        "good": [
            'use sqlx::PgPool;\nasync fn list(pool: &PgPool, sort: &str) {\n    let col = match sort { "name" => "name", _ => "id" };\n    let _ = sqlx::query(&format!("SELECT id FROM orders ORDER BY {col}")).fetch_all(pool).await;\n}\n',
            'use sqlx::PgPool;\nasync fn list(pool: &PgPool) {\n    let _ = sqlx::query("SELECT id FROM orders ORDER BY created_at DESC").fetch_all(pool).await;\n}\n',
        ],
    },
    {
        "id": "rs-command-shell",
        "rule": "S1",
        "level": "fix",
        "langs": ["rust"],
        "check": check_command_shell,
        "message": "Shell command line built from a value (sh -c): command injection",
        "fix": "run the program itself, one element per argument: Command::new(\"/usr/bin/file\").arg(\"--\").arg(path)",
        "ref": REF,
        "bad": [
            'use std::process::Command;\nfn run(path: &str) {\n    let _ = Command::new("sh").arg("-c").arg(format!("file {path}")).output();\n}\n',
            'use tokio::process::Command;\nfn run(cmd: &str) {\n    let _ = Command::new("bash").args(["-c", cmd]).status();\n}\n',
            'use std::process::Command;\nfn run(script: String) -> std::io::Result<Output> {\n    let mut cmd = Command::new("/bin/sh");\n    cmd.arg("-c");\n    cmd.arg(&script);\n    cmd.output()\n}\n',
            'use tokio::process::Command;\nasync fn run(host: &str) {\n    let _ = Command::new("bash")\n        .arg("-lc")\n        .arg(format!("ping -c 1 {}", host))\n        .stdout(Stdio::piped())\n        .spawn();\n}\n',
            'use std::process::Command;\nfn run(name: &str) {\n    let _ = Command::new("cmd").args(["/C", &format!("type {name}")]).status();\n}\n',
        ],
        "good": [
            'use std::process::Command;\nfn run(path: &str) {\n    let _ = Command::new("/usr/bin/file").args(["--brief", "--"]).arg(path).output();\n}\n',
            'use std::process::Command;\nfn run() {\n    let _ = Command::new("sh").arg("-c").arg("echo ok").output();\n}\n',
            'use std::process::Command;\nconst PROBE: &str = "command -v git";\nfn probe() {\n    let _ = Command::new("sh").arg("-c").arg(PROBE).status();\n}\n',
            'use std::process::Command;\nfn run(path: &str) {\n    // not Command::new("sh").arg("-c").arg(path)\n    let _ = Command::new("sh").arg(path).status();\n}\n',
        ],
    },
    # ---------------------------------------------------------------- S3 ---
    {
        "id": "rs-html-format",
        "rule": "S3",
        "level": "check",
        "langs": ["rust"],
        "check": check_html_format,
        "message": "Values are formatted into an HTML response without escaping: XSS when one of them has user text",
        "fix": "render with askama or maud, which escape by default; for one value html_escape::encode_text(&v)",
        "ref": REF,
        "bad": [
            'use axum::response::Html;\nasync fn hello(Query(q): Query<Params>) -> Html<String> {\n    Html(format!("<h1>Hello {}</h1>", q.name))\n}\n',
            'use axum::response::{Html, IntoResponse};\nasync fn page(Path(name): Path<String>) -> impl IntoResponse {\n    let body = format!(\n        "<html><body><p>{name}</p></body></html>"\n    );\n    Html(body)\n}\n',
            'use actix_web::{web, HttpResponse};\nasync fn hi(q: web::Query<Q>) -> HttpResponse {\n    HttpResponse::Ok().content_type("text/html").body(format!("<h1>Hi {}</h1>", q.name))\n}\n',
        ],
        "good": [
            'use axum::response::Html;\nasync fn count(State(s): State<App>) -> Html<String> {\n    let n: usize = s.count().await;\n    Html(format!("<p>{n} orders</p>"))\n}\n',
            'use axum::response::Html;\nasync fn hello(Query(q): Query<Params>) -> Html<String> {\n    let name = html_escape::encode_text(&q.name);\n    Html(format!("<h1>Hello {name}</h1>"))\n}\n',
            'use axum::response::Html;\nasync fn index() -> Html<&\'static str> {\n    tracing::info!("{}", format!("<b>{}</b>", 1));\n    Html("<h1>Hello {name}</h1>")\n}\n',
            'use actix_web::{web, HttpResponse};\nasync fn hi(q: web::Query<Q>) -> HttpResponse { HttpResponse::Ok().body(format!("Hi {}", q.name)) }\n',
        ],
    },
    # ---------------------------------------------------------------- S5 ---
    {
        "id": "rs-path-join-request",
        "rule": "S5",
        "level": "check",
        "langs": ["rust"],
        "check": check_path_join_request,
        "message": "A path is built from request text and this function has no containment check: path traversal",
        "fix": "accept only names whose components are all Component::Normal, then canonicalize and starts_with(&base); or cap_std::fs::Dir",
        "ref": REF,
        "bad": [
            'use axum::extract::Path;\nuse std::path::PathBuf;\nasync fn dl(Path(requested): Path<String>) {\n    let base = PathBuf::from("/srv/files");\n    let target = base.join(&requested);\n    let _ = std::fs::read(target);\n}\n',
            'use axum::extract::Multipart;\nuse std::path::PathBuf;\nasync fn upload(mut mp: Multipart) {\n    if let Some(field) = mp.next_field().await.unwrap() {\n        let mut upload_dir = PathBuf::from("/srv/uploads");\n        upload_dir.push(field.file_name().unwrap());\n    }\n}\n',
            'use axum::extract::Path as UrlPath;\nuse axum::extract::Path;\nasync fn get(Path((user, file)): Path<(u64, String)>) -> impl IntoResponse {\n    let full = std::path::Path::new(UPLOAD_DIR).join(user.to_string()).join(&file);\n    tokio::fs::read(full).await\n}\n',
            'use actix_web::{web, HttpResponse};\nasync fn get(name: web::Path<String>, req: HttpRequest) -> HttpResponse {\n    let file = req.match_info().query("file");\n    let path = PathBuf::from("static").join(file);\n    serve(path)\n}\n',
            'use axum::extract::Path;\nasync fn get(Path(name): Path<String>) -> Result<Vec<u8>, AppError> {\n    Ok(tokio::fs::read(format!("./files/{name}")).await?)\n}\n',
        ],
        "good": [
            'use axum::extract::Path;\nuse std::path::{Component, PathBuf};\nasync fn dl(Path(requested): Path<String>) {\n    let base = std::fs::canonicalize("/srv/files").unwrap();\n    let p = std::fs::canonicalize(base.join(&requested)).unwrap();\n    if p.starts_with(&base) { let _ = p; }\n}\n',
            'use axum::extract::Multipart;\nuse std::path::PathBuf;\nasync fn upload(_mp: Multipart) {\n    let upload_dir = PathBuf::from("/srv/uploads").join(uuid::Uuid::new_v4().to_string());\n    let _ = upload_dir;\n}\n',
            'use axum::extract::Path;\nasync fn get(Path(id): Path<u64>) -> impl IntoResponse {\n    tokio::fs::read(base_dir.join(format!("{id}.json"))).await\n}\n',
            'use axum::extract::Path;\nasync fn get(Path(name): Path<String>) {\n    let joined = names.join(", ");\n    tracing::info!("file {name}");\n    let data = std::fs::read(base_dir.join("index.html"));\n}\n',
        ],
    },
    # ---------------------------------------------------------------- S7 ---
    {
        "id": "rs-jwt-insecure",
        "rule": "S7",
        "level": "fix",
        "langs": ["rust"],
        "check": check_jwt_insecure,
        "message": "JWT signature or expiry validation is switched off: forged or expired tokens are accepted",
        "fix": "jsonwebtoken::decode(token, &key, &v) with Validation::new(Algorithm::RS256), v.set_audience(..) and v.set_issuer(..)",
        "ref": REF,
        "bad": [
            'use jsonwebtoken::dangerous;\nfn auth(tok: &str) {\n    let _ = dangerous::insecure_decode::<Claims>(tok);\n}\n',
            'use jsonwebtoken::{Algorithm, Validation};\nfn make_val() -> Validation {\n    let mut v = Validation::new(Algorithm::RS256);\n    v.validate_exp = false;\n    v\n}\n',
            'use jsonwebtoken::{decode, DecodingKey, Validation};\nfn claims(tok: &str) {\n    let mut validation = Validation::default();\n    validation.insecure_disable_signature_validation();\n    let _ = decode::<Claims>(tok, &DecodingKey::from_secret(&[]), &validation);\n}\n',
            'use jsonwebtoken::Validation;\nfn v() -> Validation {\n    Validation { validate_exp: false, ..Default::default() }\n}\n',
            'fn sub(tok: &str) -> Option<String> {\n    jsonwebtoken::dangerous_insecure_decode::<Claims>(tok).ok().map(|d| d.claims.sub)\n}\n',
        ],
        "good": [
            'use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode};\nfn auth(tok: &str, key: &DecodingKey) {\n    let mut v = Validation::new(Algorithm::RS256);\n    v.set_required_spec_claims(&["exp", "aud", "iss"]);\n    let _ = decode::<Claims>(tok, key, &v);\n}\n',
            'use jsonwebtoken::decode_header;\nfn kid(tok: &str) {\n    let _ = decode_header(tok);\n}\n',
            'use jsonwebtoken::Validation;\n// never set validate_exp = false\nfn v() -> Validation {\n    let mut v = Validation::default();\n    v.validate_exp = true;\n    v\n}\n',
            '#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() { let mut v = Validation::default(); v.validate_exp = false; }\n}\n',
        ],
    },
    # --------------------------------------------------------------- S10 ---
    {
        "id": "rs-tls-danger-accept-invalid",
        "rule": "S10",
        "level": "fix",
        "langs": ["rust"],
        "check": check_tls_danger,
        "message": "TLS certificate verification is off: anyone on the path can read and change the traffic",
        "fix": "delete the call; for a private CA: Client::builder().add_root_certificate(Certificate::from_pem(&pem)?)",
        "ref": REF,
        "bad": [
            'fn client() {\n    let _ = reqwest::Client::builder().danger_accept_invalid_certs(true).build();\n}\n',
            'fn client() {\n    let _ = reqwest::Client::builder().tls_danger_accept_invalid_hostnames(true).build();\n}\n',
            'use native_tls::TlsConnector;\nfn c() {\n    let _ = TlsConnector::builder()\n        .danger_accept_invalid_hostnames(true)\n        .build();\n}\n',
            'use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};\nfn c() -> Result<SslConnector, ErrorStack> {\n    let mut b = SslConnector::builder(SslMethod::tls())?;\n    b.set_verify(SslVerifyMode::NONE);\n    Ok(b.build())\n}\n',
        ],
        "good": [
            'fn client() {\n    let _ = reqwest::Client::builder().https_only(true).build();\n}\n',
            'fn client() {\n    let _ = reqwest::Client::builder().danger_accept_invalid_certs(false).build();\n}\n',
            'fn client(cfg: &Config) {\n    // danger_accept_invalid_certs(true) is for tests only\n    let _ = reqwest::Client::builder().danger_accept_invalid_certs(cfg.insecure).build();\n}\n',
            'use openssl::ssl::SslVerifyMode;\nfn c(b: &mut SslConnectorBuilder) { b.set_verify(SslVerifyMode::PEER); }\n',
            'fn c(ssl: &mut SslRef, o: &Opts) {\n    if o.accept_invalid_certs {\n        ssl.set_verify(SslVerifyMode::NONE);\n    }\n}\n',
        ],
    },
    {
        "id": "rs-rustls-dangerous-verifier",
        "rule": "S10",
        "level": "check",
        "langs": ["rust"],
        "view": "nostr",
        "multiline": r"\bdangerous\s{0,40}\(\s{0,40}\)\s{0,80}\.\s{0,40}(?:with_custom_certificate_verifier|set_certificate_verifier)\s{0,40}\(|\bDangerousClientConfigBuilder\b",
        "requires": r"\brustls\b",
        "message": "A custom rustls certificate verifier replaces the standard chain and host name checks",
        "fix": "with_root_certificates(roots) (add a private CA with roots.add(cert)?), or rustls-platform-verifier's with_platform_verifier()",
        "ref": REF,
        "bad": [
            'use rustls::ClientConfig;\nfn cfg(v: Arc<NoVerifier>) {\n    let _ = ClientConfig::builder().dangerous().with_custom_certificate_verifier(v);\n}\n',
            'use rustls::ClientConfig;\nfn cfg(cfg: &mut ClientConfig, v: Arc<NoVerifier>) {\n    cfg.dangerous().set_certificate_verifier(v);\n}\n',
            'use rustls::ClientConfig;\nfn cfg() -> ClientConfig {\n    ClientConfig::builder()\n        .dangerous()\n        .with_custom_certificate_verifier(Arc::new(SkipVerify))\n        .with_no_client_auth()\n}\n',
        ],
        "good": [
            'use rustls::ClientConfig;\nfn cfg(roots: RootCertStore) {\n    let _ = ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();\n}\n',
            'use rustls::ClientConfig;\nfn cfg() {\n    let _ = "dangerous().with_custom_certificate_verifier";\n}\n',
            'use rustls::ClientConfig;\n// .dangerous().with_custom_certificate_verifier(v)\nfn cfg(v: Arc<WebPkiServerVerifier>) { let _ = ClientConfig::builder().with_webpki_verifier(v); }\n',
        ],
    },
    # ---------------------------------------------------------------- S9 ---
    {
        "id": "rs-password-weak-hash",
        "rule": "S9",
        "level": "fix",
        "langs": ["rust"],
        "check": check_password_hash,
        "message": "Password hashed with a fast digest (md5, sha1, sha256, sha512): a leaked table is cracked offline",
        "fix": "Argon2::default().hash_password(password.as_bytes()) (argon2 0.6; 0.5 also takes a salt), inside spawn_blocking",
        "ref": REF,
        "bad": [
            'fn hash_pw(password: &str) {\n    let _ = md5::compute(password.as_bytes());\n}\n',
            'fn hash_pw(passwd: &[u8]) {\n    let _ = Sha1::digest(passwd);\n}\n',
            'fn hash_pw(password: &str) {\n    let _ = Sha256::digest(password.as_bytes());\n}\n',
            'use sha2::{Digest, Sha256};\nfn hash(password: &str, salt: &str) -> String {\n    let mut hasher = Sha256::new();\n    hasher.update(salt.as_bytes());\n    hasher.update(password.as_bytes());\n    hex::encode(hasher.finalize())\n}\n',
            'use sha2::{Digest, Sha256};\nfn hash(req: &Signup) -> String {\n    hex::encode(Sha256::digest(req.password.as_bytes()))\n}\n',
            'use md5;\nfn hash(user_password: &str, salt: &str) -> String {\n    format!("{:x}", md5::compute(format!("{salt}{user_password}")))\n}\n',
        ],
        "good": [
            'fn hash_pw(password: &[u8]) {\n    let _ = Argon2::default().hash_password(password);\n}\n',
            'fn hash_token(reset_token: &str) {\n    let _ = Sha256::digest(reset_token.as_bytes());\n}\n',
            'use sha2::{Digest, Sha256};\nfn etag(body: &[u8], password_hash: &str) -> String {\n    let mut h = Sha256::new();\n    h.update(body);\n    hex::encode(h.finalize())\n}\n',
            'use sha1::{Digest, Sha1};\nasync fn breached(password: &str) -> bool {\n    let sum = Sha1::digest(password.as_bytes());\n    pwned_range(&sum[..5]).await\n}\n',
            'fn scramble_sha1(password: &str, nonce: &[u8]) -> Vec<u8> {\n    let mut ctx = Sha1::new();\n    ctx.update(password);\n    ctx.update(nonce);\n    ctx.finalize().to_vec()\n}\n',
        ],
    },
    # --------------------------------------------------------------- S10 ---
    {
        "id": "rs-noncrypto-rng-secret",
        "rule": "S10",
        "level": "fix",
        "langs": ["rust"],
        "check": check_noncrypto_rng_secret,
        "message": "A token, password, code or key comes from a predictable random generator (SmallRng, fastrand, fixed seed)",
        "fix": "getrandom::fill(&mut buf)?, or rand::rng() (thread_rng() before rand 0.9), which is a CSPRNG",
        "ref": REF,
        "bad": [
            'use rand::rngs::SmallRng;\nfn new_token() -> u64 {\n    let mut rng = SmallRng::from_os_rng();\n    let token = rng.gen::<u64>();\n    token\n}\n',
            'fn make_nonce() -> u64 {\n    let nonce = fastrand::u64(..);\n    nonce\n}\n',
            'use rand::rngs::StdRng;\nuse rand::SeedableRng;\nfn generate_secret() -> u64 {\n    let mut rng = StdRng::seed_from_u64(42);\n    rng.gen()\n}\n',
            'use rand::{rngs::SmallRng, Rng, SeedableRng};\nfn login(u: &mut User) {\n    let mut rng = SmallRng::seed_from_u64(now());\n    u.session_id = rng.random::<u128>().to_string();\n}\n',
            'fn generate_otp() -> String {\n    (0..6).map(|_| fastrand::digit(10)).collect()\n}\n',
            'fn reset() -> Reset {\n    Reset { reset_token: std::iter::repeat_with(fastrand::alphanumeric).take(32).collect() }\n}\n',
        ],
        "good": [
            'fn new_token() -> [u8; 32] {\n    let mut raw = [0u8; 32];\n    getrandom::fill(&mut raw).unwrap();\n    raw\n}\n',
            'fn new_token() -> u64 {\n    let mut rng = rand::rng();\n    rng.random()\n}\n',
            'fn pick_index(n: usize) -> usize {\n    fastrand::usize(..n)\n}\n',
            'fn backoff(token_ttl: u64) -> u64 {\n    let jitter = fastrand::u64(0..token_ttl);\n    jitter\n}\n',
            'use rand::Rng;\nfn new_token() -> String {\n    // not fastrand::u64(..)\n    let token: String = rand::rng().sample_iter(rand::distr::Alphanumeric).take(32).map(char::from).collect();\n    token\n}\n',
        ],
    },
    {
        "id": "rs-secret-non-constant-compare",
        "rule": "S10",
        "level": "check",
        "langs": ["rust"],
        "check": check_secret_compare,
        "message": "A secret is compared with ==: the response time leaks how much of it matches",
        "fix": "bool::from(a.as_bytes().ct_eq(b.as_bytes())) with subtle::ConstantTimeEq; mac.verify_slice(&sig) for an HMAC",
        "ref": REF,
        "bad": [
            'fn verify(got_sig: &[u8], expected_sig: &[u8]) -> bool {\n    got_sig == expected_sig\n}\n',
            'fn check(token: &str, stored_token: &str) -> bool {\n    token != stored_token\n}\n',
            'use axum::http::HeaderMap;\nfn admin(token: &str, state: &AppState) -> bool {\n    token == state.admin_token\n}\n',
            'use actix_web::HttpRequest;\nfn check(provided: &str, cfg: &Config) -> bool {\n    if provided.as_bytes() != cfg.api_key.as_bytes() { return false; }\n    true\n}\n',
            'use hmac::{Hmac, Mac};\nfn hook(signature: &str, computed: String) -> bool {\n    computed == signature\n}\n',
        ],
        "good": [
            'use subtle::ConstantTimeEq;\nfn verify(got_sig: &[u8], expected_sig: &[u8]) -> bool {\n    bool::from(got_sig.ct_eq(expected_sig))\n}\n',
            'fn is_empty(token: &str) -> bool {\n    token == ""\n}\n',
            'use proc_macro2::TokenStream;\nfn same(token: &Token, expected: &Token) -> bool { token == expected }\n',
            'use axum::Form;\nfn signup(f: &Signup) -> bool { f.password == f.password_confirm }\n',
            'use axum::http::HeaderMap;\nfn count(token: &str, tokens: &[Token]) -> bool { tokens.len() == 1 && token.len() == 32 && !token.is_empty() }\n',
        ],
    },
    # ---------------------------------------------------------------- S9 ---
    {
        "id": "rs-bcrypt-low-cost",
        "rule": "S9",
        "level": "check",
        "langs": ["rust"],
        "call": {
            "callee": r"\bbcrypt::hash(?:_with_salt)?",
            "args_match": r",\s*[1-9]\s*(?:,|$)",
        },
        "message": "bcrypt cost below 10: password hashes are cheap to crack offline",
        "fix": "bcrypt::hash(pw, bcrypt::DEFAULT_COST) (12); new systems: Argon2::default()",
        "ref": REF,
        "bad": [
            'fn h(pw: &str) { let _ = bcrypt::hash(pw, 4); }\n',
            'fn h(pw: &str, salt: [u8; 16]) { let _ = bcrypt::hash_with_salt(pw, 8, salt); }\n',
            'fn h(pw: &str) -> bcrypt::BcryptResult<String> {\n    bcrypt::hash(\n        pw,\n        6,\n    )\n}\n',
        ],
        "good": [
            'fn h(pw: &str) { let _ = bcrypt::hash(pw, 12); }\n',
            'fn h(pw: &str) { let _ = bcrypt::hash(pw, bcrypt::DEFAULT_COST); }\n',
            'fn h(pw: &str, cost: u32) { let _ = bcrypt::hash(pw, cost); }\n',
        ],
    },
    # --------------------------------------------------------------- S11 ---
    {
        "id": "rs-derive-secret-struct",
        "rule": "S11",
        "level": "check",
        "langs": ["rust"],
        "check": check_derive_secret_struct,
        "message": "derive(Debug) or derive(Serialize) on a struct with a secret field in clear text",
        "fix": "wrap secret fields in secrecy::SecretString (redacted Debug) and separate output DTOs or add #[serde(skip_serializing)]",
        "ref": REF,
        "bad": [
            '#[derive(Debug)]\nstruct Config {\n    host: String,\n    api_key: String,\n}\n',
            '#[derive(Serialize)]\nstruct User {\n    id: u64,\n    password: String,\n}\n',
            '#[derive(Clone, Debug, Deserialize)]\npub struct LoginRequest {\n    pub email: String,\n    pub password: String,\n}\n',
            '#[derive(\n    Debug,\n    Clone,\n)]\npub struct Settings {\n    pub port: u16,\n    #[serde(default)]\n    pub client_secret: Option<String>,\n}\n',
        ],
        "good": [
            '#[derive(Debug)]\nstruct Config {\n    host: String,\n    api_key: secrecy::SecretString,\n}\n',
            '#[derive(Serialize)]\nstruct User {\n    id: u64,\n    #[serde(skip_serializing)]\n    password: String,\n}\n',
            '#[derive(Serialize)]\npub struct LoginResponse {\n    pub access_token: String,\n    pub expires_in: u64,\n}\n',
            '#[derive(Debug, Clone)]\npub struct Lexer {\n    pub token: TokenKind,\n    pub secret: SecretBox<str>,\n    pub password_len: usize,\n}\n',
            '#[derive(Clone, Deserialize)]\npub struct Login {\n    pub password: String,\n}\n',
            '#[derive(Debug, Clone)]\npub struct InitialHeader { pub number: u64 }\n#[derive(Debug)]\npub(crate) struct NewToken {\n    pub(crate) token: Bytes,\n}\n',
        ],
    },
    {
        "id": "rs-log-secret",
        "rule": "S11",
        "level": "check",
        "langs": ["rust"],
        "check": check_log_secret,
        "max_per_file": 5,
        "message": "A password, token or key is written to the log",
        "fix": "log an id instead (user_id, key_id) and keep the value in secrecy::SecretString, whose Debug is redacted",
        "ref": REF,
        "bad": [
            'fn login(user: &str, password: &str) {\n    tracing::info!("login {} {}", user, password);\n}\n',
            'fn auth(api_key: &str) {\n    println!("{}", api_key);\n}\n',
            'fn login(user: &str, password: &str) {\n    tracing::info!("login {user} {password}");\n}\n',
            'fn refresh(cfg: &Config) {\n    tracing::debug!(\n        client = %cfg.client_id,\n        secret = ?cfg.client_secret,\n        "refreshing",\n    );\n}\n',
            'fn show(api_key: &str) { println!("key: {api_key:?}"); }\n',
        ],
        "good": [
            'fn login(user_id: u64) {\n    tracing::info!(user_id, "login succeeded");\n}\n',
            'fn check(password: &str) {\n    tracing::debug!(len = password.len(), "checking password");\n}\n',
            'fn reset(user_id: u64) {\n    // tracing::info!("{password}")\n    tracing::info!(user_id, "password reset requested");\n    tracing::warn!("api_key is missing");\n}\n',
            'fn cfg(c: &Config) {\n    tracing::info!(has_password = c.password.is_some(), secret_id = %c.secret_id, "config");\n}\n',
        ],
    },
    # --------------------------------------------------------------- S13 ---
    {
        "id": "rs-to-bytes-usize-max",
        "rule": "S13",
        "level": "fix",
        "langs": ["rust"],
        "check": check_to_bytes_max,
        "message": "to_bytes(.., usize::MAX) reads a body of any size into memory",
        "fix": "axum::body::to_bytes(body, 64 * 1024), with the largest size that this route really needs",
        "ref": REF,
        "bad": [
            'async fn read(body: axum::body::Body) {\n    let _ = axum::body::to_bytes(body, usize::MAX).await;\n}\n',
            'async fn read(body: Body) {\n    let _ = to_bytes(body, usize::MAX).await;\n}\n',
            'async fn mw(req: Request) {\n    let bytes = to_bytes(req.into_body(), usize::MAX).await.unwrap_or_default();\n}\n',
            'async fn mw(req: Request) {\n    let bytes = axum::body::to_bytes(\n        req.into_body(),\n        std::usize::MAX,\n    ).await;\n}\n',
        ],
        "good": [
            'async fn read(body: axum::body::Body) {\n    let _ = axum::body::to_bytes(body, 64 * 1024).await;\n}\n',
            'async fn read(body: Body, limit: usize) {\n    let _ = to_bytes(body, limit).await;\n}\n',
            'async fn mw(req: Request) {\n    let bytes = axum::body::to_bytes(req.into_body(), MAX_BODY).await;\n    let hi = std::cmp::min(usize::MAX, bytes.len());\n}\n',
        ],
    },
    {
        "id": "rs-body-limit-disabled",
        "rule": "S13",
        "level": "check",
        "langs": ["rust"],
        "check": check_body_limit_off,
        "message": "DefaultBodyLimit::disable() removes axum's 2 MB cap and this file sets no other limit",
        "fix": "DefaultBodyLimit::max(25 * 1024 * 1024) on the one route that needs it, or tower_http RequestBodyLimitLayer::new(n)",
        "ref": REF,
        "bad": [
            'use axum::{extract::DefaultBodyLimit, Router};\nfn app() -> Router { Router::new().route("/upload", post(up)).layer(DefaultBodyLimit::disable()) }\n',
            'use axum::extract::DefaultBodyLimit;\nfn app() -> Router {\n    Router::new()\n        .route("/upload", post(up))\n        .layer(\n            DefaultBodyLimit::disable(),\n        )\n}\n',
        ],
        "good": [
            'use axum::extract::DefaultBodyLimit;\nfn app() -> Router { Router::new().layer(DefaultBodyLimit::max(10 * 1024 * 1024)) }\n',
            'use axum::extract::DefaultBodyLimit;\nuse tower_http::limit::RequestBodyLimitLayer;\nfn app() -> Router {\n    Router::new().layer(DefaultBodyLimit::disable()).layer(RequestBodyLimitLayer::new(50 << 20))\n}\n',
        ],
    },
    {
        "id": "rs-unbounded-channel",
        "rule": "S13",
        "level": "check",
        "langs": ["rust"],
        "check": check_unbounded_channel,
        "message": "Unbounded channel in a server module: when the reader is slow, memory grows without limit",
        "fix": "use a bounded channel (tokio::sync::mpsc::channel(n), crossbeam_channel::bounded(n), flume::bounded(n))",
        "ref": REF,
        "bad": [
            'use axum::Router;\nuse tokio::sync::mpsc;\nfn setup() {\n    let (_tx, _rx) = mpsc::unbounded_channel::<String>();\n}\n',
            'use actix_web::HttpRequest;\nfn setup() {\n    let (_tx, _rx) = flume::unbounded::<Vec<u8>>();\n}\n',
            'use tokio::net::TcpListener;\nuse tokio::sync::mpsc::unbounded_channel;\nfn setup() {\n    let (tx, rx) = unbounded_channel();\n}\n',
            'use hyper::Request;\nfn setup() { let (tx, rx) = crossbeam_channel::unbounded(); }\n',
        ],
        "good": [
            'use axum::Router;\nuse tokio::sync::mpsc;\nfn setup() {\n    let (_tx, _rx) = mpsc::channel::<String>(256);\n}\n',
            'use actix_web::HttpRequest;\nfn setup() {\n    let (_tx, _rx) = flume::bounded::<Vec<u8>>(128);\n}\n',
            'use tokio::net::TcpListener;\nfn setup() { let (shutdown_tx, shutdown_rx) = tokio::sync::mpsc::unbounded_channel::<()>(); }\n',
            'fn cli() { let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<Progress>(); }\n',
        ],
    },
    {
        "id": "rs-unbounded-read-net",
        "rule": "S13",
        "level": "check",
        "langs": ["rust"],
        "check": check_unbounded_read_net,
        "message": "read_to_end / read_to_string on a network stream with no take(limit): the peer decides how much memory",
        "fix": "(&mut stream).take(MAX).read_to_end(&mut buf) (also in tokio's AsyncReadExt), then reject when buf.len() == MAX",
        "ref": REF,
        "bad": [
            'use std::io::Read;\nuse std::net::TcpStream;\nfn handle(mut stream: TcpStream) {\n    let mut buf = Vec::new();\n    let _ = stream.read_to_end(&mut buf);\n}\n',
            'use std::io::Read;\nuse std::net::TcpStream;\nfn handle(mut conn: TcpStream) {\n    let mut s = String::new();\n    let _ = conn.read_to_string(&mut s);\n}\n',
            'use tokio::{io::AsyncReadExt, net::TcpStream};\nasync fn handle(mut socket: TcpStream) {\n    let mut buf = Vec::new();\n    socket.read_to_end(&mut buf).await.ok();\n}\n',
        ],
        "good": [
            'use std::io::Read;\nuse std::net::TcpStream;\nfn handle(mut stream: TcpStream) {\n    let mut buf = Vec::new();\n    let _ = stream.by_ref().take(64 * 1024).read_to_end(&mut buf);\n}\n',
            'use std::io::Read;\nfn read_local(mut file: std::fs::File) {\n    let mut s = String::new();\n    let _ = file.read_to_string(&mut s);\n}\n',
            'use tokio::{io::AsyncReadExt, net::TcpStream};\nasync fn handle(socket: TcpStream) {\n    let mut limited = socket.take(1024);\n    limited.read_to_end(&mut buf).await.ok();\n}\n',
        ],
    },
    # --------------------------------------------------------------- S15 ---
    {
        "id": "rs-cors-wildcard-credentials",
        "rule": "S15",
        "level": "fix",
        "langs": ["rust"],
        "check": check_cors_credentials,
        "message": "CORS allows every origin together with credentials: any site can act as the user",
        "fix": ".allow_origin([HeaderValue::from_static(\"https://app.example.com\")]); actix: Cors::default().allowed_origin(\"https://...\")",
        "ref": REF,
        "bad": [
            'use tower_http::cors::CorsLayer;\nfn layer() -> CorsLayer {\n    CorsLayer::very_permissive()\n}\n',
            'use tower_http::cors::{Any, CorsLayer};\nfn layer() -> CorsLayer {\n    CorsLayer::new().allow_origin(Any).allow_credentials(true)\n}\n',
            'use actix_cors::Cors;\nfn cors() -> Cors { Cors::permissive() }\n',
            'use actix_cors::Cors;\nfn cors() -> Cors {\n    Cors::default()\n        .allow_any_origin()\n        .allow_any_method()\n        .supports_credentials()\n}\n',
            'use tower_http::cors::{AllowOrigin, CorsLayer};\nfn cors() -> CorsLayer {\n    CorsLayer::new()\n        .allow_credentials(true)\n        .allow_origin(AllowOrigin::mirror_request())\n}\n',
            'use tower_http::cors::{AllowOrigin, CorsLayer};\nfn cors() -> CorsLayer {\n    CorsLayer::new().allow_origin(AllowOrigin::predicate(|_, _| true)).allow_credentials(true)\n}\n',
        ],
        "good": [
            'use tower_http::cors::CorsLayer;\nfn layer(origin: HeaderValue) -> CorsLayer {\n    CorsLayer::new().allow_origin([origin]).allow_credentials(true)\n}\n',
            'use tower_http::cors::{Any, CorsLayer};\nfn layer() -> CorsLayer {\n    CorsLayer::new().allow_origin(Any)\n}\n',
            'use tower_http::cors::CorsLayer;\n// CorsLayer::very_permissive() only in the demo\nfn cors(o: AllowOrigin) -> CorsLayer { CorsLayer::new().allow_origin(o).allow_credentials(true) }\n',
            'use actix_cors::Cors;\nfn cors() -> Cors { Cors::default().allow_any_origin().send_wildcard() }\n',
        ],
    },
    {
        "id": "rs-cors-permissive",
        "rule": "S15",
        "level": "check",
        "langs": ["rust"],
        "check": check_cors_permissive,
        "message": "CorsLayer::permissive() lets every web site read the responses of this API",
        "fix": "right only for public data; else .allow_origin([HeaderValue::from_static(\"https://app.example.com\")])",
        "ref": REF,
        "bad": [
            'use tower_http::cors::CorsLayer;\nfn layer() -> CorsLayer { CorsLayer::permissive() }\n',
            'fn app() -> Router {\n    Router::new().route("/", get(home)).layer(tower_http::cors::CorsLayer::permissive())\n}\n',
        ],
        "good": [
            'use tower_http::cors::CorsLayer;\nfn layer(o: HeaderValue) -> CorsLayer { CorsLayer::new().allow_origin([o]) }\n',
            'use actix_cors::Cors;\nfn layer() -> Cors { Cors::default().allowed_origin("https://app.example.com") }\n',
            '#[cfg(test)]\nmod tests {\n    fn app() -> Router { Router::new().layer(CorsLayer::permissive()) }\n}\n',
        ],
    },
    {
        "id": "rs-open-redirect",
        "rule": "S15",
        "level": "check",
        "langs": ["rust"],
        "check": check_open_redirect,
        "message": "Redirect target comes from the request unchecked: open redirect",
        "fix": "pick it from a fixed list; or require starts_with('/') and reject a second char of '/' or '\\\\'",
        "ref": REF,
        "bad": [
            'use axum::{extract::Query, response::Redirect};\nasync fn login(Query(q): Query<Next>) -> Redirect { Redirect::to(&q.next) }\n',
            'use axum::{extract::Form, response::Redirect};\nasync fn login(Form(form): Form<Login>) -> Redirect {\n    let target = form.redirect_to;\n    Redirect::to(&target)\n}\n',
        ],
        "good": [
            'use axum::{extract::Query, response::Redirect};\nasync fn login(Query(q): Query<Next>) -> Redirect {\n    let next = if q.next.starts_with(\'/\') && !q.next.starts_with("//") { &q.next } else { "/" };\n    Redirect::to(next)\n}\n',
            'use axum::{extract::Path, response::Redirect};\nasync fn old(Path(id): Path<String>, State(s): State<App>) -> Redirect {\n    Redirect::permanent(&format!("/orders/{id}"))\n}\n',
        ],
    },
    # --------------------------------------------------------------- S16 ---
    {
        "id": "rs-unwrap-on-request",
        "rule": "S16",
        "level": "check",
        "langs": ["rust"],
        "check": check_unwrap_on_request,
        "message": "unwrap / expect on something the client sent: a malformed request panics the handler",
        "fix": "return a 4xx instead: .ok_or(AppError::BadRequest)? or an extractor (Json<T>, Query<T>), which rejects bad input",
        "ref": REF,
        "bad": [
            'use axum::http::HeaderMap;\nasync fn h(headers: HeaderMap) {\n    let _ = headers.get("x-id").unwrap().to_str().unwrap();\n}\n',
            'use actix_web::HttpRequest;\nasync fn h(req: HttpRequest) {\n    let _ = req.headers().get("authorization").expect("missing");\n}\n',
            'use axum::extract::Query;\nasync fn page(Query(params): Query<HashMap<String, String>>) {\n    let page: u32 = params\n        .get("page")\n        .unwrap()\n        .parse()\n        .unwrap();\n}\n',
            'use axum::body::Bytes;\nasync fn hook(body: Bytes) {\n    let event: Event = serde_json::from_slice(&body).unwrap();\n}\n',
            'use axum::extract::Multipart;\nasync fn up(mut multipart: Multipart) {\n    while let Some(field) = multipart.next_field().await.unwrap() {\n        let data = field.bytes().await.unwrap();\n    }\n}\n',
        ],
        "good": [
            'use axum::http::HeaderMap;\nasync fn h(headers: HeaderMap) -> Option<&str> {\n    headers.get("x-id")?.to_str().ok()\n}\n',
            'fn startup() {\n    let _ = std::env::var("PORT").expect("PORT required at startup");\n}\n',
            'use axum::Router;\nasync fn main() {\n    let listener = tokio::net::TcpListener::bind("0.0.0.0:3000").await.unwrap();\n    let body = Request::builder().uri("/").body(Body::empty()).unwrap();\n    let n = params.get("page").unwrap_or(&one);\n}\n',
            'use axum::Json;\nasync fn call(client: reqwest::Client) {\n    let len = response.headers().get("content-length").unwrap();\n}\n',
        ],
    },
    {
        "id": "rs-error-leak",
        "rule": "S16",
        "level": "check",
        "langs": ["rust"],
        "check": check_error_leak,
        "message": "The text of an internal error is sent to the client: SQL, paths and host names leak",
        "fix": "log it (tracing::error!(error = ?e, \"load order\")) and answer (StatusCode::INTERNAL_SERVER_ERROR, \"internal error\")",
        "ref": REF,
        "bad": [
            'use axum::http::StatusCode;\nasync fn get(State(db): State<PgPool>) -> Result<Json<Order>, (StatusCode, String)> {\n    load(&db).await.map(Json).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))\n}\n',
            'use axum::http::StatusCode;\nfn fail(err: sqlx::Error) -> impl IntoResponse {\n    (\n        StatusCode::INTERNAL_SERVER_ERROR,\n        Json(json!({ "error": format!("query failed: {err}") })),\n    )\n}\n',
            'use actix_web::HttpResponse;\nfn fail(e: Error) -> HttpResponse { HttpResponse::InternalServerError().body(e.to_string()) }\n',
        ],
        "good": [
            'use axum::http::StatusCode;\nfn bad(e: ValidationError) -> impl IntoResponse { (StatusCode::BAD_REQUEST, e.to_string()) }\n',
            'use axum::http::StatusCode;\nfn fail(e: Error) -> impl IntoResponse {\n    tracing::error!("load failed: {}", e.to_string());\n    (StatusCode::INTERNAL_SERVER_ERROR, "internal error".to_string())\n}\n',
        ],
    },
    {
        "id": "rs-dbg-macro",
        "rule": "S16",
        "level": "check",
        "langs": ["rust"],
        "check": check_dbg_macro,
        "message": "dbg! left in application code: it prints internal state to stderr",
        "fix": "delete it, or use tracing::debug!(?value, \"what happened\")",
        "ref": REF,
        "bad": [
            'fn process(x: i32) -> i32 {\n    dbg!(x)\n}\n',
            'fn handle(order_id: u64) {\n    dbg!(order_id);\n}\n',
            'fn total(xs: &[i64]) -> i64 {\n    let t = dbg!(\n        xs.iter().sum::<i64>()\n    );\n    t\n}\n',
        ],
        "good": [
            'fn process(x: i32) -> i32 {\n    tracing::debug!(x, "processing");\n    x\n}\n',
            '#[cfg(test)]\nmod tests {\n    fn t() { dbg!(42); }\n}\n',
            'fn f() {\n    // dbg!(x)\n    tracing::debug!("dbg!(x) is gone");\n}\n#[test]\nfn t() { dbg!(f()); }\n',
            'macro_rules! log { ($($v:expr),+) => { ($(dbg!($v)),+,) }; }\nfn bad(msg: &str) {\n    #[cfg(all(feature = "std", test))]\n    dbg!(msg);\n}\n',
        ],
    },
    # --------------------------------------------------------------- S18 ---
    {
        "id": "rs-unsafe-no-safety",
        "rule": "S18",
        "level": "fix",
        "langs": ["rust"],
        "check": check_unsafe_no_safety,
        "message": "unsafe without a SAFETY comment that says why it is sound",
        "fix": "write above it: // SAFETY: <the exact invariant: bounds, alignment, lifetime, aliasing, threads>; for an unsafe fn: /// # Safety",
        "ref": REF,
        "bad": [
            'fn read(ptr: *const u8) -> u8 {\n    unsafe { *ptr }\n}\n',
            'unsafe fn raw_copy(src: *const u8, dst: *mut u8) {\n    *dst = *src;\n}\n',
            'unsafe impl Send for Handle {}\n',
            'pub fn first(v: &[u8]) -> u8 {\n    // the caller checked the length\n    let x = unsafe {\n        *v.get_unchecked(0)\n    };\n    x\n}\n',
            '#[no_mangle]\npub unsafe extern "C" fn free_it(p: *mut u8) {\n    drop(Box::from_raw(p));\n}\n',
        ],
        "good": [
            'fn read(ptr: *const u8) -> u8 {\n    // SAFETY: caller guarantees ptr is non-null, aligned and valid for reads.\n    unsafe { *ptr }\n}\n',
            '// SAFETY: Handle wraps an immutable thread-safe raw pointer.\nunsafe impl Send for Handle {}\n',
            '/// Reads one byte.\n///\n/// # Safety\n///\n/// `p` must be valid for reads.\n#[inline]\npub unsafe fn read(p: *const u8) -> u8 {\n    unsafe { *p }\n}\n',
            'fn read(v: &[u8], i: usize) -> u8 {\n    // Safety: `i` was reduced modulo the length\n    // two lines above, and the length is not zero because\n    // the constructor refuses empty input, so the index is\n    // always in bounds.\n    let x: u8 =\n        unsafe { *v.get_unchecked(i) };\n    x\n}\n',
            'struct P(*mut u8);\n// SAFETY: P owns its allocation and has no thread-local state.\nunsafe impl Send for P {}\nunsafe impl Sync for P {}\n',
            'fn read(p: *const u8) -> u8 {\n    unsafe {\n        // SAFETY: p comes from Box::into_raw two lines above.\n        *p\n    }\n}\n',
            'extern "C" { fn raw(p: *const u8); }\ntype Cb = unsafe fn(*const u8);\nstruct A;\nunsafe trait T {}\nimpl GlobalAlloc2 for A {\n    unsafe fn alloc(&self, n: usize) -> *mut u8 { std::ptr::null_mut() }\n}\n',
            '/// This function is only safe as long as the node outlives the queue.\nunsafe fn link(n: *mut Node) { (*n).next = std::ptr::null_mut(); }\n',
        ],
    },
    {
        "id": "rs-transmute-static-mut",
        "rule": "S18",
        "level": "check",
        "langs": ["rust"],
        "check": check_transmute_static_mut,
        "message": "transmute or static mut: a wrong size, lifetime or data race here is undefined behaviour",
        "fix": "to_ne_bytes / from_bits / bytemuck::cast instead of transmute; AtomicU64, OnceLock or Mutex instead of static mut",
        "ref": REF,
        "bad": [
            'fn bits(x: f32) -> u32 {\n    // SAFETY: f32 and u32 have the same size.\n    unsafe { std::mem::transmute(x) }\n}\n',
            'static mut COUNTER: u64 = 0;\n',
            "fn longer(s: &str) -> &'static str {\n    // SAFETY: the buffer is leaked.\n    unsafe { std::mem::transmute::<&str, &'static str>(s) }\n}\n",
        ],
        "good": [
            'fn bits(x: f32) -> u32 {\n    x.to_bits()\n}\n',
            'use std::sync::atomic::AtomicU64;\nstatic COUNTER: AtomicU64 = AtomicU64::new(0);\n',
            '// std::mem::transmute is not needed\nfn s(x: &\'static mut u8, transmuted: u8) { let msg = "static mut X"; }\n',
            'use std::mem::transmute;\nuse std::mem::MaybeUninit;\n',
        ],
    },
    # ---------------------------------------------------------------- P9 ---
    {
        "id": "rs-thread-sleep-in-async",
        "rule": "P9",
        "level": "fix",
        "langs": ["rust"],
        "check": check_thread_sleep_in_async,
        "message": "std::thread::sleep in async code stops the worker thread and every task on it",
        "fix": "tokio::time::sleep(duration).await",
        "ref": REF,
        "bad": [
            'async fn retry() {\n    std::thread::sleep(std::time::Duration::from_secs(1));\n}\n',
            'fn spawn() {\n    let _ = async move {\n        thread::sleep(Duration::from_millis(50));\n    };\n}\n',
            'use std::{thread::sleep, time::Duration};\nasync fn poll() {\n    loop {\n        sleep(Duration::from_secs(1));\n    }\n}\n',
        ],
        "good": [
            'async fn retry() {\n    tokio::time::sleep(std::time::Duration::from_secs(1)).await;\n}\n',
            'fn sync_retry() {\n    std::thread::sleep(std::time::Duration::from_secs(1));\n}\n',
            'use tokio::time::sleep;\nasync fn poll() { sleep(Duration::from_secs(1)).await; }\n',
            'async fn poll() {\n    std::thread::spawn(move || { std::thread::sleep(Duration::from_secs(1)); });\n    tokio::task::spawn_blocking(|| std::thread::sleep(Duration::from_secs(1))).await;\n}\n',
        ],
    },
    {
        "id": "rs-blocking-io-in-async",
        "rule": "P9",
        "level": "check",
        "langs": ["rust"],
        "check": check_blocking_io_in_async,
        "message": "A blocking file, process or network call in async code stops the worker thread and every task on it",
        "fix": "tokio::fs / tokio::net / tokio::process / async reqwest, or tokio::task::spawn_blocking(move || ...).await",
        "ref": REF,
        "bad": [
            'async fn load(p: &str) -> std::io::Result<String> {\n    std::fs::read_to_string(p)\n}\n',
            'async fn fetch(url: &str) {\n    let _ = reqwest::blocking::get(url);\n}\n',
            'use std::fs;\nasync fn load(p: &str) -> std::io::Result<String> { fs::read_to_string(p) }\n',
            'use std::fs::File;\nasync fn load(p: &str) -> std::io::Result<()> {\n    let mut f = File::open(p)?;\n    Ok(())\n}\n',
            'use std::process::Command;\nasync fn thumb(p: &str) {\n    let out = Command::new("convert").arg(p).output().unwrap();\n}\n',
        ],
        "good": [
            'async fn load(p: &str) -> std::io::Result<String> {\n    tokio::fs::read_to_string(p).await\n}\n',
            'async fn load(p: String) {\n    let _ = tokio::task::spawn_blocking(move || {\n        std::fs::read_to_string(p)\n    }).await;\n}\n',
            'use tokio::fs::{self, File};\nasync fn load(p: &str) -> std::io::Result<String> {\n    let f = File::open(p).await?;\n    fs::read_to_string(p).await\n}\n',
            '#[tokio::main]\nasync fn main() {\n    let cfg = std::fs::read_to_string("config.toml").unwrap();\n    fn helper() { std::fs::read("x").ok(); }\n}\n',
            'use tokio::process::Command;\nasync fn thumb(p: &str) { let out = Command::new("convert").arg(p).output().await; }\n',
        ],
    },
    {
        "id": "rs-block-on-in-async",
        "rule": "P9",
        "level": "check",
        "langs": ["rust"],
        "check": check_block_on_in_async,
        "message": "block_on in async code: tokio panics (runtime within a runtime), other executors can deadlock",
        "fix": "just .await the future; from sync code that runs inside a runtime: block_in_place(|| Handle::current().block_on(f))",
        "ref": REF,
        "bad": [
            'async fn load(rt: &tokio::runtime::Runtime) { let x = rt.block_on(fetch()); }\n',
            'async fn load() {\n    let x = futures::executor::block_on(async { fetch().await });\n}\n',
        ],
        "good": [
            'fn main() { tokio::runtime::Runtime::new().unwrap().block_on(async { run().await }); }\n',
            'async fn load() {\n    let x = tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(fetch()));\n}\n',
        ],
    },
    # --------------------------------------------------------------- P10 ---
    {
        "id": "rs-await-holding-lock",
        "rule": "P10",
        "level": "check",
        "langs": ["rust"],
        "check": check_await_holding_lock,
        "message": "A blocking Mutex / RwLock guard is still alive at an .await: deadlock, and stalled worker threads",
        "fix": "copy the value out and end the guard's block before .await, or use tokio::sync::Mutex; clippy::await_holding_lock decides",
        "ref": REF,
        "bad": [
            'async fn update(m: &std::sync::Mutex<u64>) {\n    let mut g = m.lock().unwrap();\n    *g += 1;\n    notify(*g).await;\n}\n',
            'async fn read_val(rw: &std::sync::RwLock<String>) {\n    let guard = rw.read().unwrap();\n    send(&guard).await;\n}\n',
            'impl Cache {\n    async fn refresh(&self) -> Result<(), Error> {\n        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());\n        if map.is_empty() {\n            let v = self.api.load().await?;\n            map.insert(1, v);\n        }\n        Ok(())\n    }\n}\n',
            'use parking_lot::Mutex;\nasync fn bump(m: &Mutex<u64>) {\n    let guard = m.lock();\n    publish(*guard).await;\n}\n',
        ],
        "good": [
            'async fn update(m: &std::sync::Mutex<u64>) {\n    let val = { let mut g = m.lock().unwrap(); *g += 1; *g };\n    notify(val).await;\n}\n',
            'async fn update(m: &tokio::sync::Mutex<u64>) {\n    let mut g = m.lock().await;\n    *g += 1;\n    notify(*g).await;\n}\n',
            'async fn f(m: &std::sync::Mutex<Vec<u8>>) {\n    let copy = m.lock().unwrap().clone();\n    send(copy).await;\n}\n',
            'async fn f(m: &std::sync::Mutex<u64>) {\n    let g = m.lock().unwrap();\n    let v = *g;\n    drop(g);\n    send(v).await;\n}\n',
            'async fn f(m: &tokio::sync::Mutex<u64>) {\n    let g = m\n        .lock()\n        .await;\n    send(*g).await;\n}\n',
            'use parking_lot::Mutex;\nimpl S {\n    async fn load(&self) {\n        let id = *self.inner.session_id.lock();\n        self.store.load(&id).await;\n    }\n}\n',
            'impl R {\n    async fn read(&mut self) {\n        let promise = self.as_raw().read();\n        JsFuture::from(promise).await;\n    }\n}\n',
        ],
    },
    # ---------------------------------------------------------------- P9 ---
    {
        "id": "rs-unbounded-spawn-in-loop",
        "rule": "P9",
        "level": "check",
        "langs": ["rust"],
        "check": check_unbounded_spawn_in_loop,
        "message": "One task per loop item and nothing in this function limits how many run at once",
        "fix": "stream::iter(items).map(f).buffer_unordered(16), or take a tokio::sync::Semaphore permit before each spawn",
        "ref": REF,
        "bad": [
            'async fn fetch_all(urls: Vec<String>) {\n    for u in urls {\n        tokio::spawn(async move { fetch(u).await });\n    }\n}\n',
            'async fn process(mut rx: Receiver<Job>) {\n    while let Some(job) = rx.recv().await {\n        tokio::spawn(run_job(job));\n    }\n}\n',
            'async fn all(items: Vec<Item>) {\n    let mut set = JoinSet::new();\n    for item in items {\n        set.spawn(async move { push(item).await });\n    }\n    while let Some(r) = set.join_next().await {}\n}\n',
            'async fn run(listener: TcpListener) {\n    loop {\n        let (socket, _) = listener.accept().await.unwrap();\n        tokio::spawn(async move { handle(socket).await; });\n    }\n}\n',
        ],
        "good": [
            'async fn fetch_all(urls: Vec<String>, sem: Arc<Semaphore>) {\n    for u in urls {\n        let permit = sem.clone().acquire_owned().await.unwrap();\n        tokio::spawn(async move { let _p = permit; fetch(u).await });\n    }\n}\n',
            'async fn start_workers(n: usize) {\n    for _ in 0..4 {\n        tokio::spawn(worker());\n    }\n}\n',
            'async fn start(listeners: Vec<TcpListener>, app: Router) {\n    for l in listeners {\n        tokio::spawn(serve(l, app.clone()));\n    }\n}\n',
            'async fn all(items: Vec<Item>) {\n    let mut set = JoinSet::new();\n    for item in items {\n        if set.len() >= 16 { set.join_next().await; }\n        set.spawn(push(item));\n    }\n}\n',
            'async fn supervise(mut rx: Receiver<()>) {\n    loop {\n        rx.recv().await;\n        tokio::spawn(tick());\n    }\n}\n',
        ],
    },
    # --------------------------------------------------------------- P11 ---
    {
        "id": "rs-reqwest-no-timeout",
        "rule": "P11",
        "level": "check",
        "langs": ["rust"],
        "check": check_reqwest_no_timeout,
        "message": "reqwest has no total timeout by default and this file sets none: a stalled peer blocks forever",
        "fix": "build one shared Client::builder().connect_timeout(Duration::from_secs(3)).timeout(Duration::from_secs(10)).build()",
        "ref": REF,
        "bad": [
            'async fn fetch(url: &str) {\n    let _ = reqwest::get(url).await;\n}\n',
            'fn make_client() -> reqwest::Client {\n    reqwest::Client::new()\n}\n',
            'use reqwest::Client;\nfn new() -> Api {\n    Api { http: Client::builder().user_agent("api").connect_timeout(D).build().unwrap() }\n}\n',
            'use reqwest::{header::HeaderMap, Client};\nasync fn get(url: &str) { let _ = Client::new().get(url).send().await; }\n',
        ],
        "good": [
            'use std::time::Duration;\nfn make_client() -> reqwest::Result<reqwest::Client> {\n    reqwest::Client::builder().timeout(Duration::from_secs(10)).build()\n}\n',
            'fn make_client() -> reqwest::Result<reqwest::Client> {\n    reqwest::Client::builder().connect_timeout(Duration::from_secs(3)).timeout(Duration::from_secs(10)).build()\n}\n',
            'use reqwest::Client;\nasync fn get(c: &Client, url: &str) {\n    let c = Client::new();\n    let _ = c.get(url).timeout(Duration::from_secs(5)).send().await;\n}\n',
            'use aws_sdk_s3::Client;\nfn s3(cfg: &Cfg) { let _ = Client::new(cfg); let e: reqwest::Error; }\n',
            'fn once(url: &str) { let _ = reqwest::blocking::Client::new().get(url).send(); } // 30 s by default\n',
        ],
    },
    # --------------------------------------------------------------- P14 ---
    {
        "id": "rs-cargo-release-debug-profile",
        "rule": "P14",
        "level": "check",
        "langs": ["toml"],
        "paths": r"(?:^|/)Cargo\.toml$",
        "sample_name": "Cargo.toml",
        "check": check_cargo_release_profile,
        "message": "[profile.release] ships without optimization or with debug assertions",
        "fix": "delete the line; release defaults to opt-level = 3; add lto = \"thin\", codegen-units = 1 when speed matters",
        "ref": REF,
        "bad": [
            '[package]\nname = "app"\n\n[profile.release]\nopt-level = 0\n',
            '[profile.release]\ndebug-assertions = true\n',
            '[profile.release]\nlto = true\nopt-level = "0" # faster builds\n',
        ],
        "good": [
            '[profile.release]\nlto = "thin"\ncodegen-units = 1\noverflow-checks = true\n',
            '[profile.dev]\nopt-level = 0\ndebug-assertions = true\n',
            '[profile.release]\nopt-level = "z"\n\n[profile.release.package.foo]\nopt-level = 0\n# opt-level = 0\n',
        ],
    },
]
