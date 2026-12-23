#!/usr/bin/env python3
"""Go tripwires for self_check.py (language key: go).

Contract: scripts/tripwires/README.md.
Test alone with:  python3 scripts/self_check.py --self-test --pack go
Exit codes (through the engine): 0 = clean, 1 = FIX findings, 2 = usage / I/O error.

Reading guide: _funcs / _loops give the brace blocks of a file, _holes finds the dynamic parts of a
string expression (Sprintf verbs and + operands) with the text in front of them, _request_vars the
variables that carry request input. The checks combine these three.
"""
from __future__ import annotations

import bisect
import re

REF = "references/lang/go.md"

# --- request input ---------------------------------------------------------
_REQ = (
    r"(?:\b(?:r|req|request|c\.Request|ctx\.Request)\.(?:URL\.Query|FormValue|PostFormValue|PathValue"
    r"|Header\.Get|Form\.Get|PostForm\.Get)\b"
    r"|\b(?:c|ctx|ec|gc)\.(?:Query|Param|DefaultQuery|QueryParam|FormValue|Params|GetHeader|PostForm|DefaultPostForm)\s*\("
    r"|\bmux\.Vars\s*\(|\bchi\.URLParam\s*\()"
)
_REQ_VALUE = re.compile(_REQ)
_REQ_ASSIGN = re.compile(r"^[ \t]*(?:if[ \t]+)?(\w+)(?:,[ \t]*\w+)?[ \t]*:?=[ \t]*[^\n]{0,80}?" + _REQ, re.M)
_HTTP_FILE = re.compile(r'"net/http"|\*gin\.Context\b|\becho\.Context\b|\*?fiber\.Ctx\b')
_ALLOW_WORD = re.compile(
    r"allow(?:ed|list)|whitelist|isValid|validate|permitted|trusted|sanitize|\bisSafe|\bsafe[A-Z]"
    r"|\bvalid[A-Z]\w*\[|,\s*ok\s*:?=\s*\w[\w.]*\[|\bsort\w*\[|\bcolumns?\[|\bslices\.Contains\s*\(",
    re.I,
)
_WORD = re.compile(r"[A-Za-z_]\w*")

# --- SQL -------------------------------------------------------------------
_SQL_CALL = (
    r"\.(?:QueryRowContext|QueryContext|QueryRowxContext|QueryxContext|ExecContext|PrepareContext"
    r"|SelectContext|GetContext|NamedQueryContext|NamedExecContext|MustExecContext"
    r"|QueryRowx|QueryRow|Queryx|Query|MustExec|NamedExec|NamedQuery|Exec|Prepare|Preparex|Raw|Where|Or|Not"
    r"|Order|Joins|Having|Group|Get|Select|Queue)"
)
_SQL_FRAGMENT_METHOD = re.compile(r"\.(?:Raw|Where|Or|Not|Order|Joins|Having|Group)$")
_SQL_TEXT = re.compile(
    r"\bSELECT\b[\s\S]{0,2000}?\bFROM\b|\bINSERT\s+(?:IGNORE\s+)?INTO\b|\bUPDATE\b[\s\S]{0,200}?\bSET\b|\bDELETE\s+FROM\b"
    r"|\bWHERE\b|\bORDER\s+BY\b|\bCALL\s+\w+|\bVALUES\s*\(",
    re.I,
)
_SQL_AFTER_OP = re.compile(r"(?:[=<>]|\b(?:I?LIKE|VALUES\s*\(|LIMIT|OFFSET|BETWEEN))\s*$", re.I)
_SQL_IN_LIST = re.compile(r"\bIN\s*\(\s*$", re.I)
_SQL_ORDER_POS = re.compile(r"\b(?:ORDER|GROUP)\s+BY\s+(?:[\w.\"]+(?:\s+(?:ASC|DESC))?\s*,?\s*)?$", re.I)
_SAFE_SQL_EXPR = re.compile(
    r"strconv\.(?:Itoa|Format)|^\s*u?int(?:8|16|32|64)?\s*\(|^\s*len\s*\(|strings\.Repeat\s*\(|placeholder|bindvar|binds\b"
    r"|\bph\b|marks\b|quote|escape|\.Sanitize\s*\(|(?:SQL|Sql|Query|Expr|Clause|CTE|Cols|Columns)\b(?!\s*\.)(?:\s*\(\s*\))?\s*$",
    re.I,
)
_JOINED = re.compile(r"^strings\.Join\s*\(\s*(\w+)\s*,")
_SORT_NAME = re.compile(r"sort|order|\bdir\b|direction|column|\bcol\b|field", re.I)
_VERB = re.compile(r"%(?:%|[-+# 0]*(?:\[(\d+)\])?[\d.*]*([a-zA-Z]))")

# --- secrets ---------------------------------------------------------------
_SECRET_IDENT = re.compile(
    r"(?:(?:^|_)(?:otp|passcode|nonce|salt|secret|token|password|passwd|pwd|csrf"
    r"|api_?[kK]ey|session_?(?:id|ID|Id|[kK]ey)|(?:signing|private|encryption|secret)_?[kK]ey|(?:invite|reset)_?[cC]ode)"
    r"|(?:^|(?<=[a-z]))(?:OTP|Otp|Passcode|Nonce|Salt|Secret|Token|Password|Passwd|Csrf|CSRF"
    r"|ApiKey|APIKey|SessionID|SessionId|SessionKey|SigningKey|PrivateKey|EncryptionKey|SecretKey|InviteCode|ResetCode))"
    r"(?:Bytes|String|Str)?\d{0,2}$"
)
_COMPARE_IDENT = re.compile(
    r"(?:(?:^|_)(?:token|signature|sig|mac|hmac|api_?[kK]ey|secret|secret_?[kK]ey|password|passcode|otp)"
    r"|(?:^|(?<=[a-z0-9]))(?:Token|Signature|Sig|Mac|MAC|Hmac|HMAC|ApiKey|APIKey|Secret|SecretKey|Password|Passcode|OTP|Otp))\d?$"
)
_COMPARE_CONTEXT = re.compile(r'"(?:net/http|crypto/(?:hmac|subtle|rand)|golang\.org/x/crypto/[^"\n]+)"|\*gin\.Context\b|\becho\.Context\b')
_COMPARE_PLAIN = re.compile(
    r"(?<![\w.!<>])([A-Za-z_]\w*(?:\.[A-Za-z_]\w*){0,3})\s*(?:==|!=)\s*([A-Za-z_]\w*(?:\.[A-Za-z_]\w*){0,3})(?![\w(.])"
)
_COMPARE_REQ = re.compile(
    r"\bHeader\.Get\s*\(\s*\"[^\"\n]*(?:token|key|secret|signature|authorization)[^\"\n]*\"\s*\)\s*(?:==|!=)\s*([A-Za-z_][\w.]*)",
    re.I,
)
_MAC_IDENT = re.compile(r"(?:sig|signature|mac|digest)\d?$", re.I)
_WEB_IMPORT = re.compile(r'"net/http"|gin-gonic|labstack/echo|gofiber|google\.golang\.org/grpc')
_COMPARE_LEXER = re.compile(r'"(?:go/(?:token|scanner|parser|ast)|encoding/xml|text/scanner|mime)"')
_CONSTISH = re.compile(r"^(?:Err[A-Z]\w*|nil|true|false|stop|end|eof|[A-Z][A-Z0-9_]*|token\.[A-Z]\w*)$")
_PASSWORD_ARG = re.compile(
    r"(?:(?<![A-Za-z0-9])(?:password|passwd|pwd|passphrase)|(?:Password|Passwd|Pwd|Passphrase))"
    r"(?:Bytes|Str|Raw|Plain)?(?![A-Za-z0-9_])"
)
_FAST_HASH_VAR = re.compile(r"\b(\w+)\s*:?=\s*(?:md5|sha1|sha256|sha512)\.New\w*\(\s*\)")
_REAL_KDF = re.compile(r"\b(?:bcrypt|argon2|scrypt|pbkdf2|pwned|hibp)\b", re.I)
_AUTH_FILE = re.compile(r"net/http|gin-gonic|password|\blogin|jwt|cookie|\bauth|(?:reset|access|session)_?Token", re.I)
_RAND_IMPORT = re.compile(r'(?:^|[\s(;])(?:(\w+)[ \t]+)?"math/rand(?:/v2)?"')
_RAND_SOURCE_VAR = re.compile(r"\b(\w+)\s*:?=\s*(\w+)\.New\s*\(")
_RAND_METHOD = re.compile(
    r"\b(\w+)\.(?:Int(?:31|63|32|64)?[nN]?|Uint(?:32|64)?[nN]?|Uint32N|Uint64N|Int32N|Int64N|N|Float32|Float64|Read|Perm|Shuffle)\s*\("
)
_ASSIGN_LEFT = re.compile(r"(?<![\w.])([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)?)(?:\[[^\]\n]*\])?\s*(?::?=|\+=)")

# --- files -----------------------------------------------------------------
_PATH_SAFE = re.compile(
    r"\bfilepath\.(?:IsLocal|Rel|Base|Localize)\b|\bpath\.Base\b|\bos\.Open(?:Root|InRoot)\b|\bstrings\.HasPrefix\b"
    r"|\bsecurejoin\b|\.MatchString\s*\(|uuid\.Parse|strconv\.(?:Atoi|Parse)"
)
_FS_OPEN = re.compile(
    r"\b(?:os\.(?:Open|OpenFile|ReadFile|Create|WriteFile|Remove|RemoveAll)|ioutil\.(?:ReadFile|WriteFile)|http\.ServeFile"
    r"|c\.(?:File|FileAttachment|SendFile|Attachment))\s*\("
)
_JOIN_ASSIGN = re.compile(r"^\s*(\w+)\s*:?=\s*.{0,60}\b(?:filepath|path)\.Join\s*\(")
_ARCHIVE_IMPORT = re.compile(r'"archive/(?:zip|tar)"')
_ARCHIVE_LOOP = re.compile(r"\brange\s+[\w.]+\.File\b|\.Next\s*\(\s*\)")
_ENTRY_NAME = re.compile(r"\.\s*Name\b(?!\s*\()")
_ENTRY_NAME_VAR = re.compile(r"\b(\w+)\s*:?=\s*(?:\w+\.(?:Clean|FromSlash)\s*\(\s*)?\w+\.Name\b(?!\s*\()")
_ARCHIVE_SAFE = re.compile(
    r"\bfilepath\.(?:IsLocal|Rel|Base)\b|\bos\.Open(?:Root|InRoot)\b|\bstrings\.(?:HasPrefix|Contains)\b|\bsecurejoin\b"
    r"|\bcheck(?:Zip|Tar|Path|Name|Entry)\w*\s*\("
)
_NO_SLASH = re.compile(r"\bstrings\.Contains\w*\s*\([^()\n]*,\s*[\"`][^\"`\n]*/[^\"`\n]*[\"`]\s*\)")
_CLIENT_FILENAME = re.compile(r"\b\w+\.Filename\b(?!\s*:)")
_FILENAME_SAFE = re.compile(r"\b(?:filepath|path)\.Ext\s*\(|uuid|rand\.Text|sanitize|safeName|slug", re.I)

_WIDE_MODE = re.compile(r"^(?:0o?(?:777|666)|(?:os|fs)\.ModePerm|(?:os|fs)\.FileMode\(\s*0o?(?:777|666)\s*\))$")
_SENSITIVE_PATH = re.compile(r"secret|password|token|\bcert|\bkeys?\b|private|cred|upload|\.(?:key|pem|env)\b|key(?:Path|File|Dir)", re.I)

# --- HTTP ------------------------------------------------------------------
_CTX_DEADLINE = re.compile(r"\bcontext\.With(?:Timeout|Deadline)\w*\s*\(")
_DEFAULT_CLIENT_CALL = re.compile(r"\bhttp\.(?:(?:Get|Post|Head|PostForm)|DefaultClient\.(?:Do|Get|Post|Head|PostForm))\s*\(")
_REQ_WITH_CTX = re.compile(r"\bNewRequestWithContext\s*\(\s*(?!context\.(?:Background|TODO)\b)|\.WithContext\s*\(")
_DEFAULT_TIMEOUT_SET = re.compile(r"\bhttp\.DefaultClient\.Timeout\s*=|\bhttp\.DefaultClient\s*=")
_BUILD_IGNORE = re.compile(r"^//(?:go:build|\s*\+build) ignore\b", re.M)
_COMPOSITE = r"(?:&\s*|(?:[:=,(\[{]|\breturn\b)\s*)http\.%s\s*(\{)"
_CLIENT_LIT = re.compile(_COMPOSITE % "Client")
_SERVER_LIT = re.compile(_COMPOSITE % "Server")
_COOKIE_LIT = re.compile(_COMPOSITE % "Cookie")
_TIMEOUT_FIELD = re.compile(r"\bTimeout\s*:")
_ANY_TIMEOUT_SET = re.compile(r"\.Timeout\s*=")
_HEADER_TIMEOUT_FIELD = re.compile(r"\b(?:ReadHeaderTimeout|ReadTimeout)\s*:")
_HEADER_TIMEOUT_SET = re.compile(r"\.(?:ReadHeaderTimeout|ReadTimeout)\s*=")
_LISTEN = re.compile(r"\bhttp\.(?:ListenAndServe(?:TLS)?|Serve(?:TLS)?)\s*\(")
_GIN_NEW = re.compile(r"\b(\w+)\s*:?=\s*gin\.(?:Default|New)\s*\(")
_GIN_RUN = re.compile(r"\b(\w+)\.Run(?:TLS)?\s*\(")
_LOOPBACK = re.compile(r"[\"`](?:https?://)?(?:localhost|127\.0\.0\.1|\[::1\]):")
_COOKIE_NAME = re.compile(
    r"\bName\s*:\s*(?:[\"`][^\"`\n]{0,60}?(?:session|\bsid\b|token|auth|jwt)[^\"`\n]{0,40}[\"`]|\w*(?:[sS]ession|[tT]oken|[aA]uth|[jJ]wt|JWT)\w*)",
    re.I,
)
_CSRF_NAME = re.compile(r"\bName\s*:\s*[^,\n]{0,60}[cx]srf", re.I)
_COOKIE_DELETE = re.compile(r"\bMaxAge\s*:\s*-\s*\d|\btime\.Unix\s*\(\s*0")
_FLAG_ON = r"\b%s\s*:\s*(?!false\b)\S"
_HTTPONLY_ON = re.compile(_FLAG_ON % "HttpOnly")
_SECURE_ON = re.compile(_FLAG_ON % "Secure")
_FLAG_SET = re.compile(r"\.(?:Secure|HttpOnly)\s*=")
_CRED_TRUE = re.compile(
    r"Access-Control-Allow-Credentials\"\s*,\s*\"true\"|\bAllowCredentials\s*:\s*true\b", re.I
)
_ORIGIN_READ = re.compile(r"(?:\.Header\.Get|\.GetHeader|\.GetReqHeader|\.Get)\s*\(\s*(?:\"Origin\"|\w+\.HeaderOrigin)\s*\)", re.I)
_ORIGIN_FUNC_TRUE = re.compile(
    r"\bAllowOriginFunc\s*:\s*func\s*\([^)\n]{0,80}\)\s*(?:bool|\([^)\n]{0,40}\))\s*\{\s*return\s+true\b"
)
_ORIGIN_STAR_LIB = re.compile(r"\bAllowAllOrigins\s*:\s*true\b|\bAllow(?:ed)?Origins\s*:\s*\[\]string\{\s*\"\*\"\s*,?\s*\}")
_ORIGIN_GUARD = re.compile(r"allow(?:ed|list)|whitelist|trusted|origins\b|isAllowed|\bmatch|sameOrigin|loopback", re.I)
_REDIRECT_SAFE = re.compile(
    r"\bstrings\.HasPrefix\s*\([^()\n]{0,80},\s*\"/|\burl\.Parse(?:RequestURI)?\s*\(|local(?:Path|URL|Redirect)", re.I
)
_URL_GUARD = re.compile(r"\.Hostname\s*\(|\.Host\b|\bnetip\.|\bnet\.ParseIP\b|\burl\.(?:QueryEscape|PathEscape)\b|ssrf", re.I)
_WRITER_NAME = re.compile(r"\b(\w+)\s+http\.ResponseWriter\b")
_TEXT_TEMPLATE = re.compile(r'"text/template"')
_HTML_TEMPLATE = re.compile(r'"html/template"')
_EXECUTE = re.compile(r"\.Execute(?:Template)?\s*\(\s*([\w.]+)")
_PLAIN_CONTENT = re.compile(r"Content-Type\"\s*,\s*[\"`](?:text/(?!html)|application/(?!xhtml))", re.I)
_HTML_TAG = re.compile(r"<(?:/?[a-zA-Z][a-zA-Z0-9]*[\s>/%\"]|!DOCTYPE)")
_ESCAPED = re.compile(r"escape|sanitiz|bluemonday", re.I)
_ERR_TEXT = re.compile(r"\b(?:err|\w+Err|\w+\.err|e)\.Error\s*\(\s*\)|\bfmt\.Sprintf\s*\([^\n]*\berr\b")
_STATUS_5XX = re.compile(
    r"\bStatus(?:InternalServerError|BadGateway|ServiceUnavailable|GatewayTimeout)\b|(?<![\w.])50[0-4](?![\w.])"
)
_JSON_REPLY = r"\bhttp\.Error|\b(?:c|ctx|ec|gc)\.(?:JSON|AbortWithStatusJSON|String|IndentedJSON)"
_HANDLER_FUNC = re.compile(r"\bhttp\.ResponseWriter\b|\*gin\.Context\b|\becho\.Context\b|\*?fiber\.Ctx\b")
_BODY_READER = r"\b(?:io|ioutil)\.ReadAll|\bjson\.NewDecoder"
_BODY_ARG = re.compile(r"^\s*((?:\w+\.)?(?:r|req|request|Request))\.Body\s*$")
_BODY_CAP = re.compile(r"\bMaxBytesReader\b|\bMaxBytesHandler\b|\bBodyLimit\b|\bLimitReader\s*\(\s*[\w.]+\.Body")

# --- loops -----------------------------------------------------------------
_FOR_LINE = re.compile(r"^\s*(?:\w+\s*:\s*)?for\b")
_RANGE_EXPR = re.compile(r"\brange\s+([^\n]*?)\s*\{\s*$")
_GO_STMT = re.compile(r"^\s*(?:go\s+\S|\w+\.Go\s*\(\s*func\b)")
_DEFER = re.compile(
    r"^\s*defer\s+(?:func\s*\(\s*\)\s*\{(?!\s*<-)|[\w.]+\.(?:Close|Unlock|RUnlock|Rollback|Release)\s*\(|cancel\w*\s*\(|os\.Remove(?:All)?\s*\()"
)
_KEPT = re.compile(r"^\s*defer\s+(\w+)\.")
_ENDS_LOOP = re.compile(r"^(?:return|break|panic\s*\(|log\.Fatal|os\.Exit|goto)\b")
_GO_BOUND = re.compile(
    r"\bSetLimit\b|sema|\bsem\b|\.Acquire\s*\(|<-\s*struct\s*\{\s*\}|limit\w*\s*<-|token\w*\s*<-|slots?\s*<-"
    r"|\bworkers?\b|\bpool\b|\blimiter\b|\bGOMAXPROCS\b|\bNumCPU\b",
    re.I,
)
_SMALL_SET = re.compile(
    r"^(?:workers?|shards?|funcs?|fns?|hooks?|listeners?|chans?|channels?|ch|conns?|targets?|kinds?|servers?|services?"
    r"|components?|runners?|handlers?|nodes?|\w*(?:Ch|Chan|Channel|Funcs|Fns|Hooks|Servers|Workers))$"
)
_RANGE_DATA = re.compile(r"^(?:[A-Za-z_]\w*|(?:req|body|input|in|payload|params|data|msg|event)\.\w+)$")
_NOT_PER_ITEM_LOOP = re.compile(
    r"\b(?:batch\w*|chunk\w*|page\w*|shard\w*|migration\w*|stmt\w*|statement\w*|schema\w*|tables?|ddl\w*"
    r"|attempt\w*|retr(?:y|ies)|quer(?:y|ies)|sqls?|dbs?|conns?|databases?|fixtures?|seeds?)\b",
    re.I,
)
_DB_IMPORT = re.compile(r'"(?:database/sql|[^"\n]*(?:pgx|sqlx|gorm|/bun|/ent\b|sqlite|mysql|lib/pq)[^"\n]*)"')
_DB_CALL = re.compile(
    r"\b(?:db|tx|conn|pool|sqlDB|gormDB|store|repo|dao|stmt|queries|q)\b"
    r"(?:\.(?:Model|Where|Preload|WithContext)\s*\([^()\n]*\)){0,3}"
    r"\.(?:QueryRowContext|QueryContext|QueryRow|Query|ExecContext|Exec|GetContext|Get|SelectContext|Select"
    r"|First|Find|Take|Count|Create|Save|Update|Updates|Delete)\s*\("
)
_MAP_LIKE = re.compile(r"\b(?:store|pool|repo|q|conn|queries)\.(?:Get|Count|Find|Delete|Update|Create|Save|Take|First|Select)\s*\(")
_ROWS = re.compile(r"\b([A-Za-z]\w*)\s*,\s*(?:err|\w+Err|_)\s*:?=\s*[^\n]{1,120}?\.(?:Queryx?|Queryx?Context|NamedQuery)\s*\(")
_ROWS_IMPORT = re.compile(r'"(?:database/sql|[^"\n]*(?:pgx|sqlx)[^"\n]*)"')
_PLUS_EQ = re.compile(r"^\s*([A-Za-z_]\w*)\s*\+=\s*(\S.*)$")
_STR_RHS = re.compile(r"[\"`]|\bfmt\.Sprint|\bstrconv\.(?:Format|Itoa)|\bstring\s*\(")
_STR_DECL = re.compile(r"\bvar\s+(\w+)\s+string\b|\b(\w+)\s*:=\s*(?:\"[^\"\n]*\"|`[^`]*`)\s*$", re.M)
_BUILDS_TEXT = re.compile(
    r"[\w)\]]\s*\+\s*[\"`][^\"`\n]*(?:\\[nx0]|[,;<|])|[\"`][^\"`\n]*(?:\\[nxt0]|[,;<|])[^\"`\n]*[\"`]\s*\+\s*\w"
    r"|\bfmt\.Sprint|\bstring\s*\(\s*\w+(?:\[\w+\])?\s*\)"
)
_LOOP_DECL = re.compile(r"\bvar\s+(\w+)\b|\b(\w+)(?:\s*,\s*(\w+))?\s*:=")
_SHELL_NAME = re.compile(r"^[\"`](?:/(?:usr/)?bin/)?(?:ba|da|z|a|k)?sh[\"`]$|^[\"`](?:cmd|powershell|pwsh)(?:\.exe)?[\"`]$|^\w*(?:shell|bash)$", re.I)
_SHELL_FLAG = re.compile(r"^[\"`](?:-[a-z]*c|/c|-command)[\"`]$", re.I)
_JWT_IMPORT = re.compile(r'"github\.com/(?:golang-jwt/jwt|dgrijalva/jwt-go|form3tech-oss/jwt-go)[^"\n]*"')
_JWT_ALIAS = re.compile(r'(\w+)[ \t]+"github\.com/(?:golang-jwt/jwt|dgrijalva/jwt-go|form3tech-oss/jwt-go)[^"\n]*"')
_JWT_PARSER_VAR = re.compile(r"\b(\w+)\s*:?=\s*(?:&?\w+\.Parser\s*\{|new\s*\(\s*\w+\.Parser|\w+\.NewParser\s*\()")
_JWT_METHOD = re.compile(r"\bWithValidMethods\b|\bValidMethods\b|\.Method\b|\bHeader\s*\[\s*\"alg\"")
_JWT_VERIFY = re.compile(r"\.(?:ParseWithClaims|Parse|Verify)\s*\(")
_JWT_UNSAFE = re.compile(r"\bWithoutClaimsValidation\s*\(|\bParseUnverified\s*\(|\bSkipClaimsValidation\s*:\s*true\b")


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


def _braces(ctx):
    """{offset of "{": offset of its "}"}."""
    def build(c):
        pairs = {}
        stack = []
        for m in re.finditer(r"[{}]", c.nostr):
            if m.group() == "{":
                stack.append(m.start())
            elif stack:
                pairs[stack.pop()] = m.start()
        return pairs
    return _memo(ctx, "braces", build)


def _block(ctx, line):
    """(open, close) offsets of the block a func / for header opens. The "{" of a type or a
    composite literal has no space before it in Go, so it is stepped over."""
    t = ctx.nostr
    pos = _starts(ctx)[line - 1]
    end = min(len(t), pos + 1500)
    depth = 0
    while pos < end:
        ch = t[pos]
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        elif ch == "{":
            close = _braces(ctx).get(pos)
            if close is None:
                return None
            if depth <= 0 and pos and t[pos - 1] in " \t)":
                return pos, close
            pos = close
        elif ch == "}":
            return None
        pos += 1
    return None


def _funcs(ctx):
    """[(first line, open, close, header text)] of the top-level functions."""
    def build(c):
        out = []
        for i, ln in enumerate(c.nostr_lines):
            if ln.startswith("func "):
                b = _block(c, i + 1)
                if b:
                    out.append((i + 1, b[0], b[1], c.nostr[_starts(c)[i]:b[0]]))
        return out
    return _memo(ctx, "funcs", build)


def _func_at(ctx, line):
    """The top-level function around `line`, or None."""
    funcs = _funcs(ctx)
    k = bisect.bisect_right([f[0] for f in funcs], line) - 1
    if k >= 0 and line <= ctx.line_of(funcs[k][2]):
        return funcs[k]
    return None


def _func_text(ctx, line, view="code"):
    """Header and body of the function around `line`; without one, the lines near it."""
    f = _func_at(ctx, line)
    if f:
        return ctx.view(view)[_starts(ctx)[f[0] - 1]:f[2] + 1]
    return "\n".join(ctx.view_lines(view)[max(0, line - 15):line + 10])


def _func_name(header):
    m = re.match(r"func\s+(?:\([^()]*\)\s*)?(\w+)", header)
    return m.group(1) if m else ""


def _loops(ctx):
    """[(line of the for, open, close)] of every for loop."""
    def build(c):
        out = []
        for i, ln in enumerate(c.nostr_lines):
            if "for" in ln and _FOR_LINE.match(ln):
                b = _block(c, i + 1)
                if b:
                    out.append((i + 1, b[0], b[1]))
        return out
    return _memo(ctx, "loops", build)


def _closures(ctx, start, end):
    """Spans of the function literals between two offsets."""
    out = []
    for m in re.finditer(r"\bfunc\s*\(", ctx.nostr[start:end]):
        a = start + m.start()
        b = _block_from(ctx, a)
        if b and b[1] <= end:
            out.append(b)
    return out


def _block_from(ctx, pos):
    """Like _block, for a function literal that starts at an offset."""
    t = ctx.nostr
    end = min(len(t), pos + 1500)
    depth = 0
    while pos < end:
        ch = t[pos]
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
            if depth < 0:
                return None
        elif ch == "{":
            close = _braces(ctx).get(pos)
            if close is None:
                return None
            if depth == 0 and t[pos - 1] in " \t)":
                return pos, close
            pos = close
        pos += 1
    return None


def _split(code, nostr, sep):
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
    """(line, callee, [(code, nostr) of each argument])."""
    pairs = zip(ctx.calls(callee, view="code"), ctx.calls(callee, view="nostr"))
    for (line, name, code), (_l, _n, nostr) in pairs:
        yield line, name, _split(code, nostr, ",")


def _literal(code, nostr):
    """The text of a plain string literal, or None."""
    a, b = code.strip(), nostr.strip()
    if len(b) >= 2 and b[0] in "\"`" and b[-1] == b[0] and not b[1:-1].strip():
        return a[1:-1]
    return None


def _holes(code, nostr):
    """(literal text, [(text before the hole, expression, verb)]) of a string expression made of
    literals, + and fmt.Sprintf."""
    text = ""
    holes = []
    for c, n in _split(code, nostr, "+"):
        lit = _literal(c, n)
        if lit is not None:
            text += lit
            continue
        m = re.match(r"\s*fmt\.Sprintf\s*\(", n)
        if m and n.rstrip().endswith(")"):
            stop = len(n.rstrip()) - 1
            args = _split(c[m.end():stop], n[m.end():stop], ",")
            fmt = _literal(*args[0])
            if fmt is None:
                continue
            k = 1
            last = 0
            for v in _VERB.finditer(fmt):
                text += fmt[last:v.start()]
                last = v.end()
                if v.group(2) is None:
                    text += "%"
                    continue
                if v.group(1):
                    k = int(v.group(1))
                holes.append((text, args[k][0].strip() if k < len(args) else "", v.group(2)))
                k += 1
                text += "\x00"
            text += fmt[last:]
            continue
        holes.append((text, c.strip(), "s"))
        text += "\x00"
    return text, holes


def _statement(ctx, pos):
    """End offset of the expression that starts at pos: the first line end outside brackets
    that does not follow an operator."""
    t = ctx.nostr
    depth = 0
    end = min(len(t), pos + 4000)
    i = pos
    while i < end:
        ch = t[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth < 0:
                return i
        elif depth == 0 and (ch == ";" or (ch == "\n" and t[pos:i].rstrip()[-1:] not in "+,=(")):
            return i
        elif ch == "`":
            j = t.find("`", i + 1)
            i = j if 0 < j < end else i
        i += 1
    return end


def _assigned(ctx, name, line):
    """(line, code, nostr) of each value given to `name` earlier in the same function."""
    f = _func_at(ctx, line)
    if f is None:
        return
    stop = _starts(ctx)[line - 1]
    rx = re.compile(r"(?<![\w.])" + re.escape(name) + r"\s*(?::=|\+=|=(?!=))\s*")
    for m in rx.finditer(ctx.nostr, f[1], stop):
        e = _statement(ctx, m.end())
        yield ctx.line_of(m.start()), ctx.code[m.end():e], ctx.nostr[m.end():e]


def _is_const(ctx, expr, line):
    """True for a constant of this file, or a local that only ever holds literals."""
    if not re.match(r"^[A-Za-z_]\w*$", expr):
        return False
    consts = _memo(ctx, "consts", lambda c: set(
        re.findall(r"^\s*(?:const\s+)?(\w+)(?:\s+string)?\s*=\s*[\"`]", c.nostr, re.M)))
    if expr in consts and not re.search(r"\b" + re.escape(expr) + r"\b[^\n]*\bstring\b", _header(ctx, line)):
        return all(_literal(c, n) is not None for _l, c, n in _assigned(ctx, expr, line))
    values = list(_assigned(ctx, expr, line))
    return bool(values) and all(_literal(c, n) is not None for _l, c, n in values)


def _header(ctx, line):
    f = _func_at(ctx, line)
    return f[3] if f else ""


def _is_number(ctx, expr, line):
    """True when the enclosing function declares expr as an integer, a bool or a time."""
    if not re.match(r"^[A-Za-z_]\w*$", expr):
        return False
    rx = r"\b" + re.escape(expr) + r"(?:\s*,\s*\w+){0,6}\s+(?:u?int(?:8|16|32|64)?|bool|float(?:32|64)|time\.\w+|uuid\.UUID)\b"
    return re.search(rx, _header(ctx, line)) is not None or any(
        re.match(r"\s*(?:\d+\s*$|len\s*\(|strconv\.Atoi)", n) for _l, _c, n in _assigned(ctx, expr, line))


def _request_vars(ctx, line):
    """Names in the enclosing function that were filled from the request."""
    f = _func_at(ctx, line)
    if f is None:
        return set()
    table = _memo(ctx, "reqvars", lambda c: {})
    if f[0] not in table:
        table[f[0]] = set(m.group(1) for m in _REQ_ASSIGN.finditer(ctx.code[f[1]:f[2]])) - {"_", "err"}
    return table[f[0]]


def _from_request(ctx, expr, line, nostr=None):
    if _REQ_VALUE.search(expr):
        return True
    names = _request_vars(ctx, line)
    return bool(names) and any(w in names for w in _WORD.findall(nostr if nostr is not None else expr))


# --- check functions -------------------------------------------------------

def _sql_sites(ctx):
    """(line, position, expression) of every dynamic part of a SQL text that reaches a database
    call; position is "value", "order" or "other"."""
    def build(c):
        out = []
        for line, callee, args in _calls(c, _SQL_CALL):
            fragment = _SQL_FRAGMENT_METHOD.search(callee) is not None
            for code, nostr in args[:3]:
                cand = [(line, code, nostr)]
                name = nostr.strip()
                if re.match(r"^[A-Za-z_]\w*$", name):
                    cand = list(_assigned(c, name, line))
                whole = " ".join(x[1] for x in cand)
                if not (_SQL_TEXT.search(whole) or (fragment and cand[:1] and '"' in whole)):
                    if fragment and callee.endswith(".Order") and _from_request(c, code, line, nostr):
                        out.append((line, "order", code.strip()))
                    continue
                for at, cc, nn in cand:
                    _text, holes = _holes(cc, nn)
                    for before, expr, verb in holes:
                        if verb not in "svq" or before.endswith("$") or before.endswith("?") or expr == name:
                            continue
                        quoted = before.count("'") % 2 == 1
                        if not quoted and (_SAFE_SQL_EXPR.search(expr) or _is_number(c, expr, at)):
                            continue
                        if _is_const(c, expr, at):
                            continue
                        j = _JOINED.match(expr)
                        if j and re.search(r"\bappend\(\s*" + j.group(1) + r"\s*,\s*(?:fmt\.Sprintf\(\s*)?[\"`][$?@:]", c.code):
                            continue       # a list of placeholders
                        if quoted or _SQL_AFTER_OP.search(before[-80:]):
                            pos = "value"
                        elif _SQL_IN_LIST.search(before[-80:]):
                            pos = "value" if re.search(r"Join\s*\(\s*\w*(?:id|name|value|email)s\b", expr, re.I) else "other"
                        elif _SQL_ORDER_POS.search(before[-120:]) or callee.endswith(".Order"):
                            pos = "order"
                        else:
                            pos = "other"
                        if pos == "other" and _REQ_VALUE.search(expr):
                            pos = "value"
                        out.append((at, pos, expr))
                break
        return out
    return _memo(ctx, "sql", build)


def check_sql_build(ctx):
    """S1: a value is formatted or concatenated into the text of a SQL statement."""
    for line in sorted(set(s[0] for s in _sql_sites(ctx) if s[1] == "value")):
        yield line, None


def check_sql_order(ctx):
    """S1: a sort column or direction from a variable, with no allowlist in the function."""
    seen = set()
    for line, pos, expr in _sql_sites(ctx):
        if pos != "order" or line in seen:
            continue
        if expr.endswith("()") or not (_SORT_NAME.search(expr) or _from_request(ctx, expr, line)):
            continue
        if re.match(r"^\w+$", expr) and any(re.match(r"^\s*[\w.]+\(\)\s*$", n) for _l, _c, n in _assigned(ctx, expr, line)):
            continue           # built by a function of its own
        body = _func_text(ctx, line)
        if _ALLOW_WORD.search(body) or re.search(r"\bswitch\b", body):
            continue
        seen.add(line)
        yield line, None


def check_exec_shell(ctx):
    """S1: exec.Command("sh", "-c", <dynamic>)."""
    for line, callee, args in _calls(ctx, r"\bexec\.Command(?:Context)?"):
        k = 1 if callee.endswith("Context") else 0
        if len(args) < k + 3 or not _SHELL_NAME.match(args[k][0].strip()):
            continue
        if not _SHELL_FLAG.match(args[k + 1][0].strip()):
            continue
        code, nostr = args[k + 2]
        if _literal(code, nostr) is not None or _is_const(ctx, nostr.strip(), line):
            continue
        _text, holes = _holes(code, nostr)
        if holes and all(_is_const(ctx, h[1], line) or h[2] in "dtfx" for h in holes):
            continue
        yield line, None


def check_template_cast(ctx):
    """S3: template.HTML(x) on a value that nothing in the function escapes."""
    for line, _callee, args in _calls(ctx, r"\btemplate\.(?:HTMLAttr|HTML|JSStr|JS|URL|Srcset)"):
        code, nostr = args[0]
        if _literal(code, nostr) is not None or not nostr.strip() or _is_const(ctx, nostr.strip(), line):
            continue
        _text, holes = _holes(code, nostr)
        if not holes or all(h[2] in "dtfx" for h in holes):
            continue
        body = _func_text(ctx, line)
        if _ESCAPED.search(body) or all(re.search(r"\.Encode\(\)$|^\w*[cC]olou?r\w*\(", h[1]) for h in holes):
            continue
        buf = re.match(r"^\s*(\w+)\.String\(\)\s*$", nostr)
        if buf and re.search(r"\.(?:Execute(?:Template)?|Convert|Render)\s*\([^\n]*&?\b" + buf.group(1) + r"\b", body):
            continue           # rendered by a template, which escaped it
        yield line, None


def check_text_template_http(ctx):
    """S3: a text/template executed into the http.ResponseWriter."""
    imp = _TEXT_TEMPLATE.search(ctx.code)
    if imp is None or _HTML_TEMPLATE.search(ctx.code) or _PLAIN_CONTENT.search(ctx.code):
        return
    writers = set(_WRITER_NAME.findall(ctx.nostr))
    for m in _EXECUTE.finditer(ctx.nostr):
        if m.group(1) in writers or m.group(1) == "c.Writer":
            yield ctx.line_of(imp.start()), None
            return


def check_html_format(ctx):
    """S3: request input formatted into an HTML response."""
    if not _HTTP_FILE.search(ctx.code):
        return
    for line, _callee, args in _calls(ctx, r"\bfmt\.Fprint(?:f|ln)?|\bio\.WriteString|\b\w+\.Write"):
        code = ",".join(a[0] for a in args)
        nostr = ",".join(a[1] for a in args)
        if not _HTML_TAG.search(code) or _ESCAPED.search(code):
            continue
        if _from_request(ctx, code, line, nostr):
            names = [w for w in _WORD.findall(nostr) if w in _request_vars(ctx, line)]
            if names and all(_ESCAPED.search(c) for w in names for _l, c, _n in _assigned(ctx, w, line)):
                continue
            yield line, None


def check_dotdot(ctx):
    """S5: strings.Contains(p, "..") as the only defence of a function that touches the file system."""
    for line, _callee, args in _calls(ctx, r"\bstrings\.Contains"):
        if len(args) != 2 or _literal(*args[1]) != "..":
            continue
        if _NO_SLASH.search(ctx.code_lines[line - 1]):
            continue           # separators are refused too: only a plain name is left
        body = _func_text(ctx, line)
        if _FS_OPEN.search(body) is None and not re.search(r"\bfilepath\.Join\s*\(", body):
            continue
        if _PATH_SAFE.search(body) or "ContainsAny" in body:
            continue
        yield line, None


def check_filepath_join_open(ctx):
    """S5: filepath.Join with a request value, opened without a containment check."""
    if not _REQ_VALUE.search(ctx.code):
        return
    lines = ctx.code_lines
    for line, _callee, args in _calls(ctx, r"\b(?:filepath|path)\.Join"):
        code = ",".join(a[0] for a in args)
        if not _from_request(ctx, code, line, ",".join(a[1] for a in args)):
            continue
        if _PATH_SAFE.search(_func_text(ctx, line)):
            continue
        if _FS_OPEN.search(lines[line - 1]):
            yield line, None
            continue
        m = _JOIN_ASSIGN.match(lines[line - 1])
        if m is None:
            continue
        use = re.compile(r"\b" + re.escape(m.group(1)) + r"\b")
        for j in range(line, min(len(lines), line + 15)):
            if _FS_OPEN.search(lines[j]) and use.search(lines[j]):
                yield line, None
                break


def check_client_filename(ctx):
    """S5: the client's file name decides where an upload is stored."""
    if not _HTTP_FILE.search(ctx.code):
        return
    for line, callee, args in _calls(ctx, r"\bos\.(?:Create|OpenFile|WriteFile)|\bfilepath\.Join|\bc\.SaveUploadedFile|\bc\.SaveFile"):
        code = ",".join(a[0] for a in args)
        if not _CLIENT_FILENAME.search(code) or _FILENAME_SAFE.search(code):
            continue
        if any(re.search(r"\bfilepath\.Join\s*\(", a[0]) for a in args):
            continue          # the nested Join is reported itself
        yield line, None


def check_archive_zipslip(ctx):
    """S5: a zip / tar extraction loop joins the entry name into a path with no check."""
    if not _ARCHIVE_IMPORT.search(ctx.code):
        return
    joins = None
    for first, a, b in _loops(ctx):
        head = ctx.nostr_lines[first - 1]
        body = ctx.code[a:b]
        if not (_ARCHIVE_LOOP.search(head) or re.search(r"\.Next\s*\(\s*\)", body)):
            continue
        if _ARCHIVE_SAFE.search(body) or _ARCHIVE_SAFE.search(_func_text(ctx, first)):
            continue
        names = set(_ENTRY_NAME_VAR.findall(body))
        if joins is None:
            joins = list(_calls(ctx, r"\b(?:filepath|path)\.Join"))
        lo, hi = ctx.line_of(a), ctx.line_of(b)
        for line, _callee, args in joins:
            if lo <= line <= hi and any(
                    _ENTRY_NAME.search(n) or n.strip() in names for _c, n in args[1:]):
                yield line, None
                break


def check_default_client(ctx):
    """P11: http.Get and friends, or http.DefaultClient without a deadline on the request."""
    if _DEFAULT_TIMEOUT_SET.search(ctx.code) or _BUILD_IGNORE.search(ctx.text):
        return
    for m in _DEFAULT_CLIENT_CALL.finditer(ctx.nostr):
        line = ctx.line_of(m.start())
        if ".Do" in m.group():
            body = _func_text(ctx, line)
            if _CTX_DEADLINE.search(body) or _REQ_WITH_CTX.search(body):
                continue
        yield line, None


def _literal_blocks(ctx, rx):
    """(line, body, text after it) of every composite literal that rx finds."""
    lines = ctx.code_lines
    for m in rx.finditer(ctx.nostr):
        close = _braces(ctx).get(m.start(1))
        if close is not None:
            last = ctx.line_of(close)
            yield ctx.line_of(m.start(1)), ctx.code[m.start(1):close + 1], "\n".join(lines[last:last + 6])


def check_http_client_no_timeout(ctx):
    """P11: an http.Client literal with no Timeout, in a file that sets no deadline either."""
    if _CTX_DEADLINE.search(ctx.code) or "ResponseHeaderTimeout" in ctx.code:
        return
    for line, body, after in _literal_blocks(ctx, _CLIENT_LIT):
        if not _TIMEOUT_FIELD.search(body) and not _ANY_TIMEOUT_SET.search(after):
            yield line, None


def check_ssrf(ctx):
    """S6: a URL from the request is fetched."""
    if not _REQ_VALUE.search(ctx.code):
        return
    for line, callee, args in _calls(
            ctx, r"\b(?:http|client|httpClient|hc|DefaultClient)\.(?:Get|Head|Post|PostForm|NewRequestWithContext|NewRequest)"):
        k = 2 if callee.endswith("WithContext") else 1 if callee.endswith("NewRequest") else 0
        if len(args) <= k:
            continue
        code, nostr = args[k]
        text, holes = _holes(code, nostr)
        if len(holes) != 1 or holes[0][0].strip() not in ("", "http://", "https://"):
            continue           # a fixed host in front of the value is not a free URL
        if not _from_request(ctx, code, line, nostr):
            continue
        body = _func_text(ctx, line)
        if _URL_GUARD.search(body) or _ALLOW_WORD.search(body):
            continue
        yield line, None


def check_open_redirect(ctx):
    """S15: a redirect target taken from the request."""
    if not _REQ_VALUE.search(ctx.code):
        return
    for line, callee, args in _calls(ctx, r"\bhttp\.Redirect|\b(?:c|ctx|ec|gc)\.Redirect"):
        k = 2 if callee.startswith("http") else 1
        if len(args) <= k:
            continue
        code, nostr = args[k]
        if _holes(code, nostr)[0].strip("\x00"):
            continue           # a literal part in front: "/login?next=" + x stays on this site
        if not _from_request(ctx, code, line, nostr):
            continue
        body = _func_text(ctx, line)
        if _REDIRECT_SAFE.search(body) or _ALLOW_WORD.search(body):
            continue
        yield line, None


def check_jwt_unverified(ctx):
    """S7: claims read from a token that nothing verifies."""
    for m in _JWT_UNSAFE.finditer(ctx.nostr):
        line = ctx.line_of(m.start())
        if "ParseUnverified" in m.group():
            rest = _func_text(ctx, line, "nostr")
            if _JWT_VERIFY.search(rest):
                continue       # reads kid or iss first, then verifies
        yield line, None


def check_jwt_no_valid_methods(ctx):
    """S7: golang-jwt Parse / ParseWithClaims with no algorithm pin."""
    if not _JWT_IMPORT.search(ctx.code) or _JWT_METHOD.search(ctx.code):
        return
    names = {"jwt"} | set(_JWT_ALIAS.findall(ctx.code)) | set(_JWT_PARSER_VAR.findall(ctx.nostr))
    for line, callee, args in _calls(ctx, r"\b\w+(?:\([^()\n]*\))?\.Parse(?:WithClaims)?"):
        root = re.match(r"\w+", callee).group()
        if (root in names or "Parser(" in callee) and len(args) >= 2:
            yield line, None


def check_math_rand_secret(ctx):
    """S10: math/rand output becomes a token, password, code, key, nonce or salt."""
    aliases = set(a or "rand" for a in _RAND_IMPORT.findall(ctx.code)) - {"_", "."}
    aliases = set("rand" if a == "import" else a for a in aliases)
    if not aliases:
        return
    for var, pkg in _RAND_SOURCE_VAR.findall(ctx.nostr):
        if pkg in aliases:
            aliases.add(var)
    lines = ctx.nostr_lines
    auth = _AUTH_FILE.search(ctx.code) is not None     # a bare "token" is also a progress or lexer id
    for i, ln in enumerate(lines):
        m = next((x for x in _RAND_METHOD.finditer(ln) if x.group(1) in aliases), None)
        if m is None:
            continue
        names = [n.split(".")[-1] for n in _ASSIGN_LEFT.findall(ln[:m.start()])]
        f = _func_at(ctx, i + 1)
        if f and ctx.line_of(f[2]) - ctx.line_of(f[1]) <= 15:
            names.append(_func_name(f[3]))
        if any(_SECRET_IDENT.search(n) and (n.lower() != "token" or auth) for n in names):
            yield i + 1, None


def check_password_hash(ctx):
    """S9: a password goes through a fast hash."""
    lines = ctx.nostr_lines
    hits = []
    for line, _callee, args in ctx.calls(r"\b(?:md5|sha1|sha256|sha512)\.Sum\w*", view="nostr"):
        if _PASSWORD_ARG.search(args):
            hits.append(line)
    hashes = set(_FAST_HASH_VAR.findall(ctx.nostr))
    if hashes:
        for line, callee, args in ctx.calls(r"\b\w+\.Write(?:String)?", view="nostr"):
            root = callee.split(".")[0]
            into = args.split(",")[0].strip() if root == "io" else root
            if into in hashes and _PASSWORD_ARG.search(args):
                hits.append(line)
    for line in sorted(set(hits)):
        f = _func_at(ctx, line)
        if (f and re.search(r"derive|kdf", _func_name(f[3]), re.I)) or re.search(r"kdf", ctx.rel):
            continue           # the inside of a key derivation function
        if not _REAL_KDF.search("\n".join(lines[max(0, line - 5):line + 4])):
            yield line, None


def _tells(ctx, a, b, n, hmac):
    """True when comparing a with b on line n answers "is this secret right?"."""
    ends = [x.split(".")[-1] for x in (a, b)]
    named = [e for e in ends if _COMPARE_IDENT.search(e)]
    if not hmac:               # public-key signatures and content hashes are not secret
        named = [e for e in named if not _MAC_IDENT.search(e)]
    if not named or any(re.search(r"^ext|extended|state$|^is[A-Z]|^has[A-Z]", x, re.I) for x in ends):
        return False
    if re.search(r"confirm|repeat|again|new", " ".join(ends), re.I) and re.search(r"pass", " ".join(ends), re.I):
        return False           # both come from the same form
    after = "\n".join(ctx.nostr_lines[n:n + 2])
    return re.search(re.escape(a) + r"\s*=\s*" + re.escape(b), after) is None   # change detection


def check_secret_compare(ctx):
    """S10: == / != / bytes.Equal on a secret instead of a constant-time comparison."""
    if _COMPARE_LEXER.search(ctx.code) or not _COMPARE_CONTEXT.search(ctx.code):
        return
    hmac = '"crypto/hmac"' in ctx.code or re.search(r"\bhmac\w*|webhook", ctx.code, re.I) is not None
    for i, ln in enumerate(ctx.nostr_lines):
        if "==" not in ln and "!=" not in ln:
            continue
        for m in _COMPARE_PLAIN.finditer(ln):
            a, b = m.group(1).split(".")[-1], m.group(2).split(".")[-1]
            if _CONSTISH.match(m.group(1)) or _CONSTISH.match(m.group(2)) or _CONSTISH.match(b):
                continue
            if a == b and "." in m.group(1) and "." in m.group(2) and not _WEB_IMPORT.search(ctx.code):
                continue
            if not _tells(ctx, m.group(1), m.group(2), i + 1, hmac):
                continue
            yield i + 1, None
            break
        else:
            m = _COMPARE_REQ.search(ctx.code_lines[i])
            if m and not _CONSTISH.match(m.group(1)):
                yield i + 1, None
    for line, _callee, args in ctx.calls(r"\bbytes\.Equal", view="nostr"):
        words = [w for a in args.split(",") for w in _WORD.findall(a.split("[")[0])[-1:]]
        if len(words) == 2 and "nil" not in words and _tells(ctx, words[0], words[1], line, hmac):
            yield line, None


def check_http_server_no_timeout(ctx):
    """S13: an HTTP server that never gives up on a slow client."""
    lines = ctx.nostr_lines
    local = set(re.findall(r"\b(\w+)\s*:?=\s*[\"`](?:localhost|127\.0\.0\.1|\[::1\]):", ctx.code))
    engines = set(_GIN_NEW.findall(ctx.nostr))
    for i, ln in enumerate(lines):
        if _LOOPBACK.search(ctx.code_lines[i]):
            continue
        m = _LISTEN.search(ln)
        if m and local & set(_WORD.findall(ln[m.end():])):
            continue
        if m:
            yield i + 1, "%s has no timeouts: slow clients hold connections for ever" % m.group()[:-1].strip()
            continue
        m = _GIN_RUN.search(ln) if engines else None
        if m and m.group(1) in engines:
            yield i + 1, "gin's Run starts a server without timeouts: slow clients hold connections for ever"
    for line, body, after in _literal_blocks(ctx, _SERVER_LIT):
        if (_HEADER_TIMEOUT_FIELD.search(body) or _HEADER_TIMEOUT_SET.search(after) or _LOOPBACK.search(body)
                or re.match(r"\{\s*\}", body)):
            continue
        yield line, None


def check_body_read(ctx):
    """S13: the request body is read or decoded with no cap in this file."""
    if not _HANDLER_FUNC.search(ctx.nostr) and not re.search(r"\*http\.Request\b", ctx.nostr):
        return
    if _BODY_CAP.search(ctx.code):
        return
    for line, _callee, args in ctx.calls(_BODY_READER):
        m = _BODY_ARG.match(args)
        if m is None:
            continue
        name = re.escape(m.group(1))
        body = _func_text(ctx, line, "nostr")
        if re.search(r"(?<![\w.])" + name + r"\s*,\s*\w+\s*:?=\s*[^\n]*\.(?:Get|Do|Post|Head|NewRequest\w*)\s*\(", body):
            continue           # `r` is a response, or a request this code sends
        yield line, None


def check_cors(ctx):
    """S15: any origin may read responses that carry the user's cookies."""
    if not _CRED_TRUE.search(ctx.code):
        return
    for m in _ORIGIN_FUNC_TRUE.finditer(ctx.code):
        yield ctx.line_of(m.start()), None
    for m in _ORIGIN_STAR_LIB.finditer(ctx.code):
        yield ctx.line_of(m.start()), None
    for line, _callee, args in _calls(ctx, r"\bHeader\(\)\.(?:Set|Add)|\b(?:c|ctx)\.(?:Header|Set)"):
        if len(args) < 2 or (_literal(*args[0]) or "").lower() != "access-control-allow-origin":
            continue
        code, nostr = args[1]
        if _literal(code, nostr) == "*":
            yield line, None
            continue
        body = _func_text(ctx, line)
        if _ORIGIN_GUARD.search(body):
            continue
        name = nostr.strip()
        if _ORIGIN_READ.search(code) or (
                re.match(r"^\w+$", name) and any(_ORIGIN_READ.search(c) for _l, c, _n in _assigned(ctx, name, line))):
            yield line, None


def check_cookie_flags(ctx):
    """S7: a session or auth cookie without HttpOnly or Secure."""
    for line, body, after in _literal_blocks(ctx, _COOKIE_LIT):
        if not _COOKIE_NAME.search(body) or _CSRF_NAME.search(body) or _COOKIE_DELETE.search(body):
            continue
        if "AddCookie" in ctx.nostr_lines[line - 1] or ".AddCookie(" in after or _FLAG_SET.search(after):
            continue           # a cookie this code sends, or flags that follow
        if _HTTPONLY_ON.search(body) and _SECURE_ON.search(body):
            continue
        yield line, None
    for line, _callee, args in _calls(ctx, r"\bc\.SetCookie"):
        if len(args) != 7 or not re.search(r"session|\bsid\b|token|auth|jwt", args[0][0], re.I):
            continue
        if re.search(r"[cx]srf", args[0][0], re.I) or args[2][0].strip().startswith("-"):
            continue
        if args[5][0].strip() == "false" or args[6][0].strip() == "false":
            yield line, None


def check_error_leak(ctx):
    """S16: the text of an internal error is sent with a 5xx status."""
    for line, _callee, args in ctx.calls(_JSON_REPLY):
        if _ERR_TEXT.search(args) and _STATUS_5XX.search(args):
            yield line, None


def _loop_depth_ends(ctx, line, loop_end):
    """True when the block that holds `line`, or one around it inside the loop, leaves the loop
    after this line: the loop body runs once, so nothing piles up."""
    lines = ctx.nostr_lines
    depth = 0
    for n in range(line, loop_end - 1):
        s = lines[n].strip()
        if s.startswith("}"):
            depth = min(depth, depth - s.count("}") + s.count("{"))
            continue
        if depth <= 0 and _ENDS_LOOP.match(s):
            return True
        if depth <= 0 and s.startswith(("case ", "default:")):
            return False
        depth += s.count("{") - s.count("}")
    return False


def check_defer_in_loop(ctx):
    """P4: a deferred call per iteration, all kept until the function returns."""
    seen = set()
    for first, a, b in _loops(ctx):
        lits = None
        lo, hi = ctx.line_of(a), ctx.line_of(b)
        for n in range(lo + 1, hi):
            if n in seen or not _DEFER.match(ctx.nostr_lines[n - 1]):
                continue
            pos = _starts(ctx)[n - 1]
            if lits is None:
                lits = _closures(ctx, a, b)
            if any(x < pos < y for x, y in lits) or _loop_depth_ends(ctx, n, hi):
                continue
            seen.add(n)
            kept = _KEPT.match(ctx.nostr_lines[n - 1])
            if kept and re.search(r"=\s*(?:append\([^()\n]*,\s*)?" + kept.group(1) + r"\s*\)?\s*$", ctx.nostr[pos:b], re.M):
                continue       # the resource outlives the iteration on purpose
            yield n, None


def check_string_concat_in_loop(ctx):
    """P4: a string built up with += over a collection."""
    if _BUILD_IGNORE.search(ctx.text):
        return
    seen = set()
    for first, a, b in _loops(ctx):
        if "+=" not in ctx.nostr[a:b]:
            continue
        head = ctx.nostr_lines[first - 1]
        if not re.search(r"\brange\b|<=?\s*len\s*\(", head):
            continue
        f = _func_at(ctx, first)
        if f is None or re.search(r"String$|^dump|^debug|^usage", _func_name(f[3])):
            continue
        strings = set(x or y for x, y in _STR_DECL.findall(ctx.nostr[f[1]:a]))
        local = set(w for t in _LOOP_DECL.findall(head + "\n" + ctx.nostr[a:b]) for w in t if w)
        for n in range(ctx.line_of(a) + 1, ctx.line_of(b)):
            m = _PLUS_EQ.match(ctx.nostr_lines[n - 1])
            if m is None or m.group(1) in local or (f[0], m.group(1)) in seen:
                continue
            plain = re.match(r"^\w+$", m.group(2).strip()) and m.group(2).strip() in _WORD.findall(head) and not re.search(
                r"\+=\s*[\"`]", ctx.nostr[a:b])
            if m.group(1) in strings and (plain or _BUILDS_TEXT.search(ctx.code_lines[n - 1])):
                seen.add((f[0], m.group(1)))
                yield n, None


def check_db_query_in_loop(ctx):
    """P6: one statement per element of a collection."""
    if not _DB_IMPORT.search(ctx.code):
        return
    seen = set()
    for first, a, b in _loops(ctx):
        head = ctx.nostr_lines[first - 1]
        if "range" not in head or _NOT_PER_ITEM_LOOP.search(head) or re.search(r"\brange\s+(?:\[\]\w+\{|\d)", head):
            continue
        for m in _DB_CALL.finditer(ctx.nostr, a, b):
            n = ctx.line_of(m.start())
            if n in seen or _MAP_LIKE.match(m.group()):
                continue
            seen.add(n)
            yield n, None


def check_rows_not_closed(ctx):
    """P7: rows that this function neither closes nor hands on."""
    if not _ROWS_IMPORT.search(ctx.code):
        return
    for m in _ROWS.finditer(ctx.nostr):
        line = ctx.line_of(m.start())
        f = _func_at(ctx, line)
        if f is None:
            continue
        var = re.escape(m.group(1))
        rest = ctx.nostr[m.end():f[2]]
        if re.search(r"\b" + var + r"\.Close\b|\breturn\b[^\n]*\b" + var + r"\b(?!\.)|[(,{:]\s*" + var + r"\s*[,)}]|=\s*" + var + r"\s*$",
                     rest, re.M):
            continue
        yield line, None


def check_goroutine_in_loop(ctx):
    """P9: one goroutine per element of a slice, with nothing that limits them."""
    seen = set()
    for first, a, b in _loops(ctx):
        m = _RANGE_EXPR.search(ctx.nostr_lines[first - 1])
        if m is None:
            continue
        over = m.group(1).strip()
        if not _RANGE_DATA.match(over) or _SMALL_SET.match(over.split(".")[-1]) or _is_number(ctx, over, first):
            continue
        body = _func_text(ctx, first, "nostr")
        if _GO_BOUND.search(body) or re.search(r"\b" + re.escape(over) + r"\s*(?::=|=)\s*(?:\[\]\w+\{|make\s*\(\s*chan)", body):
            continue
        if re.search(r"\b" + re.escape(over) + r"\s+(?:<-\s*)?chan\b", body):
            continue
        for n in range(ctx.line_of(a) + 1, ctx.line_of(b)):
            if n not in seen and _GO_STMT.match(ctx.nostr_lines[n - 1]):
                if re.search(r"^\s*(?:\w+\s*:?=\s*)?<-\s*\w", "\n".join(ctx.nostr_lines[n:n + 2]), re.M):
                    break      # started one at a time: the loop waits for it
                seen.add(n)
                yield n, None
                break


def check_sleep_in_handler(ctx):
    """P9: time.Sleep while a request waits."""
    seen = set()
    for m in re.finditer(r"\bfunc\b[^\n{]{0,200}", ctx.nostr):
        if not _HANDLER_FUNC.search(m.group()):
            continue
        b = _block_from(ctx, m.start())
        if b is None:
            continue
        inner = [x for x in _closures(ctx, b[0], b[1])
                 if re.search(r"\bgo\s+func\s*\([^{}\n]*$", ctx.nostr[max(0, x[0] - 120):x[0]])]
        for s in re.finditer(r"\btime\.Sleep\s*\(", ctx.nostr[b[0]:b[1]]):
            pos = b[0] + s.start()
            n = ctx.line_of(pos)
            if n not in seen and not any(x < pos < y for x, y in inner):
                seen.add(n)
                yield n, None


def check_skip_verify(ctx):
    """S10: InsecureSkipVerify with no custom verification next to it."""
    if "x509.VerifyOptions" in ctx.nostr:
        return                 # the file verifies the chain itself
    for m in re.finditer(r"\bInsecureSkipVerify\s*[:=]\s*true\b", ctx.nostr):
        line = ctx.line_of(m.start())
        if re.search(r"\bif\s+[^\n]*(?:insecure|skip|noverify)", "\n".join(ctx.code_lines[max(0, line - 6):line]), re.I):
            continue           # an explicit setting, like InsecureSkipVerify: cfg.Insecure
        if not re.search(r"\bVerify(?:PeerCertificate|Connection)\s*[:=]", _func_text(ctx, line, "nostr")):
            yield line, None


def check_world_writable(ctx):
    """S19: a mode that lets every local user write."""
    for line, callee, args in _calls(ctx, r"\bos\.(?:MkdirAll|Mkdir|WriteFile|OpenFile|Chmod)|\bioutil\.WriteFile"):
        if not _WIDE_MODE.match(args[-1][0].strip()):
            continue
        if "os.RemoveAll" in ctx.code and callee.endswith("Chmod"):
            continue           # opens up a scratch tree so that it can be deleted
        # The umask trims every call but Chmod, so those count only for sensitive targets.
        if callee.endswith("Chmod") and "IsDir()" in "\n".join(ctx.code_lines[max(0, line - 4):line]):
            continue
        if callee.endswith("Chmod") or _SENSITIVE_PATH.search(args[0][0]):
            yield line, None
    for m in re.finditer(r"\b(?:syscall|unix)\.Umask\s*\(\s*0+\s*\)", ctx.nostr):
        yield ctx.line_of(m.start()), None


def check_pprof(ctx):
    """S19: pprof handlers on the default mux that this file serves on a public address."""
    if not re.search(r'_[ \t]+"net/http/pprof"', ctx.code):
        return
    for line, _callee, args in _calls(ctx, r"\bhttp\.ListenAndServe(?:TLS)?"):
        if args[-1][0].strip() not in ("nil", "http.DefaultServeMux") or _LOOPBACK.search(args[0][0]):
            continue
        if re.search(r"pprof|debug|admin|internal", args[0][0], re.I):
            continue           # a separate debug address that the operator sets
        yield line, None


RULES = [
    # ---------------------------------------------------------------- S1 ---
    {
        "id": "go-sql-string-build",
        "rule": "S1",
        "level": "fix",
        "langs": ["go"],
        "check": check_sql_build,
        "message": "SQL text built with a value spliced in (Sprintf or +): SQL injection",
        "fix": "bind it: db.QueryContext(ctx, \"SELECT ... WHERE id = $1\", id) (? for MySQL / SQLite / GORM); IN lists as = ANY($1) or sqlx.In",
        "ref": REF,
        "bad": [
            'import (\n\t"context"\n\t"database/sql"\n\t"fmt"\n)\nfunc f(ctx context.Context, db *sql.DB, status string) {\n\tdb.QueryContext(ctx, fmt.Sprintf("SELECT id FROM orders WHERE status = \'%s\'", status))\n}\n',
            'import (\n\t"database/sql"\n)\nfunc f(db *sql.DB, email string) {\n\tdb.QueryRow("SELECT id FROM users WHERE email = \'" + email + "\'")\n}\n',
            'import (\n\t"fmt"\n\t"gorm.io/gorm"\n)\nfunc f(db *gorm.DB, name string) {\n\tdb.Where(fmt.Sprintf("name = \'%s\'", name)).Find(&users)\n}\n',
            'import "database/sql"\nfunc find(db *sql.DB, email string) (*sql.Rows, error) {\n\tquery := fmt.Sprintf("SELECT id FROM users WHERE email = \'%s\'", email)\n\treturn db.Query(query)\n}\n',
            'import "github.com/jackc/pgx/v5/pgxpool"\nfunc (r *Repo) find(ctx context.Context, name string) (pgx.Rows, error) {\n\treturn r.pool.Query(ctx, fmt.Sprintf(\n\t\t"SELECT id FROM users WHERE name = \'%s\'",\n\t\tname,\n\t))\n}\n',
            'import "github.com/jmoiron/sqlx"\nfunc list(ctx context.Context, db *sqlx.DB, filter, q string) error {\n\tsql := "SELECT id FROM items WHERE 1=1"\n\tif filter != "" {\n\t\tsql += " AND name LIKE \'%" + filter + "%\'"\n\t}\n\treturn db.SelectContext(ctx, &out, sql)\n}\n',
            'import "gorm.io/gorm"\nfunc find(db *gorm.DB, c *gin.Context) {\n\tdb.Raw("SELECT * FROM users WHERE role = " + c.Query("role")).Scan(&users)\n}\n',
        ],
        "good": [
            'import (\n\t"context"\n\t"database/sql"\n)\nfunc f(ctx context.Context, db *sql.DB, status string) {\n\tdb.QueryContext(ctx, "SELECT id FROM orders WHERE status = $1", status)\n}\n',
            'import (\n\t"context"\n\t"database/sql"\n)\nvar orderSorts = map[string]string{"created": "created_at"}\nfunc f(ctx context.Context, db *sql.DB, sortKey string) {\n\tcol, ok := orderSorts[sortKey]\n\tif !ok { return }\n\tdb.QueryContext(ctx, "SELECT id FROM orders ORDER BY " + col + " DESC")\n}\n',
            'import "database/sql"\nfunc f(db *sql.DB, id int) {\n\tdb.Query("SELECT id " +\n\t\t"FROM orders WHERE id = $1", id)\n}\n',
            'import "database/sql"\nconst userCols = `id, name, email`\nfunc (d *DB) User(id int64) *sql.Row {\n\treturn d.QueryRow(`SELECT `+userCols+` FROM users WHERE id=$1`, id)\n}\n',
            'import "database/sql"\nfunc load(db *sql.DB, ids []any) (*sql.Rows, error) {\n\tplaceholders := strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")\n\treturn db.Query(fmt.Sprintf("SELECT id FROM users WHERE id IN (%s)", placeholders), ids...)\n}\n',
            'import "database/sql"\nfunc list(db *sql.DB, where []string, args []any) (*sql.Rows, error) {\n\tn := len(args)\n\tq := "SELECT id FROM items WHERE " + strings.Join(where, " AND ") + fmt.Sprintf(" AND owner = $%d LIMIT %d", n+1, 50)\n\treturn db.Query(q, args...)\n}\n',
            'import "gorm.io/gorm"\nfunc find(db *gorm.DB, name string) {\n\tdb.Where("name LIKE ?", "%"+name+"%").Find(&users)\n}\n',
            'import "database/sql"\nfunc log(db *sql.DB, table string, id int64) {\n\tslog.Error("SELECT failed FROM " + table + " WHERE id = \'" + key + "\'")\n\tdb.Exec("DELETE FROM jobs WHERE id = " + strconv.FormatInt(id, 10))\n}\n',
            'import "database/sql"\nfunc mark(tx *sql.Tx, items []int64) error {\n\tvar ids []string\n\tvar args []any\n\tfor _, it := range items {\n\t\targs = append(args, it)\n\t\tids = append(ids, fmt.Sprintf("$%d", len(args)))\n\t}\n\t_, err := tx.Exec(`UPDATE events SET done=true WHERE id IN (`+strings.Join(ids, ",")+`)`, args...)\n\treturn err\n}\n',
        ],
    },
    {
        "id": "go-sql-dynamic-order",
        "rule": "S1",
        "level": "check",
        "langs": ["go"],
        "check": check_sql_order,
        "message": "Sort column or direction from a variable is spliced into SQL and this function has no allowlist",
        "fix": "look the column up: col, ok := sortColumns[key]; if !ok { 400 }; map the direction to the literals \"ASC\" / \"DESC\"",
        "ref": REF,
        "bad": [
            'import "database/sql"\nfunc list(db *sql.DB, sortBy string) (*sql.Rows, error) {\n\treturn db.Query("SELECT id FROM orders ORDER BY " + sortBy)\n}\n',
            'import "gorm.io/gorm"\nfunc list(db *gorm.DB, c *gin.Context) {\n\tdb.Order(c.Query("sort")).Limit(20).Find(&orders)\n}\n',
            'import "database/sql"\nfunc list(db *sql.DB, sort, dir string) (*sql.Rows, error) {\n\tq := fmt.Sprintf("SELECT id FROM orders ORDER BY %s %s LIMIT 20", sort, dir)\n\treturn db.Query(q)\n}\n',
        ],
        "good": [
            'import "database/sql"\nvar sortColumns = map[string]string{"created": "created_at"}\nfunc list(db *sql.DB, sortKey string) (*sql.Rows, error) {\n\tcol, ok := sortColumns[sortKey]\n\tif !ok {\n\t\treturn nil, ErrBadSort\n\t}\n\treturn db.Query("SELECT id FROM orders ORDER BY " + col + " DESC")\n}\n',
            'import "gorm.io/gorm"\nfunc list(db *gorm.DB) {\n\tdb.Order("created_at DESC").Limit(20).Find(&orders)\n}\n',
            'import "database/sql"\nfunc list(db *sql.DB, sort string) (*sql.Rows, error) {\n\torder := "id"\n\tswitch sort {\n\tcase "name":\n\t\torder = "name"\n\t}\n\treturn db.Query("SELECT id FROM orders ORDER BY " + order)\n}\n',
            'import "database/sql"\nfunc (d *DB) list(f Filter) (*sql.Rows, error) {\n\treturn d.Query("SELECT id FROM findings ORDER BY " + f.orderBy())\n}\n',
            'import "database/sql"\nfunc (d *DB) list(f Filter) (*sql.Rows, error) {\n\tcol := sortColumns[f.Sort]\n\tif col == "" {\n\t\tcol = "ts"\n\t}\n\treturn d.Query("SELECT id FROM findings ORDER BY " + col)\n}\n',
        ],
    },
    {
        "id": "go-exec-shell",
        "rule": "S1",
        "level": "fix",
        "langs": ["go"],
        "check": check_exec_shell,
        "message": "Shell command line built from a value (exec.Command of a shell): command injection",
        "fix": "run the program itself, one element per argument: exec.CommandContext(ctx, \"/usr/bin/gzip\", \"--\", path)",
        "ref": REF,
        "bad": [
            'import "os/exec"\nfunc run(name string) error {\n\treturn exec.Command("sh", "-c", "gzip --keep " + name).Run()\n}\n',
            'import (\n\t"context"\n\t"fmt"\n\t"os/exec"\n)\nfunc run(ctx context.Context, host string) error {\n\treturn exec.CommandContext(ctx, "bash", "-c", fmt.Sprintf("ping -c 1 %s", host)).Run()\n}\n',
            'import "os/exec"\nfunc run(ctx context.Context, script string) ([]byte, error) {\n\tcmd := exec.CommandContext(\n\t\tctx,\n\t\t"/bin/bash", "-lc",\n\t\tscript,\n\t)\n\treturn cmd.CombinedOutput()\n}\n',
            'import "os/exec"\nfunc run(dir string) error {\n\tc := exec.Command("sh", "-ec", fmt.Sprintf(`cd %s && make`, dir))\n\treturn c.Run()\n}\n',
            'import "os/exec"\nfunc ping(host string) error {\n\treturn exec.Command("cmd", "/C", "ping "+host).Run()\n}\n',
        ],
        "good": [
            'import (\n\t"context"\n\t"os/exec"\n)\nfunc run(ctx context.Context, path string) error {\n\treturn exec.CommandContext(ctx, "/usr/bin/gzip", "--keep", "--", path).Run()\n}\n',
            'import "os/exec"\nfunc run() error {\n\treturn exec.Command("sh", "-c", "echo ready").Run()\n}\n',
            'import "os/exec"\nconst probeArg = "--probe"\nfunc probe(ctx context.Context, self string) *exec.Cmd {\n\treturn exec.CommandContext(ctx, "bash", "-c", `exec "$0" `+probeArg, self)\n}\n',
            'import "os/exec"\nfunc run(file string) error {\n\t// never exec.Command("sh", "-c", file)\n\treturn exec.Command("bash", file).Run()\n}\n',
            'import "os/exec"\nfunc run(n int) error {\n\treturn exec.Command("sh", "-c", fmt.Sprintf("sleep %d; echo done", n)).Run()\n}\n',
        ],
    },
    # ---------------------------------------------------------------- S3 ---
    {
        "id": "go-template-unsafe-cast",
        "rule": "S3",
        "level": "check",
        "langs": ["go"],
        "check": check_template_cast,
        "message": "template.HTML / JS / URL conversion of a non-literal switches escaping off: XSS if the value has user data",
        "fix": "pass the plain string so html/template escapes it; clean rich text first: template.HTML(bluemonday.UGCPolicy().Sanitize(s))",
        "ref": REF,
        "bad": [
            'import "html/template"\nfunc render(comment string) template.HTML {\n\treturn template.HTML(comment)\n}\n',
            'import "html/template"\nfunc attrs(u string) template.URL {\n\treturn template.URL(u)\n}\n',
            'import "html/template"\nvar funcs = template.FuncMap{\n\t"safe": func(s string) template.HTML { return template.HTML(s) },\n}\n',
            'import "html/template"\nfunc link(u User) template.HTML {\n\treturn template.HTML(fmt.Sprintf("<a href=%q>%s</a>", u.URL, u.Name))\n}\n',
            'import "html/template"\nfunc page(p Post) map[string]any {\n\treturn map[string]any{\n\t\t"Body": template.HTML("<div>" + p.Body + "</div>"),\n\t}\n}\n',
        ],
        "good": [
            'import "html/template"\nfunc badge() template.HTML {\n\treturn template.HTML("<span class=badge>OK</span>")\n}\n',
            'import "html/template"\nfunc render(p *bluemonday.Policy, comment string) template.HTML {\n\treturn template.HTML(p.Sanitize(comment))\n}\n',
            'import "html/template"\nfunc note(name string) template.HTML {\n\treturn template.HTML(fmt.Sprintf("<b>%s</b>", html.EscapeString(name)))\n}\n',
            'import "html/template"\nfunc pct(v float64) template.HTML {\n\treturn template.HTML(fmt.Sprintf("<i>%.1f</i>", v))\n}\n',
            'import "html/template"\nvar page = template.Must(template.New("p").Parse("<p>{{.}}</p>"))\n',
            'import ("bytes"; "html/template")\nfunc render(v any) (template.HTML, error) {\n\tvar buf bytes.Buffer\n\tif err := tmpl.Execute(&buf, v); err != nil {\n\t\treturn "", err\n\t}\n\treturn template.HTML(buf.String()), nil\n}\n',
        ],
    },
    {
        "id": "go-text-template-http",
        "rule": "S3",
        "level": "check",
        "langs": ["go"],
        "check": check_text_template_http,
        "message": "text/template is executed into an http.ResponseWriter: it does not escape HTML",
        "fix": "import \"html/template\" for HTML responses so values are escaped per HTML, attribute, JS and URL context",
        "ref": REF,
        "bad": [
            'package web\nimport (\n\t"net/http"\n\t"text/template"\n)\nfunc handler(w http.ResponseWriter, r *http.Request) {\n\tt := template.Must(template.New("p").Parse("<p>{{.}}</p>"))\n\tt.Execute(w, r.URL.Query().Get("q"))\n}\n',
            'package web\nimport (\n\t"net/http"\n\t"text/template"\n)\nfunc page(w http.ResponseWriter, r *http.Request) {\n\ttmpl.ExecuteTemplate(w, "home", data)\n}\n',
            'package web\nimport (\n\t"net/http"\n\ttpl "text/template"\n)\nfunc (s *Server) home(rw http.ResponseWriter, r *http.Request) {\n\tif err := s.tmpl.ExecuteTemplate(rw, "home.html", s.data(r)); err != nil {\n\t\treturn\n\t}\n}\n',
        ],
        "good": [
            'package web\nimport (\n\t"html/template"\n\t"net/http"\n)\nfunc handler(w http.ResponseWriter, r *http.Request) {\n\tt := template.Must(template.New("p").Parse("<p>{{.}}</p>"))\n\tt.Execute(w, r.URL.Query().Get("q"))\n}\n',
            'package web\nimport (\n\t"net/http"\n\t"text/template"\n)\nfunc handler(w http.ResponseWriter, r *http.Request) {\n\tw.Header().Set("Content-Type", "text/plain; charset=utf-8")\n\ttmpl.Execute(w, data)\n}\n',
            'package web\nimport (\n\t"bytes"\n\t"net/http"\n\t"text/template"\n)\nfunc config(w http.ResponseWriter, r *http.Request) {\n\tvar buf bytes.Buffer\n\t_ = nginxConf.Execute(&buf, vhost)\n\treload(buf.Bytes())\n\tw.WriteHeader(http.StatusNoContent)\n}\n',
        ],
    },
    {
        "id": "go-html-from-request",
        "rule": "S3",
        "level": "check",
        "langs": ["go"],
        "check": check_html_format,
        "message": "Request input is written into an HTML response without escaping: reflected XSS",
        "fix": "render with html/template, or wrap the value in html.EscapeString(v); plain text needs Content-Type: text/plain",
        "ref": REF,
        "bad": [
            'import "net/http"\nfunc hello(w http.ResponseWriter, r *http.Request) {\n\tname := r.URL.Query().Get("name")\n\tfmt.Fprintf(w, "<h1>Hello %s</h1>", name)\n}\n',
            'import "net/http"\nfunc search(w http.ResponseWriter, r *http.Request) {\n\tw.Write([]byte("<p>No results for " + r.FormValue("q") + "</p>"))\n}\n',
            'import "net/http"\nfunc search(w http.ResponseWriter, r *http.Request) {\n\tq := r.FormValue("q")\n\tio.WriteString(w,\n\t\t"<title>"+q+"</title>")\n}\n',
        ],
        "good": [
            'import "net/http"\nfunc hello(w http.ResponseWriter, r *http.Request) {\n\tname := r.URL.Query().Get("name")\n\tfmt.Fprintf(w, "<h1>Hello %s</h1>", html.EscapeString(name))\n}\n',
            'import "net/http"\nfunc hello(w http.ResponseWriter, r *http.Request) {\n\tid := r.PathValue("id")\n\tfmt.Fprintf(w, "order %s is ready", id)\n}\n',
            'import "net/http"\nfunc hello(w http.ResponseWriter, r *http.Request) {\n\tid := r.PathValue("id")\n\tslog.Info("page", "id", id)\n\tfmt.Fprintf(w, "<p>%d orders</p>", count)\n}\n',
        ],
    },
    # ---------------------------------------------------------------- S5 ---
    {
        "id": "go-path-dotdot-check",
        "rule": "S5",
        "level": "check",
        "langs": ["go"],
        "check": check_dotdot,
        "message": "strings.Contains(x, \"..\") is the only path check: symlinks get through, so do absolute paths without Join",
        "fix": "open through root, err := os.OpenRoot(base) and root.Open(name) (Go 1.24+); at least require filepath.IsLocal(name)",
        "ref": REF,
        "bad": [
            'import ("os"; "path/filepath"; "strings")\nfunc open(base, name string) (*os.File, error) {\n\tif strings.Contains(name, "..") { return nil, os.ErrPermission }\n\treturn os.Open(filepath.Join(base, name))\n}\n',
            'import ("net/http"; "strings")\nfunc dl(w http.ResponseWriter, r *http.Request) {\n\tp := r.URL.Query().Get("file")\n\tif strings.Contains(p, "..") { http.Error(w, "bad", 400); return }\n\thttp.ServeFile(w, r, p)\n}\n',
            'import ("os"; "path/filepath"; "strings")\nfunc (s *Store) Read(key string) ([]byte, error) {\n\tif key == "" || strings.Contains(key, `..`) {\n\t\treturn nil, ErrBadKey\n\t}\n\tp := filepath.Join(s.dir, key)\n\treturn os.ReadFile(p)\n}\n',
        ],
        "good": [
            'import "os"\nfunc open(root *os.Root, name string) (*os.File, error) {\n\treturn root.Open(name)\n}\n',
            'import ("os"; "path/filepath")\nfunc check(name string) bool {\n\treturn filepath.IsLocal(name)\n}\n',
            'import "strings"\nfunc expands(s string) bool {\n\treturn strings.Contains(s, ",") || strings.Contains(s, "..")\n}\n',
            'import ("os"; "path/filepath"; "strings")\nfunc read(base, name string) ([]byte, error) {\n\tif strings.Contains(name, "..") || !filepath.IsLocal(name) {\n\t\treturn nil, os.ErrPermission\n\t}\n\treturn os.ReadFile(filepath.Join(base, name))\n}\n',
            'import ("os"; "strings")\nfunc load(name string) ([]byte, error) {\n\tif strings.Contains(name, "...") {\n\t\treturn nil, nil\n\t}\n\treturn os.ReadFile("a.txt")\n}\n',
            'import ("os"; "path/filepath"; "strings")\nfunc load(dir, v string) ([]byte, error) {\n\tif strings.Contains(v, "/") || strings.Contains(v, `\\`) || strings.Contains(v, "..") {\n\t\treturn nil, errBadVersion\n\t}\n\treturn os.ReadFile(filepath.Join(dir, v))\n}\n',
        ],
    },
    {
        "id": "go-filepath-join-open",
        "rule": "S5",
        "level": "check",
        "langs": ["go"],
        "check": check_filepath_join_open,
        "message": "A path built from request input is opened without a containment check: path traversal",
        "fix": "open through os.OpenRoot(base) + root.Open(name) (Go 1.24+), or validate with filepath.IsLocal before opening",
        "ref": REF,
        "bad": [
            'import ("net/http"; "os"; "path/filepath")\nfunc dl(w http.ResponseWriter, r *http.Request) {\n\tname := r.URL.Query().Get("file")\n\tp := filepath.Join("/srv/uploads", name)\n\tdata, _ := os.ReadFile(p)\n\tw.Write(data)\n}\n',
            'import ("net/http"; "path/filepath")\nfunc dl(w http.ResponseWriter, r *http.Request) {\n\thttp.ServeFile(w, r, filepath.Join("/srv/public", r.PathValue("name")))\n}\n',
            'import ("net/http"; "os"; "path/filepath"; "github.com/go-chi/chi/v5")\nfunc (s *Server) get(w http.ResponseWriter, r *http.Request) {\n\tname := chi.URLParam(r, "name")\n\tfull := filepath.Join(\n\t\ts.root, name)\n\tf, err := os.Open(full)\n}\n',
            'import ("path/filepath"; "github.com/gin-gonic/gin")\nfunc get(c *gin.Context) {\n\tc.File(filepath.Join("./uploads", c.Param("name")))\n}\n',
            'import ("net/http"; "os"; "path/filepath"; "github.com/gorilla/mux")\nfunc get(w http.ResponseWriter, r *http.Request) {\n\tvars := mux.Vars(r)\n\tpath := filepath.Join(root, vars["file"])\n\thttp.ServeFile(w, r, path)\n}\n',
        ],
        "good": [
            'import ("net/http"; "os")\nfunc dl(root *os.Root, w http.ResponseWriter, r *http.Request) {\n\tf, err := root.Open(r.PathValue("name"))\n\t_ = f; _ = err\n}\n',
            'import ("net/http"; "os"; "path/filepath")\nfunc dl(w http.ResponseWriter, r *http.Request) {\n\tname := r.URL.Query().Get("file")\n\tif !filepath.IsLocal(name) { http.Error(w, "bad", 400); return }\n\t_, _ = os.ReadFile(filepath.Join("/srv/uploads", name))\n}\n',
            'import ("net/http"; "os"; "path/filepath")\nfunc get(w http.ResponseWriter, r *http.Request) {\n\tlang := r.URL.Query().Get("lang")\n\tslog.Info("export", "lang", lang)\n\tf, err := os.Open(filepath.Join(cfg.Dir, "report.csv"))\n}\n',
            'import ("net/http"; "os"; "path/filepath")\nfunc get(w http.ResponseWriter, r *http.Request) {\n\tid, err := strconv.ParseInt(r.PathValue("id"), 10, 64)\n\tdata, err := os.ReadFile(filepath.Join(dir, strconv.FormatInt(id, 10)+".json"))\n}\n',
        ],
    },
    {
        "id": "go-upload-client-filename",
        "rule": "S5",
        "level": "check",
        "langs": ["go"],
        "check": check_client_filename,
        "message": "The client's upload file name is used in a path: path traversal, overwritten files",
        "fix": "name it yourself: rand.Text() (Go 1.24+) or a UUID plus an extension chosen from http.DetectContentType; keep the original in the DB",
        "ref": REF,
        "bad": [
            'import ("net/http"; "os"; "path/filepath")\nfunc upload(w http.ResponseWriter, r *http.Request) {\n\tfile, header, err := r.FormFile("file")\n\tdst, err := os.Create(filepath.Join("./uploads", header.Filename))\n\tio.Copy(dst, file)\n}\n',
            'import "github.com/gin-gonic/gin"\nfunc upload(c *gin.Context) {\n\tfile, _ := c.FormFile("file")\n\tc.SaveUploadedFile(file, "./uploads/"+file.Filename)\n}\n',
            'import ("net/http"; "path/filepath")\nfunc save(w http.ResponseWriter, fh *multipart.FileHeader) {\n\tdst := filepath.Join(uploadDir, filepath.Base(fh.Filename))\n\tstore(dst)\n}\n',
        ],
        "good": [
            'import ("net/http"; "path/filepath")\nfunc save(w http.ResponseWriter, fh *multipart.FileHeader) {\n\tdst := filepath.Join(uploadDir, uuid.NewString()+filepath.Ext(fh.Filename))\n\tstore(dst)\n}\n',
            'import ("net/http"; "os"; "path/filepath")\nfunc save(w http.ResponseWriter, fh *multipart.FileHeader) {\n\tslog.Info("upload", "name", fh.Filename)\n\tdst, err := os.Create(filepath.Join(uploadDir, rand.Text()))\n}\n',
        ],
    },
    {
        "id": "go-archive-zipslip",
        "rule": "S5",
        "level": "check",
        "langs": ["go"],
        "check": check_archive_zipslip,
        "message": "Archive entry name joined into a path with no containment check: zip slip",
        "fix": "skip entries unless filepath.IsLocal(f.Name) and f.Mode().IsRegular(); cap bytes with io.CopyN; write through os.OpenRoot(dest)",
        "ref": REF,
        "bad": [
            'import ("archive/zip"; "os"; "path/filepath")\nfunc unzip(zr *zip.Reader, dest string) {\n\tfor _, f := range zr.File {\n\t\tout := filepath.Join(dest, f.Name)\n\t\t_, _ = os.Create(out)\n\t}\n}\n',
            'import ("archive/tar"; "os"; "path/filepath")\nfunc untar(tr *tar.Reader, dest string) {\n\tfor {\n\t\thdr, err := tr.Next()\n\t\tif err != nil { break }\n\t\ttarget := filepath.Join(dest, hdr.Name)\n\t\t_, _ = os.Create(target)\n\t}\n}\n',
            'import ("archive/zip"; "os"; "path/filepath")\nfunc extract(src, dest string) error {\n\tr, err := zip.OpenReader(src)\n\tfor _, file := range r.File {\n\t\tname := filepath.Clean(file.Name)\n\t\tpath := filepath.Join(dest, name)\n\t\tif err := writeEntry(path, file); err != nil {\n\t\t\treturn err\n\t\t}\n\t}\n\treturn nil\n}\n',
            'import ("archive/tar"; "io"; "path/filepath")\nfunc untar(tr *tar.Reader, dest string) error {\n\tfor {\n\t\theader, err := tr.Next()\n\t\tif err == io.EOF {\n\t\t\treturn nil\n\t\t}\n\t\tif err := write(filepath.Join(dest, header.Name), tr); err != nil {\n\t\t\treturn err\n\t\t}\n\t}\n}\n',
        ],
        "good": [
            'import ("archive/zip"; "os"; "path/filepath")\nfunc unzip(zr *zip.Reader, root *os.Root) {\n\tfor _, f := range zr.File {\n\t\tif !filepath.IsLocal(f.Name) { continue }\n\t\t_, _ = root.Create(f.Name)\n\t}\n}\n',
            'import ("archive/tar"; "os"; "path/filepath"; "strings")\nfunc untar(tr *tar.Reader, dest string) {\n\tfor {\n\t\thdr, err := tr.Next()\n\t\tif err != nil { break }\n\t\ttarget := filepath.Join(dest, hdr.Name)\n\t\tif !strings.HasPrefix(target, dest + string(os.PathSeparator)) { continue }\n\t\t_, _ = os.Create(target)\n\t}\n}\n',
            'import ("archive/zip"; "os"; "path/filepath")\nfunc pack(zw *zip.Writer, dir string) error {\n\tentries, err := os.ReadDir(dir)\n\tfor _, entry := range entries {\n\t\tif err := add(zw, filepath.Join(dir, entry.Name())); err != nil {\n\t\t\treturn err\n\t\t}\n\t}\n\treturn nil\n}\n',
            'import ("archive/zip"; "path/filepath")\nfunc pack(zw *zip.Writer, dir string, files []Item) error {\n\tfor _, f := range files {\n\t\tif err := add(zw, filepath.Join(dir, f.Name)); err != nil {\n\t\t\treturn err\n\t\t}\n\t}\n\treturn nil\n}\n',
            'import ("archive/zip"; "path/filepath")\nfunc unzip(z *zip.Reader, dir string) error {\n\tif err := checkZip(z); err != nil {\n\t\treturn err\n\t}\n\tfor _, zf := range z.File {\n\t\tif err := write(filepath.Join(dir, zf.Name), zf); err != nil {\n\t\t\treturn err\n\t\t}\n\t}\n\treturn nil\n}\n',
        ],
    },
    # --------------------------------------------------------------- P11 ---
    {
        "id": "go-http-default-client",
        "rule": "P11",
        "level": "fix",
        "langs": ["go"],
        "check": check_default_client,
        "message": "http.Get / Post / Head or http.DefaultClient.Do has no timeout: a stalled peer blocks this call forever",
        "fix": "share one client := &http.Client{Timeout: 10 * time.Second} and call client.Do(req) with http.NewRequestWithContext(ctx, ...)",
        "ref": REF,
        "bad": [
            'import "net/http"\nfunc fetch(url string) (*http.Response, error) {\n\treturn http.Get(url)\n}\n',
            'import "net/http"\nfunc call(req *http.Request) (*http.Response, error) {\n\treturn http.DefaultClient.Do(req)\n}\n',
            'import "net/http"\nfunc send(url string, body []byte) error {\n\tresp, err := http.Post(\n\t\turl, "application/json", bytes.NewReader(body))\n\treturn err\n}\n',
            'import "net/http"\nfunc call(url string) (*http.Response, error) {\n\treq, err := http.NewRequest("GET", url, nil)\n\tres, err := http.DefaultClient.Do(req)\n\treturn res, err\n}\n',
            'import "net/http"\nfunc call(url string) (*http.Response, error) {\n\treq, _ := http.NewRequestWithContext(context.Background(), "GET", url, nil)\n\treturn http.DefaultClient.Do(req)\n}\n',
        ],
        "good": [
            'import ("context"; "net/http"; "time")\nvar client = &http.Client{Timeout: 10 * time.Second}\nfunc fetch(ctx context.Context, url string) (*http.Response, error) {\n\treq, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)\n\treturn client.Do(req)\n}\n',
            'import ("net/http"; "time")\nfunc init() { http.DefaultClient.Timeout = 10 * time.Second }\nfunc fetch(url string) (*http.Response, error) { return http.Get(url) }\n',
            'import ("context"; "net/http"; "time")\nfunc fetch(url string) (*http.Response, error) {\n\tctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)\n\tdefer cancel()\n\treq, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)\n\treturn http.DefaultClient.Do(req)\n}\n',
            'import "net/http"\nfunc New(c *http.Client) *API {\n\tif c == nil {\n\t\tc = http.DefaultClient\n\t}\n\treturn &API{http: c}\n}\n',
            'import "net/http"\nfunc routes(mux *http.ServeMux) {\n\t// http.Get(url) would hang\n\tslog.Info("http.Get( is not used here")\n\tmux.HandleFunc("GET /", home)\n}\n',
        ],
    },
    {
        "id": "go-http-client-no-timeout",
        "rule": "P11",
        "level": "check",
        "langs": ["go"],
        "check": check_http_client_no_timeout,
        "message": "http.Client literal without Timeout, and no context deadline anywhere in this file",
        "fix": "set Timeout on a shared client (&http.Client{Timeout: 10 * time.Second}) and pass a request context",
        "ref": REF,
        "bad": [
            'import "net/http"\nvar c = &http.Client{}\n',
            'import "net/http"\nfunc newClient(tr *http.Transport) *http.Client {\n\treturn &http.Client{\n\t\tTransport: tr,\n\t}\n}\n',
            'import "net/http"\nfunc fetch(req *http.Request) (*http.Response, error) {\n\tclient := http.Client{}\n\treturn client.Do(req)\n}\n',
            'import "net/http"\ntype API struct{ hc *http.Client }\nfunc New() *API {\n\treturn &API{hc: &http.Client{CheckRedirect: noRedirects}}\n}\n',
        ],
        "good": [
            'import ("net/http"; "time")\nvar c = &http.Client{Timeout: 10 * time.Second}\n',
            'import ("net/http"; "time")\nfunc newClient() *http.Client {\n\tc := &http.Client{}\n\tc.Timeout = 5 * time.Second\n\treturn c\n}\n',
            'import ("context"; "net/http"; "time")\nvar hc = &http.Client{Transport: tr}\nfunc fetch(ctx context.Context, url string) (*http.Response, error) {\n\tctx, cancel := context.WithTimeout(ctx, 5*time.Second)\n\tdefer cancel()\n\treq, _ := http.NewRequestWithContext(ctx, "GET", url, nil)\n\treturn hc.Do(req)\n}\n',
            'import "net/http"\ntype API struct{ hc *http.Client }\nfunc New(c *http.Client) *API { return &API{hc: c} }\n',
        ],
    },
    # ---------------------------------------------------------------- S6 ---
    {
        "id": "go-ssrf-request-url",
        "rule": "S6",
        "level": "check",
        "langs": ["go"],
        "check": check_ssrf,
        "message": "A URL from the request is fetched with no host check: SSRF",
        "fix": "allow only known hosts; for free URLs use a net.Dialer{Control: fn} that rejects non-public IPs, plus CheckRedirect and Timeout",
        "ref": REF,
        "bad": [
            'import "net/http"\nfunc proxy(w http.ResponseWriter, r *http.Request) {\n\tresp, err := client.Get(r.URL.Query().Get("url"))\n}\n',
            'import "net/http"\nfunc preview(w http.ResponseWriter, r *http.Request) {\n\ttarget := r.FormValue("url")\n\treq, err := http.NewRequestWithContext(r.Context(), http.MethodGet, target, nil)\n}\n',
            'import ("net/http"; "github.com/gin-gonic/gin")\nfunc preview(c *gin.Context) {\n\tlink := c.Query("link")\n\tresp, err := httpClient.Get("https://" + link)\n}\n',
        ],
        "good": [
            'import "net/http"\nfunc proxy(w http.ResponseWriter, r *http.Request) {\n\tid := r.PathValue("id")\n\tresp, err := client.Get("https://api.example.com/items/" + url.PathEscape(id))\n}\n',
            'import "net/http"\nfunc proxy(w http.ResponseWriter, r *http.Request) {\n\ttarget := r.FormValue("url")\n\tif !allowedHosts[hostOf(target)] {\n\t\treturn\n\t}\n\tresp, err := client.Get(target)\n}\n',
            'import "net/http"\nfunc cached(w http.ResponseWriter, r *http.Request) {\n\tkey := r.PathValue("key")\n\tv := cache.Get(key)\n}\n',
        ],
    },
    # ---------------------------------------------------------------- S7 ---
    {
        "id": "go-jwt-unverified",
        "rule": "S7",
        "level": "fix",
        "langs": ["go"],
        "check": check_jwt_unverified,
        "requires": r'"[^"\n]*jwt[^"\n]*"',
        "message": "JWT claims are read without full verification: forged or expired tokens are accepted",
        "fix": "verify with jwt.ParseWithClaims(raw, &claims, keyFunc, jwt.WithValidMethods([]string{\"RS256\"}), jwt.WithExpirationRequired())",
        "ref": REF,
        "bad": [
            'import "github.com/golang-jwt/jwt/v5"\nfunc auth(raw string) {\n\tp := jwt.NewParser(jwt.WithoutClaimsValidation())\n\t_, _ = p.Parse(raw, keyFn)\n}\n',
            'import "github.com/golang-jwt/jwt/v5"\nfunc auth(raw string, claims jwt.Claims) {\n\t_, _, _ = new(jwt.Parser).ParseUnverified(raw, claims)\n}\n',
            'import "github.com/golang-jwt/jwt/v5"\nfunc userID(raw string) (string, error) {\n\tclaims := jwt.MapClaims{}\n\t_, _, err := jwt.NewParser().ParseUnverified(raw, claims)\n\treturn claims["sub"].(string), err\n}\n',
            'import "github.com/golang-jwt/jwt/v4"\nvar parser = &jwt.Parser{SkipClaimsValidation: true}\n',
        ],
        "good": [
            'import "github.com/golang-jwt/jwt/v5"\nfunc auth(raw string, claims jwt.Claims) error {\n\t_, err := jwt.ParseWithClaims(raw, claims, keyFn, jwt.WithValidMethods([]string{"RS256"}), jwt.WithExpirationRequired())\n\treturn err\n}\n',
            'import "github.com/golang-jwt/jwt/v5"\nfunc sign(t *jwt.Token, k []byte) (string, error) {\n\treturn t.SignedString(k)\n}\n',
            'import "github.com/golang-jwt/jwt/v5"\nfunc verify(raw string) error {\n\tvar c jwt.RegisteredClaims\n\tif _, _, err := jwt.NewParser().ParseUnverified(raw, &c); err != nil {\n\t\treturn err\n\t}\n\tkey := keys[c.Issuer]\n\t_, err := jwt.ParseWithClaims(raw, &c, key, jwt.WithValidMethods([]string{"RS256"}))\n\treturn err\n}\n',
            'import "github.com/golang-jwt/jwt/v5"\n// ParseUnverified( must not be used here\nvar msg = "never call ParseUnverified(raw)"\n',
        ],
    },
    {
        "id": "go-jwt-no-valid-methods",
        "rule": "S7",
        "level": "check",
        "langs": ["go"],
        "check": check_jwt_no_valid_methods,
        "message": "golang-jwt Parse without WithValidMethods: the algorithm is not pinned, a token without exp is accepted",
        "fix": "pin allowed algorithms: jwt.ParseWithClaims(raw, &claims, keyFn, jwt.WithValidMethods([]string{\"RS256\"}), jwt.WithExpirationRequired())",
        "ref": REF,
        "bad": [
            'import "github.com/golang-jwt/jwt/v5"\nfunc verify(raw string, key []byte) (*jwt.Token, error) {\n\treturn jwt.Parse(raw, func(t *jwt.Token) (any, error) { return key, nil })\n}\n',
            'import "github.com/golang-jwt/jwt/v5"\nfunc verify(raw string, claims jwt.Claims, key []byte) (*jwt.Token, error) {\n\treturn jwt.ParseWithClaims(raw, claims, func(t *jwt.Token) (any, error) { return key, nil })\n}\n',
            'import "github.com/golang-jwt/jwt/v5"\nfunc verify(raw string) (*Claims, error) {\n\tclaims := &Claims{}\n\ttoken, err := jwt.ParseWithClaims(\n\t\traw,\n\t\tclaims,\n\t\tfunc(token *jwt.Token) (interface{}, error) {\n\t\t\treturn []byte(secret), nil\n\t\t},\n\t)\n\treturn claims, err\n}\n',
            'import gojwt "github.com/golang-jwt/jwt/v4"\nfunc verify(raw string) error {\n\t_, err := gojwt.Parse(raw, keyFunc)\n\treturn err\n}\n',
            'import "github.com/golang-jwt/jwt/v5"\nfunc verify(raw string) error {\n\tp := jwt.NewParser(jwt.WithIssuer("me"))\n\t_, err := p.Parse(raw, keyFunc)\n\treturn err\n}\n',
        ],
        "good": [
            'import "github.com/golang-jwt/jwt/v5"\nfunc verify(raw string, claims jwt.Claims, key []byte) (*jwt.Token, error) {\n\treturn jwt.ParseWithClaims(raw, claims, func(t *jwt.Token) (any, error) { return key, nil }, jwt.WithValidMethods([]string{"HS256"}))\n}\n',
            'import "github.com/golang-jwt/jwt/v5"\nfunc verify(raw string, key []byte) (*jwt.Token, error) {\n\treturn jwt.Parse(raw, func(t *jwt.Token) (any, error) {\n\t\tif _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok { return nil, jwt.ErrSignatureInvalid }\n\t\treturn key, nil\n\t})\n}\n',
            'import ("net/url"; "time"; "github.com/golang-jwt/jwt/v5")\nfunc sign(t *jwt.Token, origin string) (string, error) {\n\tu, err := url.Parse(origin)\n\tat, err := time.Parse(time.RFC3339, origin)\n\treturn t.SignedString(key)\n}\n',
            'import "github.com/lestrrat-go/jwx/v3/jwt"\nfunc verify(raw []byte) (jwt.Token, error) {\n\treturn jwt.Parse(raw, jwt.WithKey(jwa.RS256(), key))\n}\n',
        ],
    },
    {
        "id": "go-cookie-insecure-flags",
        "rule": "S7",
        "level": "check",
        "langs": ["go"],
        "check": check_cookie_flags,
        "message": "Session or auth cookie without HttpOnly or without Secure",
        "fix": "set HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode; gin: c.SetSameSite(...), then c.SetCookie(..., true, true)",
        "ref": REF,
        "bad": [
            'import "net/http"\nfunc set(w http.ResponseWriter, v string) {\n\thttp.SetCookie(w, &http.Cookie{Name: "session_id", Value: v, Path: "/"})\n}\n',
            'import "net/http"\nfunc set(w http.ResponseWriter, v string) {\n\thttp.SetCookie(w, &http.Cookie{Name: "auth_token", Value: v, HttpOnly: true})\n}\n',
            'import "github.com/gin-gonic/gin"\nfunc set(c *gin.Context, token string) {\n\tc.SetCookie("session_token", token, 3600, "/", "", false, true)\n}\n',
            'import "net/http"\nconst sessionCookie = "sid"\nfunc set(w http.ResponseWriter, id string) {\n\tcookie := http.Cookie{\n\t\tName:\t sessionCookie,\n\t\tValue:\tid,\n\t\tHttpOnly: true,\n\t\tSecure:   false,\n\t}\n\thttp.SetCookie(w, &cookie)\n}\n',
        ],
        "good": [
            'import "net/http"\nfunc set(w http.ResponseWriter, v string) {\n\thttp.SetCookie(w, &http.Cookie{Name: "session_id", Value: v, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})\n}\n',
            'import "net/http"\nfunc clear(w http.ResponseWriter) {\n\thttp.SetCookie(w, &http.Cookie{Name: "session_id", Value: "", MaxAge: -1})\n}\n',
            'import "net/http"\nfunc call(req *http.Request, v string) {\n\treq.AddCookie(&http.Cookie{Name: "session", Value: v})\n}\n',
            'import "net/http"\nfunc set(w http.ResponseWriter, v string, https bool) {\n\thttp.SetCookie(w, &http.Cookie{Name: "session", Value: v, HttpOnly: true, Secure: https})\n}\n',
            'import "net/http"\nfunc set(w http.ResponseWriter, v string) {\n\thttp.SetCookie(w, &http.Cookie{Name: "csrf_token", Value: v, Secure: true})\n\thttp.SetCookie(w, &http.Cookie{Name: "theme", Value: v})\n}\n',
        ],
    },
    # --------------------------------------------------------------- S10 ---
    {
        "id": "go-tls-insecure-skip-verify",
        "rule": "S10",
        "level": "fix",
        "langs": ["go"],
        "check": check_skip_verify,
        "message": "TLS certificate verification is off: anyone on the path can read and change the traffic",
        "fix": "remove InsecureSkipVerify: true; trust a private CA via tls.Config{RootCAs: pool}",
        "ref": REF,
        "bad": [
            'import "crypto/tls"\nvar cfg = &tls.Config{InsecureSkipVerify: true}\n',
            'import "crypto/tls"\nfunc f(c *tls.Config) { c.InsecureSkipVerify = true }\n',
            'import ("crypto/tls"; "net/http")\nvar client = &http.Client{Transport: &http.Transport{\n\tTLSClientConfig: &tls.Config{\n\t\tServerName:\t\t "db",\n\t\tInsecureSkipVerify: true, // self-signed\n\t},\n}}\n',
        ],
        "good": [
            'import "crypto/tls"\nvar cfg = &tls.Config{MinVersion: tls.VersionTLS12}\n',
            'import "crypto/tls"\nvar cfg = &tls.Config{InsecureSkipVerify: false}\n',
            'import "crypto/tls"\nfunc pinned(pin []byte) *tls.Config {\n\treturn &tls.Config{\n\t\tInsecureSkipVerify: true,\n\t\tVerifyConnection:   func(cs tls.ConnectionState) error { return checkPin(cs, pin) },\n\t}\n}\n',
            'import "crypto/tls"\n// InsecureSkipVerify: true is not allowed here\nvar cfg = &tls.Config{InsecureSkipVerify: opts.Insecure}\n',
            'import ("crypto/tls"; "crypto/x509")\nfunc verifyCA(c *tls.Config) { c.InsecureSkipVerify = true }\nfunc check(cs tls.ConnectionState, roots *x509.CertPool) error {\n\t_, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: roots})\n\treturn err\n}\n',
            'import "crypto/tls"\nfunc transport(insecure bool, c *tls.Config) {\n\tif insecure {\n\t\tc.InsecureSkipVerify = true\n\t}\n}\n',
        ],
    },
    {
        "id": "go-tls-weak-min-version",
        "rule": "S10",
        "level": "fix",
        "langs": ["go"],
        "view": "nostr",
        "pattern": r"\bMinVersion\s*[:=]\s*tls\.(?:VersionSSL30|VersionTLS10|VersionTLS11)\b",
        "message": "tls.Config accepts TLS 1.0 / 1.1 or SSL 3.0, which are broken and deprecated",
        "fix": "leave MinVersion unset (defaults to TLS 1.2) or set MinVersion: tls.VersionTLS12 / tls.VersionTLS13",
        "ref": REF,
        "bad": [
            'import "crypto/tls"\nvar cfg = &tls.Config{MinVersion: tls.VersionTLS10}\n',
            'import "crypto/tls"\nfunc f(c *tls.Config) { c.MinVersion = tls.VersionTLS11 }\n',
            'import "crypto/tls"\nvar cfg = &tls.Config{\n\tMinVersion:   tls.VersionTLS11,\n\tMaxVersion:   tls.VersionTLS13,\n}\n',
        ],
        "good": [
            'import "crypto/tls"\nvar cfg = &tls.Config{MinVersion: tls.VersionTLS12}\n',
            'import "crypto/tls"\nvar cfg = &tls.Config{MinVersion: tls.VersionTLS13}\n',
            'import "crypto/tls"\nvar cfg = &tls.Config{MaxVersion: tls.VersionTLS12}\nfunc old(v uint16) bool { return v == tls.VersionTLS10 }\n',
        ],
    },
    {
        "id": "go-ssh-insecure-host-key",
        "rule": "S10",
        "level": "fix",
        "langs": ["go"],
        "view": "nostr",
        "pattern": r"(?<!func )\bInsecureIgnoreHostKey\s*\(\s*\)",
        "message": "ssh.InsecureIgnoreHostKey() accepts any server: a man in the middle gets the credentials and the session",
        "fix": "hostKeys, err := knownhosts.New(path) (golang.org/x/crypto/ssh/knownhosts), or ssh.FixedHostKey(key)",
        "ref": REF,
        "bad": [
            'import "golang.org/x/crypto/ssh"\nvar cfg = &ssh.ClientConfig{User: "deploy", HostKeyCallback: ssh.InsecureIgnoreHostKey()}\n',
            'import "golang.org/x/crypto/ssh"\nfunc dial(cfg *ssh.ClientConfig) {\n\tcfg.HostKeyCallback = ssh.InsecureIgnoreHostKey() // TODO\n}\n',
            'import gossh "golang.org/x/crypto/ssh"\nvar cb = gossh.InsecureIgnoreHostKey()\n',
        ],
        "good": [
            'import "golang.org/x/crypto/ssh/knownhosts"\nfunc callback(path string) (ssh.HostKeyCallback, error) {\n\treturn knownhosts.New(path)\n}\n',
            'import "golang.org/x/crypto/ssh"\n// not ssh.InsecureIgnoreHostKey()\nvar cfg = &ssh.ClientConfig{HostKeyCallback: ssh.FixedHostKey(key)}\n',
            'import "golang.org/x/crypto/ssh"\nvar help = "set known_hosts; ssh.InsecureIgnoreHostKey() is refused"\n',
            'package ssh\nfunc InsecureIgnoreHostKey() HostKeyCallback { return nil }\n',
        ],
    },
    {
        "id": "go-weak-cipher",
        "rule": "S10",
        "level": "fix",
        "langs": ["go"],
        "view": "nostr",
        "pattern": r"\b(?:des\.New(?:TripleDES)?Cipher|rc4\.NewCipher)\s*\(",
        "message": "DES, 3DES and RC4 are broken ciphers",
        "fix": "use an AEAD: aes.NewCipher(key32) with cipher.NewGCMWithRandomNonce(block) (Go 1.24+), or chacha20poly1305.NewX(key)",
        "ref": REF,
        "bad": [
            'import "crypto/des"\nfunc enc(key []byte) (cipher.Block, error) {\n\treturn des.NewCipher(key)\n}\n',
            'import "crypto/des"\nfunc enc(key []byte) {\n\tblock, err := des.NewTripleDESCipher(key)\n}\n',
            'import "crypto/rc4"\nfunc enc(key []byte) {\n\tc, err := rc4.NewCipher(key)\n}\n',
        ],
        "good": [
            'import "crypto/aes"\nfunc enc(key []byte) (cipher.Block, error) {\n\treturn aes.NewCipher(key)\n}\n',
            'import "crypto/aes"\n// des.NewCipher(key) was removed\nvar why = "des.NewCipher(key) is gone"\n',
            'func plan(modes nodes.Modes) {\n\tmodes.NewCipher(key)\n}\n',
        ],
    },
    {
        "id": "go-math-rand-secret",
        "rule": "S10",
        "level": "fix",
        "langs": ["go"],
        "check": check_math_rand_secret,
        "message": "A token, password, code or key comes from a predictable random generator (math/rand)",
        "fix": "use crypto/rand: rand.Text() (Go 1.24+) or rand.Read(buf) with base64.RawURLEncoding",
        "ref": REF,
        "bad": [
            'import (\n\t"math/rand"\n\t"strconv"\n)\nfunc newToken() string {\n\ttoken := strconv.FormatInt(rand.Int63(), 36)\n\treturn token\n}\n',
            'import (\n\t"fmt"\n\tmrand "math/rand/v2"\n)\nfunc makeOTP() string {\n\treturn fmt.Sprintf("%06d", mrand.IntN(1000000))\n}\n',
            'import ("math/rand"; "time")\nconst letters = "abcdefghijklmnopqrstuvwxyz"\nfunc GenerateToken(n int) string {\n\trng := rand.New(rand.NewSource(time.Now().UnixNano()))\n\tb := make([]byte, n)\n\tfor i := range b {\n\t\tb[i] = letters[rng.Intn(len(letters))]\n\t}\n\treturn string(b)\n}\n',
            'import "math/rand"\nfunc reset(u *User) {\n\tcode := 1\n\totp := fmt.Sprintf("%06d", rand.Intn(1000000))\n\tu.ResetCode = strconv.Itoa(rand.IntN(900000) + 100000)\n}\n',
            'import "math/rand"\nfunc handler() {\n\tsessionID := make([]byte, 16)\n\trand.Read(sessionID)\n\tsess.SessionID = hex.EncodeToString(sessionID) + strconv.Itoa(rand.Int())\n}\n',
            'import "math/rand"\nfunc RandomString(n int) string {\n\tapiKey := make([]rune, n)\n\tfor i := range apiKey {\n\t\tapiKey[i] = letters[rand.Intn(len(letters))]\n\t}\n\treturn string(apiKey)\n}\n',
        ],
        "good": [
            'import "crypto/rand"\nfunc newToken() string {\n\treturn rand.Text()\n}\n',
            'import (\n\tcrand "crypto/rand"\n\tmrand "math/rand/v2"\n)\nfunc pick(items []string) string {\n\t_ = crand.Text()\n\treturn items[mrand.IntN(len(items))]\n}\n',
            'import "math/rand/v2"\nfunc backoff(tokenTTL time.Duration) time.Duration {\n\tjitter := time.Duration(rand.Int64N(int64(tokenTTL)))\n\treturn jitter\n}\n',
            'import "crypto/rand"\nfunc newOTP() (string, error) {\n\tn, err := rand.Int(rand.Reader, big.NewInt(1000000))\n\treturn fmt.Sprintf("%06d", n), err\n}\n',
            'import "math/rand"\nfunc tokenBucketDelay(tokens []string) string {\n\t// token := rand.Int()\n\treturn tokens[rand.Intn(len(tokens))]\n}\n',
            'import ("math/rand"; "strconv")\nfunc (t *tracker) start() {\n\tt.token = strconv.FormatInt(rand.Int63(), 10) // progress id\n}\n',
        ],
    },
    # ---------------------------------------------------------------- S9 ---
    {
        "id": "go-password-weak-hash",
        "rule": "S9",
        "level": "fix",
        "langs": ["go"],
        "check": check_password_hash,
        "message": "Password hashed with a fast digest (md5, sha1, sha256, sha512): a leaked table is cracked offline",
        "fix": "argon2.IDKey(pw, salt, 3, 64*1024, 4, 32) with a random 16-byte salt, or bcrypt.GenerateFromPassword(pw, 12)",
        "ref": REF,
        "bad": [
            'import "crypto/md5"\nfunc hashPw(password string) [16]byte {\n\treturn md5.Sum([]byte(password))\n}\n',
            'import "crypto/sha1"\nfunc hashPw(passwd []byte) [20]byte {\n\treturn sha1.Sum(passwd)\n}\n',
            'import "crypto/sha256"\nfunc hashPw(password string) [32]byte {\n\treturn sha256.Sum256([]byte(password))\n}\n',
            'import "crypto/sha256"\nfunc register(req SignupRequest) string {\n\tsum := sha256.Sum256([]byte(req.Password + salt))\n\treturn hex.EncodeToString(sum[:])\n}\n',
            'import "crypto/sha256"\nfunc hash(password, salt string) string {\n\th := sha256.New()\n\th.Write([]byte(salt))\n\th.Write([]byte(password))\n\treturn hex.EncodeToString(h.Sum(nil))\n}\n',
            'import "crypto/md5"\nfunc hash(userPassword string) string {\n\thasher := md5.New()\n\tio.WriteString(hasher, userPassword)\n\treturn fmt.Sprintf("%x", hasher.Sum(nil))\n}\n',
        ],
        "good": [
            'import "golang.org/x/crypto/bcrypt"\nfunc hashPw(password string) ([]byte, error) {\n\treturn bcrypt.GenerateFromPassword([]byte(password), 12)\n}\n',
            'import "crypto/sha256"\nfunc hashToken(resetToken string) [32]byte {\n\treturn sha256.Sum256([]byte(resetToken))\n}\n',
            'import "crypto/sha1"\nfunc breached(password string) (bool, error) {\n\tsum := sha1.Sum([]byte(password))\n\treturn pwned.Lookup(sum[:5])\n}\n',
            'import "crypto/sha256"\nfunc hashToken(passwordResetToken string) [32]byte {\n\treturn sha256.Sum256([]byte(passwordResetToken))\n}\n',
            'import "crypto/sha256"\nfunc etag(body []byte, passwordHash string) string {\n\th := sha256.New()\n\th.Write(body)\n\treturn hex.EncodeToString(h.Sum(nil))\n}\n',
            'import "crypto/md5"\nfunc (c algo) deriveKey(password, salt []byte) []byte {\n\thash := md5.New()\n\thash.Write(password)\n\treturn hash.Sum(nil)\n}\n',
        ],
    },
    # --------------------------------------------------------------- S10 ---
    {
        "id": "go-secret-non-constant-compare",
        "rule": "S10",
        "level": "check",
        "langs": ["go"],
        "check": check_secret_compare,
        "message": "A secret is compared with == or bytes.Equal: the response time leaks how much of it matches",
        "fix": "subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1; hmac.Equal(mac1, mac2) for MACs",
        "ref": REF,
        "bad": [
            'import "net/http"\nfunc check(gotToken, wantToken string) bool {\n\treturn gotToken == wantToken\n}\n',
            'import ("bytes"; "crypto/hmac")\nfunc verify(signature, expectedSig []byte) bool {\n\treturn bytes.Equal(signature, expectedSig)\n}\n',
            'import "net/http"\nfunc admin(w http.ResponseWriter, r *http.Request) {\n\tif r.Header.Get("X-API-Key") != cfg.AdminKey {\n\t\tw.WriteHeader(401)\n\t}\n}\n',
            'import ("crypto/hmac"; "net/http")\nfunc hook(sig string, mac hash.Hash) bool {\n\texpected := hex.EncodeToString(mac.Sum(nil))\n\treturn expected == sig\n}\n',
            'import "github.com/gin-gonic/gin"\nfunc auth(c *gin.Context) {\n\ttoken := c.GetHeader("X-Token")\n\tif token != s.config.ApiToken {\n\t\tc.AbortWithStatus(401)\n\t}\n}\n',
            'import "net/http"\nfunc auth(w http.ResponseWriter, r *http.Request) {\n\tapiKey := r.Header.Get("X-API-Key")\n\tif apiKey != s.apiKey {\n\t\thttp.Error(w, "unauthorized", http.StatusUnauthorized)\n\t}\n}\n',
        ],
        "good": [
            'import "crypto/subtle"\nfunc check(gotToken, wantToken []byte) bool {\n\treturn subtle.ConstantTimeCompare(gotToken, wantToken) == 1\n}\n',
            'func hasToken(token string) bool {\n\treturn token != ""\n}\n',
            'import "net/http"\nfunc has(v []string, token string) bool {\n\treturn len(v) > 0 && token != "" && err == ErrNoToken\n}\n',
            'func skip(token, stop byte) bool {\n\treturn token == stop\n}\n',
            'import ("go/token"; "net/http")\nfunc same(token, prevToken int) bool { return token == prevToken }\n',
            'import ("compress/gzip"; "crypto/sha256")\nfunc ok(digest uint32, z *reader) bool { return digest == z.digest }\n',
            'import "net/http"\nfunc signup(f Form) bool { return f.Password == f.ConfirmPassword }\n',
            'import ("crypto/rand"; "net/http")\nfunc (t *notifier) save(tk *Token) {\n\tif t.refreshToken != tk.RefreshToken {\n\t\tt.refreshToken = tk.RefreshToken\n\t}\n}\n',
            'import ("crypto/sha256"; "net/http")\nfunc changed(sig string, st *state) bool { return st.sig == sig }\n',
        ],
    },
    # ---------------------------------------------------------------- S9 ---
    {
        "id": "go-bcrypt-low-cost",
        "rule": "S9",
        "level": "check",
        "langs": ["go"],
        "call": {
            "callee": r"\bbcrypt\.GenerateFromPassword",
            "args_match": r",\s*(?:[1-9]|bcrypt\.MinCost)\s*,?\s*$",
        },
        "message": "bcrypt cost below 10: password hashes are cheap to crack offline",
        "fix": "use cost >= 12 (bcrypt.GenerateFromPassword(pw, 12)) or argon2.IDKey for new systems",
        "ref": REF,
        "bad": [
            'import "golang.org/x/crypto/bcrypt"\nfunc h(pw []byte) ([]byte, error) {\n\treturn bcrypt.GenerateFromPassword(pw, 4)\n}\n',
            'import "golang.org/x/crypto/bcrypt"\nfunc h(pw []byte) ([]byte, error) {\n\treturn bcrypt.GenerateFromPassword(pw, bcrypt.MinCost)\n}\n',
            'import "golang.org/x/crypto/bcrypt"\nfunc h(u *User, pw string) {\n\thash, err := bcrypt.GenerateFromPassword(\n\t\t[]byte(pw),\n\t\t8,\n\t)\n}\n',
        ],
        "good": [
            'import "golang.org/x/crypto/bcrypt"\nfunc h(pw []byte) ([]byte, error) {\n\treturn bcrypt.GenerateFromPassword(pw, 12)\n}\n',
            'import "golang.org/x/crypto/bcrypt"\nfunc h(pw []byte) ([]byte, error) {\n\treturn bcrypt.GenerateFromPassword(pw, bcrypt.DefaultCost)\n}\n',
            'import "golang.org/x/crypto/bcrypt"\nfunc h(pw []byte, cost int) ([]byte, error) {\n\t// not bcrypt.GenerateFromPassword(pw, 4)\n\treturn bcrypt.GenerateFromPassword(pw, cost)\n}\n',
        ],
    },
    # --------------------------------------------------------------- S11 ---
    {
        "id": "go-log-secret",
        "rule": "S11",
        "level": "check",
        "langs": ["go"],
        "view": "nostr",
        "call": {
            "callee": r"\b(?:log|slog|\w*[lL]ogger|zap|sugar|fmt)(?:\(\))?\.(?:Print|Printf|Println|Fatal|Fatalf|Panic|Panicf|Debug|Info|Warn|Error|Debugf|Infof|Warnf|Debugw|Infow|Warnw|Errorw|DebugContext|InfoContext|WarnContext|ErrorContext)",
            "args_match": r'(?<![A-Za-z0-9_\"])(?:\w+\.)?(?:password|passwd|secret|apiKey|api_key|accessToken|access_token|refreshToken|refresh_token|authToken|auth_token|resetToken|privateKey|private_key|clientSecret|client_secret|sessionToken|session_token|bearerToken|Password|Secret|APIKey|ApiKey|AccessToken|RefreshToken|PrivateKey|ClientSecret)(?![A-Za-z0-9_(.])',
        },
        "unless": r"\b(?:len|\w*(?:[rR]edact|[mM]ask|[hH]ash)\w*|sha256\.\w+)\s*\(|(?:password|secret|[kK]ey|[tT]oken|Password|Secret)\s*[!=]=\s",
        "max_per_file": 5,
        "message": "A password, token or key is written to the log",
        "fix": "log an id instead (user_id, key_id); give secret types a LogValue() slog.Value method that returns \"[redacted]\"",
        "ref": REF,
        "bad": [
            'import "log"\nfunc login(user, password string) {\n\tlog.Printf("login %s with %s", user, password)\n}\n',
            'import "log/slog"\nfunc auth(apiKey string) {\n\tslog.Info("request", "key", apiKey)\n}\n',
            'import "log/slog"\nfunc login(req LoginRequest) {\n\tslog.Info("login attempt",\n\t\t"email", req.Email,\n\t\t"password", req.Password,\n\t)\n}\n',
            'import "go.uber.org/zap"\nfunc refresh(refreshToken string) {\n\ts.logger.Debug("refresh", zap.String("token", refreshToken))\n}\n',
        ],
        "good": [
            'import "log/slog"\nfunc login(userID int64) {\n\tslog.Info("login failed", "user_id", userID)\n}\n',
            'import "log"\nfunc check(password string) {\n\tlog.Printf("password length: %d", len(password))\n}\n',
            'import "log"\nfunc f(err error) {\n\tlog.Printf("password reset failed: %v", err) // password\n\tlog.Println("secret rotated")\n}\n',
            'import "log/slog"\nfunc f(cfg Config) {\n\tslog.Info("config", "has_password", cfg.Password != "", "secret_id", cfg.SecretID)\n}\n',
            'import "log/slog"\nfunc f(u User) {\n\tslog.Info("reset", "user", u.ID, "expires", u.PasswordExpiresAt)\n}\n',
        ],
    },
    # --------------------------------------------------------------- S13 ---
    {
        "id": "go-unbounded-body-read",
        "rule": "S13",
        "level": "check",
        "langs": ["go"],
        "check": check_body_read,
        "message": "Request body is read or decoded and this file never caps it: one huge body can exhaust memory",
        "fix": "r.Body = http.MaxBytesReader(w, r.Body, 1<<20) before decoding (or wrap the mux once: http.MaxBytesHandler(mux, 1<<20))",
        "ref": REF,
        "bad": [
            'import ("io"; "net/http")\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tb, _ := io.ReadAll(r.Body)\n\t_ = b\n}\n',
            'import ("encoding/json"; "net/http")\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tvar dst map[string]any\n\t_ = json.NewDecoder(r.Body).Decode(&dst)\n}\n',
            'import ("io"; "github.com/gin-gonic/gin")\nfunc hook(c *gin.Context) {\n\tbody, err := io.ReadAll(c.Request.Body)\n}\n',
            'import ("encoding/json"; "net/http")\nfunc create(w http.ResponseWriter, req *http.Request) {\n\tdecoder := json.NewDecoder(req.Body)\n\tdecoder.DisallowUnknownFields()\n}\n',
        ],
        "good": [
            'import ("encoding/json"; "net/http")\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tdec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))\n\tdec.DisallowUnknownFields()\n\tvar dst struct{}\n\t_ = dec.Decode(&dst)\n}\n',
            'import ("io"; "net/http")\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tb, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))\n\t_ = b\n}\n',
            'import ("io"; "net/http")\nfunc fetch(req *http.Request) ([]byte, error) {\n\tr, err := client.Do(req)\n\treturn io.ReadAll(r.Body)\n}\n',
            'import ("encoding/json"; "net/http")\nfunc main() {\n\tsrv.Handler = http.MaxBytesHandler(mux, 1<<20)\n}\nfunc h(w http.ResponseWriter, r *http.Request) {\n\terr := json.NewDecoder(r.Body).Decode(&in)\n}\n',
        ],
    },
    {
        "id": "go-http-server-no-timeout",
        "rule": "S13",
        "level": "check",
        "langs": ["go"],
        "check": check_http_server_no_timeout,
        "message": "http.Server literal without ReadHeaderTimeout: clients that send slowly hold connections forever",
        "fix": "&http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, IdleTimeout: time.Minute}",
        "ref": REF,
        "bad": [
            'import "net/http"\nfunc main() {\n\thttp.ListenAndServe(":8080", nil)\n}\n',
            'import "net/http"\nfunc newSrv(h http.Handler) *http.Server {\n\treturn &http.Server{Addr: ":8080", Handler: h}\n}\n',
            'import "github.com/gin-gonic/gin"\nfunc main() {\n\trouter := gin.Default()\n\trouter.GET("/", home)\n\trouter.Run(":8080")\n}\n',
            'import "net/http"\nfunc main() {\n\tlog.Fatal(http.ListenAndServeTLS(":443", "c.pem", "k.pem", mux))\n}\n',
            'import "net/http"\nfunc main() {\n\tsrv := &http.Server{\n\t\tAddr:\t\t ":8080",\n\t\tWriteTimeout: 10 * time.Second,\n\t}\n\tsrv.ListenAndServe()\n}\n',
        ],
        "good": [
            'import ("net/http"; "time")\nfunc newSrv(h http.Handler) *http.Server {\n\treturn &http.Server{Addr: ":8080", Handler: h, ReadHeaderTimeout: 5 * time.Second}\n}\n',
            'import ("net/http"; "time")\nfunc newSrv(h http.Handler) *http.Server {\n\ts := &http.Server{Addr: ":8080", Handler: h}\n\ts.ReadHeaderTimeout = 5 * time.Second\n\treturn s\n}\n',
            'import "net/http"\nfunc debug() {\n\tgo http.ListenAndServe("localhost:6060", nil)\n}\n',
            'import ("testing"; "github.com/gin-gonic/gin")\nfunc each(r *gin.Engine) {\n\trouter := gin.New()\n\tsuite.Run(router)\n\tsrv := &http.Server{Addr: addr, Handler: router, ReadTimeout: 5 * time.Second}\n}\n',
            'import "net/http"\nfunc main() {\n\tconst addr = "localhost:9999"\n\tlog.Fatal(http.ListenAndServe(addr, nil))\n}\n',
        ],
    },
    # --------------------------------------------------------------- S15 ---
    {
        "id": "go-cors-misconfig",
        "rule": "S15",
        "level": "fix",
        "langs": ["go"],
        "check": check_cors,
        "message": "CORS allows every origin together with credentials: any site can act as the user",
        "fix": "compare Origin with a fixed set before echoing it: rs/cors cors.Options{AllowedOrigins: []string{\"https://app.example.com\"}}",
        "ref": REF,
        "bad": [
            'import "net/http"\nfunc cors(w http.ResponseWriter, r *http.Request) {\n\tw.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))\n\tw.Header().Set("Access-Control-Allow-Credentials", "true")\n}\n',
            'import "net/http"\nfunc cors(w http.ResponseWriter, r *http.Request) {\n\tw.Header().Set("Access-Control-Allow-Origin", "*")\n\tw.Header().Set("Access-Control-Allow-Credentials", "true")\n}\n',
            'import "github.com/gin-gonic/gin"\nfunc cors(c *gin.Context) {\n\torigin := c.Request.Header.Get("Origin")\n\tc.Header("Access-Control-Allow-Origin", origin)\n\tc.Header("Access-Control-Allow-Credentials", "true")\n\tc.Next()\n}\n',
            'import "github.com/rs/cors"\nvar c = cors.New(cors.Options{\n\tAllowOriginFunc:  func(origin string) bool { return true },\n\tAllowCredentials: true,\n})\n',
            'import "github.com/go-chi/cors"\nvar c = cors.Handler(cors.Options{\n\tAllowedOrigins:   []string{"*"},\n\tAllowCredentials: true,\n})\n',
        ],
        "good": [
            'import "net/http"\nfunc cors(w http.ResponseWriter, r *http.Request) {\n\torigin := r.Header.Get("Origin")\n\tif allowed[origin] { w.Header().Set("Access-Control-Allow-Origin", origin) }\n}\n',
            'import "net/http"\nfunc cors(w http.ResponseWriter, r *http.Request) {\n\tw.Header().Set("Access-Control-Allow-Origin", "https://app.example.com")\n\tw.Header().Set("Access-Control-Allow-Credentials", "true")\n}\n',
            'import "net/http"\nfunc public(w http.ResponseWriter, r *http.Request) {\n\tw.Header().Set("Access-Control-Allow-Origin", "*")\n}\n',
            'import "github.com/rs/cors"\nvar c = cors.New(cors.Options{\n\tAllowedOrigins:   []string{"https://app.example.com"},\n\tAllowCredentials: true,\n})\n',
            'import "net/http"\nfunc cors(w http.ResponseWriter, r *http.Request) {\n\torigin := r.Header.Get("Origin")\n\tif !slices.Contains(allowedOrigins, origin) {\n\t\treturn\n\t}\n\tw.Header().Set("Access-Control-Allow-Origin", origin)\n\tw.Header().Set("Access-Control-Allow-Credentials", "true")\n}\n',
        ],
    },
    {
        "id": "go-open-redirect",
        "rule": "S15",
        "level": "check",
        "langs": ["go"],
        "check": check_open_redirect,
        "message": "Redirect target comes from the request unchecked: open redirect",
        "fix": "pick the target from a fixed map, or accept it only if url.Parse gives no Scheme and no Host and it does not start with \"//\"",
        "ref": REF,
        "bad": [
            'import "net/http"\nfunc login(w http.ResponseWriter, r *http.Request) {\n\thttp.Redirect(w, r, r.FormValue("next"), http.StatusFound)\n}\n',
            'import "net/http"\nfunc login(w http.ResponseWriter, r *http.Request) {\n\tnext := r.URL.Query().Get("return_to")\n\thttp.Redirect(w, r, next, http.StatusFound)\n}\n',
            'import "github.com/gin-gonic/gin"\nfunc login(c *gin.Context) {\n\tc.Redirect(http.StatusFound, c.Query("next"))\n}\n',
            'import "net/http"\nfunc login(w http.ResponseWriter, r *http.Request) {\n\ttarget := r.URL.Query().Get("redirect")\n\tif target == "" {\n\t\ttarget = "/"\n\t}\n\thttp.Redirect(\n\t\tw, r, target, http.StatusSeeOther,\n\t)\n}\n',
        ],
        "good": [
            'import "net/http"\nfunc login(w http.ResponseWriter, r *http.Request) {\n\thttp.Redirect(w, r, "/dashboard", http.StatusFound)\n}\n',
            'import ("net/http"; "net/url")\nfunc login(w http.ResponseWriter, r *http.Request) {\n\tnext := r.FormValue("next")\n\tu, err := url.Parse(next)\n\tif err == nil && u.Host == "" { http.Redirect(w, r, u.Path, http.StatusFound) }\n}\n',
            'import "net/http"\nfunc old(w http.ResponseWriter, r *http.Request) {\n\tlang := r.URL.Query().Get("lang")\n\tslog.Info("moved", "lang", lang)\n\ttarget := cfg.BaseURL\n\thttp.Redirect(w, r, target, http.StatusMovedPermanently)\n}\n',
            'import "net/http"\nfunc gate(w http.ResponseWriter, r *http.Request) {\n\tnext := r.FormValue("next")\n\thttp.Redirect(w, r, "/login?next="+url.QueryEscape(next), http.StatusFound)\n}\n',
        ],
    },
    # --------------------------------------------------------------- S16 ---
    {
        "id": "go-http-error-leak",
        "rule": "S16",
        "level": "check",
        "langs": ["go"],
        "check": check_error_leak,
        "message": "The text of an internal error is sent to the client: SQL, paths and host names leak",
        "fix": "slog.ErrorContext(r.Context(), \"load order\", \"err\", err), then http.Error(w, \"internal error\", 500) with a request id",
        "ref": REF,
        "bad": [
            'import "net/http"\nfunc h(w http.ResponseWriter, err error) {\n\thttp.Error(w, err.Error(), http.StatusInternalServerError)\n}\n',
            'import "net/http"\nfunc h(w http.ResponseWriter, dbErr error) {\n\thttp.Error(w, "failed: " + dbErr.Error(), 500)\n}\n',
            'import "github.com/gin-gonic/gin"\nfunc get(c *gin.Context) {\n\tif err := load(); err != nil {\n\t\tc.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})\n\t\treturn\n\t}\n}\n',
            'import "net/http"\nfunc get(w http.ResponseWriter, r *http.Request) {\n\thttp.Error(w, fmt.Sprintf("query failed: %v", err), http.StatusInternalServerError)\n}\n',
        ],
        "good": [
            'import "net/http"\nfunc h(w http.ResponseWriter, err error) {\n\thttp.Error(w, "internal server error", http.StatusInternalServerError)\n}\n',
            'import "net/http"\nfunc h(w http.ResponseWriter) {\n\thttp.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)\n}\n',
            'import "net/http"\nfunc create(w http.ResponseWriter, r *http.Request) {\n\tif err := in.Validate(); err != nil {\n\t\thttp.Error(w, err.Error(), http.StatusBadRequest)\n\t}\n}\n',
            'import "github.com/gin-gonic/gin"\nfunc get(c *gin.Context) {\n\tslog.Error("load", "err", err.Error())\n\tc.JSON(http.StatusInternalServerError, gin.H{"error": "internal error"})\n}\n',
        ],
    },
    {
        "id": "go-ignored-critical-error",
        "rule": "S16",
        "level": "check",
        "langs": ["go"],
        "view": "nostr",
        "pattern": r"^\s*(?:_\s*=\s*)?(?:(?:\w+\.)?(?:tx|txn|trx)\.Commit\s*\([^()]*\)|bcrypt\.CompareHashAndPassword\s*\(.*\)|rows\.Err\s*\(\s*\)|json\.NewDecoder\s*\(\s*(?:\w+\.)?(?:r|req|request|Request)\.Body\s*\)\.Decode\s*\(.*\))\s*;?\s*$|^\s*json\.Unmarshal\s*\(.*\)\s*;?\s*$",
        "message": "The error of a commit, a password check, a decode or a row scan is dropped: failure looks like success",
        "fix": "if err := tx.Commit(); err != nil { return err }; run errcheck (golangci-lint) to find the others",
        "ref": REF,
        "bad": [
            'func save(tx *sql.Tx) {\n\t_ = tx.Commit()\n}\n',
            'func check(hash, pw []byte) {\n\t_ = bcrypt.CompareHashAndPassword(hash, pw)\n}\n',
            'func (s *Store) pay(ctx context.Context, tx pgx.Tx) {\n\ttx.Exec(ctx, q)\n\ttx.Commit(ctx)\n}\n',
            'func create(w http.ResponseWriter, r *http.Request) {\n\tvar in Order\n\tjson.NewDecoder(r.Body).Decode(&in)\n\tsave(in)\n}\n',
            'func parse(b []byte) Order {\n\tvar o Order\n\tjson.Unmarshal(b, &o)\n\treturn o\n}\n',
        ],
        "good": [
            'func save(tx *sql.Tx) error {\n\treturn tx.Commit()\n}\n',
            'func parse(b []byte, dst any) error {\n\tif err := json.Unmarshal(b, dst); err != nil { return err }\n\treturn nil\n}\n',
            'func meta(raw []byte) (m Meta) {\n\t_ = json.Unmarshal(raw, &m) // optional column: a zero Meta is fine\n\treturn m\n}\n',
            'func save(tx *sql.Tx) error {\n\tdefer tx.Rollback()\n\tif err := tx.Commit(); err != nil {\n\t\treturn err\n\t}\n\treturn errors.Join(\n\t\trows.Err(),\n\t\tjson.Unmarshal(b, &v),\n\t)\n}\n',
            'func save(repo *git.Repo) {\n\t// tx.Commit()\n\trepo.Commit("msg")\n}\n',
        ],
    },
    # --------------------------------------------------------------- S19 ---
    {
        "id": "go-world-writable-perm",
        "rule": "S19",
        "level": "check",
        "langs": ["go"],
        "check": check_world_writable,
        "message": "Every local user can change this file or directory (mode 0777 / 0666, or the umask is cleared)",
        "fix": "use least-privilege modes: 0o600 for secrets, 0o644 for normal files, 0o750 or 0o755 for directories",
        "ref": REF,
        "bad": [
            'import "os"\nfunc share(p string) error { return os.Chmod(p, 0777) }\n',
            'import "os"\nfunc f(uploadDir string) error {\n\treturn os.MkdirAll(uploadDir, os.ModePerm)\n}\n',
            'import "os"\nfunc f() { _ = os.WriteFile("secret.key", data, 0666) }\n',
            'import "syscall"\nfunc daemon() {\n\tsyscall.Umask(0)\n}\n',
        ],
        "good": [
            'import "os"\nfunc f() { _ = os.WriteFile("secret.key", data, 0o600) }\n',
            'import "os"\nfunc f() { _ = os.MkdirAll("/tmp/work", 0o750) }\n',
            'import "os"\nfunc out(b []byte) error {\n\t// the umask turns 0666 into 0644, as in os.Create\n\treturn os.WriteFile("report.csv", b, 0666)\n}\n',
            'import "os"\nfunc f(p string) { _ = os.Chmod(p, 0o755); syscall.Umask(0o077) }\n',
            'import ("io/fs"; "os"; "path/filepath")\nfunc removeAll(dir string) error {\n\tfilepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {\n\t\tos.Chmod(p, 0777) // so that it can be deleted\n\t\treturn nil\n\t})\n\treturn os.RemoveAll(dir)\n}\n',
        ],
    },
    {
        "id": "go-pprof-public",
        "rule": "S19",
        "level": "check",
        "langs": ["go"],
        "check": check_pprof,
        "message": "net/http/pprof is on the default mux that this server exposes: heap dumps and CPU profiles foreveryone",
        "fix": "serve pprof on its own listener: http.ListenAndServe(\"127.0.0.1:6060\", nil), and give the public server its own http.NewServeMux()",
        "ref": REF,
        "bad": [
            'import (\n\t"net/http"\n\t_ "net/http/pprof"\n)\nfunc main() {\n\thttp.HandleFunc("/", home)\n\tlog.Fatal(http.ListenAndServe(":8080", nil))\n}\n',
            'import (\n\t"net/http"\n\t_ "net/http/pprof"\n)\nfunc main() {\n\tgo http.ListenAndServe("0.0.0.0:6060", http.DefaultServeMux)\n}\n',
        ],
        "good": [
            'import (\n\t"net/http"\n\t_ "net/http/pprof"\n)\nfunc main() {\n\tgo http.ListenAndServe("127.0.0.1:6060", nil)\n\tserve(mux)\n}\n',
            'import "net/http"\nfunc main() {\n\thttp.ListenAndServe(":8080", nil)\n}\n',
            'import (\n\t"net/http"\n\t_ "net/http/pprof"\n)\nfunc main() {\n\tgo http.ListenAndServe(*pprofAddr, http.DefaultServeMux)\n}\n',
        ],
    },
    # ---------------------------------------------------------------- P4 ---
    {
        "id": "go-defer-in-loop",
        "rule": "P4",
        "level": "check",
        "langs": ["go"],
        "check": check_defer_in_loop,
        "message": "defer in a loop runs only when the function returns: files, locks and connections pile up",
        "fix": "move the loop body into a helper function (or immediately-invoked func(){ defer ... }()) so resources close per iteration",
        "ref": REF,
        "bad": [
            'import "os"\nfunc readAll(paths []string) {\n\tfor _, p := range paths {\n\t\tf, _ := os.Open(p)\n\t\tdefer f.Close()\n\t}\n}\n',
            'func process(items []Item) {\n\tfor i := 0; i < len(items); i++ {\n\t\tmu.Lock()\n\t\tdefer mu.Unlock()\n\t}\n}\n',
            'func fetchAll(urls []string) error {\n\tfor _, u := range urls {\n\t\tresp, err := client.Get(u)\n\t\tif err != nil {\n\t\t\treturn err\n\t\t}\n\t\tdefer resp.Body.Close()\n\t\tif err := use(resp); err != nil {\n\t\t\treturn err\n\t\t}\n\t}\n\treturn nil\n}\n',
            'func drain(rows []Row) {\n\tfor _, r := range rows {\n\t\tif r.Open {\n\t\t\tctx, cancel := context.WithTimeout(ctx, time.Second)\n\t\t\tdefer cancel()\n\t\t\tsend(ctx, r)\n\t\t}\n\t}\n}\n',
        ],
        "good": [
            'import "os"\nfunc readAll(paths []string) {\n\tfor _, p := range paths {\n\t\tfunc() {\n\t\t\tf, _ := os.Open(p)\n\t\t\tdefer f.Close()\n\t\t}()\n\t}\n}\n',
            'import "os"\nfunc readOne(p string) error {\n\tf, err := os.Open(p)\n\tif err != nil { return err }\n\tdefer f.Close()\n\treturn nil\n}\n',
            'func first(paths []string) (*Config, error) {\n\tfor _, p := range paths {\n\t\tf, err := os.Open(p)\n\t\tif err != nil {\n\t\t\tcontinue\n\t\t}\n\t\tdefer f.Close()\n\t\treturn parse(f)\n\t}\n\treturn nil, os.ErrNotExist\n}\n',
            'func run(jobs []Job) {\n\tfor _, j := range jobs {\n\t\twg.Add(1)\n\t\tgo func(j Job) {\n\t\t\tdefer wg.Done()\n\t\t\tj.Run()\n\t\t}(j)\n\t}\n}\n',
            'func retry() error {\n\tfor {\n\t\tres, err := do()\n\t\tswitch {\n\t\tcase res.StatusCode == 200:\n\t\t\tdefer res.Body.Close()\n\t\t\treturn nil\n\t\t}\n\t}\n}\n',
            'func snapshots(views []*View) {\n\tvar all []*Snapshot\n\tfor _, v := range views {\n\t\tsnap := v.Snapshot()\n\t\tdefer snap.Release()\n\t\tall = append(all, snap)\n\t}\n\tuse(all)\n}\n',
        ],
    },
    {
        "id": "go-string-concat-in-loop",
        "rule": "P4",
        "level": "check",
        "langs": ["go"],
        "check": check_string_concat_in_loop,
        "message": "A string grows with += on every element: each step copies everything before it (quadratic)",
        "fix": "use strings.Builder (call Grow when size is known) or strings.Join(parts, sep)",
        "ref": REF,
        "bad": [
            'func join(items []string) string {\n\tout := ""\n\tfor _, s := range items {\n\t\tout += s\n\t}\n\treturn out\n}\n',
            'import "fmt"\nfunc build(items []int) string {\n\tvar s string\n\tfor _, n := range items {\n\t\ts += fmt.Sprintf("%d,", n)\n\t}\n\treturn s\n}\n',
            'func csv(rows []Row) string {\n\tresult := "id,name\\n"\n\tfor i := 0; i < len(rows); i++ {\n\t\tresult += rows[i].ID + "," + rows[i].Name + "\\n"\n\t}\n\treturn result\n}\n',
        ],
        "good": [
            'import "strings"\nfunc join(items []string) string {\n\tvar b strings.Builder\n\tfor _, s := range items {\n\t\tb.WriteString(s)\n\t}\n\treturn b.String()\n}\n',
            'func sum(nums []int) int {\n\ttotal := 0\n\tfor _, n := range nums {\n\t\ttotal += n\n\t}\n\treturn total\n}\n',
            'func label(xs []Item) []string {\n\tvar out []string\n\tfor _, x := range xs {\n\t\tname := "item "\n\t\tname += x.Name\n\t\tout = append(out, name)\n\t}\n\treturn out\n}\n',
            'func pad(s string, n int) string {\n\tpad := ""\n\tfor len(pad) < 3 {\n\t\tpad += " "\n\t}\n\treturn pad + s\n}\n',
            'func (o Op) String() string {\n\ts := ""\n\tfor _, f := range o.flags {\n\t\ts += f.name\n\t}\n\treturn s\n}\n',
            'func path(parts []string) string {\n\tfull := ""\n\tfor _, p := range parts {\n\t\tif full != "" {\n\t\t\tfull += "."\n\t\t}\n\t\tfull += p\n\t}\n\treturn full\n}\n',
        ],
    },
    # ---------------------------------------------------------------- P6 ---
    {
        "id": "go-db-query-in-loop",
        "rule": "P6",
        "level": "check",
        "langs": ["go"],
        "check": check_db_query_in_loop,
        "max_per_file": 5,
        "message": "Database call inside a loop: one round trip per item (N+1)",
        "fix": "one statement for all: WHERE id = ANY($1), a multi-row INSERT, pgx.Batch / CopyFrom, GORM Preload / CreateInBatches",
        "ref": REF,
        "bad": [
            'import ("context"; "database/sql")\nfunc load(ctx context.Context, db *sql.DB, ids []int64) {\n\tfor _, id := range ids {\n\t\t_ = db.QueryRowContext(ctx, "SELECT name FROM users WHERE id = $1", id)\n\t}\n}\n',
            'import "gorm.io/gorm"\nfunc load(db *gorm.DB, orders []Order) {\n\tfor _, o := range orders {\n\t\tdb.First(&o.Customer, o.CustomerID)\n\t}\n}\n',
            'import "github.com/jackc/pgx/v5"\nfunc save(ctx context.Context, tx pgx.Tx, items []Item) error {\n\tfor i, it := range items {\n\t\tif _, err := tx.Exec(ctx, "INSERT INTO items(id, pos) VALUES($1,$2)", it.ID, i); err != nil {\n\t\t\treturn err\n\t\t}\n\t}\n\treturn nil\n}\n',
            'import "gorm.io/gorm"\nfunc (r *Repo) load(users []User) {\n\tfor i := range users {\n\t\tr.db.WithContext(ctx).Where("user_id = ?", users[i].ID).Find(&users[i].Orders)\n\t}\n}\n',
        ],
        "good": [
            'import ("context"; "database/sql")\nfunc load(ctx context.Context, db *sql.DB, ids []int64) {\n\t_, _ = db.QueryContext(ctx, "SELECT id, name FROM users WHERE id = ANY($1)", ids)\n}\n',
            'import ("context"; "database/sql")\nfunc migrate(ctx context.Context, db *sql.DB, statements []string) {\n\tfor _, stmt := range statements {\n\t\t_, _ = db.ExecContext(ctx, stmt)\n\t}\n}\n',
            'import "database/sql"\nfunc warm(store *Cache, keys []string) {\n\tfor _, k := range keys {\n\t\tv := store.Get(k)\n\t\tuse(v)\n\t}\n}\n',
            'import "database/sql"\nfunc load(db *sql.DB, ids []int64) error {\n\trows, err := db.Query(q, pq.Array(ids))\n\tfor _, id := range ids {\n\t\t// db.QueryRow(q, id)\n\t\tseen[id] = true\n\t}\n\treturn err\n}\n',
        ],
    },
    # ---------------------------------------------------------------- P7 ---
    {
        "id": "go-sql-open-no-pool-limit",
        "rule": "P7",
        "level": "check",
        "langs": ["go"],
        "call": {
            "callee": r"\bsql\.Open",
        },
        "requires": r'"database/sql"',
        "excludes": r'\bSetMaxOpenConns\b|\bsql\.Open\s*\(\s*\"sqlite3?\"',
        "message": "sql.Open without SetMaxOpenConns in this file: the default is unlimited connections and 2 idle ones",
        "fix": "size the pool explicitly: db.SetMaxOpenConns(n), db.SetMaxIdleConns(n), db.SetConnMaxLifetime(30*time.Minute)",
        "ref": REF,
        "bad": [
            'import "database/sql"\nfunc openDB(dsn string) (*sql.DB, error) {\n\treturn sql.Open("pgx", dsn)\n}\n',
            'import "database/sql"\nfunc initDB(dsn string) *sql.DB {\n\tdb, _ := sql.Open("postgres", dsn)\n\treturn db\n}\n',
            'import "database/sql"\nfunc New(cfg Config) (*Store, error) {\n\tdb, err := sql.Open("mysql", cfg.DSN)\n\tif err != nil {\n\t\treturn nil, err\n\t}\n\tdb.SetConnMaxLifetime(time.Minute)\n\treturn &Store{db: db}, db.Ping()\n}\n',
        ],
        "good": [
            'import ("database/sql"; "time")\nfunc openDB(dsn string) (*sql.DB, error) {\n\tdb, err := sql.Open("pgx", dsn)\n\tif err != nil { return nil, err }\n\tdb.SetMaxOpenConns(25)\n\tdb.SetMaxIdleConns(25)\n\tdb.SetConnMaxLifetime(30 * time.Minute)\n\treturn db, nil\n}\n',
            'import "github.com/jackc/pgx/v5/pgxpool"\nfunc openDB(ctx context.Context, dsn string) (*pgxpool.Pool, error) {\n\treturn pgxpool.New(ctx, dsn)\n}\n',
            'import "database/sql"\nfunc open(path string) (*sql.DB, error) {\n\treturn sql.Open("sqlite", path) // a file, no server to overload\n}\n',
        ],
    },
    {
        "id": "go-rows-not-closed",
        "rule": "P7",
        "level": "check",
        "langs": ["go"],
        "check": check_rows_not_closed,
        "message": "These rows are never closed here: an early return or a break keeps the connection out of the pool",
        "fix": "call defer rows.Close() immediately after checking err, and check rows.Err() after the scan loop",
        "ref": REF,
        "bad": [
            'import ("context"; "database/sql")\nfunc list(ctx context.Context, db *sql.DB) error {\n\trows, err := db.QueryContext(ctx, "SELECT id FROM users")\n\tif err != nil { return err }\n\tfor rows.Next() {}\n\treturn rows.Err()\n}\n',
            'import "database/sql"\nfunc list(db *sql.DB) {\n\trows, err := db.Query("SELECT id FROM orders")\n\tif err != nil { return }\n\tfor rows.Next() {}\n}\n',
            'import "github.com/jackc/pgx/v5"\nfunc (r *Repo) names(ctx context.Context) ([]string, error) {\n\trows, qErr := r.pool.Query(ctx, "SELECT name FROM users")\n\tif qErr != nil {\n\t\treturn nil, qErr\n\t}\n\tvar out []string\n\tfor rows.Next() {\n\t\tvar n string\n\t\tif err := rows.Scan(&n); err != nil {\n\t\t\treturn nil, err\n\t\t}\n\t\tout = append(out, n)\n\t}\n\treturn out, rows.Err()\n}\n',
        ],
        "good": [
            'import ("context"; "database/sql")\nfunc list(ctx context.Context, db *sql.DB) error {\n\trows, err := db.QueryContext(ctx, "SELECT id FROM users")\n\tif err != nil { return err }\n\tdefer rows.Close()\n\tfor rows.Next() {}\n\treturn rows.Err()\n}\n',
            'import ("context"; "database/sql")\nfunc openRows(ctx context.Context, db *sql.DB) (*sql.Rows, error) {\n\trows, err := db.QueryContext(ctx, "SELECT id FROM users")\n\treturn rows, err\n}\n',
            'import "database/sql"\nfunc (s *Store) nodes(id int64) ([]*Node, error) {\n\tnodeRows, err := s.db.Query(q, id)\n\tif err != nil {\n\t\treturn nil, err\n\t}\n\treturn scanNodes(nodeRows)\n}\n',
            'import "github.com/jackc/pgx/v5"\nfunc names(ctx context.Context, conn *pgx.Conn) ([]string, error) {\n\trows, _ := conn.Query(ctx, "SELECT name FROM users")\n\treturn pgx.CollectRows(rows, pgx.RowTo[string])\n}\n',
        ],
    },
    # ---------------------------------------------------------------- P9 ---
    {
        "id": "go-unbounded-goroutine-in-loop",
        "rule": "P9",
        "level": "check",
        "langs": ["go"],
        "check": check_goroutine_in_loop,
        "message": "One goroutine per element of a slice and nothing in this function limits how many run at once",
        "fix": "bound fan-out with errgroup.Group + g.SetLimit(n), semaphore.NewWeighted(n), or a fixed worker pool",
        "ref": REF,
        "bad": [
            'func fetchAll(urls []string) {\n\tfor _, u := range urls {\n\t\tgo fetch(u)\n\t}\n}\n',
            'func notify(users []User) {\n\tfor _, u := range users {\n\t\tgo func() { send(u) }()\n\t}\n}\n',
            'func (s *Service) sync(ctx context.Context, items []Item) {\n\tvar wg sync.WaitGroup\n\tfor i, it := range items {\n\t\twg.Add(1)\n\t\tgo func(i int, it Item) {\n\t\t\tdefer wg.Done()\n\t\t\ts.push(ctx, it)\n\t\t}(i, it)\n\t}\n\twg.Wait()\n}\n',
            'func fetchAll(urls []string) {\n\tvar wg sync.WaitGroup\n\tfor _, url := range urls {\n\t\twg.Go(func() { fetch(url) })\n\t}\n\twg.Wait()\n}\n',
            'import "golang.org/x/sync/errgroup"\nfunc fetchAll(ctx context.Context, urls []string) error {\n\tg, ctx := errgroup.WithContext(ctx)\n\tfor _, url := range urls {\n\t\tg.Go(func() error { return fetch(ctx, url) })\n\t}\n\treturn g.Wait()\n}\n',
        ],
        "good": [
            'import "golang.org/x/sync/errgroup"\nfunc fetchAll(ctx context.Context, urls []string) error {\n\tg, ctx := errgroup.WithContext(ctx)\n\tg.SetLimit(8)\n\tfor _, u := range urls {\n\t\tg.Go(func() error { return fetch(ctx, u) })\n\t}\n\treturn g.Wait()\n}\n',
            'func fetchAll(urls []string) {\n\tsem := make(chan struct{}, 8)\n\tfor _, u := range urls {\n\t\tsem <- struct{}{}\n\t\tgo func() { defer func() { <-sem }(); fetch(u) }()\n\t}\n}\n',
            'func run(files []string) {\n\tlimit := make(chan struct{}, 4)\n\tfor _, p := range files {\n\t\tlimit <- struct{}{}\n\t\tgo func(p string) { defer func() { <-limit }(); check(p) }(p)\n\t}\n}\n',
            'func accept(chans <-chan ssh.NewChannel) {\n\tfor ch := range chans {\n\t\tgo serve(ch)\n\t}\n}\n',
            'func start(s *Server) {\n\tfor _, l := range s.listeners {\n\t\tgo s.serve(l)\n\t}\n\tnames := []string{"a", "b"}\n\tfor _, n := range names {\n\t\tgo warm(n)\n\t}\n}\n',
            'func match(files []string) {\n\tn := runtime.GOMAXPROCS(0)\n\tfor i := range n {\n\t\tgo scan(i, files)\n\t}\n}\n',
        ],
    },
    {
        "id": "go-sleep-in-handler",
        "rule": "P9",
        "level": "check",
        "langs": ["go"],
        "check": check_sleep_in_handler,
        "message": "time.Sleep inside an HTTP handler ignores request cancellation and ties up the goroutine",
        "fix": "wait with select { case <-time.After(d): case <-r.Context().Done(): return }, or move the wait to a background job",
        "ref": REF,
        "bad": [
            'import ("net/http"; "time")\nfunc handler(w http.ResponseWriter, r *http.Request) {\n\ttime.Sleep(2 * time.Second)\n\tw.WriteHeader(http.StatusOK)\n}\n',
            'import ("github.com/gin-gonic/gin"; "time")\nfunc handler(c *gin.Context) {\n\ttime.Sleep(500 * time.Millisecond)\n\tc.Status(200)\n}\n',
            'import ("net/http"; "time")\nfunc main() {\n\tmux.HandleFunc("/poll", func(w http.ResponseWriter, r *http.Request) {\n\t\tfor !ready() {\n\t\t\ttime.Sleep(time.Second)\n\t\t}\n\t})\n}\n',
        ],
        "good": [
            'import ("net/http"; "time")\nfunc handler(w http.ResponseWriter, r *http.Request) {\n\tt := time.NewTimer(2 * time.Second)\n\tdefer t.Stop()\n\tselect { case <-t.C: case <-r.Context().Done(): return }\n}\n',
            'import "time"\nfunc worker() {\n\ttime.Sleep(time.Second)\n}\n',
            'import ("net/http"; "time")\nfunc start(w http.ResponseWriter, r *http.Request) {\n\tgo func() {\n\t\ttime.Sleep(time.Minute)\n\t\tcleanup()\n\t}()\n\tw.WriteHeader(http.StatusAccepted)\n}\n',
        ],
    },
]
