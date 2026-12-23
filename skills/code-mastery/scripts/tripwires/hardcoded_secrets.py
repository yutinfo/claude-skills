#!/usr/bin/env python3
"""Hardcoded-secret tripwires for self_check.py (language key: any / json).

Detects private keys, provider-format credentials (formats checked 2026-12
against the providers' docs and the public gitleaks rule set), JWT literals,
connection strings with inline passwords, literal fallbacks of secret
environment variables, and generic secret assignments. Every rule masks
excerpts; messages name the kind of secret and the variable, never the value.

Scope decisions:
- .env, .env.local and .env.*.local are skipped unless git holds them or would
  take them (ctx.tracked): they are where a local secret belongs.
- Documentation and tests are skipped by the guessing rules (generic, fallback,
  JWT, local connection strings), not by the exact formats.
- Obvious fakes (repeats, sequences, EXAMPLE, low entropy) never count.

Contract: README.md.
Test alone: python3 ../self_check.py --self-test --pack hardcoded_secrets
Exit codes (through the engine): 0 = clean, 1 = FIX findings, 2 = usage / I/O error.
"""
from __future__ import annotations

import base64
import json
import math
import re

REF = "references/supply-chain-deploy.md"

# ---------------------------------------------------------------------------
# Which files a rule skips
# ---------------------------------------------------------------------------

_LOCAL_DOTENV = re.compile(r"(?:^|/)\.env(?:\.local|\.[\w-]{1,40}\.local)?$")
_DOC_PATH = re.compile(r"\.(?:md|mdx|markdown|rst|adoc|asciidoc|txt)$|(?:^|/)(?:README|CHANGELOG|LICENSE)[^/]*$", re.I)
_TEST_PATH = re.compile(
    r"(?:^|/)(?:tests?|__tests__|specs?|testdata|fixtures|mocks|e2e)/|(?:^|/)(?:test_[^/]*|conftest)\.py$"
    r"|_(?:test|spec)\.\w{2,4}$|\.(?:test|spec)\.\w{2,4}$|Tests?\.(?:java|kt|cs|php|swift)$", re.I)
_LOCALE_PATH = re.compile(
    r"(?:^|/)(?:i18n|l10n|locales?|translations?|lang|languages|messages)/"
    r"|\.(?:po|pot|xlf|xliff|strings|arb)$"
    r"|(?:^|/)(?:en|es|fr|de|ja|ko|zh|pt|ru|th|it|nl)(?:[-_][A-Za-z]{2,4})?\.(?:json|ya?ml)$",
    re.I,
)


def _local_dotenv(ctx):
    """A .env file that stays on this machine."""
    return ctx.tracked is not True and _LOCAL_DOTENV.search(ctx.rel) is not None


def _noise_path(ctx):
    """Docs, tests and local .env files: invented passwords are normal there."""
    return any(rx.search(ctx.rel) for rx in (_DOC_PATH, _TEST_PATH)) or _local_dotenv(ctx)


_THROWAWAY_STORE = re.compile(r"(?:^|/)(?:debug|test|dummy|sample|example)[^/]*$|(?:^|/)[^/]*(?:truststore|cacerts)[^/]*$", re.I)


def check_keystore_file(ctx):
    """A key store that git holds or would take. Its content is never read."""
    if ctx.tracked is not False and not _TEST_PATH.search(ctx.rel) and not _THROWAWAY_STORE.search(ctx.rel):
        yield 0, None


_RUST_TEST = re.compile(r"^\s{0,40}#\[(?:cfg\(test\)|test|tokio::test)")


def _tests_from(ctx):
    """Line of the first inline unit test of a Rust file; guesses stop there."""
    if "#[" in ctx.text:
        for i, line in enumerate(ctx.lines):
            if "#[" in line and _RUST_TEST.match(line):
                return i + 1
    return len(ctx.code_lines) + 1


# ---------------------------------------------------------------------------
# Is this value a real secret?
# ---------------------------------------------------------------------------

_REPEAT_CHAR = re.compile(r"(.)\1{5,}")
_FAKE_WORD = re.compile(
    r"example|placeholder|redacted|masked|dummy|sample|fake|mock|change[_-]?(?:me|this|it)|^change[_-]|replace[_-]?(?:me|this|with)"
    r"|your[_-]|insert[_-]|todo|fixme|xxxx|abcdefg|0{6,}|012345|123456789|987654321|qwerty|\.\.\.|\bdemo",
    re.I,
)
_TEMPLATE_VAL = re.compile(
    r"\$\{|\$\(|^\$[A-Za-z_]|\$[A-Z_][A-Z0-9_]{2}|\{\{|<%|#\{|<[A-Za-z][A-Za-z0-9_ .-]{0,50}>|%[sdv]|%\([A-Za-z0-9_]+\)[sd]|\{[A-Za-z0-9_.]*\}|^__\w+__$|^@\w+@$"
)


def _entropy(text):
    if not text:
        return 0.0
    n = float(len(text))
    ent = 0.0
    for ch in set(text):
        p = text.count(ch) / n
        ent -= p * math.log(p, 2)
    return ent


def _char_classes(text):
    return (any("a" <= c <= "z" for c in text) + any("A" <= c <= "Z" for c in text)
            + any("0" <= c <= "9" for c in text) + any(not c.isalnum() for c in text))


def _is_fake(val):
    """Placeholder, template or test pattern instead of a real value."""
    return not val or any(rx.search(val) for rx in (_REPEAT_CHAR, _FAKE_WORD, _TEMPLATE_VAL))


# ---------------------------------------------------------------------------
# Private key blocks (PEM / OpenSSH / PGP)
# ---------------------------------------------------------------------------

_PRIVKEY_BEGIN = re.compile(
    r"-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED) )?PRIVATE KEY-----"
    r"|-----BEGIN PGP PRIVATE KEY BLOCK-----"
)
_PEM_META_LINE = re.compile(r"^(?:Proc-Type|DEK-Info|Version|Comment|Hash|Charset)[ \t]*:", re.I)
# a body line, alone or as a quoted piece of a concatenation: "MIIE...\n" +
_PEM_B64_LINE = re.compile(r"^[\"'`]?[A-Za-z0-9+/=]{24,}(?:\\r|\\n)*[\"'`]?[ \t]*[+.,;)\\]?$")
_ESCAPED_PEM_BODY = re.compile(
    r"^(?:\\r|\\n)+(?:(?:Proc-Type|DEK-Info|Version|Comment):[^\\]{1,80}(?:\\r|\\n)+){0,4}([A-Za-z0-9+/=]{24,})"
)


def check_private_key(ctx):
    """Report private key blocks with key material (not a bare header check)."""
    if "PRIVATE KEY" not in ctx.text or _local_dotenv(ctx):
        return
    lines = ctx.lines
    for i, line in enumerate(lines):
        m = _PRIVKEY_BEGIN.search(line)
        if m is None:
            continue
        esc = _ESCAPED_PEM_BODY.match(line[m.end():])
        if esc is not None:
            if not _is_fake(esc.group(1)):
                yield i + 1, None
            continue
        for nxt in lines[i + 1:i + 9]:
            nxt = nxt.strip()
            if not nxt or _PEM_META_LINE.match(nxt):
                continue
            if _PEM_B64_LINE.match(nxt) and not _REPEAT_CHAR.search(nxt[:40]):
                yield i + 1, None
            break


# ---------------------------------------------------------------------------
# GCP service-account JSON
# ---------------------------------------------------------------------------

_SA_TYPE = re.compile(r'"type"\s*:\s*"service_account"')
_SA_PRIVKEY = re.compile(r'"private_key"\s*:\s*"([^"\n]{20,})"')


def check_gcp_service_account(ctx):
    """Report the private_key line of a service-account credential file."""
    if _SA_TYPE.search(ctx.code) is None:
        return
    m = _SA_PRIVKEY.search(ctx.code)
    if m is not None and not _is_fake(m.group(1)):
        yield ctx.line_of(m.start()), None


# ---------------------------------------------------------------------------
# Provider formats
# ---------------------------------------------------------------------------

_NAME_BEFORE = re.compile(r"([A-Za-z_][\w.-]{1,60})[\"']?\s{0,20}(?::=|=>|[:=])\s{0,20}[\"'`]?(?:Bearer )?$")


def _provider(kind, rx, prefix_len, words, min_entropy=3.0, skip=None):
    """A check function for one credential format. words: a line with none of
    them is not searched. prefix_len: characters that every key shares."""
    def check(ctx):
        if not any(w in ctx.text for w in words) or _local_dotenv(ctx):
            return
        for i, line in enumerate(ctx.lines):
            if not any(w in line for w in words):
                continue
            for m in rx.finditer(line):
                body = m.group()[prefix_len:]
                if _is_fake(body) or _entropy(body) < min_entropy:
                    continue
                if skip is not None and skip(ctx, i):
                    continue
                name = _NAME_BEFORE.search(line[max(0, m.start() - 100):m.start()])
                yield i + 1, "%s committed in the file%s" % (kind, " (%s)" % name.group(1)[:40] if name else "")
                break
    return check


_AWS_ID = re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[A-Z2-7]{16}(?![A-Za-z0-9])")
_AWS_SECRET = re.compile(
    r"secret_?access_?key[\"']?\s{0,20}(?:=>|:=|[:=])\s{0,20}[\"'`]?([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])", re.I)
_GITHUB = re.compile(
    r"(?<![A-Za-z0-9_])(?:gh[pour]_[A-Za-z0-9]{36,255}|ghs_[A-Za-z0-9._-]{36,1200}"
    r"|github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59})(?![A-Za-z0-9_])")
_GITLAB = re.compile(r"(?<![A-Za-z0-9_-])gl(?:pat|dt|rt|soat)-[A-Za-z0-9_-]{20,300}(?![A-Za-z0-9_-])")
_SLACK = re.compile(
    r"(?<![A-Za-z0-9_-])(?:xox[bpoars]-[0-9]{8,14}-[0-9]{8,14}(?:-[0-9]{8,14})?-[A-Za-z0-9]{20,64}"
    r"|xapp-[0-9]-[A-Z0-9]{8,14}-[0-9]{8,16}-[a-f0-9]{40,80})(?![A-Za-z0-9_-])")
_SLACK_HOOK = re.compile(r"hooks\.slack\.com/(?:services|workflows|triggers)/[A-Z0-9]{8,14}/[A-Z0-9]{8,14}/[A-Za-z0-9]{20,48}(?![A-Za-z0-9])")
_STRIPE = re.compile(r"(?<![A-Za-z0-9_])(?:(?:sk|rk)_live_[A-Za-z0-9]{16,250}|whsec_[A-Za-z0-9+/]{32,64}={0,2})(?![A-Za-z0-9_])")
_GOOGLE = re.compile(r"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])")
_GOCSPX = re.compile(r"(?<![A-Za-z0-9_-])GOCSPX-[A-Za-z0-9_-]{28}(?![A-Za-z0-9_-])")
_SENDGRID = re.compile(r"(?<![A-Za-z0-9_.-])SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])")
_NPM = re.compile(r"(?<![A-Za-z0-9_])npm_[A-Za-z0-9]{36}(?![A-Za-z0-9_])")
_PYPI = re.compile(r"(?<![A-Za-z0-9_-])pypi-Ag(?:EIcHlwaS5vcmc|ENdGVzdC5weXBpLm9yZw)[A-Za-z0-9_-]{50,1000}(?![A-Za-z0-9_-])")
_ANTHROPIC = re.compile(r"(?<![A-Za-z0-9_-])sk-ant-[a-z]{2,8}[0-9]{2}-[A-Za-z0-9_-]{24,200}(?![A-Za-z0-9_-])")
_OPENAI = re.compile(
    r"(?<![A-Za-z0-9_-])sk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,200}|or-v1-[0-9a-f]{64}"
    r"|[A-Za-z0-9]{32,64})(?![A-Za-z0-9_-])")
_HF = re.compile(r"(?<![A-Za-z0-9_])hf_[A-Za-z0-9]{34}(?![A-Za-z0-9_])")
_DO = re.compile(r"(?<![A-Za-z0-9_])do[por]_v1_[0-9a-f]{64}(?![A-Za-z0-9_])")
_SHOPIFY = re.compile(r"(?<![A-Za-z0-9_])shp(?:at|ss|ca|pa)_[0-9a-fA-F]{32}(?![A-Za-z0-9_])")
_TELEGRAM = re.compile(r"(?<![A-Za-z0-9_:-])(?:bot)?[0-9]{8,10}:AA[A-Za-z0-9_-]{33}(?![A-Za-z0-9_-])")
_AZURE = re.compile(r"\b(?:AccountKey|SharedAccessKey)=[A-Za-z0-9+/]{43,88}={0,2}(?![A-Za-z0-9+/=])")
_AZURITE = "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsu"   # public key of the local emulator
_OTHER = (
    ("HashiCorp Vault token", "hvs.", re.compile(r"(?<![\w.-])hvs\.[A-Za-z0-9_-]{90,120}(?![A-Za-z0-9_-])")),
    ("Databricks token", "dapi", re.compile(r"(?<![\w-])dapi[a-f0-9]{32}(?:-\d)?(?![A-Za-z0-9_-])")),
    ("Supabase secret key", "sb_secret_", re.compile(r"(?<![\w-])sb_secret_[A-Za-z0-9_-]{22}_[A-Za-z0-9_-]{8}(?![A-Za-z0-9_-])")),
    ("Notion token", "ntn_", re.compile(r"(?<![\w-])ntn_[0-9]{11}[A-Za-z0-9]{35}(?![A-Za-z0-9_-])")),
    ("Linear API key", "lin_api_", re.compile(r"(?<![\w-])lin_api_[A-Za-z0-9]{40}(?![A-Za-z0-9_-])")),
    ("Doppler token", "dp.pt.", re.compile(r"(?<![\w-])dp\.pt\.[A-Za-z0-9]{43}(?![A-Za-z0-9_-])")),
    ("Postman API key", "PMAK-", re.compile(r"(?<![\w-])PMAK-[a-f0-9]{24}-[a-f0-9]{34}(?![A-Za-z0-9_-])")),
    ("Grafana service-account token", "glsa_", re.compile(r"(?<![\w-])glsa_[A-Za-z0-9]{32}_[A-Fa-f0-9]{8}(?![A-Za-z0-9_-])")),
    ("Perplexity API key", "pplx-", re.compile(r"(?<![\w-])pplx-[A-Za-z0-9]{48}(?![A-Za-z0-9_-])")),
)

_FIREBASE_NEAR = re.compile(r"authDomain|messagingSenderId|firebaseapp\.com|FirebaseOptions|mobilesdk_app_id|FIREBASE", re.I)
_FIREBASE_FILE = re.compile(r"(?:^|/)(?:google-services\.json|GoogleService-Info\.plist|firebase[\w.-]*)$", re.I)


def _is_firebase_key(ctx, i):
    """A Firebase web or app key identifies the project; Google documents it as public."""
    if _FIREBASE_FILE.search(ctx.rel):
        return True
    return any(_FIREBASE_NEAR.search(ln) for ln in ctx.lines[max(0, i - 8):i + 9])


def check_openai_key(ctx):
    if "sk-" not in ctx.text or _local_dotenv(ctx):
        return
    for i, line in enumerate(ctx.lines):
        if "sk-" not in line:
            continue
        for m in _OPENAI.finditer(line):
            body = m.group()[3:]
            if _is_fake(body) or _entropy(body) < 3.0:
                continue
            # a key has digits and letters; sk-<words> is a CSS class or a slug
            if not any(c.isdigit() for c in body) or not any(c.isalpha() for c in body):
                continue
            name = _NAME_BEFORE.search(line[max(0, m.start() - 100):m.start()])
            yield i + 1, "OpenAI-style API key (sk-...) committed in the file%s" % (
                " (%s)" % name.group(1)[:40] if name else "")
            break


def check_aws_secret_key(ctx):
    if _local_dotenv(ctx):
        return
    for i, line in enumerate(ctx.lines):
        m = _AWS_SECRET.search(line)
        if m is not None and not _is_fake(m.group(1)) and _entropy(m.group(1)) >= 4.0 and _char_classes(m.group(1)) >= 3:
            yield i + 1, None


def check_other_provider(ctx):
    if _local_dotenv(ctx):
        return
    present = [o for o in _OTHER if o[1] in ctx.text]
    if not present:
        return
    for i, line in enumerate(ctx.lines):
        for kind, prefix, rx in present:
            m = rx.search(line) if prefix in line else None
            if m is not None and not _is_fake(m.group()[len(prefix):]) and _entropy(m.group()[len(prefix):]) >= 3.0:
                yield i + 1, "%s (%s...) committed in the file" % (kind, prefix)
                break


# ---------------------------------------------------------------------------
# JWT literals
# ---------------------------------------------------------------------------

_JWT_RX = re.compile(
    r"(?<![A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]{8,500})\.(eyJ[A-Za-z0-9_-]{8,2000})\.([A-Za-z0-9_-]{16,1000})(?![A-Za-z0-9_-])"
)


def _decode_b64url_json(seg):
    try:
        raw = base64.urlsafe_b64decode((seg + "=" * (-len(seg) % 4)).encode("ascii"))
        obj = json.loads(raw.decode("utf-8"))
        return obj if isinstance(obj, dict) else None
    except (ValueError, UnicodeDecodeError, RecursionError):
        return None


def check_jwt_literal(ctx):
    """Report JWTs that decode, except public ones (Supabase anon key, jwt.io demo)."""
    if "eyJ" not in ctx.text or _noise_path(ctx):
        return
    for i, line in enumerate(ctx.code_lines):
        if "eyJ" not in line:
            continue
        for m in _JWT_RX.finditer(line):
            header = _decode_b64url_json(m.group(1))
            claims = _decode_b64url_json(m.group(2))
            if header is None or claims is None or "alg" not in header:
                continue
            if claims.get("role") == "anon" or claims.get("sub") == "1234567890" or _REPEAT_CHAR.search(m.group(3)):
                continue
            if claims.get("role") == "service_role":
                yield i + 1, "Supabase service_role key in the file: it bypasses row-level security"
            else:
                yield i + 1, None
            break


# ---------------------------------------------------------------------------
# Connection strings with inline passwords
# ---------------------------------------------------------------------------

_URL_CONN_RX = re.compile(
    r"(?<![\w+.-])(postgres(?:ql)?|mysql2?|mariadb|cockroachdb|mssql|sqlserver|oracle|clickhouse|mongodb|redis|rediss"
    r"|valkeys?|amqps?|nats|smtps?|ldaps?|ftps?|sftp|https?)(?:\+\w{1,20})?://"
    r"([^:@/\s\"'`<>]{0,64}):([^@/\s\"'`<>]{1,128})@([A-Za-z0-9._\[\]:-]{1,160})",
    re.I,
)
_GO_MYSQL_RX = re.compile(r"[\"'`]([\w.-]{1,64}):([^@\s\"'`]{1,128})@tcp\(([\w.:\[\]-]{1,160})\)/")
_JDBC_RX = re.compile(r"\bjdbc:(\w{2,20}):[^\s\"'`]{0,20}//([\w.-]{1,160})[^\s\"'`]{0,200}?[?&;]password=([^&;\s\"'`<]{1,128})", re.I)
_QUOTED_RX = re.compile(r"\"([^\"\n]{16,800})\"|'([^'\n]{16,800})'|`([^`\n]{16,800})`")
_LIBPQ_HOST = re.compile(r"(?:^|\s)host=([^\s;,)]{1,160})(?=\s)")
_LIBPQ_PW = re.compile(r"(?:^|\s)password=([^\s;,)]{1,128})(?=\s|$)")
_ADO_HOST_KEYS = ("server", "data source", "host", "address", "addr", "hostname")
_CONN_PLACEHOLDER_PW = re.compile(
    r"^(?:(?:my|your|some|the|db|user|super|a)?[_-]?(?:password|passwd|pwd|pass|pw|passw0rd|secret|token|key)"
    r"|pas+|test|none|null|\*+|\.{2,}|[x?]+|%\w.*)$",
    re.I,
)
_LOCAL_PW = re.compile(
    r"^(?:postgres|mysql|root|admin|guest|user|rabbitmq|mongo|redis|minio(?:admin)?|dev|local|demo|app|odoo|sa|ci)$"
    r"|(?:^|[_-])(?:local|dev|devel|development|test|testing|ci|demo|e2e)(?:[_-]|$)",
    re.I,
)
_LOCAL_HOSTS = frozenset(["localhost", "127.0.0.1", "[::1]", "0.0.0.0", "host.docker.internal"])
_DOC_HOST = re.compile(
    r"(?:^|\.)example(?:\.\w{2,6})?$|\.(?:invalid|test|example)$|^(?:\w{0,8}host(?:name)?|server(?:name)?|domain|hostname\.com|host\.com|domain\.com)$"
    r"|^(?:192\.0\.2|198\.51\.100|203\.0\.113)\.",
    re.I,
)


def _host_kind(host):
    """'doc' (documentation host), 'local' (loopback or a bare service name) or 'remote'."""
    h = host.strip().lower()
    if h.startswith("tcp:"):
        h = h[4:]
    if h.startswith("["):
        h = h[:h.find("]") + 1]
    else:
        h = re.split(r"[:,\\]", h, 1)[0]
    if h in _LOCAL_HOSTS or h.endswith(".localhost") or h in ("", ".", "(local)"):
        return "local"
    if _DOC_HOST.search(h):
        return "doc"
    return "remote" if "." in h.strip(".") else "local"


def _conn_candidates(line):
    """Yield (scheme, user, password, host) of every connection string on the line."""
    if "://" in line and "@" in line:
        for m in _URL_CONN_RX.finditer(line):
            yield m.group(1).lower(), m.group(2), m.group(3), m.group(4)
    low = line.lower()
    if "@tcp(" in low:
        for m in _GO_MYSQL_RX.finditer(line):
            yield "mysql", m.group(1), m.group(2), m.group(3)
    if "password=" not in low and "pwd=" not in low and "password =" not in low:
        return
    if "jdbc:" in low:
        for m in _JDBC_RX.finditer(line):
            yield "jdbc:" + m.group(1).lower(), "", m.group(3), m.group(2)
        return
    literals = [a or b or c for a, b, c in _QUOTED_RX.findall(line)] or [line]
    for lit in literals:
        if lit.count(";") >= 1:
            pairs = {}
            for part in lit.split(";"):
                key, eq, val = part.partition("=")
                if eq:
                    # NAME=Server=db;... in a .env file or a shell line
                    if "=" in val and val.partition("=")[0].strip().lower() in _ADO_HOST_KEYS:
                        key, _eq, val = val.partition("=")
                    pairs[re.split(r"[:\"']", key)[-1].strip().lower()] = val.strip()
            host = next((pairs[k] for k in _ADO_HOST_KEYS if k in pairs), None)
            pw = pairs.get("password") or pairs.get("pwd")
            if host and pw:
                yield "ADO.NET", pairs.get("user id") or pairs.get("uid") or "", pw, host
        else:
            h, p = _LIBPQ_HOST.search(lit + " "), _LIBPQ_PW.search(lit)
            if h and p:
                yield "libpq", "", p.group(1), h.group(1)


def _conn_hits(ctx, want):
    if _local_dotenv(ctx):
        return
    for i, line in enumerate(ctx.code_lines):
        if "=" not in line and "@" not in line:
            continue
        for scheme, user, pw, host in _conn_candidates(line):
            pw = pw.strip().rstrip("\\")
            if len(pw) < 3 or _CONN_PLACEHOLDER_PW.match(pw) or _is_fake(pw) or any(c in pw for c in "${}<>([]"):
                continue
            if any(c in host for c in "${}<>%"):
                continue
            kind = _host_kind(host)
            if kind != want or (kind == "local" and (pw.lower() == user.lower() or _LOCAL_PW.search(pw))):
                continue
            yield i + 1, scheme
            break


def check_connstring_remote(ctx):
    in_test = _TEST_PATH.search(ctx.rel) is not None
    for line_no, scheme in _conn_hits(ctx, "remote"):
        if in_test and scheme.startswith(("http", "ftp")):
            continue   # URL-parser and proxy tests
        yield line_no, "Password written into a %s connection string for a remote host" % scheme


_CI_PATH = re.compile(r"(?:^|/)\.github/|(?:^|/)\.gitlab-ci")


def check_connstring_local(ctx):
    if _noise_path(ctx) or _CI_PATH.search(ctx.rel):
        return   # a throwaway service container or an example in the docs
    stop = _tests_from(ctx)
    for line_no, scheme in _conn_hits(ctx, "local"):
        if line_no >= stop:
            break
        yield line_no, "Password written into a %s connection string (local or service host)" % scheme


# ---------------------------------------------------------------------------
# Fallbacks of secret environment variables
# ---------------------------------------------------------------------------

_DESC_SUFFIX = re.compile(
    r"(?:^|_)(?:url|uri|endpoint|host|port|path|file|dir|name|id|header|param|type|kind|format|length|len|min|max|count"
    r"|size|timeout|ttl|expiry|expires|age|prefix|suffix|pattern|regex|label|title|hint|prompt|msg|message|error|desc"
    r"|env|var|hash|algo|algorithm|method|scheme|scope|scopes|claim|issuer|audience|column|table|mode|level|flag"
    r"|enabled|required|region|limit|budget|rate|cost|usage|user|username|email|account|provider|driver|version)$")
_SECRET_NAME = re.compile(
    r"(?:^|_|pg|db)(?:password|passwd|passphrase|pwd|pass|secret(?:_key(?:_base)?)?|api_?key|access_key|private_key|auth_token"
    r"|access_token|refresh_token|bearer_token|api_token|app_token|bot_token|signing_key|encryption_key|master_key|app_key"
    r"|jwt_key|token)$")
_NOT_SECRET_NAME = re.compile(r"(?:^|_)(?:public|test|tests|e2e|mock|fake|dummy|example|sample|csrf|xsrf)(?:_|$)")
_NON_SECRET_DEFAULTS = frozenset(
    "true false null none nil undefined auto default disabled off unset missing unknown n/a empty anonymous not-set "
    "not_set notset".split())

_STR = r"(?:\"([^\"\n]{3,160})\"|'([^'\n]{3,160})'|`([^`\n]{3,160})`)"
_KEY = r"[\"']([A-Za-z_][\w.:-]{1,80})[\"']"
_OR = r"(?:\|\||\?\?|\?:|\bor\b)\s{0,80}"

# callee("NAME", "literal"): the callee decides whether this reads configuration
_GET_DEFAULT = re.compile(
    r"(?<![\w.:>-])([\w.:>-]{1,60})(?:<\w{1,20}>)?\(\s{0,80}" + _KEY
    + r"\s{0,20},\s{0,80}(?:default(?:_?[vV]alue)?\s{0,4}[=:]\s{0,4})?" + _STR + r"\s{0,80},?\s{0,80}\)")
_GET_OR = re.compile(
    r"(?<![\w.:>-])([\w.:>-]{1,60})(?:<\w{1,20}>)?\(\s{0,80}" + _KEY + r"\s{0,80}\)\s{0,80}" + _OR + _STR)
_GETTER = re.compile(
    r"(?:^|[.:>])(?:get_?env\w{0,20}|(?:os\.)?environ[.](?:get|setdefault)|env(?:[.](?:get|str|fetch|string))?|fetch_?env\w{0,10}"
    r"|\w{0,20}env_?or\w{0,20}|env_?(?:str|string|default)\w{0,10}|config(?:uration)?(?:_?service)?(?:[.]get\w{0,10}|->get)?|getordefault"
    r"|viper[.]setdefault|string[.]fromenvironment)$", re.I)

# the last word of such a callee, then "(" and a quote: a quick test before the two regexes above
_GETTER_CALL = re.compile(
    r"(?:env\w{0,20}|(?:environ|env|config\w{0,20}|service)(?:[.]|->)\w{1,20}|config\w{0,20}|default|fromenvironment)"
    r"(?:<\w{1,20}>)?\(\s{0,80}[\"']", re.I)

_FALLBACKS = (
    # process.env.X || 'lit', process.env["X"] ?? "lit", import.meta.env.X, (process.env.X as string) || 'lit'
    re.compile(r"\b(?:process|Bun|import\.meta)\.env(?:\??\.([A-Za-z_]\w{0,80})|\[\s{0,8}" + _KEY + r"\s{0,8}\])"
               r"!?(?:\s{1,4}as\s{1,4}string)?\s{0,4}\)?\s{0,80}" + _OR + _STR),
    # ENV["X"] || "lit", $_ENV['X'] ?? 'lit', Configuration["Jwt:Key"] ?? "lit"
    re.compile(r"(?:\bENV|\$_(?:ENV|SERVER)|\$env|\bos\.environ|onfig(?:uration)?)\[\s{0,8}" + _KEY + r"\s{0,8}\]!?\s{0,80}" + _OR + _STR),
    # env::var("X").unwrap_or("lit".into()), .unwrap_or_else(|_| "lit".to_string())
    re.compile(r"\benv::var\(\s{0,8}" + _KEY + r"\s{0,8}\)\s{0,80}\.unwrap_or(?:_else)?\([^{}\"\n]{0,30}" + _STR),
    # zod: JWT_SECRET: z.string().min(8).default("lit"); envalid: X: str({ default: "lit" })
    re.compile(r"(?<![\w.])([A-Z][A-Z0-9_]{2,60})\s{0,4}:\s{0,4}(?:z|v|t)\.[^\n;{}]{0,120}\.default\(\s{0,8}" + _STR),
    re.compile(r"(?<![\w.])([A-Z][A-Z0-9_]{2,60})\s{0,4}:\s{0,4}str\(\s{0,4}\{[^{}\n]{0,120}\bdefault\s{0,4}:\s{0,4}" + _STR),
    # Go: if secret == "" { secret = "lit" }
    re.compile(r"\bif\s{1,4}([A-Za-z_]\w{0,60})\s{0,4}==\s{0,4}\"\"\s{0,4}\{\s{0,40}\1\s{0,4}=\s{0,4}" + _STR),
)
_SHELL_DEFAULT = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]{2,60}):?[-=]([^}${\n\"'`]{3,120})\}")
_SPRING_DEFAULT = re.compile(r"\$\{([A-Za-z_][\w.-]{2,60}):([^}${\n\"'?=+-][^}${\n\"']{2,120})\}")
_SPRING_LANGS = frozenset(["java", "kotlin", "yaml", "ini", "xml"])
_DESTRUCTURE = re.compile(r"\b(?:const|let|var)\s{1,4}\{([^{}]{1,800})\}\s{0,4}=\s{0,4}process\.env\b")
_DESTRUCTURE_ITEM = re.compile(r"(?<![\w.])([A-Za-z_]\w{0,60})\s{0,4}(?::\s{0,4}\w{1,60}\s{0,4})?=\s{0,4}" + _STR)


def _snake(name):
    """jwtSecret, Jwt:Key, jwt.secret, X-Api-Key -> jwt_secret, jwt_key, jwt_secret, x_api_key"""
    name = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", re.sub(r"([A-Z])([A-Z][a-z])", r"\1_\2", name))
    return re.sub(r"[.:\-]+", "_", name).lower()


def _secret_env_name(name):
    n = _snake(name)
    return bool(_SECRET_NAME.search(n)) and not _DESC_SUFFIX.search(n) and not _NOT_SECRET_NAME.search(n)


def _literal_default(name, val):
    v = val.strip()
    if len(v) < 3 or v.lower() in _NON_SECRET_DEFAULTS or _TEMPLATE_VAL.search(v) or _SCAFFOLD.search(v):
        return False
    if re.match(r"^[a-z]+(?:_[a-z]+)+$", v) and not re.search(r"pass|pwd|secret|token|jwt|api|auth|sign|encr", name, re.I):
        return False                                    # a cache or layout key: an identifier
    if v.startswith(("/", "http://", "https://", "./", "~")):
        return False
    if v.isdigit():
        return len(v) >= 4 and re.search(r"pass|pwd|secret", name, re.I) is not None
    return True


_SCAFFOLD = re.compile(r"^your[-_ ]|^guest$", re.I)       # queue.php and RabbitMQ defaults of a new project
_DEV_PATH = re.compile(r"(?:^|/)(?:dev|local|localhost)/", re.I)
_COMPOSE = re.compile(r"(?:^|/)(?:docker-)?compose(?!.*prod)[^/]*\.ya?ml$", re.I)


def check_env_fallback(ctx):
    """Report secret-named settings that are read with a literal default."""
    if _noise_path(ctx) or _DEV_PATH.search(ctx.rel):
        return
    code = ctx.code
    found = {}
    compose = _COMPOSE.search(ctx.rel) is not None

    def add(pos, name, val):
        if compose and val.isalpha() and len(val) <= 12:
            return                                      # ${PG_PASSWORD:-app} of a local stack
        if _secret_env_name(name) and _literal_default(name, val):
            found.setdefault(ctx.line_of(pos), name)

    if re.search(r"env|config|getordefault|setdefault", code, re.I):
        for rx in (_GET_DEFAULT, _GET_OR) if _GETTER_CALL.search(code) else ():
            for m in rx.finditer(code):
                if _GETTER.search(m.group(1)):
                    add(m.end(), m.group(2), m.group(3) or m.group(4) or m.group(5))
        for rx in _FALLBACKS:
            if not ctx.may_match(rx):
                continue
            for m in rx.finditer(code):
                groups = [g for g in m.groups() if g is not None]
                add(m.end(), groups[0], groups[-1])
        for m in _DESTRUCTURE.finditer(code):
            for item in _DESTRUCTURE_ITEM.finditer(m.group(1)):
                add(m.start(1) + item.start(), item.group(1), item.group(2) or item.group(3) or item.group(4))
    if "${" in code:
        for m in _SHELL_DEFAULT.finditer(code):
            add(m.start(), m.group(1), m.group(2))
        if ctx.lang in _SPRING_LANGS:
            for m in _SPRING_DEFAULT.finditer(code):
                add(m.start(), m.group(1), m.group(2))
    for line in sorted(found):
        yield line, "Literal default for %s: when it is unset, the secret is public" % found[line][:50]


# ---------------------------------------------------------------------------
# Generic secret assignments
# ---------------------------------------------------------------------------

_GENERIC_KEY = re.compile(
    r"(?:^|_|db|pg)(password|passwd|passphrase|pwd|secret|api_?key|access_key|private_key|client_secret"
    r"|auth_token|access_token|refresh_token|bearer_token|token|signing_key|encryption_key|master_key"
    r"|jwt_secret|jwt_key|secret_key_base|secret_key)$")
_NOT_HELD = re.compile(   # names that describe a secret, a transformed one, or a public one
    r"(?:^|_)(?:hashed|encrypted|sealed|masked|public|expected|invalid|wrong|bad|old|new|current|confirm|repeat|forgot|reset"
    r"|csrf|xsrf|page|cursor|next|prev|previous|last|first|significant|syntax|lexer|parser|css|design|color|cache|primary"
    r"|foreign|partition|sort|group|routing|shortcut|test|mock|fake|dummy|example|sample|existing|image_pull)(?:_|$)")
_ASSIGN = re.compile(
    r"(?<![\w\"'-])([\"']?)([A-Za-z_][\w.-]{2,60})\1(?:\[\d{0,4}\]|\])?"
    r"(?:\s{0,4}:\s{0,4}&?(?:'static\s)?[A-Za-z][\w.<>?]{0,30}(?=\s{0,4}=))?"
    r"\s{0,40}(?:=>|:=|=(?!=)|:(?!:))\s{0,40}(?:@|[LrbuB]|\w{0,20}String(?:::from)?\()?"
    r"(?:\"([^\"\n]{8,200})\"|'([^'\n]{8,200})'|`([^`\n]{8,200})`)")
_ASSIGN_BARE = re.compile(r"^\s{0,40}(?:-\s{1,4})?(?:export\s{1,4})?([A-Za-z_][\w.-]{2,60})\s{0,20}[:=]\s{0,20}([^\s#;\"'<>|&]{1}[^\s\"'<>]{7,200})\s*$")
_BARE_LANGS = frozenset(["env", "ini", "yaml", "shell"])
_K8S_ENV_NAME = re.compile(r"^\s{0,40}(?:-\s{1,4})?name\s{0,4}:\s{0,4}[\"']?([A-Za-z_]\w{2,60})[\"']?\s*$")
_K8S_ENV_VALUE = re.compile(r"^\s{0,40}value\s{0,4}:\s{0,4}[\"']?([^\s\"']{8,200})[\"']?\s*$")
_XML_ELEM = re.compile(r"<([A-Za-z_][\w.-]{2,60})>\s{0,20}([^<>\s]{8,200})\s{0,20}</\1>")
_XML_KV = re.compile(r"\b(?:key|name)\s{0,4}=\s{0,4}\"([\w.:-]{3,80})\"\s{1,20}value\s{0,4}=\s{0,4}\"([^\"\n]{8,200})\"", re.I)
_PHP_DEFINE = re.compile(r"\bdefine\(\s{0,4}[\"']([A-Za-z_]\w{2,60})[\"']\s{0,4},\s{0,4}[\"']([^\"'\n]{8,200})[\"']")
_NOT_A_VALUE = re.compile(
    r"^(?:https?|wss?|ftp|file|s3|gs|urn|arn|data|blob|env|vault|op|ssm|secretsmanager)[:/]"
    r"|^[/~.@]|^[A-Z]:\\|\.[a-z]{2,4}$|[/\\][^/\\]+[/\\]"
    r"|^\w+\([^()]{0,80}\)$"                                          # VARCHAR(255), str()
    r"|(?:^|\|)(?:required|nullable|string|sometimes|confirmed|(?:min|max|size|between|regex):[^|]{1,40})(?:\||$)"  # Laravel validation
    r"|^\$(?:2[abxy]|argon2\w{0,2}|pbkdf2|scrypt|[156y])\$|^(?:pbkdf2|bcrypt|argon2|sha\d{1,3}|ENC)[$:_(\[]"  # a hash, not a secret
    r"|^(?:X-[A-Za-z-]+|application/|text/|#[0-9a-fA-F]{3,8}$)|^ENC\[|\(\?[=!:]|^\^|\\[dws]"
    r"|^[A-Z][A-Z0-9_]{3,60}$|^[a-z][a-z0-9]*(?:_[a-z0-9]+){1,5}$"      # a constant or a field name
    r"|^[a-z][\w-]*(?:\.[A-Za-z][\w-]*){1,5}$"                        # an i18n key or a property path
)
_CAMEL_WORDS = re.compile(r"^[a-z]{2,}(?:[A-Z][a-z]+){1,6}$")
_KEBAB_WORDS = re.compile(r"^[a-z]+[a-z0-9]*(?:-[a-z0-9]+){1,8}$")
_HEX_RE = re.compile(r"^[0-9a-fA-F]{32,128}$")
_CONFIG_LANGS = frozenset(["yaml", "json", "terraform", "toml"])


def _looks_like_secret(name, val, lang):
    v = val.strip()
    if len(v) < 8 or " " in v or "\t" in v or v.startswith(("AIza", "eyJ")) or _is_fake(v) or _NOT_A_VALUE.search(v):
        return False
    if not all(33 <= ord(c) < 127 for c in v):
        return False
    if v.isalpha() and (v.islower() or v.istitle()) and len(v) < 24:
        return False
    if _CAMEL_WORDS.match(v):
        return False
    if _snake(v).rstrip("0123456789").strip("_") in ("password", "passwd", "secret", "token", "api_key", "credentials", "client_secret"):
        return False
    if re.search(r"token|key", name) and "secret" not in name:
        # a real key is random: long, with digits and high entropy
        if _HEX_RE.match(v):
            return _entropy(v) >= 3.0
        return (any(c.isdigit() for c in v) and any(c.isalpha() for c in v) and not _KEBAB_WORDS.match(v)
                and ((len(v) >= 20 and _entropy(v) >= 3.4) or (len(v) >= 16 and _entropy(v) >= 3.6 and _char_classes(v) >= 3)))
    if lang in _CONFIG_LANGS and "secret" in name and _KEBAB_WORDS.match(v):
        return False   # the name of a Kubernetes or cloud secret
    if lang in ("yaml", "env") and _LOCAL_PW.search(v):
        return False   # says itself that it is for development
    return _entropy(v) >= 2.6


def _assignments(ctx, lines, i):
    line = lines[i]
    out = [(m.group(2), m.group(3) or m.group(4) or m.group(5)) for m in _ASSIGN.finditer(line)]
    lang = ctx.lang
    if lang in _BARE_LANGS:
        m = _ASSIGN_BARE.match(line)
        if m:
            out.append(m.groups())
        m = _K8S_ENV_VALUE.match(line) if lang == "yaml" and i else None
        prev = _K8S_ENV_NAME.match(lines[i - 1]) if m else None
        if prev:
            out.append((prev.group(1), m.group(1)))
    elif lang == "xml":
        out.extend(m.groups() for m in _XML_ELEM.finditer(line))
        out.extend(m.groups() for m in _XML_KV.finditer(line))
    elif lang == "php" and "define(" in line:
        out.extend(m.groups() for m in _PHP_DEFINE.finditer(line))
    return out


_KEYWORDISH = re.compile(r"pass|pwd|secret|key|token", re.I)
_ENV_READ = re.compile(r"\b(?:process|import\.meta)\.env\b|\bgetenv\b|\bos\.environ\.get\b")


def _k8s_secret_lines(lines):
    """Indexes of the lines of each `kind: Secret` document: the rule
    k8s-secret-committed reports those once per manifest."""
    out = set()
    start = 0
    for i in range(len(lines) + 1):
        if i == len(lines) or lines[i].startswith("---"):
            if any(re.match(r"kind:\s{0,4}[\"']?Secret[\"']?\s*$", ln) for ln in lines[start:i]):
                out.update(range(start, i))
            start = i
    return out


def check_generic_secret(ctx):
    """Report credential-named variables that hold a literal value."""
    if ctx.lang is None or _LOCALE_PATH.search(ctx.rel) or _noise_path(ctx):
        return
    if not _KEYWORDISH.search(ctx.code) and ctx.lang != "yaml":
        return
    lines = ctx.code_lines[:_tests_from(ctx) - 1]
    manifest = _k8s_secret_lines(lines) if ctx.lang == "yaml" else ()
    for i, line in enumerate(lines):
        if i in manifest or len(line) < 10 or not (_KEYWORDISH.search(line) or (ctx.lang == "yaml" and "value" in line)):
            continue
        if _ENV_READ.search(line):
            continue
        for raw_name, val in _assignments(ctx, lines, i):
            name = _snake(raw_name)
            km = _GENERIC_KEY.search(name)
            if km is None or _NOT_HELD.search(name) or not _looks_like_secret(name, val, ctx.lang):
                continue
            yield i + 1, "Possible hardcoded %s in %s" % (km.group(1), raw_name[-40:])
            break


# ---------------------------------------------------------------------------
# Sample values: random-looking, never real, cut so that scanners skip this file
# ---------------------------------------------------------------------------

_T = ("q7Rk2ZpV9xLmT4wBn8HsYc3JfD6gKuE5aXtQ1vWzN0oMbPiG7dUyC2rShA9eLjF4kVx8TnBq3HwZm6YtJpR5sDgXcKa1uEfWbN7vQo2MzLy"
      "T5hKs8PnXv3RbGc6WjQm9ZfUe1DyLa4HtBo7CiNk2SxVr")
_X = "4f8a9c2e1b7d6035a8c4e2f19d7b6a534c2e1f0a8b7d6c5e4f3a2b1c0d9e8f7a"
_B32 = "Q7RK2ZPV4XLMT5WB"
_JWT_HS = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."


def _format_rule(rid, check, message, fix, bad, good, langs=("any",)):
    """One credential format: S11, fix, counts in tests, never prints the value."""
    return {
        "id": rid, "rule": "S11", "level": "fix", "langs": list(langs), "view": "raw",
        "in_tests": True, "mask_excerpt": True, "check": check,
        "message": message, "fix": fix, "ref": REF, "bad": bad, "good": good,
    }


RULES = [
    _format_rule(
        "secret-private-key", check_private_key,
        "Private key block committed in source or config",
        "delete it, revoke and replace the key pair, and load keys from a secret manager; tests generate a key at run time",
        bad=[
            "-----BEGIN RSA PRIVATE KEY-----\n" + "MIIEow" + _T[:58] + "\n-----END RSA PRIVATE KEY-----\n",
            'PRIVATE_KEY = "-----BEGIN PRIVATE KEY-----\\n' + "MIIEvQ" + _T[:58] + '\\n-----END PRIVATE KEY-----"\n',
            'const key = "-----BEGIN EC PRIVATE KEY-----\\n" +\n  "MHcCAQ' + _T[:58] + '\\n" +\n  "-----END EC PRIVATE KEY-----";\n',
            "tls:\n  key: |\n    -----BEGIN OPENSSH PRIVATE KEY-----\n    b3BlbnNz" + _T[:56] + "\n    -----END OPENSSH PRIVATE KEY-----\n",
        ],
        good=[
            "-----BEGIN PUBLIC KEY-----\nMIIBIj" + _T[:58] + "\n-----END PUBLIC KEY-----\n",
            'if not pem.startswith("-----BEGIN PRIVATE KEY-----"):\n    raise ValueError("missing header")\n',
            "-----BEGIN CERTIFICATE-----\nMIIDXT" + _T[:58] + "\n-----END CERTIFICATE-----\n",
            'HELP = "-----BEGIN PRIVATE KEY-----\\n...\\n-----END PRIVATE KEY-----"\n',
        ]),
    _format_rule(
        "secret-aws-access-key", _provider("AWS access key ID", _AWS_ID, 4, ("AKIA", "ASIA"), 2.8),
        "AWS access key ID (AKIA/ASIA) committed in the file",
        "deactivate the key in IAM; use an IAM role or OIDC, or let the SDK read credentials from the environment",
        bad=[
            'AWS_ACCESS_KEY_ID = "' + "AKIA" + _B32 + '"\n',
            "aws_access_key_id = " + "ASIA" + _B32[::-1] + "  # example account\n",
        ],
        good=[
            'AWS_ACCESS_KEY_ID = os.environ["AWS_ACCESS_KEY_ID"]\n',
            'EXAMPLE_KEY = "' + "AKIA" + "IOSFODNN7EXAMPLE" + '"\n',
            'PREFIX = "AKIA"\n',
            'assert redact("' + "AKIA" + "ABCDEFGHIJKLMNOP" + '") == "[redacted]"\n',
        ]),
    _format_rule(
        "secret-aws-secret-key", check_aws_secret_key,
        "AWS secret access key written as a literal",
        "deactivate the key in IAM; drop the explicit credentials so the SDK uses its default provider chain (role, OIDC, env)",
        bad=[
            "[default]\naws_secret_access_key = " + _T[:40] + "\n",
            'const s3 = new S3Client({ credentials: { accessKeyId: id, secretAccessKey: "' + _T[30:70] + '" } });\n',
            's3 = boto3.client("s3", aws_secret_access_key="' + _T[20:60] + '")\n',
        ],
        good=[
            's3 = boto3.client("s3", aws_secret_access_key=os.environ["AWS_SECRET_ACCESS_KEY"])\n',
            'aws_secret_access_key = "' + "wJalrXUtnFEMI/K7MDENG/bPxRfiCY" + 'EXAMPLEKEY"\n',
            'secretAccessKey: "minioadmin"\n',
        ]),
    _format_rule(
        "secret-github-token",
        _provider("GitHub token", _GITHUB, 4, ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_")),
        "GitHub access token committed in the file",
        "revoke the token in GitHub settings; in Actions use the built-in GITHUB_TOKEN, elsewhere read it from the environment",
        bad=[
            'GH_TOKEN = "' + "ghp_" + _T[:36] + '"\n',
            'TOKEN = "' + "github_pat_" + _T[:22] + "_" + _T[22:81] + '"\n',
            'fetch("https://api.example.com", { headers: { authorization: "token ' + "ghs_" + _T[:36] + "." + _T[:90] + "." + _T[:86] + '" } });\n',
        ],
        good=[
            'GH_TOKEN = os.environ["GITHUB_TOKEN"]\n',
            'FAKE = "' + "ghp_" + "x" * 36 + '"\n',
            'PREFIX = "ghp_"\n',
            't = "' + "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789" + '"\n',
        ]),
    _format_rule(
        "secret-gitlab-token",
        _provider("GitLab token", _GITLAB, 6, ("glpat-", "gldt-", "glrt-", "glsoat-")),
        "GitLab access, deploy or runner token committed in the file",
        "revoke the token in GitLab and inject it from masked CI/CD variables or a secret manager",
        bad=[
            'GITLAB_TOKEN = "' + "glpat-" + _T[:20] + '"\n',
            "git clone https://oauth2:" + "glpat-" + _T[20:47] + ".01.0w1abc2de@gitlab.acme.io/x.git\n",
            "token: " + "gldt-" + _T[40:60] + "\n",
        ],
        good=[
            'GITLAB_TOKEN = os.environ["GITLAB_TOKEN"]\n',
            'SAMPLE = "' + "glpat-" + "x" * 20 + '"\n',
            'PREFIX = "glpat-"\n',
        ]),
    _format_rule(
        "secret-slack-token", _provider("Slack token", _SLACK, 5, ("xox", "xapp-")),
        "Slack token (xox*- or xapp-) committed in the file",
        "revoke the token on the Slack app's OAuth page and load it from the environment or a secret manager",
        bad=[
            'SLACK_BOT_TOKEN = "' + "xoxb-" + "4829104729106-8392019482713-" + _T[:24] + '"\n',
            'SLACK_USER_TOKEN = "' + "xoxp-" + "4829104729106-8392019482713-5910283746519-" + _X[:32] + '"\n',
            'app_token: "' + "xapp-1-" + "A07QK2M4XZ9-8391027465910-" + _X + '"\n',
        ],
        good=[
            'SLACK_BOT_TOKEN = os.environ["SLACK_BOT_TOKEN"]\n',
            'EXAMPLE = "' + "xoxb-" + "123456789012-123456789012-" + "x" * 24 + '"\n',
            'PREFIX = "xoxb-"\n',
        ]),
    _format_rule(
        "secret-slack-webhook", _provider("Slack webhook URL", _SLACK_HOOK, 24, ("hooks.slack.com",)),
        "Slack webhook URL committed in the file: anyone who has it can post",
        "regenerate the webhook in the Slack app settings and read the URL from the environment or a secret manager",
        bad=[
            'WEBHOOK = "https://' + "hooks.slack.com/services/" + "T9K4M2P7Q8/B3R5T7V9W1/" + _T[:24] + '"\n',
            "slack_url: https://" + "hooks.slack.com/services/" + "T4A8C2E6G0/B7J1L5N9P3/" + _T[24:48] + "\n",
        ],
        good=[
            'WEBHOOK = os.environ["SLACK_WEBHOOK_URL"]\n',
            'DOC = "https://' + "hooks.slack.com/services/" + "T00000000/B00000000/" + "X" * 24 + '"\n',
            'BASE = "https://hooks.slack.com/services/"\n',
        ]),
    _format_rule(
        "secret-stripe-live-key", _provider("Stripe live secret", _STRIPE, 8, ("k_live_", "whsec_")),
        "Stripe live secret, restricted or webhook key committed in the file",
        "roll the key in the Stripe dashboard and load it from the server environment or a secret manager",
        bad=[
            'STRIPE_KEY = "' + "sk_live_" + "51" + _T[:97] + '"\n',
            'RESTRICTED = "' + "rk_live_" + _T[50:74] + '"\n',
            'const endpointSecret = "' + "whsec_" + _T[60:92] + '";\n',
        ],
        good=[
            'STRIPE_PUB = "' + "pk_live_" + _T[:34] + '"\n',
            'STRIPE_TEST = "' + "sk_test_" + _T[:34] + '"\n',
            'STRIPE_KEY = os.environ["STRIPE_SECRET_KEY"]\n',
        ]),
    _format_rule(
        "secret-google-api-key", _provider("Google API key", _GOOGLE, 4, ("AIza",), 3.0, _is_firebase_key),
        "Google API key (AIza...) committed in the file",
        "rotate the key in the Google Cloud console, restrict it by API and caller, and read it from the environment",
        bad=[
            'genai.configure(api_key="' + "AIza" + _T[:35] + '")\n',
            "const MAPS_URL = `https://maps.googleapis.com/maps/api/geocode/json?key=" + "AIza" + _T[35:70] + "`;\n",
        ],
        good=[
            'GOOGLE_API_KEY = os.environ["GOOGLE_API_KEY"]\n',
            'FAKE = "' + "AIza" + "X" * 35 + '"\n',
            "const app = initializeApp({\n  apiKey: '" + "AIza" + _T[:35] + "',\n  authDomain: 'shop.firebaseapp.com',\n  projectId: 'shop',\n});\n",
        ]),
    _format_rule(
        "secret-google-oauth-secret", _provider("Google OAuth client secret", _GOCSPX, 7, ("GOCSPX-",)),
        "Google OAuth client secret (GOCSPX-) committed in the file",
        "add a new client secret in the Google Cloud console, disable this one, and load it from the environment",
        bad=[
            'GOOGLE_CLIENT_SECRET = "' + "GOCSPX-" + _T[:28] + '"\n',
            '"client_secret": "' + "GOCSPX-" + _T[28:56] + '"\n',
        ],
        good=[
            'GOOGLE_CLIENT_SECRET = os.environ["GOOGLE_CLIENT_SECRET"]\n',
            'DEMO = "' + "GOCSPX-" + "x" * 28 + '"\n',
        ]),
    _format_rule(
        "secret-sendgrid-key", _provider("SendGrid API key", _SENDGRID, 3, ("SG.",)),
        "SendGrid API key (SG....) committed in the file",
        "delete the key in SendGrid, create a restricted one, and load SENDGRID_API_KEY from the environment",
        bad=[
            'SENDGRID_KEY = "' + "SG." + _T[:22] + "." + _T[22:65] + '"\n',
            "api_key: " + "SG." + _T[65:87] + "." + _T[:43] + "\n",
        ],
        good=[
            'SENDGRID_KEY = os.environ["SENDGRID_API_KEY"]\n',
            'BAD_LEN = "SG.short.key"\n',
        ]),
    _format_rule(
        "secret-npm-token", _provider("npm token", _NPM, 4, ("npm_",)),
        "npm access token (npm_...) committed in the file",
        "revoke the token on npmjs.com; publish with trusted publishing (OIDC), or write ${NPM_TOKEN} in .npmrc",
        bad=[
            "//registry.npmjs.org/:_authToken=" + "npm_" + _T[:36] + "\n",
            'NPM_TOKEN = "' + "npm_" + _T[36:72] + '"\n',
        ],
        good=[
            "//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n",
            'PLACEHOLDER = "' + "npm_" + "x" * 36 + '"\n',
            "npm_config_registry_mirror_for_internal_builds=1\n",
        ]),
    _format_rule(
        "secret-pypi-token", _provider("PyPI token", _PYPI, 20, ("pypi-Ag",)),
        "PyPI API token (pypi-Ag...) committed in the file",
        "revoke the token on pypi.org and publish with Trusted Publishing (OIDC), or pass TWINE_PASSWORD from CI secrets",
        bad=[
            "password = " + "pypi-AgEI" + "cHlwaS5vcmc" + _T[:120] + "\n",
            'import os\nimport sys\n\nPYPI_TOKEN = "' + "pypi-AgEI" + "cHlwaS5vcmc" + _T + _T[::-1] + '"\nprint(sys.argv)\n',
        ],
        good=[
            'PYPI_TOKEN = os.environ["PYPI_API_TOKEN"]\n',
            'PREFIX = "pypi-AgEI"\n',
        ]),
    _format_rule(
        "secret-anthropic-key", _provider("Anthropic API key", _ANTHROPIC, 13, ("sk-ant-",)),
        "Anthropic API key (sk-ant-...) committed in the file",
        "disable the key in the Claude Console and read ANTHROPIC_API_KEY from the environment or a secret manager",
        bad=[
            'ANTHROPIC_API_KEY = "' + "sk-ant-" + "api03-" + _T[:95] + '"\n',
            "api_key: " + "sk-ant-" + "admin01-" + _T[40:80] + "\n",
        ],
        good=[
            'ANTHROPIC_API_KEY = os.environ["ANTHROPIC_API_KEY"]\n',
            'DEMO = "' + "sk-ant-" + "api03-" + "x" * 30 + '"\n',
            'PLACEHOLDER = "' + "sk-ant-" + 'api03-your-key-goes-here-please"\n',
        ]),
    _format_rule(
        "secret-openai-key", check_openai_key,
        "OpenAI-style API key (sk-...) committed in the file",
        "revoke the key in the provider's dashboard and load it from the environment or a secret manager",
        bad=[
            'OPENAI_API_KEY = "' + "sk-proj-" + _T[:74] + "T3BlbkFJ" + _T[74:148] + '"\n',
            'KEY = "' + "sk-" + _T[:20] + "T3BlbkFJ" + _T[20:40] + '"\n',
            'client = OpenAI(base_url="https://openrouter.ai/api/v1", api_key="' + "sk-or-v1-" + _X + '")\n',
        ],
        good=[
            'OPENAI_API_KEY = os.environ["OPENAI_API_KEY"]\n',
            'CSS_CLASS = "sk-navigation-container-header-wrapper"\n',
            'DEMO = "' + "sk-proj-" + "x" * 40 + '"\n',
            'client = OpenAI(api_key="sk-no-key-required")\n',
        ]),
    _format_rule(
        "secret-huggingface-token", _provider("Hugging Face token", _HF, 3, ("hf_",), 3.6),
        "Hugging Face access token (hf_...) committed in the file",
        "invalidate the token at huggingface.co/settings/tokens and load HF_TOKEN from the environment",
        bad=[
            'HF_TOKEN = "' + "hf_" + "qRkZpVxLmTwBnHsYcJfDgKuEaXtQvWzNoM" + '"\n',
            "token: " + "hf_" + "MoNzWvQtXaEuKgDfJcYsHnBwTmLxVpZkRq" + "\n",
        ],
        good=[
            'HF_TOKEN = os.environ["HF_TOKEN"]\n',
            'hf_model_configuration_parameter_name = "bert-base"\n',
        ]),
    _format_rule(
        "secret-digitalocean-token", _provider("DigitalOcean token", _DO, 7, ("_v1_",)),
        "DigitalOcean API token (dop_v1_...) committed in the file",
        "revoke the token in the DigitalOcean API settings and inject DIGITALOCEAN_ACCESS_TOKEN from the environment",
        bad=[
            'DO_TOKEN = "' + "dop_v1_" + _X + '"\n',
            "token: " + "doo_v1_" + _X[::-1] + "\n",
        ],
        good=[
            'DO_TOKEN = os.environ["DIGITALOCEAN_ACCESS_TOKEN"]\n',
            'ZERO = "' + "dop_v1_" + "0" * 64 + '"\n',
        ]),
    _format_rule(
        "secret-shopify-token", _provider("Shopify token", _SHOPIFY, 6, ("shpat_", "shpss_", "shpca_", "shppa_")),
        "Shopify access token or shared secret (shpat_/shpss_) committed in the file",
        "rotate the app credential in Shopify and load it from the server environment or a secret manager",
        bad=[
            'SHOPIFY_TOKEN = "' + "shpat_" + _X[:32] + '"\n',
            'SHOPIFY_SECRET = "' + "shpss_" + _X[32:] + '"\n',
        ],
        good=[
            'SHOPIFY_TOKEN = os.environ["SHOPIFY_ACCESS_TOKEN"]\n',
            'ZERO = "' + "shpat_" + "0" * 32 + '"\n',
        ]),
    _format_rule(
        "secret-telegram-bot-token", _provider("Telegram bot token", _TELEGRAM, 11, (":AA",), 3.4),
        "Telegram bot token committed in the file",
        "revoke the token with /revoke at @BotFather and load it from the environment",
        bad=[
            'BOT_TOKEN = "' + "6482910374:AA" + _T[:33] + '"\n',
            'url = "https://api.telegram.org/bot' + "519283746:AA" + _T[33:66] + '/sendMessage"\n',
        ],
        good=[
            'BOT_TOKEN = os.environ["TELEGRAM_BOT_TOKEN"]\n',
            'FAKE = "' + "6482910374:AA" + "x" * 33 + '"\n',
        ]),
    _format_rule(
        "secret-azure-storage-key",
        _provider("Azure account key", _AZURE, 11, ("AccountKey=", "SharedAccessKey="), 3.6,
                  lambda ctx, i: _AZURITE in ctx.lines[i]),
        "Azure AccountKey or SharedAccessKey committed in a connection string",
        "rotate the key; use Managed Identity (DefaultAzureCredential) or read the connection string from Key Vault",
        bad=[
            'CONN = "DefaultEndpointsProtocol=https;AccountName=prodstore;AccountKey=' + _T[:86] + '=="\n',
            "Endpoint=sb://acme.servicebus.windows.net/;SharedAccessKeyName=app;SharedAccessKey=" + _T[40:83] + "=\n",
        ],
        good=[
            'CONN = os.environ["AZURE_STORAGE_CONNECTION_STRING"]\n',
            'AZURITE = "DefaultEndpointsProtocol=http;AccountName=devstoreaccount1;AccountKey=' + _AZURITE
            + 'Fq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw=="\n',
        ]),
    _format_rule(
        "secret-other-provider-token", check_other_provider,
        "Provider API token committed in the file",
        "revoke the token at the provider and load the new one from the environment or a secret manager",
        bad=[
            'VAULT_TOKEN = "' + "hvs." + _T[:95] + '"\n',
            "token: " + "dapi" + _X[:32] + "\n",
            'const admin = createClient(url, "' + "sb_secret_" + _T[:22] + "_" + _T[30:38] + '");\n',
            'NOTION = "' + "ntn_" + "48291047291" + _T[:35] + '"\n',
        ],
        good=[
            'VAULT_TOKEN = os.environ["VAULT_TOKEN"]\n',
            'const web = createClient(url, "' + "sb_publishable_" + _T[:22] + "_" + _T[30:38] + '");\n',
            'PREFIXES = ("hvs.", "dapi", "ntn_", "lin_api_")\n',
        ]),
    _format_rule(
        "secret-gcp-service-account", check_gcp_service_account,
        "Google Cloud service-account key file with its private_key",
        "delete the key in IAM; use Workload Identity Federation or Application Default Credentials, not key files",
        langs=("json",),
        bad=[
            '{\n  "type": "service_account",\n  "project_id": "prod-123",\n  "private_key": "-----BEGIN PRIVATE KEY-----\\nMIIEvQ'
            + _T[:58] + '\\n-----END PRIVATE KEY-----\\n"\n}\n',
            '{\n  "private_key": "' + _T[:60] + '",\n  "type": "service_account"\n}\n',
        ],
        good=[
            '{\n  "type": "service_account",\n  "project_id": "prod-123",\n  "private_key": "<inject-from-secret-manager>"\n}\n',
            '{\n  "type": "authorized_user",\n  "client_id": "12345.apps.googleusercontent.com"\n}\n',
        ]),
    # --- JWT literals ------------------------------------------------------
    {
        "id": "secret-jwt-literal",
        "rule": "S11",
        "level": "check",
        "langs": ["any"],
        "mask_excerpt": True,
        "check": check_jwt_literal,
        "message": "JSON Web Token written as a literal",
        "fix": "fetch or mint the token at run time; if it does not expire soon, revoke it (rotate the signing key)",
        "ref": REF,
        "sample_name": "app/client.py",
        "bad": [
            'TOKEN = "' + _JWT_HS + "eyJzdWIiOiJ1c2VyXzQyIiwicm9sZSI6ImFkbWluIn0" + "." + _T[:43] + '"\n',
            'headers = {"Authorization": "Bearer ' + "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9" + "."
            + "eyJpc3MiOiJhdXRoLmV4YW1wbGUuY29tIiwiZXhwIjoxOTk5OTk5OTk5fQ" + "." + _T[43:86] + '"}\n',
        ],
        "good": [
            'TOKEN = os.environ["SERVICE_JWT"]\n',
            'BAD_FMT = "eyJnotvalidjson.eyJalsoinvalid.' + _T[:24] + '"\n',
            'TWO_PARTS = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ"\n',
            # {"role":"anon"}: the public key of a Supabase project
            'const SUPABASE_ANON_KEY = "' + _JWT_HS + "eyJyb2xlIjoiYW5vbiJ9" + "." + _T[:43] + '";\n',
        ],
    },
    # --- Connection strings with inline passwords --------------------------
    {
        "id": "secret-connstring-password",
        "rule": "S11",
        "level": "fix",
        "langs": ["any"],
        "mask_excerpt": True,
        "check": check_connstring_remote,
        "message": "Password written into a connection string for a remote host",
        "fix": "change that password now, then read the whole connection string from the environment or a secret manager",
        "ref": REF,
        "bad": [
            'DATABASE_URL = "postgresql+asyncpg://app:p4ssF9xK2@db.prod.acme.io:5432/orders"\n',
            'REDIS = "redis://:p4ssF9xK2@cache.prod.acme.io:6379/0"\n',
            '{"ConnectionStrings": {"Default": "Server=sql.prod.internal;Database=billing;User Id=svc;Password=Tr0ub4dor&3x;"}}\n',
            'dsn := "app:p4ssF9xK2@tcp(db.prod.acme.io:3306)/orders?parseTime=true"\n',
            'dsn := "host=db.prod.acme.io user=app password=p4ssF9xK2 dbname=orders sslmode=require"\n',
            'String url = "jdbc:mysql://db.prod.acme.io/orders?user=app&password=p4ssF9xK2";\n',
            "RUN git clone https://bot:p4ssF9xK2abc@git.acme.io/lib.git\n",
        ],
        "good": [
            'DATABASE_URL = os.environ["DATABASE_URL"]\n',
            'DATABASE_URL = "postgresql://appuser:${DB_PASSWORD}@db.prod.acme.io:5432/orders"\n',
            'DATABASE_URL = "postgresql://appuser:p4ssF9xK2@localhost:5432/orders"\n',
            'DATABASE_URL = "postgresql://appuser:changeme@db.prod.acme.io:5432/orders"\n',
            "conn = pymysql.connect(host=cfg.db.host, user=cfg.db.user, password=cfg.db.password, database=cfg.db.name)\n",
            'dsn := fmt.Sprintf("host=%s user=%s password=%s dbname=%s", c.Host, c.User, c.Password, c.Name)\n',
            'HELP = "postgres://user:pass@db.example.com/app"\n',
        ],
    },
    {
        "id": "secret-connstring-local-password",
        "rule": "S11",
        "level": "check",
        "langs": ["any"],
        "mask_excerpt": True,
        "check": check_connstring_local,
        "message": "Password written into a connection string (local or service host)",
        "fix": "read the connection string from the environment; if this is a throwaway local database, say so in the report",
        "ref": REF,
        "sample_name": "app/settings.py",
        "bad": [
            'DATABASE_URL = "postgresql://appuser:p4ssF9xK2@localhost:5432/orders"\n',
            'REDIS_URL = "redis://default:R9mK2pQ7xT4v@redis:6379/0"\n',
            'var cs = "Server=127.0.0.1;Database=app;Uid=sa;Pwd=Str0ngPw!7;";\n',
        ],
        "good": [
            'DATABASE_URL = "postgresql://appuser:${DB_PASSWORD}@localhost:5432/orders"\n',
            'REDIS_URL = "redis://redis:6379/0"\n',
            'DATABASE_URL = "postgresql://postgres:postgres@localhost:5432/orders"\n',
            'DATABASE_URL = "postgresql://appuser:local-only@localhost:5432/orders"\n',
            'DATABASE_URL = "postgresql://appuser:p4ssF9xK2@db.prod.acme.io:5432/orders"\n',
            "conn = connect(host=host, user=user, password=password, database=name)\n",
            '#[test]\nfn parses() {\n    let url = "postgres://app:p4ssF9xK2@localhost/orders";\n}\n',
        ],
    },
    # --- Fallback secrets --------------------------------------------------
    {
        "id": "secret-env-fallback",
        "rule": "S11",
        "level": "fix",
        "langs": ["any"],
        "mask_excerpt": True,
        "check": check_env_fallback,
        "message": "Secret setting read with a literal default: when it is unset, the secret is public",
        "fix": "no default for a secret: stop at start-up when it is missing (os.environ[\"X\"], ENV.fetch(\"X\"), ${X:?set X})",
        "ref": REF,
        "sample_name": "config/app.yaml",
        "bad": [
            'const secret = process.env.JWT_SECRET || "dev-signing-secret";\n',
            "const secret =\n  process.env.JWT_SECRET ??\n  'dev-signing-secret';\n",
            'SECRET_KEY = os.environ.get(\n    "SECRET_KEY",\n    "unsafe-default-key",\n)\n',
            'SECRET_KEY = os.getenv("SECRET_KEY") or "unsafe-default-key"\n',
            'SECRET_KEY = config("SECRET_KEY", default="django-insecure-k2x9")\n',
            'secret := getEnv("JWT_SECRET", "my-secret-key")\n',
            'secret := os.Getenv("JWT_SECRET")\nif secret == "" {\n\tsecret = "my-secret-key"\n}\n',
            'DB_PASSWORD="${DB_PASSWORD:-supersecret}"\n',
            'key = ENV.fetch("SECRET_KEY_BASE", "dev-secret-base")\n',
            '$key = getenv("APP_KEY") ?: "fallback-php-key";\n',
            '@Value("${jwt.secret:mySecretKey42}")\nprivate String jwtSecret;\n',
            'String pwd = System.getenv().getOrDefault("DB_PASSWORD", "fallback7");\n',
            'var key = builder.Configuration["Jwt:Key"] ?? "a-very-long-development-key";\n',
            'let secret = std::env::var("JWT_SECRET").unwrap_or("dev-rust-secret".into());\n',
            'const Env = z.object({ JWT_SECRET: z.string().min(8).default("dev-secret") });\n',
            'const { PORT, JWT_SECRET = "dev-secret" } = process.env;\n',
        ],
        "good": [
            'const secret = process.env.JWT_SECRET;\nif (!secret) throw new Error("JWT_SECRET required");\n',
            'SECRET_KEY = os.environ["SECRET_KEY"]\n',
            'token = os.getenv("API_TOKEN", "")\n',
            'const url = process.env.TOKEN_URL || "https://auth.example.com/token";\n',
            'const ttl = process.env.TOKEN_TTL || "3600";\n',
            'DB_PASSWORD="${DB_PASSWORD:?set DB_PASSWORD}"\n',
            'monkeypatch.setenv("JWT_SECRET", "test-secret-1")\n',
            'SECRET="${JWT_SECRET:-$(openssl rand -hex 32)}"\n',
            'const { PORT = "3000", JWT_SECRET } = process.env;\n',
            "'secret' => env('SQS_SECRET', 'your-secret-key'),\n",
            "$key = env('DASHBOARD_LAYOUT_KEY', 'dashboard_layout_key');\n",
            ("docker-compose.yml", "services:\n  db:\n    environment:\n      POSTGRES_PASSWORD: ${PG_PASSWORD:-app}\n"),
        ],
    },
    # --- Key stores, by name ------------------------------------------------
    {
        "id": "secret-keystore-file",
        "rule": "S11",
        "level": "check",
        "langs": ["any"],
        "paths": r"(?i:\.(?:jks|p12|pfx|keystore)$)",
        "mask_excerpt": True,
        "check": check_keystore_file,
        "message": "Key store file among the sources: it holds a private key and git keeps it forever",
        "fix": "git rm --cached it, add it to .gitignore, replace the key, and let CI or the server load it from a secret manager",
        "ref": REF,
        "sample_name": "certs/server.p12",
        "bad": ["not read\n", ("android/app/upload-keystore.jks", "not read\n")],
        "good": [("android/app/debug.keystore", "not read\n"), ("src/test/resources/server.p12", "not read\n"),
                 ("certs/server.crt", "public certificate\n")],
    },
    # --- Generic secret assignments ----------------------------------------
    {
        "id": "secret-generic-assignment",
        "rule": "S11",
        "level": "check",
        "langs": ["any"],
        "mask_excerpt": True,
        "check": check_generic_secret,
        "message": "Possible hardcoded secret in a credential-named variable",
        "fix": "read it from the environment or a secret manager, and rotate the value if it was ever used",
        "ref": REF,
        "sample_name": "app/settings.py",
        "bad": [
            'db_password = "Tr0ub4dor&3x"\n',
            'self.password = "Tr0ub4dor&3x"\n',
            'const apiKey: string = "' + _T[:32] + '";\n',
            'apiKey := "' + _T[:32] + '"\n',
            'cfg := Config{JWTSecret: "Tr0ub4dor&3x"}\n',
            'app.config["SECRET_KEY"] = "Tr0ub4dor&3x"\n',
            "$cfg = ['password' => 'Tr0ub4dor&3x'];\n",
            'headers = {"X-Api-Key": "' + _T[40:72] + '"}\n',
            'signing_key = "' + _X[:32] + '"\n',
            'app.use(session({ secret: "keyboard-cat-secret" }))\n',
        ],
        "good": [
            'db_password = os.environ["DB_PASSWORD"]\n',
            'password_field = "user_password_input"\n',
            'token_url = "https://auth.example.com/oauth/token"\n',
            'password = "changeme"\n',
            'api_key_header = "X-Api-Key"\n',
            'secret_path = "/run/secrets/db_password"\n',
            'password_error = "Invalid password provided"\n',
            "last_significant_token = '?NonNullAssertionToken'\n",
            "theme = {'token': 'defaults.tokens.radiusSmall'}\n",
            "rules = {'password' => 'required|min:8|confirmed'}\n",
            "hashed_password = '$2b$12$" + _T[:53] + "'\n",
            'NEXT_PUBLIC_ANALYTICS_KEY = "' + _T[:32] + '"\n',
            'labels = {"password": "Password", "secret": "Geheimnis"}\n',
        ],
    },
]
