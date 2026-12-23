#!/usr/bin/env python3
"""Infrastructure, container, CI, package and proxy config tripwires for self_check.py.

Covers Dockerfile, Docker Compose, Kubernetes manifests, GitHub Actions
workflows, Terraform, production .env files, package-manager configs
(.npmrc, pip.conf, .pypirc, .yarnrc), package.json, Python requirements,
and nginx configs. YAML and Dockerfiles go through small tolerant readers
(_yaml_nodes, _docker_stages), so a rule looks at one service, container,
step or build stage at a time and reports the line that carries the defect.

Contract: README.md.
Test alone: python3 ../self_check.py --self-test --pack config
Exit codes (through the engine): 0 = clean, 1 = FIX findings, 2 = usage / I/O error.
"""
from __future__ import annotations

import base64
import collections
import json
import re

REF = "references/supply-chain-deploy.md"

_COMPOSE_PATH = r"^(?!(?:.*/)?\.github/)(?:.*/)?(?:[^/]*compose[^/]*|docker-stack[^/]*)\.ya?ml$"
_GHA_PATH = r"(?:^|/)\.github/workflows/[^/]+\.ya?ml$"
_GHA_STEP_PATH = r"(?:^|/)\.github/workflows/[^/]+\.ya?ml$|(?:^|/)action\.ya?ml$"
_PKGCFG_PATH = r"(?:^|/)(?:\.npmrc|\.pypirc|pip\.conf|pip\.ini|\.yarnrc(?:\.ya?ml)?)$"
_PYREQ_PATH = r"(?:^|/)(?:[\w.-]*(?:requirements|constraints)[\w.-]*\.(?:txt|in)|requirements/[\w.-]+\.(?:txt|in))$"
_NGINX_PATH = (
    r"(?:^|/)[^/]*nginx[^/]*\.conf(?:\.(?:template|j2|tmpl|erb))?$|(?:^|/)nginx/(?:[^/]+/)*[^/]+$"
    r"|(?:^|/)(?:conf\.d|sites-available|sites-enabled)/[^/]+$"
)
_ENV_PROD_PATH = r"(?:^|[/._-])prod(?:uction)?(?=[/._-]|$)"

# A value that stands for a secret but is not one
_PLACEHOLDER = re.compile(
    r"^(?:change[_-]?(?:me|it|this).*|example.*|placeholder.*|dummy.*|sample.*|test|testing|none|null|unused|not[_-]needed|build|precompile"
    r"|your[_-].*|xxx+.*|\*+|\.{3}|<.*>|\$.*|\{\{.*|%.*|ENC\[.*|REPLACE.*|TODO.*|mock.*|fake.*|)$",
    re.I,
)
_SECRET_NAME = re.compile(
    r"(?:^|_)(?:PASSWORD|PASSWD|DB_PASS|SECRET(?:_KEY(?:_BASE)?)?|API_?KEY|ACCESS_KEY|PRIVATE_KEY|TOKEN"
    r"|SIGNING_KEY|ENCRYPTION_KEY|MASTER_KEY|JWT_KEY|APP_KEY)$",
    re.I,
)

_VAR = re.compile(r"\$\{(\w+)(?::?-([^{}]*))?\}|\$(\w+)")
_FLOATING_TAG = re.compile(
    r"^(?:latest|lts|stable|edge|current|nightly|mainline|rolling|main|master)(?:-.*)?$|^(?:|alpine|slim)$", re.I)


def _subst(text, values):
    """Replace $X and ${X:-default} by a known value or the default; the rest stays."""
    def repl(m):
        name = m.group(1) or m.group(3)
        val = values.get(name) or m.group(2)
        return m.group(0) if val is None else val
    return _VAR.sub(repl, text)


def _image_is_unpinned(image, values=None):
    """True for no tag, :latest and other tags that move (lts, stable, alpine)."""
    img = _subst(image.strip().strip("\"'"), values or {})
    if not img or img.lower() == "scratch" or "@sha256:" in img.lower():
        return False
    if "{{" in img or "<" in img or "__" in img or "REPLACE" in img:
        return False
    last_seg = img.rsplit("/", 1)[-1]
    if ":" not in last_seg:
        # $IMAGE holds its own tag; distroless names the version in the image
        return "$" not in last_seg and not re.search(r"distroless/.+-debian\d", img)
    return _FLOATING_TAG.match(last_seg.rsplit(":", 1)[1]) is not None


# ---------------------------------------------------------------------------
# Dockerfile reader
# ---------------------------------------------------------------------------

_DOCKER_INSTR = re.compile(r"^[ \t]*([A-Za-z]+)[ \t]+(.*)$")
_DOCKER_FROM = re.compile(r"^(?:--platform=\S+[ \t]+)?(\S+)(?:[ \t]+[Aa][Ss][ \t]+([A-Za-z0-9_.-]+))?")
_HEREDOC = re.compile(r"(?<!<)<<-?[\"']?([A-Za-z_]\w{0,40})[\"']?")
_DOCKER_KV_PAIR = re.compile(
    r"(?<![\w$-])([A-Za-z_][A-Za-z0-9_]{0,60})=(?:\"([^\"\n]{0,200})\"|'([^'\n]{0,200})'|([^\s\"']{0,200}))")
_DOCKER_ENV_SPACE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]{2,60})[ \t]+(.{1,200})$")

_CACHE = {"docker": (None, None), "yaml": (None, None)}


class _Instr(object):
    """One instruction: keyword, joined body, and the file line of each body offset."""

    def __init__(self, line, kw):
        self.line, self.kw, self.body, self._map = line, kw, "", []

    def add(self, text, line, sep):
        if self.body:
            self.body += sep
        self._map.append((len(self.body), line))
        self.body += text

    def line_at(self, pos):
        best = self.line
        for off, line in self._map:
            if off > pos:
                break
            best = line
        return best


def _docker_instructions(ctx):
    lines, n, i, out = ctx.code_lines, len(ctx.code_lines), 0, []
    while i < n:
        m = _DOCKER_INSTR.match(lines[i])
        if m is None:
            i += 1
            continue
        ins = _Instr(i + 1, m.group(1).upper())
        seg = m.group(2)
        while True:
            seg = seg.strip()
            more = seg.endswith("\\")
            ins.add(seg[:-1].rstrip() if more else seg, i + 1, " ")
            i += 1
            while more and i < n and not lines[i].strip():
                i += 1   # comment and blank lines do not end the instruction
            if not more or i >= n:
                break
            seg = lines[i]
        if ins.kw in ("RUN", "COPY", "ADD"):
            for tag in _HEREDOC.findall(ins.body):
                while i < n and lines[i].strip() != tag:
                    if ins.kw == "RUN" and lines[i].strip():
                        ins.add(lines[i].strip(), i + 1, "\n")
                    i += 1
                i += 1
        out.append(ins)
    return out


def _docker_pairs(ins):
    """(name, value, offset) of an ENV or ARG instruction; value None for a bare ARG."""
    pairs = [(m.group(1), next((g for g in m.groups()[1:] if g is not None), ""), m.start())
             for m in _DOCKER_KV_PAIR.finditer(ins.body)]
    if not pairs and ins.kw == "ENV":
        m = _DOCKER_ENV_SPACE.match(ins.body)
        if m:
            pairs.append((m.group(1), m.group(2).strip().strip("\"'"), 0))
    if not pairs and ins.kw == "ARG" and ins.body.split():
        pairs.append((ins.body.split()[0], None, 0))
    return pairs


class _Stage(object):
    def __init__(self, line, image, alias, parent):
        self.line, self.image, self.alias, self.parent, self.instrs = line, image, alias, parent, []

    def chain(self):
        """This stage and the stages it is built FROM."""
        stage, out = self, []
        while stage is not None:
            out.append(stage)
            stage = stage.parent
        return out


def _docker_stages(ctx):
    """[_Stage]; image names have the ARG defaults filled in."""
    if _CACHE["docker"][0] is ctx:
        return _CACHE["docker"][1]
    args, stages, names = {}, [], {}
    for ins in _docker_instructions(ctx):
        if ins.kw == "FROM":
            body = re.sub(r"\{\{[^}]{0,200}\}\}", "{{}}", ins.body)   # a template tag is one word
            m = _DOCKER_FROM.match(body)
            if m is None:
                continue
            image = _subst(m.group(1), args)
            stage = _Stage(ins.line, image, m.group(2), names.get(image.lower()))
            stages.append(stage)
            if stage.alias:
                names[stage.alias.lower()] = stage
        elif not stages:
            if ins.kw == "ARG":
                args.update((k, v) for k, v, _pos in _docker_pairs(ins) if v)
        else:
            stages[-1].instrs.append(ins)
    _CACHE["docker"] = (ctx, stages)
    return stages


def _shipped(stages):
    """The stages whose layers end up in the image: the last one and its bases."""
    return stages[-1].chain() if stages else []


# ---------------------------------------------------------------------------
# Dockerfile checks
# ---------------------------------------------------------------------------

def check_docker_from_unpinned(ctx):
    for stage in _docker_stages(ctx):
        if stage.parent is None and _image_is_unpinned(stage.image):
            yield stage.line, "FROM %s is not pinned: no tag, or a tag that moves" % stage.image[:60]


_DEV_DOCKERFILE = re.compile(r"(?:^|/)\.devcontainer/|(?:^|[/._-])dev(?:el|elopment|container)?(?=[/._-]|$)", re.I)
_NONROOT_IMAGE = re.compile(
    r"nonroot|rootless|unprivileged|chainguard|cgr\.dev/|chiseled|bitnami/|distroless/.+:debug-nonroot"
    r"|^(?:docker\.io/)?(?:library/)?(?:postgres|mysql|mariadb|redis|valkey|mongo|rabbitmq|memcached|elasticsearch)(?::|@|$)", re.I)
_DROPS_ROOT = re.compile(r"\b(?:gosu|su-exec|setpriv|runuser|s6-setuidgid|chpst)\b")
_ROOT_USER = re.compile(r"^(?:root|0)(?::|$)", re.I)


def check_docker_user_root(ctx):
    """Final stage without USER, or whose last USER is root."""
    stages = _docker_stages(ctx)
    if not stages or _DEV_DOCKERFILE.search(ctx.rel):
        return
    chain = _shipped(stages)
    instrs = [ins for stage in reversed(chain) for ins in stage.instrs]
    if any(_DROPS_ROOT.search(ins.body) for ins in instrs):
        return
    users = [ins for ins in instrs if ins.kw == "USER" and ins.body]
    base = chain[-1].image
    if users:
        spec = users[-1].body.split()[0].strip("\"'")
        if _ROOT_USER.match(spec):
            yield users[-1].line, "The last USER is %s: the container runs as root" % spec[:30]
        return
    # an image without CMD is a base or a tool image; an unknown base may set USER itself
    if "$" in base or "{{" in base or _NONROOT_IMAGE.search(base) or not any(ins.kw in ("CMD", "ENTRYPOINT") for ins in instrs):
        return
    yield stages[-1].line, "The final stage has no USER: the process runs as root"


_DOCKER_ADD_URL = re.compile(r"(?:^|\s)(?:https?|ftp)://", re.I)
_DOCKER_ADD_PINNED = re.compile(r"--checksum=|\.git#[0-9a-f]{40}\b", re.I)


def check_docker_add_url(ctx):
    for stage in _docker_stages(ctx):
        for ins in stage.instrs:
            m = _DOCKER_ADD_URL.search(ins.body) if ins.kw == "ADD" else None
            if m and not _DOCKER_ADD_PINNED.search(ins.body):
                yield ins.line_at(m.end()), None


def check_docker_secret_env_arg(ctx):
    for stage in _docker_stages(ctx):
        secret_args = set()
        for ins in stage.instrs:
            for name, val, pos in _docker_pairs(ins) if ins.kw in ("ENV", "ARG") else ():
                if not _SECRET_NAME.search(name):
                    continue
                if ins.kw == "ARG":
                    secret_args.add(name)
                if val is None:
                    continue
                ref = re.match(r"^\$\{?(\w+)\}?$", val)
                if ins.kw == "ENV" and ref and ref.group(1) in secret_args:
                    yield ins.line_at(pos), "ENV %s stores the build argument in the image" % name[:50]
                elif len(val) >= 4 and not _PLACEHOLDER.match(val) and not val.startswith("/"):
                    yield ins.line_at(pos), "%s %s: a literal secret stays in the image history" % (ins.kw, name[:50])


def check_docker_secret_build_arg(ctx):
    for stage in _docker_stages(ctx):
        copied = set()
        for ins in stage.instrs:
            if ins.kw == "ENV":
                copied.update(v.strip("${}") for _n, v, _p in _docker_pairs(ins) if v)
        for ins in stage.instrs:
            if ins.kw == "ARG":
                for name, val, _pos in _docker_pairs(ins):
                    if not val and _SECRET_NAME.search(name) and name not in copied:
                        yield ins.line, "ARG %s: build arguments stay in the image history" % name[:50]


_KEY_FILE = re.compile(
    r"(?:^|/)(?:id_rsa|id_ed25519|id_ecdsa|\.ssh/?|\.aws/?|credentials\.json|service-account[\w-]*\.json"
    r"|[^/\s]*(?:priv|key)[^/\s]*\.pem|[^/\s]+\.(?:key|p12|pfx|jks))$", re.I)
_PUBLIC_FILE = re.compile(r"pub(?:lic)?[\w-]*\.(?:key|pem)$|trust|cacerts|gpg|keyring", re.I)
_ENV_FILE = re.compile(r"(?:^|/)\.env(?:\*|\.(?!example\b|sample\b|template\b|dist\b|defaults?\b)[\w.*-]+)?$")
_GIT_DIR = re.compile(r"(?:^|/)\.git/?$")
_NPMRC = re.compile(r"(?:^|/)(?:\.npmrc|\.pypirc|\.netrc|auth\.json)$")


def _copy_sources(ins):
    """[source, ...] of a COPY / ADD from the build context; [] for --from=."""
    tokens = ins.body.split()
    if ins.kw not in ("COPY", "ADD") or any(t.startswith("--from=") for t in tokens) or "<<" in ins.body or "{{" in ins.body:
        return []
    args = [t.strip("\"',[]") for t in tokens if not t.startswith("--")]
    return [a for a in args[:-1] if a]


def check_docker_copy_sensitive(ctx):
    stages = _docker_stages(ctx)
    shipped = _shipped(stages)
    for stage in stages:
        for ins in stage.instrs:
            for src in _copy_sources(ins):
                bad = _KEY_FILE.search(src) and not _PUBLIC_FILE.search(src)
                if not bad and stage in shipped:
                    bad = _ENV_FILE.search(src) or _GIT_DIR.search(src)
                if not bad and _NPMRC.search(src):
                    # most .npmrc files hold settings; a token or a later rm gives it away
                    rest = "\n".join(x.body for x in stage.instrs if x.kw in ("RUN", "ARG", "ENV"))
                    bad = re.search(r"\brm\b[^\n]{0,80}%s|(?:NPM|NODE_AUTH|AUTH)_TOKEN" % re.escape(src.rsplit("/", 1)[-1]), rest)
                if bad:
                    yield ins.line, "%s puts %s into an image layer" % (ins.kw, src[:50])
                    break


_DOCKER_MANIFEST_COPY = re.compile(
    r"package(?:-lock)?\.json|package\*|yarn\.lock|pnpm-lock|bun\.lock|requirements|pyproject\.toml|poetry\.lock"
    r"|uv\.lock|Pipfile|go\.(?:mod|sum)|go\.\*|Cargo\.|Gemfile|composer\.|pom\.xml|\.gradle|gradle|\.csproj|\.sln|mix\.exs|pubspec",
    re.I,
)
_NPM_ARGS = r"(?:\s{1,8}--?[\w=./:-]{1,80})*\s{0,8}(?=$|[;&|\n])"
_DOCKER_DEP_INSTALL = re.compile(
    r"\bnpm\s{1,8}(?:ci|i|install)\b" + _NPM_ARGS + r"|\b(?:pnpm|yarn|bun)\s{1,8}(?:install|i)\b" + _NPM_ARGS
    + r"|\bpip3?\s{1,8}install\s[^\n;&|]{0,120}(?:-r|--requirement)\b|\b(?:poetry|bundle|composer)\s{1,8}install\b"
    r"|\buv\s{1,8}sync\b|\bgo\s{1,8}mod\s{1,8}download\b|\bcargo\s{1,8}fetch\b|\bdotnet\s{1,8}restore\b"
    r"|\bmix\s{1,8}deps\.get\b|\bflutter\s{1,8}pub\s{1,8}get\b"
)


def check_docker_copy_before_install(ctx):
    """COPY . . before the dependency install, with no manifest copied first."""
    for stage in _docker_stages(ctx):
        copy_line, manifest = None, False
        for ins in stage.instrs:
            sources = _copy_sources(ins)
            if sources:
                if any(s in (".", "./") for s in sources):
                    copy_line = copy_line or ins.line
                elif _DOCKER_MANIFEST_COPY.search(ins.body):
                    manifest = True
            elif ins.kw == "RUN" and _DOCKER_DEP_INSTALL.search(ins.body):
                if copy_line and not manifest and "type=cache" not in ins.body:
                    yield copy_line, None
                break


_DOCKER_APT = re.compile(r"\bapt(?:-get)?\s(?:[^\n;&|]{0,80}\s)?install\b")
_DOCKER_APK = re.compile(r"\bapk\s(?:[^\n;&|]{0,40}\s)?add\b")
_DOCKER_PIP = re.compile(r"(?<!uv )\bpip3?\s{1,8}install\b")
_DOCKER_PIP_NOCACHE = re.compile(r"\bPIP_NO_CACHE_DIR\s{0,8}[= ]\s{0,8}[\"']?(?:1|true|yes|on|off|0)\b|\bpip3? cache purge\b|\brm\s[^\n;&|]{0,80}\.cache", re.I)


def check_docker_pkg_cache_bloat(ctx):
    for stage in _shipped(_docker_stages(ctx)):
        text = "\n".join(ins.body for ins in stage.instrs)
        no_cache = _DOCKER_PIP_NOCACHE.search(text) is not None
        norec = "Install-Recommends" in text
        for ins in stage.instrs:
            body = ins.body
            if ins.kw != "RUN" or "type=cache" in body:
                continue
            m = _DOCKER_APT.search(body)
            if m and not norec and "--no-install-recommends" not in body:
                yield ins.line_at(m.start()), "apt-get install without --no-install-recommends adds unneeded packages"
                continue
            m = _DOCKER_APK.search(body)
            if m and "--no-cache" not in body and "/var/cache/apk" not in body:
                yield ins.line_at(m.start()), "apk add without --no-cache leaves the package index in the layer"
                continue
            m = _DOCKER_PIP.search(body)
            if m and not no_cache and "--no-cache-dir" not in body:
                yield ins.line_at(m.start()), "pip install without --no-cache-dir leaves the wheel cache in the layer"


_DOCKER_NPM_INSTALL = re.compile(r"\bnpm\s{1,8}(?:i|install)\b" + _NPM_ARGS)
_DOCKER_LATEST = re.compile(
    r"\bgo\s{1,8}install\s[^\n;&|]{1,120}@(?:latest|main|master)\b"
    r"|\bnpm\s{1,8}(?:i|install)\s[^\n;&|]{0,120}@latest\b|\bnpx\s[^\n;&|]{0,120}@latest\b"
    r"|\bcargo\s{1,8}install\s{1,8}(?![^\n;&|]{0,200}(?:--version|--vers|--path|--rev|--tag|--git|@\d))")


def check_docker_unpinned_pkg_install(ctx):
    for stage in _docker_stages(ctx):
        for ins in stage.instrs:
            if ins.kw != "RUN":
                continue
            m = _DOCKER_NPM_INSTALL.search(ins.body)
            if m:
                yield ins.line_at(m.start()), "npm install may resolve versions other than the lockfile's"
                continue
            m = _DOCKER_LATEST.search(ins.body)
            if m:
                yield ins.line_at(m.start()), "The build installs whatever version is newest on that day"


_DOCKER_COMPILED_BASE = re.compile(
    r"^(?:docker\.io/|public\.ecr\.aws/docker/)?(?:library/)?(?:golang|rust|gcc|maven|gradle)(?::|@|$)"
    r"|^(?:docker\.io/)?(?:library/)?(?:openjdk|eclipse-temurin)(?::(?!.*jre)|@|$)|dotnet/sdk(?::|@|$)", re.I)
_DOCKER_COMPILE_CMD = re.compile(
    r"\bgo\s{1,8}build\b|\bcargo\s{1,8}(?:build|install)\b|\bg?cc\s|\bg\+\+\s|\bmake\b"
    r"|\b(?:mvnw?|gradlew?)\s[^\n;&|]{0,120}(?:package|install|build|bootJar|assemble)\b|\bdotnet\s{1,8}(?:publish|build)\b|\bjavac\s")


def check_docker_single_stage_compiled(ctx):
    stages = _docker_stages(ctx)
    if len(stages) != 1 or _DEV_DOCKERFILE.search(ctx.rel) or not _DOCKER_COMPILED_BASE.search(stages[0].image):
        return
    instrs = stages[0].instrs
    if (any(i.kw in ("CMD", "ENTRYPOINT") for i in instrs)
            and any(i.kw == "RUN" and _DOCKER_COMPILE_CMD.search(i.body) for i in instrs)):
        yield stages[0].line, "The one build stage ships the whole %s toolchain" % stages[0].image[:40]


# ---------------------------------------------------------------------------
# YAML reader
# ---------------------------------------------------------------------------

# path: names from the root; a list item is "[line]". block: [(line, text)] of a | or > scalar
_Node = collections.namedtuple("_Node", "line key val path block doc")
_YAML_KEY = re.compile(r"(\"[^\"\n]{0,200}\"|'[^'\n]{0,200}'|[^\s\"'\[\]{},&*!|>%@`#-][^:\n]{0,200}|-[^\s:][^:\n]{0,200})\s{0,8}:(?:\s+(.*))?$")
_BLOCK_SCALAR = re.compile(r"^[|>][+-]?\d?[+-]?$")
_ANCHOR = re.compile(r"^(?:[&!][\w./-]+\s+)+")


def _unquote(text):
    text = text.strip()
    if len(text) > 1 and text[0] == text[-1] and text[0] in "\"'":
        return text[1:-1]
    return text


def _yaml_nodes(ctx):
    """Every key and list scalar of a YAML file, with its path. Tolerant, never raises."""
    if _CACHE["yaml"][0] is ctx:
        return _CACHE["yaml"][1]
    lines, n, i, doc = ctx.code_lines, len(ctx.code_lines), 0, 0
    out, stack = [], []
    while i < n:
        line = lines[i]
        i += 1
        num = i
        if not line.strip():
            continue
        if line.startswith("---"):
            stack, doc = [], doc + 1
            continue
        col = len(line) - len(line.lstrip(" "))
        rest = line[col:].rstrip()
        while rest.startswith("- ") or rest == "-":
            while stack and (stack[-1][0] > col or (stack[-1][0] == col and stack[-1][1].startswith("["))):
                stack.pop()
            stack.append((col, "[%d]" % num))
            body = rest[1:].lstrip(" ")
            col += len(rest) - len(body)
            rest = body
        if not rest:
            continue
        m = _YAML_KEY.match(rest)
        if m is None or "{{" in m.group(1):
            names = tuple(name for at, name in stack if at < col or name == "[%d]" % num)
            out.append(_Node(num, None, _unquote(rest), names, (), doc))
            continue
        while stack and stack[-1][0] >= col:
            stack.pop()
        key, val = _unquote(m.group(1)), _ANCHOR.sub("", (m.group(2) or "").strip())
        block = []
        if _BLOCK_SCALAR.match(val):
            while i < n and (not lines[i].strip() or len(lines[i]) - len(lines[i].lstrip(" ")) > col):
                if lines[i].strip():
                    block.append((i + 1, lines[i].strip()))
                i += 1
        stack.append((col, key))
        out.append(_Node(num, key, _unquote(val), tuple(name for _at, name in stack), tuple(block), doc))
    _CACHE["yaml"] = (ctx, out)
    return out


_FLOW_PAIR = re.compile(r"([\w.-]{1,60})\s{0,8}:\s{1,8}(\"[^\"\n]{0,300}\"|'[^'\n]{0,300}'|(?:\$\{\{[^}\n]{0,200}\}\}|[^,{}\n$]){1,300})")


def _flow_map(val):
    """{ a: 1, b: "x" } -> {"a": "1", "b": "x"}"""
    return dict((k, _unquote(v)) for k, v in _FLOW_PAIR.findall(val)) if val.startswith("{") else {}


def _flow_list(val):
    if not val.startswith("["):
        return []
    return [_unquote(p) for p in val.strip("[]").split(",") if p.strip()]


def _scalars(nodes, prefix):
    """(line, text) of a list under prefix, in block or flow style."""
    for nd in nodes:
        if nd.path == prefix and nd.key:
            for item in _flow_list(nd.val):
                yield nd.line, item
        elif nd.key is None and nd.path[:-1] == prefix:
            yield nd.line, nd.val


# ---------------------------------------------------------------------------
# Docker Compose checks
# ---------------------------------------------------------------------------

def _compose_services(ctx):
    """[(prefix, [nodes])] per service."""
    groups = collections.OrderedDict()
    for nd in _yaml_nodes(ctx):
        if len(nd.path) >= 2 and nd.path[0] == "services":
            groups.setdefault(nd.path[:2], []).append(nd)
    return list(groups.items())


def _value(nodes, path):
    return next((nd.val for nd in nodes if nd.path == path and nd.key), "")


def check_compose_privileged(ctx):
    for svc, nodes in _compose_services(ctx):
        for nd in nodes:
            if nd.path == svc + ("privileged",) and nd.val.lower() == "true":
                yield nd.line, None


def check_compose_unsafe_isolation(ctx):
    for svc, nodes in _compose_services(ctx):
        for nd in nodes:
            if len(nd.path) == 3 and nd.key in ("network_mode", "pid", "ipc", "userns_mode") and nd.val == "host":
                yield nd.line, "%s: host removes the container's own namespace" % nd.key
        for line, cap in _scalars(nodes, svc + ("cap_add",)):
            if cap.upper().replace("CAP_", "") in ("ALL", "SYS_ADMIN", "SYS_MODULE", "SYS_PTRACE"):
                yield line, "cap_add %s gives the container broad control over the host" % cap[:20]
        for line, opt in _scalars(nodes, svc + ("security_opt",)):
            if re.match(r"(?:seccomp|apparmor)[:=]\s?unconfined$", opt):
                yield line, "security_opt %s switches the sandbox off" % opt[:30]


_DOCKER_SOCK = re.compile(r"^(?:/var)?/run/docker\.sock$")
_HOST_ROOT_TOOL = re.compile(r"socket-?proxy|cadvisor|node[-_]exporter", re.I)


def check_compose_mount(ctx):
    for svc, nodes in _compose_services(ctx):
        if _HOST_ROOT_TOOL.search(_value(nodes, svc + ("image",))):
            continue
        sources = [(ln, _subst(v, {}).split(":")[0]) for ln, v in _scalars(nodes, svc + ("volumes",)) if ":" in v]
        for nd in nodes:
            if nd.path[2:3] == ("volumes",) and len(nd.path) == 5 and nd.key == "source":
                sources.append((nd.line, _subst(nd.val, {})))
        for line, src in sources:
            if _DOCKER_SOCK.match(src):
                yield line, "The Docker socket is mounted: the container can control the host as root"
            elif src == "/":
                yield line, "The host root filesystem is mounted into the container"


_DB_PORTS = frozenset("5432 3306 1433 1521 6379 27017 9200 9300 5672 15672 11211 9042 9092 2379 8123 7687 5984".split())


def check_compose_db_port(ctx):
    for svc, nodes in _compose_services(ctx):
        for line, item in _scalars(nodes, svc + ("ports",)):
            parts = _subst(item, {}).split("/")[0].rsplit(":", 2)
            if len(parts) < 2 or parts[-1] not in _DB_PORTS:
                continue
            if len(parts) == 3 and parts[0] not in ("0.0.0.0", "[::]", "::", "*"):
                continue
            yield line, "Port %s of a data store or broker is published on all interfaces" % parts[-1]
        longs = {}
        for nd in nodes:
            if nd.path[2:3] == ("ports",) and len(nd.path) == 5 and nd.key:
                longs.setdefault(nd.path[3], {})[nd.key] = nd
        for item in longs.values():
            if ("published" in item and "target" in item and item["target"].val in _DB_PORTS
                    and ("host_ip" not in item or item["host_ip"].val == "0.0.0.0")):
                yield item["published"].line, "Port %s of a data store or broker is published on all interfaces" % item["target"].val


def check_compose_image_unpinned(ctx):
    services = _compose_services(ctx)
    built = set(_value(nodes, svc + ("image",)) for svc, nodes in services
                if any(nd.path[2:3] == ("build",) for nd in nodes))
    for svc, nodes in services:
        if _value(nodes, svc + ("pull_policy",)) in ("never", "build"):
            continue
        for nd in nodes:
            if nd.path == svc + ("image",) and nd.val not in built and _image_is_unpinned(nd.val):
                yield nd.line, "Service image %s is not pinned: no tag, or a tag that moves" % nd.val[:55]


_NO_PASSWORD = re.compile(
    r"^(?:POSTGRES_HOST_AUTH_METHOD\s{0,4}[=:]\s{0,4}trust|(?:MYSQL_|MARIADB_)?ALLOW_EMPTY(?:_ROOT)?_PASSWORD\s{0,4}[=:]\s{0,4}(?:yes|true|1)"
    r"|xpack\.security\.enabled\s{0,4}[=:]\s{0,4}false|NEO4J_AUTH\s{0,4}[=:]\s{0,4}none)$", re.I)


def check_compose_db_no_password(ctx):
    for svc, nodes in _compose_services(ctx):
        for nd in nodes:
            if nd.path[2:3] == ("environment",):
                text = nd.val if nd.key is None else "%s=%s" % (nd.key, nd.val)
                if _NO_PASSWORD.match(text):
                    yield nd.line, "%s: the data store accepts connections without a password" % re.split(r"\s?[=:]", text)[0]


# ---------------------------------------------------------------------------
# Kubernetes checks
# ---------------------------------------------------------------------------

_K8S_WORKLOADS = frozenset(["Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "ReplicaSet", "Pod"])


def _k8s_docs(ctx):
    """[(kind, [nodes])] of the documents that have apiVersion and kind."""
    docs = collections.OrderedDict()
    for nd in _yaml_nodes(ctx):
        docs.setdefault(nd.doc, []).append(nd)
    out = []
    for nodes in docs.values():
        kind = _value(nodes, ("kind",))
        if kind and kind != "CustomResourceDefinition" and _value(nodes, ("apiVersion",)):
            out.append((kind, nodes))
    return out


def check_k8s_privileged(ctx):
    for _kind, nodes in _k8s_docs(ctx):
        for nd in nodes:
            if (nd.key == "privileged" and nd.val.lower() == "true") or _flow_map(nd.val).get("privileged") == "true":
                yield nd.line, None


_K8S_UNSAFE = {
    "allowPrivilegeEscalation": "true", "hostNetwork": "true", "hostPID": "true", "hostIPC": "true",
    "runAsUser": "0", "runAsNonRoot": "false",
}


_FLOW_CAP_ADD = re.compile(r"\badd\s{0,4}:\s{0,4}(\[[^\]\n]{0,200}\])")


def check_k8s_unsafe_security_context(ctx):
    for _kind, nodes in _k8s_docs(ctx):
        for nd in nodes:
            pairs = [(nd.key, nd.val)] + (list(_flow_map(nd.val).items()) if nd.key == "securityContext" else [])
            for key, val in pairs:
                if key == "hostPath" or (key in _K8S_UNSAFE and _K8S_UNSAFE[key] == val.lower()):
                    yield nd.line, "%s weakens the isolation of the pod" % (key if key == "hostPath" else "%s: %s" % (key, val))
                    break
            caps = _flow_list(nd.val) if nd.path[-2:] == ("capabilities", "add") else []
            flow = _FLOW_CAP_ADD.search(nd.val) if nd.key in ("securityContext", "capabilities") else None
            if flow:
                caps = _flow_list(flow.group(1))
            if nd.key is None and nd.path[-3:-1] == ("capabilities", "add"):
                caps = [nd.val]
            for cap in caps:
                if cap.upper().replace("CAP_", "") in ("ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE"):
                    yield nd.line, "Capability %s gives the container broad control over the node" % cap[:20]
                    break


def _containers(nodes):
    """{path of the container item: [nodes]} for containers (not init containers)."""
    out = collections.OrderedDict()
    for nd in nodes:
        for i, name in enumerate(nd.path[:-1]):
            if name == "containers" and nd.path[i + 1].startswith("["):
                out.setdefault(nd.path[:i + 2], []).append(nd)
                break
    return out


def check_k8s_image_unpinned(ctx):
    for kind, nodes in _k8s_docs(ctx):
        for nd in nodes:
            if (kind in _K8S_WORKLOADS and nd.key == "image" and len(nd.path) > 2
                    and re.search("ontainers$", nd.path[-3]) and nd.val and _image_is_unpinned(nd.val)):
                yield nd.line, "Container image %s is not pinned: no tag, or a tag that moves" % nd.val[:55]


def check_k8s_secret_committed(ctx):
    for kind, nodes in _k8s_docs(ctx):
        if kind != "Secret" or any(nd.path[0] == "sops" for nd in nodes if nd.path):
            continue
        for nd in nodes:
            if nd.path[:1] not in (("data",), ("stringData",)) or len(nd.path) != 2 or nd.key is None:
                continue
            val = nd.val if not nd.block else nd.block[0][1]
            if nd.path[0] == "data" and not nd.block:
                try:
                    val = base64.b64decode(val.encode("ascii", "replace"), validate=True).decode("utf-8").strip()
                except (ValueError, UnicodeDecodeError):
                    pass
            if re.search(r"public|\.(?:pub|crt|cer)$", nd.key, re.I) or val.startswith(("-----BEGIN PUBLIC", "-----BEGIN CERT")):
                continue
            if val and "{{" not in val and not _PLACEHOLDER.match(val):
                yield nd.line, "Secret manifest holds a literal value for %s (base64 is not encryption)" % nd.key[:35]
                break


def check_k8s_rbac_wildcard(ctx):
    for kind, nodes in _k8s_docs(ctx):
        if kind in ("ClusterRoleBinding", "RoleBinding"):
            for nd in nodes:
                name = nd.val if nd.path == ("roleRef", "name") else _flow_map(nd.val).get("name") if nd.path == ("roleRef",) else None
                if name == "cluster-admin":
                    yield nd.line, "The binding grants cluster-admin"
        elif kind in ("ClusterRole", "Role"):
            items = sorted(set(int(nd.path[1][1:-1]) for nd in nodes if nd.path[:1] == ("rules",) and len(nd.path) > 1
                               and nd.path[1].startswith("[")))
            for line in items:
                prefix = ("rules", "[%d]" % line)
                res = [v for _l, v in _scalars(nodes, prefix + ("resources",))]
                verbs = [v for _l, v in _scalars(nodes, prefix + ("verbs",))]
                if "*" in res and "*" in verbs:
                    yield line, "The rule allows every verb on every resource"


def check_k8s_missing_limits(ctx):
    """One finding per workload: a container without a memory limit."""
    for kind, nodes in _k8s_docs(ctx):
        if kind not in _K8S_WORKLOADS:
            continue
        for path, items in _containers(nodes).items():
            if not any(nd.key == "image" and nd.path == path + ("image",) for nd in items):
                continue
            res = [nd for nd in items if nd.path[len(path):len(path) + 1] == ("resources",)]
            if any("{{" in nd.val or nd.key == "memory" and "limits" in nd.path
                   or "memory" in nd.val and ("limits" in nd.path or "limits" in nd.val) for nd in res):
                continue
            yield int(path[-1][1:-1]), "%s container has no memory limit" % kind
            break


# ---------------------------------------------------------------------------
# GitHub Actions checks
# ---------------------------------------------------------------------------

_GHA_UNTRUSTED = (
    r"(?:github\.event\.(?:issue|pull_request|discussion)\.(?:title|body)|github\.event\.(?:comment|review|review_comment|discussion_comment)\.body"
    r"|github\.event\.pull_request\.head\.(?:ref|label|repo\.default_branch)|github\.head_ref"
    r"|github\.event\.(?:commits\[?[^\]\s]{0,20}\]?|head_commit|workflow_run\.head_commit)\.(?:message|author\.(?:name|email))"
    r"|github\.event\.workflow_run\.(?:head_branch|display_title)|github\.event\.pages\[?[^\]\s]{0,20}\]?\.page_name"
    r"|toJSON\(\s{0,4}github(?:\.event(?:\.(?:issue|pull_request|comment|review|head_commit|commits))?)?\s{0,4}\))"
)
_GHA_EXPR = re.compile(r"\$\{\{([^}\n]{1,300})\}\}")
_GHA_UNTRUSTED_RX = re.compile(_GHA_UNTRUSTED, re.I)
# a comparison or contains(...) yields true or false, never the text
_GHA_BOOLEAN = re.compile(
    r"\b(?:contains|startsWith|endsWith)\([^()\n]{0,200}\)|[\w.\[\]*]{1,80}\s{0,4}[!=]=\s{0,4}(?:'[^'\n]{0,80}'|[\w.]{1,80})", re.I)


def _gha_steps(ctx):
    """[(prefix, {key or 'with.key': (line, value)}, [nodes])] for every step."""
    steps = collections.OrderedDict()
    for nd in _yaml_nodes(ctx):
        for i, name in enumerate(nd.path[:-1]):
            if name == "steps" and nd.path[i + 1].startswith("["):
                steps.setdefault(nd.path[:i + 2], []).append(nd)
                break
    out = []
    for prefix, nodes in steps.items():
        fields = {}
        for nd in nodes:
            tail = nd.path[len(prefix):]
            if nd.key and len(tail) <= 2:
                fields[".".join(tail)] = (nd.line, nd.val)
                if tail == ("with",):
                    for k, v in _flow_map(nd.val).items():
                        fields["with." + k] = (nd.line, v)
        out.append((prefix, fields, nodes))
    return out


def _gha_script_lines(ctx, keys=("run",)):
    """(line, text) of the shell (and github-script) code in the steps."""
    for prefix, _fields, nodes in _gha_steps(ctx):
        for nd in nodes:
            if ".".join(nd.path[len(prefix):]) in keys:
                for item in nd.block or ((nd.line, nd.val),):
                    yield item


def check_gha_expr_injection(ctx):
    for ln, text in _gha_script_lines(ctx, ("run", "with.script")):
        for m in _GHA_EXPR.finditer(text):
            if _GHA_UNTRUSTED_RX.search(_GHA_BOOLEAN.sub("", m.group(1))):
                yield ln, None
                break


_GHA_SECRET = re.compile(r"\$\{\{\s{0,8}secrets\.([A-Za-z_]\w{0,80})\s{0,8}\}\}")
_GHA_PRINT = re.compile(r"\b(?:echo|printf)\b")
_GHA_NOT_PRINTED = re.compile(r"--password-stdin|--with-token|\|\s{0,8}\w|>\s{0,4}[^\s&]|<<<")
_GHA_ARG = re.compile(
    r"(?:(?<![\w-])--?[A-Za-z][\w-]{0,40}(?:[= ]\s{0,8}|(?=[\"']))[\"']?[^\"'\n]{0,80}|://[^\s\"'@]{0,60})\$\{\{\s{0,8}secrets\.")


def check_gha_secret_in_cmd(ctx):
    for ln, text in _gha_script_lines(ctx):
        m = _GHA_SECRET.search(text)
        if m is None:
            continue
        if _GHA_PRINT.search(text[:m.start()]):
            if not _GHA_NOT_PRINTED.search(text):
                yield ln, "Secret %s is printed to the job log" % m.group(1)[:50]
        elif _GHA_ARG.search(text):
            yield ln, "Secret %s is a command-line argument: visible in the process list" % m.group(1)[:40]


_GHA_HEAD = re.compile(
    r"github\.event\.pull_request\.head\.(?:sha|ref|repo\.(?:full_name|clone_url))|github\.head_ref"
    r"|refs/pull/\$\{\{|\bpull/\$\{\{[^}\n]{0,80}\}\}/(?:head|merge)|github\.event\.pull_request\.merge_commit_sha", re.I)
_GHA_PR_FETCH = re.compile(r"\bgh\s{1,8}pr\s{1,8}checkout\b|\bgit\s{1,8}(?:fetch|pull|checkout)\b[^\n]{0,120}(?:\bpull/|github\.head_ref|pull_request\.head)")
_GHA_SAME_REPO = re.compile(r"head\.repo\.(?:full_name|owner\.login|id)\s{0,4}==|head\.repo\.fork\s{0,4}(?:==\s{0,4}false|!=\s{0,4}true)|!\s{0,4}github\.event\.pull_request\.head\.repo\.fork")


def check_gha_prt_checkout(ctx):
    nodes = _yaml_nodes(ctx)
    if not any(nd.path[0] == "on" and "pull_request_target" in "%s %s" % (nd.key, nd.val) for nd in nodes if nd.path):
        return
    job_if = dict((nd.path[:2], nd.val) for nd in nodes if len(nd.path) == 3 and nd.path[0] == "jobs" and nd.key == "if")
    for prefix, fields, step_nodes in _gha_steps(ctx):
        cond = "%s %s" % (job_if.get(prefix[:2], ""), fields.get("if", (0, ""))[1])
        if _GHA_SAME_REPO.search(cond):
            continue
        if "/checkout@" in fields.get("uses", (0, ""))[1]:
            for key in ("with.ref", "with.repository"):
                if key in fields and _GHA_HEAD.search(fields[key][1]):
                    yield fields[key][0], None
                    break
            continue
        for nd in step_nodes:
            hit = next((ln for ln, text in nd.block or ((nd.line, nd.val),) if nd.key == "run" and _GHA_PR_FETCH.search(text)), 0)
            if hit:
                yield hit, None
                break


def check_gha_write_all(ctx):
    for nd in _yaml_nodes(ctx):
        if nd.key == "permissions" and nd.val == "write-all":
            yield nd.line, None


def check_gha_missing_permissions(ctx):
    nodes = _yaml_nodes(ctx)
    if any(nd.path[:1] == ("jobs",) for nd in nodes) and not any(nd.key == "permissions" for nd in nodes):
        yield 0, None


_SHA40 = re.compile(r"^[0-9a-fA-F]{40}$")


def check_gha_unpinned_action(ctx):
    for nd in _yaml_nodes(ctx):
        if nd.key != "uses" or "@" not in nd.val or nd.val.startswith(("./", "docker://", "actions/", "github/")):
            continue
        action, _at, ref = nd.val.split()[0].rpartition("@")
        if action and not _SHA40.match(ref) and "{" not in nd.val:
            yield nd.line, "Third-party action %s runs from the movable ref @%s" % (action[:45], ref[:25])


_GHA_CHECK_CMD = (
    r"(?:\b(?:npm|yarn|pnpm|bun)\s{1,8}(?:run\s{1,8})?(?:test|audit|typecheck|type-check)\b|\bpytest\b|\bvitest\b|\bjest\b|\brspec\b|\bphpunit\b"
    r"|\b(?:go|cargo|dotnet|flutter|dart|mix)\s{1,8}(?:test|audit|deny)\b|\bcomposer\s{1,8}audit\b|\bmvnw?\s[^\n]{0,60}\b(?:test|verify)\b|\bgradlew?\s[^\n]{0,60}\b(?:test|check)\b"
    r"|\bpip-audit\b|\bgovulncheck\b|\bbundler?-audit\b|\btrivy\b|\bsemgrep\b|\bbandit\b|\bgitleaks\b|\btrufflehog\b|\bsnyk\b|\bgrype\b|\bcheckov\b|\btfsec\b"
    r"|\bosv-scanner\b|\bcodeql-action/analyze\b|\bdependency-review-action\b|\btsc\b|\bmypy\b)"
)
_GHA_CHECK = re.compile(_GHA_CHECK_CMD, re.I)
_GHA_OR_TRUE = re.compile(_GHA_CHECK_CMD + r"[^\n;&|]{0,200}\|\|\s{0,8}(?:true|:|exit\s{1,4}0|echo\b)", re.I)


def check_gha_continue_on_error(ctx):
    for _prefix, fields, nodes in _gha_steps(ctx):
        line, val = fields.get("continue-on-error", (0, ""))
        code = [item for nd in nodes if nd.key in ("run", "uses") for item in nd.block or ((nd.line, nd.val),)]
        if val.lower() == "true":
            step_id = fields.get("id", (0, ""))[1]
            judged = step_id and ("steps.%s.outcome" % step_id) in ctx.code   # a later step looks at the result
            if not judged and any(_GHA_CHECK.search(text) for _ln, text in code):
                yield line, None
            continue
        for ln, text in code:
            if _GHA_OR_TRUE.search(text):
                yield ln, "|| true hides the failure of a test or security check"


# ---------------------------------------------------------------------------
# Terraform checks
# ---------------------------------------------------------------------------

_TF_SENSITIVE_PORTS = frozenset([22, 23, 3389, 5900, 5985, 5432, 3306, 1433, 1521, 6379, 27017, 9200, 5672, 11211, 2375, 2379, 9042, 9092])
_TF_WORLD = re.compile(r"\"(?:0\.0\.0\.0/0|::/0)\"")
_TF_WORLD_AZURE = re.compile(r"\bsource_address_prefix(?:es)?\s{0,40}=\s{0,8}\[?\s{0,8}\"(?:\*|0\.0\.0\.0/0|Internet|any)\"", re.I)
_TF_INGRESS_HEADER = re.compile(
    r"^[ \t]*(?:ingress\s*\{|resource\s+\"(aws_security_group_rule|aws_vpc_security_group_ingress_rule|google_compute_firewall|azurerm_network_security_rule)\"|(security_rule)\s*\{)")
_TF_DENY = re.compile(r"\b(?:action|access|policy|rule_action)\s{0,40}=\s{0,8}\"(?:drop|deny|reject)\"", re.I)
_TF_ICMP = re.compile(r"\bprotocol\s{0,40}=\s{0,8}\"icmp(?:v6)?\"", re.I)
_TF_EGRESS = re.compile(r"\b(?:type|direction)\s{0,40}=\s{0,8}\"(?:egress|outbound)\"", re.I)
_TF_PORT_ATTR = re.compile(r"\b(from_port|to_port|port)\s{0,40}=\s{0,8}\"?(-?\d{1,5})\b")
_TF_PORT_LIST = re.compile(r"\b(?:ports|destination_port_ranges?)\s{0,40}=\s{0,8}(\[[^\]\n]{0,300}\]|\"[^\"\n]{1,40}\")")
_TF_ALL_PROTO = re.compile(r"\b(?:ip_)?protocol\s{0,40}=\s{0,8}\"?(?:-1|all)\"?(?![\w.-])", re.I)


def _tf_block(ctx, lines, line_no):
    blk = ctx.block_after(line_no)
    return (0, 0, "") if blk is None else (blk[0], blk[1], "\n".join(lines[blk[0] - 1:blk[1]]))


def _tf_ports(text):
    """[(low, high)] that a rule opens."""
    ports = dict((k, int(v)) for k, v in _TF_PORT_ATTR.findall(text))
    out = []
    if "from_port" in ports or "to_port" in ports:
        lo = ports.get("from_port", ports.get("to_port", 0))
        out.append((lo, ports.get("to_port", lo)))
    elif "port" in ports:
        out.append((ports["port"], ports["port"]))
    for group in _TF_PORT_LIST.findall(text):
        for item in re.findall(r"\"(\*|\d{1,5}(?:-\d{1,5})?)\"", group):
            lo, _dash, hi = item.partition("-")
            out.append((0, 65535) if item == "*" else (int(lo), int(hi or lo)))
    return out


def check_tf_open_ingress(ctx):
    lines = ctx.code_lines
    for i, line in enumerate(lines):
        m = _TF_INGRESS_HEADER.match(line)
        if m is None:
            continue
        first, _last, text = _tf_block(ctx, lines, i + 1)
        kind = m.group(1) or m.group(2) or "ingress"
        azure = kind in ("security_rule", "azurerm_network_security_rule")
        world = (_TF_WORLD_AZURE if azure else _TF_WORLD).search(text)
        if world is None or _TF_ICMP.search(text) or _TF_DENY.search(text) or _TF_EGRESS.search(text):
            continue
        if kind == "google_compute_firewall" and re.search(r"^\s*deny\s*\{", text, re.M):
            continue
        at = first + text.count("\n", 0, world.start())
        ports = _tf_ports(text)
        if any(lo <= 0 and hi in (0, 65535, -1) or hi - lo > 60000 for lo, hi in ports) or (not ports and _TF_ALL_PROTO.search(text)):
            yield at, "Ingress opens all ports to the whole internet"
            continue
        exposed = sorted(p for p in _TF_SENSITIVE_PORTS if any(lo <= p <= hi for lo, hi in ports))
        if exposed:
            yield at, "Ingress opens port %d to the whole internet" % exposed[0]


_TF_STATEMENT_HDR = re.compile(r"^[ \t]*statement\s*\{")
_TF_JSON_ACTION_STAR = re.compile(r'(?:"Action"|\bAction)\s*[:=]\s*(?:"\*(?::\*)?"|\[\s*"\*(?::\*)?"\s*\])')
_TF_JSON_RESOURCE_STAR = re.compile(r'(?:"Resource"|\bResource)\s*[:=]\s*(?:"\*"|\[\s*"\*"\s*\])')
_TF_JSON_DENY = re.compile(r'(?:"Effect"|\bEffect)\s*[:=]\s*"Deny"', re.I)
_TF_HCL_ACTION_STAR = re.compile(r'\bactions\s*=\s*\[\s*"\*(?::\*)?"\s*\]')
_TF_HCL_RESOURCE_STAR = re.compile(r'\bresources\s*=\s*\[\s*"\*"\s*\]')
_TF_HCL_DENY = re.compile(r'\beffect\s*=\s*"Deny"', re.I)


def _statement_brace_blocks(text):
    """Single linear O(N) pass yielding innermost { ... } blocks containing IAM keys."""
    if "Action" not in text and "Principal" not in text:
        return
    stack = []
    in_str = False
    esc = False
    for idx, ch in enumerate(text):
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"' or ch == "\n":
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            stack.append(idx)
        elif ch == "}" and stack:
            start = stack.pop()
            if idx - start <= 2500:
                chunk = text[start:idx + 1]
                if "Statement" not in chunk and ("Action" in chunk or "Principal" in chunk):
                    yield start, chunk


def _tf_statements(ctx):
    """(line of the first key, text, is_hcl) of every allow statement."""
    lines = ctx.code_lines
    for i, line in enumerate(lines):
        if _TF_STATEMENT_HDR.match(line):
            first, _last, text = _tf_block(ctx, lines, i + 1)
            if text and not _TF_HCL_DENY.search(text):
                yield first, text, True
    for off, chunk in _statement_brace_blocks(ctx.code):
        if not _TF_JSON_DENY.search(chunk):
            yield ctx.line_of(off), chunk, False


def check_tf_iam_wildcard_admin(ctx):
    for line, text, hcl in _tf_statements(ctx):
        action = (_TF_HCL_ACTION_STAR if hcl else _TF_JSON_ACTION_STAR).search(text)
        if action and (_TF_HCL_RESOURCE_STAR if hcl else _TF_JSON_RESOURCE_STAR).search(text):
            yield line + text.count("\n", 0, action.start()), None


_TF_JSON_PRINC_STAR = re.compile(
    r'(?:"Principal"|\bPrincipal)\s*[:=]\s*(?:"\*"|\{\s*(?:"AWS"|\bAWS)\s*[:=]\s*(?:"\*"|\[\s*"\*"\s*\])\s*\})'
)
_TF_HCL_PRINC_STAR = re.compile(r'principals\s*\{[^{}]{0,240}\bidentifiers\s*=\s*\[\s*"\*"\s*\]', re.S)


def check_tf_iam_wildcard_principal(ctx):
    for line, text, hcl in _tf_statements(ctx):
        if re.search(r"\bcondition\s*\{", text) if hcl else "Condition" in text:
            continue
        m = (_TF_HCL_PRINC_STAR if hcl else _TF_JSON_PRINC_STAR).search(text)
        if m:
            yield line + text.count("\n", 0, m.start()), None


_TF_SECRET_BLOCK = re.compile(r'^[ \t]*(?:resource\s+"|provider\s+"|module\s+"|variable\s+"([^"\n]{1,80})")')
_TF_SECRET_ATTR = re.compile(
    r'^[ \t]*(\w{0,40}(?:password|secret_key|access_key|client_secret|auth_token|api_key|secret_string|private_key))\s{0,40}=\s{0,8}"([^"\n]{4,160})"')
_TF_DEFAULT = re.compile(r'^[ \t]*default\s{0,40}=\s{0,8}"([^"\n]{4,160})"')


def check_tf_hardcoded_secret(ctx):
    if re.search(r"localstack|localhost:4566", ctx.code):
        return
    lines = ctx.code_lines
    seen = set()
    for i, line in enumerate(lines):
        m = _TF_SECRET_BLOCK.match(line)
        if m is None or (m.group(1) and not _SECRET_NAME.search(m.group(1))):
            continue
        first, last, _text = _tf_block(ctx, lines, i + 1)
        for ln in range(first, last + 1) if first else ():
            a = (_TF_DEFAULT if m.group(1) else _TF_SECRET_ATTR).match(lines[ln - 1])
            if a is None or ln in seen:
                continue
            val = a.group(a.lastindex).strip()
            if "${" in val or _PLACEHOLDER.match(val) or val.startswith(("/", "arn:", "projects/")):
                continue
            seen.add(ln)
            yield ln, "Literal %s in Terraform: it is in the repository and in the state" % (m.group(1) or a.group(1))[:40]


_TF_DB_BLOCK = re.compile(r'^[ \t]*resource\s+"(?:aws_(?:db_instance|rds_cluster|docdb_cluster|neptune_cluster|dynamodb_table)|google_sql_database_instance|google_spanner_database|google_bigtable_instance)"')
_TF_NO_PROTECTION = re.compile(r"^[ \t]*(?:skip_final_snapshot\s{0,40}=\s{0,8}true|deletion_protection(?:_enabled)?\s{0,40}=\s{0,8}false)\b")
_NON_PROD_PATH = re.compile(r"(?:^|[/._-])(?:dev|test|tests|staging|stage|sandbox|examples?|preview)(?=[/._-])", re.I)


def check_tf_no_deletion_protection(ctx):
    if _NON_PROD_PATH.search(ctx.rel):
        return
    lines = ctx.code_lines
    for i, line in enumerate(lines):
        if _TF_DB_BLOCK.match(line):
            first, last, _text = _tf_block(ctx, lines, i + 1)
            hit = next((ln for ln in range(first, last + 1) if first and _TF_NO_PROTECTION.match(lines[ln - 1])), 0)
            if hit:
                yield hit, None


_TF_PUBLIC_MEMBER = re.compile(r"\b(?:member\s{0,40}=\s{0,8}|members\s{0,40}=\s{0,8}\[[^\]]{0,300}?)\"all(?:Authenticated)?Users\"")


def check_tf_gcp_public_member(ctx):
    lines = ctx.code_lines
    for i, line in enumerate(lines):
        if re.match(r'^[ \t]*(?:resource\s+"google_\w+_iam_\w+"|binding\s*\{)', line):
            first, _last, text = _tf_block(ctx, lines, i + 1)
            m = _TF_PUBLIC_MEMBER.search(text)
            # a public web service is invoked by everyone on purpose
            if m and not re.search(r"\brole\s*=\s*\"roles/(?:run|cloudfunctions)\.invoker\"", text):
                yield first + text.count("\n", 0, m.end()), None


# ---------------------------------------------------------------------------
# package.json checks
# ---------------------------------------------------------------------------

_PKGJSON_DEP_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies")
_GIT_PINNED_REF = re.compile(r"#[0-9a-fA-F]{7,40}$|#semver:|#v?\d+\.\d+")
_UNPINNED_SPEC = re.compile(r"^(?:\*|latest|next|x|X|>=?\s*0(?:\.0){0,2}|)$")
_GIT_SPEC = re.compile(r"^(?:git(?:\+\w{2,5})?://|git@|(?:github|gitlab|bitbucket):|https://github\.com/[^/\s]+/[^/\s]+?(?:\.git)?(?:#|$)|[\w-]+/[\w.-]+(?:#.*)?$)")


def _find_json_key_line(lines, key, val):
    needle_k = '"%s"' % key
    needle_v = '"%s"' % val
    for i, ln in enumerate(lines):
        if needle_k in ln and needle_v in ln:
            return i + 1
    for i, ln in enumerate(lines):
        if needle_k in ln:
            return i + 1
    return 1


def _package_json(ctx):
    try:
        data = json.loads(ctx.code)
    except (ValueError, RecursionError):
        return {}
    return data if isinstance(data, dict) else {}


def check_pkgjson_unpinned_dep(ctx):
    data = _package_json(ctx)
    lines = ctx.code_lines
    name = data.get("name") if isinstance(data.get("name"), str) else ""
    scope = name.split("/")[0] + "/" if name.startswith("@") else None
    for sec in _PKGJSON_DEP_SECTIONS:
        deps = data.get(sec)
        for pkg, spec in deps.items() if isinstance(deps, dict) else ():
            if not isinstance(spec, str) or (scope and pkg.startswith(scope)):
                continue   # a package of the same scope is a workspace sibling
            s = spec.strip()
            if _UNPINNED_SPEC.match(s):
                reason = "Dependency %s accepts any version (%r)" % (pkg[:50], s)
            elif s.startswith("http://"):
                reason = "Dependency %s is fetched over plaintext http://" % pkg[:50]
            elif _GIT_SPEC.match(s) and not _GIT_PINNED_REF.search(s):
                reason = "Git dependency %s is not pinned to a commit" % pkg[:50]
            else:
                continue
            yield _find_json_key_line(lines, pkg, spec), reason


_PKGJSON_REMOTE_EXEC = re.compile(
    r"(?:\b(?:curl|wget)\b[^\n]{0,200}\|\s*(?:sudo\s+)?(?:(?:ba|z|da|k)?sh|node|python3?)\b"
    r"|\b(?:curl|wget)\b[^\n]{0,200}(?:&&|;)\s*(?:chmod\s+\S{2,5}\b|sh\s|bash\s|node\s|\./)"
    r"|\b(?:ba|z)?sh\s+(?:<\(|-c\s+[\\\"']{0,3}\$\()\s*(?:curl|wget)\b"
    r"|\b(?:Invoke-WebRequest|iwr|irm)\b[^\n]{0,200}\|\s*(?:iex|Invoke-Expression)\b)",
    re.I,
)


def check_pkgjson_install_remote(ctx):
    scripts = _package_json(ctx).get("scripts")
    for hook in ("preinstall", "install", "postinstall", "prepare"):
        cmd = scripts.get(hook) if isinstance(scripts, dict) else None
        if isinstance(cmd, str) and _PKGJSON_REMOTE_EXEC.search(cmd):
            yield _find_json_key_line(ctx.code_lines, hook, cmd), "The %s script downloads code and runs it" % hook


# ---------------------------------------------------------------------------
# Package-manager config and Python requirements
# ---------------------------------------------------------------------------

_PUBLIC_INDEX = re.compile(
    r"://(?:[\w.-]+\.)?(?:pypi\.org|download\.pytorch\.org|pypi\.nvidia\.com|data\.pyg\.org|pypi\.ngc\.nvidia\.com|wheels\.vllm\.ai"
    r"|abetlen\.github\.io|(?:mirrors?|pypi)\.[\w.-]+\.edu(?:\.cn)?|mirrors\.[\w.-]+)(?:[:/]|$)", re.I)
_AUTH_LINE = re.compile(
    r"^[ \t]*(?:[^\s#;=]{0,160}:)?(_authToken|_auth|_password|password|npmAuthToken|npmAuthIdent)[\"']?(?:[ \t]*[:=][ \t]*|[ \t]+)[\"']?([^\s#;\"'<>]{6,})")
_EXTRA_INDEX = re.compile(r"^[ \t]*(?:--)?extra-index-url(?:[ \t]*=[ \t]*|[ \t]+)(\S+)")


def check_pkgcfg_literal_auth(ctx):
    for i, line in enumerate(ctx.lines):
        m = _AUTH_LINE.match(line)
        if m and not _PLACEHOLDER.match(m.group(2)) and "${" not in m.group(2):
            yield i + 1, "%s has a literal credential" % m.group(1)


def check_extra_index(ctx):
    for i, line in enumerate(ctx.lines):
        m = _EXTRA_INDEX.match(line)
        if m and not _PUBLIC_INDEX.search(m.group(1)):
            yield i + 1, None


_PYREQ_PINNED = re.compile(r"^[A-Za-z0-9_.-]+(?:\[[^\]]+\])?\s*===?\s*[^\s*]+(?!\*)")
_PYREQ_UNPINNED = re.compile(r"^([A-Za-z0-9][A-Za-z0-9_.-]*(?:\[[^\]]+\])?)\s*(?:(?:>=|<=|~=|!=|>|<|==)[^;]*)?(?:;.*)?$")


def check_pyreq_unpinned_version(ctx):
    """Unpinned requirements in a file where most others are pinned with ==."""
    if ctx.rel.endswith(".in"):
        return   # the input of pip-compile
    pinned, unpinned, continuation = 0, [], False
    for i, raw in enumerate(ctx.lines):
        skip, continuation = continuation, raw.rstrip().endswith("\\")
        s = re.split(r"(?:^|\s)#", raw)[0].rstrip("\\ \t").strip()
        s = re.split(r"\s--hash=", s)[0]
        if skip or not s or s.startswith(("-", ".", "/")) or "://" in s or " @ " in s:
            continue
        if _PYREQ_PINNED.match(s):
            pinned += 1
        else:
            m = _PYREQ_UNPINNED.match(s)
            if m:
                unpinned.append((i + 1, m.group(1)))
    if pinned >= len(unpinned):
        for ln, pkg in unpinned:
            yield ln, "%s has no == version in a file that pins the others" % pkg[:45]


# ---------------------------------------------------------------------------
# nginx checks
# ---------------------------------------------------------------------------

_NGINX_CORS_STAR = re.compile(
    r"\badd_header\s+[\"']?Access-Control-Allow-Origin[\"']?\s+[\"']?(\*|\$http_origin)[\"']?(?=\s|;|$)", re.I)
_NGINX_CORS_CREDS = re.compile(
    r"\badd_header\s+[\"']?Access-Control-Allow-Credentials[\"']?\s+[\"']?true\b", re.I)
_NGINX_LOCATION = re.compile(r"^[ \t]*location\s+(?:\^~\s+)?(/[^\s{]*[^\s{/])(?=\s|\{|$)")
_NGINX_ALIAS = re.compile(r"^[ \t]*alias\s+[^\s;]{0,200}/\s*;")


def _nginx_lines(ctx):
    """(line number, text without comment, id of the innermost block, block headers)."""
    stack, serial = [(0, "")], 0
    for i, raw in enumerate(ctx.lines):
        text = re.split(r"(?:^|\s)#", raw)[0]
        opened, closed = text.count("{") - text.count("${"), text.count("}") - len(re.findall(r"\$\{\w+\}", text))
        if opened > closed:
            serial += 1
            stack.append((serial, text))
        yield i + 1, text, stack[-1][0], tuple(h for _s, h in stack)
        if closed > opened and len(stack) > 1:
            stack.pop()


def check_nginx_cors_wildcard_creds(ctx):
    stars, creds = [], set()
    for ln, text, block, headers in _nginx_lines(ctx):
        m = _NGINX_CORS_STAR.search(text)
        if m and not any("$http_origin" in h and "~" in h for h in headers):   # inside an allowlist test
            stars.append((ln, block))
        if _NGINX_CORS_CREDS.search(text):
            creds.add(block)
    for ln, block in stars:
        if block in creds:
            yield ln, None


def check_nginx_alias_traversal(ctx):
    for ln, text, _block, headers in _nginx_lines(ctx):
        if _NGINX_ALIAS.match(text) and _NGINX_LOCATION.match(headers[-1]):
            yield ln, None


def _nginx_pattern(regex):
    """A check for one directive; nginx files have no comment lexer, so drop comments here."""
    rx = re.compile(regex)

    def check(ctx):
        for ln, text, _block, _headers in _nginx_lines(ctx):
            if rx.search(text):
                yield ln, None
    return check


# ---------------------------------------------------------------------------
# TLS verification switched off through the environment
# ---------------------------------------------------------------------------

_TLS_ENV = re.compile(
    r"(?<![\w$])(?:NODE_TLS_REJECT_UNAUTHORIZED[\"']?\s{0,4}[=: ]\s{0,4}[\"']?0\b|PYTHONHTTPSVERIFY[\"']?\s{0,4}[=: ]\s{0,4}[\"']?0\b"
    r"|GIT_SSL_NO_VERIFY[\"']?\s{0,4}[=: ]\s{0,4}[\"']?(?:1|true)\b|(?:NPM_CONFIG_STRICT_SSL|npm_config_strict_ssl)[\"']?\s{0,4}[=: ]\s{0,4}[\"']?false\b"
    r"|npm config set strict-ssl[ =]false\b|git config [^\n]{0,60}http\.sslVerify[ =][\"']?false\b)")
_TLS_K8S_NAME = re.compile(r"^\s{0,40}(?:-\s{1,4})?name\s{0,4}:\s{0,4}[\"']?(?:NODE_TLS_REJECT_UNAUTHORIZED|PYTHONHTTPSVERIFY)[\"']?\s*$")


def check_tls_env(ctx):
    lines = ctx.code_lines
    for i, line in enumerate(lines):
        if _TLS_ENV.search(line):
            yield i + 1, None
        elif _TLS_K8S_NAME.match(line) and i + 1 < len(lines) and re.match(r"^\s*value\s*:\s*[\"']?0[\"']?\s*$", lines[i + 1]):
            yield i + 2, None


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------

RULES = [
    # --- Dockerfile ----------------------------------------------------------
    {
        "id": "docker-from-unpinned",
        "rule": "S17",
        "level": "check",
        "langs": ["dockerfile"],
        "check": check_docker_from_unpinned,
        "message": "Base image is not pinned: no tag, :latest, or a tag that moves",
        "fix": "pin a version tag, better with its digest: FROM python:3.13-slim@sha256:<digest>",
        "ref": REF,
        "bad": [
            "FROM python:latest\nWORKDIR /app\n",
            "FROM node\nCOPY . /app\n",
            "ARG TAG=latest\nFROM python:${TAG}\nCMD [\"python\", \"-m\", \"app\"]\n",
            "FROM node:lts-alpine AS build\nRUN npm ci\nFROM nginx:1.29-alpine\nCOPY --from=build /app/dist /usr/share/nginx/html\n",
        ],
        "good": [
            "FROM python:3.13-slim@sha256:abcdef0123456789\nWORKDIR /app\n",
            "FROM golang:1.23-alpine AS builder\nRUN go build -o /app\nFROM builder AS test\nRUN go test ./...\n",
            "FROM scratch\nCOPY --from=builder /app /app\n",
            "ARG BASE_IMAGE\nFROM ${BASE_IMAGE}\nCOPY . /app\n",
            "ARG NODE_VERSION=24.4\nFROM node:${NODE_VERSION}-slim\nCOPY . /app\n",
            "FROM gcr.io/distroless/static-debian13\nCOPY app /app\n",
        ],
    },
    {
        "id": "docker-user-root",
        "rule": "S19",
        "level": "check",
        "langs": ["dockerfile"],
        "check": check_docker_user_root,
        "message": "Final Dockerfile stage runs as root (no USER, or USER root last)",
        "fix": "add a non-root user and switch to it before CMD: USER app (distroless and scratch: USER 65532:65532)",
        "ref": REF,
        "bad": [
            "FROM python:3.13-slim\nWORKDIR /app\nCMD [\"python\", \"app.py\"]\n",
            "FROM node:22-alpine\nUSER node\nUSER root\nCMD [\"node\", \"server.js\"]\n",
            "FROM golang:1.26 AS build\nRUN go build -o /app .\nUSER nobody\nFROM debian:13-slim\nCOPY --from=build /app /app\nENTRYPOINT [\"/app\"]\n",
        ],
        "good": [
            "FROM python:3.13-slim\nRUN useradd -r appuser\nUSER appuser\nCMD [\"python\", \"app.py\"]\n",
            "FROM gcr.io/distroless/static-debian12:nonroot\nCOPY --from=builder /app /app\n",
            "FROM node:24-slim AS base\nUSER node\nFROM base\nCOPY . .\nCMD [\"node\", \"server.js\"]\n",
            "FROM debian:13-slim\nCOPY entrypoint.sh /\n# the entrypoint ends with: exec gosu app \"$@\"\nRUN apt-get update && apt-get install -y --no-install-recommends gosu\nENTRYPOINT [\"/entrypoint.sh\"]\n",
            "FROM nginxinc/nginx-unprivileged:1.29-alpine\nCOPY dist /usr/share/nginx/html\nCMD [\"nginx\", \"-g\", \"daemon off;\"]\n",
            "ARG IMAGE\nFROM ${IMAGE}\nCMD [\"serve\"]\n",
        ],
    },
    {
        "id": "docker-add-remote-url",
        "rule": "S17",
        "level": "fix",
        "langs": ["dockerfile"],
        "check": check_docker_add_url,
        "message": "ADD fetches a remote URL without checksum verification",
        "fix": "ADD --checksum=sha256:<digest> URL DEST, or curl -fsSLo f URL and echo \"<digest>  f\" | sha256sum -c -",
        "ref": REF,
        "bad": [
            "FROM alpine:3.21\nADD https://example.com/tool.tar.gz /tmp/tool.tar.gz\n",
            "FROM ubuntu:24.04\nADD http://downloads.example.org/app.bin /usr/local/bin/app\n",
            "FROM alpine:3.23\nADD --chown=app:app https://example.com/model.bin /models/\n",
        ],
        "good": [
            "FROM alpine:3.21\nADD --checksum=sha256:abcdef0123456789 https://example.com/tool.tar.gz /tmp/\n",
            "FROM alpine:3.21\nCOPY ./app /app\n",
            "FROM alpine:3.23\n# ADD https://example.com/x.tgz /tmp\nRUN echo ok\n",
        ],
    },
    {
        "id": "docker-secret-env-arg",
        "rule": "S11",
        "level": "fix",
        "langs": ["dockerfile"],
        "check": check_docker_secret_env_arg,
        "mask_excerpt": True,
        "message": "ENV or ARG puts a secret into the image history",
        "fix": "build time: RUN --mount=type=secret,id=NAME; run time: pass the variable when the container starts",
        "ref": REF,
        "bad": [
            "FROM python:3.13-slim\nENV API_KEY=9kLmN2pQrStUvWxYz0123456\n",
            "FROM node:22-alpine\nARG NPM_TOKEN=secret_build_token_99\n",
            "FROM node:24-slim\nENV NODE_ENV=production \\\n    JWT_SECRET=s3cr3t-signing-value\n",
            "FROM node:24-slim\nARG NPM_TOKEN\nENV NPM_TOKEN=${NPM_TOKEN}\nRUN npm ci\n",
        ],
        "good": [
            "FROM node:22-alpine\nRUN --mount=type=secret,id=npmrc,target=/root/.npmrc npm ci\n",
            "FROM python:3.13-slim\nENV TOKEN_URL=https://auth.example.com/token\n",
            "FROM python:3.13-slim\nARG API_KEY\n",
            "FROM ruby:3.4-slim\nENV SECRET_KEY_BASE=dummy\nRUN bin/rails assets:precompile\n",
            "FROM python:3.13-slim\nENV DB_PASSWORD_FILE=/run/secrets/db_password TOKENIZERS_PARALLELISM=false\n",
        ],
    },
    {
        "id": "docker-secret-build-arg",
        "rule": "S11",
        "level": "check",
        "langs": ["dockerfile"],
        "check": check_docker_secret_build_arg,
        "message": "A secret is passed as a build argument: docker history shows it",
        "fix": "RUN --mount=type=secret,id=npm_token,env=NPM_TOKEN npm ci, and build with --secret id=npm_token,env=NPM_TOKEN",
        "ref": REF,
        "bad": [
            "FROM node:24-slim\nARG NPM_TOKEN\nRUN npm ci\n",
            "FROM python:3.13-slim\nARG PIP_INDEX_PASSWORD=\"\"\nRUN pip install --no-cache-dir -r requirements.txt\n",
        ],
        "good": [
            "FROM node:24-slim\nRUN --mount=type=secret,id=npm_token,env=NPM_TOKEN npm ci\n",
            "FROM node:24-slim\nARG NODE_ENV=production\nARG BUILD_ID\nRUN npm ci\n",
        ],
    },
    {
        "id": "docker-copy-sensitive",
        "rule": "S11",
        "level": "fix",
        "langs": ["dockerfile"],
        "check": check_docker_copy_sensitive,
        "message": "COPY or ADD puts a secret file (.env, private key, .git) into an image layer",
        "fix": "list it in .dockerignore; build time: RUN --mount=type=secret,id=npmrc,target=/root/.npmrc; run time: mount it",
        "ref": REF,
        "bad": [
            "FROM node:22-alpine\nCOPY .env /app/.env\n",
            "FROM python:3.13-slim\nCOPY id_rsa /root/.ssh/id_rsa\n",
            "FROM node:24-slim\nCOPY package.json .env.production ./\nCMD [\"node\", \"server.js\"]\n",
            "FROM nginx:1.29\nCOPY certs/server.key /etc/nginx/server.key\n",
            "FROM node:24-slim\nCOPY .npmrc package.json ./\nRUN npm ci && rm -f .npmrc\n",
        ],
        "good": [
            "FROM node:22-alpine\nCOPY .env.example /app/.env.example\n",
            "FROM python:3.13-slim\nCOPY --from=builder /app/dist /app/dist\n",
            "FROM alpine:3.21\nCOPY ca.pem /etc/ssl/certs/ca.pem\n",
            "FROM node:24-slim\nCOPY package.json pnpm-lock.yaml .npmrc ./\nRUN pnpm install --frozen-lockfile\n",
            "FROM debian:13\nCOPY certs/ca.pem certs/fullchain.pem /etc/ssl/\n",
            "FROM node:24-slim AS build\nCOPY .env.production ./\nRUN npm run build\nFROM nginx:1.29\nCOPY --from=build /app/dist /srv\n",
            "FROM debian:13\nCOPY keys/release-public.key /usr/share/keyrings/\n",
        ],
    },
    {
        "id": "docker-copy-all-before-install",
        "rule": "P14",
        "level": "check",
        "langs": ["dockerfile"],
        "check": check_docker_copy_before_install,
        "message": "COPY . . comes before the dependency install: every edit reinstalls everything",
        "fix": "copy the manifest and lockfile first, install, then COPY . .",
        "ref": REF,
        "bad": [
            "FROM node:22-alpine\nWORKDIR /app\nCOPY . .\nRUN npm ci\n",
            "FROM python:3.13-slim\nWORKDIR /app\nCOPY . /app\nRUN pip install --no-cache-dir -r requirements.txt\n",
            "FROM python:3.13-slim\nWORKDIR /app\nCOPY . /app\nRUN pip install --no-cache-dir \\\n    -r requirements.txt\n",
            "FROM oven/bun:1.3\nCOPY --chown=bun:bun . .\nRUN bun install --frozen-lockfile\n",
        ],
        "good": [
            "FROM node:22-alpine\nWORKDIR /app\nCOPY package.json package-lock.json ./\nRUN npm ci\nCOPY . .\n",
            "FROM python:3.13-slim\nWORKDIR /app\nCOPY requirements.txt ./\nRUN pip install --no-cache-dir -r requirements.txt\nCOPY . .\n",
            "FROM python:3.13-slim\nCOPY . .\nRUN pip install --no-cache-dir .\n",
            "FROM node:24-slim\nCOPY package*.json ./\nRUN npm ci\nCOPY . .\nRUN npm run build\n",
        ],
    },
    {
        "id": "docker-pkg-cache-bloat",
        "rule": "P14",
        "level": "check",
        "langs": ["dockerfile"],
        "check": check_docker_pkg_cache_bloat,
        "message": "Package install leaves caches or unneeded packages in the image",
        "fix": "apt-get install -y --no-install-recommends PKG && rm -rf /var/lib/apt/lists/*; apk add --no-cache; pip install --no-cache-dir",
        "ref": REF,
        "bad": [
            "FROM debian:bookworm-slim\nRUN apt-get update && apt-get install -y curl\n",
            "FROM alpine:3.21\nRUN apk add git ca-certificates\n",
            "FROM python:3.13-slim\nRUN pip install -r requirements.txt\n",
            "FROM python:3.13-slim\nRUN apt-get update \\\n && apt-get install -y \\\n    libpq5\n",
        ],
        "good": [
            "FROM debian:bookworm-slim\nRUN apt-get update && apt-get install -y --no-install-recommends curl && rm -rf /var/lib/apt/lists/*\n",
            "FROM alpine:3.21\nRUN apk add --no-cache git ca-certificates\n",
            "FROM python:3.13-slim\nRUN pip install --no-cache-dir -r requirements.txt\n",
            "FROM python:3.13-slim\nENV PIP_NO_CACHE_DIR=1\nRUN pip install -r requirements.txt\n",
            "FROM golang:1.26 AS build\nRUN apt-get update && apt-get install -y make\nFROM debian:13-slim\nCOPY --from=build /app /app\n",
            "FROM python:3.13-slim\nRUN uv pip install --system -r requirements.txt\n",
            "FROM python:3.13-slim\nENV PIP_NO_CACHE_DIR=1\nRUN pip install -r requirements.txt\n",
        ],
    },
    {
        "id": "docker-unpinned-pkg-install",
        "rule": "S17",
        "level": "check",
        "langs": ["dockerfile"],
        "check": check_docker_unpinned_pkg_install,
        "message": "The image build installs versions that no lockfile or tag fixes",
        "fix": "npm ci with the committed lockfile; name the version: go install pkg@v1.2.3, cargo install --locked tool@1.2.3",
        "ref": REF,
        "bad": [
            "FROM node:22-alpine\nCOPY package*.json ./\nRUN npm install\n",
            "FROM golang:1.23-alpine\nRUN go install github.com/sqlc-dev/sqlc/cmd/sqlc@latest\n",
            "FROM node:24-slim\nCOPY package.json ./\nRUN npm i --omit=dev && npm cache clean --force\n",
            "FROM rust:1.92\nRUN cargo install sqlx-cli\n",
        ],
        "good": [
            "FROM node:22-alpine\nCOPY package*.json ./\nRUN npm ci\n",
            "FROM golang:1.23-alpine\nRUN go install github.com/sqlc-dev/sqlc/cmd/sqlc@v1.27.0\n",
            "FROM rust:1.92\nRUN cargo install --locked sqlx-cli@0.9.1\n",
            "FROM node:24-slim\nRUN npm install -g pnpm@10.4.0\n",
        ],
    },
    {
        "id": "docker-copy-chmod-777",
        "rule": "S19",
        "level": "fix",
        "langs": ["dockerfile"],
        "pattern": r"^\s*(?:ONBUILD\s+)?(?:COPY|ADD)\b.*--chmod=0?(?:777|666)\b",
        "message": "World-writable files in the image (--chmod=777)",
        "fix": "COPY --chown=app:app --chmod=755 for programs, 644 or 640 for files",
        "ref": REF,
        "bad": [
            "FROM alpine:3.23\nCOPY --chmod=777 run.sh /run.sh\n",
            "FROM alpine:3.23\nADD --chown=app --chmod=0777 conf/ /app/conf/\n",
        ],
        "good": [
            "FROM alpine:3.23\nCOPY --chmod=755 run.sh /run.sh\n",
            "FROM alpine:3.23\n# COPY --chmod=777 run.sh /run.sh\nCOPY --chmod=0644 app.conf /app.conf\n",
        ],
    },
    {
        "id": "docker-single-stage-compiled",
        "rule": "P14",
        "level": "check",
        "langs": ["dockerfile"],
        "check": check_docker_single_stage_compiled,
        "message": "Single-stage image of a compiled language ships the whole toolchain",
        "fix": "build in one stage, then COPY --from=build only the binary into a slim or distroless final stage",
        "ref": REF,
        "bad": [
            "FROM golang:1.23\nWORKDIR /src\nCOPY . .\nRUN go build -o /app ./cmd/server\nCMD [\"/app\"]\n",
            "FROM rust:1.83\nWORKDIR /src\nCOPY . .\nRUN cargo build --release\nCMD [\"./target/release/app\"]\n",
        ],
        "good": [
            "FROM golang:1.23 AS builder\nWORKDIR /src\nCOPY . .\nRUN go build -o /app ./cmd/server\nFROM gcr.io/distroless/static-debian12:nonroot\nCOPY --from=builder /app /app\n",
            "FROM python:3.13-slim\nWORKDIR /app\nCOPY . .\nCMD [\"python\", \"app.py\"]\n",
            "FROM golang:1.26\nWORKDIR /src\nRUN go build ./...\n",
        ],
    },
    # --- Docker Compose ------------------------------------------------------
    {
        "id": "compose-privileged",
        "rule": "S19",
        "level": "fix",
        "langs": ["yaml"],
        "paths": _COMPOSE_PATH,
        "sample_name": "docker-compose.yml",
        "check": check_compose_privileged,
        "flags": "i",
        "message": "The service runs with privileged: true: full access to the host kernel",
        "fix": "remove privileged: true; add only the capability or device that is needed (cap_add, devices)",
        "ref": REF,
        "bad": [
            "services:\n  web:\n    image: nginx:1.27-alpine\n    privileged: true\n",
            "services:\n  worker:\n    image: myapp:1.0\n    privileged: True\n",
        ],
        "good": [
            "services:\n  web:\n    image: nginx:1.27-alpine\n    privileged: false\n",
            "services:\n  web:\n    image: nginx:1.27-alpine\n    read_only: true\n",
            "services:\n  app:\n    image: acme/app:1.2\n    environment:\n      privileged: \"yes\"\n",
        ],
    },
    {
        "id": "compose-unsafe-isolation",
        "rule": "S19",
        "level": "check",
        "langs": ["yaml"],
        "paths": _COMPOSE_PATH,
        "sample_name": "docker-compose.yml",
        "check": check_compose_unsafe_isolation,
        "message": "The service shares a host namespace, adds a powerful capability or turns the sandbox off",
        "fix": "remove it; use cap_drop: [ALL] plus the one capability needed, and the default seccomp and AppArmor profiles",
        "ref": REF,
        "bad": [
            "services:\n  api:\n    image: myapp:1.0\n    network_mode: host\n",
            "services:\n  api:\n    image: myapp:1.0\n    security_opt:\n      - seccomp:unconfined\n",
            "services:\n  api:\n    image: myapp:1.0\n    cap_add:\n      - SYS_ADMIN\n",
            "services:\n  a:\n    image: acme/a:1\n    security_opt: [\"seccomp:unconfined\"]\n    ipc: host\n",
        ],
        "good": [
            "services:\n  api:\n    image: myapp:1.0\n    cap_drop:\n      - ALL\n    security_opt:\n      - no-new-privileges:true\n",
            "services:\n  api:\n    image: myapp:1.0\n    cap_add:\n      - NET_BIND_SERVICE\n",
            "services:\n  a:\n    image: acme/a:1\n    cap_drop:\n      - ALL\n    cap_add:\n      - NET_BIND_SERVICE\n    network_mode: bridge\n",
        ],
    },
    {
        "id": "compose-dangerous-mount",
        "rule": "S19",
        "level": "fix",
        "langs": ["yaml"],
        "paths": _COMPOSE_PATH,
        "sample_name": "docker-compose.yml",
        "check": check_compose_mount,
        "message": "The service mounts the Docker socket or the host root filesystem",
        "fix": "mount only the directory it needs; for the Docker API put a filtering proxy (tecnativa/docker-socket-proxy) in between",
        "ref": REF,
        "bad": [
            "services:\n  agent:\n    image: myapp:1.0\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n",
            "services:\n  agent:\n    image: myapp:1.0\n    volumes:\n      - /:/host:ro\n",
            "services:\n  a:\n    image: acme/a:1\n    volumes:\n      - type: bind\n        source: /var/run/docker.sock\n        target: /var/run/docker.sock\n",
            "services:\n  a:\n    image: acme/a:1\n    volumes: [\"${SOCK:-/var/run/docker.sock}:/var/run/docker.sock:ro\"]\n",
        ],
        "good": [
            "services:\n  agent:\n    image: myapp:1.0\n    volumes:\n      - ./data:/app/data:ro\n",
            "services:\n  agent:\n    image: myapp:1.0\n    volumes:\n      - pgdata:/var/lib/postgresql/data\n",
            "services:\n  a:\n    image: acme/a:1\n    environment:\n      DOCKER_SOCK: /var/run/docker.sock\n",
            "services:\n  proxy:\n    image: tecnativa/docker-socket-proxy:0.4\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock:ro\n",
        ],
    },
    {
        "id": "compose-db-port-exposed",
        "rule": "S19",
        "level": "check",
        "langs": ["yaml"],
        "paths": _COMPOSE_PATH,
        "sample_name": "docker-compose.yml",
        "check": check_compose_db_port,
        "message": "A database, cache or broker port is published on all host interfaces",
        "fix": "bind it to loopback (\"127.0.0.1:5432:5432\") or drop ports: and let the services use the compose network",
        "ref": REF,
        "bad": [
            "services:\n  db:\n    image: postgres:16.4-alpine\n    ports:\n      - \"5432:5432\"\n",
            "services:\n  cache:\n    image: redis:7.4-alpine\n    ports:\n      - \"0.0.0.0:6379:6379\"\n",
            "services:\n  db:\n    image: postgres:18\n    ports: [\"${DB_PORT:-5432}:5432\"]\n",
            "services:\n  db:\n    image: postgres:18\n    ports:\n      - target: 5432\n        published: 15432\n",
        ],
        "good": [
            "services:\n  db:\n    image: postgres:16.4-alpine\n    ports:\n      - \"127.0.0.1:5432:5432\"\n",
            "services:\n  web:\n    image: nginx:1.27-alpine\n    ports:\n      - \"8080:80\"\n",
            "services:\n  db:\n    image: postgres:18\n    expose:\n      - \"5432\"\n  web:\n    image: acme/web:2\n    ports:\n      - \"8080:80\"\n",
            "services:\n  db:\n    image: postgres:18\n    ports:\n      - target: 5432\n        published: 5432\n        host_ip: 127.0.0.1\n",
        ],
    },
    {
        "id": "compose-image-unpinned",
        "rule": "S17",
        "level": "check",
        "langs": ["yaml"],
        "paths": _COMPOSE_PATH,
        "sample_name": "docker-compose.yml",
        "check": check_compose_image_unpinned,
        "message": "The service image is not pinned: no tag, :latest, or a tag that moves",
        "fix": "pin a version tag, better with its digest: image: postgres:18.1-alpine@sha256:<digest>",
        "ref": REF,
        "bad": [
            "services:\n  db:\n    image: postgres:latest\n",
            "services:\n  cache:\n    image: redis\n",
            "services:\n  db:\n    image: ${DB_IMAGE:-postgres:latest}\n",
        ],
        "good": [
            "services:\n  db:\n    image: postgres:16.4-alpine\n",
            "services:\n  app:\n    image: ${APP_IMAGE}\n",
            "services:\n  app:\n    build: .\n    image: acme/app\n  worker:\n    image: acme/app\n",
        ],
    },
    {
        "id": "compose-db-no-password",
        "rule": "S19",
        "level": "check",
        "langs": ["yaml"],
        "paths": _COMPOSE_PATH,
        "sample_name": "docker-compose.yml",
        "check": check_compose_db_no_password,
        "message": "The data store accepts connections without a password",
        "fix": "set a password from an env file or a Docker secret (POSTGRES_PASSWORD_FILE) and remove the bypass",
        "ref": REF,
        "bad": [
            "services:\n  db:\n    image: postgres:18\n    environment:\n      POSTGRES_HOST_AUTH_METHOD: trust\n",
            "services:\n  db:\n    image: mysql:9.4\n    environment:\n      - MYSQL_ALLOW_EMPTY_PASSWORD=yes\n",
            "services:\n  es:\n    image: elasticsearch:9.2.1\n    environment:\n      - xpack.security.enabled=false\n",
        ],
        "good": [
            "services:\n  db:\n    image: postgres:18\n    environment:\n      POSTGRES_PASSWORD: ${DB_PASSWORD:?set it}\n",
            "services:\n  db:\n    image: postgres:18\n    environment:\n      POSTGRES_HOST_AUTH_METHOD: scram-sha-256\n",
        ],
    },
    # --- Kubernetes ----------------------------------------------------------
    {
        "id": "k8s-privileged",
        "rule": "S19",
        "level": "fix",
        "langs": ["yaml"],
        "sample_name": "k8s/deployment.yaml",
        "check": check_k8s_privileged,
        "flags": "i",
        "message": "The container runs with privileged: true: root on the node",
        "fix": "remove it; set allowPrivilegeEscalation: false, runAsNonRoot: true, capabilities: { drop: [ALL] }",
        "ref": REF,
        "bad": [
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: app\nspec:\n  containers:\n    - name: app\n      image: app:1.0\n      securityContext:\n        privileged: true\n",
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n      containers:\n        - name: web\n          securityContext:\n            privileged: true\n",
        ],
        "good": [
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: app\nspec:\n  containers:\n    - name: app\n      image: app:1.0\n      securityContext:\n        privileged: false\n        runAsNonRoot: true\n",
            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cfg\ndata:\n  mode: strict\n",
            "services:\n  a:\n    image: x:1\n    privileged: true\n",
        ],
    },
    {
        "id": "k8s-unsafe-security-context",
        "rule": "S19",
        "level": "check",
        "langs": ["yaml"],
        "sample_name": "k8s/deployment.yaml",
        "check": check_k8s_unsafe_security_context,
        "message": "The manifest weakens the isolation of the pod",
        "fix": "runAsNonRoot: true, allowPrivilegeEscalation: false, capabilities: { drop: [ALL] }; no hostPath and no host namespaces",
        "ref": REF,
        "bad": [
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\nspec:\n  hostNetwork: true\n  containers:\n    - name: api\n      image: api:1.0\n",
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\nspec:\n  containers:\n    - name: api\n      image: api:1.0\n      securityContext:\n        runAsUser: 0\n",
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\nspec:\n  volumes:\n    - name: data\n      hostPath:\n        path: /var/log\n",
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\nspec:\n  containers:\n    - name: api\n      image: api:1.0\n      securityContext:\n        capabilities:\n          add:\n            - SYS_ADMIN\n",
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\nspec:\n  template:\n    spec:\n      containers:\n        - name: api\n          image: registry.acme.io/api:1.4.2\n          securityContext: { runAsUser: 0, readOnlyRootFilesystem: true }\n          resources:\n            limits:\n              memory: 512Mi\n",
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\nspec:\n  template:\n    spec:\n      containers:\n        - name: api\n          image: registry.acme.io/api:1.4.2\n          resources:\n            limits:\n              memory: 512Mi\n          securityContext:\n            capabilities:\n              add:\n              - NET_ADMIN\n",
        ],
        "good": [
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\nspec:\n  containers:\n    - name: api\n      image: api:1.0\n      securityContext:\n        runAsNonRoot: true\n        runAsUser: 1000\n        allowPrivilegeEscalation: false\n        capabilities:\n          drop:\n            - ALL\n",
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\nspec:\n  volumes:\n    - name: tmp\n      emptyDir: {}\n",
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\nspec:\n  template:\n    spec:\n      containers:\n        - name: api\n          image: registry.acme.io/api:1.4.2\n          resources:\n            limits:\n              memory: 512Mi\n          securityContext:\n            runAsUser: 10001\n            capabilities: { drop: [ALL], add: [NET_BIND_SERVICE] }\n",
        ],
    },
    {
        "id": "k8s-image-unpinned",
        "rule": "S17",
        "level": "check",
        "langs": ["yaml"],
        "sample_name": "k8s/deployment.yaml",
        "check": check_k8s_image_unpinned,
        "message": "The container image is not pinned: no tag, :latest, or a tag that moves",
        "fix": "use an immutable tag or a digest: image: registry/app:1.4.2@sha256:<digest>",
        "ref": REF,
        "bad": [
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\nspec:\n  containers:\n    - name: api\n      image: myorg/api:latest\n",
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\nspec:\n  containers:\n    - name: api\n      image: nginx\n",
            "kind: Pod\napiVersion: v1\nmetadata:\n  name: a\nspec:\n  containers:\n    - image: acme/api\n      name: a\n",
        ],
        "good": [
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\nspec:\n  containers:\n    - name: api\n      image: myorg/api:1.4.2@sha256:abcdef0123456789\n",
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\nspec:\n  containers:\n    - name: api\n      image: {{ .Values.image.repository }}:{{ .Values.image.tag }}\n",
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: a\nspec:\n  containers:\n    - name: a\n      image: __BACKEND_IMAGE__\n",
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: a\nspec:\n  template:\n    spec:\n      containers:\n        - name: a\n          image: \"{{ .Values.image.repository }}:{{ .Values.image.tag }}\"\n",
        ],
    },
    {
        "id": "k8s-secret-committed",
        "rule": "S11",
        "level": "check",
        "langs": ["yaml"],
        "sample_name": "k8s/secret.yaml",
        "check": check_k8s_secret_committed,
        "mask_excerpt": True,
        "message": "Kubernetes Secret manifest with literal values in the repository",
        "fix": "keep values out of git: External Secrets, Sealed Secrets or SOPS; rotate what was committed",
        "ref": REF,
        "bad": [
            "apiVersion: v1\nkind: Secret\nmetadata:\n  name: db-creds\nstringData:\n  password: prod-db-password-99\n",
            "apiVersion: v1\nkind: Secret\nmetadata:\n  name: api-key\ndata:\n  token: c2VjcmV0X3Rva2VuXzEyMw==\n",
            "apiVersion: v1\nkind: Secret\nmetadata:\n  name: tls\nstringData:\n  config.yaml: |\n    password: hunter2hunter2\n",
        ],
        "good": [
            "apiVersion: external-secrets.io/v1beta1\nkind: ExternalSecret\nmetadata:\n  name: db-creds\nspec:\n  secretStoreRef:\n    name: aws-sm\n",
            "apiVersion: v1\nkind: Secret\nmetadata:\n  name: db-creds\nstringData:\n  password: {{ .Values.dbPassword }}\n",
            "apiVersion: v1\nkind: Secret\nmetadata:\n  name: db\nstringData:\n  password: ENC[AES256_GCM,data:9sd8f7,type:str]\nsops:\n  version: 3.11.0\n",
            "apiVersion: v1\nkind: Secret\nmetadata:\n  name: db\nstringData:\n  password: CHANGE_ME\n",
            "apiVersion: v1\nkind: Secret\nmetadata:\n  name: keys\ndata:\n  oauth-public.key: c2VjcmV0X3Rva2VuXzEyMw==\n",
            "apiVersion: bitnami.com/v1alpha1\nkind: SealedSecret\nmetadata:\n  name: db\nspec:\n  encryptedData:\n    password: AgBy3i4OJSWK\n",
        ],
    },
    {
        "id": "k8s-rbac-wildcard-or-admin",
        "rule": "S19",
        "level": "fix",
        "langs": ["yaml"],
        "sample_name": "k8s/rbac.yaml",
        "check": check_k8s_rbac_wildcard,
        "message": "RBAC grants cluster-admin, or every verb on every resource",
        "fix": "list the exact apiGroups, resources and verbs in a Role and bind that",
        "ref": REF,
        "bad": [
            "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata:\n  name: app-admin\nroleRef:\n  kind: ClusterRole\n  name: cluster-admin\n",
            "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: super\nrules:\n  - apiGroups: [\"*\"]\n    resources: [\"*\"]\n    verbs: [\"*\"]\n",
            "kind: ClusterRole\napiVersion: rbac.authorization.k8s.io/v1\nmetadata:\n  name: ops\nrules:\n- apiGroups:\n  - \"*\"\n  resources:\n  - \"*\"\n  verbs:\n  - \"*\"\n",
        ],
        "good": [
            "apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nmetadata:\n  name: config-reader\nrules:\n  - apiGroups: [\"\"]\n    resources: [\"configmaps\"]\n    verbs: [\"get\", \"list\"]\n",
            "apiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata:\n  name: reader-binding\nroleRef:\n  kind: Role\n  name: config-reader\n",
            "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: viewer\nrules:\n- apiGroups: [\"*\"]\n  resources: [\"*\"]\n  verbs: [\"get\", \"list\", \"watch\"]\n- apiGroups: [\"apps\"]\n  resources: [\"deployments\"]\n  verbs: [\"*\"]\n",
        ],
    },
    {
        "id": "k8s-missing-resource-limits",
        "rule": "P14",
        "level": "check",
        "langs": ["yaml"],
        "sample_name": "k8s/deployment.yaml",
        "check": check_k8s_missing_limits,
        "message": "A container has no memory limit: one leak can take the node down",
        "fix": "resources: { requests: { cpu: 100m, memory: 256Mi }, limits: { memory: 512Mi } }",
        "ref": REF,
        "bad": [
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\nspec:\n  template:\n    spec:\n      containers:\n        - name: api\n          image: api:1.0\n",
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: worker\nspec:\n  containers:\n    - name: worker\n      image: worker:1.0\n",
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\nspec:\n  template:\n    spec:\n      containers:\n        - name: api\n          image: registry.acme.io/api:1.4.2\n          resources:\n            requests:\n              memory: 256Mi\n",
        ],
        "good": [
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\nspec:\n  template:\n    spec:\n      containers:\n        - name: api\n          image: api:1.0\n          resources:\n            requests:\n              memory: 128Mi\n            limits:\n              memory: 256Mi\n",
            "apiVersion: v1\nkind: Service\nmetadata:\n  name: api\nspec:\n  ports:\n    - port: 80\n",
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\nspec:\n  template:\n    spec:\n      containers:\n        - name: api\n          image: registry.acme.io/api:1.4.2\n          resources:\n            {{- toYaml .Values.resources | nindent 12 }}\n",
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\nspec:\n  template:\n    spec:\n      containers:\n        - name: api\n          image: registry.acme.io/api:1.4.2\n          resources: { limits: { memory: 512Mi } }\n",
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\nspec:\n  template:\n    spec:\n      containers:\n        - name: api\n          image: registry.acme.io/api:1.4.2\n          resources:\n            limits:\n              memory: 512Mi\n",
        ],
    },
    # --- GitHub Actions ------------------------------------------------------
    {
        "id": "gha-expression-injection",
        "rule": "S1",
        "level": "fix",
        "langs": ["yaml"],
        "paths": _GHA_STEP_PATH,
        "sample_name": ".github/workflows/ci.yml",
        "check": check_gha_expr_injection,
        "message": "Text that an outsider controls is pasted into a script by ${{ }}",
        "fix": "set it under the step's env: (TITLE: ${{ github.event.issue.title }}) and use \"$TITLE\" in the script",
        "ref": REF,
        "bad": [
            "on: issues\njobs:\n  triage:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo \"${{ github.event.issue.title }}\"\n",
            "on: pull_request\njobs:\n  check:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n          echo ${{ github.head_ref }}\n",
            "on: pull_request\npermissions:\n  contents: read\njobs:\n  ci:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: |\n          git switch \"${{ github.head_ref }}\"\n",
            "on: issue_comment\npermissions:\n  contents: read\njobs:\n  ci:\n    runs-on: ubuntu-24.04\n    steps:\n      - uses: actions/github-script@v8\n        with:\n          script: |\n            const t = `${{ github.event.comment.body }}`;\n",
            "on: pull_request\npermissions:\n  contents: read\njobs:\n  ci:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo '${{ toJSON(github.event) }}'\n",
        ],
        "good": [
            "on: issues\njobs:\n  triage:\n    runs-on: ubuntu-latest\n    steps:\n      - env:\n          TITLE: ${{ github.event.issue.title }}\n        run: printf '%s\\n' \"$TITLE\"\n",
            "on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo \"${{ github.sha }}\"\n",
            "on: pull_request\npermissions:\n  contents: read\njobs:\n  ci:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo \"release=${{ contains(github.event.pull_request.title, 'release') }}\" >> \"$GITHUB_OUTPUT\"\n",
            "on: pull_request\npermissions:\n  contents: read\njobs:\n  ci:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo \"$TITLE\"\n        env:\n          TITLE: ${{ github.event.pull_request.title }}\n",
            "on: pull_request\npermissions:\n  contents: read\njobs:\n  ci:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo \"${{ github.event.pull_request.number }} ${{ github.sha }}\"\n",
        ],
    },
    {
        "id": "gha-pull-request-target-checkout",
        "rule": "S17",
        "level": "fix",
        "langs": ["yaml"],
        "paths": _GHA_PATH,
        "sample_name": ".github/workflows/pr.yml",
        "check": check_gha_prt_checkout,
        "message": "pull_request_target checks out the pull request's code with write access and secrets",
        "fix": "use on: pull_request to build PR code; under pull_request_target never check out or run the head",
        "ref": REF,
        "bad": [
            "on: pull_request_target\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n",
            "on:\n  pull_request_target:\njobs:\n  lint:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.head_ref }}\n",
            "on: pull_request_target\npermissions:\n  contents: read\njobs:\n  ci:\n    runs-on: ubuntu-24.04\n    steps:\n      - uses: actions/checkout@v6\n        with: { ref: \"${{ github.event.pull_request.head.sha }}\" }\n",
            "on: [pull_request_target]\npermissions:\n  contents: read\njobs:\n  ci:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: gh pr checkout ${{ github.event.number }}\n",
            "on: \n  pull_request_target:\n    types: [opened]\npermissions:\n  contents: read\njobs:\n  ci:\n    runs-on: ubuntu-24.04\n    steps:\n      - uses: actions/checkout@v7\n        with:\n          ref: refs/pull/${{ github.event.number }}/merge\n          allow-unsafe-pr-checkout: true\n",
        ],
        "good": [
            "on: pull_request\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n",
            "on: pull_request_target\njobs:\n  label:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n",
            "on: pull_request_target\npermissions:\n  contents: read\njobs:\n  ci:\n    runs-on: ubuntu-24.04\n    steps:\n      - uses: actions/checkout@v6\n        if: github.event.pull_request.head.repo.full_name == github.repository\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n",
            "on: pull_request\npermissions:\n  contents: read\njobs:\n  ci:\n    runs-on: ubuntu-24.04\n    steps:\n      - uses: actions/checkout@v6\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n",
        ],
    },
    {
        "id": "gha-permissions-write-all",
        "rule": "S19",
        "level": "fix",
        "langs": ["yaml"],
        "paths": _GHA_PATH,
        "sample_name": ".github/workflows/ci.yml",
        "check": check_gha_write_all,
        "message": "permissions: write-all gives every job a GITHUB_TOKEN with all write scopes",
        "fix": "permissions: { contents: read } at the top; add single write scopes on the job that needs them",
        "ref": REF,
        "bad": [
            "on: push\npermissions: write-all\njobs:\n  build:\n    runs-on: ubuntu-latest\n",
            "on: push\njobs:\n  deploy:\n    permissions: write-all\n    runs-on: ubuntu-latest\n",
            "on: push\njobs:\n  a:\n    permissions: \"write-all\"\n    runs-on: ubuntu-24.04\n    steps:\n      - run: make\n",
        ],
        "good": [
            "on: push\npermissions:\n  contents: read\njobs:\n  build:\n    runs-on: ubuntu-latest\n",
            "on: push\npermissions: read-all\njobs:\n  build:\n    runs-on: ubuntu-latest\n",
        ],
    },
    {
        "id": "gha-missing-permissions",
        "rule": "S19",
        "level": "check",
        "langs": ["yaml"],
        "paths": _GHA_PATH,
        "sample_name": ".github/workflows/ci.yml",
        "check": check_gha_missing_permissions,
        "message": "Workflow has no permissions key: the GITHUB_TOKEN gets the repository default",
        "fix": "add permissions: { contents: read } at the top level; add single write scopes on the job that needs them",
        "ref": REF,
        "bad": [
            "on: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: pytest\n",
            "on: [push, pull_request]\njobs:\n  lint:\n    runs-on: ubuntu-latest\n    steps:\n      - run: ruff check .\n",
        ],
        "good": [
            "on: push\npermissions:\n  contents: read\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: pytest\n",
            "on: push\npermissions: {}\njobs:\n  test:\n    runs-on: ubuntu-latest\n",
        ],
    },
    {
        "id": "gha-unpinned-action",
        "rule": "S17",
        "level": "check",
        "langs": ["yaml"],
        "paths": _GHA_STEP_PATH,
        "sample_name": ".github/workflows/ci.yml",
        "check": check_gha_unpinned_action,
        "max_per_file": 5,
        "message": "Third-party action runs from a tag or branch that its owner can move",
        "fix": "pin the full commit SHA and keep the version as a comment: uses: org/action@<40-hex-sha> # v2.1.0",
        "ref": REF,
        "bad": [
            "on: push\npermissions:\n  contents: read\njobs:\n  scan:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: aquasecurity/trivy-action@master\n",
            "on: push\npermissions:\n  contents: read\njobs:\n  setup:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: astral-sh/setup-uv@v4\n",
        ],
        "good": [
            "on: push\npermissions:\n  contents: read\njobs:\n  scan:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: astral-sh/setup-uv@a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2\n",
            "on: push\npermissions:\n  contents: read\njobs:\n  local:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: ./.github/actions/build\n",
            "on: push\npermissions: {}\njobs:\n  a:\n    uses: ./.github/workflows/build.yml\n",
        ],
    },
    {
        "id": "gha-secret-in-cmd",
        "rule": "S11",
        "level": "check",
        "langs": ["yaml"],
        "paths": _GHA_PATH,
        "sample_name": ".github/workflows/deploy.yml",
        "check": check_gha_secret_in_cmd,
        "mask_excerpt": True,
        "message": "A secret is printed, or passed as a command-line argument",
        "fix": "set env: TOKEN: ${{ secrets.TOKEN }} on the step and pass \"$TOKEN\" through stdin or the tool's own variable",
        "ref": REF,
        "bad": [
            "on: push\npermissions:\n  contents: read\njobs:\n  deploy:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ${{ secrets.DEPLOY_TOKEN }}\n",
            "on: push\npermissions:\n  contents: read\njobs:\n  deploy:\n    runs-on: ubuntu-latest\n    steps:\n      - run: curl -H \"Authorization: Bearer ${{ secrets.API_KEY }}\" https://api.example.com\n",
            "on: pull_request\npermissions:\n  contents: read\njobs:\n  ci:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: |\n          curl -X POST https://api.acme.io/deploy \\\n            -H \"Authorization: Bearer ${{ secrets.DEPLOY_TOKEN }}\"\n",
            "on: pull_request\npermissions:\n  contents: read\njobs:\n  ci:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: git push https://bot:${{ secrets.PAT }}@github.com/acme/app.git\n",
        ],
        "good": [
            "on: push\npermissions:\n  contents: read\njobs:\n  deploy:\n    runs-on: ubuntu-latest\n    steps:\n      - env:\n          API_KEY: ${{ secrets.API_KEY }}\n        run: ./scripts/deploy.sh\n",
            "on: push\npermissions:\n  contents: read\njobs:\n  deploy:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo \"deploying release\"\n",
            "on: pull_request\npermissions:\n  contents: read\njobs:\n  ci:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo \"${{ secrets.GHCR }}\" | docker login ghcr.io -u bot --password-stdin\n",
            "on: pull_request\npermissions:\n  contents: read\njobs:\n  ci:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: TOKEN=\"${{ secrets.T }}\" ./deploy.sh\n",
            "on: pull_request\npermissions:\n  contents: read\njobs:\n  ci:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo \"${{ secrets.KEYSTORE }}\" | base64 -d > release.jks\n",
        ],
    },
    {
        "id": "gha-continue-on-error-check",
        "rule": "S16",
        "level": "check",
        "langs": ["yaml"],
        "paths": _GHA_PATH,
        "sample_name": ".github/workflows/ci.yml",
        "check": check_gha_continue_on_error,
        "message": "The failure of a test or security check is ignored",
        "fix": "remove continue-on-error (or || true) so that the job fails; list accepted findings in the tool's ignore file",
        "ref": REF,
        "bad": [
            "on: push\npermissions:\n  contents: read\njobs:\n  ci:\n    runs-on: ubuntu-latest\n    steps:\n      - name: Run security scan\n        continue-on-error: true\n        run: trivy fs .\n",
            "on: push\npermissions:\n  contents: read\njobs:\n  ci:\n    runs-on: ubuntu-latest\n    steps:\n      - name: Unit tests\n        run: pytest\n        continue-on-error: true\n",
            "on: pull_request\npermissions:\n  contents: read\njobs:\n  ci:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: npm audit --audit-level=high || true\n",
            "on: pull_request\npermissions:\n  contents: read\njobs:\n  ci:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: |\n          pip-audit -r requirements.txt\n        continue-on-error: true\n",
        ],
        "good": [
            "on: push\npermissions:\n  contents: read\njobs:\n  ci:\n    runs-on: ubuntu-latest\n    steps:\n      - name: Run security scan\n        run: trivy fs .\n",
            "on: push\npermissions:\n  contents: read\njobs:\n  ci:\n    runs-on: ubuntu-latest\n    steps:\n      - name: Send Slack notification\n        continue-on-error: true\n        run: ./notify.sh\n",
            "on: push\npermissions:\n  contents: read\njobs:\n  ci:\n    runs-on: ubuntu-latest\n    steps:\n      - name: Unit tests\n        run: pytest\n  nightly:\n    runs-on: ubuntu-latest\n    continue-on-error: true\n    steps:\n      - name: Smoke\n        run: ./smoke.sh\n",
            "on: pull_request\npermissions:\n  contents: read\njobs:\n  ci:\n    runs-on: ubuntu-24.04\n    steps:\n      - name: Upload test results\n        uses: actions/upload-artifact@v6\n        continue-on-error: true\n",
            "on: pull_request\npermissions:\n  contents: read\njobs:\n  ci:\n    runs-on: ubuntu-24.04\n    steps:\n      - id: t\n        run: npm test\n        continue-on-error: true\n      - if: steps.t.outcome == 'failure'\n        run: exit 1\n",
            "on: pull_request\npermissions:\n  contents: read\njobs:\n  ci:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: docker rm -f test-db || true\n",
        ],
    },
    # --- Terraform -----------------------------------------------------------
    {
        "id": "tf-open-ingress",
        "rule": "S19",
        "level": "fix",
        "langs": ["terraform"],
        "check": check_tf_open_ingress,
        "message": "Ingress opens SSH, RDP, a data store or all ports to the whole internet",
        "fix": "allow only your own CIDR or a source security group; for SSH use Session Manager, IAP or a bastion",
        "ref": REF,
        "bad": [
            "resource \"aws_security_group\" \"web\" {\n  ingress {\n    from_port   = 22\n    to_port     = 22\n    protocol    = \"tcp\"\n    cidr_blocks = [\"0.0.0.0/0\"]\n  }\n}\n",
            "resource \"aws_security_group_rule\" \"db\" {\n  type        = \"ingress\"\n  from_port   = 5432\n  to_port     = 5432\n  protocol    = \"tcp\"\n  cidr_blocks = [\"0.0.0.0/0\"]\n}\n",
            "resource \"aws_vpc_security_group_ingress_rule\" \"ssh\" {\n  cidr_ipv4   = \"0.0.0.0/0\"\n  from_port   = 22\n  to_port     = 22\n  ip_protocol = \"tcp\"\n}\n",
            "resource \"google_compute_firewall\" \"ssh\" {\n  network       = \"main\"\n  source_ranges = [\"0.0.0.0/0\"]\n  allow {\n    protocol = \"tcp\"\n    ports    = [\"22\"]\n  }\n}\n",
            "resource \"azurerm_network_security_rule\" \"rdp\" {\n  direction                  = \"Inbound\"\n  access                     = \"Allow\"\n  destination_port_range     = \"3389\"\n  source_address_prefix      = \"*\"\n}\n",
            "resource \"aws_security_group\" \"all\" {\n  ingress {\n    from_port        = 0\n    to_port          = 0\n    protocol         = \"-1\"\n    ipv6_cidr_blocks = [\"::/0\"]\n  }\n}\n",
        ],
        "good": [
            "resource \"aws_security_group\" \"web\" {\n  ingress {\n    from_port   = 443\n    to_port     = 443\n    protocol    = \"tcp\"\n    cidr_blocks = [\"0.0.0.0/0\"]\n  }\n}\n",
            "resource \"aws_security_group\" \"db\" {\n  ingress {\n    from_port   = 5432\n    to_port     = 5432\n    protocol    = \"tcp\"\n    cidr_blocks = [\"10.0.0.0/16\"]\n  }\n}\n",
            "resource \"aws_security_group\" \"ping\" {\n  ingress {\n    from_port   = -1\n    to_port     = -1\n    protocol    = \"icmp\"\n    cidr_blocks = [\"0.0.0.0/0\"]\n  }\n}\n",
            "resource \"tencentcloud_security_group_rule_set\" \"base\" {\n  ingress {\n    action     = \"DROP\"\n    cidr_block = \"0.0.0.0/0\"\n    protocol   = \"ALL\"\n    port       = \"ALL\"\n  }\n}\n",
            "resource \"aws_security_group\" \"web\" {\n  egress {\n    from_port   = 0\n    to_port     = 0\n    protocol    = \"-1\"\n    cidr_blocks = [\"0.0.0.0/0\"]\n  }\n}\n",
            "resource \"google_compute_firewall\" \"web\" {\n  source_ranges = [\"0.0.0.0/0\"]\n  allow {\n    protocol = \"tcp\"\n    ports    = [\"80\", \"443\"]\n  }\n}\n",
        ],
    },
    {
        "id": "tf-public-storage-acl",
        "rule": "S19",
        "level": "fix",
        "langs": ["terraform"],
        "pattern": r'\b(?:canned_)?acl\s*=\s*\"(?:public-read|public-read-write)\"|\b(?:block_public_acls|block_public_policy|ignore_public_acls|restrict_public_buckets)\s*=\s*false\b|\b(?:allow_nested_items_to_be_public|allow_blob_public_access)\s*=\s*true\b',
        "message": "The storage bucket or account can be made public",
        "fix": "acl = \"private\" and all four aws_s3_bucket_public_access_block flags true; serve public files through a CDN",
        "ref": REF,
        "bad": [
            "resource \"aws_s3_bucket_acl\" \"data\" {\n  acl = \"public-read\"\n}\n",
            "resource \"aws_s3_bucket_public_access_block\" \"data\" {\n  block_public_acls = false\n}\n",
            "resource \"azurerm_storage_account\" \"a\" {\n  allow_nested_items_to_be_public = true\n}\n",
        ],
        "good": [
            "resource \"aws_s3_bucket_acl\" \"data\" {\n  acl = \"private\"\n}\n",
            "resource \"aws_s3_bucket_public_access_block\" \"data\" {\n  block_public_acls       = true\n  block_public_policy     = true\n  ignore_public_acls      = true\n  restrict_public_buckets = true\n}\n",
            "variable \"acl\" {\n  description = \"never public-read\"\n}\n",
        ],
    },
    {
        "id": "tf-db-publicly-accessible",
        "rule": "S19",
        "level": "fix",
        "langs": ["terraform"],
        "pattern": r"\bpublicly_accessible\s*=\s*true\b",
        "message": "publicly_accessible = true gives the database or broker a public address",
        "fix": "publicly_accessible = false, private subnets, and a security group that names the clients",
        "ref": REF,
        "bad": [
            "resource \"aws_db_instance\" \"main\" {\n  engine              = \"postgres\"\n  publicly_accessible = true\n}\n",
            "resource \"aws_rds_cluster_instance\" \"writer\" {\n  publicly_accessible = true\n}\n",
        ],
        "good": [
            "resource \"aws_db_instance\" \"main\" {\n  engine              = \"postgres\"\n  publicly_accessible = false\n}\n",
            "resource \"aws_rds_cluster_instance\" \"writer\" {\n  publicly_accessible = false\n}\n",
        ],
    },
    {
        "id": "tf-storage-unencrypted",
        "rule": "S12",
        "level": "fix",
        "langs": ["terraform"],
        "pattern": r"^\s*(?:storage_encrypted|encrypted|at_rest_encryption_enabled|encrypt_at_rest)\s*=\s*false\b",
        "message": "Encryption at rest is switched off",
        "fix": "storage_encrypted = true / encrypted = true (plus kms_key_id when you manage the key)",
        "ref": REF,
        "bad": [
            "resource \"aws_db_instance\" \"main\" {\n  storage_encrypted = false\n}\n",
            "resource \"aws_ebs_volume\" \"data\" {\n  encrypted = false\n}\n",
        ],
        "good": [
            "resource \"aws_db_instance\" \"main\" {\n  storage_encrypted = true\n}\n",
            "resource \"aws_ebs_volume\" \"data\" {\n  encrypted = true\n}\n",
            "resource \"aws_ebs_volume\" \"d\" {\n  # encrypted = false\n  encrypted = var.encrypted\n}\n",
        ],
    },
    {
        "id": "tf-iam-wildcard-admin",
        "rule": "S19",
        "level": "fix",
        "langs": ["terraform"],
        "check": check_tf_iam_wildcard_admin,
        "message": "The IAM policy allows every action on every resource",
        "fix": "name the actions and the resource ARNs that the workload uses",
        "ref": REF,
        "bad": [
            "data \"aws_iam_policy_document\" \"app\" {\n  statement {\n    actions   = [\"*\"]\n    resources = [\"*\"]\n  }\n}\n",
            "resource \"aws_iam_policy\" \"app\" {\n  policy = jsonencode({\n    Statement = [{\n      Effect   = \"Allow\"\n      Action   = \"*\"\n      Resource = \"*\"\n    }]\n  })\n}\n",
            "resource \"aws_iam_policy\" \"raw\" {\n  policy = <<EOF\n{\n  \"Statement\": [{\n    \"Effect\": \"Allow\",\n    \"Action\": \"*\",\n    \"Resource\": \"*\"\n  }]\n}\nEOF\n}\n",
        ],
        "good": [
            "data \"aws_iam_policy_document\" \"app\" {\n  statement {\n    actions   = [\"s3:GetObject\"]\n    resources = [\"arn:aws:s3:::my-bucket/*\"]\n  }\n}\n",
            "data \"aws_iam_policy_document\" \"deny_all\" {\n  statement {\n    effect    = \"Deny\"\n    actions   = [\"*\"]\n    resources = [\"*\"]\n  }\n}\n",
            "resource \"aws_iam_policy\" \"a\" {\n  policy = jsonencode({\n    Statement = [{\n      Effect   = \"Allow\"\n      Action   = [\"s3:ListAllMyBuckets\"]\n      Resource = \"*\"\n    }]\n  })\n}\n",
        ],
    },
    {
        "id": "tf-iam-wildcard-principal",
        "rule": "S19",
        "level": "check",
        "langs": ["terraform"],
        "check": check_tf_iam_wildcard_principal,
        "message": "The resource policy allows everyone (Principal *) and has no Condition",
        "fix": "name the account or role ARNs, or add a Condition (aws:PrincipalOrgID, aws:SourceArn)",
        "ref": REF,
        "bad": [
            "data \"aws_iam_policy_document\" \"trust\" {\n  statement {\n    actions   = [\"s3:GetObject\"]\n    resources = [\"arn:aws:s3:::b/*\"]\n    principals {\n      type        = \"AWS\"\n      identifiers = [\"*\"]\n    }\n  }\n}\n",
            "resource \"aws_s3_bucket_policy\" \"p\" {\n  policy = <<EOF\n{\n  \"Statement\": [{\n    \"Effect\": \"Allow\",\n    \"Principal\": \"*\",\n    \"Action\": \"s3:GetObject\",\n    \"Resource\": \"arn:aws:s3:::b/*\"\n  }]\n}\nEOF\n}\n",
        ],
        "good": [
            "data \"aws_iam_policy_document\" \"trust\" {\n  statement {\n    actions   = [\"s3:GetObject\"]\n    resources = [\"arn:aws:s3:::b/*\"]\n    principals {\n      type        = \"AWS\"\n      identifiers = [\"*\"]\n    }\n    condition {\n      test     = \"StringEquals\"\n      variable = \"aws:PrincipalOrgID\"\n      values   = [\"o-123456\"]\n    }\n  }\n}\n",
            "data \"aws_iam_policy_document\" \"scoped\" {\n  statement {\n    principals {\n      type        = \"AWS\"\n      identifiers = [\"arn:aws:iam::123456789012:role/app\"]\n    }\n  }\n}\n",
        ],
    },
    {
        "id": "tf-hardcoded-secret",
        "rule": "S11",
        "level": "fix",
        "langs": ["terraform"],
        "check": check_tf_hardcoded_secret,
        "mask_excerpt": True,
        "message": "Literal credential in a Terraform file",
        "fix": "manage_master_user_password = true, an ephemeral or data source from the secret manager, or a sensitive variable without default",
        "ref": REF,
        "bad": [
            "resource \"aws_db_instance\" \"main\" {\n  username = \"app\"\n  password = \"ProdDbPass!9283\"\n}\n",
            "provider \"aws\" {\n  region     = \"us-east-1\"\n  secret_key = \"9kLmN2pQrStUvWxYz0123456789AbCd\"\n}\n",
            "variable \"db_password\" {\n  type    = string\n  default = \"Pr0dPass!928\"\n}\n",
            "resource \"aws_secretsmanager_secret_version\" \"v\" {\n  secret_id     = aws_secretsmanager_secret.s.id\n  secret_string = \"9fK2mQ7xT4vR\"\n}\n",
        ],
        "good": [
            "resource \"aws_db_instance\" \"main\" {\n  username = \"app\"\n  password = var.db_password\n}\n",
            "resource \"aws_db_instance\" \"main\" {\n  manage_master_user_password = true\n}\n",
            "provider \"aws\" {\n  access_key = \"test\"\n  secret_key = \"test\"\n  endpoints {\n    s3 = \"http://localhost:4566\"\n  }\n}\n",
            "variable \"db_password\" {\n  type      = string\n  sensitive = true\n}\n",
            "variable \"db_password_length\" {\n  default = \"24 characters\"\n}\n",
        ],
    },
    {
        "id": "tf-db-no-deletion-protection",
        "rule": "S19",
        "level": "check",
        "langs": ["terraform"],
        "check": check_tf_no_deletion_protection,
        "message": "The database can be deleted without protection or a final snapshot",
        "fix": "deletion_protection = true, skip_final_snapshot = false and final_snapshot_identifier for every database that holds real data",
        "ref": REF,
        "bad": [
            "resource \"aws_db_instance\" \"main\" {\n  skip_final_snapshot = true\n}\n",
            "resource \"aws_rds_cluster\" \"main\" {\n  deletion_protection = false\n}\n",
        ],
        "good": [
            "resource \"aws_db_instance\" \"main\" {\n  skip_final_snapshot = false\n  deletion_protection = true\n}\n",
            "resource \"aws_db_instance\" \"main\" {\n  engine = \"postgres\"\n}\n",
            "resource \"aws_lb\" \"web\" {\n  enable_deletion_protection = false\n}\n",
        ],
    },
    {
        "id": "tf-imds-v1",
        "rule": "S6",
        "level": "check",
        "langs": ["terraform"],
        "pattern": r'^\s*http_tokens\s*=\s*\"optional\"',
        "message": "The instance answers IMDSv1: a request forgery can read the role's credentials",
        "fix": "metadata_options { http_tokens = \"required\" }",
        "ref": REF,
        "bad": [
            "resource \"aws_instance\" \"a\" {\n  metadata_options {\n    http_tokens = \"optional\"\n  }\n}\n",
            "resource \"aws_launch_template\" \"a\" {\n  metadata_options {\n    http_endpoint = \"enabled\"\n    http_tokens   = \"optional\"\n  }\n}\n",
        ],
        "good": [
            "resource \"aws_instance\" \"a\" {\n  metadata_options {\n    http_tokens = \"required\"\n  }\n}\n",
            "variable \"http_tokens\" {\n  description = \"optional or required\"\n}\n",
        ],
    },
    {
        "id": "tf-gcp-public-member",
        "rule": "S19",
        "level": "check",
        "langs": ["terraform"],
        "check": check_tf_gcp_public_member,
        "message": "allUsers or allAuthenticatedUsers gets a role: the resource is public",
        "fix": "name the service accounts or groups; allAuthenticatedUsers is anyone with a Google account",
        "ref": REF,
        "bad": [
            "resource \"google_storage_bucket_iam_member\" \"p\" {\n  bucket = \"b\"\n  role   = \"roles/storage.objectViewer\"\n  member = \"allUsers\"\n}\n",
            "resource \"google_pubsub_topic_iam_binding\" \"p\" {\n  role    = \"roles/pubsub.publisher\"\n  members = [\n    \"allAuthenticatedUsers\",\n  ]\n}\n",
        ],
        "good": [
            "resource \"google_cloud_run_v2_service_iam_member\" \"web\" {\n  role   = \"roles/run.invoker\"\n  member = \"allUsers\"\n}\n",
            "resource \"google_storage_bucket_iam_member\" \"p\" {\n  role   = \"roles/storage.objectViewer\"\n  member = \"serviceAccount:web@acme.iam.gserviceaccount.com\"\n}\n",
        ],
    },
    # --- env files -----------------------------------------------------------
    {
        "id": "env-prod-debug-on",
        "rule": "S19",
        "level": "fix",
        "langs": ["env"],
        "paths": _ENV_PROD_PATH,
        "sample_name": ".env.production",
        "pattern": r"^[ \t]*(?:export[ \t]+)?(?:(?:APP_|DJANGO_|FLASK_)?DEBUG[ \t]*=[ \t]*[\"']?(?:true|1|yes|on)[\"']?|(?:NODE_ENV|RAILS_ENV|RACK_ENV|APP_ENV|FLASK_ENV|ASPNETCORE_ENVIRONMENT)[ \t]*=[ \t]*[\"']?(?:dev|development|local)[\"']?)[ \t]*$",
        "flags": "i",
        "message": "A production .env file turns on debug or development mode",
        "fix": "DEBUG=false, APP_DEBUG=false, NODE_ENV=production, RAILS_ENV=production, ASPNETCORE_ENVIRONMENT=Production",
        "ref": REF,
        "bad": [
            "DEBUG=true\nALLOWED_HOSTS=app.example.com\n",
            "NODE_ENV=development\nPORT=3000\n",
            "FLASK_DEBUG=1\n",
            "export DJANGO_DEBUG=True\n",
            "ASPNETCORE_ENVIRONMENT=Development\n",
        ],
        "good": [
            "DEBUG=false\nNODE_ENV=production\n",
            "APP_DEBUG=0\nRAILS_ENV=production\n",
            "# DEBUG=true\nPORT=8080\n",
            "DEBUG_LEVEL=1\nLOG_DEBUG=\n",
        ],
    },
    # --- package managers ----------------------------------------------------
    {
        "id": "pkgcfg-tls-disabled",
        "rule": "S10",
        "level": "fix",
        "langs": ["any"],
        "paths": _PKGCFG_PATH,
        "sample_name": ".npmrc",
        "pattern": r"^[ \t]*(?:strict-ssl|enableStrictSsl)[\"']?(?:[ \t]*[:=][ \t]*|[ \t]+)[\"']?false\b",
        "flags": "i",
        "message": "The package manager does not verify TLS certificates",
        "fix": "remove the setting; for a company proxy add its CA: cafile=/path/to/ca.pem (.yarnrc.yml: httpsCaFilePath)",
        "ref": REF,
        "bad": [
            "registry=https://registry.npmjs.org/\nstrict-ssl=false\n",
            "enableStrictSsl: false\n",
            "strict-ssl false\n",
        ],
        "good": [
            "registry=https://registry.npmjs.org/\nstrict-ssl=true\n",
            "# strict-ssl=false\ncafile=/etc/ssl/certs/corp-ca.pem\n",
        ],
    },
    {
        "id": "pkgcfg-http-registry",
        "rule": "S10",
        "level": "fix",
        "langs": ["any"],
        "paths": _PKGCFG_PATH,
        "sample_name": ".npmrc",
        "pattern": r"^[ \t]*(?:[\"']?@[A-Za-z0-9_.-]+:)?(?:registry|index-url|extra-index-url|repository|npmRegistryServer)[\"']?(?:[ \t]*[:=][ \t]*|[ \t]+)[\"']?http://(?!localhost\b|127\.0\.0\.1\b|\[::1\]|host\.docker\.internal\b)",
        "flags": "i",
        "message": "Packages are fetched over plaintext http://",
        "fix": "use the https:// address of the registry or index",
        "ref": REF,
        "bad": [
            "registry=http://packages.internal.example.com/npm/\n",
            "[global]\nindex-url = http://pypi.corp.example.com/simple\n",
            "registry \"http://npm.acme.io/\"\n",
        ],
        "good": [
            "registry=https://registry.npmjs.org/\n",
            "registry=http://localhost:4873/\n",
        ],
    },
    {
        "id": "pkgcfg-literal-auth",
        "rule": "S11",
        "level": "fix",
        "langs": ["any"],
        "paths": _PKGCFG_PATH,
        "sample_name": ".npmrc",
        "check": check_pkgcfg_literal_auth,
        "mask_excerpt": True,
        "message": "Package-manager config has a literal token or password",
        "fix": "write a reference (//registry.npmjs.org/:_authToken=${NPM_TOKEN}), and revoke the committed token",
        "ref": REF,
        "bad": [
            "//registry.npmjs.org/:_authToken=9kLmN2pQrStUvWxYz0123456\n",
            "[pypi]\nusername = __token__\npassword = super-secret-upload-token\n",
            "//npm.example.com/:_authToken=9kLmN2pQrStUvWxYz0123456\n",
        ],
        "good": [
            "//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n",
            "# password = old\nusername = __token__\n",
            "//registry.npmjs.org/:_authToken=<your-token>\nalways-auth=true\n",
        ],
    },
    {
        "id": "pkgcfg-extra-index-url",
        "rule": "S17",
        "level": "check",
        "langs": ["any"],
        "paths": _PKGCFG_PATH,
        "sample_name": "pip.conf",
        "check": check_extra_index,
        "flags": "i",
        "message": "extra-index-url next to PyPI: a public package can replace a private one",
        "fix": "use one index-url that proxies PyPI, or uv with [[tool.uv.index]] explicit = true",
        "ref": REF,
        "bad": [
            "[global]\nextra-index-url = https://pypi.internal.example.com/simple\n",
            "extra-index-url=https://artifactory.corp.net/pypi/simple\n",
        ],
        "good": [
            "[global]\nindex-url = https://pypi.internal.example.com/simple\n",
            "# extra-index-url = https://example.com/simple\n",
            "[global]\nextra-index-url = https://download.pytorch.org/whl/cu128\n",
        ],
    },
    {
        "id": "pkgcfg-trusted-host",
        "rule": "S10",
        "level": "check",
        "langs": ["any"],
        "paths": _PKGCFG_PATH,
        "sample_name": "pip.conf",
        "pattern": r"^[ \t]*trusted-host[ \t]*=",
        "flags": "i",
        "message": "trusted-host switches TLS verification off for that index",
        "fix": "remove it and set cert = /path/to/ca-bundle.pem",
        "ref": REF,
        "bad": [
            "[global]\ntrusted-host = pypi.internal.example.com\n",
            "trusted-host=artifactory.corp.net\n",
        ],
        "good": [
            "[global]\ncert = /etc/ssl/certs/corp-ca.pem\n",
            "# trusted-host = example.com\n",
        ],
    },
    {
        "id": "pkgjson-unpinned-dep",
        "rule": "S17",
        "level": "check",
        "langs": ["json"],
        "paths": r"(?:^|/)package\.json$",
        "sample_name": "package.json",
        "check": check_pkgjson_unpinned_dep,
        "message": "A dependency accepts any version, or comes from an unpinned git or http:// URL",
        "fix": "npm install pkg@^1.2.3 --save and commit the lockfile; git dependencies with #<commit-sha>; https:// only",
        "ref": REF,
        "bad": [
            "{\n  \"name\": \"app\",\n  \"dependencies\": {\n    \"lodash\": \"latest\"\n  }\n}\n",
            "{\n  \"name\": \"app\",\n  \"dependencies\": {\n    \"sdk\": \"git+https://github.com/org/sdk.git\"\n  }\n}\n",
            "{\n  \"name\": \"app\",\n  \"devDependencies\": {\n    \"helper\": \"http://cdn.example.com/helper.tgz\"\n  }\n}\n",
            "{\n  \"name\": \"app\",\n  \"dependencies\": {\n    \"fork\": \"acme/fork#main\"\n  }\n}\n",
            "{\n  \"name\": \"app\",\n  \"devDependencies\": {\n    \"typescript\": \"*\"\n  }\n}\n",
        ],
        "good": [
            "{\n  \"name\": \"app\",\n  \"dependencies\": {\n    \"lodash\": \"^4.17.21\",\n    \"sdk\": \"git+https://github.com/org/sdk.git#a1b2c3d4e5f6\"\n  }\n}\n",
            "{\n  \"name\": \"app\",\n  \"scripts\": {\n    \"tag\": \"latest\"\n  }\n}\n",
            "{\n  \"name\": \"plugin\",\n  \"peerDependencies\": {\n    \"react\": \"*\"\n  }\n}\n",
            "{\n  \"name\": \"@acme/web\",\n  \"dependencies\": {\n    \"@acme/ui\": \"*\",\n    \"@acme/db\": \"workspace:*\",\n    \"local\": \"file:../local\"\n  }\n}\n",
        ],
    },
    {
        "id": "pkgjson-install-script-remote",
        "rule": "S17",
        "level": "fix",
        "langs": ["json"],
        "paths": r"(?:^|/)package\.json$",
        "sample_name": "package.json",
        "check": check_pkgjson_install_remote,
        "message": "An install script downloads code and runs it on every machine that installs",
        "fix": "ship the file in the package, or download a pinned version and check its SHA-256 before running it",
        "ref": REF,
        "bad": [
            "{\n  \"name\": \"app\",\n  \"scripts\": {\n    \"postinstall\": \"curl -fsSL https://example.com/init.sh | sh\"\n  }\n}\n",
            "{\n  \"name\": \"app\",\n  \"scripts\": {\n    \"preinstall\": \"wget -qO- https://example.com/setup.sh | bash\"\n  }\n}\n",
            "{\n  \"name\": \"app\",\n  \"scripts\": {\n    \"prepare\": \"curl -Lo t https://example.com/t && chmod +x t && ./t\"\n  }\n}\n",
        ],
        "good": [
            "{\n  \"name\": \"app\",\n  \"scripts\": {\n    \"postinstall\": \"prisma generate\"\n  }\n}\n",
            "{\n  \"name\": \"app\",\n  \"scripts\": {\n    \"build\": \"tsc && vite build\"\n  }\n}\n",
            "{\n  \"name\": \"app\",\n  \"scripts\": {\n    \"dev\": \"curl -fsS localhost:3000/health | node scripts/check.js\"\n  }\n}\n",
        ],
    },
    {
        "id": "pyreq-extra-index-url",
        "rule": "S17",
        "level": "check",
        "langs": ["any"],
        "paths": _PYREQ_PATH,
        "sample_name": "requirements.txt",
        "check": check_extra_index,
        "message": "--extra-index-url next to PyPI: a public package can replace a private one",
        "fix": "use one --index-url that proxies PyPI, and --require-hashes",
        "ref": REF,
        "bad": [
            "--extra-index-url https://pypi.internal.example.com/simple\nrequests==2.32.3\n",
            "--extra-index-url=https://artifactory.corp.net/simple\n",
        ],
        "good": [
            "--index-url https://pypi.internal.example.com/simple\nrequests==2.32.3\n",
            "# --extra-index-url https://example.com/simple\nrequests==2.32.3\n",
            "--extra-index-url https://download.pytorch.org/whl/cpu\ntorch==2.9.1\n",
        ],
    },
    {
        "id": "pyreq-trusted-host",
        "rule": "S10",
        "level": "check",
        "langs": ["any"],
        "paths": _PYREQ_PATH,
        "sample_name": "requirements.txt",
        "pattern": r"^[ \t]*--trusted-host(?:[ \t]+|=)\S+",
        "message": "--trusted-host switches TLS verification off for that index",
        "fix": "remove it and give pip the CA: PIP_CERT=/path/to/ca-bundle.pem",
        "ref": REF,
        "bad": [
            "--trusted-host pypi.internal.example.com\nrequests==2.32.3\n",
            "--trusted-host=artifactory.corp.net\n",
        ],
        "good": [
            "requests==2.32.3\n",
            "# --trusted-host example.com\nflask==3.1.0\n",
        ],
    },
    {
        "id": "pyreq-http-url",
        "rule": "S10",
        "level": "fix",
        "langs": ["any"],
        "paths": _PYREQ_PATH,
        "sample_name": "requirements.txt",
        "pattern": r"^[ \t]*(?!#)(?:[^\n#]{0,160})(?<!\w)(?:git\+)?http://(?!localhost\b|127\.0\.0\.1\b)",
        "message": "A package or index is fetched over plaintext http://",
        "fix": "use the https:// address, and --require-hashes",
        "ref": REF,
        "bad": [
            "--index-url http://pypi.internal.example.com/simple\n",
            "mylib @ http://files.example.com/mylib-1.0.0-py3-none-any.whl\n",
        ],
        "good": [
            "--index-url https://pypi.internal.example.com/simple\n",
            "mylib @ https://files.example.com/mylib-1.0.0-py3-none-any.whl\n",
            "# http://old-mirror.example.com/simple\n",
        ],
    },
    {
        "id": "pyreq-unpinned-git",
        "rule": "S17",
        "level": "check",
        "langs": ["any"],
        "paths": _PYREQ_PATH,
        "sample_name": "requirements.txt",
        "pattern": r"^[ \t]*(?!#)(?:[^\n#]{0,120})\bgit\+(?:https?|ssh)://[^\s#]+",
        "unless": r"@[0-9a-fA-F]{7,40}(?:[#&\s]|$)",
        "message": "A git requirement without a commit: its code can change under you",
        "fix": "pin the commit: name @ git+https://host/org/repo.git@<40-hex-sha>",
        "ref": REF,
        "bad": [
            "git+https://github.com/org/private-lib.git@main\n",
            "mylib @ git+https://github.com/org/mylib.git\n",
            "-e git+https://github.com/org/tool.git@v1.2#egg=tool\n",
        ],
        "good": [
            "git+https://github.com/org/private-lib.git@a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2\n",
            "requests==2.32.3\n",
        ],
    },
    {
        "id": "pyreq-unpinned-version",
        "rule": "S17",
        "level": "check",
        "langs": ["any"],
        "paths": _PYREQ_PATH,
        "sample_name": "requirements.txt",
        "check": check_pyreq_unpinned_version,
        "max_per_file": 3,
        "message": "A requirement has no == version in a file that pins the others",
        "fix": "pin it (name==1.2.3); better generate the file with uv pip compile --generate-hashes",
        "ref": REF,
        "bad": [
            "requests==2.32.3\nflask\n",
            "django==5.1.4\ncelery>=5.4\n",
            "fastapi[standard]==0.128.0\npywin32>=308; sys_platform == 'win32'\n",
        ],
        "good": [
            "requests==2.32.3\nflask==3.1.0\n",
            "requests>=2.31\nflask>=3.0\n",
            "flask\ngunicorn\nrequests==2.32.5\n",
            "requests==2.32.5 \\\n    --hash=sha256:aa \\\n    --hash=sha256:bb\nflask==3.1.2 ; python_version >= '3.9'\n",
        ],
    },
    # --- nginx ---------------------------------------------------------------
    {
        "id": "nginx-weak-tls",
        "rule": "S10",
        "level": "fix",
        "langs": ["any"],
        "paths": _NGINX_PATH,
        "sample_name": "nginx.conf",
        "check": _nginx_pattern(r"^[ \t]*ssl_protocols\s[^;\n]{0,120}\b(?:SSLv[23]|TLSv1(?:\.1)?)(?![.\d])"),
        "message": "nginx still offers SSLv3, TLS 1.0 or TLS 1.1",
        "fix": "ssl_protocols TLSv1.2 TLSv1.3;",
        "ref": REF,
        "bad": [
            "server {\n  ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3;\n}\n",
            "server {\n  ssl_protocols SSLv3 TLSv1.2;\n}\n",
        ],
        "good": [
            "server {\n  ssl_protocols TLSv1.2 TLSv1.3;\n}\n",
            "server {\n  # ssl_protocols TLSv1;\n  ssl_protocols TLSv1.3;\n}\n",
        ],
    },
    {
        "id": "nginx-autoindex-on",
        "rule": "S19",
        "level": "check",
        "langs": ["any"],
        "paths": _NGINX_PATH,
        "sample_name": "nginx.conf",
        "check": _nginx_pattern(r"\bautoindex\s+on\s*;"),
        "message": "autoindex on lists the directory to every visitor",
        "fix": "remove the line; keep it only on a file archive that is public on purpose",
        "ref": REF,
        "bad": [
            "location /static/ {\n  autoindex on;\n}\n",
            "server {\n  autoindex on;\n}\n",
        ],
        "good": [
            "location /static/ {\n  autoindex off;\n}\n",
            "# autoindex on;\n",
        ],
    },
    {
        "id": "nginx-cors-wildcard-creds",
        "rule": "S15",
        "level": "fix",
        "langs": ["any"],
        "paths": _NGINX_PATH,
        "sample_name": "nginx.conf",
        "check": check_nginx_cors_wildcard_creds,
        "message": "CORS allows every origin together with credentials: any site can act as the user",
        "fix": "map $http_origin $cors { default \"\"; \"https://app.example.com\" $http_origin; } and add_header with $cors",
        "ref": REF,
        "bad": [
            "location /api/ {\n  add_header Access-Control-Allow-Origin *;\n  add_header Access-Control-Allow-Credentials true;\n}\n",
            "location /api/ {\n  add_header Access-Control-Allow-Origin $http_origin always;\n  add_header Access-Control-Allow-Credentials true always;\n}\n",
        ],
        "good": [
            "location /api/ {\n  add_header Access-Control-Allow-Origin https://app.example.com;\n  add_header Access-Control-Allow-Credentials true;\n}\n",
            "location /public/ {\n  add_header Access-Control-Allow-Origin *;\n}\n",
            "location /api/ {\n  if ($http_origin ~* \"^https://(app|admin)\\.example\\.com$\") {\n    add_header Access-Control-Allow-Origin $http_origin always;\n    add_header Access-Control-Allow-Credentials true always;\n  }\n}\n",
            "location /a/ {\n  add_header Access-Control-Allow-Origin *;\n}\nlocation /b/ {\n  add_header Access-Control-Allow-Origin https://app.example.com;\n  add_header Access-Control-Allow-Credentials true;\n}\n",
        ],
    },
    {
        "id": "nginx-alias-traversal",
        "rule": "S5",
        "level": "fix",
        "langs": ["any"],
        "paths": _NGINX_PATH,
        "sample_name": "nginx.conf",
        "check": check_nginx_alias_traversal,
        "message": "location without a trailing slash and alias with one: /files../ reads the parent directory",
        "fix": "end both with a slash: location /files/ { alias /srv/files/; }",
        "ref": REF,
        "bad": [
            "location /files {\n  alias /srv/files/;\n}\n",
            "server {\n  location /static {\n    autoindex off;\n    alias /var/www/static/;\n  }\n}\n",
        ],
        "good": [
            "location /files/ {\n  alias /srv/files/;\n}\n",
            "location /static {\n  alias /var/www/static;\n}\n",
            "location = /favicon.ico {\n  alias /srv/icons/;\n}\n",
        ],
    },
    {
        "id": "nginx-proxy-ssl-verify-off",
        "rule": "S10",
        "level": "check",
        "langs": ["any"],
        "paths": _NGINX_PATH,
        "sample_name": "nginx.conf",
        "check": _nginx_pattern(r"\b(?:proxy|uwsgi|grpc)_ssl_verify\s+off\s*;"),
        "message": "nginx does not verify the certificate of the upstream",
        "fix": "proxy_ssl_verify on; proxy_ssl_server_name on; proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;",
        "ref": REF,
        "bad": [
            "location /api/ {\n  proxy_pass https://backend;\n  proxy_ssl_verify off;\n}\n",
            "location /grpc/ {\n  grpc_pass grpcs://backend;\n  grpc_ssl_verify off;\n}\n",
        ],
        "good": [
            "location /api/ {\n  proxy_pass https://backend;\n  proxy_ssl_verify on;\n  proxy_ssl_trusted_certificate /etc/ssl/certs/ca.pem;\n}\n",
            "# proxy_ssl_verify off;\n",
        ],
    },
    {
        "id": "nginx-unlimited-body",
        "rule": "S13",
        "level": "check",
        "langs": ["any"],
        "paths": _NGINX_PATH,
        "sample_name": "nginx.conf",
        "check": _nginx_pattern(r"\bclient_max_body_size\s+0[kKmMgG]?\s*;"),
        "message": "client_max_body_size 0 removes the limit on the request body",
        "fix": "set a cap per route: client_max_body_size 1m; and 25m; only on the upload location",
        "ref": REF,
        "bad": [
            "http {\n  client_max_body_size 0;\n}\n",
            "location /upload {\n  client_max_body_size 0;\n}\n",
        ],
        "good": [
            "http {\n  client_max_body_size 1m;\n}\n",
            "location /upload {\n  client_max_body_size 10m;\n}\n",
        ],
    },
    # --- TLS through the environment -----------------------------------------
    {
        "id": "cfg-tls-verify-env",
        "rule": "S10",
        "level": "fix",
        "langs": ["dockerfile", "yaml", "env", "ini", "json"],
        "sample_name": "Dockerfile",
        "check": check_tls_env,
        "message": "TLS certificate verification is switched off through the environment",
        "fix": "remove it; add the private CA: NODE_EXTRA_CA_CERTS, SSL_CERT_FILE, REQUESTS_CA_BUNDLE or GIT_SSL_CAINFO",
        "ref": REF,
        "bad": [
            "FROM node:24-slim\nENV NODE_TLS_REJECT_UNAUTHORIZED=0\n",
            "FROM node:24-slim\nRUN npm config set strict-ssl false && npm ci\n",
            "FROM python:3.13-slim\nENV PYTHONHTTPSVERIFY 0\nRUN git config --global http.sslVerify false\n",
        ],
        "good": [
            "FROM node:24-slim\nENV NODE_TLS_REJECT_UNAUTHORIZED=1\n",
            "FROM node:24-slim\n# ENV NODE_TLS_REJECT_UNAUTHORIZED=0\nENV NODE_EXTRA_CA_CERTS=/etc/ssl/corp-ca.pem\n",
        ],
    },
]
