# Sources, sinks and sanitizers by language

Use this while tracing. "Source" = where attacker data enters. "Not a sanitizer" lists the
things developers believe protect them and do not — the most valuable column, because a guard
that looks right is what makes reviewers stop reading too early.

Read only the sections for the languages `recon.json` reports.

## Contents
Python · JavaScript / TypeScript · Java / Kotlin · Go · PHP · Ruby · C# / .NET · Rust ·
C / C++ · Shell · SQL / stored procedures · Odoo

---

## Python (Django, Flask, FastAPI)

**Sources**: `request.args / form / json / data / files / headers / cookies` (Flask);
`request.GET / POST / body / FILES / META` (Django); path / query / body parameters and
`Request` (FastAPI); `sys.argv`, `os.environ` when attacker-influenced, message payloads.

**Sinks**
- SQL: `cursor.execute(f"...")` / `%` / `.format` / `+`; Django `.raw()`, `.extra()`,
  `RawSQL`; SQLAlchemy `text()` built from strings.
- Command: `os.system`, `os.popen`, `subprocess.*(shell=True)`; argument injection even with
  list form if a user value can start with `-`.
- Code: `eval`, `exec`, `__import__`, `importlib.import_module(user)`, `getattr(obj, user)()`.
- Deserialization: `pickle`, `dill`, `marshal`, `shelve`, `yaml.load` without `SafeLoader`,
  `jsonpickle`, `torch.load`, `numpy.load(allow_pickle=True)`, `joblib.load`.
- Template: `render_template_string(user)`, `jinja2.Template(user)`, `|safe`, `Markup(user)`,
  `mark_safe`, `autoescape=False`.
- Files: `open`, `send_file`, `send_from_directory` (safe only for its `path` arg), 
  `FileResponse`, `tarfile.extractall`, `zipfile.extractall`, `shutil.unpack_archive`.
- SSRF: `requests`, `httpx`, `urllib`, `aiohttp` with a user-influenced URL.
- XML: `lxml` with `resolve_entities=True` / default parser on old versions; use `defusedxml`.

**Not a sanitizer**
- `os.path.join(base, user)` — an absolute `user` discards `base`; `..` is kept.
- `secure_filename` protects the name only, not a directory component you add yourself.
- `shlex.quote` protects shell words but not argument injection, and not on Windows.
- `re.match` without `$` / `fullmatch` checks only a prefix.
- Django ORM is safe until `.raw / .extra / RawSQL`; `**request.GET.dict()` into `.filter()`
  lets the client choose lookups (`password__startswith`).
- Pydantic validates shape, not authorization; `int` path params do stop injection.
- `DEBUG=True`, `ALLOWED_HOSTS=["*"]`, `SECRET_KEY` in the repo are findings on their own.

## JavaScript / TypeScript (Node, Express, Nest, Next, React, Vue)

**Sources**: `req.params / query / body / headers / cookies / files`, `ctx.request.*`, Next
`searchParams`, route handlers and server actions (every server action is a public endpoint),
`location.*`, `document.referrer`, `postMessage` data, `localStorage`, WebSocket messages.

**Sinks**
- Command: `child_process.exec / execSync` (shell), `spawn(..., {shell: true})`.
- Code: `eval`, `new Function`, `vm.*`, `setTimeout(string)`, dynamic `require(user)`.
- SQL: template-literal or concatenated queries to `query / execute / raw`; Prisma
  `$queryRawUnsafe / $executeRawUnsafe`; Sequelize `query` with replacements omitted;
  Knex `raw`, `whereRaw`, `orderByRaw`.
- NoSQL: `Model.find(req.body)`, `{ user: req.body.user }` where the value may be an object,
  `$where`.
- XSS: `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`,
  `dangerouslySetInnerHTML`, `v-html`, `[innerHTML]`, `bypassSecurityTrust*`, jQuery
  `.html() / .append()` with strings, `href={userUrl}` (`javascript:`).
- Files: `fs.*` with user paths, `res.sendFile / download`, `express.static` on an upload dir.
- SSRF: `fetch`, `axios`, `got`, `http.request` with user URL; image optimizers / proxies.
- Prototype pollution: recursive merge / `lodash.merge / set / defaultsDeep` with user JSON.
- Redirect: `res.redirect(user)`, `location = user`.

**Not a sanitizer**
- `path.join / resolve / normalize` — they resolve `..`, they do not confine. Confinement is
  `resolved.startsWith(base + path.sep)`.
- TypeScript types vanish at runtime: `req.body as Foo` validates nothing.
- `express.json()` happily produces objects where a string was expected (`?id[$ne]=1` with
  `extended` query parsing).
- `JSON.stringify` into a `<script>` block does not escape `</script>`.
- React escapes text, not `href`, `src`, `dangerouslySetInnerHTML`, or props spread from user JSON.
- `helmet` sets headers; it does not fix XSS. `cors()` with no options allows every origin.
- `jwt.decode` does not verify. `jwt.verify` without `algorithms` may accept unexpected ones.
- Client-side checks, hidden fields, disabled buttons, Next middleware matchers that miss a
  path (`/api/admin` vs `/api/admin/`), server actions assumed "internal".

## Java / Kotlin (Spring, Jakarta, Android)

**Sources**: `@RequestParam / @PathVariable / @RequestBody / @RequestHeader / @CookieValue`,
`HttpServletRequest.*`, `@ModelAttribute`, message listeners, `Intent` extras.

**Sinks**
- SQL: `Statement.execute*`, concatenation into `createQuery / createNativeQuery`,
  `JdbcTemplate` with built strings, MyBatis `${}` (unsafe) vs `#{}` (safe), `@Query` with
  SpEL and concatenation.
- Command: `Runtime.exec`, `ProcessBuilder`.
- Deserialization: `ObjectInputStream.readObject`, `XMLDecoder`, XStream, SnakeYAML
  `new Yaml()` (< 2.0), Jackson default typing / `@JsonTypeInfo(use=CLASS)`, Kryo, Hessian.
- XXE: `DocumentBuilderFactory`, `SAXParserFactory`, `XMLInputFactory`, `TransformerFactory`,
  `SAXReader`, `SAXBuilder` without features disabled.
- Expression: SpEL `parseExpression(user)`, OGNL, MVEL, EL, `ScriptEngine`.
- Files: `new File(base, user)`, `Paths.get(user)`, `MultipartFile.getOriginalFilename()`.
- SSRF: `RestTemplate`, `WebClient`, `URL.openConnection`, `HttpClient`.
- Redirect / view name: `"redirect:" + user`, returning a user string as a view name.

**Not a sanitizer**
- `PreparedStatement` built from a concatenated string is still injectable.
- `@PreAuthorize` on the controller does not protect a second route into the same service;
  `permitAll()` ordering — the first matching rule wins.
- `antMatchers("/admin")` does not cover `/admin/` or `/admin.json` on older Spring.
- `@Valid` validates format, not ownership.
- `File.getCanonicalPath` only helps if the result is then compared to the base.
- Actuator endpoints exposed (`management.endpoints.web.exposure.include=*`) — `env`,
  `heapdump`, `jolokia`, `gateway`.

## Go

**Sources**: `r.URL.Query()`, `r.FormValue`, `r.Body`, `r.Header`, `mux.Vars`, `c.Param /
Query / Bind*` (gin, echo, fiber), gRPC request messages.

**Sinks**
- SQL: `db.Query / Exec` with `fmt.Sprintf` or `+`; GORM `Raw`, `Where(fmt.Sprintf(...))`,
  `Order(user)`.
- Command: `exec.Command("sh", "-c", ...)`; argument injection with fixed binary.
- Files: `os.Open`, `os.ReadFile`, `http.ServeFile`, `filepath.Join(base, user)`.
- Template: `text/template` used for HTML; `template.HTML(user)`, `template.JS`, `template.URL`.
- SSRF: `http.Get(user)`, default client follows redirects.
- TLS: `InsecureSkipVerify: true`.
- Memory / concurrency: `unsafe`, cgo, data races on maps and shared structs across goroutines.

**Not a sanitizer**
- `filepath.Join` and `filepath.Clean` remove `..` only relative to the joined string; a user
  value of `../../etc/passwd` still escapes. Check with `filepath.Rel` or `strings.HasPrefix`
  on the cleaned absolute path (Go 1.20+: `filepath.IsLocal`).
- Ignored errors (`_ =`) on auth, parsing or crypto calls — the zero value often means "allow".
- `math/rand` for tokens. Middleware registered after the route group it should protect.
- `Bind` into a struct that includes fields the user should not set.

## PHP (Laravel, Symfony, WordPress, plain)

**Sources**: `$_GET / $_POST / $_REQUEST / $_COOKIE / $_FILES / $_SERVER` (including
`HTTP_*`, `PHP_SELF`, `REQUEST_URI`), `php://input`, `$request->input / all / get`.

**Sinks**
- SQL: interpolated `query / exec`, `DB::raw`, `whereRaw / orderByRaw / selectRaw`, `$wpdb`
  without `prepare`.
- Command: `system`, `exec`, `shell_exec`, `passthru`, `popen`, `proc_open`, backticks.
- Code / include: `eval`, `assert(string)`, `include / require $var`, `preg_replace` `/e`,
  `call_user_func($user)`, `$$var`, `extract($_REQUEST)`.
- Deserialization: `unserialize`, `phar://` in any file function.
- XSS: `echo` of input, Blade `{!! !!}`, Twig `|raw`.
- Files: `file_get_contents` (also SSRF), `fopen`, `readfile`, `move_uploaded_file`, `unlink`.

**Not a sanitizer**
- `addslashes`, `mysql_real_escape_string` without quotes around the value, `strip_tags`,
  `htmlspecialchars` without `ENT_QUOTES` in an attribute, `basename` when the directory is
  also user-chosen.
- `==` on hashes and tokens (type juggling, `0e...`); `in_array` without strict; `strcmp` on arrays.
- `$fillable` missing / `$guarded = []` (mass assignment); `Route::any`; middleware not on the
  API route file.
- File extension checks that allow `.phtml`, `.phar`, double extensions, or check MIME from
  the client.

## Ruby (Rails, Sinatra)

**Sources**: `params`, `request.*`, `cookies`, `session` if the store is client-side and the
secret is leaked.

**Sinks**: `where("... #{x}")`, `order(params[:sort])`, `find_by_sql`, `pluck(user)`;
`system / exec / spawn / %x / backticks / Open3`; `eval`, `send / public_send(user)`,
`constantize`; `Marshal.load`, `YAML.load` (unsafe on old Psych), `Oj.load` default mode;
`html_safe`, `raw`, `<%==`; `send_file`, `File.read`, `render file: / inline:`;
`redirect_to params[:url]`; `open(user)` (Kernel#open pipes commands).

**Not a sanitizer**: `permit!`; strong params that permit `role` / `admin`; `sanitize` with a
permissive allowlist; `before_action` with `only:` / `except:` that misses an action;
`skip_before_action :verify_authenticity_token`; regex with `^ $` instead of `\A \z`
(multiline bypass).

## C# / .NET

**Sources**: `[FromQuery] / [FromBody] / [FromRoute] / [FromHeader]`, `Request.*`,
model-bound parameters, `IFormFile`.

**Sinks**: `SqlCommand` with concatenation / interpolation, `FromSqlRaw`, `ExecuteSqlRaw`
(`FromSqlInterpolated` is safe); `Process.Start`; `BinaryFormatter`, `LosFormatter`,
`NetDataContractSerializer`, `ObjectStateFormatter`, Json.NET `TypeNameHandling` ≠ `None`;
`XmlDocument / XmlTextReader` with DTD processing; `Html.Raw`; `Path.Combine(base, user)`;
`HttpClient` with user URL; `Redirect(user)` (use `LocalRedirect`).

**Not a sanitizer**: `Path.Combine` (absolute second argument wins); `[Authorize]` on the
controller with `[AllowAnonymous]` on the action; over-posting into EF entities; 
`ValidateAntiForgeryToken` missing on POST; `ServerCertificateValidationCallback => true`;
`[ApiController]` validation is shape only.

## Rust

Mostly safe by construction, so look where the guarantees stop.

**Sources**: axum / actix extractors (`Path`, `Query`, `Json`, `Form`, headers),
`#[tauri::command]` arguments (the webview is the attacker if any remote or user-supplied
content can render there), CLI args, file contents, network frames.

**Sinks**
- `unsafe` blocks, `transmute`, `from_raw_parts`, `set_len`, `get_unchecked`, FFI.
- SQL via `format!` into `sqlx::query(&s)` / `diesel::sql_query` (the `query!` macros and
  bind parameters are safe).
- `std::process::Command` with user args; `sh -c`.
- Files: `std::fs::*` / `tokio::fs::*` with `PathBuf::from(user)` or `base.join(user)`
  (`join` with an absolute path replaces the base; `..` is kept).
- SSRF: `reqwest` with user URL; `danger_accept_invalid_certs(true)`.
- Panics reachable from input (`unwrap`, `expect`, indexing, integer overflow in debug,
  slicing on a non-char boundary) in a server or a long-lived process = DoS.
- Integer casts with `as` that truncate sizes.
- Deserialization: `serde` is data-only, but `bincode` / length-prefixed formats can allocate
  attacker-chosen sizes.

**Not a sanitizer**: `Path::join`, `canonicalize` without a prefix check afterwards (and it
fails on non-existent paths, so the error path matters); a safety comment that describes the
intended caller rather than all callers; Tauri scope configured but the command taking a raw
path and using `std::fs` directly (scopes only apply to the plugin APIs).

## C / C++

**Sources**: `argv`, `getenv`, `read / recv / fread / fgets`, file and network parsers, IPC.

**Sinks**: `strcpy`, `strcat`, `sprintf`, `vsprintf`, `gets`, `scanf("%s")`, `memcpy /
memmove` with computed length, array index from input, `alloca`, `malloc(n * size)`,
`printf(user)`, `system / popen / exec*`, `free` paths, `strncpy` (no terminator),
`snprintf` return value used as length.

**Not a sanitizer**: a length check on a signed value (negative passes `< max`); a check
before an integer promotion or multiplication that overflows; `strncpy / strncat` used with
the wrong size; `sizeof(ptr)`; checks compiled out (`assert`); bounds checked on one path
but not after `realloc` or in the error path.

For each buffer: who decides the length, who decides the capacity, and is there any input
where length > capacity? For each pointer: who frees it, and can anything use it afterwards?

## Shell

Unquoted `$var` (word splitting, globbing, option injection); `eval`; `curl ... | sh`;
variables in `rm -rf "$DIR/"*` that can be empty; `chmod 777`; secrets in command lines (visible
in `ps`); `set -e` missing so failures of security steps are ignored; temp files in `/tmp`
with fixed names.

## SQL / stored procedures

Dynamic SQL inside procedures (`EXEC(@sql)`, `EXECUTE IMMEDIATE`, `format()` without `%I / %L`);
`SECURITY DEFINER` functions with a mutable `search_path`; over-broad `GRANT`s; row-level
security declared but bypassed by the application's role.

## Odoo

- **Controllers**: `@http.route(auth="public" | "none")` — everything inside runs for
  anonymous users; check each use of `.sudo()` there. `csrf=False` on `type="http"` routes.
  `type="json"` routes are not CSRF-protected by token; they rely on content type.
- **`sudo()`**: bypasses record rules and ACLs. A `sudo().browse(int(id))` with an ID from
  the request is an IDOR. `sudo().search(domain)` where the domain comes from the client lets
  the client read anything.
- **SQL**: `self.env.cr.execute("... %s" % x)` or f-strings; safe form is
  `cr.execute(query, (params,))`; identifiers need `psycopg2.sql.Identifier`.
- **Access**: models without `ir.model.access.csv` rows; missing `ir.rule` for multi-company;
  fields without `groups=` that expose sensitive data; `check_access_rights` skipped in
  custom methods; public methods (no leading `_`) callable over RPC by any logged-in user —
  every such method is an entry point.
- **Eval**: `safe_eval` on user-editable strings; `domain` / `context` strings from the client.
- **QWeb**: `t-raw`, `t-out` with `Markup`, `|safe`; `t-att-href` with user URLs.
- **Attachments / binary**: `/web/content` access via `access_token`; public attachments.
- **Portal**: `_document_check_access` used consistently? `access_token` compared properly?
