# Vulnerability classes — hunting checklist

For each class: what it is in one line, the questions that find it, and what a real fix looks
like. Classes 1–4 are found by reasoning about the design; no pattern search finds them, and
they are usually the most severe. Spend the most time there.

## Contents
1. Broken access control (IDOR, missing authz, privilege escalation, multi-tenant)
2. Authentication and session
3. Business logic
4. Race conditions and state
5. Injection (SQL, NoSQL, OS command, LDAP, template, expression, header, log)
6. Cross-site scripting and client-side
7. CSRF, CORS, clickjacking, cross-origin
8. SSRF and outbound requests
9. Path traversal, file upload, archive extraction
10. Deserialization, XXE, parser abuse
11. Cryptography and randomness
12. Secrets and sensitive data exposure
13. Memory safety (C, C++, unsafe Rust, Go unsafe/cgo)
14. Denial of service and resource limits
15. Supply chain and build
16. API-specific (REST, GraphQL, gRPC, WebSocket)
17. Desktop, mobile, IPC (Electron, Tauri, Android, iOS)
18. LLM / AI features

---

## 1. Broken access control

The single most productive place to look. Build a matrix: rows = entry points, columns =
actors (anonymous, user, other user / other tenant, admin). For each cell decide "should be
allowed?" and then find the line of code that enforces it. An empty cell where the answer is
"no" is a finding.

- **Missing authentication**: routes registered outside the authenticated group; middleware
  applied by path prefix that a sibling path escapes; `auth="public"`, `permitAll`,
  `[AllowAnonymous]`, `skip_before_action`; health/debug/metrics/admin endpoints; a new API
  version that did not inherit the old guards.
- **IDOR / BOLA**: any handler that loads by ID from the request. Does the query include the
  owner / tenant (`WHERE id = ? AND user_id = ?`), or does it load first and never compare?
  Check *every* verb — reads are often guarded while update / delete / export are not.
- **Function-level**: admin actions guarded only in the UI; role taken from the request body,
  a JWT claim the client can set, or a header.
- **Mass assignment**: the body is bound straight into a model (`User(**body)`,
  `Object.assign(user, req.body)`, `params.permit!`, `@ModelAttribute`). Can the client set
  `role`, `is_admin`, `owner_id`, `price`, `verified`?
- **Multi-tenant**: tenant ID from a header / subdomain / body rather than the session;
  caches, search indexes, file stores and background jobs keyed without tenant.
- **Indirect references**: signed URLs that never expire, predictable filenames, export/report
  endpoints, GraphQL nodes reachable through another type's relation.
- **ORM bypass**: `.sudo()`, `unscoped`, raw queries, admin clients used in user-facing code.

Fix shape: enforce on the server, on the data access itself, with a default of deny. One
central policy function beats a check per handler.

## 2. Authentication and session

- Password storage: bcrypt / scrypt / argon2 with per-user salt. Anything else (MD5, SHA-x,
  unsalted, reversible) is a finding.
- Login: rate limiting / lockout, user enumeration by message or timing, default or hard-coded
  accounts, "remember me" tokens.
- Password reset: token randomness and length, expiry, single use, bound to the user, host
  header used to build the link (poisoning), token leaked in a response or log.
- JWT: `alg` accepted from the token (`none`, HS/RS confusion), signature not verified
  (`decode` instead of `verify`), weak or hard-coded secret, no `exp`, no audience / issuer
  check, sensitive data in the payload, `kid` used in a file path or query.
- Sessions: ID regenerated on login, invalidated on logout / password change, cookie flags
  (`HttpOnly`, `Secure`, `SameSite`), session fixation, tokens in URLs or localStorage.
- OAuth / SSO: `state` checked, `redirect_uri` exact-matched, PKCE for public clients, ID token
  validated, account linking by unverified email.
- MFA: can the second step be skipped by calling the post-login endpoint directly? Is the code
  rate-limited?
- API keys: compared in constant time, scoped, revocable, never logged.

## 3. Business logic

Write down the invariants the system should keep ("a coupon is used once", "balance never goes
negative", "only paid orders ship", "step 3 needs step 2") and then try to break each one from
the API.

- Numeric abuse: negative quantity, zero, huge values, float rounding, currency mismatch,
  integer overflow in price × quantity.
- Workflow: call steps out of order, repeat a step, skip payment confirmation, reuse a one-time
  token, change the object between check and use.
- Trusting the client: price, discount, role, user ID or "verified" flags sent by the client.
- Limits: per-user quotas enforced client-side or per-request rather than cumulative.
- Webhooks: signature verified? Replay protected? Can a user point a webhook at themselves to
  forge a payment event?
- Feature flags and debug switches reachable by request parameter.

## 4. Race conditions and state

- Check-then-act without a lock or transaction: balance check then debit, "coupon unused" then
  mark used, uniqueness checked in code rather than by a constraint.
- TOCTOU on files: check path / permissions, then open.
- Non-atomic counters and limits (rate limit, inventory, vote).
- Shared mutable state across requests: module-level variables, singletons holding per-user
  data, reused buffers, async code that awaits between check and write.
- Fix shape: a database constraint or `SELECT ... FOR UPDATE` / atomic update, idempotency keys.

## 5. Injection

The question is always the same: does attacker-controlled text reach an interpreter as *code*
rather than *data*?

- **SQL**: string concatenation / interpolation / `format` into a query, including `ORDER BY`,
  `LIMIT`, table and column names (which cannot be parameterized — need an allowlist). ORM
  escape hatches: `raw`, `extra`, `whereRaw`, `FromSqlRaw`, `$queryRawUnsafe`, `text(f"...")`.
  Second-order: a value stored safely, later concatenated.
- **NoSQL**: a request object used directly as a Mongo filter (`{"$ne": null}`), `$where`,
  string-built queries for Elasticsearch / Redis / Cypher.
- **OS command**: shell invoked with interpolated input; also argument injection when no shell
  is involved (a value starting with `-` passed to `git`, `tar`, `curl`, `ssh`, `ffmpeg`).
- **Template (SSTI)**: user input used as the template itself, not as a variable in it.
- **Expression / code**: `eval`, `exec`, `Function`, SpEL, OGNL, EL, `safe_eval`, dynamic
  `import` / `require` / reflection with a user-chosen name.
- **LDAP, XPath, header (CRLF), SMTP, CSV formula, log injection**.
- Fix shape: parameterize / use the structured API; allowlist identifiers; pass argument
  arrays and `--` before user values; never build templates from input.

## 6. XSS and client-side

- Reflected / stored: output into HTML without the framework's escaping (`|safe`, `raw`,
  `html_safe`, `{!! !!}`, `Html.Raw`, `t-raw`, `Markup`, `dangerouslySetInnerHTML`, `v-html`,
  `innerHTML`, `bypassSecurityTrust*`).
- Context matters: escaped for HTML body but placed in an attribute, a `<script>` block, a URL
  (`javascript:`), or CSS.
- DOM: `location`, `document.referrer`, `postMessage` data, storage → `innerHTML`, `eval`,
  `document.write`, `location =`.
- Markdown / rich text / SVG / uploaded HTML rendered on the app's origin.
- `postMessage` listeners that do not check `event.origin`; sends with target `*`.
- Prototype pollution via deep merge of user JSON; client-side open redirect.
- Fix shape: rely on auto-escaping, sanitize rich HTML with a maintained library, CSP as
  defense in depth only.

## 7. CSRF, CORS, clickjacking

- State-changing endpoints authenticated by cookie with no CSRF token and no `SameSite`;
  CSRF disabled globally or per route; GET requests that change state.
- CORS: `Access-Control-Allow-Origin` reflecting the request origin together with
  `Allow-Credentials: true`; `null` origin allowed; suffix / prefix regex mistakes
  (`evil-example.com`, `example.com.evil.net`).
- No `X-Frame-Options` / `frame-ancestors` on pages with sensitive actions.
- WebSocket handshake without an origin check (cross-site WebSocket hijacking).

## 8. SSRF

Any server-side fetch where the user influences URL, host, port or path: webhooks, URL
previews, importers, PDF / image renderers, avatar-from-URL, XML / SVG processors, OAuth
discovery, proxy endpoints.

- Can it reach loopback, link-local metadata (`169.254.169.254`, `metadata.google.internal`),
  private ranges, internal service names, or other schemes (`file://`, `gopher://`)?
- Is validation done on the string while the request follows redirects or re-resolves DNS
  (rebinding)? Alternate encodings: decimal / octal IPs, IPv6-mapped, `@` in authority.
- Is the response returned to the user (full-read) or only timing / status (blind)?
- Fix shape: allowlist of destinations where possible; otherwise resolve, check the resolved
  IP against a deny list, pin that IP for the connection, disable redirects, restrict scheme.

## 9. Files

- Path traversal: user input in a path passed to open / read / write / delete / include /
  sendFile. Is it normalized and then checked to stay inside the base directory? (`join` does
  not do this; an absolute path often replaces the base entirely.)
- Upload: type decided by client-supplied name or `Content-Type`; stored under the web root or
  on the app's origin; executable extensions; no size limit; filename used unsanitized;
  image / document processors (ImageMagick, ffmpeg, LibreOffice) fed untrusted files.
- Archive extraction (zip slip / tar slip): entries with `../` or absolute paths, symlinks,
  decompression bombs.
- Temp files with predictable names; world-readable permissions.

## 10. Deserialization, XXE, parsers

- Native deserialization of untrusted bytes: Java `ObjectInputStream`, Python `pickle` /
  `yaml.load`, PHP `unserialize`, Ruby `Marshal` / `YAML.load`, .NET `BinaryFormatter` /
  `TypeNameHandling`, Node `node-serialize`. Look in cookies, caches, queues, "import" features.
- Polymorphic JSON (`enableDefaultTyping`, `@JsonTypeInfo(use = CLASS)`).
- XML parsers with DTD / external entities enabled (the default in many Java and older
  libraries); XSLT; XInclude.
- Fix shape: data-only formats (JSON) with schema validation; disable DTDs.

## 11. Cryptography

- Hand-rolled crypto; ECB mode; static or reused IV / nonce; encryption without
  authentication (CBC with no MAC); MD5 / SHA-1 for signatures or passwords; RSA without
  proper padding; short keys.
- Hard-coded keys, keys in the repo, keys derived from guessable values.
- Non-cryptographic RNG (`Math.random`, `rand`, `random`, `math/rand`, `new Random()`) for
  tokens, reset codes, session IDs, filenames meant to be unguessable.
- TLS verification disabled (`verify=False`, `InsecureSkipVerify`, `rejectUnauthorized: false`,
  trust-all managers); hostname check disabled.
- Secret comparison with `==` instead of constant-time.

## 12. Secrets and data exposure

- Credentials in code, config, examples, tests, Docker layers, CI files, client bundles,
  mobile apps, git history.
- Verbose errors / stack traces to clients; debug mode in production; framework default pages.
- Sensitive data in logs, analytics, URLs, caches, backups.
- Responses returning whole objects (password hash, tokens, internal fields) — check
  serializers, not just handlers.
- Exposed `.git`, `.env`, backups, source maps, admin and actuator endpoints.

## 13. Memory safety

For C / C++ and for `unsafe` blocks, FFI and cgo in otherwise safe languages.

- Unbounded copies (`strcpy`, `sprintf`, `gets`, `memcpy` with attacker-influenced length).
- Integer overflow / truncation / signedness in a size calculation feeding an allocation or
  an index; off-by-one; missing NUL terminator.
- Use-after-free, double free, returning pointers to stack data, iterator invalidation.
- Format string with non-constant format.
- Unchecked return values (allocation, read length); uninitialized memory disclosed.
- Rust: `unsafe` blocks whose safety comment does not hold for all callers; `transmute`,
  `from_raw_parts`, `set_len`, `get_unchecked`; FFI boundaries; panics reachable from input
  in a process that must not crash.
- For each: find the length / lifetime invariant, then find an input that breaks it.

## 14. Denial of service

Report when cheap for the attacker and meaningful for the service:

- No size / count / depth limits: body size, upload size, pagination (`limit=1000000`),
  GraphQL depth and aliases, JSON / XML nesting, zip bombs.
- Regex with nested quantifiers on user input (ReDoS); user-supplied regex.
- Expensive operations without auth or rate limit (password hashing, report generation,
  outbound email / SMS — which also costs money).
- Unbounded memory growth keyed by user input; missing timeouts on outbound calls.

## 15. Supply chain and build

- Known-vulnerable dependencies (see Phase 3 guidance on reachability).
- Unpinned versions, missing lockfile, install scripts, `curl | sh` in build steps.
- Dependency confusion: internal package names resolvable from a public registry.
- CI: untrusted PR code running with secrets (`pull_request_target`, self-hosted runners),
  expression injection into `run:` steps, third-party actions pinned by tag rather than SHA,
  over-broad token permissions.
- Typosquats; abandoned packages; vendored copies that never get patched.

## 16. API-specific

- REST: verbs not listed in docs but routed; old versions (`/v1`) left unguarded; excessive
  data in responses; filter / sort parameters that reach the ORM as field names.
- GraphQL: introspection in production, no depth / complexity limit, authorization done per
  query rather than per field / resolver, batching to bypass rate limits, mutations reachable
  by GET.
- gRPC: reflection enabled; interceptors not applied to all services; no TLS between services
  assumed "internal".
- WebSocket: auth only at handshake then never re-checked; messages trusted as coming from
  the handshake's user; no origin check.

## 17. Desktop, mobile, IPC

- Electron: `nodeIntegration: true`, `contextIsolation: false`, `webSecurity: false`,
  remote content loaded in a privileged window, `shell.openExternal` with untrusted URLs,
  IPC handlers that trust the renderer.
- Tauri: every `#[tauri::command]` is an entry point callable from the webview — validate
  paths and arguments there; check capabilities / allowlist scope (fs, shell, http), CSP
  (`null` or with `unsafe-inline`), remote domain IPC access, custom protocol handlers,
  updater signature and endpoint.
- Android: exported components without permission, intents with untrusted extras, WebView
  with JavaScript interfaces, cleartext traffic, backups, world-readable storage.
- iOS: ATS exceptions, keychain accessibility, URL scheme handlers, pasteboard.
- Local servers bound to `0.0.0.0` or without auth; deep links; update mechanisms.

## 18. LLM / AI features

- Prompt injection: untrusted content (web pages, documents, emails, tool output) placed in a
  prompt for a model that holds tools or secrets. What can the model do if it obeys that text?
- Tool calls executed without confirming destructive actions; model output used in SQL, shell,
  HTML or file paths without the same treatment as user input.
- System prompt or other users' data recoverable; per-user context mixed in a shared cache or
  vector store without tenant filters.
- Unbounded token spend by anonymous users.
