# API design — the request / response contract

Read this when the code receives requests: an HTTP / REST route, a webhook, an upload or download, GraphQL, gRPC, WebSocket or SSE.
It covers rules S2, S3, S7, S8, S13, S15, S16, P5, P8 and P11 at the boundary. Exact framework APIs are in `references/lang/<language>.md`.

## Contents

- **Contract:** 1 Request pipeline · 2 Input validation and limits · 3 List endpoints · 4 Output shaping · 5 Errors and status codes · 6 Idempotency
- **Access and browser:** 7 Authentication / authorization placement, OWASP API Top 10 · 8 CORS · 9 Security headers
- **Transport:** 10 HTTP caching · 11 Compression · 12 Server timeouts · 13 Uploads and downloads
- **Beyond REST:** 14 Webhooks · 15 Versioning · 16 GraphQL · 17 gRPC · 18 WebSocket and SSE · 19 OpenAPI · Checklist

**Baseline** (checked 2026-12)

| Fact | Current |
|---|---|
| HTTP semantics / caching | RFC 9110 / RFC 9111. Status names: 413 "Content Too Large", 422 "Unprocessable Content" |
| Error format | RFC 9457 "Problem Details for HTTP APIs" (obsoletes RFC 7807), media type `application/problem+json` |
| OWASP API Security Top 10 | 2023 edition (the newest; the one before is 2019) |
| Other headers | `Retry-After` (RFC 9110), `Deprecation` (RFC 9745) and `Sunset` (RFC 8594) are standard; `Idempotency-Key` and `RateLimit` are still IETF drafts (`draft-ietf-httpapi-idempotency-key-header-09`, `draft-ietf-httpapi-ratelimit-headers-12`) |
| OpenAPI | 3.2.1 is the latest; use the version the project's tools already read |
| Libraries in the examples | Express 5.3, zod 4.6, cors 2.8, ws 8, graphql-js 17, Apollo Server 6, grpc-go 1.86, graphql-armor 3.2 (its peer range is Apollo Server 4–5: check before adding it to a v6 server) |

## 1. Request pipeline

Every request passes these stages in this order. A check placed later than its row lets anonymous callers spend your CPU and memory; a check that is missing lets the handler run on unvalidated data.

| # | Stage | What belongs here | Rejects with |
|---|---|---|---|
| 1 | TLS | TLS 1.2+ at the edge. An API host refuses plain HTTP instead of redirecting: a redirected client has already sent its token in clear text | — |
| 2 | Connection limits | Header-read timeout, max header bytes, max URL length, max open connections (section 12) | 408, 431, 414 |
| 3 | Request id | Take `traceparent` or `X-Request-Id` only if it matches `^[A-Za-z0-9-]{8,64}$`, otherwise generate one. Put it in every log line and every error body | — |
| 4 | Coarse rate limit | Per client IP, before any expensive work. Read the IP from `X-Forwarded-For` only when the direct peer is your own proxy (Express `trust proxy` is off by default) | 429 + `Retry-After` |
| 5 | CORS preflight | Answer `OPTIONS` from the origin allowlist (section 8). Preflights carry no credentials, so this precedes authentication | 204 without `Access-Control-Allow-Origin` |
| 6 | Authentication | Verify the session or token completely (S7). Deny by default; public routes are an explicit list | 401 |
| 7 | Per-caller rate limit | Per user, API key or tenant; stricter on login, password reset, search, export and anything that costs money (algorithms: `references/concurrency-resilience.md`) | 429 + `Retry-After` |
| 8 | Content type, size cap, parse | Check `Content-Type`, cap bytes while reading, cap nesting depth, then parse | 415, 413, 400 |
| 9 | Schema validation | Body, query, path parameters and the headers you read, one schema each; unknown fields rejected | 400 (or 422) |
| 10 | Authorization | Route level (role or scope), then object level: load the record scoped to this caller's tenant / owner (S8) | 403, 404 |
| 11 | Handler | Business logic under a deadline; idempotency key for unsafe methods | 409, 422, 504 |
| 12 | Output shaping | Entity to response DTO; cache and security headers | — |
| 13 | Error mapping | One place turns every exception into problem details; unknown errors become a generic 500 | 4xx, 5xx |
| 14 | Logging, metrics | Method, route template, status, duration, caller id, request id. Never bodies, tokens, cookies or `Authorization` | — |

- Stages 2–9 and 12–14 are middleware or server configuration applied to the whole router, so a new route gets them without anyone remembering. Stage 10's object check lives in each handler or use case, because only it knows the object.
- Webhook routes are the one exception to the order: their authentication is a signature over the raw body, so the capped raw read (8) comes before authentication (6). See section 14.

Verify: for one route, name the file and line of each stage. A stage you cannot find is missing.

## 2. Input validation and limits (S2, S13)

Validation proves shape, never permission. Declare one schema per input next to the route (body, query, path parameters, each header you read) and parse each input once into a typed object; the handler reads only that object, never the raw `req.body` / `request.GET`.

- **Strict mode: unknown fields are an error.** It blocks mass assignment (`role`, `tenant_id`, `price` slipped into a body; S8) and turns client typos into a 400. Switches: zod `z.strictObject({...})` (plain `z.object` silently strips unknown keys) · pydantic `model_config = ConfigDict(extra="forbid")` · Go `dec.DisallowUnknownFields()` on a `json.Decoder` · serde `#[serde(deny_unknown_fields)]` · Jackson `DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES` (off by default in Jackson 3 and in Spring Boot: `spring.jackson.deserialization.fail-on-unknown-properties=true`) · System.Text.Json `JsonUnmappedMemberHandling.Disallow` · JSON Schema / OpenAPI `additionalProperties: false`.
- **Bound everything:** every string a max length, every number a range, every array a max item count, every enum a fixed list, ids a format (`uuid`, positive integer). Use the library's format validators; a hand-written regex must be anchored and free of nested quantifiers (S13).
- **Content type:** a JSON route accepts only `application/json`; anything else is 415. `text/plain`, `multipart/form-data` and `application/x-www-form-urlencoded` are the three types a browser sends cross-site *without* a preflight, so a JSON route that also parses them is open to CSRF (S15). Express 5: `express.json()` skips other types and leaves `req.body` as `undefined` — return 415 yourself.
- **Coercion** happens only where the transport is text (query, path, headers, forms). JSON bodies are validated with strict types.

| Coercion trap | What happens | Do |
|---|---|---|
| Boolean by truthiness | zod `z.coerce.boolean()` turns `"false"` into `true` | `z.stringbool()` or `z.enum(["true", "false"])` |
| Empty and non-string to number | zod `z.coerce.number()` turns `""`, `null` and `[]` into `0`; pydantic's default (lax) mode turns `"5"` into `5` and `True` into `1` | Always chain `.int().min(a).max(b)`; for JSON bodies use `ConfigDict(strict=True)` |
| Repeated or bracketed parameters | `?sort=a&sort=b` arrives as an array; `?filter[$ne]=1` arrives as an object in bracket-expanding parsers (`qs`, PHP, Rails) and becomes a NoSQL operator (S1) | Scalar types in the schema reject both |

Limits — starting numbers when the project has none; an existing project value wins:

| Limit | Start with | Where it is set |
|---|---|---|
| JSON body | 100 KB – 1 MB | Parser option (`express.json` defaults to `100kb`), Go `http.MaxBytesReader`, nginx `client_max_body_size` (default `1m`) |
| Headers, total | 16 – 32 KB | Node default 16 KB (`--max-http-header-size`), Go `MaxHeaderBytes` (default 1 MB: lower it), nginx `large_client_header_buffers` (default `4 8k`) |
| URL with query string | 2 – 8 KB | Proxy or server; 414 |
| JSON nesting depth | 20 – 32 | A strict, non-recursive schema bounds it. A recursive or free-form field (`z.any()`, `dict`, `map[string]any`) needs an explicit depth check: deep nesting overflows the stack of recursive code |
| Array items, batch operations | ≤ 100 per request unless the feature needs more | Schema `max` / `maxItems` |
| String field | Explicit per field, e.g. name 200, free text 10 000 characters | Schema |
| Multipart | ≤ 10 files, explicit bytes per file, ≤ 100 fields, 1 MB per field value | busboy / multer `limits: { files, fileSize, fields, fieldSize, parts }` — every one except `fieldSize` defaults to `Infinity` |
| Page size | Default 20 – 50, maximum 100 | Schema (section 3) |

Verify: one test each for an oversized body (413), an unknown field (400), a wrong type (400) and a wrong `Content-Type` (415).

## 3. List endpoints: page, sort, filter, fields (S1, S13, P7)

A list endpoint without a maximum is a denial-of-service and a data-export tool at once.

- **Limit:** `limit` has a default and a maximum in the schema. No parameter never means "all rows".
- **Keyset (cursor) pagination** for any table that grows; offset only for small bounded sets, and cap the offset (≤ 10 000). SQL shape and indexes: `references/data-access.md`.
- **Stable order:** always end `ORDER BY` with a unique column (`id`); without it rows repeat or vanish between pages.
- **Cursor:** opaque to clients (base64url of the sort key, the last sort value and the last id). Treat a decoded cursor as untrusted input: validate its types and reject it when its sort key differs from the request's. The tenant filter never comes from the cursor.
- **Sort and filter allowlists:** map public names to columns; an unknown name is 400. Placeholders cannot carry identifiers (S1). Allow filters only on indexed columns, a fixed operator set (`eq`, `in`, `gte`, `lte`), `in` lists ≤ 100 values, no client-supplied regex.
- **Field selection and expansion** (`fields=`, `include=`): allowlist per role, intersected with what this caller may read (S8); cap `include` depth at 1–2, because each one is a join or an N+1 (P6).
- **Total counts are optional:** `COUNT(*)` over a large filtered set costs as much as the query. Return `next_cursor`; compute a total only on request (`include_total=true`) and cap or estimate it.
- **Scope:** every list query filters by the tenant / owner taken from the authenticated context, never from a query parameter (S8).

```ts
// BAD: any caller, any page size, client text spliced into ORDER BY, whole rows returned
app.get("/orders", async (req, res) => {
  const sql = `SELECT * FROM orders ORDER BY ${req.query.sort} LIMIT ${req.query.limit ?? 100000}`;
  res.json((await db.query(sql)).rows);
});

// GOOD: strict schema, limit <= 100, allowlisted sort and filter, tenant scope, keyset cursor, DTO
const SORTS = { created: "created_at", total: "total_cents" } as const;
const ListOrders = z.strictObject({
  limit: z.coerce.number().int().min(1).max(100).default(20),
  sort: z.enum(["created", "total"]).default("created"),
  status: z.enum(["open", "paid", "cancelled"]).optional(),
  cursor: z.string().max(200).optional(),
});
app.get("/orders", requireAuth, async (req, res) => {
  const q = ListOrders.parse(req.query);       // ZodError -> 400 in the error middleware
  const rows = await orders.list({ tenantId: res.locals.auth.tenantId, column: SORTS[q.sort],
    status: q.status, limit: q.limit + 1, after: decodeCursor(q.cursor, q.sort) });  // +1 row = "has more"
  const items = rows.slice(0, q.limit);
  res.json({ data: items.map(toOrderDto), next_cursor: rows.length > q.limit ? encodeCursor(items.at(-1)!, q.sort) : null });
});
```

Verify: `?limit=100000`, `?sort=created_at;--`, `?sort=created&sort=total` and `?unknown=1` each return 400; a second tenant's token never sees the first tenant's rows; the query plan uses an index for the sort (`references/data-access.md`).

## 4. Output shaping (S8, S12)

- **Response DTO per endpoint:** an explicit field allowlist. Never `res.json(entity)`, never an ORM model's default serializer, never `SELECT *` flowing to the client — the next column added (`password_hash`, `internal_note`, `is_admin`) would leak without a code change.
- **Property-level authorization, both directions:** which fields this role may *read* (one DTO per role, or a field filter) and which it may *write* (one input schema per role; `role`, `owner_id`, `tenant_id`, `price`, `status` are never client-writable in the ordinary schema).
- **No internal details:** no stack traces, SQL, file paths, internal hostnames or dependency versions. Public ids are random (UUID); a random id is still not authorization.
- **Consistent envelope:** success is `{"data": ...}` (lists add `next_cursor`); failure is problem details (section 5). The top level is always an object, so fields can be added later.
- **Types that survive transport, in requests and responses:** money as integer minor units or decimal strings (never floats), timestamps as RFC 3339 UTC, 64-bit ids as strings — a JSON number above 2^53 loses precision in JavaScript.
- **Encoding (S3):** build JSON with the serializer, never by string concatenation; send `Content-Type: application/json` and `X-Content-Type-Options: nosniff` so user text in a response is never interpreted as HTML.

Verify: a test compares the response's key set with the DTO's exact key list, for each role.

## 5. Errors and status codes (S16)

| Status | Use it when |
|---|---|
| 200 / 201 + `Location` / 202 / 204 | Read or updated / created / accepted for background work / success with no body |
| 400 | The request cannot be parsed or has the wrong shape: malformed JSON, wrong type, missing or unknown field |
| 422 | Parsed and well-shaped, but it breaks a domain rule (end date before start date, insufficient balance). Some frameworks send 422 for all validation errors (FastAPI): follow the project, and never use both codes for the same kind of error |
| 401 + `WWW-Authenticate` | No credentials, or they are invalid or expired |
| 403 | Authenticated, but this role or scope may not use this route or action — and the resource's existence is not a secret |
| 404 | No such resource, **or it belongs to another user or tenant**. Same status, same body as a real miss, so ids cannot be probed |
| 405 + `Allow` | The route exists but not for this method |
| 409 | Conflict with current state: duplicate unique value, illegal state transition, the same idempotent request still running |
| 412 / 428 | The `If-Match` ETag does not match / a required precondition header is missing |
| 413 / 414 / 431 | Body too large / URL too long / headers too large |
| 415 | `Content-Type` not accepted |
| 429 + `Retry-After` | Rate limit or quota exceeded |
| 500 | Unexpected error: generic body, details only in the log |
| 502 / 503 + `Retry-After` / 504 | Upstream returned garbage / overloaded or dependency down / deadline exceeded |

Error body: RFC 9457 problem details, `Content-Type: application/problem+json`. Standard members are `type`, `title`, `status`, `detail`, `instance`; anything else is an extension member.

```json
{
  "type": "https://api.example.com/problems/validation",
  "title": "Request validation failed", "status": 400,
  "detail": "2 fields are invalid.", "instance": "/orders",
  "request_id": "0af7651916cd43dd8448eb211c80319c",
  "errors": [{ "pointer": "#/limit", "detail": "must be at most 100" },
             { "pointer": "#/sort", "detail": "must be one of: created, total" }]
}
```

- **One error mapper** at the boundary. Known error types map to a row above; everything else becomes `{"title": "Internal error", "status": 500, "request_id": ...}` while the stack trace goes to the log under the same id. Never return 200 with an error inside: clients, caches and monitors read the status code.
- **Never echo raw input.** Name the field (`pointer`), not the rejected value: a reflected value is an XSS vector when an error page or admin tool renders it, and a log-injection vector when it contains newlines (S3).
- **Login, reset and invite endpoints** answer identically for known and unknown accounts (S9; `references/auth-identity.md`).
- **When a check itself fails** (the policy service is down, the token cannot be verified), deny: 503 or 401, never "allow".

Verify: force an exception in a handler and confirm the response has no stack trace, SQL or path, and that its `request_id` finds the log entry.

## 6. Idempotency for unsafe methods (S14)

A client whose `POST` timed out cannot know whether it ran, so it retries. `GET` never changes state (links are prefetched, cached and outside CSRF defences); `PUT` and `DELETE` must be safe to repeat; `POST` and `PATCH` need help.

- Require an `Idempotency-Key` request header (a client-generated UUID; validate 1–255 visible ASCII characters) on every `POST` that moves money, creates an order or booking, or sends a message.
- Store `(caller id, key)` under a unique constraint, with a fingerprint of the request (hash of method, path and body) and the final status and body. Scope the key to the caller, or one user can replay another's response (S8). Storage, races and the outbox pattern are owned by `references/concurrency-resilience.md`.
- Behaviour: key seen for the first time → process, store the response, return it · same key and fingerprint, finished → return the stored response without executing again · same key, first request still running → 409 · same key, different fingerprint → 422 · key missing where required → 400.

Verify: send the same request twice in parallel with one key; exactly one side effect exists afterwards.

## 7. Where authentication and authorization go; OWASP API Top 10 (S7, S8)

- **Authentication** is middleware on the whole router; public routes are an explicit allowlist. The caller's user id and tenant id come from the verified credential, never from the body, query string or a client header. Mechanisms (sessions, JWT, API keys, OAuth) are owned by `references/auth-identity.md`.
- **Authorization** is two checks: route level (role or scope) where the route is declared, and object level inside the handler or use case, at the line that loads the record, with the owner / tenant condition in the query itself. A gateway-only or frontend-only check is not authorization.

| OWASP API Top 10 (2023) | Concrete check | Rule |
|---|---|---|
| API1 Broken Object Level Authorization | Every handler that receives an id loads with `WHERE id = ? AND tenant_id = ?` (or a policy call) and returns 404 otherwise; tested with another user's id | S8 |
| API2 Broken Authentication | Every non-public route sits behind the auth middleware; tokens fully verified; login and reset rate-limited | S7, S9 |
| API3 Broken Object Property Level Authorization | Strict input schema per role (no mass assignment) and response DTO per role (no excess fields) | S8, S12 |
| API4 Unrestricted Resource Consumption | Limits of sections 2, 3 and 12; rate limits; spending caps on paid calls (SMS, email, LLM) | S13 |
| API5 Broken Function Level Authorization | Admin and role routes check the role on the server, per method (`GET` allowed does not imply `DELETE`); no reliance on hidden URLs | S8 |
| API6 Unrestricted Access to Sensitive Business Flows | Per-account and per-device limits on flows worth automating: signup, purchase, coupon, booking, invite | S13 |
| API7 Server Side Request Forgery | Every URL the client supplies (webhook target, avatar, import) goes through the SSRF-safe fetch | S6 |
| API8 Security Misconfiguration | CORS allowlist, security headers, debug off, generic errors, unused methods closed | S15, S16, S19 |
| API9 Improper Inventory Management | Every route is in the OpenAPI file; old versions, debug and internal routes are removed or behind the same auth | S19 |
| API10 Unsafe Consumption of APIs | Third-party responses are schema-validated, size-capped and timed out like user input | S2, S6, P11 |

Verify: for each route, a test with no token (401), with another tenant's token (404) and with a lower role (403).

## 8. CORS (S15)

CORS is a browser rule that lets JavaScript on origin A *read* a response from origin B. It is not authentication, it does not stop non-browser clients, and it does not stop the request: a "simple" cross-site `GET` or form `POST` from a disallowed origin still executes on the server — only the response is hidden. Cookie-authenticated APIs therefore still need a CSRF defence (`references/security.md`, S15).

- **Default: send no CORS headers.** Add them only for a known browser frontend on another origin.
- **Exact-origin allowlist** from configuration (`scheme://host[:port]` strings), compared by equality. Never reflect the `Origin` header, never match by `endsWith`, substring or unanchored regex, never allow the origin `null`.
- **Credentials:** `Access-Control-Allow-Credentials: true` requires one exact origin in `Access-Control-Allow-Origin`. Browsers reject `*` with credentials; reflecting the origin to get around that gives every website the user's session. `*` is acceptable only for public, unauthenticated, read-only data that is not reachable on an internal network.
- **`Vary: Origin`** on every response whose `Access-Control-Allow-Origin` depends on the request, or a cache serves one origin's header to another.
- **Preflight:** answer `OPTIONS` with explicit `Access-Control-Allow-Methods` and `Access-Control-Allow-Headers` lists, and `Access-Control-Max-Age: 600` so browsers cache it (their default is 5 s; Chromium caps at 7200 s, Firefox at 86400 s) (P8).

```ts
// BAD: reflects every Origin and allows cookies - any website can read each visitor's data
app.use(cors({ origin: true, credentials: true }));
// BAD: unanchored pattern - "https://example.com.evil.net" and "https://evil-example.com" match
app.use(cors({ origin: /example\.com/, credentials: true }));

// GOOD: exact origins from configuration, explicit methods and headers, preflight cached 10 minutes
const ALLOWED_ORIGINS = ["https://app.example.com", "https://admin.example.com"];
app.use(cors({
  origin: ALLOWED_ORIGINS,          // string equality; the package adds Vary: Origin
  credentials: true,                // only because the browser app sends the session cookie
  methods: ["GET", "POST", "PATCH", "DELETE"],
  allowedHeaders: ["Content-Type", "Authorization", "Idempotency-Key"],
  exposedHeaders: ["ETag", "Retry-After"],
  maxAge: 600,
}));
```

Verify: `curl -si -H 'Origin: https://evil.example' https://<host>/<path>` shows no `Access-Control-Allow-Origin`; with an allowed origin it shows exactly that origin plus `Vary: Origin`.

## 9. Security headers (S15)

Set them once, in middleware or at the proxy, so they are on every response including errors and 404s.

| Header on JSON API responses | Value | Why |
|---|---|---|
| `Strict-Transport-Security` | `max-age=63072000; includeSubDomains` | Browsers never downgrade to HTTP. Add `preload` only after every subdomain serves HTTPS (hstspreload.org requirements) |
| `Content-Type` | `application/json` (errors: `application/problem+json`; HTML pages: `text/html; charset=utf-8`) | A wrong or missing type invites sniffing |
| `X-Content-Type-Options` | `nosniff` | The declared type is final |
| `Content-Security-Policy`, `X-Frame-Options` | `default-src 'none'; frame-ancestors 'none'`, and `DENY` as the legacy fallback for `frame-ancestors` | If a response is ever rendered, nothing loads and nothing frames it |
| `Cache-Control` | `no-store` unless section 10 chose otherwise | Authenticated data stays out of caches |
| `Referrer-Policy` | `no-referrer` for a JSON API; `same-origin` on HTML pages that post forms | URLs with ids do not leak to other sites; with `no-referrer` a form post carries `Origin: null` |
| `Cross-Origin-Resource-Policy` | `same-origin` (`same-site` when a sibling subdomain loads it; `cross-origin` only for public assets) | Blocks cross-origin `no-cors` loads of the response |
| `Server`, `X-Powered-By` | Removed or versionless (Express: `app.disable("x-powered-by")`) | No free fingerprint |

| HTML responses add or change | Value |
|---|---|
| `Content-Security-Policy` | Nonce-based: `script-src 'nonce-<random per response>' 'strict-dynamic'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'` — design is owned by `references/client-side.md` |
| `Referrer-Policy` | `strict-origin-when-cross-origin` |
| `Permissions-Policy` | `geolocation=(), camera=(), microphone=()` plus every other feature the page does not use |
| `Cross-Origin-Opener-Policy` | `same-origin` (`same-origin-allow-popups` when an OAuth or payment popup must talk back) |

Obsolete — do not add, remove when found: `X-XSS-Protection` (omit, or send `0`; the filter it enabled created vulnerabilities), `Expect-CT`, `Public-Key-Pins`, `Feature-Policy` (renamed `Permissions-Policy`), `Pragma` (deprecated by RFC 9111; use `Cache-Control`), `X-Frame-Options: ALLOW-FROM` (use `frame-ancestors`).

Verify: `curl -sI` on a success, an error and a 404 URL shows the same header set.

## 10. HTTP caching and conditional requests (P8)

Send `Cache-Control` on every response; without it, caches guess.

| Directive | Meaning | Use for |
|---|---|---|
| `no-store` | Nobody keeps a copy | Tokens, personal or financial data; the default after login |
| `private, max-age=N` | Only the user's own browser caches | Per-user data that may be N seconds stale |
| `no-cache` | May be stored, must be revalidated before each use | Data that must be current but is large |
| `public, max-age=N, s-maxage=M` | Shared caches and CDNs may store it; `s-maxage` applies to them only | Responses identical for every caller |
| `max-age=31536000, immutable` | Never revalidated | Asset URLs that contain a content hash |
| `stale-while-revalidate=N`, `stale-if-error=N` | Serve the stale copy while refreshing / when the origin fails | Public read endpoints |

- **ETag + `If-None-Match`:** send a strong `ETag` (a version column or a hash of the body). A matching `If-None-Match` gets `304` with no body — after authentication and authorization, never instead of them. Derive the ETag from a version column so a 304 skips loading and serializing the record.
- **`If-Match` on `PUT` / `PATCH` / `DELETE`:** on mismatch return 412; it stops two editors silently overwriting each other (S14). Return 428 when the header is required and absent.
- **`Vary`** lists each request header that changes the response: `Accept-Encoding`, `Origin`, `Accept-Language`.
- **CDN safety:** a shared cache will not reuse a response to a request carrying `Authorization` unless the response says `public`, `s-maxage` or `must-revalidate` (RFC 9111 §3.5). **Cookies get no such protection.** Never put `public` or `s-maxage` on a per-user response, and mark cookie-authenticated responses `private` or `no-store`.
- **Web cache deception:** a CDN rule that caches by file extension will store `/account/profile/x.css` if the origin answers it with the profile. Return 404 for unknown path suffixes and make the CDN obey `Cache-Control` instead of extensions. Application caches (Redis, in-process) carry user and tenant in the key (P12, S12).

Verify: `curl -sI` each route and read `Cache-Control`; repeat a `GET` with `If-None-Match: <etag>` and expect 304.

## 11. Compression and payload size (P8, P5)

- Fewer bytes first: paginate, select fields, drop duplicated nested objects. Stream large responses instead of assembling them in memory: NDJSON or chunked output driven by a database cursor (P5); large exports are produced by a background job (P13), with CSV cells escaped against formula injection (S3, `references/security.md`). Then compress.
- Compress text responses above about 1 KB with gzip and Brotli (zstd where the proxy supports it), at the proxy or CDN, with `Vary: Accept-Encoding`. Never recompress JPEG, PNG, ZIP, MP4 or other compressed formats. Maximum levels are for assets compressed once at build time; dynamic responses use a moderate level.
- **BREACH:** a compressed response that contains both a secret (a CSRF token) and attacker-chosen reflected text leaks the secret through its length. Keep secrets out of bodies that reflect request input.
- **Compressed request bodies** (`Content-Encoding: gzip`): reject with 415 unless a client needs them. If accepted, the size cap applies to the *decompressed* bytes — a 5 KB body can inflate to gigabytes. Express: `express.json({ inflate: false })` answers 415; with the default `inflate: true` the `limit` is applied after inflation.

Verify: run `curl -s -o /dev/null -w '%{size_download}\n' <url>` with and without `-H 'Accept-Encoding: br, gzip'`; the first number is clearly smaller.

## 12. Server timeouts and connection limits (P11, S13)

A server without timeouts holds one connection per slow client until it runs out: Slowloris sends headers a byte at a time, a slow `POST` does the same with the body, a slow reader never drains the response.

| Phase | Start with | Go `http.Server` | Node `http.Server` (default) | nginx (default) |
|---|---|---|---|---|
| Read headers | 5 – 10 s | `ReadHeaderTimeout` | `headersTimeout` (60 s) | `client_header_timeout` (60s) |
| Read whole request | 30 s; longer only on upload routes | `ReadTimeout` | `requestTimeout` (300 s) | `client_body_timeout` (60s, between reads) |
| Handler deadline | 10 – 30 s | `http.TimeoutHandler`, `context.WithTimeout` | `AbortSignal.timeout(ms)` passed to every call | `proxy_read_timeout` (60s) |
| Write response | Longer than the handler deadline | `WriteTimeout` | — | `send_timeout` (60s) |
| Idle keep-alive | 60 – 120 s, and longer than the idle timeout of the proxy in front | `IdleTimeout` | `keepAliveTimeout` (5 s through Node 26: set it) | `keepalive_timeout` (75s) |

- Go: the zero-value `http.Server` and `http.ListenAndServe(addr, h)` have **no timeouts at all**. Build `&http.Server{...}` with `ReadHeaderTimeout`, `ReadTimeout`, `WriteTimeout`, `IdleTimeout` and `MaxHeaderBytes: 32 << 10` (the default is 1 MB), wrap the router in `http.TimeoutHandler(mux, 15*time.Second, "timeout")` (it answers 503), and cap each body with `r.Body = http.MaxBytesReader(w, r.Body, 1<<20)` before decoding.
- The handler deadline comes from the request context and is passed to every database and outbound call (P11); when the client disconnects the context is cancelled and the work stops. `http.TimeoutHandler` buffers the response and `WriteTimeout` cuts every long response, so mount streaming routes (SSE, downloads) outside the wrapper and give each its own deadline with `http.NewResponseController(w).SetWriteDeadline(t)`.
- Thread- or process-per-request servers (gunicorn sync workers, PHP-FPM, Puma) sit behind a proxy that buffers requests (nginx `proxy_request_buffering on`, the default), so a slow client occupies the proxy, not a worker.
- Other servers name the same phases differently, and some lack one: gunicorn has `timeout` (30 s, silent worker) and `keepalive` (2 s); uvicorn has `timeout_keep_alive` (5 s) and no setting for header, body or handler time, so it needs the proxy's timeouts and a deadline in code (`asyncio.timeout`); Kestrel has `Limits.RequestHeadersTimeout` (30 s), `Limits.KeepAliveTimeout` (130 s) and `Limits.MinRequestBodyDataRate`. Exact keys for your stack: `references/lang/<language>.md`.
- Cap in-flight requests; above the cap answer 503 with `Retry-After` instead of queueing without bound (`references/concurrency-resilience.md`).

Verify: `curl --limit-rate 10 -T bigfile https://<host>/<route>` is cut off at the read timeout; a handler that sleeps past the deadline returns 503 / 504 and its database query is cancelled.

## 13. Uploads and downloads (S5, P5)

File-handling rules — names, paths, type detection, storage location, archives — are owned by `references/security.md` (S5). This section is the HTTP side.

**Upload**
- Stream to disk or object storage; never hold the file in memory (`multer.memoryStorage()`, `await request.body()`). Enforce the byte cap while reading — `Content-Length` is a client claim — and answer 413. Raise the body limit on the upload route only, never globally.
- Large files go directly to object storage through a pre-signed URL: the server authorizes, chooses the object key (never the client), sets an expiry ≤ 15 minutes and restricts type and size. An S3 pre-signed `POST` policy takes `["content-length-range", min, max]`; a pre-signed `PUT` does not cap size, so check the stored object's size and type afterwards and delete it when wrong.
- Malware-scan hook: a new upload is `pending`; a background job scans it (ClamAV or the storage provider's scanner) and sets `clean` or `rejected`; only `clean` files can be downloaded.

**Download**
- Authorize every download (S8), then stream the bytes, or redirect to a pre-signed `GET` URL that expires in ≤ 5 minutes and was created after the check. A pre-signed URL is a bearer secret: never log it.
- `Content-Type` is the server-detected type or `application/octet-stream`, always with `X-Content-Type-Options: nosniff`.
- `Content-Disposition: attachment; filename="report.pdf"` built by the framework helper from a server-side name; a name containing a quote, CR or LF is header injection (S3).
- User-uploaded HTML, SVG or PDF is never rendered on the application's origin: serve it as an attachment, or from a separate cookie-less domain with `Content-Security-Policy: sandbox`.
- Range requests: use the server's file support (Go `http.ServeContent`, nginx `X-Accel-Redirect`, the framework's file response), which answers `206` + `Content-Range` and `416`. Do not parse `Range` by hand; if you must, accept a single range only.

Verify: upload a file one byte over the limit (413) and a renamed executable (rejected by content type); download another user's file id (404).

## 14. Webhooks: receiving and sending (S10, S14, S6)

**Receiving** — the endpoint is public, so the signature is the authentication.

1. Read the **raw bytes** with a size cap and verify the signature over exactly those bytes; parse JSON afterwards. Re-serialized JSON is not the signed content.
2. HMAC-SHA256 with the provider's secret from the secret manager (S11), compared in constant time (`crypto.timingSafeEqual`, `hmac.compare_digest`, `hmac.Equal`, `hash_equals`). Accept several signatures in the header so the sender can rotate. When the provider ships an SDK verifier, use it.
3. The timestamp is part of the signed content; reject outside ±5 minutes. Schemes without a timestamp (GitHub's `X-Hub-Signature-256`) rely on step 4 alone.
4. Senders deliver at least once and out of order: a unique constraint on `(provider, event_id)` makes a replay a no-op, and processing reads current state instead of assuming order.
5. Acknowledge with 2xx within a few seconds — store, then let a worker do the work (P13). A slow receiver times out, is retried and multiplies its own load.

```ts
// BAD: parsed JSON instead of the signed bytes, no signature, no freshness check, work before the reply
app.post("/webhooks/acme", express.json(), async (req, res) => {
  await fulfilOrder(req.body.data.orderId);
  res.sendStatus(200);
});

// GOOD: capped raw body, HMAC over "id.timestamp.body", constant-time compare, 5-minute window, dedupe, queue
app.post("/webhooks/acme", express.raw({ type: "application/json", limit: "256kb" }), async (req, res) => {
  const id = req.get("webhook-id") ?? "", ts = req.get("webhook-timestamp") ?? "";
  const fresh = /^\d{1,11}$/.test(ts) && Math.abs(Date.now() / 1000 - Number(ts)) <= 300;
  if (!Buffer.isBuffer(req.body) || !/^[\w.-]{1,128}$/.test(id) || !fresh) return void res.sendStatus(400);
  const mac = createHmac("sha256", acmeKey).update(`${id}.${ts}.`).update(req.body).digest();
  const ok = (req.get("webhook-signature") ?? "").split(" ", 5).some((s) => {
    const sig = Buffer.from(s.slice(3), "base64");
    return s.startsWith("v1,") && sig.length === mac.length && timingSafeEqual(sig, mac);
  });
  if (!ok) return void res.sendStatus(401);
  await db.query(`INSERT INTO webhook_inbox (provider, event_id, payload) VALUES ($1, $2, $3)
                  ON CONFLICT (provider, event_id) DO NOTHING`, ["acme", id, req.body.toString("utf8")]);
  res.sendStatus(204);   // a worker drains webhook_inbox; a replayed event_id inserted nothing
});
```

The header names and the signed string follow the Standard Webhooks convention; `acmeKey` is the base64-decoded part of the `whsec_...` secret, loaded once from configuration. Register this route before any global `express.json()`: a body that was already parsed is not a `Buffer`, so every delivery would get 400. Other providers differ in header names and encoding (GitHub: `X-Hub-Signature-256: sha256=<hex>`), not in the five steps.

**Sending**
- Sign each delivery the same way (`webhook-id`, `webhook-timestamp`, `webhook-signature: v1,<base64 HMAC-SHA256 of "id.timestamp.body">`) with a per-endpoint secret of at least 24 random bytes from a CSPRNG, shown once. Rotation: sign with the old and the new secret during an overlap window.
- Deliver from a queue worker, never inside the request that caused the event (outbox: `references/concurrency-resilience.md`), with a concurrency limit per endpoint so one dead receiver cannot stall the queue.
- The target URL is user input: `https` only, SSRF-safe on every attempt — resolve, block private / loopback / link-local / metadata addresses, connect to the checked address, do not follow redirects (S6, `references/security.md`).
- Timeout 15–30 s in total; only 2xx is success; read at most a few KB of the response and never parse it.
- Retry with exponential backoff and jitter over hours to days, with a maximum attempt count and the same `webhook-id` each time; honour `Retry-After`; on `410 Gone`, or after days of failures, disable the endpoint and tell its owner. The payload carries ids and an event type, not secrets or whole personal records.

Verify: tests for a valid delivery, a changed body (401), a timestamp one hour old (400), the same delivery twice (one inbox row) and a body over the cap (413).

## 15. Versioning and deprecation

- Version from the first release, in one place: a `/v1` path prefix or a version header — not both. An old version keeps the same authentication, validation and limits as the newest until it is deleted — forgotten versions are OWASP API9.
- Not breaking: a new endpoint, a new optional request field, a new response field (clients must ignore unknown response fields). Breaking: removing or renaming a field, changing a type, meaning, default or error code, a new required field, stricter validation.
- Announce removal in the responses of the old version: `Deprecation: @1782864000` (RFC 9745, Unix time), `Sunset: Wed, 30 Jun 2027 23:59:59 GMT` (RFC 8594), `Link: <https://api.example.com/docs/migrate-v2>; rel="deprecation"`. Log which callers still use it; after the sunset date return 410.
- Verify: `oasdiff breaking` (section 19) reports nothing for a change shipped inside an existing version; a deprecated route's response carries both headers.

## 16. GraphQL

One endpoint accepts arbitrary queries, so per-route limits do not exist: the limits move into query validation, and authorization moves into resolvers. The option names below are graphql-js, Apollo Server and `@escape.tech/graphql-armor`; other servers have equivalents.

| Risk | Control |
|---|---|
| Deep or cyclic queries | Depth limit of 6–10 (graphql-armor `maxDepth`, default 6) |
| Expensive queries | Cost limit computed before execution, multiplying by the `first` argument (graphql-armor `costLimit`, default 5000; `graphql-query-complexity`) |
| Huge documents | Token limit (graphql-armor `maxTokens`, default 1000; graphql-js `parse(source, { maxTokens })`) plus the body cap of section 2 |
| Alias and batch abuse | `a1: login(...) a2: login(...)` runs one field many times in a single HTTP request and slips under per-request rate limits. Limit aliases (`maxAliases`, default 15), keep array batching off (Apollo `allowBatchedHttpRequests`, default `false`), and rate-limit per field for login-like mutations |
| Unbounded lists | Every list field takes `first` / `limit`, and its resolver rejects a value above the maximum (≤ 100); no list field without arguments. The resolver check is the real bound: graphql-armor's cost counts only a literal `first` / `last`, so `first: $n` passed as a variable costs as 1 |
| N+1 | One `DataLoader` per key type, created inside the per-request context. A loader shared between requests serves one user's rows to another (S12) |
| Schema discovery | In production disable introspection (Apollo `introspection: false`, already the default when `NODE_ENV=production`; graphql-js `NoSchemaIntrospectionCustomRule`) and field suggestions (graphql-js 17 / Apollo Server 6 `validationOptions: { hideSuggestions: true }`; Apollo Server 4–5 `hideSchemaDetailsFromClientErrors: true`). This hides, it does not protect |
| Arbitrary queries from your own clients | Persisted (allowlisted) operations: the server runs only registered hashes. "Automatic persisted queries" save bandwidth and are not an allowlist |
| Authorization | In the resolver or the domain layer, for every type and field, on every path that reaches it (`user.orders`, `node(id:)`, `search`). A gateway check covers one path (S8) |
| Error leakage | Mask unexpected errors: generic message plus request id, no stack trace (Apollo `includeStacktraceInErrorResponses: false`) |
| CSRF | Operations only by `POST` with `Content-Type: application/json`; mutations never by `GET` (Apollo `csrfPrevention`, on by default) |

Verify: a query nested 20 levels, a query with 100 aliases and `{ __schema { types { name } } }` are each rejected before execution; a second user's token cannot read an object through any field path.

## 17. gRPC

- **Deadline on every call.** A client call without one waits forever: `ctx, cancel := context.WithTimeout(ctx, 2*time.Second); defer cancel()`. Servers pass `ctx` to every downstream call and stop when it is done (P11).
- **Message size:** the default receive limit is 4 MiB (`grpc.MaxRecvMsgSize`). Keep it; send large payloads as a stream of chunks. Cap streams per connection with `grpc.MaxConcurrentStreams(n)`.
- **Authentication in interceptors for both call kinds:** `grpc.ChainUnaryInterceptor(...)` *and* `grpc.ChainStreamInterceptor(...)`. Registering only the unary one leaves every streaming RPC open (S7). Object-level authorization stays in the handler (S8). Reflection (`reflection.Register`) is off in production or behind the same interceptors.
- **TLS always:** `grpc.Creds(credentials.NewTLS(cfg))`; `insecure.NewCredentials()` only in tests. Service-to-service: mTLS with `ClientAuth: tls.RequireAndVerifyClientCert` and `ClientCAs` set to your private CA pool (left nil, Go accepts a client certificate from any CA in the system roots), then authorize the peer identity — a valid certificate is not permission.
- **Validation:** protobuf proves types, not ranges or lengths. Validate every message in an interceptor (for example `protovalidate`) (S2).
- **Streaming backpressure:** `stream.Send` blocks while the peer's flow-control window is full. Produce inside the handler loop; do not put an unbounded channel or goroutine in front of it. Cap messages per stream and stream lifetime.
- **Status codes** (HTTP equivalent): `INVALID_ARGUMENT` 400 · `UNAUTHENTICATED` 401 · `PERMISSION_DENIED` 403 · `NOT_FOUND` 404 · `ALREADY_EXISTS`, `ABORTED` 409 · `FAILED_PRECONDITION` 400 · `RESOURCE_EXHAUSTED` 429 · `DEADLINE_EXCEEDED` 504 · `UNAVAILABLE` 503 · `UNIMPLEMENTED` 501 · `INTERNAL` 500. Return `status.Error(codes.Internal, "internal error")`, never the raw error text (S16). Clients retry only `UNAVAILABLE`, with backoff.

Verify: call a streaming method without credentials (`UNAUTHENTICATED`); call with a 1 ms deadline (`DEADLINE_EXCEEDED`, and the server-side query is cancelled).

## 18. WebSocket and SSE

- **Authenticate during the HTTP upgrade**, before the connection is accepted; reject with 401. With `ws` that means `noServer: true` plus the HTTP server's `upgrade` event (its `verifyClient` option is discouraged by its own docs). The browser `WebSocket` API cannot set `Authorization`: use the session cookie, or a single-use ticket (random, ≤ 60 s lifetime, bound to the user) fetched over the authenticated API. Never a long-lived token in the URL — URLs are logged (S11).
- **Check `Origin` against the exact allowlist at the upgrade.** CORS does not apply to WebSocket handshakes and browsers attach cookies to them, so without the check any website can open a socket as the visitor (cross-site WebSocket hijacking).
- **Limits:** message size (`ws` option `maxPayload` defaults to 100 MiB — set 64 KB – 1 MB), messages per second per connection (token bucket; close with code 1008), connections per user and per IP. Keep `perMessageDeflate` off (the `ws` default) unless measured.
- **Validate every message** with a schema (S2) and **authorize every subscription**: a channel or room name from the client is an object id, so check membership at join time, and again on sensitive messages (S8).
- **Long-lived means stale:** re-check session expiry and revocation on a timer and before sensitive actions; close the socket on logout or password change.
- **Backpressure:** before sending, read the socket's buffered byte count (`ws.bufferedAmount`); above a threshold (for example 1 MB) drop messages or close the slow consumer. Never an unbounded per-client queue (P5).
- **Heartbeat:** ping every 30 s and `terminate()` a connection that missed the previous pong; set proxy read timeouts above the ping interval.
- **SSE:** an ordinary authenticated `GET` (cookies; `EventSource` cannot set headers) with `Content-Type: text/event-stream` and `Cache-Control: no-store`; CORS applies. Send a comment line (`: ping`) every 15–30 s, and `X-Accel-Buffering: no` behind nginx, which otherwise buffers the stream. Write each event's `data:` as single-line JSON — a raw newline in user text would forge a second event. `Last-Event-ID` is client input: validate it. Cap connections per user.

```ts
// BAD: nothing is checked at the upgrade - any website can open this socket with the visitor's cookies; 100 MiB frames
new WebSocketServer({ server }).on("connection", (ws) => ws.on("message", (m) => handle(ws, JSON.parse(m.toString()))));

// GOOD: Origin allowlist and single-use ticket checked before the upgrade; frames capped at 64 KB
const wss = new WebSocketServer({ noServer: true, maxPayload: 64 * 1024 });
server.on("upgrade", async (req, socket, head) => {
  socket.on("error", () => socket.destroy());        // a reset during the checks must not crash the process
  const deny = (status: string) => socket.end(`HTTP/1.1 ${status}\r\nConnection: close\r\n\r\n`);
  if (!ALLOWED_ORIGINS.includes(req.headers.origin ?? "")) return void deny("403 Forbidden");
  const ticket = new URL(req.url ?? "/", "http://localhost").searchParams.get("ticket") ?? "";
  const user = await tickets.consume(ticket).catch(() => null);   // atomic get-and-delete; null = unknown, used or expired
  if (!user) return void deny("401 Unauthorized");
  wss.handleUpgrade(req, socket, head, (ws) => wss.emit("connection", ws, req, user));
});
```

Verify: connect with a foreign `Origin` (403), without a ticket or with a used one (401), send an oversized message (closed with 1009), subscribe to another tenant's channel (denied).

## 19. Contract-first with OpenAPI

- Change `openapi.yaml` first, then the code. Every route is in it, including internal and deprecated ones — it is the API inventory. Do not publish the specification or interactive docs of an internal API.
- Put the limits in the schema: `additionalProperties: false`, `maxLength`, anchored `pattern`, `minimum` / `maximum`, `maxItems`, `enum`, `format`, `required`; a global `security` requirement, and `security: []` written out on each public operation.
- Enforce the same file at runtime with a validation middleware (`express-openapi-validator`, `openapi-backend`), or generate types and handlers from it, so documentation and behaviour cannot drift. Code-first frameworks (FastAPI, NestJS, springdoc) export the generated file in CI and diff it.
- Validate responses against the schema in tests; with `additionalProperties: false` on response objects a leaked field fails the build.
- CI: `spectral lint openapi.yaml` (style and gaps), `oasdiff breaking old.yaml new.yaml --fail-on ERR` (breaking changes), `schemathesis run <spec-url>` (generated requests that hunt for 5xx responses and schema violations).
- Verify: the three CI commands above pass; a request that violates the schema gets 400 from the middleware before the handler runs.

## Checklist

- [ ] Each pipeline stage exists for this route, in order, and stages 2–9 come from shared middleware (section 1); the route is in the OpenAPI file that drives validation and tests.
- [ ] Body, query, path and header inputs each have a strict schema: unknown fields rejected, every string, number and array bounded; the body cap is enforced while reading, a wrong `Content-Type` gives 415, multipart limits are explicit (S2, S13).
- [ ] List endpoints have a maximum page size, allowlisted sort / filter / field names, a unique tiebreaker in the order, and tenant scope from the credential (S1, S8, P7).
- [ ] Responses are built from DTOs with an explicit field list per role; no entity is serialized directly (S12).
- [ ] Errors use one mapper and problem details; another tenant's object returns the same 404 as a missing one; no stack trace, SQL or raw input is returned (S16).
- [ ] `GET` changes no state; retryable `POST`s require an `Idempotency-Key` scoped to the caller (S14).
- [ ] Every route authenticates unless listed as public; every handler checks the object against this caller; tests cover no token, wrong tenant and lower role (S7, S8).
- [ ] CORS uses an exact-origin allowlist with `Vary: Origin` (no reflected origin, no `*` with credentials, no `null`); security headers are on every response, errors included, and no obsolete header was added (S15).
- [ ] Every response sets `Cache-Control`; per-user responses are `private` or `no-store` and never `public` (P8, S12).
- [ ] The server has header, body, handler, write and idle timeouts; handler deadlines reach every database and outbound call (P11).
- [ ] Uploads and downloads stream; downloads are authorized, sent with `nosniff` and a server-built `Content-Disposition` (S5, P5).
- [ ] Incoming webhooks verify an HMAC over the raw body in constant time, check the timestamp, dedupe on the event id and reply before doing the work; outgoing ones are signed, retried with backoff and SSRF-safe (S10, S14, S6).
- [ ] GraphQL has depth, cost, token and alias limits, per-request data loaders and resolver-level authorization; gRPC has deadlines, size limits and both interceptors; WebSocket checks `Origin`, authenticates at the upgrade and bounds size, rate and buffers.
