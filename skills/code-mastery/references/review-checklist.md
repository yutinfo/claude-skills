# Review checklist — security and performance

Read this when you review a pull request, audit a module, or answer "is this safe?" / "why is this slow?" about existing code.
A review reports findings and changes no code unless the user asked for fixes. Do steps 1–3 of `SKILL.md` first, then this file in place of steps 4–6.

## Contents

1. Before reading — purpose, entry points, trust
2. Reading order
3. Security checklist (S1–S20)
4. Performance checklist (P1–P16)
5. Performance-review heuristics
6. What tools miss — trace input to sink
7. Confirming a finding and stating confidence
8. Severity rubric
9. Finding format and worked examples
10. Review-document template
11. Grep needles per language
12. Reviewing tests
13. Reviewing dependency and configuration changes
14. Review manners
15. Checklist

**Baseline** (checked 2026-12) — identifiers a finding may cite:

| Identifier | Current | Use it when |
|---|---|---|
| Rule ID | S1–S20, P1–P16 from `SKILL.md` | In your own sweep and notes. The review's reader has never seen them: the written finding carries plain words and a CWE id, not a rule ID |
| CWE | Verified ids: CWE-89 SQL injection, CWE-78 OS command injection, CWE-79 cross-site scripting, CWE-22 path traversal, CWE-918 SSRF, CWE-502 deserialization of untrusted data, CWE-611 XML external entity, CWE-306 missing authentication, CWE-862 missing authorization, CWE-639 authorization bypass through user-controlled key, CWE-915 mass assignment, CWE-352 CSRF, CWE-601 open redirect, CWE-798 hard-coded credentials, CWE-327 broken or risky crypto algorithm, CWE-295 improper certificate validation, CWE-532 sensitive data in log, CWE-209 sensitive data in an error message, CWE-367 time-of-check time-of-use race, CWE-770 allocation of resources without limits, CWE-1333 inefficient regex | The team tracks CWE. Never write an id from memory that is not in this row: omit it. Not CWE-400 or CWE-287: MITRE marks both "discouraged" for mapping a real vulnerability |
| OWASP Top 10 | 2025 edition; categories were renumbered (Injection is A05:2025, not A03) | The user asks for an OWASP mapping: look the category up, do not recall it |
| CVSS | 4.0 | The project already scores with CVSS; otherwise use the rubric in section 8 |

## 1. Before reading — purpose, entry points, trust

Answer three questions in writing before reading any function body. A reviewer who skips them finds style issues and misses the absent check.

1. **What is the change supposed to do?** Read the PR description, linked issue and commit messages; write one sentence. Every hunk that the sentence does not explain is a finding candidate (hidden behaviour change, debug leftover, unrelated permission change). No description: infer it from the tests and mark it "assumed".
2. **Where are the entry points?** List every route, RPC method, webhook, queue consumer, scheduled job and CLI command the code adds or can be reached from. Use the framework's route table: `php artisan route:list` (Laravel), `bin/rails routes`, `flask routes`, `mix phx.routes`, `php bin/console debug:router` (Symfony); otherwise search for the router's registration calls and decorators.
3. **What is trusted?** Decide per source, using this table.

| Source | Treat as |
|---|---|
| Request body, query, path, headers, cookies, uploaded file name and content | Hostile, even from a signed-in user: identity is trusted after verification, input never |
| Rows or files that another user wrote | Hostile at the sink (stored XSS, second-order injection, SSRF through a saved URL) |
| Webhook and third-party API responses | Hostile until the signature is verified; still size- and schema-checked after |
| `X-Forwarded-For`, `X-User-Id`, `X-Tenant-Id` and similar headers | Trusted only if your own proxy sets them and strips the client's copy; find that proxy config or report "assumed" |
| Calls from other internal services | Authenticated and validated like external ones |
| LLM output and retrieved documents | Hostile (S20) |
| Environment variables, config files, migrations | Trusted (operator-controlled); review them for S11 and S19 instead |

Scope by review type:

| Review of | Read |
|---|---|
| Pull request | The whole diff: `git diff <base>...HEAD` (three dots = everything since the branch left `<base>`). Read removed lines as closely as added ones: a deleted guard, validation or test is a finding candidate. Then for every changed function read its callers and callees in unchanged code. A diff shows the line added, not the check that is missing above it |
| Whole module | First build the table `entry point / authentication / authorization / inputs / sinks`, one row per entry point. Then read depth-first in this order: public and state-changing, authenticated and state-changing, public read, the rest |

Do two passes: one for security (section 3), one for performance (sections 4–5). A mixed pass drops the second concern.

## 2. Reading order

Read in the order a request travels. Each step tells you what the next must contain.

| # | Open | Record |
|---|---|---|
| 1 | Entry points and routing: route files, controllers, handlers, consumers | Method, path, which middleware group each route sits in; routes that change state on `GET` |
| 2 | Authentication and authorization: middleware, guards, policies, decorators | The line that establishes identity; the line that checks *this caller against this record*. No such line is a finding (S7, S8) |
| 3 | Input handling: schemas, DTOs, form classes, manual parsing | Every field read from outside and where it is validated and capped (S2, S13) |
| 4 | Data access: repositories, ORM calls, raw SQL, cache reads and writes | How each query is built, its owner / tenant condition, its `LIMIT`, queries per request (S1, S8, P6, P7) |
| 5 | Outbound calls: HTTP clients, SDKs, mail, storage, subprocesses | Who chooses the URL or command, the timeout, the retry policy, where the client is constructed (S1, S6, P8, P11) |
| 6 | State changes: writes, payments, counters, status transitions | Transaction boundaries, check-then-act sequences, idempotency (S14) |
| 7 | Error paths: every `catch` / `except` / `rescue` / ignored error, every early return | What is swallowed, what reaches the client, what a failed check does (S16) |
| 8 | Tests | Section 12 |
| 9 | Configuration and dependencies: manifests, lockfiles, Dockerfile, CI, env templates, migrations | Section 13 |

## 3. Security checklist (S1–S20)

Ask each question of every entry point. The middle column is the code shape that signals a violation. A shape is a lead, not a finding: confirm it with sections 6–7.

| Question | How to spot it | Rule |
|---|---|---|
| *Input and output* | | |
| Can request data become part of a query, command or code? | SQL, shell or `eval` text built by concatenation, interpolation or `format`; raw ORM fragments (`whereRaw`, `.raw(`, `.extra(`, `text(f"`, `$queryRawUnsafe`, `createNativeQuery("..." + x)`, `FromSqlRaw($"...")`); a sort, column or table name taken from a parameter with no fixed map; `shell=True`, `sh -c`, backticks | S1 |
| Is every external input schema-validated at the boundary? | Handler passes `req.body`, `request.POST`, `params` or a decoded JSON map straight to logic or the ORM; no schema, DTO or form class; unknown fields accepted (`Object.assign(entity, body)`, `Model(**data)`, `update(params)`) | S2 |
| Is output encoded for its sink? | Escaping bypassed: `safe` filter, `mark_safe`, `dangerouslySetInnerHTML`, `v-html`, `innerHTML`, `{!! !!}`, `html_safe`, `Html.Raw`; user data in `href` / `src`; a CSV cell that may start with `=`, `+`, `-`, `@`; request data in a response header or log line without stripping CR / LF | S3 |
| Are parsers safe on untrusted data? | `pickle.loads`, `Marshal.load`, `unserialize(`, `ObjectInputStream`, `BinaryFormatter`, `yaml.load(` with a loader other than `SafeLoader`, `YAML.unsafe_load`, Json.NET `TypeNameHandling` other than `None`, an XML parser with DTDs or external entities left on (Java's `DocumentBuilderFactory` and `SAXParserFactory` allow them unless the code sets the `disallow-doctype-decl` feature), a body parsed with no size or depth cap | S4 |
| Can the caller choose a file path? | A path built from a request value or the uploaded file's own name (`open(base + name)`, `path.join(dir, req.params.file)`, `send_file(params[:f])`) with no resolve-then-prefix check; type decided by extension or the `Content-Type` header; archive extracted without checking each entry path | S5 |
| Can the caller choose a URL the server fetches? | `fetch(url)`, `requests.get(url)`, `http.Get(url)` where the URL or host comes from the request, a saved row or webhook settings; no host allowlist; no check of the resolved IP; redirects followed | S6 |
| *Identity and access* | | |
| Is every non-public route authenticated? | A route registered outside the authenticated group; `[AllowAnonymous]`, `permitAll()`, `skip_before_action`, `AllowAny`; a new route file never mounted under the guard; a token decoded without verifying signature, `exp`, `aud`, `iss` (jsonwebtoken `jwt.decode(` never verifies; PyJWT `"verify_signature": False`), or with the algorithm read from the token | S7 |
| Is each record checked against *this* caller? | An object loaded, updated or deleted by id alone: `findById(id)`, `Model.find(params[:id])`, `get(pk=pk)`, `WHERE id = ?` with no `AND owner_id = ?` / `AND tenant_id = ?`; a role check only in the UI; `user_id`, `tenant_id`, `role`, `is_admin` or `price` accepted from the body | S8 |
| Are credentials and recovery flows sound? | `md5` / `sha1` / `sha256` of a password; `==` on a token or signature; a reset token from `Math.random`, `rand`, a timestamp or `uuid1`; tokens stored unhashed or never expiring; a different response for unknown accounts; no throttle on login, reset, OTP | S9 |
| *Secrets, crypto, data* | | |
| Is the cryptography vetted and verified? | `ECB`, a constant IV or nonce, `MD5` / `SHA1` for integrity, `verify=False`, `InsecureSkipVerify: true`, `rejectUnauthorized: false`, a non-crypto RNG for anything unguessable, a hand-written cipher or MAC | S10 |
| Is any secret in the code, repo, URL or client? | A string literal assigned to `password`, `secret`, `api_key`, `token`; a secret in a query string; `.env` or a key file in the diff; a secret in a variable prefixed `NEXT_PUBLIC_` or `VITE_` (shipped to the browser); a secret this diff deletes (it stays in git history: the fix is rotating it, not removing the line) | S11 |
| Does the response or log carry more than needed? | The ORM entity returned directly (`res.json(user)`, `render json: @user`, `model_to_dict(obj)`); `SELECT *` feeding a response; a log call containing the request body, `Authorization` header, password, token, email or card number; a cache key with no user / tenant part | S12 |
| *Abuse and integrity* | | |
| Is everything bounded? | A list endpoint with no `LIMIT` or with `limit` taken from the request and no maximum; `findAll()`, `.all()` on a growing table; no body-size limit; a loop count or array length from the request; a regex with nested quantifiers such as `(a+)+` on user input; no rate limit on login, reset, export, search | S13 |
| Can a state change happen twice or half-way? | Check-then-act on balance, stock, seats or quota: read, `if`, then write as separate statements with no transaction plus row lock, no conditional `UPDATE ... WHERE balance >= ?`, no unique constraint; a paying or sending `POST` with no idempotency key; price or total read from the request; `float` / `double` money | S14 |
| Are browser-facing protections on? | A cookie-authenticated state change with CSRF disabled; `Access-Control-Allow-Origin` reflecting the request origin or `*` together with credentials; `redirect(req.query.next)` with no allowlist; no CSP, HSTS or `nosniff` | S15 |
| *Platform and process* | | |
| Do failures deny and stay quiet? | `except: pass`, `catch (e) {}`, a broad catch that logs and continues, an ignored Go `err`, `.unwrap()` on request data; `err.message`, a stack trace or SQL sent to the client; an auth helper that returns true or falls through when its lookup throws | S16 |
| Is each new dependency real, needed and pinned? | Section 13 | S17 |
| Is unsafe code bounded? | `unsafe` with no `// SAFETY:` comment; `strcpy`, `sprintf`, `gets`, `memcpy` with a length from input; size arithmetic with no overflow check; a pointer used after `free` / `realloc`; FFI taking pointer plus length | S18 |
| Are defaults secure? | `DEBUG = True`, a debug or dev server in a deploy file, CORS `*`, an admin route on a public listener, a container with no non-root `USER`, a database user with all privileges, a default password, a public bucket | S19 |
| Is LLM output treated as input? | Model output passed to `eval`, SQL, a shell, `innerHTML` or a tool call without validation; user text concatenated into the system prompt; secrets or another user's data in the prompt; a destructive tool with no confirmation; no token or cost cap | S20 |

## 4. Performance checklist (P1–P16)

| Question | How to spot it | Rule |
|---|---|---|
| *Method* | | |
| Is the performance claim measured? | "Faster" / "optimized" in the PR with no before / after number, benchmark or profile; added complexity on a path nobody measured | P1 |
| What is n, and what is the complexity? | A loop inside a loop over the same data; `includes`, `indexOf`, `in list`, `.find(` or a sort inside a loop; a regex compiled inside a loop | P2 |
| *Memory and CPU* | | |
| Are copies and allocations needed? | A collection of known size grown one push at a time; `clone()`, spread or slice copy per iteration; string `+=` in a loop; parse or serialize of the same value twice | P3, P4 |
| Can memory grow with the input? | `read()`, `readFile`, `io.ReadAll`, `file_get_contents` on an upload or remote body; `.all()`, `fetchall()`, `toList()` on an unbounded query; an export built fully in memory before sending | P5 |
| *I/O and data* | | |
| Is there a query or call per item? | A query, a lazy ORM attribute (`order.customer.name`), or a network call inside `for` / `map` / `forEach` over rows; `await` in a loop over independent items; one `INSERT` per iteration | P6 |
| Does every query have an index and a limit? | A new `WHERE`, `JOIN` or `ORDER BY` column with no index in a migration; `OFFSET` from the request with no cap; `LIKE '%term'`; a function wrapped around an indexed column; a transaction held open across a network call | P7 |
| Are clients reused? | A database, HTTP or Redis client constructed inside a handler, loop or per-request factory (`new PrismaClient()`, `new HttpClient()`, `&http.Client{}`, a pool created per call). PHP under FPM rebuilds everything per request by design: there the finding is a client built per call or per loop iteration | P8 |
| *Concurrency and resilience* | | |
| Does anything block the event loop or executor? | Inside `async` code or an event-loop callback: `time.sleep`, `requests.`, a sync database driver, `readFileSync`, `bcrypt.hashSync`, `std::thread::sleep`, `.Result` / `.Wait()`, `Thread.sleep` or `runBlocking` in a Kotlin `suspend` function, a CPU-heavy loop; unbounded `Promise.all`, `gather` or one goroutine per item | P9 |
| Is a lock held too long? | A mutex held across `await`, I/O or a callback; one global lock around a whole handler | P10 |
| Does every outbound call have a timeout and a bounded retry? | `requests.get(url)` with no `timeout=`; Go `http.Get` / `http.DefaultClient` (no timeout at all); `fetch` with no `signal: AbortSignal.timeout(ms)`; axios with no `timeout` (its default `0` means none); a retry loop with no backoff, jitter or attempt cap; a retried non-idempotent `POST`; a context or cancellation token not passed down | P11 |
| *Work avoidance* | | |
| Is each cache bounded, keyed and invalidated? | A module-level map used as a cache; `@lru_cache(maxsize=None)` or `@cache` on per-user arguments; no TTL; key without user, tenant or locale; no invalidation on write | P12 |
| Is slow work on the request path? | Mail, PDF, image resize or a third-party call done inline in a handler; expensive work before a cheap check that could reject the request | P13 |
| *Platform* | | |
| Is it built and run for production? | A deploy file running `flask run`, `npm run dev` or a debug build; worker, thread or heap counts hard-coded above the container limit | P14 |
| Is the client-side cost bounded? | A whole-library import for one function; images with no dimensions; 1 000+ rows rendered without virtualization; state updates in an unthrottled scroll handler | P15 |
| Was safety traded for speed? | A speed-up that removes validation, a permission check, a transaction or a lock; a cache that can serve another user's data; new I/O with no timing or slow-query log | P16 |

## 5. Performance-review heuristics

Do these five in order for each request path. Each ends in a number or a named bound, never in "looks fine".

1. **Count the queries per request.** Walk one request from handler to response and write the count as a formula in n (rows on the page). A constant such as `3` passes; `1 + n` is an N+1 finding (P6). Confirm with a query-count assertion or the query log — `references/verification.md`.
2. **Find the n in every loop.** For each loop name what bounds the collection: a constant, a validated page size with a maximum, or "rows in the table" / "items in the body". The last two are unbounded. Unbounded n with per-item I/O or a nested scan is a finding (P2, P6); 10 000 items in an O(n²) scan is 10⁸ steps.
3. **Look for unbounded memory.** For every read-whole or collect-all call from row P5 above, ask for the maximum size and the line that enforces it. No such line: finding (P5, S13).
4. **Check pool and client lifetimes.** Find where each database pool, HTTP client and cache client is constructed. It must be once per process (module scope, DI singleton, application state); under PHP-FPM, once per request. Then check `pool size × processes (instances × workers) ≤ database connection limit` — `references/data-access.md`.
5. **Check that new filters and sorts have indexes.** For each new `WHERE`, `JOIN` and `ORDER BY` column find the index in the schema or a migration; in a composite index the equality columns come first, then the sort or range column. On a large table ask for the query plan — `references/data-access.md`.

Then for every outbound call: the timeout value, and `timeout × attempts` smaller than the caller's own timeout (P11) — `references/concurrency-resilience.md`.

## 6. What tools miss — trace input to sink

Scanners and grep match code that is present. Most serious findings are code that is absent or correct only in isolation:

| Tools miss | Why | How you find it |
|---|---|---|
| Missing checks | There is no line to match | Section 2 step 2: demand the line for every entry point |
| Authorization (S8) | A tool does not know who owns a record | For every id in a request, find the owner / tenant condition |
| Business logic | Negative quantity, client-supplied price, a skipped workflow step, a coupon applied twice are all valid syntax | Read section 1's sentence, then ask what the code allows beyond it |
| Races (S14) | Each statement is correct alone | Search for read-then-write on the same row; imagine two requests between the two statements |
| Chains of small issues | Each link is rated Low alone | Ask of every Low: what does it enable? An open redirect on the host used as OAuth `redirect_uri` leaks the authorization code; SSRF plus a reachable `http://169.254.169.254/` is cloud credentials. Rate the chain by its end result and list the links |

**Discipline: no finding without a trace.** Before reporting an injection, path, SSRF or XSS finding, write the path from source to sink with `file:line` at each hop, and look for a guard on the way:

```text
source  routes/export.ts:22     req.query.sort              any signed-in user controls it
hop     services/export.ts:40   buildQuery(filters, sort)   passed through unchanged
sink    repo/orders.ts:88       `... ORDER BY ${sort}`      becomes SQL text (S1)
guard   none: "sort" appears in no schema and no allowlist map; the driver cannot bind identifiers
```

A sink with no attacker-controlled source is not a vulnerability; a source with no dangerous sink is not one either. For a missing-check finding the trace is the list of places you looked: route middleware, the handler, the service, the query.

## 7. Confirming a finding and stating confidence

Answer four questions before a lead becomes a finding.

1. **Is the input attacker-controlled?** Walk back from the sink to a source in section 1's table. A constant, an enum from validated input, or a server-generated id is not.
2. **Does a framework default already mitigate it?** Open this project's configuration and confirm the default is on; do not assume. Common cases:

| Lead | Mitigated by default when | Still a finding when |
|---|---|---|
| XSS in a template | Django templates, Jinja2 under Flask for `.html` / `.htm` / `.xml` / `.xhtml` / `.svg` files, React JSX, Blade `{{ }}`, Rails ERB, Razor, Go `html/template` | An escape bypass from section 3; a bare `jinja2.Environment()` (autoescape is off unless `autoescape=select_autoescape()`); Go `text/template`; data placed in `href`, a `<script>` block or an event attribute |
| SQL injection through an ORM | Values pass through the query builder, or through a tagged template that binds them: Prisma `` $queryRaw`... ${v}` ``, postgres.js `` sql`... ${v}` `` (no parentheses) | Any raw fragment; the same text passed as a plain string (`$queryRawUnsafe(`, `sql.unsafe(`); an identifier (sort, column, table) built from input |
| CSRF | Django `CsrfViewMiddleware`, Rails `ActionController::Base`, Laravel's `web` middleware group, Spring Security (on by default for unsafe methods), ASP.NET Core Razor Pages | `@csrf_exempt`; Spring `csrf.disable()` with session cookies; ASP.NET Core `[IgnoreAntiforgeryToken]`, `.DisableAntiforgery()`, or a cookie-authenticated endpoint that binds JSON; Rails `ActionController::API` or Laravel `api` routes that still authenticate by cookie; Express, FastAPI, Gin and other minimal frameworks (nothing built in) |
| Mass assignment | Rails strong parameters, Laravel `$fillable`, an explicit DTO | `permit!`, `$guarded = []`, the body spread into the entity |

3. **Is the code reachable?** The route is registered, the function has a caller outside tests, the feature flag can be on in production. Unreachable flawed code is Informational ("dead code, delete it").
4. **Is there a guard elsewhere?** Middleware, an API gateway, a database constraint or row-level security count only if you can point to them. A guard outside the repository is an assumption: say so.

State confidence in every finding:

| Confidence | Meaning | Report as |
|---|---|---|
| Confirmed | Reproduced with a test or request, or every hop traced with `file:line` and no guard found | Finding |
| Likely | Traced, but one hop is outside what you could read (gateway, config in another repo) | Finding; name the unread hop |
| Suspected | A shape matched; the trace is incomplete | "Question for the author" — unless the result would be Critical or High, then a finding that names the missing fact |

Never lower the severity because confidence is low: rate it as if true and state the confidence beside it.

## 8. Severity rubric

Severity = how easily it is triggered × how bad the result is. Performance findings are rated by blast radius: an outage under expected load outranks waste.

| Severity | Security: trigger and impact | Security examples | Performance: blast radius and examples |
|---|---|---|---|
| **Critical** | No account, or an account anyone can register, and no other precondition; gives code execution, authentication bypass, cross-tenant or bulk data access, moves money, or discloses a secret or key | Unauthenticated code execution through `pickle.loads` of a request body; SQL injection on a public endpoint; any user reads any tenant's invoices by changing an id; `role` or `is_admin` writable by any user through mass assignment; an admin route with no auth; a live production secret in the repository | Outage or data corruption at the load the system already has: a missing timeout on a call every request makes; an unbounded query on a table that already has millions of rows, on a hot endpoint; a lost update on balances or stock |
| **High** | The same impact, but needs an account someone must grant, a specific role or one victim click; or full impact on one user or record at a time | Stored XSS on a page other users open; SSRF from a feature only staff can use; CSRF on email or password change; path traversal that reads application files; reset tokens that never expire; passwords stored with a fast hash | Fails at foreseeable growth or at peak: N+1 on a main list; a list endpoint with no limit; a client or pool created per request; a blocking call in an async handler |
| **Medium** | Needs unusual conditions or user interaction, or the impact is limited | Stack trace or SQL in an error response; no rate limit on login; open redirect; account enumeration; CSRF on a low-impact action; personal data in logs; reflected XSS behind a strict CSP | Bounded waste users can notice: a missing index on a rarely used report; O(n²) where n is capped at a few hundred; `SELECT *` on a wide table |
| **Low** | Defence in depth; not exploitable alone | Missing `nosniff`; an over-long session lifetime; a verbose `Server` header | Small inefficiency off the hot path |
| **Informational** | No vulnerability | A hardening idea, dead code, a question | An optimisation idea with no measurement behind it |

Adjust by one level, and say why: **raise** when the data is credentials, payment data, health data or identity documents; **lower** when a second, independent control blocks the path and you can cite its `file:line`. Never lower because the service is "internal"; unknown reachability counts as reachable.

Verdict from the findings:

| Verdict | Condition |
|---|---|
| **Do not merge** | Any Critical; or a finding whose fix changes the design rather than a few lines |
| **Merge after fixes** | Any High, or a Medium in code this change adds or modifies |
| **Merge** | Nothing above Low in code this change adds or modifies; Low and Informational listed as notes |

A finding in code the change did not touch is labelled "pre-existing". It affects the verdict only when the change makes it reachable or worse; report it either way if it is High or Critical.
A whole-module review has no pull request: every finding counts as "in the change", and the same three conditions give **Release**, **Release after fixes** or **Do not release**.

## 9. Finding format and worked examples

Seven fields, always in this order. A finding with an empty field is not ready: either fill it or move it to "Questions for the author".

```text
### <n>. <Title: what an attacker or the load can do, in plain words> [(CWE-<id>)]
- **Severity:** Critical | High | Medium | Low | Informational — <reason in one clause>. Confidence: confirmed | likely | suspected.
- **Location:** <path>:<line> (`<function>`). One finding per root cause: list every affected location.
- **What is wrong:** <the code shape, quoting the line> and <the check or bound that is missing>.
- **Why it matters:** <the concrete attack or failure: who sends what, what they get or what breaks, at what load>.
- **Fix:** <code, or the exact API call, written with the project's own helpers and style>.
- **Verify:** <the test or command that fails before the fix and passes after it>.
```

- Title: the consequence ("Any signed-in user can read any account's invoice"), not the category ("IDOR").
- Why it matters: must name an actor and an outcome. If you cannot write that sentence, you have a lead, not a finding.
- Fix: must itself satisfy the 36 rules. A fix that adds the owner check but returns the whole entity creates the next finding.

**Worked example — security**

**1. Any signed-in user can read any account's invoice (CWE-639)**

- **Severity:** Critical — sign-up is open, so anyone can register and read every account's billing data in bulk. Confidence: confirmed (the test under Verify returns 200 on the current code).
- **Location:** `billing/views.py:9` (`invoice_detail`); route `invoices/<int:invoice_id>/` in `proj/urls.py:12`.
- **What is wrong:** the view loads the row by primary key only, `Invoice.objects.get(pk=invoice_id)`. `@login_required` proves who the caller is, not that the invoice belongs to the caller's account. `model_to_dict(invoice)` then returns every editable field, including `customer_address`.
- **Why it matters:** invoice ids are sequential integers. A user of account B requests `/invoices/1/`, `/invoices/2/`, … and receives every other account's invoice numbers, totals and customer addresses.
- **Fix:** put the account condition inside the query and return only the fields the client needs. A foreign id and a missing id both give 404, so the response does not reveal which ids exist.

```python
# BAD (current code): any signed-in caller gets any invoice, with every column
@login_required
def invoice_detail(request, invoice_id: int):
    invoice = Invoice.objects.get(pk=invoice_id)
    return JsonResponse(model_to_dict(invoice))

# GOOD (the fix): the account condition is part of the query; explicit response fields
@require_GET
@login_required
def invoice_detail(request, invoice_id: int):
    invoice = get_object_or_404(
        Invoice.objects.only("id", "number", "total_cents", "issued_at"),
        pk=invoice_id,
        account_id=request.user.account_id,
    )
    return JsonResponse({
        "id": invoice.id,
        "number": invoice.number,
        "total_cents": invoice.total_cents,
        "issued_at": invoice.issued_at.isoformat(),
    })
```

- **Verify:** add this test to `billing/tests.py` and run `python manage.py test billing`. It fails with `200 != 404` before the fix and passes after it.

```python
def test_other_account_gets_404(self):
    self.client.force_login(self.user_b)  # user_b belongs to account B
    response = self.client.get(f"/invoices/{self.invoice_a.pk}/")
    self.assertEqual(response.status_code, 404)
```

**Worked example — performance**

**2. The invoice list runs one extra query per row**

- **Severity:** High — fails at foreseeable growth: the main list costs 1 + n queries, 51 at the page size of 50, on the screen every user opens first. Confidence: confirmed (the test under Verify fails on the current code).
- **Location:** `billing/views.py:31` (`invoice_list`): the lazy attribute `i.customer.name` inside the loop that builds the response.
- **What is wrong:** the queryset loads the invoices without their customers, so each `i.customer` runs its own `SELECT`. No `select_related`, join or batch loads the relation.
- **Why it matters:** every page view sends 51 sequential round trips where one would do. Latency and database load grow with the page size, so this endpoint is the first to time out at peak traffic.
- **Fix:** `Invoice.objects.filter(account_id=request.user.account_id).select_related("customer").only("number", "customer__name").order_by("-id")[:50]` — one joined query, two columns (use `prefetch_related` for a to-many relation).
- **Verify:** the query count must not depend on the number of rows. This test fails before the fix (the count grows by one per row: `6 != 26`) and passes after it.

```python
def test_invoice_list_query_count_does_not_grow(self):
    self.client.force_login(self.user_a)
    self.make_invoices(2)
    with CaptureQueriesContext(connection) as small:  # django.test.utils
        self.client.get("/invoices/")
    self.make_invoices(20)
    with CaptureQueriesContext(connection) as large:
        self.client.get("/invoices/")
    self.assertEqual(len(small), len(large))
```

## 10. Review-document template

Verdict first: the reader decides in ten seconds, then reads as far as needed. Fill every heading; write "none" rather than dropping one.

```text
# Review: <PR title or module> — <YYYY-MM-DD>

**Verdict:** Merge | Merge after fixes | Do not merge        (module review: Release | Release after fixes | Do not release)
**Reviewed:** <files or commit range>. <How: read fully / ran tests / ran a pattern scan / traced N entry points>.
**Summary:** <n> Critical, <n> High, <n> Medium, <n> Low. <One sentence: the main risk and the first thing to fix.>

## Findings            (most severe first; the seven-field format of section 9)
### 1. ...

## Smaller notes        (Low and Informational, one line each: <path>:<line> — <note>. Re-open the line first:
                         a note you have not confirmed in the code is left out)

## Questions for the author   (suspected issues and unclear intent)

## Not reviewed         (files skipped, generated code, infrastructure and runtime config outside the repository,
                         dependency source code, anything not run — and why)
```

"Not reviewed" is mandatory. A review that is silent about its limits reads as a guarantee it cannot give.

## 11. Grep needles per language

`scripts/self_check.py` runs the mechanical tripwires and prints a rule ID per hit (string-built SQL, shell calls, weak hashes and randomness, disabled TLS checks, unsafe deserializers, raw-HTML sinks, hard-coded secrets, calls without timeouts). Run it first: `python3 <skill>/scripts/self_check.py <files-or-directories>`; for a pull request pass the files listed by `git diff --name-only --diff-filter=d <base>...HEAD`. Use the table when Python is unavailable or to sweep a whole repository by hand. Needles are fixed strings (`grep -F`) and none contains a single quote, so each can be passed as `-e '<needle>'`. A fixed string misses spacing and quote variants (`shell = True`, `execute(f'`), so no hit proves nothing; every hit is a lead to trace, not a finding.

| Language | Needles | Rules |
|---|---|---|
| Python | `execute(f"`, `text(f"`, `.raw(`, `.extra(`, `shell=True`, `os.system(`, `eval(`, `pickle.load`, `yaml.load(`, `extractall(`, `mark_safe(`, `verify=False`, `verify_signature`, `hashlib.md5` | S1 S3 S4 S5 S7 S10 |
| JavaScript / TypeScript | `$queryRawUnsafe`, `$executeRawUnsafe`, `child_process`, `eval(`, `new Function(`, `innerHTML`, `dangerouslySetInnerHTML`, `v-html`, `bypassSecurityTrust`, `jwt.decode(`, `rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED`, `Math.random(` | S1 S3 S7 S10 |
| Go | `fmt.Sprintf("SELECT`, `exec.Command("sh"`, `template.HTML(`, `text/template`, `InsecureSkipVerify`, `http.Get(`, `http.DefaultClient`, `io.ReadAll(`, `math/rand` | S1 S3 S10 P5 P11 |
| PHP | `->query("`, `mysqli_query(`, `whereRaw(`, `DB::raw(`, `shell_exec(`, `passthru(`, `system(`, `unserialize(`, `eval(`, `{!!`, `md5(`, `mt_rand(`, `CURLOPT_SSL_VERIFYPEER`, `extract($_` | S1 S2 S3 S4 S10 |
| Java / Kotlin | `createStatement(`, `createNativeQuery(`, `Runtime.getRuntime().exec(`, `ObjectInputStream`, `DefaultTyping`, `DocumentBuilderFactory`, `new Random(`, `getInstance("MD5")`, `permitAll(`, `.csrf(`, `runBlocking`, `rawQuery(`, `execSQL(` | S1 S4 S7 S10 S15 P9 |
| Ruby | `find_by_sql(`, `order(params`, `where("`, `system(`, `Marshal.load`, `YAML.unsafe_load`, `html_safe`, `raw(`, `constantize`, `permit!`, `skip_before_action`, `VERIFY_NONE` | S1 S3 S4 S7 S8 S10 |
| C# | `FromSqlRaw($"`, `ExecuteSqlRaw($"`, `new SqlCommand(`, `Process.Start(`, `BinaryFormatter`, `TypeNameHandling.`, `Html.Raw(`, `new Random(`, `MD5.Create(`, `ServerCertificateCustomValidationCallback`, `[AllowAnonymous]`, `[IgnoreAntiforgeryToken]`, `new HttpClient(`, `.Result` | S1 S3 S4 S7 S10 S15 P8 P9 |
| Rust | `format!("SELECT`, `unsafe`, `Command::new("sh")`, `danger_accept_invalid_certs`, `.unwrap()`, `std::thread::sleep`, `transmute` | S1 S10 S16 S18 P9 |
| C / C++ | `strcpy(`, `strcat(`, `sprintf(`, `gets(`, `scanf(`, `memcpy(`, `alloca(`, `system(`, `popen(`, `rand(` | S1 S10 S18 |
| Swift | `NSPredicate(format:`, `sqlite3_exec(`, `try!`, `as!`, `NSAllowsArbitraryLoads`, `UserDefaults`, `evaluateJavaScript(`, `loadHTMLString(` | S1 S3 S10 S11 S16 |
| Dart / Flutter | `rawQuery(`, `rawInsert(`, `rawUpdate(`, `rawDelete(`, `Process.run(`, `badCertificateCallback`, `SharedPreferences`, `Random()` | S1 S10 S11 |
| Elixir | `Code.eval_string`, `binary_to_term(`, `String.to_atom(`, `:os.cmd(`, `System.shell(`, `raw(`, `Repo.query(` | S1 S3 S4 S13 |
| Shell | `eval `, `rm -rf $`, `curl -k`, `--insecure`, `chmod 777`. No needle, read for: a download piped into `sh` or `bash`, an unquoted `$var` (`shellcheck` reports it as SC2086), a script with no `set -euo pipefail` | S1 S10 S16 S17 S19 |
| SQL | `EXECUTE `, `EXEC(`, `sp_executesql`, `SECURITY DEFINER`, `GRANT ALL`, `SELECT *`. No needle, read for: a dynamic statement built by string concatenation, a `LIKE` pattern that starts with `%` | S1 S19 P6 P7 |

```bash
# Fixed-string sweep for one language: one -e per needle (ripgrep: rg -n -F -g '*.py' -e ...)
grep -rnF --include='*.py' --exclude-dir={.git,node_modules,vendor,.venv} -e 'shell=True' -e 'pickle.load' -e 'yaml.load(' -e 'verify=False' .

# Regex form (-E) when spacing or the quote character may vary
grep -rnE --include='*.py' --exclude-dir={.git,node_modules,vendor,.venv} -e 'shell *= *True' -e 'execute\(f[^a-z]' .

# Cross-language regex sweep, one pattern per line. ripgrep skips ignored and hidden files itself: rg -n -i -f - .
# SQL text with interpolation or concatenation (S1), SQL built by a format call (S1), an ActiveRecord
# string with #{} (S1), a secret literal (S11), a security step left as a comment (S7, S8, S2).
# Each pattern sees one line: a query split over several lines is missed.
grep -rnEi --exclude-dir={.git,node_modules,vendor,.venv} -f - . <<'EOF'
(SELECT |INSERT INTO |UPDATE |DELETE FROM |WHERE |ORDER BY ).*(\$\{|\$[A-Za-z_]|#\{|\{[A-Za-z_.]*\}|["'] *%|["'] *\+)
(Sprintf|format!|String\.format)\(.*(SELECT |INSERT INTO |UPDATE |DELETE FROM |WHERE |ORDER BY )
\.(where|order|group|having|joins|select|pluck)\(["'].*#\{
(passw(or)?d|secret|api_?key|token|private_?key)["']? *[:=] *["'][^"' ]{8,}["']
(TODO|FIXME|HACK|XXX).*(auth|permission|valid|sanitiz|escap|csrf|secur)
EOF
```

**A clean scan is not a review.** Grep finds dangerous calls that exist. It cannot find the owner check that was never written, the missing `LIMIT`, the race, or the N+1 — the findings that sections 2–7 exist for.

## 12. Reviewing tests

| Question | Finding when |
|---|---|
| Is there a hostile case for each new entry point? | Only the success path is tested: no wrong owner, no missing session, no malformed, oversized or duplicate input |
| Does the hostile test assert the denial? | It checks only "no exception", or the status but not that state is unchanged (row still there, balance equal, nothing sent) |
| Would a test fail if the check were deleted? | Mentally delete the guard line; no test turns red → "untested control", Medium |
| Does the test enter through the real entry point? | It calls the service function directly, so authentication and validation middleware never run |
| Is the control mocked away? | The authorization function, the transaction or the clock check is stubbed to succeed |
| Is a race tested where money, stock or bookings change? | No test sends two concurrent requests and asserts exactly one success — `references/concurrency-resilience.md` |
| Is a performance claim backed? | No query-count assertion, benchmark or before / after number — `references/verification.md` |
| Did the diff disable tests? | New `skip`, `xit`, `.only`, `@Disabled`, `@Ignore`, `t.Skip()`, `#[ignore]`, or a deleted test with no stated reason |

```python
# BAD: only the owner's success is tested; deleting the ownership check fails no test
def test_owner_can_delete(self):
    self.client.force_login(self.owner)
    self.assertEqual(self.client.delete(f"/documents/{self.doc.pk}/").status_code, 204)

# GOOD: the hostile case asserts the denial and that nothing changed
def test_other_user_cannot_delete(self):
    self.client.force_login(self.other_user)
    response = self.client.delete(f"/documents/{self.doc.pk}/")
    self.assertEqual(response.status_code, 404)
    self.assertTrue(Document.objects.filter(pk=self.doc.pk).exists())
```

Test files are code under review too: no real secrets or production data in fixtures (S11).

## 13. Reviewing dependency and configuration changes

These hunks are short and get skimmed; they change what runs in production. Commands and tools are in `references/supply-chain-deploy.md`.

| Change in the diff | Check | Rule |
|---|---|---|
| New dependency | The exact name exists in the registry and is the well-known package, not a near-miss spelling; the registry does not mark it deprecated and its repository is not archived; the standard library or an existing dependency cannot do the job; the ecosystem's audit command is clean; an install-time script (npm `postinstall`, `setup.py`, `build.rs`) is read before it runs | S17 |
| Version bump | Changelog read for breaking and security changes; a major bump has matching code changes; manifest and lockfile changed together | S17 |
| Lockfile changed alone, or a `resolved` URL outside the normal registry, or a git / URL dependency | Ask why; a finding until explained | S17 |
| CI workflow | Third-party actions pinned to a commit SHA; no `pull_request_target` workflow that checks out and runs the pull request's code; `permissions:` reduced to what the job needs; no `${{ github.event.* }}` value (PR title, branch name, comment body) expanded inside a `run:` script — pass it through `env:`; no secret echoed in a `run:` step | S1 S11 S17 S19 |
| Dockerfile | Base image pinned; a non-root `USER`; no secret in `ARG`, `ENV` or a copied `.env`; production start command, not a dev server | S11 S19 P14 |
| Config or env template | Debug off; CORS origins and allowed hosts listed, not `*`; cookie flags `Secure`, `HttpOnly`, `SameSite`; TLS verification on; no real secret as a default value | S11 S15 S19 |
| Migration | The index for the new query is included; adding an index or a `NOT NULL` column does not lock a large table for the whole build (PostgreSQL: `CREATE INDEX CONCURRENTLY`); old application code still works against the new schema during deploy — `references/data-access.md` | P7 |
| Permissions and infrastructure | No wildcard IAM action or resource; no public bucket; no admin port open to `0.0.0.0/0`; database grants limited to the tables used | S19 |

## 14. Review manners

- **Specific:** every comment names `file:line` and the code shape; never "consider improving security here".
- **Prioritized:** verdict and the most severe finding first; style remarks last or not at all — a Critical buried under ten nits gets missed.
- **With the fix:** show the corrected code or the exact API, and say which rule it restores, so the author can catch the next one alone.

## Checklist

- [ ] The change's purpose is written in one sentence, and every hunk is explained by it or reported.
- [ ] Every entry point is listed with the line that authenticates it and the line that authorizes the record (S7, S8), or the absence is a finding.
- [ ] Every id, path, URL, sort name and filter taken from outside was traced to its sink (S1, S5, S6, S8).
- [ ] Queries per request are counted as a formula in n; every loop has a named bound (P2, P6).
- [ ] Every list, read and body has a limit; every outbound call has a timeout and a bounded retry (S13, P5, P7, P11).
- [ ] Every check-then-act on money, stock or quota is atomic and idempotent, or reported (S14).
- [ ] Every finding has all seven fields in order, a severity from the rubric, a confidence, and a fix that itself satisfies the rules.
- [ ] Each lead was confirmed: attacker-controlled input, no framework default or other guard, reachable code. Every cited `file:line` was re-opened and shows the quoted code.
- [ ] Tests were reviewed: a hostile case exists and asserts the denial and the unchanged state.
- [ ] Dependency, CI, Docker, config and migration hunks were read line by line (S17, S19).
- [ ] `scripts/self_check.py` was run, and the report does not present its clean result as the review.
- [ ] The document starts with the verdict, orders findings by severity, and ends with "Not reviewed".
