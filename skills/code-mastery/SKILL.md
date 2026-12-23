---
name: code-mastery
description: Security, speed and architecture work on code that is risky to get wrong, in any mainstream language (Rust, JS/TS, Go, PHP, Java, Python, Ruby, C#, C/C++, SQL and more). Use before writing or changing code that adds a route, webhook, job or command; touches login, sessions, tokens, passwords or permissions; changes money, stock, bookings or quotas; uses outside input as a file path or upload, a URL to fetch, a shell command, query text, or data to parse or import; changes transactions, locks, queues, caches or migrations; handles large data or slow, memory-hungry code; or touches crypto, secrets, dependencies, containers, CI or an LLM call - even when the user never mentions security or performance. Also for code review and architecture or framework choice (MVC, Clean, DDD, microservices). Not needed for renames, comments, copy text, styling, docs, tests, or small fixes and refactors that touch none of these. Thai - "ทำ API", "ล็อกอิน", "อัปโหลดไฟล์", "โอนเงิน", "รีวิวโค้ด", "โค้ดช้า", "ออกแบบ architecture".
---

# Code Mastery

Production code has to be **correct, secure, and fast enough — in that order, and with proof**. The failures that hurt are rarely exotic: an ownership check nobody wrote, a query assembled from a string, a table loaded whole into memory, a network call with no timeout, a "tested" that was never run. They happen because a requirement the user never stated was never asked about.

This skill does the asking. It gives you a six-step procedure, 36 numbered rules (S1–S20 security, P1–P16 performance), and reference files you open only when the task needs them. The job is sized first, so that an ordinary change costs little and a risky one gets the whole procedure. Reply in the user's language (Thai if they wrote Thai); keep code, identifiers and commands in English. The rule IDs are for your own checking and for this skill's files. What you hand to the user (report, review, design document, code comments) says the thing in plain words, without rule IDs, playbook numbers or the names of this skill's files: the reader has never seen them.

Paths below are relative to this skill's folder (the one that contains this file). Use its absolute path when you run a script.

## Size the job first

How much of the procedure a change needs depends on what it touches, not on how many lines it is. Size it before you read any reference file, and again whenever the work grows.

| The change | Path |
|---|---|
| Rename, comment, copy text, formatting | **Trivial**: fit the project's style, run its formatter, linter and tests (step 5c), one-line report |
| Touches none of the risk triggers below: a bug fix in existing logic, a field added to an existing form or endpoint, a refactor, a command-line option, a UI adjustment, tests | **Light**: the short path below |
| Touches a risk trigger | **Full**: all six steps of the procedure. When `references/playbooks.md` has the feature, that playbook and hostile-input tests are mandatory |
| Review of existing code | Steps 1–3, then `references/review-checklist.md` instead of 4–6. Each finding, small notes included: severity · `file:line` · what is wrong · what an attacker or a load spike can do with it · the fix. A remark you cannot locate or have not re-checked in the code is left out |
| Architecture or framework advice | Steps 1 and 3, then the architecture files; answer with a recommendation, alternatives and trade-offs |

**Risk triggers.** The change is Full when it adds or alters any of these:

1. **A new way in**: a route, webhook, queue consumer, scheduled job or public command.
2. **Identity and access**: login, sessions, tokens, passwords, roles, permissions, tenant or owner checks.
3. **Money, stock, bookings, quotas**, or any other state change that must not happen twice or half-way.
4. **Outside data used as** a file path or uploaded file, a URL or host to call, a shell command, query text (sort and filter names included), template source, or something to parse or deserialize (import, archive, XML, YAML).
5. **Shared machinery**: transactions, locks, queues, retries, caches, background jobs, schema migrations, code that runs concurrently.
6. **Scale**: the request mentions large data, speed, memory, export, import or batch.
7. **The platform**: cryptography, secrets, dependencies, containers, CI, deployment, or a call to an LLM.

Not sure whether a trigger applies? Then it applies.

### The light path

The 36 rules of step 4 apply in full. What shrinks is the reading and the paperwork.

1. **Orient.** Read the manifest and the two or three files next to your change, and copy how they validate, query, escape, handle errors and test. Run `detect_stack.py` (step 1) only when you cannot tell how the project runs its tests.
2. **Read no reference file up front.** When a rule applies and you are not sure of the exact API or trap in this language, look it up instead of guessing: list the headings of `references/lang/<language>.md` (`grep -n '^#' <file>`) and read only the part you need.
3. **Sketch in your head**: what comes from outside, who may call this, how big it can get. An answer that names a risk trigger moves the change to the full path.
4. **Write** the smallest change that fully meets the need, to the rules of step 4, the way the neighbouring code does it.
5. **Check.** Add a test for the change and one for an edge or bad input. Run the tripwire scan on what you changed (step 5a) together with the project's tests and its linter or type-checker, in one command where you can, and read the output. Then answer four questions from the code:
   - Is every value that comes from outside validated and bounded, and are only named fields written?
   - Does data reach every query, command, path and page as a parameter or through the project's escaping, never by string building?
   - Is nothing new unbounded: no query or network call inside a loop over data that can grow, no whole-table or whole-file load?
   - Does every failure have a decided outcome, with nothing internal sent to the client?

   A "no" is fixed now. A "not sure" means the change is not light: take the full path from step 2.
6. **Report** in three to five lines of plain prose, without headings: what changed and where · each command you ran and its result as printed · every choice the request left open, and anything you did not run. A security or performance decision, when you made one, gets one sentence. The rules for claims in step 6 apply.

## The procedure

These six steps are the full path: follow them in order for every change that touches a risk trigger. The light path is the same six steps in short form and points back to them.

### 1. Orient — learn the stack before typing

If there is a project on disk, run:

```bash
python3 <skill>/scripts/detect_stack.py <project-dir>
```

It reports the languages, frameworks and versions in use, the project's own build / test / lint / audit commands, the architecture style it recognizes, and **which reference files to read for this project**. Exit code 1 means it ran and found something to act on (see `Warnings:`), not that it failed. A command marked `(default, not defined by the project)` is a convention to try; the others name the file that defines them. No project yet, or no Python? Use the tables in step 2.

Then fit in. The project's language version, framework, libraries, layering, naming and test style outrank your preferences. Read two or three neighbouring files and copy how they validate input, check permissions, query the database and report errors. Reuse the project's helpers (auth middleware, CSRF check, query builder, error type) instead of writing parallel ones. Add a dependency, raise a version or introduce a new pattern only when the task needs it, and say so in the report.

### 2. Read what the task needs — and only that

Always read `references/lang/<language>.md` for the language you are writing (list at the end of this file). Then add files by what the code touches:

| The code… | Read |
|---|---|
| receives requests: API route, webhook, upload, download, GraphQL, WebSocket | `references/api-design.md` |
| talks to a database, ORM or cache | `references/data-access.md` |
| handles login, sessions, tokens, passwords, roles, tenants | `references/auth-identity.md` |
| touches files, outbound URLs, crypto, secrets, parsers, templates | `references/security.md` |
| must be fast, handles large data, or the user says slow / memory / scale | `references/performance.md` |
| runs concurrently, retries, queues, locks, or moves money / stock / bookings | `references/concurrency-resilience.md` |
| renders UI in a browser or mobile app | `references/client-side.md` |
| calls an LLM or builds an agent | `references/llm-apps.md` |
| adds dependencies, Docker, CI, config or deployment | `references/supply-chain-deploy.md` |

And by the kind of task:

| Task | Read |
|---|---|
| Build a common feature: list/search, login, password reset, upload, export, import, fetch a URL, webhook, payment/transfer/booking, background job, cache, rate limit, multi-tenant access | `references/playbooks.md` — find the feature and satisfy every line |
| New project, "which architecture / framework", restructure | `references/architecture.md`, then `references/frameworks.md`, then `references/architecture-layouts.md` |
| Review, audit, "is this safe?" | `references/review-checklist.md` |
| "Too slow", out of memory, optimize | `references/performance.md` (+ `references/data-access.md` when a database is involved) |
| Write tests, benchmark, prove a claim | `references/verification.md` |

A typical task needs the language file plus one or two others. Do not load everything. Open one file per call with your file-reading tool: a reference file is about 450 lines and fits in one read, while several files printed by one shell command (`cat a.md b.md`) come back cut off and cost a second read. Every file starts with a contents list; for a small change, read the sections that match the task.

### 3. Sketch the threats and the load

Before writing, answer six questions — a few lines of notes, or in your head for a tiny change. Whatever you cannot answer, look up in the code or state as an assumption.

1. **What comes from outside?** Request fields, headers, cookies, uploaded files, URLs, third-party responses, rows other users wrote, LLM output. All of it is hostile until validated.
2. **Who is calling, and what may they touch?** Name the line where identity is established and the line where *this caller's right to this object* is checked.
3. **What is the worst a hostile or careless caller can do here?** Read or change someone else's data, run code or queries, reach internal hosts, exhaust memory / CPU / disk, do it twice, do it half-way.
4. **How big can it get?** Rows, bytes, items per request, requests per second, concurrent callers. Unknown means "much larger than the test data".
5. **What does one request cost, and what if a dependency is slow or down?** Count the queries and network calls per item; decide the timeout and the failure behaviour.
6. **What did the request leave open?** What empty or missing input means, who else may call, what a failure half-way leaves behind, which limits apply. Choose the safer reading and keep it for the report as an assumption. A feature narrowed or widened without a word is a bug the user finds in production.

If the feature is a common one, `references/playbooks.md` has already answered these: treat its list as the definition of done.

### 4. Write to the rules

These 36 rules are the baseline for every task, whether or not the user asked for security or speed. Each has a section with the same ID in `references/security.md` or `references/performance.md`, and every language file maps the IDs to that language's exact APIs.

**Security**

| ID | Rule |
|---|---|
| | *Input and output* |
| S1 | **Injection.** Data never becomes code: parameterized queries and commands; table / column / sort names only from an allowlist; no shell, no `eval`. |
| S2 | **Validate at the boundary.** Schema-validate every external input (type, length, range, format, allowed values); reject unknown fields; cap sizes. |
| S3 | **Encode for the sink.** HTML, attribute, JS, URL, CSV, log and header contexts each need their own escaping; keep auto-escaping on; never mark user data "safe". |
| S4 | **Parsers and deserialization.** No native object deserializers on untrusted data; safe YAML / XML modes (no XXE); limit depth and size. |
| S5 | **Files and paths.** Never use a client filename in a path; resolve and verify it stays inside the base directory; detect type from content; store outside the web root; limit size; extract archives safely. |
| S6 | **Outbound requests (SSRF).** Allowlist scheme and host; after DNS resolution block private, loopback, link-local and metadata addresses, on every redirect; connect to the address you checked; time out and cap the response. |
| | *Identity and access* |
| S7 | **Authenticate every non-public entry point.** Deny by default; use the framework's vetted mechanism; verify tokens completely (signature, pinned algorithm, expiry, audience, issuer); secure cookie flags. |
| S8 | **Authorize every object and action, on the server.** Check this caller's right to this record on each request; scope queries by owner / tenant; allowlist writable and readable fields. |
| S9 | **Credentials and recovery.** Argon2id / bcrypt / scrypt via a library; reset and invite tokens from a CSPRNG, stored hashed, short-lived, single-use; identical responses for known and unknown accounts; throttle; invalidate sessions on credential change. |
| | *Secrets, crypto, data* |
| S10 | **Cryptography.** Vetted high-level libraries only; authenticated encryption with unique nonces; TLS verification always on; CSPRNG for anything unguessable; constant-time comparison of secrets; no MD5 / SHA-1 / ECB / static IV / home-made schemes. |
| S11 | **Secrets.** Never in code, repo, logs, URLs, error messages or client bundles; load from environment or a secret manager; least-privilege credentials. |
| S12 | **Data protection.** Return and store only the fields needed (DTOs, not entities); protect sensitive data in transit and at rest; mask personal data in logs; keep tenants and users apart in caches, queues and files. |
| | *Abuse and integrity* |
| S13 | **Resource limits.** Rate-limit authentication and expensive endpoints; cap body size, page size, collection length, nesting depth and run time; no catastrophic regex; bounded queues and concurrency. |
| S14 | **Atomic state changes.** Check-and-act inside a transaction, row lock, unique constraint or conditional update; idempotency keys for anything a client may retry; enforce price, quantity and state on the server; exact types for money. |
| S15 | **Browser-facing protections.** CSRF defence for cookie-authenticated state changes; strict CORS allowlist; security headers (CSP, HSTS, nosniff, frame-ancestors); redirect targets from an allowlist. |
| | *Platform and process* |
| S16 | **Fail safely.** Handle errors at the boundary; send clients a generic message and a correlation id, never stack traces, SQL or paths; log security events without secrets; when a check errors, deny. |
| S17 | **Supply chain.** Add a dependency only when needed; confirm the exact package name exists and is the well-known one; pin with a lockfile; run the ecosystem's audit; stay on supported versions. |
| S18 | **Memory and unsafe code.** In C / C++ / `unsafe` / FFI: bounds and overflow checks, one clear owner, no use after free; smallest possible unsafe surface with written invariants; sanitizers and fuzzing. |
| S19 | **Secure defaults, least privilege.** Debug off; non-root; minimal database grants and token scopes; private by default; no default credentials; admin surfaces not public. |
| S20 | **AI / LLM features.** Model output and retrieved content are untrusted input; no secrets in prompts; least-privilege tools with confirmation for destructive actions; validate structured output; cap cost and rate. |

**Performance**

| ID | Rule |
|---|---|
| | *Method* |
| P1 | **Measure first.** Name the metric and target, record a baseline, profile to find the bottleneck, change one thing, measure again. Without a measurement say "expected", never "faster". |
| P2 | **Fix the algorithm before the constant.** Know n. Remove O(n²) scans, repeated sorting and list lookups inside loops; use maps, sets, heaps and indexes. |
| | *Memory and CPU* |
| P3 | **Right data structures.** Contiguous and presized collections, correct numeric types, no needless copies, clones or boxing. |
| P4 | **Fewer allocations on hot paths.** Reuse buffers, build strings with builders, skip intermediate collections, borrow instead of copy. |
| P5 | **Stream and bound.** Process large inputs and outputs in chunks; never load an unbounded file, result set or body into memory; respect backpressure. |
| | *I/O and data* |
| P6 | **Batch, don't chat.** No N+1: eager-load, join, batch with IN, or use a data loader; bulk writes; fetch only the columns needed. |
| P7 | **Database discipline.** Indexes that match filters and sort order; read the query plan; keyset pagination for deep pages; always a LIMIT; short transactions; a deliberately sized pool. |
| P8 | **Network efficiency.** Reuse clients and connections; compress; paginate and select fields; use HTTP caching (ETag, Cache-Control, CDN). |
| | *Concurrency and resilience* |
| P9 | **Match concurrency to the workload.** Non-blocking I/O for waiting, parallel workers for computing; never block an event loop or async executor; bound fan-out with a pool or semaphore. |
| P10 | **Minimize contention.** Short critical sections; no lock held across I/O or `await`; shard or use atomics only when measured. |
| P11 | **Timeouts and budgets everywhere.** Every network and database call has a timeout; propagate cancellation; retry only idempotent operations, with backoff, jitter and a cap. |
| | *Work avoidance* |
| P12 | **Cache deliberately.** Only stable, expensive results; define the key (including user / tenant), TTL, size bound, invalidation and stampede protection. |
| P13 | **Do less on the request path.** Move slow work to background jobs; precompute; load lazily; exit early; do not parse, serialize or validate twice. |
| | *Platform* |
| P14 | **Build and runtime settings.** Optimized / release builds, production mode, and GC / heap / thread-pool / worker settings that match the container limits. |
| P15 | **Client-side performance.** Ship less code, optimize images and fonts, avoid layout thrash and needless re-renders, virtualize long lists; watch LCP, INP and CLS. |
| P16 | **Observable and safe.** Time the I/O, log slow queries, keep a benchmark for the hot path; never buy speed by dropping validation, authorization or correctness. |

While writing:

- **Make the smallest change that fully meets the need**, in the project's own style. What protects *this* feature (validation, the ownership check, limits, cleanup) is built now. What changes the *project* (a new dependency, a migrations folder where there is none, global middleware, a new tool) goes into the report as a proposal with the exact statement or snippet, and is built only when the feature would be unsafe without it — then in the smallest form, with what the project already has.
- **A rule or playbook line that applies to this feature is part of this feature.** Implement it in this change. "Suggested follow-up" is only for what the user declined or what needs infrastructure that does not exist, and then it is a named gap under risks, not a nice-to-have. A password reset that leaves the old sessions signed in has not reset anything; an upload stored without re-encoding and a pixel limit is not a finished upload.
- **Decide every failure path.** Malformed input gets a 4xx. A slow or dead dependency gets a timeout and a 503 / 504, decided before the response has started. When step two fails after step one succeeded, roll back or clean up (the stored file, the reserved stock, the half-written batch).
- **No placeholder for anything security-relevant.** A `// TODO: check permissions` is a vulnerability with a comment on it.

### 5. Check your own work

Do all three before saying the work is done.

**a. Tripwires.** Run one of these from the project root:

```bash
python3 <skill>/scripts/self_check.py <files-or-directories-you-changed>
python3 <skill>/scripts/self_check.py --changed    # git: only the lines you changed, new files included
```

After you have committed, use `--changed --base main` (the branch you started from). It flags mechanical mistakes: string-built SQL, shell calls, weak hashes and randomness, disabled TLS checks, unsafe deserializers, raw-HTML sinks, hard-coded secrets, calls without timeouts. Each hit gives `file:line`, a rule ID, the fix and the reference to read.

- **FIX** is wrong nearly every time. Change the code, then run the command again until no FIX is left (exit code 0).
- **CHECK** is a suspicious shape. Open the line and decide: fix it, or say in your report in one sentence why it is safe here.
- **IN TESTS** is listed but not counted. A real credential in a test is still a leak: remove it.
- **Note** lines name what was not scanned (a file limit, another directory). Scan that part separately when you changed it.

Suppress a hit only when you have shown that it is wrong: put `code-mastery: ignore[S1] reason` in a comment on that line, or alone on the line above. The reason is required. Never suppress to get a clean run, and list every suppression in the report.

The tool matches known-bad shapes in one file at a time; it does not follow data between files. "No tripwire fired" is not proof: authorization, races, limits and business logic are caught only by the gate below. Exit code 2 means that the tool did not do its job (wrong path, not a git repository, unreadable file): fix the command, do not report it as clean.

**b. The gate.** For each line, point to the code (`file:line`) that makes it true, or write "n/a — reason". "I think so" counts as no. The gate is your own check: its table does not go into the report.

1. Every external input is validated and size-bounded. (S2, S13)
2. Every query, command and template receives data as parameters, never by string building — including sort and filter names. (S1, S3)
3. Every entry point authenticates, and every record it reads or changes is checked against *this* caller. (S7, S8)
4. No secret, token or personal data is hard-coded, logged or returned to the client. (S11, S12, S16)
5. Every state change that must not happen twice or half-way is atomic and idempotent. (S14)
6. Nothing is unbounded: no missing LIMIT, no whole-file or whole-table load, no unlimited fan-out or body size, and a cap on how many expensive requests (large uploads, exports, outbound fetches) run at once, with 429 / 503 beyond it. (P5, P7, P9, S13)
7. No query or network call sits inside a loop over data that can grow; no O(n²) over such data. (P2, P6)
8. Every outbound call has a timeout; retries are bounded and only on idempotent operations. (P11, S6)
9. Every failure has a decided outcome: bad input a 4xx, a slow or dead dependency a timeout and a 503 / 504, a half-finished operation rolled back or cleaned up; nothing swallowed, nothing internal sent to the client. (S16, P11)
10. There is a test for the main path and at least one for a hostile or failing input (wrong owner, malformed, oversized, duplicate, timeout). A change that must keep behaviour (an optimization, a refactor) leaves a test in the project that compares the new output with the old on fixed inputs. A project without a test setup is not a reason to skip the test: use the runtime's built-in runner (`node --test`, `python -m unittest`, `go test`, `cargo test`) and say so.

**c. Real checks.** Run the project's own commands — formatter, linter / type-checker, tests, dependency audit (listed by `detect_stack.py` and in the language file's *Verify* section) — and read their output. Run the new code at least once against hostile input, not only the tests you wrote for it.

If a toolchain or a database seems to be missing, look before giving up: `command -v <tool>`, version managers (`mise`, `asdf`, `sdkman`, `rbenv`, `pyenv`, `nvm`), Homebrew (`ls /opt/homebrew/opt`), and `docker run --rm` for a throwaway database or a newer runtime. Only then write "could not run: looked for X, Y, Z" and give the user the exact command.

Work in a scratch copy or clean up afterwards: no dependency folder, build output, container or scratch file stays behind.

### 6. Report with evidence

On the full path, end with this shape, sized to the task. Fill every heading; a heading with nothing to say gets the one word "none", not a paragraph. Write it for a developer who has never seen this skill: one line per decision, no rule IDs, no checklist table, nothing the code already says.

```markdown
**Changed** — what and where (files).
**Security** — the decisions that matter, in plain words: what is validated, where authorization happens, what is limited.
**Performance** — complexity and expected scale; "measured: <numbers>" or "not measured".
**Verified** — each command actually run and its result. Name a check by what it does ("pattern scan of the changed files: no findings"), not by this skill's script names.
**Not verified / assumptions / risks** — what was not run, what you assumed, what remains open.
```

The report is a set of claims, and the user will act on them:

- **"Tested", "secure", "works", "faster" need a run behind them**, in this session. An honest "not compiled — no JDK found (looked in PATH, sdkman, Homebrew)" is worth more than a confident guess, and it tells the user what to check.
- **Write "Verified" from the terminal, not from memory.** After your last edit, run the final checks once more and copy their summary lines as printed: test counts, timings, sizes, the fields a live call returned. A figure typed from memory is how a true report becomes a false one.
- **A number comes with its conditions**: input size, which run, the range rather than the best case. "Memory stays flat" needs a memory measurement.
- **"All" and "every" need a count**: "6 of the 6 sort keys", not "every combination".
- **Everything you added beyond the request is listed under Changed**: a lockfile, a migration, a config key, a dependency.
- **Every interpretation you chose (question 6) is listed under assumptions**, where the user can overrule it.

## Architecture and frameworks in one table

Never restructure an existing project unasked — fit into the style it already has. For a new project, or when asked:

| Situation | Start with |
|---|---|
| CRUD-heavy web app, small team, speed of delivery matters | A full-stack **MVC** framework (Rails, Laravel, Django, ASP.NET Core, Spring MVC, Phoenix, AdonisJS): ORM, auth, CSRF and migrations come built in |
| Small service or API with little business logic | **Layered** (handler → service → repository) on a minimal framework |
| Long-lived product, real business rules, several integrations | **Modular monolith**; inside the modules that carry the rules use **Clean / Hexagonal** (domain and use cases depend on nothing, adapters depend inward) |
| Teams collide in shared layers; features change independently | **Vertical slices** (one folder per feature) |
| Reads and writes differ sharply in shape or volume | **CQRS** (separate read models); event sourcing only when history itself is a requirement |
| Several teams need independent deploy and scaling, and boundaries are proven | **Microservices** — never as a starting point for a small team |
| Spiky, event-triggered or glue workloads | **Serverless / event-driven** functions |

When unsure: a modular monolith, layered inside each module, with Clean / Hexagonal boundaries only where the domain logic lives. Reasons, trade-offs and the questions to ask are in `references/architecture.md`; concrete folder trees in `references/architecture-layouts.md`; framework choices per language and style in `references/frameworks.md`.

## When rules collide

Correct, then secure, then clear, then fast. A *measured* performance requirement may cost some clarity. Nothing overrides a security rule silently: if one cannot be met (legacy constraint, missing infrastructure, the user declined), do the safest available thing and name the gap under "risks" in the report.

## Thoughts that precede incidents

| Thought | Reality |
|---|---|
| "It's an internal endpoint." | Internal networks are where attackers arrive after the first foothold. Authenticate and authorize it. |
| "The frontend already validates this." | Attackers do not use your frontend. Validate on the server. |
| "It's a prototype — nobody asked for security." | Prototypes ship. S1–S20 are the baseline; if you must skip one, say which. |
| "The ORM prevents injection." | Until the first raw fragment, dynamic `ORDER BY` or `whereRaw`. Check each one. |
| "The table is small." | In the test database. Bound it anyway. |
| "A timeout complicates the code." | A missing timeout turns a slow dependency into your outage. |
| "That is premature optimization." | Removing an N+1 or an O(n²) over growing data is correctness under load. Micro-tuning without a profile is the premature part. |
| "It's a small change, the light path will do." | Size is what the change touches, not its line count. One new route, one raw query or one file path from outside is the full path. |
| "I'll add tests later." / "It should work." | A hostile-input test takes minutes now. Run it, or say you did not. |
| "I'll mention it as a follow-up." | If a rule or playbook line applies, it belongs to the feature. Deferring the session invalidation, the size limit or the ownership check ships the hole. |
| "There is no toolchain / database here." | Did you look? A version manager, Homebrew or Docker is usually one command away. Code that stays unrun is unverified; say so. |

## Working honestly

- **Do not invent APIs, flags, package names or versions.** Check the project's lockfile, `--help`, the docs, or compile a three-line probe. A guessed package name is a supply-chain risk (S17), not a typo.
- **Version tables in the references carry a "checked" date.** The project's manifest is the truth for that project; when it is older or newer than the reference, follow the project and confirm the API exists there.
- **A language without a file here** (Scala, Zig, Lua, R, Perl…): apply the 36 rules, borrow from the nearest relative's file (JVM → `java.md`, systems → `c-cpp.md` or `rust.md`), and say that you did.
- **Use deeper skills when they are installed.** This skill sets the bar and the procedure; a specialist skill for the language, for SQL tuning or for a full vulnerability audit of an existing system adds depth. Use both.
- **Reviews lead with severity and location; fixes show the code.** State the impact of every finding, not only its name ("SQL injection" is a label; "any signed-in user can read every tenant's documents through `q`" is a finding). Re-read the cited lines before you write a finding: one false finding costs the trust the true ones earned. Say what you built or ran, or that you ran nothing.

## Reference map

| File | Read when |
|---|---|
| `references/playbooks.md` | Building a common feature — each playbook is that feature's definition of done |
| `references/security.md` | S1–S20 in depth: injection, validation, encoding, parsers, files, SSRF, crypto, secrets, limits, error handling |
| `references/auth-identity.md` | Sessions, cookies, JWT, OAuth / OIDC, API keys, MFA, password storage and reset, roles, multi-tenancy |
| `references/performance.md` | P1–P16 in depth: measuring, complexity, memory, caching, capacity arithmetic |
| `references/concurrency-resilience.md` | Races, transactions and locks, idempotency, queues, retries, timeouts, backpressure, rate limiting |
| `references/data-access.md` | Safe query building, ORMs and N+1, indexes, pagination, migrations, pools, tenant scoping |
| `references/api-design.md` | HTTP / REST, GraphQL, gRPC, WebSocket, webhooks, uploads: validation, limits, errors, caching |
| `references/architecture.md` | Choosing an architecture: patterns, when to use each, trade-offs, evolution |
| `references/architecture-layouts.md` | Folder trees and dependency rules for MVC, layered, Clean / Hexagonal, vertical slice, modular monolith, CQRS |
| `references/frameworks.md` | Framework and library choices per language and style, with their secure defaults |
| `references/client-side.md` | Browser and mobile: XSS, CSP, token storage, Core Web Vitals, rendering strategy, bundle size |
| `references/llm-apps.md` | LLM features and agents: prompt injection, tool permissions, output handling, cost and latency |
| `references/supply-chain-deploy.md` | Dependencies, lockfiles, secrets management, containers, CI, configuration, deployment |
| `references/verification.md` | Tests, fuzzing, static analysis, benchmarks, profilers, load tests — how to prove a claim |
| `references/review-checklist.md` | Reviewing code: reading order, what to look for, severity, finding format |
| `references/lang/rust.md` · `javascript-typescript.md` · `go.md` · `php.md` · `java.md` · `kotlin.md` · `python.md` · `ruby.md` · `csharp.md` · `swift.md` · `c-cpp.md` · `dart-flutter.md` · `elixir.md` · `shell.md` | For the language being written (the whole file on the full path, the part you need on the light path): its S / P rule table with exact APIs, traps with bad → good code, frameworks, project layouts, and the commands that verify the work |
