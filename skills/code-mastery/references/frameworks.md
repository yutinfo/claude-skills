# Frameworks and libraries — what to choose, what to switch on

Read this when you start a project, are asked "which framework / library", or adopt a framework the project did not have.
In an existing project the manifest has already decided: use this file only for *Switch these on* and *Exact settings per framework*.

## Contents

- [How to read the tables](#how-to-read-the-tables)
- [Choose in this order](#choose-in-this-order)
- [Switch these on when adopting any framework](#switch-these-on-when-adopting-any-framework)
- [Exact settings per framework](#exact-settings-per-framework)
- [Server frameworks and libraries per language](#server-frameworks-and-libraries-per-language): JavaScript / TypeScript · Python · PHP · Ruby · Java · Kotlin · C# / .NET · Go · Rust · Elixir · Swift · Dart
- [Web frontend and meta-frameworks](#web-frontend-and-meta-frameworks)
- [Mobile and cross-platform](#mobile-and-cross-platform) · [Desktop](#desktop) · [API styles](#api-styles)
- [Licence and status traps](#licence-and-status-traps) · [Minimum patched versions](#minimum-patched-versions)
- [Checklist](#checklist)

## How to read the tables

- Checked 2026-12. The number after a name is its current stable major (`0.x` = still pre-1.0: minor releases may break you). Look up the exact version when you install: `npm view <pkg> version`, `pip index versions <pkg>`, `cargo search <crate>`, `composer show -a <pkg>`, `gem search -e <gem>`.
- A date in brackets is the last release of a package that has been quiet for about a year or longer: check its issue tracker first. **Avoid** means archived, deprecated or without releases for years: do not start with it; plan a move if the project already has it.
- **Bold** = the default to propose when the user has no preference.

## Choose in this order

Stop at the first question that leaves one candidate. Name the runner-up and the reason in your answer.

| # | Question | Why it outranks the next one |
|---|---|---|
| 1 | What does the team already run in production? Stay there unless it cannot meet a stated requirement. | Unfamiliar stacks get misconfigured, and misconfiguration is a common cause of breaches. |
| 2 | Is it maintained? A release in the last 12 months, a published support policy, security advisories answered. | An unpatched framework cannot be fixed from your side (S17). |
| 3 | What is secure by default? Prefer built-in sessions, CSRF, escaping, validation and migrations over assembling them. | Every piece you assemble is a piece you can forget (S19). |
| 4 | Does it fit the deployment target? Long-lived server, serverless, edge runtime, single binary, mobile store. | Edge runtimes lack parts of Node; serverless breaks in-process queues, caches and WebSockets. |
| 5 | Does it fit the shape? Server-rendered CRUD → full-stack MVC. JSON API → minimal or structured. Many modules and teams → structured with DI. | See `references/architecture.md`. |
| 6 | Raw performance, **only** with a measured number that the current candidate misses (P1). | Framework overhead is usually microseconds; one unindexed query or N+1 costs milliseconds. Fix the database and I/O first (P6, P7). A "hello world" benchmark is not evidence: load-test your own slowest endpoint (`references/verification.md`). |

## Switch these on when adopting any framework

Do all of these in the first commit that adds the framework (S19). "The proxy does it" counts only when you can point to the proxy's config.

| Concern | Do | Prove it |
|---|---|---|
| Production mode (S16, P14) | Set the framework's production flag in the deploy config, not in code. One error handler: generic body + correlation id, details to the log | Force an error: the response has no stack trace, SQL or path |
| Secret key (S11) | ≥ 32 random bytes from the environment or secret manager, different per environment; refuse to boot without it | Unset it: the process exits |
| Auth by default (S7) | Global "authenticated unless marked public" rule, not per-route opt-in | Add a route with no annotation: anonymous gets 401 |
| CSRF (S15) | On for every cookie-authenticated state change | Cross-origin `POST` with a valid cookie gets 403 |
| Cookies (S7) | `Secure`, `HttpOnly`, `SameSite=Lax` or `Strict` | `curl -i` the login response |
| Trusted proxy (S13) | Trust forwarded headers only from your proxy's IP / CIDR; never "all". A hop count is safe only when the network lets nothing but the proxy reach the app | Send a fake `X-Forwarded-For` straight to the app: the log shows the real peer, or the connection is refused |
| Host allowlist | List the exact public hostnames | `curl -H 'Host: evil.test'` gets 400, 403 or 421 |
| Body limit (S13) | Global limit (1 MB is a sane start), larger only on upload routes | Send limit + 1 byte: 413 or 400 |
| Server timeouts (P11) | Header, body, request and idle timeouts. A timeout response does not stop the handler: pass the request's cancellation signal to every query and HTTP call | Open a socket and send nothing: it is closed. Exceed the handler limit: the query is cancelled too |
| CORS (S15) | No CORS at all, or an exact origin list; never `*` or a reflected origin with credentials | Request with a foreign `Origin`: no `Access-Control-Allow-Origin` |
| Rate limit (S13) | Strict on login, reset and expensive routes; shared store when there is more than one instance | Exceed it: 429 |
| Security headers (S15) | `Content-Security-Policy` (including its `frame-ancestors` directive), `Strict-Transport-Security`, `X-Content-Type-Options: nosniff` | `curl -I` in CI |
| Logs (S12, P16) | Structured JSON, request id, redaction of `authorization`, `cookie`, `password`, tokens | Log in once, then search the log for the password |
| API docs, debug and admin UIs (S19) | Off or behind auth in production: Swagger UI, GraphiQL, Actuator, Telescope, profiler | Anonymous request gets 401 or 404 |
| Dependency audit (S17) | Lockfile committed; audit command fails CI | See `references/supply-chain-deploy.md` |

Values and trade-offs: cookies and sessions in `references/auth-identity.md`; CORS, headers and error format in `references/api-design.md`; limiter algorithms in `references/concurrency-resilience.md`.

## Exact settings per framework

"None" in the body-limit column means the framework accepts any size until you set one.

| Framework | Production mode and secret | Proxy and host | Body limit (default) | CSRF, CORS, traps |
|---|---|---|---|---|
| **Django** | `DEBUG=False`, `SECRET_KEY` from env; run `manage.py check --deploy` in CI | `ALLOWED_HOSTS`, `SECURE_PROXY_SSL_HEADER` only behind a proxy that overwrites it | `DATA_UPLOAD_MAX_MEMORY_SIZE` (2.5 MB, file uploads not counted) | CSRF middleware on by default. Set `SESSION_COOKIE_SECURE`, `CSRF_COOKIE_SECURE`, `SECURE_SSL_REDIRECT`, `SECURE_HSTS_SECONDS`. CSP is built in since 6.0: `SECURE_CSP` + `ContentSecurityPolicyMiddleware`. No rate limit built in: `django-axes` for login |
| **FastAPI** | `docs_url=None, redoc_url=None, openapi_url=None` if the API is private | uvicorn `--forwarded-allow-ips=<proxy>`; `TrustedHostMiddleware` | `FastAPI(max_body_size=...)`, since 0.164 (none) | No CSRF check, security headers or rate limit built in: add `slowapi` and `secure`. Put auth in `dependencies=[Depends(...)]` on the app or router, not on each route |
| **Flask** | Never `app.run(debug=True)`; `SECRET_KEY` | `app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1)` only when nothing but the proxy can reach the app (it counts hops, it does not check the peer); `TRUSTED_HOSTS` | `MAX_CONTENT_LENGTH` (none) | Add `CSRFProtect` (Flask-WTF). Set `SESSION_COOKIE_SECURE=True`, `SESSION_COOKIE_SAMESITE="Lax"`; both are off by default. Rate limit: `Flask-Limiter` |
| **Rails** | `RAILS_ENV=production`; credentials or `SECRET_KEY_BASE` | `config.hosts` (empty in production until you set it); `config.action_dispatch.trusted_proxies` | None in Rails: set it in the proxy, or Puma `http_content_length_limit` | `config.force_ssl = true` (commented out in the Kamal template). CSP initializer is commented out. `rate_limit to:, within:` in controllers |
| **Laravel** | `APP_ENV=production`, `APP_DEBUG=false`, `APP_KEY`; `php artisan optimize` | in `bootstrap/app.php`: `trustProxies(at: [...])`, never `'*'` unless only the proxy can reach the app; `trustHosts(at: ['^app\.example\.com$'])` (entries are regular expressions) | PHP `post_max_size` (Laravel answers 413 when `Content-Length` exceeds it), `upload_max_filesize`; also limit in the proxy | CSRF (`PreventRequestForgery`) covers the `web` group only. `SESSION_SECURE_COOKIE=true`. `throttle:` middleware. Never `$guarded = []` with request input |
| **Symfony** | `APP_ENV=prod`, `APP_DEBUG=0`, `APP_SECRET` | `framework.trusted_proxies`, `trusted_headers`, `trusted_hosts` | None for JSON: `post_max_size` stops form parsing only, `php://input` is still read. Set nginx `client_max_body_size` | Forms carry CSRF tokens; for JSON + cookies check it yourself. End `access_control` with a deny-by-default rule. Rate limit: `symfony/rate-limiter` |
| **Spring Boot** | Keep `spring.web.error.include-stacktrace=never`; set `spring.jpa.open-in-view=false` | `server.request.header.forwarded.strategy` (before 4.2: `server.forward-headers-strategy`) | `server.tomcat.max-http-form-post-size` (2 MB, forms only); multipart 10 MB; JSON: limit in the proxy or a filter | Spring Security denies and checks CSRF by default; do not `csrf.disable()` with cookies. Expose only `health` in `management.endpoints.web.exposure.include`. Rate limit: `bucket4j_jdk17-core` |
| **ASP.NET Core** | `ASPNETCORE_ENVIRONMENT=Production`; persist Data Protection keys when there is more than one instance | `ForwardedHeadersOptions.KnownProxies` / `KnownIPNetworks` (`KnownNetworks` is obsolete since 10); `AllowedHosts` | Kestrel `MaxRequestBodySize` (30,000,000 bytes) | Set `AuthorizationOptions.FallbackPolicy` to require a user. Antiforgery covers form endpoints, not JSON. `AddRateLimiter` + `UseRateLimiter`, `UseHsts` |
| **Express** | `NODE_ENV=production`; `app.disable("x-powered-by")` | `app.set("trust proxy", ["<proxy CIDR>"])` in plain CIDR form (`::ffff:10.0.0.0/8` trusts everyone before `proxy-addr` 2.0.8); never `true` or a bare hop count | `express.json({ limit })` (100 kB; other content types are not read or limited) | Nothing built in: add `helmet`, `express-rate-limit`, a CSRF check. `csurf` is deprecated |
| **Fastify** | `NODE_ENV=production`; pino `redact` | `trustProxy: "<proxy CIDR>"` | `bodyLimit` (1 MiB) | `requestTimeout`, `connectionTimeout`, `handlerTimeout` all default to 0 = none: set them. `handlerTimeout` only sends the 503: pass `request.signal` to queries and `fetch`. Give every route a `schema`; extra fields are silently **removed** unless you set `ajv: { customOptions: { removeAdditional: false } }` with `additionalProperties: false` (S2). Add `@fastify/helmet`, `@fastify/rate-limit`, `@fastify/csrf-protection` |
| **NestJS** | As its adapter (Express or Fastify) | As its adapter | As its adapter | Global `ValidationPipe({ whitelist: true, forbidNonWhitelisted: true })` or schemas. Register the auth guard with `APP_GUARD`. Since 12.1: `app.enableCsrfProtection()`, `app.useSecurityHeaders()`. Rate limit: `@nestjs/throttler` |
| **Hono** | Validate env at start | Read the client IP from the platform adapter, not from a raw header | `bodyLimit()` from `hono/body-limit` (none) | `cors()` with no options allows `*`. Add `csrf()`, `secureHeaders()` and `hono-rate-limiter` |
| **Next.js** (self-hosted) | `next build`, then `next start`; several instances need one shared `NEXT_SERVER_ACTIONS_ENCRYPTION_KEY` | The reverse proxy must overwrite `X-Forwarded-Host`: the CSRF check compares `Origin` with it | Server Actions 1 MB (`experimental.serverActions.bodySizeLimit`); route handlers: limit in the reverse proxy | The origin check covers Server Actions only: check `Origin` in cookie-authenticated route handlers. Set CSP yourself |
| **SvelteKit** (`adapter-node`) | `src/env.ts` declares the variables | `paths.origin` in the config, or `ORIGIN=https://app.example.com`; `ADDRESS_HEADER` with `XFF_DEPTH` = number of proxies | `BODY_SIZE_LIMIT` (512 kB) | Origin check on form posts is on in production; keep `csrf.trustedOrigins` minimal and never `'*'` |
| **Go `net/http`, chi** | Set `ReadHeaderTimeout`, `ReadTimeout`, `WriteTimeout`, `IdleTimeout` on `http.Server` (all default to none) | chi: `middleware.ClientIPFromXFF(<CIDRs>)`, read with `middleware.GetClientIP(ctx)`; `middleware.RealIP` is deprecated because it can be spoofed | `http.MaxBytesReader` (none) | `http.NewCrossOriginProtection()` (Go 1.25+) for CSRF. Rate limit: `github.com/go-chi/httprate` |
| **Gin / Echo / Fiber** | `GIN_MODE=release`; same `http.Server` timeouts for Gin and Echo | Gin trusts **every** proxy by default: call `SetTrustedProxies`. Echo: set `IPExtractor`. Fiber: `TrustProxy` + `TrustProxyConfig` | Gin, Echo: none (`http.MaxBytesReader`, `middleware.BodyLimit`). Fiber `BodyLimit` (4 MiB) | Fiber reuses request memory: copy strings you keep after the handler returns |
| **axum / actix-web** | `cargo build --release` | Take the peer address (axum: `ConnectInfo<SocketAddr>`); read forwarded headers only when the peer is your proxy | axum `DefaultBodyLimit` (2 MB, extractors only). actix `JsonConfig` 2 MB, `PayloadConfig` 256 kB | axum: `TimeoutLayer`, `RequestBodyLimitLayer`, `CorsLayer`, `CsrfLayer` from `tower-http`; only the 2 MB limit is on by default. Rate limit: `tower_governor` (2025-08) or `actix-governor` (2025-10) |
| **Phoenix** | `MIX_ENV=prod`, `SECRET_KEY_BASE`, `PHX_HOST` | `remote_ip` library with an explicit proxy list | `Plug.Parsers` `:length` (JSON 1 MB from Plug 1.21, 8 MB before); uploads: `:file_length` (8 MB, 1.21+) | Keep `check_origin: true` (stops WebSocket hijacking), `force_ssl`, `put_secure_browser_headers` with a CSP. Rate limit: Hammer 7 |
| **Ktor** | `development = false` | `XForwardedHeaders` only when nothing but the proxy can reach the app | `RequestBodyLimit` plugin (none) | Everything is a plugin you install: `CSRF`, `HSTS`, `RateLimit`, `StatusPages`, `RequestValidation`. `anyHost()` in `CORS` is `*` |
| **Vapor / Hummingbird** | Vapor: `--env production` | No trusted-proxy list: take the client IP in your own middleware | Vapor `app.routes.defaultMaxBodySize` (16 KB); Hummingbird `maxUploadSize` (2 MB, decoding only) | No CSRF or rate limit built in |

## Server frameworks and libraries per language

Exact APIs and code for each language are in `references/lang/<language>.md`. A query builder or ORM never removes the need to check raw fragments and dynamic identifiers (S1); see `references/data-access.md`.

### JavaScript / TypeScript

| Style | Framework | Pick when | Watch out |
|---|---|---|---|
| Full-stack MVC | **AdonisJS** 7 | you want Laravel-style batteries in TypeScript | smaller ecosystem than Nest or Express |
| Minimal | **Fastify** 5 · Express 5 | Fastify for new JSON APIs; Express when the team or its middleware is already there | Express 4 is maintenance-only until 2027-12 |
| Structured, DI | **NestJS** 12 | several modules or teams, Clean / Hexagonal boundaries | decorators hide cost: keep the domain free of `@nestjs/*` imports |
| High performance, other runtimes | Hono 5 · Elysia 1 | Hono for edge, workers and multi-runtime; Elysia for Bun | Hono 5 is ESM-only and moved its runtime adapters to `@hono/*` packages |
| Realtime | Socket.IO 4 · `ws` 8 | Socket.IO for rooms and reconnect; `ws` for the bare protocol | check `Origin` and authenticate in the upgrade; cap message size (`maxPayload`) |

| Need | Use |
|---|---|
| Database | **Drizzle** 0.x or Kysely 0.x (SQL-shaped, typed) · Prisma (schema-first) · MikroORM 7 · TypeORM 1 · `pg` 8. Migrations: the ORM's own (`drizzle-kit`, Prisma) · `node-pg-migrate` 9 |
| Validation | **Zod** 4 · Valibot 1 (smallest bundle) · TypeBox 1 with Ajv 8 (JSON Schema, Fastify) |
| Auth | **Better Auth** 1 · `openid-client` 6 (OIDC) · `jose` 6 (JWT) · `@simplewebauthn/server` 14 (passkeys) · CASL 7 (permissions) |
| Jobs | BullMQ 6 (Redis) · **pg-boss** 12 (PostgreSQL) · Temporal (long workflows) |
| HTTP client | built-in `fetch` with `AbortSignal.timeout(ms)` · `undici` 8 for pools |
| Testing, observability | **Vitest** 5 or `node:test` · Playwright 1 · MSW 3 (HTTP mocks) · Pino 10 · OpenTelemetry (`@opentelemetry/sdk-node`) |

Prisma 8 (8.0.1, 2026-12-22) ships as `@prisma/orm-*` packages and is generally available for PostgreSQL only; MySQL, MariaDB, SQLite and MongoDB are early access. A bare `npm install prisma` now resolves to 8 while `@prisma/client` stays on 7: pin both to 7 in existing apps and for other databases. **Avoid** `lucia`, `arctic`, `oslo`, `csurf`, `apollo-server` (all deprecated on npm) and `ts-rest` (archived). Passport has had no release since 2023-11. Auth.js / NextAuth is now part of Better Auth, and its README sends new projects there.

### Python

| Style | Framework | Pick when | Watch out |
|---|---|---|---|
| Full-stack MVC | **Django** 6.1 (LTS: 5.2, to 2028-04) | admin, ORM, auth and forms are wanted together | async views still call sync ORM code in threads |
| JSON API on Django | Django REST Framework 3 · Django Ninja 1 | DRF for mature permissions; Ninja for typed schemas | set DRF `DEFAULT_PERMISSION_CLASSES` to `IsAuthenticated`: its default allows anyone |
| Minimal, typed API | **FastAPI** 0.x · Flask 3 | FastAPI for JSON and OpenAPI; Flask for small server-rendered apps | a blocking call inside `async def` stalls every request (P9) |
| Structured, DI | Litestar 2 | you want controllers, DI and DTOs built in | smaller community than FastAPI |
| High-performance server | Granian 2 · Uvicorn 0.x | measured server overhead matters | set the worker count to the container's CPU limit (P14) |
| Realtime | Django Channels 4 (2025-11) · Starlette / FastAPI WebSockets | Channels inside Django; otherwise the ASGI framework's own | authenticate before `accept()` |

| Need | Use |
|---|---|
| Database | **SQLAlchemy** 2 · Django ORM · `psycopg` 3 · `asyncpg` 0.x. Migrations: **Alembic** 1 · Django migrations |
| Validation | **Pydantic** 2 with `extra="forbid"` · msgspec 0.x (measured hot paths) |
| Auth | `django-allauth` · Authlib 1 (OAuth / OIDC) · PyJWT 2 · `argon2-cffi` (2025-06) or `pwdlib` 0.x (passwords) |
| Jobs | **Celery** 5 · Dramatiq 2 · RQ 3 (Redis) · Procrastinate 3 (PostgreSQL) |
| HTTP client | `httpx` 0.x or its Pydantic-maintained continuation `httpx2` 2 · `requests` 2 (no default timeout: always pass `timeout=`) |
| Testing, observability | **pytest** 9 · Hypothesis 6 · Testcontainers 4 · structlog · OpenTelemetry 1 |

`django.tasks` (6.0+) defines and enqueues jobs, but its built-in backends are for development only: add a worker backend. `arq` is maintenance-only. `passlib` was dormant from 2020 and is now published by new maintainers: for new code use `argon2-cffi` or `pwdlib`. **Avoid** `python-jose`: CVE-2026-85394 (forged tokens) has no fixed release.

### PHP

| Style | Framework | Pick when | Watch out |
|---|---|---|---|
| Full-stack MVC | **Laravel** 13 (PHP 8.3+) · CakePHP 5 · CodeIgniter 4 | Laravel by default | call `Model::preventLazyLoading()` outside production to expose N+1 |
| Structured, DI | **Symfony** 8.2 (PHP 8.4+); LTS 7.4 | long-lived product, Clean / Hexagonal layout | non-LTS minors get about 8 months of fixes: choose 7.4 if you upgrade rarely |
| Minimal | Slim 4 · Mezzio 3 | a small API on PSR-7 / PSR-15 | turn off `displayErrorDetails`; you add auth, CSRF and limits. **Avoid** Lumen (archived; its authors recommend Laravel) |
| High performance | FrankenPHP 1 · Laravel Octane 2 · RoadRunner · Hyperf 3 (Swoole) | measured bootstrap cost dominates | the process survives between requests: static and singleton state leaks between users |
| Realtime | Laravel Reverb 1 · Symfony with Mercure | WebSocket or SSE push beside the app | authorize every private channel |

| Need | Use |
|---|---|
| Database | Eloquent (Laravel) · **Doctrine ORM** 3 / DBAL 4 · PDO. Migrations: Laravel migrations · Doctrine Migrations 3 · Phinx 0.x |
| Validation | Laravel Form Requests · Symfony Validator · Valinor 2 (typed mapping) |
| Auth | Laravel Sanctum 4 (SPA and API tokens), Fortify 1, Passport 13 (OAuth server) · Symfony Security · `lcobucci/jwt` 5 or `firebase/php-jwt` 7 |
| Jobs | Laravel queues + Horizon 5 (Redis) · Symfony Messenger |
| HTTP client | Guzzle 8 · Symfony HttpClient (set limits explicitly; Guzzle: `connect_timeout` and `timeout`; Symfony: `timeout` = idle, `max_duration` = total) |
| Testing, observability | PHPUnit 13 · Pest 5 · PHPStan 2 · Monolog 3 · OpenTelemetry 1 |

### Ruby

| Style | Framework | Pick when | Watch out |
|---|---|---|---|
| Full-stack MVC | **Rails** 8.1 | almost any web product | 7.2 passed end of support in 2026-08; use `params.expect` for input |
| Minimal, API only | Sinatra 4 · Roda 3 · Grape 4 · Rails `--api` | Sinatra or Roda for a few endpoints; Grape for a versioned API with declared params | `--api` leaves out cookies and CSRF: add both if a browser session uses it |
| Structured, DI | Hanami 3 | Clean-style slices and explicit dependencies | small ecosystem |
| High performance | Falcon 0.x (fibers) · Puma 8 | many slow I/O calls per request | every gem in the path must be fiber-safe |
| Realtime | Action Cable · AnyCable 1 | AnyCable when connection count exceeds what Ruby processes hold | authorize in `subscribed`, not only in `connect` |

| Need | Use |
|---|---|
| Database, migrations | **Active Record** · Sequel 5 · ROM 5 (2025-11) · `strong_migrations` 3 (flags locking migrations) |
| Validation | model validations + strong parameters · `dry-validation` 1 |
| Auth | `bin/rails generate authentication` (sessions and reset only) · Devise 5 · Rodauth 2 (MFA, passkeys) · Pundit 2 (2025-09) or Action Policy 0.x (permissions) |
| Jobs | **Solid Queue** 1 (database) · Sidekiq 8 (Redis; LGPL, paid Pro / Enterprise) · GoodJob 4 (PostgreSQL) |
| HTTP client | Faraday 2 · `httpx` 1 (set connect and read timeouts) |
| Testing, observability | Minitest 6 · RSpec 3 (2025-10) · WebMock 6 · `lograge` 0.x · `semantic_logger` 6 · OpenTelemetry 1 |

### Java

| Style | Framework | Pick when | Watch out |
|---|---|---|---|
| Full-stack MVC; structured, DI | **Spring Boot** 4 | the default for business systems | 3.5 left open-source support in 2026-06 and 4.0 ends 2026-12: use 4.1.3+ or 4.2 |
| Structured, fast start | Quarkus 4 (LTS 3.40) · Micronaut 5 | native image, serverless, small memory | Quarkus: prefer `@RolesAllowed` on methods to path-based rules, which had critical bypasses (see *Minimum patched versions*) |
| Minimal | Javalin 7 · Helidon 27 | a small service without a container | no security defaults. **Avoid** Spark Java (`com.sparkjava`, last release 2022) |
| High performance | Vert.x 5 | many connections and event-driven code | never block the event loop; virtual threads on Spring are simpler |
| Realtime | Spring WebSocket / SSE · Vert.x | push from an existing Spring app | authorize each STOMP destination |

| Need | Use |
|---|---|
| Database | **Hibernate ORM** 7 / Spring Data JPA · jOOQ 3 (typed SQL; commercial databases need a paid edition) · JDBI 3 · MyBatis 3 (`#{}` binds, `${}` injects). Migrations: **Flyway** · Liquibase 5 (licence changed, see below) |
| Validation | Jakarta Validation with Hibernate Validator 9 |
| Auth | Spring Security 7 · pac4j 6 · Nimbus JOSE + JWT 10 |
| Jobs | db-scheduler · JobRunr 9 (LGPL core, paid Pro) · Quartz 2 (2025-12) · Spring Batch |
| HTTP client | `java.net.http.HttpClient` · Spring `RestClient` · OkHttp 5 (set connect and read timeouts) |
| Testing, observability | JUnit 6 · Mockito 5 · Testcontainers 2 · ArchUnit 1 · Micrometer 1 · OpenTelemetry 1 |

### Kotlin

| Style | Framework | Pick when | Watch out |
|---|---|---|---|
| Full-stack MVC; structured, DI | **Spring Boot** 4 with Kotlin | the team knows Spring or shares Java libraries | needs the `kotlin-spring` and `kotlin-jpa` compiler plugins |
| Minimal, coroutine-native | **Ktor** 3 | a Kotlin-only team, small services | nothing is on until you `install` it |
| Functional; fast start | http4k 6; Quarkus 4 · Micronaut 5 | handlers as pure functions; native image | `org.http4k.pro` modules are commercial; Quarkus notes as in Java |
| Realtime | Ktor WebSockets / SSE | push from a Ktor app | bound the outgoing channel (P5) |

| Need | Use (everything not listed: as Java) |
|---|---|
| Database | Exposed 1 · jOOQ 3 · Spring Data JPA. Migrations: Flyway |
| Validation, auth | Jakarta Validation (`@field:` target on constructor properties) with Spring Security 7 · Ktor `RequestValidation` with `ktor-server-auth-jwt` |
| DI, HTTP client, testing | Koin 4 or Ktor's own DI plugin · Ktor Client 3 (install `HttpTimeout`) · OkHttp 5 · Kotest 6 · MockK 1 |

### C# / .NET

.NET 11 and .NET 10 (LTS) are current; .NET 8 and 9 left support on 2026-11-10. MediatR, AutoMapper, MassTransit 9 and FluentAssertions 8 are commercial now: see *Licence and status traps*.

| Style | Framework | Pick when | Watch out |
|---|---|---|---|
| Full-stack MVC | **ASP.NET Core** MVC / Razor Pages · Blazor | server-rendered product; Blazor for C# in the UI | Blazor Server holds state per user: size memory for circuits |
| Minimal | **Minimal APIs** · FastEndpoints 9 · Carter 11 | JSON APIs, vertical slices | call `AddValidation()` (10+); unknown JSON fields are not rejected by default |
| Structured, modular | ABP 11 | multi-tenant line-of-business apps with modules built in | large framework to learn; LGPL core, paid tiers |
| High performance | Minimal APIs with Native AOT | start time and memory are measured limits | reflection-based libraries break under AOT |
| Realtime | SignalR | browser or mobile push | beyond one server you need **both** a backplane (Redis) and sticky sessions, or Azure SignalR Service, which replaces both |

| Need | Use |
|---|---|
| Database, migrations | **EF Core** 11 (10 on .NET 10) · Dapper 2 · linq2db 6 · FluentMigrator 8 |
| Validation | built-in DataAnnotations · FluentValidation 12 |
| Auth | ASP.NET Core Identity · `Microsoft.AspNetCore.Authentication.JwtBearer` · OpenIddict 7 (own OIDC server) |
| Jobs, messaging | `BackgroundService` · Hangfire 1 (LGPL core) · Quartz.NET 4 · Wolverine 7 (MIT) · Rebus 8 |
| HTTP client | `IHttpClientFactory` + `Microsoft.Extensions.Http.Resilience` · Refit |
| Testing, observability | xUnit v3 (package `xunit.v3`; `xunit` 2 is legacy) · TUnit 1 · NSubstitute 6 · AwesomeAssertions 9 · Testcontainers 4 · `ILogger` with OpenTelemetry 1 · Serilog 4 |

### Go

| Style | Framework | Pick when | Watch out |
|---|---|---|---|
| Minimal | **`net/http`** `ServeMux` (methods and wildcards since 1.22) · chi 5 | the default; chi for route groups and middleware | no server timeouts by default |
| Minimal, batteries | Gin 1 · Echo 5 · Huma 2 | binding and rendering in one package; Huma generates OpenAPI from Go types on top of a router | Echo 4 gets security fixes until 2027-12 |
| Full-stack MVC | Goravel 1 · Beego 2 · Buffalo 1 | a team wants Laravel or Rails conventions | small communities; idiomatic Go is stdlib + libraries. **Avoid** Revel (last release 2022) |
| Structured, DI | constructor functions in `main` · `go.uber.org/fx` 1 (2025-05) | `fx` only for very large graphs | **avoid** `google/wire` (archived) |
| High performance | Fiber 3 (fasthttp) | measured router overhead matters | not `net/http`: HTTP/2 and some middleware do not carry over |
| Realtime | `github.com/coder/websocket` 1 · Centrifuge 0.x | plain sockets; Centrifuge for channels and presence | `gorilla/websocket` last released 2024-06; its default is same-origin only, so do not return `true` in `CheckOrigin` |

| Need | Use |
|---|---|
| Database | **`pgx`** 5 + `sqlc` 1 (typed code from SQL) · Bun 1 · Ent 0.x · GORM 1 (check string conditions, S1). Migrations: goose 3 · golang-migrate 4 · Atlas 1 |
| Validation | `go-playground/validator` 10 + `json.Decoder.DisallowUnknownFields` |
| Auth | `coreos/go-oidc` 3 · `golang-jwt/jwt` 5 · `alexedwards/scs` 2 (sessions, 2025-04) · Casbin 3 |
| Jobs | **River** 0.x (PostgreSQL) · Asynq 0.x (Redis) |
| HTTP client | one shared `http.Client{Timeout: ...}`; `http.DefaultClient` has no timeout |
| Testing, observability | `testing` + `httptest` · testify 1 · testcontainers-go 0.x · `log/slog` · OpenTelemetry 1 |

### Rust

| Style | Framework | Pick when | Watch out |
|---|---|---|---|
| Minimal; structured | **axum** 0.8 | the default: Tokio, `tower` middleware, any layering | add limits, timeouts and CORS yourself |
| Full-stack MVC | Loco 1 (on axum) | Rails-style generators, jobs and migrations | young ecosystem |
| High performance | actix-web 4 | mature, very fast HTTP | handlers run on per-core workers: never block. Rocket 0.5 is a third option with a slow release cadence |
| Realtime | axum `ws` · `socketioxide` 0.x | plain sockets; Socket.IO clients | cap message size, check `Origin` |

| Need | Use |
|---|---|
| Database | **SQLx** 0.x (checked SQL) · Diesel 2 / `diesel-async` 0.x · SeaORM 2. Migrations: `sqlx-cli` · `diesel_cli` · refinery 0.x |
| Validation | `serde` with `deny_unknown_fields` + `garde` 0.x or `validator` 0.x |
| Auth | `argon2` 0.x · `jsonwebtoken` 12 · `openidconnect` 4 · `axum-login` 0.x |
| Jobs, HTTP client | Apalis 1 · `graphile_worker` 0.x · `reqwest` 0.x: one shared `Client` with `.timeout()` and `.connect_timeout()` |
| Testing, observability | `cargo-nextest` · proptest 1 · `wiremock` 0.x (2025-08) · testcontainers 0.x · `tracing` 0.1 · `opentelemetry` 0.x |

### Elixir

| Style | Framework | Pick when | Watch out |
|---|---|---|---|
| Full-stack MVC | **Phoenix** 1.8 | any web product | `mix phx.gen.auth` generates the code: you own its updates |
| Realtime | **Phoenix LiveView** 1 · Channels | rich UI without a separate SPA | authorize in `mount` **and** in every `handle_event`; the pipeline plug does not cover socket events |
| Minimal | Plug 1 + Bandit 1 | a webhook receiver or tiny API | parsers, CSRF and headers are opt-in |
| Structured | Ash 3 | declarative domain with policies in one place | steep learning curve |

| Need | Use |
|---|---|
| Database, migrations | **Ecto** 3 (`ecto_sql`) |
| Validation | `Ecto.Changeset` (`cast` with an explicit field list) · NimbleOptions 1 (options) |
| Auth | `mix phx.gen.auth` · Ueberauth 0.x or Assent 0.x (OAuth) · `argon2_elixir` 5 · Bodyguard 2 (2024-03). **Avoid** starting with `pow` (2025-01) |
| Jobs, HTTP client | **Oban** 2 (Apache-2.0 core, paid Pro) · Broadway 1 (streams) · **Req** 0.x · Finch 0.x |
| Testing, observability | ExUnit · Mox 1 · StreamData 1 · Sobelow 0.x (static security analysis) · `:telemetry` 1 · `opentelemetry` 1 (2025-10) |

### Swift (server)

| Style | Framework | Pick when | Watch out |
|---|---|---|---|
| Full-stack | **Vapor** 4 | ORM, templates and auth in one ecosystem | 5 is in beta: do not start production on it. **Avoid** Kitura (last release 2022) and Perfect |
| Minimal, high performance | Hummingbird 2 | small services, structured concurrency throughout | you pick every companion library |
| Realtime | Vapor WebSocket · `HummingbirdWebSocket` | push to app clients | authenticate in the upgrade handler |

| Need | Use |
|---|---|
| Database, migrations | Fluent 4 (Vapor) · PostgresNIO 1 (`\(value)` in a `PostgresQuery` binds) |
| Validation, auth | Vapor `Validatable` · JWTKit 5 · Vapor `Bcrypt` |
| Jobs, HTTP client | Vapor Queues 1 · swift-jobs 1 · AsyncHTTPClient 1 (pass a deadline to `execute`) |
| Testing, observability | Swift Testing · swift-log, swift-metrics, Swift OTel 1 |

### Dart (server) — small ecosystem: choose it only when the team already works in Dart

| Style | Framework | Pick when | Watch out |
|---|---|---|---|
| Full-stack | **Serverpod** 4 | a Flutter team wants generated client, ORM, auth and jobs | set `requireLogin` on every non-public endpoint |
| Minimal; high performance | Dart Frog 1 · Shelf 1; Relic 2 | file-based routes; bare middleware; Relic for multi-isolate serving | no auth, limits or CSRF built in; Relic is young |
| Realtime | Serverpod streams · `shelf_web_socket` | push to Flutter clients | authenticate before the stream opens |

| Need | Use |
|---|---|
| Database, migrations | Serverpod ORM · `postgres` 3 (`Sql.named` with parameters) · Drift 2 |
| Validation | hand-written `fromJson` checks: `json_serializable` checks types, not ranges or lengths |
| Auth, HTTP client | Serverpod auth · `dart_jsonwebtoken` 3 · `http` 1: `AbortableRequest` with an `abortTrigger` · Dio 5: `CancelToken` cancelled by a `Timer`. `Future.timeout` alone only stops waiting; the request keeps running |
| Testing, observability | `test` 1 · Mocktail 1 · Sentry |

## Web frontend and meta-frameworks

Pick the rendering model first: `references/client-side.md` owns that decision, plus XSS, CSP and Core Web Vitals.

| Stack | Rendering model | Pick when | Security notes |
|---|---|---|---|
| **React 19 + Next.js 16** | server components, SSR, static, streaming | the largest ecosystem and hiring pool | Server Actions are public endpoints. `proxy.ts` (formerly middleware) is not an authorization layer. 15 gets fixes only until 2027-01-31 |
| React 19 + React Router 8 | SSR or SPA with loaders and actions | web-standard forms and any host | every `loader` and `action` authorizes itself: a parent route's check does not protect a child. Cross-origin submissions are rejected for UI routes only: check `Origin` in resource routes |
| React 19 + TanStack Start 1 | SSR with typed server functions | end-to-end typed routing | if you define `src/start.ts`, add `createCsrfMiddleware()` yourself |
| **Vue 3 + Nuxt 4** | SSR, static, hybrid per route | Vue teams | `server/api/*` is public. No CSRF or CSP by default: add `nuxt-security` and set `security: { csrf: true }`, which it leaves off by default. Nuxt 3 ended 2026-07 |
| **Svelte 5 + SvelteKit 3** | SSR, static, SPA per route | small bundles, small teams | authorize in each `load`, action and remote function; `+layout.server` checks can be skipped. Origin check on by default |
| **Angular 22** | SPA, SSR, hydration | large teams that want one official way | SSR needs `security.allowedHosts`. Never pass user data to `bypassSecurityTrust*` |
| Solid 2 + SolidStart 2 | fine-grained SPA, SSR | update speed is a measured problem | `"use server"` functions are endpoints with a same-site check since SolidStart 2.0.6; API routes have none |
| **Astro 7** | static first, islands, on-demand SSR | content sites, docs, marketing | `security.checkOrigin` on by default; set `security.allowedDomains` for SSR behind a proxy; authorize inside Actions |
| Qwik 1 | resumable SSR | minimal start-up JavaScript | `server$` and `routeAction$` are endpoints. 2 is a release candidate |
| **htmx 2**, Hotwire Turbo 8, Livewire 4, LiveView 1 | server renders HTML fragments | CRUD apps, a backend team, little client state | escape in the server template. htmx 2: `htmx.config.allowEval=false`, `allowScriptTags=false`, CSRF token in `hx-headers`, `hx-disable` around user HTML |

htmx 4 is released, but npm `latest` stays on 2 until 2027; in 4 `hx-disable` no longer protects user HTML (it now disables the element during a request): rename it to `hx-ignore` before upgrading. Remix 3 is a new framework without React: Remix 2 apps continue on React Router.

### Server functions are public endpoints (S2, S7, S8)

Server Actions, `"use server"` functions, remote functions, `createServerFn`, `server$`, Astro Actions, loaders: each compiles to an HTTP endpoint anyone can call with any arguments. The page that renders the button protects nothing. TypeScript types are not checked at run time.

```ts
// BAD ("use server" file): no session, no validation; anyone can cancel any order by id
export async function cancelOrderBad(orderId: string) {
  await pool.query("UPDATE orders SET status = 'cancelled' WHERE id = $1", [orderId]);
}
```

```ts
// GOOD: authenticate, validate, then change only this caller's row and only from an allowed state
"use server";
import { z } from "zod";
import { requireUser } from "@/lib/auth"; // server-only; reads the session cookie, throws without one
import { pool } from "@/lib/db"; // server-only; pg Pool: max, connectionTimeoutMillis (default: wait forever), statement_timeout

const Input = z.strictObject({ orderId: z.uuid() });

export async function cancelOrder(raw: unknown): Promise<{ ok: boolean; error?: string }> {
  const user = await requireUser();
  const input = Input.safeParse(raw);
  if (!input.success) return { ok: false, error: "invalid_request" };
  const result = await pool.query(
    "UPDATE orders SET status = 'cancelled' WHERE id = $1 AND user_id = $2 AND status = 'pending'",
    [input.data.orderId, user.id],
  );
  return result.rowCount === 1 ? { ok: true } : { ok: false, error: "not_found" };
}
```

- **Return DTOs** (S12): everything passed from a server component to a client component, or returned from a loader, is readable in the page source.
- **Cache per user** (P12): never cache a response that read a cookie or session under a shared key or with `Cache-Control: public`.
- **Patch at once** (S17): React Server Components had unauthenticated remote code execution twice, CVE-2025-55182 and CVE-2026-126187 (2026-10). Versions that fixed only the first are still vulnerable. Next.js bundles its own copy: upgrade `next`, not only `react`. Floors: *Minimum patched versions*.
- **Verify**: call the endpoint with `curl` without a cookie, with another user's id and with an extra field. Expect three rejections.

### What reaches the browser (S11)

| Tool | Sent to the client | Keep code on the server with |
|---|---|---|
| Next.js | `NEXT_PUBLIC_*` | `import "server-only"` |
| Vite (React Router, Solid, Vue) | `VITE_*` | `.server.ts` file or `.server/` folder (React Router) |
| Nuxt | `runtimeConfig.public`, `NUXT_PUBLIC_*` | `server/` folder; private `runtimeConfig` keys |
| SvelteKit 3 | variables declared public in `src/env.ts`, read from `$app/env/public` | `$app/env/private`, `$lib/server/`, `*.server.ts` (`$env/*` is deprecated) |
| Astro, Qwik | `PUBLIC_*` | frontmatter and endpoints (Astro) · `server$` (Qwik) |
| Angular; Expo | everything in `environment*.ts`; `EXPO_PUBLIC_*` | keep secrets in the backend |

Verify: build with a dummy value in each secret variable, then `grep -rlF -- "$DUMMY" .next/static` (or `dist/`, `build/client/`). Exit 1 = clean, 0 = leaked, 2 = the scan failed (wrong path).

## Mobile and cross-platform

The app binary is public: no secret in it, and every check is repeated on the server. Token storage, deep links and pinning: `references/client-side.md`.

| Stack | Pick when | Watch out |
|---|---|---|
| **Swift + SwiftUI** (UIKit where needed) | iOS only, newest system features | tokens in the Keychain, not `UserDefaults` |
| **Kotlin + Jetpack Compose** (BOM 2026.12) | Android only | `androidx.security:security-crypto` is deprecated: use Android Keystore directly. Room, WorkManager and Hilt are the usual companions |
| **Flutter** 3 (Dart 3) | one UI for both platforms, custom design | state: Riverpod 3 or `flutter_bloc` 9. Tokens: `flutter_secure_storage`. Local data: Drift. **Avoid** the original `hive` (2022) and `isar` (2023) |
| **React Native** 0.x with Expo 58 | the team knows React; over-the-air updates | tokens in `expo-secure-store`; AsyncStorage is unencrypted. Stay within the newest three minors |
| Kotlin Multiplatform, Compose Multiplatform 1 | share logic, keep native UI or share it too | Compose UI is stable on Android, iOS and desktop; web is beta |
| .NET MAUI 11 | a C# team, line-of-business apps | short support: 11 to 2028-05, 10 to 2027-05 |

## Desktop

| Stack | Pick when | Watch out |
|---|---|---|
| **Tauri** 2 (Rust + system WebView) | small installer, web UI, least privilege | the UI differs slightly between WebViews. 3 is in alpha |
| **Electron** 45 | identical Chromium everywhere, Node ecosystem | only the newest three majors get fixes: plan an upgrade every few months |
| SwiftUI / AppKit · WinUI 3 · GTK 4 | one platform, deepest integration | one codebase per platform |
| Avalonia 12 · Compose Multiplatform · Flutter desktop · Qt 6 · Slint 1 or egui 0.x (Rust) | one codebase without a browser | Qt and Slint: read the licence options. Check accessibility support first |

**Electron hardening** — every line, every window (S1, S19):

- Keep the defaults `contextIsolation: true`, `sandbox: true`, `nodeIntegration: false`, `webSecurity: true`.
- In the preload, `contextBridge.exposeInMainWorld` exposes one function per task. Never expose `ipcRenderer` itself.
- In every `ipcMain.handle`, check that `event.senderFrame?.origin` equals your app's origin (not `.url`: `about:blank` and `blob:` frames mislead it) and validate the arguments: the renderer is untrusted.
- Load local content through a custom protocol, not `file://`, with a CSP of at least `script-src 'self'`.
- Deny by default in `session.setPermissionRequestHandler`, `will-navigate` and `setWindowOpenHandler`.
- Call `shell.openExternal` only with a parsed `https:` URL whose host is on an allowlist.
- Flip fuses with `@electron/fuses`: `RunAsNode`, `EnableNodeOptionsEnvironmentVariable`, `EnableNodeCliInspectArguments` and (once nothing loads from `file://`) `GrantFileProtocolExtraPrivileges` off; `OnlyLoadAppFromAsar` and `EnableEmbeddedAsarIntegrityValidation` on. Sign the app and its updates.

**Tauri hardening**: one capability file per window in `src-tauri/capabilities/` with the fewest permissions; narrow the `fs`, `shell` and `http` scopes; set `app.security.csp` (no CSP is applied until you do); validate the arguments of every `#[tauri::command]`; load no remote scripts.

## API styles

| Style | Pick when | Servers and tools | Watch out |
|---|---|---|---|
| **REST + OpenAPI** | public or partner API, HTTP caching, any client | FastAPI, Huma, NestJS Swagger, `Microsoft.AspNetCore.OpenApi`, springdoc, utoipa, API Platform; `openapi-typescript` for clients | generate the spec from code or the code from the spec, never maintain both by hand |
| GraphQL | many clients need different shapes of one graph | Apollo Server 6, GraphQL Yoga 6, Mercurius · Strawberry · Lighthouse · `graphql-ruby` 2 · Spring GraphQL 2, DGS · Hot Chocolate · gqlgen · async-graphql · Absinthe | limit depth, complexity and aliases; authorize per field or object; DataLoader against N+1; introspection off for private APIs |
| gRPC / Connect | service to service, streaming, strict contracts | official gRPC libraries; Connect for Go, TypeScript, Swift, Kotlin, Dart (browser and `curl` friendly) | set a deadline on every call; use TLS and per-call auth; reflection off in production; cap message size |
| Typed RPC | one TypeScript team owns client and server | tRPC 11 · oRPC 1 (also emits OpenAPI) | not for third-party clients. Use `.input(schema)` on every procedure and a `protectedProcedure` base; cap batch size |

Default: REST + OpenAPI. Contract details, limits and error format: `references/api-design.md`.

## Licence and status traps

Read the licence file of the exact version before you add or upgrade one of these (S17). A package that changed owner or came back after years of silence needs a look at its repository and release history first.

| Package | Situation | Alternative |
|---|---|---|
| MediatR, AutoMapper (.NET) | dual licence: RPL-1.5 or commercial | plain handler classes, `Mediator.SourceGenerator` · Mapperly or manual mapping |
| MassTransit 9 (.NET) | commercial; open-source v8 support ends 2026-12-31 | Wolverine, Rebus |
| FluentAssertions 8 (.NET) | free for non-commercial use only | AwesomeAssertions, Shouldly (2025-01) |
| Duende IdentityServer, ServiceStack, NServiceBus (.NET) | paid for production; free tiers have conditions | OpenIddict or Keycloak · Minimal APIs · Wolverine or Rebus |
| Liquibase 5 (JVM) | Functional Source License (each version turns Apache-2.0 later) | Flyway |

### Minimum patched versions

Fixes for critical advisories, checked 2026-12-23. The version you remember may be older than these: install the newest patch of a supported line, never below the floor, then run the audit command (S17).

| Language | Floor |
|---|---|
| JavaScript | Next.js 16.5.2 / 15.5.31 · `react-server-dom-*` 19.3.1 / 19.2.9 / 19.1.10 / 19.0.9 · Astro 7.2.8 · `@tanstack/react-start` 1.168.60 · Elysia 1.4.31 · Better Auth 1.7.16 · Vite 8.3.7 / 7.3.8 / 6.4.6 (dev server: never expose it) |
| Python | Django 6.1.4 / 6.0.11 / 5.2.20 (SQL injection) · Authlib 1.9.0 and PyJWT 2.14.0 (forged tokens) |
| PHP, Ruby | Laravel 13.29.0 / 12.68.0 (`token` guard bypass) · CakePHP 5.3.7 · CodeIgniter 4.7.4 · Rails 8.1.4.1 / 8.0.5.2 (Active Storage) |
| Java, .NET | Spring Boot 4.1.3 / 4.0.10 (3.5 and older: no open-source fix) · Quarkus 4.0.2.1 / 3.40.2.1 / 3.33.5.1 · ASP.NET Core 10.0.15 (SignalR) |
| Go, Dart | Echo 5.4.1 / 4.16.1 · pgx 5.9.0 · Serverpod 4.2.0 / 3.4.14 (predictable reset codes in legacy `serverpod_auth_server`) |

## Checklist

- [ ] The recommendation names the framework, the runner-up and the deciding question from *Choose in this order*.
- [ ] No performance claim without a measurement of this application (P1).
- [ ] Exact package names and versions were looked up in the registry today, and the lockfile is committed (S17).
- [ ] The chosen version is inside its support window and not below *Minimum patched versions*; none of its packages is marked **Avoid**, and each licence allows this use.
- [ ] Every row of *Switch these on* and the framework's row in *Exact settings* is applied, or named as a gap in the report.
- [ ] A new route without annotations is denied to anonymous callers (S7).
- [ ] Every server function, loader and action validates its input and authenticates and authorizes by itself; the public ones are marked as public (S2, S7, S8).
- [ ] A search of the client bundle finds no secret (S11).
- [ ] The domain code does not import the framework where `references/architecture.md` asks for that boundary.
