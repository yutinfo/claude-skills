# Rust — secure and fast

Read this before writing or reviewing any `.rs` file or `Cargo.toml`: exact APIs per rule, the traps that cause incidents, the commands that prove the work.
The compiler rules out data races and use-after-free in safe code. It does not rule out injection, missing ownership checks, panics on request data, blocked executors, or a handler dropped half-way.

**Contents:** Orient · Security rules (table, then nine traps) · Performance rules (table, then six traps) · Concurrency model · Errors and resources · Frameworks and architecture fit · Verify · Checklist

**Baseline** (checked 2026-12)

| What | Current |
|---|---|
| Rust | 1.100 stable, 1.101 due 2026-12-24 (a new stable every six weeks; only the latest gets fixes), edition 2024 |
| Package manager, formatter, linter | cargo with a committed `Cargo.lock`, `cargo fmt`, `cargo clippy` |
| Tests | `cargo test`, `cargo-nextest` 0.9 (does not run doctests), `proptest` 1, `cargo-fuzz` 0.13 and Miri (both need nightly) |
| Dependency audit | `cargo-audit` 0.23, `cargo-deny` 0.22, `cargo-vet` 0.10 |
| Benchmark / profiler | `criterion` 0.8, `divan` 0.1 / `cargo flamegraph` (crate `flamegraph`), `samply` 0.13, `dhat` 0.3, `tokio-console` |
| Web / data | axum 0.8 with tower-http 0.7, actix-web 4, tokio 1, reqwest 0.13, tonic 0.14 / sqlx 0.9, diesel 2.4, sea-orm 2.0 |
| Security crates | argon2 0.6, rand 0.10, getrandom 0.4, subtle 2.6, secrecy 0.10, jsonwebtoken 12, rustls 0.23 |
| Do not add (RustSec: unmaintained or unsound) | `bincode`, `serde_yml`, `dotenv` (use `dotenvy`), `async-std`, `fxhash`, `backoff`, `paste`, `rustls-pemfile`. `serde_yaml` is marked deprecated by its author |

The project's manifest decides; this table only tells you what is current. Crates before 1.0 rename APIs in minor versions: check the version in `Cargo.lock` before copying a snippet.

## Orient
- `Cargo.toml` (`edition`, `rust-version`, `[workspace]`, `[features]`, `[lints]`, `[profile.*]`), `Cargo.lock`, `rust-toolchain.toml` (pinned compiler), `.cargo/config.toml` (flags, registries), `clippy.toml`, `deny.toml`, `supply-chain/` (cargo-vet), `.sqlx/` (offline query data), `migrations/`.
- `cargo tree -i <crate>` shows who pulls a crate in; `cargo tree -d` shows duplicates; `cargo info <crate>` confirms a crate exists.
- Build `cargo build --locked`, test `cargo test --locked`, lint `cargo clippy --all-targets`. Workspaces add `--workspace`. Never run cargo in an untrusted checkout: `build.rs` and proc macros execute code at build time, even for `cargo check`.

## Security rules in Rust
| ID | Use | Never |
|---|---|---|
| S1 SQL | sqlx: `query!` / `query_as!` (checked at compile time), `query(..).bind(v)`, `QueryBuilder::push_bind`. Diesel: the DSL, `sql_query(..).bind::<Text, _>(v)`. SeaORM: `ColumnTrait` filters, `Statement::from_sql_and_values`, `raw_sql!`, `Expr::cust_with_values` | `format!` into SQL; `AssertSqlSafe(..)` or `QueryBuilder::push` with request data; `diesel::dsl::sql`, `Statement::from_string` or `Expr::cust` with request data |
| S1 process | `Command::new("/abs/path").args([..]).arg("--").arg(user)`, `env_clear()` | `Command::new("sh").arg("-c")`; user data in a position where a leading `-` is read as an option |
| S2 | serde structs with enums, `Uuid`, `NonZeroU32`; `#[serde(deny_unknown_fields)]` on request bodies you define (not on logs, events or third-party payloads, whose producers add fields); `garde` or `validator` for ranges; `T::try_from` for narrowing | `as` on external numbers; `Json<serde_json::Value>` as an input type; `f64` for money (use `i64` cents or `rust_decimal`) |
| S3 | askama `.html` templates, maud `html!`, leptos / dioxus views (auto-escaped); `ammonia::clean` (>= 4.2.5) for user HTML; allow only `https:` in user links | askama `\|safe` or a `.txt` template served as HTML; maud `Html::from_already_escaped` (0.27: `PreEscaped`); leptos `inner_html`; dioxus `dangerous_inner_html`; CSV cells starting with `= + - @` (the `csv` crate does not neutralize them) |
| S4 | `serde_json` >= 1.0.157 (depth limit 128); `quick-xml` >= 0.41; `serde-saphyr` for YAML; `postcard` for binary | serde_json `unbounded_depth`; `#[serde(untagged)]` on untrusted input (buffers the value, tries every variant) |
| S5 | the path check below or `cap_std::fs::Dir`; `Uuid::new_v4()` names with `OpenOptions::create_new(true)`; `infer::get` for the type; `image::ImageReader::limits`; `zip` >= 9.0.5 with `enclosed_name()` and `.take(max)` per entry | `base.join(user)` alone; `field.file_name()` in a path; trusting `Content-Type` |
| S6 | the guarded `reqwest` client below | `reqwest::get(user_url)`; `Client::new()` for user URLs (follows 10 redirects, no total timeout) |
| S7 | an extractor (`impl FromRequestParts for AuthUser`) in every handler signature; jsonwebtoken `Validation::new(alg)` + `set_audience` + `set_issuer` + `set_required_spec_claims(&["exp","aud","iss"])` | algorithm read from the token header; `jsonwebtoken::dangerous::*`; relying on `set_issuer` alone (a token without `iss` passes) |
| S8 | `WHERE id = $1 AND owner_id = $2`; separate input and output structs | `Path(id)` queried without the caller; `Serialize` on the entity |
| S9 | `argon2` in `spawn_blocking` behind a `Semaphore`; `session.cycle_id()` after login, `session.flush()` on logout (tower-sessions) | hashing in the async handler; sha2 for passwords; `MemoryStore` in production |
| S10 | `getrandom::fill` for keys and tokens (`rand::rng()` is also a CSPRNG); `subtle::ConstantTimeEq`, `Mac::verify_slice`; `aes-gcm` / `chacha20poly1305`; rustls | `SmallRng`, `seed_from_u64` for secrets; `==` on secrets; `tls_danger_accept_invalid_certs` / `danger_accept_invalid_certs` |
| S11 | `secrecy::SecretString` (redacted `Debug`), `zeroize::Zeroizing`; `err.without_url()` before logging a reqwest error | `#[derive(Debug)]` over a `String` secret; `env!("API_KEY")` (compiled into the binary) |
| S12 | `PgSslMode::VerifyFull` for a remote database; output DTOs | sqlx's default `PgSslMode::Prefer` over a network (falls back to plaintext) |
| S13 | `DefaultBodyLimit::max(n)` (axum default 2 MB), `RequestBodyLimitLayer` when reading raw `Body`; actix `JsonConfig::limit`, actix-web >= 4.18.2 with actix-http >= 3.21.3; `tower_governor`; `RegexBuilder::size_limit` + input length cap | `DefaultBodyLimit::disable()`; user-supplied patterns with default limits; `fancy-regex` (backtracks) on untrusted input; `Vec::with_capacity(n_from_request)` |
| S14 | one conditional `UPDATE .. WHERE balance_cents >= $1` and check `rows_affected()`; `pool.begin()`; unique idempotency key | read, compare in Rust, then write; an in-process `Mutex` as the only guard when several instances run |
| S15 | `tower_http::csrf::CsrfLayer` (0.7+), `CorsLayer::new().allow_origin([..])`, `SetResponseHeaderLayer` for CSP / HSTS / nosniff | `CorsLayer::permissive()` / `very_permissive()` on authenticated routes |
| S16 | one `AppError` with `IntoResponse` (below); `tracing` fields `error = ?e` | `e.to_string()` in a 5xx body; `RUST_BACKTRACE` output to clients |
| S17 | committed `Cargo.lock`, `--locked` in CI, `cargo audit`, `cargo deny check`; cargo 1.100+: `[registry] global-min-publish-age = "7 days"` in `.cargo/config.toml` | a crate name from memory (malicious look-alikes are published regularly); `git = ".."` without `rev` |
| S18 | `unsafe_code = "forbid"` in `[lints.rust]`; else `// SAFETY:` + Miri + fuzzing | `static mut`, `transmute`, `get_unchecked`, `from_utf8_unchecked` on external data |
| S19 | a runtime database role without DDL rights (run migrations with another role); metrics and `tokio-console` listeners on `127.0.0.1` | debug builds in production; `sqlx::migrate!` run by the request-serving role |
| S20 | parse model output into a `deny_unknown_fields` struct and validate it like a request body | model output passed to `Command`, SQL or `inner_html` |

### S1 — SQL and commands
sqlx 0.9 rejects a runtime-built `String` as SQL unless it is wrapped in `AssertSqlSafe`, which only silences the compiler. Build dynamic SQL with `QueryBuilder` (`use sqlx::{AssertSqlSafe, Postgres, QueryBuilder}`).
```rust
// BAD: the value and the sort column are spliced in; AssertSqlSafe only hides it from the compiler
let sql = format!("SELECT id, total_cents FROM orders WHERE status = '{status}' ORDER BY {sort}");
let rows = sqlx::query_as::<_, OrderRow>(AssertSqlSafe(sql)).fetch_all(pool).await?;
// GOOD: values are bound, the column comes from a fixed match, tenant scope and LIMIT always present
let column = match filter.sort.as_str() {
    "created" => "created_at", "total" => "total_cents",
    _ => return Err(AppError::Invalid("sort".into())),
};
let mut q = QueryBuilder::<Postgres>::new("SELECT id, total_cents FROM orders WHERE tenant_id = ");
q.push_bind(user.tenant_id);
if let Some(status) = &filter.status { q.push(" AND status = ").push_bind(status); }
q.push(" ORDER BY ").push(column).push(" DESC, id DESC LIMIT ").push_bind(i64::from(filter.limit.clamp(1, 100)));
let rows = q.build_query_as::<OrderRow>().fetch_all(pool).await?;
// BAD: Command::new("sh").arg("-c").arg(format!("file {path}")): `path` can contain `; rm -rf /`
// GOOD: tokio::process::Command, no shell, "--" ends the options, bounded in time
let run = Command::new("/usr/bin/file").args(["--brief", "--mime-type", "--"]).arg(path)
    .env_clear()
    .kill_on_drop(true) // the timeout drops the future; without this the process lives on
    .output();
let out = tokio::time::timeout(Duration::from_secs(5), run).await??;
anyhow::ensure!(out.status.success(), "file exited with {}", out.status); // a non-zero exit is not an Err
```

### S2 / S4 / S13 — Untrusted JSON into types
Unknown fields are ignored by default. garde refuses to compile when a field has no rule, so none is forgotten.
```rust
// GOOD: unknown fields rejected, every collection, string and number bounded
#[derive(Deserialize, garde::Validate)]
#[serde(deny_unknown_fields)] // serde does not support this together with #[serde(flatten)]
struct NewOrder {
    #[garde(length(min = 1, max = 100), dive)] items: Vec<NewItem>,
    #[garde(length(chars, max = 500))] note: Option<String>,
}
#[derive(Deserialize, garde::Validate)]
#[serde(deny_unknown_fields)]
struct NewItem { // no price field: the price comes from the database
    #[garde(skip)] product_id: Uuid, // the type already validates it
    #[garde(range(min = 1, max = 1_000))] quantity: u32,
}
// First line of the handler, which receives Json(body): Json<NewOrder>
body.validate().map_err(|report| AppError::Invalid(report.to_string()))?;
```

### S7 / S8 — Identity in the signature, ownership in the query
```rust
// BAD: no AuthUser argument and "SELECT * FROM invoices WHERE id = $1": serves every invoice to anyone
// GOOD: the extractor runs first, so without a verified caller the handler never runs
impl FromRequestParts<AppState> for AuthUser {
    type Rejection = AppError;
    async fn from_request_parts(parts: &mut Parts, st: &AppState) -> Result<Self, AppError> {
        let header = parts.headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok());
        let token = header.and_then(|v| v.strip_prefix("Bearer ")).ok_or(AppError::Unauthorized)?;
        // jwt_key: DecodingKey, jwt_rules: the Validation from row S7; both built once at startup
        let jwt = jsonwebtoken::decode::<Claims>(token, &st.jwt_key, &st.jwt_rules).map_err(|_| AppError::Unauthorized)?;
        Ok(Self { id: jwt.claims.sub, tenant_id: jwt.claims.tenant_id })
    }
}
// GOOD: ownership is part of the query; someone else's id is a 404
async fn get_invoice(user: AuthUser, State(st): State<AppState>, Path(id): Path<Uuid>) -> Result<Json<InvoiceDto>, AppError> {
    let dto = sqlx::query_as("SELECT id, total_cents FROM invoices WHERE id = $1 AND owner_id = $2")
        .bind(id).bind(user.id)
        .fetch_optional(&st.pool).await?.ok_or(AppError::NotFound)?;
    Ok(Json(dto))
}
```
`Router::layer` wraps only the routes added **before** it: a `.route(..)` after `.layer(auth)` is public. With cookie sessions, extract `axum_login::AuthSession` instead of a bearer token.

### S5 — Paths
`Path::join` with an absolute argument **replaces** the base: `Path::new("/srv/files").join("/etc/passwd")` is `/etc/passwd`. `canonicalize` needs the path to exist, so for a new file generate the name instead.
```rust
// GOOD: plain components only, then compare canonical with canonical (symlinks resolved)
async fn open_inside(base: &Path, requested: &str) -> Result<fs::File, AppError> { // tokio::fs
    let rel = Path::new(requested);
    if !rel.components().all(|c| matches!(c, Component::Normal(_))) { return Err(AppError::NotFound); } // absolute, "..", drive
    let base = fs::canonicalize(base).await.map_err(anyhow::Error::from)?;
    let path = fs::canonicalize(base.join(rel)).await.map_err(|_| AppError::NotFound)?;
    if !path.starts_with(&base) { return Err(AppError::NotFound); } // a symlink led outside
    let file = fs::File::open(&path).await.map_err(|_| AppError::NotFound)?;
    if file.metadata().await.map_err(anyhow::Error::from)?.is_file() { Ok(file) } else { Err(AppError::NotFound) }
}
```
`Path::starts_with` compares whole components; `str::starts_with` would accept `/srv/files-private`. If other users can write inside the base, use `cap_std::fs::Dir::open`, which has no gap between check and open.

### S6 — Fetching a user-supplied URL
If the permitted hosts are known, compare `url.host_str()` with that allowlist and refuse the rest; the code below is for features that must accept any public host. The check belongs in the resolver, so reqwest connects to exactly the addresses that were checked. IP literals skip the resolver and need their own check. Add your own public addresses to `is_public`. Imports: `anyhow::{Context, ensure}`, `reqwest::{Client, redirect}`, `url::Url`. `Ipv4Addr::is_global` is still nightly-only.
```rust
fn is_public(ip: IpAddr) -> bool {
    match ip.to_canonical() { // ::ffff:127.0.0.1 -> 127.0.0.1
        IpAddr::V4(v4) => !matches!(v4.octets(),
            [0 | 10 | 127 | 224..=255, ..] | [100, 64..=127, ..] | [169, 254, ..] | [172, 16..=31, ..]
                | [192, 168, ..] | [192, 0, 0 | 2, _] | [192, 88, 99, _] | [198, 18 | 19, ..]
                | [198, 51, 100, _] | [203, 0, 113, _] | [168, 63, 129, 16]), // the last is Azure's platform address
        IpAddr::V6(v6) => match v6.segments() { // global unicast 2000::/3 minus its special ranges
            [0x2001, b, ..] => b >= 0x0200 && b != 0x0db8,
            [0x3fff, b, ..] => b >= 0x1000,
            [a, ..] => a & 0xe000 == 0x2000 && a != 0x2002, // 6to4 embeds an IPv4 address
        },
    }
}
struct PublicOnly;
impl reqwest::dns::Resolve for PublicOnly {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async move {
            let found = tokio::net::lookup_host((name.as_str(), 0)).await?;
            let safe: Vec<SocketAddr> = found.filter(|a| is_public(a.ip())).collect();
            if safe.is_empty() { return Err("no public address".into()); }
            Ok(Box::new(safe.into_iter()) as reqwest::dns::Addrs)
        })
    }
}
fn untrusted_url_client() -> reqwest::Result<Client> { // build once, share through the app state
    Client::builder().dns_resolver(PublicOnly).no_proxy() // a proxy would resolve the name itself
        .https_only(true).redirect(redirect::Policy::none())
        .connect_timeout(Duration::from_secs(3)).timeout(Duration::from_secs(10)).build() // total, body included
}
async fn fetch(client: &Client, raw: &str, max: usize) -> anyhow::Result<Vec<u8>> {
    let url = Url::parse(raw)?;
    ensure!(url.port_or_known_default() == Some(443) && url.username().is_empty() && url.password().is_none(), "url not allowed");
    match url.host().context("no host")? {
        url::Host::Ipv4(ip) => ensure!(is_public(ip.into()), "address not allowed"),
        url::Host::Ipv6(ip) => ensure!(is_public(ip.into()), "address not allowed"),
        url::Host::Domain(_) => {} // checked by the resolver
    }
    let mut res = client.get(url).send().await?.error_for_status()?;
    let mut body = Vec::new();
    while let Some(chunk) = res.chunk().await? { // not .bytes() / .text() / .json(): they have no size limit
        ensure!(body.len() + chunk.len() <= max, "response too large");
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}
```

### S9 / S10 / S11 — Passwords, tokens, comparison, secrets
`Argon2::default()` is Argon2id with 19 MiB, t=2, p=1, but `verify_password` uses the parameters inside the **stored** string: create `dummy_phc` with the same ones, and rehash at login after you raise them. To store: `Argon2::default().hash_password(bytes)?.to_string()` (it generates the salt). rand 0.10 renamed `OsRng` to `SysRng`. Imports: `argon2::{Argon2, PasswordHasher, PasswordVerifier, password_hash::phc::PasswordHash}`, `secrecy::{ExposeSecret, SecretString}`, `hmac::{Hmac, KeyInit, Mac}`, `sha2::{Digest, Sha256}`.
```rust
// GOOD: off the executor, memory and waiting time bounded, a hash is computed for unknown users too
async fn verify(&self, password: SecretString, stored: Option<String>) -> Result<bool, AppError> {
    let slot = tokio::time::timeout(Duration::from_secs(2), self.slots.clone().acquire_owned()).await;
    let Ok(Ok(permit)) = slot else { return Err(AppError::Busy) }; // slots: Arc<Semaphore>, min(cores, RAM budget / 19 MiB)
    let known = stored.is_some();
    let phc = stored.unwrap_or_else(|| self.dummy_phc.clone()); // a real hash made at startup
    let matches = tokio::task::spawn_blocking(move || {
        let _permit = permit; // held until the hash ends, even if the request is dropped
        let parsed = PasswordHash::new(&phc)?;
        anyhow::Ok(Argon2::default().verify_password(password.expose_secret().as_bytes(), &parsed).is_ok())
    });
    Ok(matches.await.map_err(anyhow::Error::from)?? && known)
}
// GOOD: send the token, store only its hash (with expiry and single use)
fn new_reset_token() -> Result<(SecretString, [u8; 32]), getrandom::Error> {
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw)?;
    let token = hex::encode(raw);
    let digest = Sha256::digest(token.as_bytes()).into();
    Ok((token.into(), digest))
}
// GOOD: constant-time. For two plain secrets: bool::from(a.ct_eq(b)) from subtle
fn webhook_is_genuine(key: &[u8], body: &[u8], signature: &[u8]) -> bool {
    Hmac::<Sha256>::new_from_slice(key).is_ok_and(|mac| mac.chain_update(body).verify_slice(signature).is_ok())
}
```
A config struct with `key: SecretString` prints `SecretBox<str>([REDACTED])` under `{:?}`; with `key: String` one `debug!(?config)` leaks it. Deserializing a `SecretString` needs secrecy's `serde` feature.

### S3 — HTML
```rust
// BAD:  source = "<p>{{ bio|safe }}</p>" is stored XSS
// GOOD: escaped text; `json|safe` is the form for <script>, because the json filter emits < > & ' as \u00XX
#[derive(Template)]
#[template(source = "<p>{{ bio }}</p><script>const user = {{ user|json|safe }};</script>", ext = "html")]
struct Profile<'a> { bio: &'a str, user: &'a UserDto } // `json` needs askama's serde_json feature
```
Escaping does not check URLs: `<a href="{{ url }}">` still accepts `javascript:`. Parse with `Url` and require `scheme() == "https"`.

### S13 / S16 — A panic or a wrapped integer on request data
A panic drops the connection and poisons any `std::sync::Mutex` it held; with `panic = "abort"` one request kills the process. Stack overflow (recursion over nested input) and failed huge allocations always kill it.
```rust
// BAD: every line can be broken by a request
let prefix = &token[..8]; // too short, or byte 8 is inside a character
let cents = (price_cents * qty as i64) as i32; // wraps in release, then truncates
let row = &rows[offset as usize]; // out of bounds; `total / count` with count == 0 is the same bug
// GOOD: every failure is a 4xx or a defined value
let prefix = token.get(..8).ok_or_else(|| invalid("token"))?;
let cents = price_cents.checked_mul(i64::from(qty)).ok_or_else(|| invalid("quantity"))?;
let mean = total.checked_div(count).unwrap_or(0);
let row = usize::try_from(offset).ok().and_then(|i| rows.get(i)).ok_or(AppError::NotFound)?;
```
Set `overflow-checks = true` in `[profile.release]` (it is off there by default) so a missed case stops instead of wrapping. Add `CatchPanicLayer` as the last net. Keep `panic = "unwind"` for servers.

### S18 — `unsafe`
Reach for `unsafe` only for FFI or after a profile shows the safe version is the bottleneck. Keep each block to one operation, behind a safe function that checks the preconditions; write `// SAFETY:` naming the bound, alignment, initialization, lifetime and aliasing facts that hold; test it with `cargo +nightly miri test` (Miri cannot run most FFI: use sanitizers there) and fuzz it. Turn on `clippy::undocumented_unsafe_blocks`. If a dedicated Rust memory-model skill is installed, use it for unsafe code, lifetimes and FFI.

## Performance rules in Rust
| ID | Do | Avoid |
|---|---|---|
| P1 | `criterion` / `divan` for functions, `samply record` or `cargo flamegraph` for the process, `dhat` for the heap, `tokio-console` for tasks; `std::hint::black_box` | any timing of a debug build |
| P2 | `HashMap` / `HashSet` lookups, `sort_unstable`, `select_nth_unstable`, `BinaryHeap` for top-k | `vec.contains`, `vec.remove(0)`, `iter().find` inside a loop |
| P3 | `Vec::with_capacity` (from a trusted or clamped length), `VecDeque`, `Box<str>` / `Arc<str>` for many immutable strings, `SmallVec` / `ArrayVec` for short lists | `LinkedList`, `Vec<Vec<T>>` for a matrix |
| P3 hashing | default SipHash for keys from outside (resists collision attacks); `rustc-hash` or `foldhash` only for keys you generate | `FxHashMap` keyed by request data |
| P4 | `&str` / `&[T]` / `impl AsRef<str>` parameters, `Cow<'_, str>` when a copy is rare, `write!` into one `String`, `clear()` + reuse; iterators, `zip`, `chunks_exact` (no bounds checks) | `for i in 0..n { a[i] + b[i] }`; `clone()` to satisfy the borrow checker, `collect()` between iterator steps, `format!` in a loop |
| P5 | `BufReader` / `BufWriter` + `flush()?`, `.take(max)`, sqlx `.fetch(..)`, `Body::from_stream`, `ReaderStream` | `fs::read` / `read_to_end` / `lines()` on untrusted or large input; `println!` in a hot loop (lock and flush: use a locked `BufWriter`) |
| P6 | `= ANY($1)`, `UNNEST` bulk insert; Diesel `belonging_to` + `grouped_by`; SeaORM `load_many`, `insert_many` | a query inside `for` or inside `join_all` |
| P7 | `PgPoolOptions::max_connections(n).acquire_timeout(3s)` (defaults 10 and 30 s); `PgConnectOptions::options([("statement_timeout", "5s")])` | a pool per request; a transaction or pooled connection held across an HTTP call |
| P8 | one `reqwest::Client` in the state (it is an `Arc` inside), `CompressionLayer` | `Client::new()` per call |
| P9 | tokio for waiting; `spawn_blocking` (up to 512 threads) for blocking I/O; rayon for CPU; `buffered(n)` / `JoinSet` + `Semaphore` | `std::thread::sleep`, `std::fs`, hashing, image or big JSON work in `async fn`; `join_all` over a list from a request |
| P10 | copy out, drop the guard, then await; atomics for counters; `RwLock` only for long reads; `DashMap` / sharding / `parking_lot` when a profile shows contention | a guard across `.await`; holding a `DashMap` `Ref` while touching the same map (deadlock) |
| P11 | `tokio::time::timeout`, `TimeoutLayer::with_status_code`, `Client::builder().timeout(..)` (reqwest has no default) | an `.await` on the network without one |
| P12 | `moka::future::Cache` with `max_capacity`, `time_to_live`, `try_get_with` (one load per key), tenant id in the key | `static CACHE: LazyLock<Mutex<HashMap>>` that only grows |
| P13 | `apalis` or a queue table; `LazyLock<Regex>` | `Regex::new` per call |
| P14 | the release profile below; `jemalloc` / `mimalloc` measured on musl or allocation-heavy services; in a CPU-limited container check `available_parallelism()` | shipping `cargo build` output; `target-cpu=native` for mixed hosts |
| P16 | `tracing` spans around I/O, `metrics`, `opentelemetry`; benchmarks in CI | dropping `overflow-checks` or validation for speed |

### P14 — Build profiles
```toml
[profile.release]
lto = "thin"            # "fat" is slower to build; keep whichever measures better
codegen-units = 1
overflow-checks = true  # debug info is stripped by default when `debug` is off
[profile.profiling]     # cargo build --profile profiling
inherits = "release"
debug = "line-tables-only"
```

### P4 — Allocation in loops
```rust
// BAD:  for u in users.clone() { out += &format!("{}: {}\n", u.name, u.visits); }  (a copy, then a String per row)
// GOOD: borrow, one buffer; needs `use std::fmt::Write as _;`
let mut out = String::with_capacity(users.len() * 32);
for u in &users { let _ = writeln!(out, "{}: {}", u.name, u.visits); } // writing to a String cannot fail
```

### P5 — Large line-based input: one buffer, bounded lines, borrowed fields
`BufRead::lines()` allocates per line and has no length limit: one endless line exhausts memory.
```rust
#[derive(Deserialize)]
struct Event<'a> {
    #[serde(borrow)] kind: Cow<'a, str>, // &'a str fails on a string with an escape; Option<Cow<..>> / Vec<Cow<..>> always allocate, even with borrow
    ms: u64,
}
// GOOD: constant memory for any file size
fn total_ms(input: impl Read, max_line: u64) -> io::Result<u64> {
    let mut reader = io::BufReader::with_capacity(64 * 1024, input);
    let mut line = Vec::with_capacity(4 * 1024);
    let mut total = 0u64;
    loop {
        line.clear(); // keeps the capacity
        if reader.by_ref().take(max_line.saturating_add(1)).read_until(b'\n', &mut line)? == 0 { return Ok(total); }
        if line.len() as u64 > max_line { return Err(io::Error::new(io::ErrorKind::InvalidData, "line too long")); }
        let event: Event = serde_json::from_slice(&line)?;
        if event.kind == "request" { total = total.saturating_add(event.ms); }
    }
}
```

### P9 — CPU work inside `async`
A worker thread runs many tasks; code that computes for more than about 100 µs without an `.await` stalls all of them, and `timeout` cannot interrupt it.
```rust
// BAD:  let resized = decode_and_resize(&bytes)?; every other request on this worker waits for it
// GOOD: a rayon pool computes, the task only waits; no free slot is a 503, because each waiter would keep its `bytes` in memory
let permit = st.cpu_slots.clone().try_acquire_owned().map_err(|_| AppError::Busy)?;
let (tx, rx) = tokio::sync::oneshot::channel();
st.cpu_pool.spawn(move || {
    let _permit = permit;
    let _ = tx.send(decode_and_resize(&bytes)); // Err only if the caller went away
});
let resized = rx.await??; // RecvError: the job panicked
```
Build `cpu_pool` with `rayon::ThreadPoolBuilder::new().panic_handler(..)`: without a handler, a panic in a spawned rayon job **aborts the process**. For occasional jobs `spawn_blocking` is enough.

### P9 / P11 — Bounded fan-out
```rust
// BAD: 10 000 SKUs open 10 000 sockets, and one stuck call blocks the result forever
let prices = futures::future::try_join_all(skus.into_iter().map(|s| price(client, s))).await?;
// GOOD: at most 16 in flight, each with a deadline, output in input order
let prices: Vec<u64> = futures::stream::iter(skus)
    .map(|sku| async move { tokio::time::timeout(Duration::from_secs(2), price(client, sku)).await? })
    .buffered(16) // StreamExt; buffer_unordered(16) when order does not matter
    .try_collect().await?; // TryStreamExt; the first error cancels the rest
```

### P6 — N+1 and bulk writes in sqlx
```rust
// BAD: one round trip per order: for o in &orders { items_of(pool, o.id).await?; }
// GOOD: one query for the page, grouped in memory. Bounded because both are capped: 100 orders, 100 items each (NewOrder)
let ids: Vec<Uuid> = orders.iter().map(|o| o.id).collect();
let items: Vec<Item> = sqlx::query_as("SELECT order_id, sku, qty FROM order_items WHERE order_id = ANY($1)")
    .bind(&ids).fetch_all(pool).await?;
let mut by_order: HashMap<Uuid, Vec<Item>> = HashMap::with_capacity(ids.len());
for item in items { by_order.entry(item.order_id).or_default().push(item); }
// GOOD: one INSERT per batch (split above about 1 000 rows). UNNEST pads a shorter array with NULLs: build both from one list
let (skus, qtys): (Vec<String>, Vec<i32>) = new_items.into_iter().map(|i| (i.sku, i.qty)).unzip();
sqlx::query("INSERT INTO order_items (order_id, sku, qty) SELECT $1::uuid, * FROM UNNEST($2::text[], $3::int4[])")
    .bind(order_id).bind(&skus).bind(&qtys).execute(&mut *tx).await?;
```

## Concurrency model
- **Parallel:** OS threads, rayon, and tokio tasks on the multi-thread runtime (`tokio::spawn` needs `Send + 'static`). actix-web runs one single-threaded runtime per worker: use `web::block` for blocking work.
- **Shared state:** `Arc<T>` for read-only, `Arc<Mutex<T>>` with `std::sync::Mutex` for short sections; `tokio::sync::Mutex` only when the guard must live across an `.await`. Set `clippy::await_holding_lock = "deny"`. An axum "Handler is not satisfied" error often means a non-`Send` guard lives across an `.await`; `#[axum::debug_handler]` names it.
- **Channels:** `mpsc::channel(n)`; `unbounded_channel` turns overload into out-of-memory.
- **Cancellation = drop.** A future can stop at any `.await`: on `timeout`, on a losing `select!` branch, and when the HTTP client disconnects. In a `select!` loop use cancel-safe calls (`mpsc::Receiver::recv`, `Interval::tick`, `TcpListener::accept`), not `read_exact`, `read_line` or `write_all`. `spawn_blocking` work cannot be cancelled once started.
- **Tasks:** dropping a `JoinHandle` detaches the task; dropping a `JoinSet` aborts its tasks. Always read the `JoinError`, or panics vanish.
```rust
// BAD: the client disconnects after the charge; axum drops the future and the order stays unpaid
let receipt = charge(&st.http, order.id).await?;
mark_paid(&st.pool, order.id, &receipt).await?;
// GOOD: a tracked task finishes the pair; the order id is the provider's idempotency key
let task = st.tracker.clone().spawn(async move { // tokio_util::task::TaskTracker
    let receipt = charge(&st.http, order.id).await?;
    mark_paid(&st.pool, order.id, &receipt).await
});
task.await??;
```
The task survives a disconnect, but it is not atomic: a database error or a crash after the charge still splits the pair. Store the intent before charging and reconcile open intents in a job. Shutdown order: `axum::serve(..).with_graceful_shutdown(signal)` → `tracker.close()` → `timeout(20s, tracker.wait())` → `pool.close()`; listen for SIGTERM, not only Ctrl-C.

## Errors and resources
- `thiserror` enums where callers branch on the error, `anyhow` + `.context("..")` in binaries. Propagate with `?`; allow `expect("reason")` only for startup and for facts proven on the line above.
- Never swallow: `let _ = fallible()`, `.ok()` or `unwrap_or_default()` on I/O, database or permission checks. An errored check is a denial.
- `Drop` cleans up but cannot report or await: call `flush()?` on a `BufWriter`, `sync_all()?` for durability, `tx.commit().await?` (a dropped sqlx transaction rolls back). `let _ = guard();` drops at once; `let _guard = ..` keeps it.
```rust
// GOOD: internals go to the log, a fixed message goes to the client
#[derive(Debug, thiserror::Error)]
enum AppError {
    #[error("invalid input: {0}")] Invalid(String), #[error("not found")] NotFound,
    #[error("unauthorized")] Unauthorized, #[error("busy")] Busy,
    #[error(transparent)] Db(#[from] sqlx::Error),
    #[error(transparent)] Internal(#[from] anyhow::Error), // `?` on other errors: .map_err(anyhow::Error::from)
}
impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let (status, message) = match &self {
            Self::Invalid(why) => (StatusCode::BAD_REQUEST, why.as_str()),
            Self::NotFound | Self::Db(sqlx::Error::RowNotFound) => (StatusCode::NOT_FOUND, "not found"),
            Self::Unauthorized => (StatusCode::UNAUTHORIZED, "sign in first"),
            Self::Db(sqlx::Error::Database(e)) if e.is_unique_violation() => (StatusCode::CONFLICT, "already exists"),
            Self::Busy | Self::Db(sqlx::Error::PoolTimedOut) => (StatusCode::SERVICE_UNAVAILABLE, "try again later"),
            Self::Db(_) | Self::Internal(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
        };
        if status.is_server_error() { tracing::error!(error = ?self, "request failed"); }
        (status, Json(serde_json::json!({ "error": message }))).into_response()
    }
}
```

## Frameworks and architecture fit
| Style | Framework | Pick when |
|---|---|---|
| Minimal, Clean-friendly | **axum** 0.8 | default choice: tower middleware, tokio team, largest set of companion crates |
| High-performance | **actix-web** 4 | very high request rates, or the team knows it |
| Full-stack MVC | **loco** 1.4 (`loco-rs`; axum + SeaORM) | Rails-like speed: generators, auth, jobs, mailers |
| Batteries-included micro | **rocket** 0.5, **poem** 3 (OpenAPI; last release 2025-07), **salvo** 1 | the project already uses it |
| gRPC | **tonic** 0.14 | service-to-service; set `max_decoding_message_size` and `timeout` |
| Full-stack UI / desktop | **leptos** 0.8, **dioxus** 0.7 / **tauri** 2 | Rust in the browser (server functions are public endpoints: authorize each; build the WASM with `opt-level = "z"` and measure its size) / desktop with a web UI (minimal `capabilities`, a strict CSP, validate every command argument) |

Companions: data **sqlx** (SQL-first), **diesel** + `diesel-async` (typed DSL), **sea-orm** (dynamic ORM) · validation `garde`, `validator` · sessions `tower-sessions` 0.15 + `tower-sessions-sqlx-store` 0.16, `axum-login` 0.19 · JWT `jsonwebtoken` (enable `aws_lc_rs` or `rust_crypto`) · jobs `apalis` 1 + `apalis-postgres` · tests `axum-test`, `testcontainers`, `wiremock` · telemetry `tracing-subscriber` (`.json()`), `metrics-exporter-prometheus`, `tracing-opentelemetry`.

**axum — switch on** (first listed is outermost; needs tower-http's `ServiceBuilderExt`):
```rust
let app = routes.layer(
    ServiceBuilder::new()
        .set_x_request_id(MakeRequestUuid).layer(TraceLayer::new_for_http()).propagate_x_request_id()
        .layer(CatchPanicLayer::new()) // a panic becomes a 500 instead of a dropped connection
        .layer(TimeoutLayer::with_status_code(StatusCode::SERVICE_UNAVAILABLE, Duration::from_secs(10)))
        .layer(CsrfLayer::new()) // when a cookie authenticates
        .layer(DefaultBodyLimit::max(64 * 1024)),
);
```
**axum — watch out:** `axum::serve` has no header-read timeout, so slow clients hold sockets: put it behind a proxy that has one. `tower_governor` needs `into_make_service_with_connect_info::<SocketAddr>()`, and its `SmartIpKeyExtractor` trusts `X-Forwarded-For`: use it only behind your own proxy. Call its limiter's `retain_recent()` on an interval, or the key map only grows. **actix-web:** set `JsonConfig` / `FormConfig` / `PayloadConfig` limits and `client_request_timeout`; `App::wrap` order is reversed (last added runs first). **sqlx macros:** commit `.sqlx/` (`cargo sqlx prepare --workspace`), build CI with `SQLX_OFFLINE=true`.
```text
layered axum service                      Clean / Hexagonal workspace (arrows = Cargo dependencies)
src/main.rs        config, state, serve   crates/domain          entities, rules; no tokio, sqlx, axum
src/routes/        extract, validate      crates/application     use cases + port traits   -> domain
src/services/      rules, transactions    crates/infrastructure  sqlx, reqwest adapters    -> application
src/repositories/  sqlx queries, scoped   crates/api             axum handlers, main, DI   -> application, infrastructure
src/error.rs       AppError               Cargo.toml             [workspace.dependencies], [workspace.lints]
```
In the workspace a forbidden import does not compile, because the crate is not in `Cargo.toml`. For swappable ports prefer generics (`struct Pay<R: OrderRepo>`); `dyn` ports with async methods need `#[async_trait]`.

## Verify
```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo nextest run --workspace --locked && cargo test --doc --workspace   # or: cargo test --workspace --locked
cargo llvm-cov nextest --workspace                                       # coverage
cargo audit && cargo deny check                                          # advisories, licences, bans, sources
cargo +nightly miri test -p <crate-with-unsafe>
cargo +nightly fuzz run <target> -- -max_total_time=60                   # every parser of external bytes
cargo bench --bench <name> -- --save-baseline before                     # criterion; change one thing, then: -- --baseline before
cargo build --profile profiling && samply record ./target/profiling/<bin>   # or: cargo flamegraph --profile profiling
RUSTFLAGS="--cfg tokio_unstable" cargo run                               # with console_subscriber::init(); then: tokio-console
```
`no such command`: `cargo install --locked cargo-nextest cargo-audit cargo-deny`. Without `--bench <name>`, libtest rejects criterion's options. Passing means exit code 0 with no blanket `allow` added to get there. For request-facing crates set `unsafe_code = "forbid"` in `[lints.rust]` and, in `[lints.clippy]`, `await_holding_lock = "deny"` plus `"warn"` for `unwrap_used`, `expect_used`, `indexing_slicing`, `string_slice`, `arithmetic_side_effects`, `cast_possible_truncation` and `cast_sign_loss`; set `allow-unwrap-in-tests`, `allow-expect-in-tests` and `allow-indexing-slicing-in-tests` to `true` in `clippy.toml`. `-D warnings` makes each hit an error: fix it, or justify it with `#[expect(clippy::name, reason = "..")]`.

## Checklist
1. No `format!`, `push` or `AssertSqlSafe` carries request data into SQL; identifiers come from a `match`. (S1)
2. Input structs have `deny_unknown_fields`, bounded lengths and ranges; the body limit is set. (S2, S13)
3. Every non-public handler takes the auth extractor, and every query filters by that caller; no route is added after the auth layer. (S7, S8)
4. No `unwrap`, `expect`, `[i]`, `[a..b]`, unchecked arithmetic or `as` narrowing on external data. (S13, S16)
5. User paths pass the component and canonical checks; user URLs go through the guarded client. (S5, S6)
6. Passwords use argon2 in `spawn_blocking`; tokens use `getrandom::fill` and are stored hashed; secrets are compared in constant time and typed `SecretString`. (S9, S10, S11)
7. No blocking or CPU-heavy call sits in an `async fn`; no lock guard lives across an `.await`. (P9, P10)
8. Every network, database and process call has a timeout; fan-out, channels, caches and line lengths are bounded. (P11, P5, S13)
9. No query inside a loop; database writes that belong together are in one transaction; an external call plus a write has a stored intent, an idempotency key and a reconcile job. (P6, S14)
10. 5xx bodies carry a fixed message (detail in `tracing`); `cargo audit` and `cargo deny check` pass, `Cargo.lock` is committed; quoted numbers come from a release build. (S16, S17, P14)
