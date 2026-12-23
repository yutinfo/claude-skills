# Performance — P1–P16 in depth

Read this when the code must be fast, handles large data, or the user says "slow", "memory" or "scale".
It is language-neutral: it owns the definitions of P1–P16, the measuring method, caching and capacity arithmetic. Exact APIs and commands are in `references/lang/<language>.md`.

## Contents

- Before the rules: The optimization loop · Fix now vs. measure first
- **Method:** P1 Measure first · P2 Fix the algorithm before the constant. **Memory and CPU:** P3 Right data structures · P4 Fewer allocations on hot paths · P5 Stream and bound
- **I/O and data:** P6 Batch, don't chat · P7 Database discipline · P8 Network efficiency. **Concurrency and resilience:** P9 Match concurrency to the workload · P10 Minimize contention · P11 Timeouts and budgets everywhere
- **Work avoidance:** P12 Cache deliberately · P13 Do less on the request path. **Platform:** P14 Build and runtime settings · P15 Client-side performance · P16 Observable and safe
- After the rules: Profiler and benchmark tools · Numbers worth knowing · Capacity arithmetic · Checklist

## The optimization loop

1. **Metric and target.** One number with a threshold: "p95 of `GET /orders` under 200 ms at 100 req/s", "export of 1 M rows under 512 MB peak memory". Without a target there is no way to know when to stop; once it is met, stop.
2. **Baseline.** Measure the current code on realistic data and write the number down (P1).
3. **Profile.** CPU profile, allocation profile, or query log / trace, whichever matches the metric. The bottleneck is where the time goes, not where you suspect.
4. **Hypothesis.** One sentence: "62% of the time is 101 queries; batching makes it 2."
5. **One change.** Change only that, so the result can be attributed.
6. **Re-measure.** Same machine, same data, same command. If the gain is inside the noise, revert and keep the simpler code.
7. **Guard.** Keep the benchmark, or a query-count / size assertion, in CI so the gain cannot silently regress (P16).

## Fix now vs. measure first

These six are **fixed on sight, without a profile**: their cost grows with data or traffic, so small test data hides them. Report the gain as "expected" unless you measured it.

| Always fix | Rule |
|---|---|
| A query or network call inside a loop over data that can grow (N+1) | P6 |
| O(n²) or worse over data that can grow | P2 |
| A filter, join or sort column with no index on a table that grows | P7 |
| An unbounded load: no `LIMIT`, a whole file / body / result set in memory, an unbounded queue or cache | P5, P12 |
| A network or database call with no timeout | P11 |
| A blocking call on an event loop or async executor | P9 |

**Everything else waits for a profile** that shows the code on the hot path: inlining, clever loops, custom allocators, object pools, lock-free structures, new caches, `unsafe`, SIMD, swapping a library for a "faster" one.

## Method

### P1 — Measure first

A performance claim needs a number produced in this session. Without one, write "expected", never "faster": intuition about bottlenecks is wrong often enough that unmeasured tuning mostly adds complexity.

- **Percentiles, not averages.** Report p50, p95, p99 and max. 90 requests at 10 ms plus 10 at 1 s average 109 ms, yet one user in ten waits a full second. Never average percentiles from several machines; recompute them from the merged samples or histograms.
- **Warm up.** Discard the first runs: JIT compilation (JVM, .NET, V8, YJIT), cold caches and unopened connection pools make them unrepresentative. Use a benchmark harness (tool table below), not a hand-written loop around a clock, and consume every result (`std::hint::black_box`, JMH `Blackhole`): an optimizer deletes a computation whose result is unused, and the benchmark then times an empty loop.
- **Noise.** At least 10 runs on a quiet machine; report the median and the spread. A difference smaller than the run-to-run spread is not a result.
- **Realistic data.** Production-like row counts, payload sizes and key skew. An O(n²) passes at n = 100, and a database planner picks different plans on a near-empty table.
- **Same machine, same mode.** Before and after on one host, optimized / production build (P14), same data, same command. Never compare numbers taken on different machines.
- **Load tests send at a fixed arrival rate** (for example k6's `constant-arrival-rate` executor). A closed loop that waits for each response slows down together with the server and hides the tail. Detail: `references/verification.md`.

Report in this shape:

```text
Metric: p95 latency of GET /orders?limit=50 at 100 req/s for 60 s, 1 M orders, release build, same host
Before: p50 41 ms | p95 480 ms | p99 910 ms | 101 queries per request
After:  p50  9 ms | p95  22 ms | p99  35 ms |   2 queries per request   (batched IN, P6)
Runs: 10 each, spread +/-4%. Not measured: behaviour above 100 req/s.
```

**Verify:** the report contains a before and an after line produced by the same command.

### P2 — Fix the algorithm before the constant

Know n for every loop: where it comes from and its enforced maximum. If n can grow (rows, items in a request, users), anything worse than O(n log n) is a defect, because a 10× larger input makes an O(n²) step 100× slower.

| Accidentally quadratic | Fix |
|---|---|
| `x in list`, `contains`, `includes`, `indexOf`, `find` inside a loop: O(n × m) | Build a set / map once before the loop (`blocked = set(ids)`); each lookup is O(1), the whole loop O(n + m) |
| Nested loop matching two collections by key | Index one side in a map keyed by the join key, then one pass over the other |
| Dedupe by scanning the output list for every item | A set of seen keys |
| String `+=` in a loop (immutable strings copy every time) | Builder / `join` (P4) |
| Insert or remove at the front of an array in a loop (`insert(0, x)`, `unshift`, `shift`, `pop(0)`) | Append then reverse, or a deque (P3) |
| Copying the accumulator each iteration (`[...acc, x]`, `acc + [x]`, `{...acc, k: v}` in `reduce`) | Mutate one local accumulator |
| Sorting inside a loop, or re-sorting after every insert | Sort once after the loop; a heap for a running top-k |
| Recomputing an aggregate inside a loop (`sum`, `max`, `count`, `len(filter(...))`) | Compute once before the loop; running total; prefix sums |

- **Choose by n.** n ≤ 1,000 and enforced: a simple O(n²) is acceptable. n around 10⁵: n² is 10¹⁰ steps (minutes), so it must be O(n log n). n ≥ 10⁷: O(n) or O(n log n) with streaming (P5), and memory layout (P3) starts to matter.
- **Precompute outside the loop:** compiled regexes, prepared statements, parsed configuration, lookup tables.

**Verify:** benchmark at n, 10n and 100n. Time growing ~10× per step is linear or n log n; ~100× per step is quadratic.

## Memory and CPU

### P3 — Right data structures

Pick the structure from the operation the code performs most; the wrong one turns an O(1) step into O(n) and scatters data across the heap.

| Need | Use | Avoid |
|---|---|---|
| Lookup by key | Hash map / dict | Scanning a list |
| Membership, dedupe | Hash set | List + `contains` |
| Ordered iteration, nearest key, range scan | Sorted array + binary search (static data); tree / B-tree map (`TreeMap`, `BTreeMap`, `std::map`, `SortedDictionary`) | Re-sorting a hash map on every read |
| FIFO queue, both ends | Deque (`ArrayDeque`, `VecDeque`, `collections.deque`) | `pop(0)` / `shift()` on a large array; linked list |
| Top-k, priority | Binary heap of size k: O(n log k) | Sorting everything, then slicing |
| Range / prefix queries over many rows | A database B-tree index (P7); in memory, a sorted array or prefix sums | A linear scan per query |
| Sequential data (the default) | Contiguous array / vector | Linked list: one cache miss per node |

- **Presize** when the count is known (`Vec::with_capacity(n)`, `make([]T, 0, n)`, `new ArrayList<>(n)`, `reserve(n)`): growth by doubling re-copies the data and briefly holds two copies.
- **Value vs reference layout.** An array of primitives or structs is one contiguous block; a collection of boxed objects (`List<Integer>`, a Python list of objects) adds a pointer and an object header per element. For millions of elements use primitive or typed arrays (`int[]`, `Float64Array`, `array` / NumPy, `Vec<u32>`, `[]int32`).
- **No needless copies.** Pass references, slices or views; copy only when the callee must own or mutate the data.
- **Numeric types.** Money: integer minor units or a decimal type, never binary floating point (S14). Counters and sizes that can pass 2³¹: 64-bit. Integers above 2⁵³ − 1 in JavaScript / JSON: string or `BigInt`. Check arithmetic on external values for overflow (S18).

**Verify:** heap or allocation profile before and after, at realistic n.

### P4 — Fewer allocations on hot paths

Applies only to code a profile shows to be hot (per item or per request at volume). Elsewhere write the clear version: allocation is cheap until it happens millions of times.

| Where allocations hide | Fix |
|---|---|
| String building: `+=` or formatting per iteration | Builder (`StringBuilder`, `strings.Builder`, `String::with_capacity`, `"".join(parts)`), or write straight to the output stream |
| Boxing: primitives in generic collections, `interface{}` / `any` / `object` parameters | Primitive arrays, specialized collections, generics over value types |
| Closures and iterator / stream / LINQ chains created per element in an inner loop | Hoist out of the loop; a plain loop on the hot path |
| Intermediate collections: `map().filter().map()` building a list per step, `split` to read one field, `readlines()` | Lazy iterators / generators / sequences; one pass |
| Defensive copies: `clone()`, `slice()`, `[...arr]`, `copy()` per call | Borrow or pass a view (`&[T]`, `Span<T>`, `memoryview`, `subarray`) when the callee neither keeps nor mutates it |
| Per-call setup: compiling a regex, creating an HTTP client, JSON mapper, formatter or read buffer | Create once and reuse (P8); one buffer per worker |

- **Pooling caveats.** Pool only large or expensive objects (multi-KB buffers, connections), and only after a profile. Reset an object before reuse (a buffer still holding the previous request's bytes is a cross-user leak, S12), bound the pool, never touch an object after returning it. Do not pool small short-lived objects under a generational GC; the allocator is faster than the pool.
- **Symptoms of GC pressure:** GC frames taking roughly 10% or more of a CPU profile; a sawtooth heap graph; p99 spikes that line up with pauses in the GC log; throughput that stops scaling with cores.

**Verify:** a benchmark that reports allocations per operation (Go `-benchmem`, JMH `-prof gc`, BenchmarkDotNet `[MemoryDiagnoser]`) or an allocation profile.

### P5 — Stream and bound

Memory use must not depend on input size. Anything whose size the caller controls (file, upload, result set, HTTP body, export, queue) is processed as a stream with a fixed-size buffer, because one large request multiplied by concurrency is an out-of-memory kill for every user.

| Pattern | How | Memory bound |
|---|---|---|
| Reader → transform → writer | Read a chunk / line / record, transform, write, repeat; use the platform's pipe (Node `pipeline`, Go `io.Copy`, Java `transferTo`) | One chunk |
| Chunking | Fixed batches (for example 1,000 records): bulk-write a batch, commit, continue | One batch |
| Cursor or keyset loop | Server-side cursor, or `WHERE id > :last ORDER BY id LIMIT :n` repeated. Many drivers buffer the whole result by default; check the language file | n rows |
| Pagination | Every list endpoint returns at most a server-capped page plus a cursor; there is no "return all" | One page |
| Streaming parser | Incremental JSON / CSV / XML reader instead of parse-whole-document | One record, depth-limited (S4) |

- **Backpressure:** a producer must slow down when the consumer is slower. Await each write (or honour `drain`), and connect stages with a **bounded** channel or queue (`make(chan T, n)`, `ArrayBlockingQueue`, `asyncio.Queue(maxsize=n)`, `tokio::sync::mpsc::channel(n)`; Rust's `std::sync::mpsc::channel()` is unbounded, the bounded one is `sync_channel(n)`). When it is full, block the producer or reject with 429 / 503; an unbounded queue turns overload into memory exhaustion plus unbounded latency. Detail: `references/concurrency-resilience.md`.
- **Cap what streaming cannot:** request body bytes, rows per export, decompressed size (S5), and line or record length (a line reader given a file with no newline loads it whole).

```python
# BAD: fetchall() materializes every row; memory grows with the table
rows = conn.execute("SELECT id, email FROM users WHERE tenant_id = ?", (tenant_id,)).fetchall()

# GOOD: keyset chunks on index (tenant_id, id); memory is one chunk for any table size
def export_rows(conn, tenant_id, chunk=1000):
    last_id = 0
    while True:
        rows = conn.execute(
            "SELECT id, email FROM users WHERE tenant_id = ? AND id > ? ORDER BY id LIMIT ?",
            (tenant_id, last_id, chunk),
        ).fetchall()
        if not rows:
            return
        yield from rows          # feed a streaming response; encode each cell for CSV (S3)
        last_id = rows[-1][0]
```

**Verify:** run with a 10× larger input; peak memory (`/usr/bin/time -v` on Linux, `-l` on macOS, or the container metric) stays flat.

## I/O and data

### P6 — Batch, don't chat

Every round trip costs at least the network latency, however small the query. The N+1 pattern is one query for a list plus one per item: 100 items × 1 ms is 100 ms of pure waiting. ORMs hide it behind lazy loading (`order.customer` read in a loop, a template or a serializer). Other stores chat too: N HTTP calls become one batch endpoint, N Redis commands become `MGET` or a pipeline.

| Fix | Use when | Watch |
|---|---|---|
| **Join** | To-one relation, columns needed from both tables | Joining a to-many relation multiplies rows and breaks `LIMIT` |
| **Batched `IN`** (two queries) | To-many relation, or the data lives in another store or service | Bind every id; chunk the list (≤ 1,000 ids); PostgreSQL allows at most 65,535 parameters per statement |
| **ORM eager load** (`select_related` / `prefetch_related`, `includes`, `with()`, `JOIN FETCH`, `Include()`, `preload`) | The project uses an ORM; this is fix 1 or 2 in its spelling | Declare it per query; enable the ORM's N+1 detector or strict lazy loading in tests |
| **Data loader** (collects keys during one tick, issues one batched fetch) | GraphQL resolvers, or the loop is spread across functions | A new loader per request; a shared one leaks data between users (S8, S12) |

- **Bulk writes:** one multi-row `INSERT`, the driver's batch API or `COPY`, one `UPDATE ... WHERE id IN (...)`, in chunks of 500–1,000 rows with one short transaction per chunk. An ORM `save()` in a loop is N round trips; use its bulk API (language file).
- **Fetch only the columns needed:** no `SELECT *` for lists, and leave out large text / blob columns (also S12).

```python
# BAD: 1 query for the page + 1 per order = N+1 round trips
for order_id, customer_id in orders:
    name = db.execute("SELECT name FROM customers WHERE id = ?", (customer_id,)).fetchone()

# GOOD: 2 round trips for any page size - collect ids, one batched IN, join in memory
ids = sorted({customer_id for _, customer_id in orders})       # orders is one capped page
marks = ",".join("?" * len(ids))                               # placeholders only, never values
names = dict(db.execute(
    f"SELECT id, name FROM customers WHERE tenant_id = ? AND id IN ({marks})", (tenant_id, *ids)
).fetchall()) if ids else {}
```

**Verify:** count round trips. Log queries per request in development, and assert the count in a test with 1 item and with 50: it must be the same number.

### P7 — Database discipline

Owner: `references/data-access.md`. The minimum, so this file stands alone:

- Every filter, join and sort on a growing table is served by an index whose leading columns are the equality filters, followed by the sort column.
- Read the plan on production-sized data: `EXPLAIN (ANALYZE, BUFFERS)` (PostgreSQL), `EXPLAIN ANALYZE` (MySQL 8.0.18+), `EXPLAIN QUERY PLAN` (SQLite). A full scan (`Seq Scan`, `type: ALL`, `SCAN <table>`) or a sort on a large table is the finding. `ANALYZE` **executes** the statement: for `INSERT` / `UPDATE` / `DELETE`, run it inside `BEGIN; ... ROLLBACK;`, or use plain `EXPLAIN`.
- Every list query has a `LIMIT` with a server-side cap. Deep pages use keyset pagination (`WHERE (created_at, id) < (:c, :i) ORDER BY created_at DESC, id DESC LIMIT :n`); `OFFSET` reads and discards every skipped row.
- Transactions contain no network calls and no waiting on a user. The pool size is chosen (see Capacity arithmetic), not left at a default.

**Verify:** on production-sized data the plan of each changed query shows an index access and no full scan.

### P8 — Network efficiency

A new connection costs DNS, a TCP handshake and a TLS handshake before the first byte, so connection setup often costs more than the request itself.

- **Reuse clients and connections.** Create one HTTP / database / Redis client per process at startup and share it; never one per request. Set the per-host pool size, and an idle timeout shorter than the server's or load balancer's (otherwise requests hit connections the peer already closed). Read or close every response body, or the connection never returns to the pool. Keep-alive is the HTTP/1.1 default; do not send `Connection: close`.
- **HTTP/2** multiplexes many requests on one connection: do not open extra connections or shard hostnames. A long-lived HTTP/2 or gRPC connection stays on one backend behind an L4 (TCP) load balancer, so balance such traffic at L7 or cap the connection age. **HTTP/3** (QUIC over UDP) removes TCP head-of-line blocking and helps on lossy mobile networks; enable it at the CDN or edge with HTTP/2 fallback.
- **Compression trades CPU for bytes.** Compress text (JSON, HTML, CSS, JS, SVG) of about 1 KB or more. Precompress static assets at a high level (Brotli `br`, or `zstd`); use a low level for dynamic responses. Between services on a fast link it can cost more CPU than it saves; measure. Never recompress JPEG, PNG, WebP, video or archives. Send `Vary: Accept-Encoding`. Cap the decompressed size of request bodies (S13).
- **BREACH caveat.** A compressed HTTPS response that contains both a secret (CSRF token, session-bound value) and text the attacker influences (a reflected query parameter) leaks the secret through response length. For such responses: keep secrets out of bodies that echo request input, or mask / randomize the token per response, or turn compression off for that response.
- **Payload shaping.** Paginate (P5); return only fields the client uses (a `fields=` allowlist or GraphQL selection); one request per screen instead of ten chatty ones. Switch to a binary format only when a profile shows serialization dominating.
- **HTTP caching in brief** (owner: `references/api-design.md`). Fingerprinted static assets: `Cache-Control: public, max-age=31536000, immutable`. Revalidatable GETs: `ETag` + `Cache-Control: no-cache`, so the client sends `If-None-Match` and gets `304 Not Modified` without a body. Per-user responses: `Cache-Control: private`, or `no-store` when sensitive, so no CDN or proxy serves one user's data to another (S12). Add `Vary` for each request header that changes the response.

**Verify:** open-connection count stays flat under load; `curl -s -o /dev/null -D - -H 'Accept-Encoding: br, gzip' <url>` shows `Content-Encoding`; a repeat request with `If-None-Match` returns 304.

## Concurrency and resilience

### P9 — Match concurrency to the workload

Waiting and computing need opposite tools: thousands of waits fit on one thread, but computation only speeds up with more cores.

| Workload | Recognize it by | Use | Never |
|---|---|---|---|
| **I/O-bound** (database, HTTP, disk, queue) | Slow while CPU is low; the profile shows waiting | Async / non-blocking I/O, or lightweight threads (goroutines, Java virtual threads, BEAM processes); concurrency capped by what the dependency can take | An unbounded thread per request; blocking calls inside async code |
| **CPU-bound** (parsing, hashing, compression, images, big JSON, sorting) | One core at 100%; the profile shows your own code | Parallel workers ≈ cores available to the container: a worker pool, processes, `rayon`, `ForkJoinPool`, `worker_threads` | Running it on the event loop; more workers than cores |
| **Mixed** | Both | Two bounded pools: I/O on the async runtime, CPU work handed to a dedicated pool (`rayon`, `ProcessPoolExecutor`, `worker_threads`, `Dispatchers.Default`, `Task.Run`; Tokio's `spawn_blocking` pool allows 512 threads, so gate CPU work sent to it with a semaphore) | One shared pool, where slow I/O starves everything else |
| **Runtime with a global lock or single thread** (CPython default build, Ruby MRI, the Node main thread) | Threads do not run CPU code in parallel | Processes or workers for CPU; threads or async for I/O only | Expecting threads to speed up CPU work |

- **Event-loop blocking.** Inside an `async` function or event-loop callback, any synchronous call that does I/O or loops over request-sized data stalls every other request on that loop. Usual culprits: sync file / database / HTTP APIs (`fs.readFileSync`, `requests.get`, `time.sleep`, `.Result` / `.Wait()` in C#), password hashing (slow by design), large `JSON.parse` / `JSON.stringify`, sync compression, big sorts.
- **Fix and detect.** `await` the same library's async API; where none exists, hand the call to a thread or worker (`await asyncio.to_thread(fn, arg)`, `tokio::task::spawn_blocking`, `worker_threads`). Detect with Node's `monitorEventLoopDelay()` (`node:perf_hooks`) or asyncio debug mode (`PYTHONASYNCIODEBUG=1` logs callbacks slower than 100 ms).
- **Thread pools:** fixed size, bounded queue, explicit rejection policy (Java's `Executors.newFixedThreadPool` queues without bound; build a `ThreadPoolExecutor` on an `ArrayBlockingQueue`). CPU pool = cores; blocking-I/O pool = the concurrency that dependency may receive. A task that blocks waiting for another task in the same pool deadlocks once the pool is full.
- **Limits of parallelism (Amdahl):** speedup = 1 / ((1 − p) + p / n) for parallel fraction p on n workers. With p = 0.9, 8 workers give 4.7× and infinitely many give 10×. Shrink the serial part (a global lock, a single writer, a single-threaded merge) before adding workers, and batch tiny tasks: hand-off costs more than a microsecond-sized task.
- **Bounded fan-out:** never start one task per item of a growing collection.

```python
# BAD: asyncio.gather(*(fetch_price(s) for s in skus)) - 50,000 SKUs open 50,000 sockets at once
# GOOD: at most 20 in flight, each with its own deadline; the first failure cancels the rest
async def fetch_all(skus: list[str], limit: int = 20) -> list[Price]:   # len(skus) capped at the boundary (S13)
    gate = asyncio.Semaphore(limit)

    async def one(sku: str) -> Price:
        async with gate:
            async with asyncio.timeout(2.0):
                return await fetch_price(sku)

    async with asyncio.TaskGroup() as tg:
        tasks = [tg.create_task(one(s)) for s in skus]
    return [t.result() for t in tasks]
```

**Verify:** under a load test, event-loop delay stays in single-digit milliseconds; with the dependency slowed artificially, in-flight calls to it never exceed the limit.

### P10 — Minimize contention

A lock serializes everything behind it, so its cost is hold time × number of waiters.

- **Lock scope.** Hold a lock only around reads and writes of the shared state in memory. Never across I/O, `await`, a callback into unknown code, or a second lock taken in a different order elsewhere (deadlock: one global order). Compute outside, swap inside: BAD `with lock: rates[k] = fetch_rate(k)` makes every thread queue behind the slowest upstream; GOOD `rate = fetch_rate(k)` first, then `with lock: rates[k] = rate` (add single-flight, P12, if duplicate fetches matter).
- **Prefer not sharing.** Immutable snapshots replaced by one atomic reference swap (readers never lock; ideal for configuration, routing tables, read-mostly caches); one owner task with a channel / actor; per-thread accumulation merged at the end.
- **Sharding.** When a contention profile names one hot lock, split the state into N independent locks or maps by `hash(key) % N`, or use the platform's concurrent map (`ConcurrentHashMap`, `ConcurrentDictionary`, `DashMap`).
- **Lock-free only when measured.** Use the library's atomic counter or concurrent queue; never hand-write a lock-free structure, because ordering and reclamation bugs do not show up in tests. Two atomics updated "together" are not atomic together.
- **False sharing.** Threads writing different variables that share one cache line (typically 64 bytes) keep invalidating each other's cache: parallel code that gets slower as threads are added. After measuring, pad hot per-thread counters (`crossbeam_utils::CachePadded`, `alignas(std::hardware_destructive_interference_size)`) or accumulate locally and merge.
- **Database locks follow the same rules:** short transactions, rows locked in a consistent order. Owner: `references/concurrency-resilience.md`.

**Verify:** throughput rises as threads are added; if it is flat or falls, take a lock-contention profile (Go mutex / block profile, empty until `runtime.SetMutexProfileFraction` / `runtime.SetBlockProfileRate` is called; JFR monitor events; `perf lock`).

### P11 — Timeouts and budgets everywhere

Owner: `references/concurrency-resilience.md`. The minimum:

- Every network and database call has an explicit timeout (connect, and read or total). Several mainstream clients default to none (Go's zero-value `http.Client`, Python `requests`, `fetch` without `signal: AbortSignal.timeout(ms)`); see the language file.
- Propagate cancellation (context, cancellation token, `AbortSignal`) so abandoned requests stop consuming downstream capacity.
- Retry only idempotent operations (or ones carrying an idempotency key, S14), only on transient failures (timeout, connection reset, 502 / 503 / 504, 429 honouring `Retry-After`), at most 2–3 attempts, with exponential backoff and jitter. Retry in one layer only: three layers × three attempts is 27 calls.

**Timeout budgeting across a call chain.** The entry point fixes one deadline; every hop passes the *remaining* time down (gRPC deadline, context, a header) instead of starting a fresh timeout. Inner timeouts are shorter than outer ones, or the caller gives up while the callee keeps working. Do not start a call that cannot finish inside the remaining budget.

Worked example: client 3 s > gateway 2.5 s > service deadline 2 s. Service worst case = session cache 50 ms + database query 300 ms + pricing API with one retry (2 × 350 ms + 100 ms backoff) = 1.15 s, which fits in 2 s. If the worst cases add up to more than the budget: drop a retry, run independent calls in parallel, or return a degraded answer.

**Verify:** a test in which the dependency hangs: the call fails within its timeout and the caller returns a controlled error.

## Work avoidance

### P12 — Cache deliberately

Cache only a result that is expensive (measured), read far more often than it changes, and acceptable when stale for the TTL. Fix the query first (P6, P7): a cache over a slow query still has a slow miss, plus a consistency problem.

| Pattern | Flow | Use when | Risk |
|---|---|---|---|
| **Cache-aside** | Read cache; on a miss load from the source and store with a TTL. On write: update the source, then delete the key | The default | Stampede on a miss; stale between write and delete |
| **Read-through** | The cache library's loader does the miss handling | Many call sites; loaders usually give single-flight for free | Loader errors and timeouts must surface, not be cached |
| **Write-through** | Each write updates source and cache together, synchronously | Reads right after writes must be fresh | Slower writes; the two writes are not atomic, so on failure delete the key |
| **Write-behind** | Write to the cache, flush to the source later in batches | Write-heavy counters where losing the last seconds is acceptable | Data loss on a crash; never for money, orders or permissions (S14) |

Decide six things for every cache and write them next to the code:

1. **Key** = version + entity + **tenant** + **user (when the value is per-user)** + every input that changes the result (locale, role, filters, page). A key without the tenant or user serves one customer's data to another (S12). Take tenant and user from the authenticated session, never from request fields; build keys from validated values and hash long or free-text parts with SHA-256. Run the authorization check (S8) before reading the cache; a hit must never skip it.
2. **TTL** on every entry, even with explicit invalidation (the safety net), plus random jitter of about ±10% so entries written together do not expire together.
3. **Invalidation:** TTL only (staleness ≤ TTL; simplest) · delete on write, after the commit (delete, do not update, so two racing writers cannot leave an old value) · versioned keys (bump the version; old entries age out) · events for other services. An in-process cache exists once per instance, so use a short TTL or broadcast invalidations.
4. **Stampede protection:** when a hot key expires, every concurrent request recomputes it. Use single-flight (one in-flight load per key: Go `singleflight.Group`, a stored promise / future, the library's loader), a lock with its own expiry around the rebuild, or early refresh (rebuild in the background shortly before expiry and keep serving the current value).
5. **Negative caching:** cache "not found" for a short TTL (30–60 s), or every lookup of a missing id reaches the database. Validate the id's format first so random ids cannot fill the cache. Do not cache errors or timeouts as values.
6. **Size bound and eviction:** maximum entries or bytes with LRU / LFU. In-process: a bounded cache library, never a bare map that only grows (Python: `functools.lru_cache(maxsize=N)`; `functools.cache` is unbounded). Redis: set `maxmemory` and `maxmemory-policy allkeys-lru` (the default `noeviction` makes writes fail when memory is full).

**Never cache:** authorization decisions beyond a short TTL (revocation must take effect) · secrets, tokens, password-reset state · per-user data under a shared key or in a shared / CDN cache · responses that carry `Set-Cookie` · results of non-idempotent operations · balances or stock that a decision depends on (read the source inside the transaction, S14). Store values as JSON, never as a native serialization such as `pickle`: whoever can write to the cache would get code execution (S4).

```python
# BAD: no tenant in the key, no TTL, and N concurrent misses rebuild the report N times
def report(tenant_id, month):
    if (hit := r.get(f"report:{month}")) is None:
        hit = json.dumps(build_report(tenant_id, month))
        r.set(f"report:{month}", hit)
    return json.loads(hit)

# GOOD: versioned key with the tenant, TTL with jitter, one rebuild per key. redis-py in a sync handler;
# in async code this lock blocks the event loop (P9): use redis.asyncio and `async with` / `await`
def report(tenant_id: int, month: str) -> dict:        # tenant_id from the session; month validated as YYYY-MM
    key = f"v1:report:{tenant_id}:{month}"
    if (hit := r.get(key)) is not None:
        return json.loads(hit)
    with r.lock(f"lock:{key}", timeout=30, blocking_timeout=5):   # 30 s > rebuild time; LockError after a 5 s wait -> 503
        if (hit := r.get(key)) is not None:                       # filled while this worker waited
            return json.loads(hit)
        value = build_report(tenant_id, month)
        r.set(key, json.dumps(value), ex=600 + random.randrange(60))   # jitter, not a secret
        return value
```

**Measure the hit rate:** export hits / (hits + misses), evictions and miss latency per cache (Redis: `keyspace_hits` and `keyspace_misses` in `INFO stats`). A low hit rate means the key is too specific or the TTL too short; remove a cache that does not pay for its complexity.

**Verify:** tests show that (1) two tenants never read each other's entry, (2) a write is visible on the next read, or within the stated TTL, (3) N concurrent misses call the loader once, (4) the entry count stops at the bound.

### P13 — Do less on the request path

The fastest work is work not done while the user waits.

| Technique | Do | Guard |
|---|---|---|
| **Background jobs** | Move work the response does not need (email, webhooks, PDFs, thumbnails, exports, third-party sync) to a queue; return `202 Accepted` with a status URL | A durable queue, not an in-process task that dies on deploy; idempotent handlers (delivery is at-least-once); bounded retries and a dead-letter queue; the payload carries ids, and the job re-checks state and permission when it runs. Owner: `references/concurrency-resilience.md` |
| **Precompute / materialize** | Counters, aggregates, denormalized read models, materialized views, search indexes, build-time rendering | Name the refresh trigger and the allowed staleness; the normalized data stays the source of truth |
| **Lazy loading** | Load rarely used fields, modules and heavy clients on first use | Lazy ORM relations inside a loop are N+1 (P6); lazy initialization must be thread-safe |
| **Early exit** | Cheap rejections before expensive work; `EXISTS` / `LIMIT 1` / `any()` instead of counting everything; `break` when found | Order stays authenticate → authorize → validate → work; never skip a check to exit sooner |
| **Debounce / coalesce** | Collapse bursts: debounce (act after 200–300 ms of quiet), throttle (at most one per interval), merge identical in-flight requests, batch writes by count or time | Bound the delay and the batch size; flush on shutdown |
| **No double work** | Parse, validate and serialize once at the boundary and pass a typed object inward; do not re-query rows this request already loaded | Validation still happens once, at the trust boundary (S2) |

**Verify:** one request's trace: span count and time per span, before and after.

## Platform

### P14 — Build and runtime settings

Development builds and modes can be many times slower and behave differently; never benchmark or deploy one. One line per ecosystem (checked 2026-12; commands and detail in the language files):

| Ecosystem | Build / mode | Runtime settings to choose deliberately |
|---|---|---|
| Rust | `cargo build --release`; for shipped binaries `lto = "thin"` and `codegen-units = 1` under `[profile.release]` | Tokio and rayon size their pools from `std::thread::available_parallelism()`, which reads the cgroup CPU quota on Linux; override with `TOKIO_WORKER_THREADS` / `RAYON_NUM_THREADS` and log the count at startup |
| Node.js | `NODE_ENV=production` | One process per CPU the container may use (`os.availableParallelism()` is an estimate: compare it with the CPU limit); `--max-old-space-size=<MiB>` set explicitly, below the container limit; `UV_THREADPOOL_SIZE` (default 4) when `fs` / `crypto` / DNS work queues |
| Go | `go build` is optimized by default; optional PGO from a production CPU profile saved as `default.pgo` | `GOMEMLIMIT` below the container limit; `GOMAXPROCS` follows the cgroup CPU limit from Go 1.25, set it yourself on older versions |
| PHP | `composer install --no-dev --classmap-authoritative`; the framework's config / route caches | OPcache on, `opcache.validate_timestamps=0` (then reset OPcache on every deploy), `opcache.preload`; FPM `pm.max_children` = memory ÷ per-worker memory |
| Java / Kotlin (JVM) | A supported LTS JDK | `-XX:MaxRAMPercentage` (default 25% of container memory; raise it, leaving room for non-heap memory); GC choice; `-XX:ActiveProcessorCount` when detection is wrong |
| Python | A production WSGI / ASGI server, never `runserver` or `flask run` | `gunicorn --workers` (its docs start at `(2 × cores) + 1`) or `uvicorn --workers`; gunicorn `--max-requests` to recycle workers |
| Ruby | `RAILS_ENV=production`; YJIT (`--yjit` or `RUBY_YJIT_ENABLE=1`) | Puma `workers` (`WEB_CONCURRENCY`) and `threads`; database pool ≥ threads per process |
| C# / .NET | `dotnet publish -c Release` | Server GC (`<ServerGarbageCollection>true</ServerGarbageCollection>` or `DOTNET_gcServer=1`); in a container the GC heap limit defaults to 75% of the memory limit; change it with `System.GC.HeapHardLimitPercent` in `runtimeconfig.json` (decimal) or `DOTNET_GCHeapHardLimitPercent` (the environment value is read as **hexadecimal**: 50% is `0x32`) |
| Swift | `swift build -c release` (Xcode: Release configuration) | — |
| C / C++ | `-O2` (or `-O3` when measured), `-DCMAKE_BUILD_TYPE=Release`, `-flto`; keep the hardening flags (S18); no `-ffast-math` unless changed results are acceptable | Thread count; allocator |
| Dart / Flutter | `flutter build <target> --release`; measure with `flutter run --profile` on a real device, never in debug mode | — |
| Elixir / BEAM | `MIX_ENV=prod mix release` | Schedulers default to the available cores and respect a CPU quota; `+S` overrides |

- **Container limits vs runtime defaults.** A runtime sizes its heap and thread pools from what it detects. Check both: (1) CPU: pools sized from the host's 64 cores inside a 2-CPU container cause throttling (rising `nr_throttled` in the cgroup's `cpu.stat`) and latency spikes; (2) memory: a heap ceiling above the container limit ends in an OOM kill (exit code 137) instead of a garbage collection. Set the heap below the limit with about 25% headroom for stacks and native buffers, set worker counts from the CPU limit, and log the effective values at startup.
- **Cold start** (serverless, autoscaling, deploys) = runtime start + module loading + JIT warm-up + connection setup. Create clients once per instance, outside the handler; load fewer modules at startup; keep a minimum number of warm instances; pass the readiness probe only after pools are open; when start-up time is the metric, compile ahead of time (GraalVM Native Image, .NET Native AOT). Measure p99 with cold starts included.

**Verify:** the startup log shows heap ceiling, processor count and pool sizes that fit the container limits.

### P15 — Client-side performance

Owner: `references/client-side.md`. The minimum: ship less JavaScript (split by route, tree-shake, no heavy dependency for one function); serve images in modern formats with explicit `width` / `height` and lazy-load those below the fold; subset fonts; batch DOM reads before writes (no layout thrash); avoid needless re-renders; virtualize lists longer than a few hundred rows. Targets at the 75th percentile of real users: LCP ≤ 2.5 s, INP ≤ 200 ms, CLS ≤ 0.1. **Verify:** field data from real users, or a Lighthouse run, as the owner file describes.

### P16 — Observable and safe

What is not measured in production regresses unnoticed, and a speed-up that removes a check is a vulnerability, not an optimization.

- **RED, per endpoint:** Rate (requests/s), Errors (failures/s), Duration (a latency histogram giving p50 / p95 / p99).
- **USE, per resource** (CPU, memory, disk, pools, queues): Utilization, Saturation (queue length or wait time), Errors.
- **Time every outbound call** (database, HTTP, cache, queue) in a histogram labelled by operation name, never by user id or raw URL (unbounded label values, and personal data: S12). Also export pool in-use / wait time, queue depth and oldest-message age, cache hit rate, GC pause and event-loop delay. Plumbing: `references/supply-chain-deploy.md`.
- **Slow-query logging.** Set the threshold from the target (100–250 ms): PostgreSQL `log_min_duration_statement = 250ms`, plus `pg_stat_statements` for totals per query shape; MySQL `slow_query_log = 1` with `long_query_time` lowered from its 10 s default. Log the statement shape and duration, not bound values (S11, S12): PostgreSQL logs bind parameters in full by default, so set `log_parameter_max_length = 0`. Rank by total time (calls × mean), not only by the slowest single query.
- **Regression tests in CI.** Prefer deterministic assertions, which survive noisy runners: queries per request, allocations per operation, response bytes, bundle size. Keep a micro-benchmark for each hot path and compare against the base branch on the same runner in the same job; fail only on a difference clearly above the measured noise. Run load tests in staging before a release.

**Never acceptable as an "optimization":**

| Shortcut | Breaks | Do instead |
|---|---|---|
| Removing or skipping validation, authentication or authorization "on the hot path" or "for internal callers" | S2, S7, S8 | Make the check cheaper: compiled schema, permission lookup cached with a short TTL and invalidation |
| Caching per-user or per-tenant data under a shared key or in a public cache | S12 | Tenant and user in the key (P12) |
| An unbounded cache, queue, pool, batch or fan-out | S13 | A bound plus eviction or rejection |
| Disabling TLS verification, or dropping TLS "inside the network" | S10 | Reuse connections, so the handshake is paid once (P8) |
| `unsafe`, unchecked indexing, or disabled bounds / overflow checks without proof | S18 | Profile first; smallest unsafe block, written invariants, fuzzing and sanitizers |
| Dropping a transaction, lock, idempotency check or durability setting around money, stock or bookings | S14 | Shorten the transaction; batch |

**Verify:** dashboards show RED per endpoint; the slow-query log is on in production; CI fails when a query-count assertion breaks.

## Profiler and benchmark tools

One line per language (checked 2026-12); exact commands are in each language file's *Verify* section.

| Language | Profile with | Benchmark with |
|---|---|---|
| Rust | `cargo flamegraph`, `samply`, `perf`; heap: `dhat` | `criterion` or `divan` via `cargo bench` |
| JavaScript / TypeScript | `node --cpu-prof`, `node --heap-prof`, Chrome DevTools via `node --inspect` | `mitata`, `tinybench`, `vitest bench`; HTTP: `autocannon` |
| Go | `pprof` (`net/http/pprof`, `go test -cpuprofile`), `go tool trace` | `go test -bench . -benchmem` compared with `benchstat` |
| PHP | Xdebug (`xdebug.mode=profile`, development only), SPX, Blackfire | `phpbench` |
| Java / Kotlin | JDK Flight Recorder (`-XX:StartFlightRecording`), async-profiler (`asprof`) | JMH (`kotlinx-benchmark` for Kotlin) |
| Python | `cProfile`, `py-spy` (attaches to a live process), `scalene`, `memray`; from 3.15 `python -m profiling.sampling` | `pyperf`, `pytest-benchmark`, `timeit` |
| Ruby | `stackprof`, `vernier`, `memory_profiler`, `rack-mini-profiler` | `benchmark-ips` |
| C# | `dotnet-trace`, `dotnet-counters`, the Visual Studio profiler | BenchmarkDotNet |
| Swift | Instruments (Time Profiler, Allocations) | `package-benchmark` (`swift package benchmark`), XCTest `measure` |
| C / C++ | `perf`, Valgrind (Callgrind, Massif), heaptrack | Google Benchmark |
| Dart / Flutter | Dart DevTools in profile mode | `benchmark_harness` |
| Elixir | `mix profile.tprof`, `mix profile.eprof`, `:observer` | `benchee` |
| SQL | `EXPLAIN (ANALYZE, BUFFERS)`, `pg_stat_statements`, the slow-query log | `pgbench` |
| Any CLI / any HTTP service | `time` | `hyperfine --warmup 3 '<old>' '<new>'`; HTTP load: `k6` (see `references/verification.md`) |

## Numbers worth knowing

Orders of magnitude for estimating, not facts about your system: they vary with hardware, network and load. Measure before deciding.

| Operation | Order of magnitude |
|---|---|
| CPU cache hit | ~1 ns |
| Main-memory access (cache miss) | ~100 ns |
| Random disk read | ~100 µs on an SSD; ~10 ms on a spinning disk |
| Round trip inside one datacenter | ~0.5 ms |
| Simple indexed query on a warm database, including that round trip | ~1 ms |
| Round trip between regions | tens of ms on one continent; 100–300 ms between continents |
| TLS handshake | 1 extra round trip with TLS 1.3 (2 with TLS 1.2), plus about a millisecond of CPU |

How to use them: one same-datacenter round trip costs as much as thousands of memory accesses, and one cross-region round trip as much as a hundred local ones. So remove round trips (P6, P8, P12) before tuning memory layout (P3, P4), and never put a cross-region call inside a loop.

## Capacity arithmetic

Do this arithmetic before choosing pool sizes, worker counts or memory limits; show it in the report.

- **Concurrency = arrival rate × latency** (Little's law). 200 req/s × 0.25 s = 50 requests in flight. When a dependency slows and latency doubles, in-flight work doubles at the same traffic; that is why timeouts (P11) and concurrency caps (P9) exist.
- **Throughput ceiling = workers ÷ service time.** 16 workers ÷ 0.05 s = 320 req/s at most. Plan for about 70% utilization at the peak rate (not the average): queueing delay grows without bound as utilization approaches 100%. Load-test at twice the expected peak.
- **Pool sizing.** Connections busy ≈ requests/s that use the database × seconds each holds a connection: 200 × 0.02 s = 4 busy on average, so a pool of 10 absorbs bursts. If the hold time includes an HTTP call inside a transaction, it is 200 × 0.5 s = 100: fix the code, not the pool. Across the fleet, instances × pool size must stay under the database's connection limit minus a reserve: 20 instances × 50 = 1,000 against PostgreSQL's default `max_connections` of 100 is an outage. A larger pool is not faster; HikariCP's guidance starts near (database cores × 2) + effective spindle count. Detail: `references/data-access.md`.
- **Memory = baseline + per-request memory × peak concurrency.** 2 MB × 50 = 100 MB is fine; a 200 MB export × 10 concurrent is 2 GB and an OOM kill. Stream it (P5) and cap the concurrency of heavy endpoints separately (S13).
- **Tail latency under fan-out.** A request that waits for n parallel calls is as slow as the slowest. The chance that at least one exceeds the callee's p99 is 1 − 0.99ⁿ: 10% at n = 10, 39% at n = 50, 63% at n = 100. Reduce n by batching, give each call a timeout with a fallback, cache.
- **Why p99 matters.** At 1,000,000 requests a day, p99 is 10,000 slow requests daily; a session of 50 requests has a 39% chance of hitting one; the slowest requests usually belong to the accounts with the most data; and the tail is where timeouts turn into retries and then overload.

## Checklist

- [ ] The metric, target and baseline are written down; every claim has a before / after from the same machine, or says "expected" (P1).
- [ ] No O(n²) work, and no query or network call, inside a loop over data that can grow (P2, P6).
- [ ] Collections match their dominant operation; money is never a binary float; allocation tuning is backed by a profile; pooled objects are reset and the pool bounded (P3, P4).
- [ ] No file, body, result set, queue or export is loaded or buffered without a bound; peak memory is flat at 10× input (P5).
- [ ] Query count per request is constant and asserted in a test; writes are batched; each query on a growing table uses an index (plan read) and has a `LIMIT` (P6, P7).
- [ ] Clients and connections are created once and reused; no compressed response mixes secrets with reflected input; per-user responses are `private` or `no-store` (P8).
- [ ] Nothing blocks an event loop or async executor; fan-out and thread pools are bounded; CPU work runs on workers (P9).
- [ ] No lock is held across I/O or `await`; lock-free code and sharding exist only where a profile demanded them (P10).
- [ ] Every outbound call has a timeout inside the request's budget; retries are bounded, jittered, idempotent-only, in one layer (P11).
- [ ] Each cache has a key with tenant / user, a TTL with jitter, invalidation, stampede protection, a size bound and a hit-rate metric (P12).
- [ ] Slow work the response does not need runs in a durable, idempotent background job; nothing is parsed or queried twice (P13).
- [ ] Release / production mode; heap, workers and pools sized from the container limits and logged at startup (P14).
- [ ] RED and USE metrics, slow-query logging and a CI regression guard exist; capacity arithmetic is shown for the expected peak (P16).
- [ ] No validation, authorization, tenant separation, TLS check, bound or transaction was traded for speed (P16).
