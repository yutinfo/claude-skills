# Concurrency and resilience — correct when things happen at once, stable when they fail

**Read this when** the code changes shared state (balances, stock, bookings, counters, status fields, files), runs work in parallel, consumes a queue or a schedule, or calls anything over a network. It owns S14, P9, P10, P11 and the limiting half of S13.
Exact APIs per language are in `references/lang/<language>.md`; query building, pools and indexes are in `references/data-access.md`.

## Contents

- **State:** 1 Concurrency models · 2 Race patterns and their fixes · 3 Transactions and isolation levels · 4 Locking toolbox · 5 Deadlocks and retryable database errors
- **Invariants:** 6 Idempotency keys · 7 Money, stock and bookings · 8 Distributed locks · 9 Queues, outbox and scheduled jobs
- **Failure:** 10 Timeouts and deadlines · 11 Retries · 12 Circuit breakers and bulkheads · 13 Backpressure and load shedding · 14 Rate limiting · 15 Cancellation and graceful shutdown
- **Code:** 16 Async and shared-state pitfalls · 17 Testing for races · Checklist

**Baseline** (checked 2026-12). SQL examples are PostgreSQL; the tables give the MySQL, SQL Server and SQLite names. The database actually deployed decides; this table only tells you what is current.

| Fact | Value |
|---|---|
| PostgreSQL | 19 current, 15–18 supported. `transaction_timeout` needs 17+; `WITHOUT OVERLAPS` needs 18+ |
| `SELECT ... FOR UPDATE SKIP LOCKED` / `NOWAIT` | PostgreSQL and MySQL 8.0+. SQL Server uses table hints `WITH (UPDLOCK, READPAST)`. SQLite has no row locks |
| Redis | A multi-step operation is atomic only inside a Lua script (`EVAL`) or `MULTI` / `EXEC`; compare-and-delete also exists as `DELEX key IFEQ value` from 8.4 |
| `Idempotency-Key` header | IETF draft `draft-ietf-httpapi-idempotency-key-header-09` (2026-11), not yet an RFC; status codes in section 6 follow it |

## 1. Concurrency models

| Model | Examples | Safe to share | Classic failure |
|---|---|---|---|
| OS threads | Java platform threads, C#, C / C++, Rust `std::thread`, Python `threading`, Ruby threads | Immutable data. Everything else behind a mutex, an atomic or a concurrent collection (Rust enforces this at compile time with `Send` / `Sync`). CPython's GIL and CRuby's GVL do not make check-then-set atomic | Data race, deadlock, pool exhausted by blocking calls |
| Event loop, one thread | Node.js, Deno, Bun, browsers, Python `asyncio`, a Dart isolate | Any in-memory object between two `await`s. A value read before an `await` may be stale after it | One blocking or CPU-heavy call stalls every request |
| Green threads on all cores | Go goroutines, Java virtual threads (JDK 21+; `synchronized` pins the carrier thread before JDK 24) | Same as OS threads (they run in parallel): mutex, atomic or channel. Blocking I/O is cheap | Unbounded spawning, unsynchronized map writes, leaked goroutines |
| `async` tasks on a thread pool | Rust Tokio, C# `Task`, Kotlin coroutines, Swift concurrency | Thread-safe types only; a task may resume on another thread after `await` | Blocking call starves the executor; lock guard held across `await` |
| Actors | Erlang / Elixir processes, Akka / Pekko, Swift `actor` | Nothing: one actor owns its state, others send messages | Unbounded mailbox; Swift actors are re-entrant at `await`, so re-check state after it |
| Processes | PHP-FPM, gunicorn / Puma workers, Node `cluster`, any service with 2+ instances | Nothing in memory. Shared state lives in the database, cache, queue or files | A lock, counter or cache in memory believed to be global |

Know which row you are in before sharing anything (P9). **Every deployed service is also the last row.** A `mutex`, `synchronized`, `lock` or in-memory map protects one process. Rows, balances and quotas shared by several processes are protected in the database (sections 2–5), never by an in-process lock.

## 2. Race patterns and their fixes

**S14: a check and the action that depends on it must be one atomic step.** Why: between a `SELECT` and the `UPDATE` that follows it, another request runs the same `SELECT` and sees the same value.

| Pattern | Looks like | Database-level fix |
|---|---|---|
| Check-then-act | `SELECT` "is the email / coupon / seat free?" → `if` → `INSERT` or `UPDATE`. ORM find-or-create helpers are this pattern (Django `get_or_create`, Laravel `firstOrCreate`, Rails `find_or_create_by`) | `UNIQUE` constraint and handle the violation (the ORM helpers are safe only with that constraint behind them); or a conditional `UPDATE ... WHERE status = 'unused'` and require 1 affected row |
| Lost update (read-modify-write) | Read a value, compute in the application, write the whole value back — including the ORM form `item.stock -= 1; item.save()` | Compute in SQL: `SET n = n + $1` (every ORM has an atomic expression for it: see the language file); or a `version` column; or `SELECT ... FOR UPDATE` first |
| Double spend / oversell | Balance or stock compared in the application, then decremented | `UPDATE ... SET stock = stock - $1 WHERE id = $2 AND stock >= $1`, check affected rows, plus `CHECK (stock >= 0)` |
| Double submit | Double click, client retry, queue redelivery runs the operation twice | Idempotency key with a unique constraint (section 6) |
| Write skew | Two transactions each read a set of rows, each passes an invariant check ("one doctor stays on call"), each writes a different row | `SERIALIZABLE` with retry; or lock one common parent row `FOR UPDATE`; or an exclusion constraint |
| Time-of-check to time-of-use on files | `exists()` / `stat()` / permission check on a path, then `open()` | Open once and work on the handle; create with the exclusive flag (`O_CREAT \| O_EXCL`, Python `open(path, "x")`); write a temp file in the same directory, then rename. Path rules: `references/security.md` (S5) |

```python
# BAD: read-then-write. Two concurrent calls both read 100, both pass the check, both write 100 - 80.
def transfer(conn, src, dst, cents):
    balance = conn.execute("SELECT balance_cents FROM accounts WHERE id = %s", (src,)).fetchone()[0]
    if balance < cents:
        raise InsufficientFunds()
    conn.execute("UPDATE accounts SET balance_cents = %s WHERE id = %s", (balance - cents, src))
    conn.execute("UPDATE accounts SET balance_cents = balance_cents + %s WHERE id = %s", (cents, dst))

# GOOD (psycopg 3): one transaction; both rows locked in id order (no deadlock between A->B and B->A); ownership and
# balance are checked by the UPDATE itself; PRIMARY KEY (transfer_id, account_id) on the ledger rejects a replayed transfer.
def transfer(conn, owner_id: int, src: int, dst: int, cents: int, transfer_id: uuid.UUID) -> None:
    if cents <= 0 or src == dst:
        raise ValueError("invalid transfer")
    with conn.transaction():
        conn.execute("SET LOCAL lock_timeout = '3s'")  # a stuck lock fails this request instead of hanging it
        conn.execute("SELECT id FROM accounts WHERE id = ANY(%s) ORDER BY id FOR UPDATE", ([src, dst],))
        debit = conn.execute(
            "UPDATE accounts SET balance_cents = balance_cents - %s"
            " WHERE id = %s AND owner_id = %s AND balance_cents >= %s",
            (cents, src, owner_id, cents))
        if debit.rowcount != 1:
            raise TransferRejected()  # not the owner, unknown account or insufficient funds: rolls back
        credit = conn.execute("UPDATE accounts SET balance_cents = balance_cents + %s WHERE id = %s", (cents, dst))
        if credit.rowcount != 1:
            raise TransferRejected()  # unknown destination: rolls back the debit too
        conn.execute(
            "INSERT INTO ledger_entries (transfer_id, account_id, amount_cents) VALUES (%s, %s, %s), (%s, %s, %s)",
            (transfer_id, src, -cents, transfer_id, dst, cents))
```

**Verify:** run the operation from 16+ threads on separate connections against the real database engine, then assert the invariants (sum of balances unchanged, no negative balance, ledger sum = 0). On PostgreSQL 17 the BAD version above created money and deadlocked; the GOOD version kept every invariant with zero deadlocks.

## 3. Transactions and isolation levels

- One business operation = one transaction: every write commits or none does. A failed step must roll back, not leave half a transfer.
- No HTTP call, queue publish, email or sleep inside a transaction: it holds locks and a pooled connection for the length of the I/O (P7, P10), and a rollback cannot un-send it. Record the intent in an outbox row instead (section 9).
- The default isolation level does **not** make check-then-act safe on any server database. Pick a tool from section 4.
- A read that feeds a write decision runs on the primary, inside the same transaction as the write. A replica lags, so a value read from it is already stale.

| Level | Prevents | Still allows |
|---|---|---|
| READ UNCOMMITTED | Nothing (PostgreSQL runs it as READ COMMITTED) | Dirty read: seeing rows another transaction has not committed |
| READ COMMITTED | Dirty read | Non-repeatable read (same query, new answer), phantom rows, lost update, write skew |
| REPEATABLE READ / SNAPSHOT | Also non-repeatable read; PostgreSQL and SQL Server `SNAPSHOT` also prevent phantoms | Write skew; in MySQL also lost update; in SQL Server `REPEATABLE READ` (lock-based) also phantoms |
| SERIALIZABLE | Everything: the result equals some one-at-a-time order | Nothing, but a transaction can be aborted and must be retried |

| Database | Default level | What to know |
|---|---|---|
| PostgreSQL | READ COMMITTED | REPEATABLE READ is snapshot isolation: a concurrent update of the same row aborts with SQLSTATE `40001` instead of being lost. SERIALIZABLE adds detection of write skew, also reported as `40001` |
| MySQL / InnoDB | REPEATABLE READ | A plain `SELECT` reads the snapshot, but `UPDATE` / `DELETE` act on the latest committed rows with no error, so read-modify-write still loses updates. Locking reads take gap locks, so expect deadlocks |
| SQL Server | READ COMMITTED | Uses shared locks unless `READ_COMMITTED_SNAPSHOT` is ON (OFF by default on SQL Server, ON on Azure SQL Database). `SNAPSHOT` needs `ALLOW_SNAPSHOT_ISOLATION ON`; its update conflict is error 3960 |
| SQLite | SERIALIZABLE | One writer at a time for the whole database. Start writing transactions with `BEGIN IMMEDIATE` and set `PRAGMA busy_timeout`; a transaction that reads and then writes can otherwise fail with `SQLITE_BUSY` |

**Verify:** `SHOW transaction_isolation` (PostgreSQL), `SELECT @@transaction_isolation` (MySQL), `DBCC USEROPTIONS` (SQL Server). Do not assume: an ORM or pool setting can change the level.

## 4. Locking toolbox

Choose the first row that fits; rows are ordered from cheapest to most expensive.

| Tool | Use when | How | Handle |
|---|---|---|---|
| Conditional `UPDATE` + affected-row count | Decrement, claiming one item, every state-machine transition (never load, check in code and save) | `UPDATE orders SET status = 'paid' WHERE id = $1 AND status = 'pending'` | 0 rows = the precondition was false or another request won: return 409 or the business error. Never ignore the count |
| Unique constraint | "At most one" of anything | `UNIQUE (...)`; partial: `CREATE UNIQUE INDEX ... ON subscriptions (user_id) WHERE status = 'active'` (PostgreSQL, SQLite, SQL Server; MySQL has no partial index: put `UNIQUE` on a generated column that is `NULL` for inactive rows); `INSERT ... ON CONFLICT DO NOTHING` | PostgreSQL `23505`, MySQL 1062, SQL Server 2627 / 2601 = "already exists", a normal outcome: return it or 409, never 500 |
| Exclusion constraint | No two rows may overlap (bookings, shifts) | PostgreSQL `EXCLUDE USING gist (...)`; 18+: `UNIQUE (room_id, during WITHOUT OVERLAPS)` where `during` is a range column | `23P01` → 409 |
| Optimistic lock | A user edits a record; think time between read and write | Return `version` with the read; `UPDATE ... SET version = version + 1 WHERE id = $1 AND version = $2` | 0 rows → 409 (412 when the version arrived in `If-Match`); the client reloads |
| Pessimistic row lock | Read several rows, decide in code, then write; high contention | `SELECT ... FOR UPDATE` inside the transaction, rows always in the same order | Waits: set `lock_timeout`. `NOWAIT` fails at once (PostgreSQL `55P03`, MySQL 3572). `SKIP LOCKED` is for queue tables only: it returns an incomplete view |
| Advisory / named lock | Serialise work that has no row to lock (one import per tenant, one cron run) | PostgreSQL `pg_advisory_xact_lock(key)` / `pg_try_advisory_xact_lock(key)`; MySQL `GET_LOCK(name, timeout)`; SQL Server `sp_getapplock` | Prefer the transaction-scoped form. Session-scoped locks (`pg_advisory_lock`, `GET_LOCK`) outlive the transaction and break behind a pooler that swaps connections between transactions |
| `SERIALIZABLE` + retry | The invariant spans many rows (write skew) | `BEGIN ISOLATION LEVEL SERIALIZABLE` | Retry the whole transaction on `40001` (section 5) |

`FOR UPDATE` holds its lock until the transaction ends: in autocommit mode (no explicit `BEGIN`) that is the end of the `SELECT`, so nothing is protected. It locks only rows that exist, so it cannot stop two transactions from each inserting the "first" row: use a unique or exclusion constraint, or lock the parent row.

```sql
-- GOOD: overlapping bookings are impossible even if application code forgets to check (needs btree_gist)
CREATE EXTENSION IF NOT EXISTS btree_gist;
ALTER TABLE bookings ADD CONSTRAINT bookings_no_overlap
  EXCLUDE USING gist (room_id WITH =, tstzrange(starts_at, ends_at) WITH &&) WHERE (status <> 'cancelled');

-- GOOD: each worker claims up to 10 jobs; a row locked by another worker is skipped, not waited for.
-- A job whose lease expired (worker died) is claimable again, at most 5 times; a sweeper marks the rest 'dead'.
-- Finish with UPDATE jobs SET status = 'done' WHERE id = $1 AND attempts = $2: 0 rows = the lease expired, another worker owns the job.
UPDATE jobs SET status = 'running', attempts = attempts + 1, locked_until = now() + interval '5 minutes'
WHERE id IN (
  SELECT id FROM jobs
  WHERE run_at <= now() AND attempts < 5
    AND (status = 'queued' OR (status = 'running' AND locked_until < now()))
  ORDER BY run_at
  LIMIT 10
  FOR UPDATE SKIP LOCKED)
RETURNING id, payload, attempts;
```

## 5. Deadlocks and retryable database errors

A deadlock is two transactions each holding a lock the other wants. The database kills one; the application must expect that.

1. **Lock in one global order.** Sort ids before locking (`ORDER BY id FOR UPDATE`); touch tables in the same order in every code path.
2. **Keep transactions short** (P7, P10): no network I/O, no user think time, no large loops inside. Fetch what you need, write, commit.
3. **Bound every wait.** PostgreSQL: `lock_timeout`, `statement_timeout`, `idle_in_transaction_session_timeout`, and from 17 `transaction_timeout` (each defaults to 0 = no limit). MySQL: `innodb_lock_wait_timeout` (default 50 s). SQL Server: `SET LOCK_TIMEOUT` (default -1 = forever).
4. **Retry the whole transaction** on the codes below: new `BEGIN`, re-read everything, at most 3–5 attempts with jittered backoff (section 11). Side effects outside the database must not sit inside the retried block.

| Database | Retry the whole transaction | Do not retry (it is the answer) |
|---|---|---|
| PostgreSQL | `40001` serialization_failure, `40P01` deadlock_detected | `23505` unique, `23P01` exclusion, `23514` check; `55P03` lock_not_available → 409 or 503 |
| MySQL | 1213 `ER_LOCK_DEADLOCK` (SQLSTATE `40001`; transaction already rolled back); 1205 `ER_LOCK_WAIT_TIMEOUT` (only the statement was rolled back: issue `ROLLBACK` first) | 1062 `ER_DUP_ENTRY` |
| SQL Server | 1205 deadlock victim; 3960 snapshot update conflict | 2627 / 2601 duplicate key |
| SQLite | `SQLITE_BUSY` after `busy_timeout` elapsed | `SQLITE_CONSTRAINT` |

**Verify:** a test that runs A→B and B→A transfers concurrently finishes with zero deadlock errors; the retry wrapper has a test that injects `40001` once and sees the second attempt commit.

## 6. Idempotency keys

**S14: anything a client or a queue may send twice needs a key that makes the second execution a no-op.** Why: a timeout tells the caller nothing about whether the write happened, so correct clients retry.

| Design point | Rule |
|---|---|
| Who generates | The client, once per user intent (per button press, not per HTTP attempt): a UUID v4 from a CSPRNG, sent as `Idempotency-Key`. Accept 1–255 visible ASCII characters, else 400 (S2). The draft writes the value as a quoted string (`Idempotency-Key: "8e03978e-..."`) and many clients send it bare: strip one pair of surrounding double quotes before validating and storing, so both forms name the same key |
| Scope | Unique per `(authenticated tenant or user, operation, key)`, built on the server from the session, never from a request field. Never look a key up without the caller's id: one user could read another user's stored response (S8, S12) |
| What is stored | Key, scope, SHA-256 of the canonical request (method + route + body), status, response code and body, `locked_until`, `expires_at` |
| Enforcement | A unique constraint on `(scope, key)`. "Insert, and if it already exists read it" — never "look up, then insert" |
| Expiry | Keep at least 24 h and longer than the client's longest retry window; purge expired rows with a scheduled job |

```sql
CREATE TABLE idempotency_keys (
  scope         text        NOT NULL,                 -- 'user:42:POST /transfers'
  key           text        NOT NULL CHECK (length(key) BETWEEN 1 AND 255),
  request_hash  bytea       NOT NULL,
  status        text        NOT NULL CHECK (status IN ('in_progress', 'done')),
  response_code int,
  response_body jsonb,
  locked_until  timestamptz NOT NULL,
  expires_at    timestamptz NOT NULL,
  PRIMARY KEY (scope, key)
);
INSERT INTO idempotency_keys (scope, key, request_hash, status, locked_until, expires_at)
VALUES ($1, $2, $3, 'in_progress', now() + interval '30 seconds', now() + interval '24 hours')
ON CONFLICT (scope, key) DO NOTHING;                  -- 1 row: you own the operation. 0 rows: read the existing row
```

| Situation | Response |
|---|---|
| Endpoint requires a key and none was sent | 400 |
| Insert affected 1 row | Run the operation, store code + body, set `status = 'done'` |
| Row exists, `request_hash` differs | 422, never the stored response |
| Row exists, `done`, same hash | Replay the stored code and body; do not run the operation again |
| Row exists, `in_progress`, `locked_until` in the future | 409 with `Retry-After` |
| Row exists, `in_progress`, `locked_until` passed (the first worker died) | Take over with a conditional update: `UPDATE idempotency_keys SET locked_until = now() + interval '30 seconds' WHERE scope = $1 AND key = $2 AND status = 'in_progress' AND locked_until < now()`; 1 row = proceed, 0 rows = 409 |

```python
# GOOD (psycopg 3, READ COMMITTED). INSERT_KEY = the INSERT above with %s placeholders; Jsonb = psycopg.types.json.Jsonb.
def run_idempotent(conn, scope: str, key: str, request_hash: bytes, operation) -> tuple[int, dict]:
    with conn.transaction():
        if conn.execute(INSERT_KEY, (scope, key, request_hash)).rowcount == 1:  # a concurrent duplicate waits here
            code, body = operation(conn)  # business writes on this connection; an exception rolls the key back too
            conn.execute("UPDATE idempotency_keys SET status = 'done', response_code = %s, response_body = %s"
                         " WHERE scope = %s AND key = %s", (code, Jsonb(body), scope, key))
            return code, body
        seen_hash, status, code, body = conn.execute(
            "SELECT request_hash, status, response_code, response_body FROM idempotency_keys"
            " WHERE scope = %s AND key = %s", (scope, key)).fetchone()
    if seen_hash != request_hash:
        return 422, {"error": "Idempotency-Key was already used with a different request"}
    if status != "done":
        return 409, {"error": "the first request with this key is still running"}  # plus Retry-After
    return code, body  # replay: the operation does not run again
```

- **All writes in one database** (the handler above): key insert, business writes and stored response share **one transaction**. A concurrent duplicate blocks on the unique index until the first commits, then inserts 0 rows and replays; a rollback removes the key, so a retry runs cleanly. Under REPEATABLE READ or SERIALIZABLE the duplicate's insert fails with `40001` instead: retry it (section 5).
- **An external side effect** (payment provider, email), three steps: (1) commit the `in_progress` row in its own transaction, with `locked_until` later than the call's total timeout; (2) call the provider with an idempotency key derived from yours (SHA-256 of `scope` + `key`), so a take-over repeats the same provider request instead of charging twice; (3) store code and body and set `status = 'done'`. Never hold a transaction open across the call.
- Store final outcomes only (success, business rejection). After a transient failure (timeout, 5xx, deadlock) delete the row, or set `locked_until = now()`, so the retry executes; the derived provider key keeps that retry from charging twice.

**Verify:** same key twice in sequence → one effect, identical responses. Same key from 20 concurrent requests → one effect. Same key with a different body → 422.

## 7. Money, stock and bookings

- **Exact types (S14).** Store money as integer minor units (`bigint` cents) plus a currency code, or as an exact decimal (`NUMERIC`, `BigDecimal`, `decimal.Decimal`, C# `decimal`). Never `float` / `double` / a JavaScript `number` holding fractions: `0.1 + 0.2 != 0.3`. Minor units differ by currency (JPY 0, USD and THB 2, KWD 3). Round once, at a defined step, with a named mode; never add two currencies.
- **Ledger rows over mutable balances.** Append one row per movement; a transfer is two rows summing to zero. Never `UPDATE` or `DELETE` a ledger row: correct with a reversing entry. A balance column is a cache, updated in the same transaction as the ledger insert.
- **The server computes price, discount, tax and total** from its own data. The client sends ids and quantities; it never sends an amount to charge.
- **Stock:** decrement with `WHERE stock >= $1`; for carts, reserve with an `expires_at` and release expired reservations in a job. **Bookings:** an exclusion constraint (section 4), or one row per slot with `UNIQUE (resource_id, slot_start)`.
- **Constraints are the last line of defence:** `CHECK (balance_cents >= 0)`, `CHECK (quantity > 0)`, `NOT NULL`, foreign keys, unique and exclusion constraints. A race that slips past the code then fails loudly instead of corrupting data.

## 8. Distributed locks

- **First choice: no distributed lock.** A constraint, row lock or advisory lock in the database that holds the data is correct because lock and write commit together.
- A lock with a time-to-live in Redis, etcd, ZooKeeper or a table row is safe **for efficiency only** (avoid doing the same work twice, where a rare double run is harmless). It is **not** safe for correctness: the holder can stall (GC pause, VM freeze, slow network) past the TTL and write after another holder took over. Checking the TTL just before writing does not fix this.
- Correctness needs a **fencing token**: a number that grows with every acquisition, checked by the resource being written: `UPDATE reports SET body = $1, fence = $2 WHERE id = $3 AND fence < $2`, 0 rows = you lost the lock, stop. `SET ... NX` yields no such number; take it from a database sequence or version column.
- Redis recipe, for efficiency locks only. Caveats: replication is asynchronous, so a failover can give the same lock to two holders; expiry uses the wall clock; a TTL shorter than the work releases the lock mid-task (renew it, or size it to the worst case).

```text
SET lock:report:42 <random-token> NX PX 30000        # acquire; nil = someone else holds it
# release only if the token is still yours, atomically (never a plain DEL):
EVAL "if redis.call('get',KEYS[1]) == ARGV[1] then return redis.call('del',KEYS[1]) else return 0 end" 1 lock:report:42 <random-token>
```

## 9. Queues, outbox and scheduled jobs

| Rule | How |
|---|---|
| Delivery is at-least-once, so every consumer is idempotent | In the same transaction as the effect: `INSERT INTO processed_messages (consumer, message_id) ... ON CONFLICT DO NOTHING`; 0 rows = already done, acknowledge and skip. Or make the effect itself idempotent (upsert, conditional update) |
| Acknowledge after the work commits | Ack-first loses the message when the worker crashes |
| Lease longer than the work | The visibility timeout / lock (SQS `VisibilityTimeout`: default 30 s, extend with `ChangeMessageVisibility`) must exceed worst-case processing, or a second worker gets the same message while the first still runs |
| Retries are bounded | Exponential backoff with jitter, a maximum attempt count, then a dead-letter queue (SQS `maxReceiveCount`, RabbitMQ `x-dead-letter-exchange`). Alert on dead-letter depth |
| Poison messages leave fast | A message that can never succeed (fails validation, references a deleted record) goes to the dead-letter queue on the first attempt, not after burning every retry |
| Order is not guaranteed | At most per partition or group key (Kafka partition key, SQS FIFO `MessageGroupId`); retries and parallel consumers reorder. Make handlers order-tolerant: `UPDATE ... WHERE version < $new_version` |
| Payloads are untrusted and stale | Validate them (S2); send ids, not whole records; re-read current state and re-check permissions in the handler (S8); include the tenant id (S12) |
| Producers are bounded | Cap queue length and payload size; one bulk job per batch, not one message per row of an unbounded table (S13) |

**Transactional outbox.** Writing to the database and publishing to a broker are two systems: a crash between them loses or invents an event. Insert the event into an `outbox` table in the same transaction as the state change; a relay reads unpublished rows (`... WHERE published_at IS NULL ORDER BY id LIMIT 100 FOR UPDATE SKIP LOCKED`), publishes, then sets `published_at`. This relay is the one place where a publish runs inside a transaction: it locks only outbox rows, and the publish has a timeout. The relay may publish twice, so consumers deduplicate on the event id.

**Saga.** A business operation across services is a sequence of local transactions, each publishing an event. Every step has a compensating action (refund, release) that runs when a later step fails. Steps and compensations are idempotent, and the saga's state is stored, not held in memory.

**Scheduled jobs.** Two instances, or a run that outlasts its interval, means two runs at once. Take a lock that cannot be held twice (`pg_try_advisory_lock(<job id>)` on a dedicated connection, Kubernetes `concurrencyPolicy: Forbid`, `flock -n` for system cron) and exit when it is taken. Make each run idempotent per period (`UNIQUE (job_name, period_start)`), process in bounded batches with a saved checkpoint, and give the run a deadline.

## 10. Timeouts and deadlines

**P11: every network call, query, lock wait, queue operation and subprocess has a timeout.** Why: without one, a slow dependency holds your threads and connections until the service stops answering.

| Timeout | Bounds | Typical start |
|---|---|---|
| Connect | TCP + TLS handshake | 1–3 s |
| Read / idle | Silence between bytes; does **not** bound a response that trickles | 5–30 s |
| Total (deadline) | The whole call including retries and body download: always set it | What the caller will wait |
| Pool acquire | Waiting for a free connection | 1–5 s, then fail with 503 |
| Database | `statement_timeout`, `lock_timeout` per session or transaction (`SET LOCAL`) | Below the request deadline |

Defaults you must override: no total timeout at all in Python `requests`, Go `http.Client{}` / `http.Get`, axios, libcurl (`CURLOPT_TIMEOUT` 0) and PostgreSQL `statement_timeout`; 300 s each for Node `fetch` response headers and for silence between body chunks; 100 s for .NET `HttpClient.Timeout`; 5 s per phase (connect, read, write, pool) in `httpx`. The `timeout=` of `requests` and `httpx` bounds each phase, never the whole call: a body that trickles runs forever. Total-timeout APIs: Go `http.Client.Timeout`, JS `AbortSignal.timeout(ms)`, libcurl `CURLOPT_TIMEOUT`, Python `asyncio.timeout(seconds)` around the awaited call.

- **Propagate one deadline.** Compute it at the entry point (for example now + 10 s). Each downstream call gets `min(its own timeout, time remaining)`; when nothing remains, stop instead of starting work nobody waits for. Carriers: Go `context.Context`, a JS `AbortSignal`, C# `CancellationToken`, gRPC deadlines. Plain HTTP has no standard deadline header: pass the budget explicitly.
- **Timeouts shrink downstream:** the caller's timeout exceeds the callee's timeout × attempts, or the caller gives up while the callee still works.
- **A timeout is an unknown outcome, not a failure.** The write may have happened: retry only with an idempotency key (section 6), or look the result up first.

**Verify:** a test with a dependency that never answers; the request must fail within the deadline and release its connection.

## 11. Retries

**P11: retry only what is safe to repeat, slowly, a bounded number of times.** Why: immediate unlimited retries turn a brief slowdown into an outage, and a retried non-idempotent write happens twice.

| Question | Rule |
|---|---|
| What may be retried | `GET`, `HEAD`, `PUT`, `DELETE` (idempotent by RFC 9110); `POST` / `PATCH` only with an idempotency key the server honours |
| Which failures | Connection error, timeout, 429, 502, 503, 504; database `40001` / deadlock; 500 only when the operation is idempotent. Never 400, 401, 403, 404, 409, 422: the answer will not change |
| Delay | Full jitter: `sleep = random(0, min(cap, base * 2^attempt))`. Without jitter all clients return in synchronized waves |
| How many | 3–4 attempts in total and inside the overall deadline; honour `Retry-After` |
| Where | At one layer only. Three layers × 3 attempts = 27 calls on the failing dependency |
| Budget | Stop retrying when retries exceed about 10 % of the client's recent requests |

```ts
// BAD: no timeout, instant retries, and a POST that may already have succeeded is sent again without a key
async function chargeBad(body: ChargeRequest): Promise<Response> {
  for (;;) try { return await fetch(CHARGE_URL, { method: "POST", body: JSON.stringify(body) }); } catch {}
}

// GOOD (Node 20.3+): per-attempt timeout inside the caller's deadline, one key for every attempt, retryable statuses only,
// capped full jitter, 4 attempts. The caller creates the key once per user action: crypto.randomUUID().
import { setTimeout as sleep } from "node:timers/promises";
const RETRYABLE = new Set([429, 502, 503, 504]);

async function charge(body: ChargeRequest, idempotencyKey: string, deadline: AbortSignal): Promise<Response> {
  const maxAttempts = 4, baseMs = 200, capMs = 5_000;
  for (let attempt = 1; ; attempt++) {
    let res: Response | undefined, failure: unknown;
    try {
      res = await fetch(CHARGE_URL, {
        method: "POST",
        headers: { "content-type": "application/json", "idempotency-key": idempotencyKey },
        body: JSON.stringify(body),
        signal: AbortSignal.any([deadline, AbortSignal.timeout(3_000)]),
      });
      if (!RETRYABLE.has(res.status)) return res;
    } catch (err) {
      failure = err; // timeout or connection error: outcome unknown, the key makes the retry safe
    }
    const retryAfterMs = Number(res?.headers.get("retry-after") ?? 0) * 1000 || 0;
    if (attempt === maxAttempts || retryAfterMs > capMs || deadline.aborted) {
      if (res) return res;
      throw failure;
    }
    await res?.body?.cancel(); // release the connection before waiting
    const backoffMs = Math.random() * Math.min(capMs, baseMs * 2 ** (attempt - 1));
    await sleep(Math.max(backoffMs, retryAfterMs), undefined, { signal: deadline }); // rejects when the deadline passes
  }
}
```

**Verify:** against a stub that answers 503, 503, 201 the function returns 201 after three requests carrying the same key; against a stub that always answers 400 it sends exactly one request; against a stub that never answers it rejects when the deadline passes.

## 12. Circuit breakers and bulkheads

- **Circuit breaker:** after the failure or slow-call rate of one dependency passes a threshold within a window, the breaker *opens* and calls fail immediately for a cool-down; then it lets a few probe calls through (*half-open*) and closes when they succeed. Use it on every remote dependency that has retries, so a dead dependency costs microseconds instead of a timeout per request.
- **Bulkhead:** give each dependency its own bounded pool or semaphore, so one slow dependency cannot occupy every thread or connection.
- **Fallbacks** return cached or reduced data, or an honest 503. A fallback never skips an authorization, payment or fraud check: when a check cannot run, deny (S16).
- Use a maintained library, not a hand-rolled counter: resilience4j (JVM), `Microsoft.Extensions.Resilience` / Polly (.NET), `github.com/sony/gobreaker/v2` (Go), `opossum` (Node). One breaker per dependency, shared by all requests in the process.

## 13. Backpressure and load shedding

- **Every queue, channel, buffer, mailbox and pool has a maximum size** (S13, P5). Decide what happens when it is full: block the producer (backpressure), reject (shed), or drop the oldest (metrics only). An unbounded queue hides overload until memory runs out. Stream back-pressure (`write()` returning `false`, `drain`) is in `references/performance.md`.
- **Limit concurrency per expensive endpoint** with a semaphore. When it is full, reject at once; do not queue longer than the client's timeout, because the client has left by the time you answer.
- **Status codes:** 429 = this caller exceeded its quota; 503 = the server is overloaded. Send `Retry-After: <seconds>` with both.
- **Reject early and cheaply:** authenticate, rate-limit and check the body size before parsing or querying.

## 14. Rate limiting

| Algorithm | Behaviour | State per key | Use for |
|---|---|---|---|
| Fixed window | N per clock window; up to 2N across a window boundary | 1 counter | Low limits where a boundary burst is harmless (5 logins per minute) |
| Sliding window log | Exact; stores one timestamp per request | O(N) | Small N where exactness matters |
| Sliding window counter | Current window + weighted previous window; approximate, no boundary burst | 2 counters | General API quotas |
| Token bucket | Refills at rate r up to burst b; bursts up to b pass at once | 2 numbers | Default for APIs |
| Leaky bucket | Requests drain at a constant rate; excess waits or is dropped | Queue or 1 number | Shaping calls to a dependency with a hard rate |

- **Key on** the authenticated subject (user id, API key id, tenant id), per route or cost class. Before authentication (login, password reset, signup, OTP), limit **both** per client IP and per target account: per-IP alone fails against many IPs, per-account alone lets anyone lock a victim out.
- **Counters live in a shared store.** An in-memory limiter allows `limit × instances`. Increment and expiry must be one atomic step:

```text
# BAD: GET, compare, then INCR (two requests both read 4); or INCR followed by a separate EXPIRE
#      (a crash between them leaves a counter that never expires: that key is blocked forever)
# GOOD: one Lua script = one atomic step. KEYS[1] = rl:login:<account id>, ARGV[1] = window in ms. Reply > limit -> 429
EVAL "local n = redis.call('INCR', KEYS[1]) if n == 1 then redis.call('PEXPIRE', KEYS[1], ARGV[1]) end return n" 1 rl:login:42 60000
# GOOD: token bucket. The lines below are the Lua body: SCRIPT LOAD it once, then EVALSHA <sha> 1 rl:api:<api key id> <refill per second> <burst> <cost>. Reply 0 -> 429
local t = redis.call('TIME'); local now = t[1] + t[2] / 1e6      -- the server's clock, never the client's
local rate, burst, cost, s = tonumber(ARGV[1]), tonumber(ARGV[2]), tonumber(ARGV[3]), redis.call('HMGET', KEYS[1], 'tokens', 'at')
local tokens = math.min(burst, (tonumber(s[1]) or burst) + (now - (tonumber(s[2]) or now)) * rate)
local allow = tokens >= cost; if allow then tokens = tokens - cost end
redis.call('HSET', KEYS[1], 'tokens', tokens, 'at', now); redis.call('EXPIRE', KEYS[1], math.ceil(burst / rate) + 1)
return allow and 1 or 0
```

- **Client IP behind a proxy:** use the socket peer address unless your own proxy sits in front. Then configure the framework's trusted-proxy setting (for example Express `trust proxy`) with the number or addresses of your proxies; it takes the entry your proxy appended to `X-Forwarded-For`. Never read the leftmost entry: the client writes it.
- **When the limiter's store is down, decide per endpoint and write it down.** Fail closed (reject with 503) on login, password reset, OTP, payment and expensive endpoints (S16). Fail open with an in-process fallback limit and an alert on ordinary reads. Give the store call its own short timeout either way.

## 15. Cancellation and graceful shutdown

- **Propagate cancellation (P11).** Pass the caller's signal into every downstream call: Go `ctx`, JS `AbortSignal`, C# `CancellationToken`. Re-raise the cancellation exception after cleanup (`asyncio.CancelledError`, Kotlin `CancellationException`); swallowing it leaves work running that nobody awaits. In Rust, a dropped future stops at the `.await` it is suspended on and never resumes: leave state consistent at every await point.
- **Shutdown order on `SIGTERM`:** (1) fail the readiness check but keep serving for a few seconds (Kubernetes removes the pod from its endpoints asynchronously, so requests still arrive after `SIGTERM`), then stop accepting; (2) finish in-flight requests under a deadline shorter than the platform's kill timeout (Kubernetes sends `SIGKILL` after `terminationGracePeriodSeconds`, default 30 s); (3) workers stop fetching, then finish the current message or release it back to the queue; (4) flush logs and metrics, close pools; (5) exit.
- **APIs:** Go `signal.NotifyContext(ctx, syscall.SIGTERM, os.Interrupt)`, then `srv.Shutdown(deadlineCtx)`, then the worker drain, which runs even when `Shutdown` returned an error. Node `process.on("SIGTERM", ...)`, then `server.close()`. Others: the language file. In a container only PID 1 receives the signal: use the exec form `CMD ["app"]`, because the shell form runs under `sh -c`, which does not forward `SIGTERM`.
- `SIGKILL`, a crash and power loss cannot be handled, so shutdown code is an optimisation. Correctness comes from transactions and idempotent jobs (sections 6 and 9).

## 16. Async and shared-state pitfalls

| Pitfall (rule) | Symptom | Fix |
|---|---|---|
| Blocking call on an event loop or async executor (P9): synchronous file, database or HTTP call, `time.sleep`, `fs.readFileSync`, password hashing, a long CPU loop | Every request stalls while one runs | Use the async API, or move the work off the loop: Python `asyncio.to_thread()`, Node `worker_threads`, Rust `tokio::task::spawn_blocking`, Kotlin `withContext(Dispatchers.IO)`. In C#, never `.Result` or `.Wait()` on a task |
| Lock held across `await` or I/O (P10) | All callers queue behind one network call; deadlock | Copy what you need under the lock, release, then do the I/O. In Rust a `std::sync::Mutex` guard must not live across `.await`; use `tokio::sync::Mutex` only when the lock must span one |
| Unbounded fan-out (P9, S13): `Promise.all(items.map(f))`, `asyncio.gather(*tasks)`, one goroutine per item | Thousands of sockets, the dependency is flooded, memory grows with n | First ask whether one batch call replaces the fan-out (P6). Otherwise bound it: Go `errgroup.SetLimit`, Python `asyncio.Semaphore`, JS `p-limit`, Rust `buffer_unordered(n)` |
| Fire-and-forget task, including `items.forEach(async ...)` (nothing awaits the callbacks) | Its error vanishes; CPython may garbage-collect an unreferenced task mid-run; an unhandled rejection terminates Node | Await it, or keep the handle and log its failure, or make it a durable job (section 9) when it must survive a restart |
| Per-request data on a shared object (S12): current user, tenant or auth header stored on a singleton client or module global | One request acts with another request's identity | Pass it per call, or use request-scoped context (`AsyncLocalStorage`, `contextvars`) |
| Fail-fast join leaves siblings running: `Promise.all` rejects on the first error but the other calls continue | Wasted work, writes after the request failed | Cancel siblings through a shared `AbortSignal`, or use structured concurrency: `asyncio.TaskGroup`, `errgroup.WithContext` |
| Check-then-act across `await` on one thread | Two callers both see "not initialised" and both initialise | Store the promise / future, not the result, so the second caller awaits the first |

```go
// BAD: one goroutine per id (100 000 ids = 100 000 concurrent calls) and every error is dropped
func warmBad(ctx context.Context, ids []int64) {
	for _, id := range ids {
		go fetchUser(ctx, id)
	}
}

// GOOD: at most 8 calls in flight; the first error cancels the rest; ctx carries the deadline; len(ids) is capped upstream (S13)
func fetchUsers(ctx context.Context, ids []int64) ([]User, error) {
	users := make([]User, len(ids))
	g, ctx := errgroup.WithContext(ctx)
	g.SetLimit(8)
	for i, id := range ids {
		i, id := i, id // per-iteration copies; not needed from Go 1.22
		g.Go(func() error {
			u, err := fetchUser(ctx, id)
			if err != nil {
				return fmt.Errorf("fetch user %d: %w", id, err)
			}
			users[i] = u // each goroutine writes only its own index
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}
	return users, nil
}
```

**Shared clients and caches.** Create HTTP clients and connection pools once per process and share them (P8): they are built for concurrent use. A single connection, transaction, cursor or ORM unit of work (SQLAlchemy `Session`, EF Core `DbContext`, JPA `EntityManager`) is **not**: one per request or task, never stored in a global. Plain maps are not safe for concurrent writes (Go `map`, Java `HashMap`, C# `Dictionary`): use a mutex or the concurrent type (`sync.Map`, `ConcurrentHashMap`, `ConcurrentDictionary`). "Get, and compute if missing" must be one atomic operation (`computeIfAbsent`, single-flight); cache design is in `references/performance.md` (P12).

## 17. Testing for races

| Technique | Command or method | Catches |
|---|---|---|
| Race detector [1, 16] | Go: `go test -race ./...`. C / C++: `-fsanitize=thread`. Swift: `-sanitize=thread`. Run it in CI | Unsynchronized memory access on the paths the tests execute |
| Model checking [16] | Rust `loom` (explores thread interleavings of a small test); JVM `jcstress` | Lock-free and atomics bugs that stress tests hit once a month |
| Database concurrency test [2–5, 7] | N ≥ 20 concurrent calls with the same input on separate connections to the **real** engine (SQLite or a mock cannot stand in for PostgreSQL locking); assert invariants afterwards: one winner and N−1 rejections, sum conserved, no negative stock | Check-then-act, lost updates, missing constraints, deadlocks |
| Deterministic interleaving [3, 4] | Open transaction A and run its read; run B to completion or until it blocks; commit A; assert B's outcome | The exact anomaly you claim is fixed |
| Idempotency test [6, 9] | Same key twice, same key concurrently, same key with another body | Double execution, wrong replay |
| Fault injection [8–12] | Kill the worker mid-job; pause a lock holder past its TTL; make a dependency hang or return 503 | Lost or duplicated jobs, a write after a lost lock, missing timeouts, retry storms, a breaker that never opens |
| Overload test [13, 14] | Send twice the rate limit and twice the concurrency cap, from several instances | 429 / 503 with `Retry-After` appear, latency and memory stay flat, the limit holds across instances |
| Shutdown test [15] | `SIGTERM` under load, then start a new instance | Zero failed in-flight requests; no message lost or stuck in `running` |

The bracketed numbers are the sections a row verifies; sections 7–9 and 12–16 have no Verify line of their own, so use these rows. A race test that passed once proves little: repeat it (100 runs in CI) and keep it. More on test types and tools: `references/verification.md`.

## Checklist

- [ ] Every check-and-act on shared data is one conditional `UPDATE`, a constraint, a row lock or a `SERIALIZABLE` transaction with retry — not a `SELECT` followed by a write — and every affected-row count is checked, with a defined response for 0 rows. (S14)
- [ ] Rows are locked in one order; transactions contain no network I/O; `40001` and deadlock errors retry the whole transaction, bounded.
- [ ] Every operation a client or queue can repeat has an idempotency key with a unique constraint, a request hash and a scope that includes the caller. (S14)
- [ ] Money uses integer minor units or exact decimals; totals are computed on the server; `CHECK`, unique and exclusion constraints back the invariants.
- [ ] No correctness depends on a TTL lock; where a lock guards a write, the write checks a fencing token or version.
- [ ] Consumers are idempotent, acknowledge after commit, have bounded retries with backoff and a dead-letter queue; events are published through an outbox; scheduled jobs cannot overlap and are safe to run twice for the same period.
- [ ] Every network call, query and lock wait has a timeout, and one deadline is propagated down the call chain. (P11)
- [ ] Retries happen at one layer, only for idempotent operations and retryable errors, with capped full jitter and an attempt limit. (P11)
- [ ] Every queue, pool and fan-out is bounded; overload answers 429 or 503 with `Retry-After`. (S13, P9)
- [ ] Rate limits use an atomic shared counter, key on the right subject, read the client IP only through trusted-proxy configuration, and have a decided fail-open / fail-closed behaviour. (S13)
- [ ] `SIGTERM` stops intake, drains under a deadline and releases unfinished messages; cancellation is propagated and never swallowed.
- [ ] No blocking call runs on an event loop or executor; no lock is held across `await` or I/O; no per-request data sits on a shared object. (P9, P10, S12)
- [ ] There is a concurrency test against the real database for each invariant, and the race detector runs in CI.
