# Data access — safe and fast

Read this when the code talks to a SQL database, an ORM, a cache or a document / key-value store: writing or reviewing a query, adding an index, paginating, importing or exporting rows, changing a schema, sizing a pool, scoping by tenant.
It applies S1, S8, S12, S14 and P5, P6, P7, P12 at the database boundary. Exact driver and ORM calls for one language are in `references/lang/<language>.md`.

**Baseline** (checked 2026-12)

| Item | Current | Version-gated facts used below |
|---|---|---|
| PostgreSQL | 19; supported 15–19 | 15+: `UNIQUE NULLS NOT DISTINCT`. 17+: `transaction_timeout`. 18+: `uuidv7()`, `NOT VALID` on NOT NULL constraints, B-tree skip scan, `EXPLAIN ANALYZE` prints buffers without `BUFFERS` |
| MySQL | LTS 8.4 and 9.7 (8.0 ended 2026-04); innovation releases are numbered 26.x | 8.4+: `ALGORITHM=INSTANT` is the default for `ADD COLUMN` / `DROP COLUMN` (at most 64 instant changes per table in 8.4, 255 in 9.7, then a rebuild). `EXPLAIN ANALYZE` prints the `TREE` format; 9.7 also accepts `FORMAT=JSON` |
| PgBouncer | 1.26 (run 1.26.2 or later: it fixes authentication bypasses) | Protocol-level prepared statements in transaction mode since 1.21 (`max_prepared_statements`; default 200 since 1.24) |
| Prisma | 7 stable; 8 is a release candidate that `npm install prisma` already installs | ORM 8 has a new client API: `db.orm.public.User.include("posts")`; tagged `` db.raw.sql`... ${v}` `` (values become parameters) replaces `$queryRaw`. Check the project's version before copying a Prisma call |
| TypeORM | 1.1 (1.0 released 2026-05) | 1.0 removed the string-array forms `relations: ["posts"]` and `select: ["id"]` (use `{ posts: true }`) and `findByIds`; `null` / `undefined` in a find `where` now throws instead of being ignored |

The project's server version (`SELECT version()`, the compose file, the migration history) decides; this table only tells you what is current.

## Contents

- Queries: 1 Safe query building · 2 ORM loading and N+1 · 3 Indexing · 4 Reading a query plan · 5 Pagination · 6 Bounded reads and streaming · 7 Bulk writes · 8 Transactions in brief
- Operations: 9 Connection handling · 10 Schema choices · 11 Safe migrations
- Isolation and protection: 12 Tenant scoping · 13 Accounts, encryption, secrets · 14 Read replicas
- Around the database: 15 A cache in front of the database · 16 Redis · 17 MongoDB and DynamoDB · Checklist

## 1. Safe query building (S1)

**Rule.** The programmer writes the SQL text; request data travels only as bound parameters. Why: the database parses the text before it sees the parameters, so a parameter can never become syntax.

1. **Values** go in placeholders (`$1`, `?`, `:name`, `%s` with a separate argument list). Never format, concatenate or interpolate a value into SQL: not numbers, not "already validated" strings, not values read back from your own tables (second-order injection).
2. **Identifiers and keywords** (table, column, `ASC` / `DESC`, operator, function name) cannot be bound. Take them from a fixed map `request key -> SQL text you typed`. Unknown key: respond 400.
3. **Quoting is not an allowlist.** `escapeIdentifier`, `quote_ident`, `sql.Identifier` and Knex `??` stop injection but still let the caller sort or filter on any column (`password_hash`, `internal_note`). Use the map anyway.
4. **Never hand the request object to the query layer**: `Model.objects.filter(**request.GET.dict())`, `User.find(req.body)`, `where(req.query)`. The caller then picks columns, relations (`user__password__startswith=a`) and operators (`{"$ne": null}`). Map each allowed filter key to one condition.
5. **A missing value must not remove a condition.** Prisma treats `where: { tenantId: undefined }` as "no filter", so `findFirst` returns the first row of the table (switch on the `strictUndefinedChecks` preview feature); TypeORM before 1.0 ignores `null` / `undefined` in a find `where`; a GORM struct condition skips zero values (`Where(&Order{TenantID: 0})` adds no predicate: pass a map). Check that every filter value is present before the query is built (S2, S8).

```ts
// BAD: sort column and direction go from the request straight into the SQL text
const bad = pool.query(
  `SELECT id, name FROM products WHERE tenant_id = $1 ORDER BY ${req.query.sort} ${req.query.dir}`,
  [tenantId],
);

// GOOD: request keys select SQL text typed here; values are bound; id breaks ties; LIMIT is capped.
// Object.hasOwn is required: a plain SORTS[sort] lookup also finds inherited keys such as "constructor".
const SORTS = { name: "name", price: "price_cents", newest: "created_at" } as const;
const DIRS = { asc: "ASC", desc: "DESC" } as const;
function listProducts(tenantId: string, sort: string, dir: string, limit: number) {
  if (!Object.hasOwn(SORTS, sort) || !Object.hasOwn(DIRS, dir)) throw new HttpError(400, "invalid sort");
  const column = SORTS[sort as keyof typeof SORTS];
  const direction = DIRS[dir as keyof typeof DIRS];
  const pageSize = Number.isInteger(limit) ? Math.min(Math.max(limit, 1), 100) : 20;
  return pool.query(
    `SELECT id, name, price_cents FROM products WHERE tenant_id = $1
     ORDER BY ${column} ${direction}, id ${direction} LIMIT $2`,
    [tenantId, pageSize],
  );
}
```

### IN lists

- Never join values into `IN (...)`. Either let the library emit one placeholder per element (Knex `whereIn`, SQLAlchemy `col.in_(ids)`, TypeORM `IN (:...ids)`, Prisma `Prisma.join(ids)`, Dapper `IN @ids`, Go `sqlx.In` followed by `db.Rebind`, Ecto `p.id in ^ids`), or bind one array: PostgreSQL `WHERE id = ANY($1)`.
- Cap the list (for example 1 000 ids) and chunk above it; PostgreSQL and MySQL accept at most 65 535 parameters per statement. If the list is empty, return an empty result without querying: `IN ()` is a syntax error in PostgreSQL and MySQL.

### LIKE

A bound value is safe from injection, but `%` and `_` inside it are still wildcards: a search for `%` matches every row and defeats the index. Escape the wildcards in the value, add your own, and name the escape character in the SQL. `!` works unchanged in PostgreSQL and MySQL:

```ts
// GOOD: prefix search; "!" escapes itself and both wildcards; q is validated to 2..100 characters first (S2)
function searchProducts(tenantId: string, q: string) {
  const pattern = q.replace(/[!%_]/g, "!$&") + "%";
  return pool.query(
    "SELECT id, name FROM products WHERE tenant_id = $1 AND name LIKE $2 ESCAPE '!' ORDER BY name, id LIMIT 20",
    [tenantId, pattern],
  );
}
```

Library helpers: Rails `sanitize_sql_like(q)`, SQLAlchemy `col.startswith(q, autoescape=True)` / `col.contains(q, autoescape=True)`; Django lookups (`startswith`, `icontains`) escape by themselves.

### Dynamic filters

Add each optional condition with the query builder, from a validated input object (S2). The conditions are code; only values vary.

```python
# GOOD: every allowed filter adds one typed condition; the tenant scope is not optional; LIMIT is capped
stmt = select(Order.id, Order.status, Order.total_cents).where(Order.tenant_id == tenant_id)
if f.status is not None:
    stmt = stmt.where(Order.status == f.status)
if f.min_total_cents is not None:
    stmt = stmt.where(Order.total_cents >= f.min_total_cents)
stmt = stmt.order_by(Order.created_at.desc(), Order.id.desc()).limit(min(f.limit, 100))
rows = session.execute(stmt).all()
```

Without a builder: append constant fragments (`"AND status = $" + n`, where `n` is the placeholder position) to one list and the values to a parallel list. The fragments never contain request text.

### Raw fragments inside ORMs — the usual hole

An ORM binds values only on its typed API. Every entry in the middle column is injectable the moment request data reaches it; search the code base for these names when you review.

| Library | Injectable when it receives request data | Safe form |
|---|---|---|
| Prisma 7 | `$queryRawUnsafe`, `$executeRawUnsafe`, `Prisma.raw(x)`, a template built by hand | tagged `` prisma.$queryRaw`... ${v}` ``, `Prisma.sql`, `Prisma.join(list)` |
| Drizzle | `sql.raw(x)` | `` sql`... ${v}` `` (interpolations become parameters); columns as schema objects taken from a map |
| Knex | `knex.raw(str)`, `whereRaw(str)`, `orderByRaw(str)` with interpolation | `whereRaw("lower(email) = ?", [v])`; `??` binds an identifier (still use the map) |
| TypeORM | `.where("u.name = '" + v + "'")`, `.orderBy(x)`, `dataSource.query(str)` built by concatenation | `.where("u.name = :name", { name })`, `IN (:...ids)`, `dataSource.query(sql, [v])` |
| Sequelize | `sequelize.query(str)` built by concatenation, `sequelize.literal(x)` | `sequelize.query(sql, { bind: [v], type: QueryTypes.SELECT })` or `replacements` |
| SQLAlchemy | `text(f"...{x}")`, `literal_column(x)`, `order_by(text(x))` | `text("... WHERE id = :id")` executed with `{"id": v}`; Core / ORM expressions |
| Django ORM | `.raw(f"...")`, `.extra(...)`, `RawSQL(f"...")`, `cursor.execute(f"...")`, `filter(**request_dict)` | `.raw("... %s", [v])`, `cursor.execute("... %s", [v])` (never put quotes around `%s`); avoid `extra()` |
| ActiveRecord | `where("name = '#{x}'")`, `order(x)`, `pluck(x)`, `find_by_sql("...#{x}")`, `Arel.sql(x)` (it switches off Rails' `UnknownAttributeReference` check for non-column strings) | `where(name: x)`, `where("name = ?", x)`, `order(SORTS.fetch(key))` |
| Eloquent / Laravel | `DB::raw($x)`, `whereRaw`, `selectRaw`, `orderByRaw` with interpolation; any column argument (`orderBy($request->sort)`): PDO cannot bind column names | `where('name', $x)`, `whereRaw('lower(name) = ?', [$x])`, `DB::select('... ?', [$x])` |
| Doctrine | DQL or SQL concatenated into `createQuery()` / `createNativeQuery()`; the QueryBuilder Expression API with request strings | `->setParameter('name', $x)`; DBAL `executeQuery($sql, $params, $types)` |
| Hibernate / JPA | `createQuery("..." + x)`, `createNativeQuery("..." + x)` | `:name` with `setParameter("name", x)`; Criteria API |
| Spring Data | `JpaSort.unsafe(x)`, `Sort.by(requestValue)` without a map, `JdbcTemplate` with concatenated SQL | `@Query("... WHERE u.email = :email")` with `@Param`; `JdbcTemplate` / `JdbcClient` with `?` or `:name` arguments |
| EF Core | `FromSqlRaw`, `SqlQueryRaw`, `ExecuteSqlRaw` given a concatenated or interpolated string | `FromSql($"... {v}")`, `SqlQuery<T>($"...")`, `ExecuteSql($"...")`: each `{v}` becomes a `DbParameter`; LINQ |
| Dapper | `$"...{x}"` or concatenation passed to `Query` / `Execute` (Dapper does not parameterize interpolated strings) | `QueryAsync<T>("... WHERE id = @id", new { id })`, `IN @ids` |
| GORM | `db.Where(fmt.Sprintf(...))`, `db.Raw` / `db.Exec` with concatenation; request strings in `Order`, `Select`, `Group`, `Having`, `Table`, `Joins`, `Pluck`, `Distinct`; `db.First(&u, requestString)` (a string id is used as a condition) | `db.Where("name = ?", v)`; parse ids with `strconv` first; `Order` text from a map |
| sqlx (Go), `database/sql` | `fmt.Sprintf` or `+` into `Query`, `Get`, `Select`, `Exec` | `db.GetContext(ctx, &u, "... WHERE id = $1", id)`, `sqlx.In` + `db.Rebind`, `NamedExecContext` |
| sqlx (Rust) | `sqlx::query(&format!(...))`, `QueryBuilder::push(x)` | `sqlx::query!("... $1", v)`, `.bind(v)`, `QueryBuilder::push_bind(v)` |
| Diesel | `sql_query(format!(...))`, `diesel::dsl::sql::<T>(&format!(...))` | the typed DSL; `sql_query("... $1").bind::<Text, _>(v)` |
| Ecto | `Repo.query("...#{x}")`, `Ecto.Adapters.SQL.query!/4` with interpolation, `String.to_atom(param)` for `field/2` | `^v` in queries, `fragment("lower(?)", ^v)`, `Repo.query("... $1", [v])`, atoms from a map |

**Verify.** A test sends `'`, `name; --` and an unlisted column as the sort and filter values and expects 400, never 500 or a changed result. `python3 <skill>/scripts/self_check.py` flags string-built SQL; it cannot see a missing allowlist.

## 2. ORM loading and N+1 (P6)

**Rule.** The number of queries per request must not depend on the number of rows. Why: 1 query for a list plus 1 per row for a relation turns a 50-row page into 51 round trips, and into thousands when a serializer nests.

**Spot it.** A relation is read inside a loop, a serializer, a template or a GraphQL resolver; the query log shows the same `SELECT` repeated with different ids.

**Fix it.** To-one relation: JOIN in the same query. To-many relation: one extra query with `WHERE parent_id IN (...)`. GraphQL resolvers: a per-request data loader. A count per row: `GROUP BY` or the ORM's count helper, not loading the children.

```python
# BAD: 1 query for the orders, then 1 per order for the customer and 1 per order for the items
orders = Order.objects.filter(tenant_id=tenant_id).order_by("-created_at", "-id")[:50]
rows = [(o.id, o.customer.name, [i.sku for i in o.items.all()]) for o in orders]

# GOOD: 2 queries in total, whatever the page size
orders = (
    Order.objects.filter(tenant_id=tenant_id)
    .select_related("customer")      # to-one: JOIN
    .prefetch_related("items")       # to-many: one extra query with IN (...)
    .order_by("-created_at", "-id")[:50]
)
rows = [(o.id, o.customer.name, [i.sku for i in o.items.all()]) for o in orders]
```

| Library | Eager-load / batch | Make lazy loading fail or visible |
|---|---|---|
| ActiveRecord | `includes(:author)`, `preload` (IN query), `eager_load` (JOIN) | `strict_loading`, `config.active_record.strict_loading_by_default = true`; the `bullet` gem |
| Eloquent | `with('author')`, `load()`, `withCount('comments')` | `Model::preventLazyLoading(! $this->app->isProduction())` |
| Django | `select_related()` (JOIN, to-one), `prefetch_related()` (IN, to-many) | `assertNumQueries(n)` in tests |
| SQLAlchemy | `selectinload(Post.comments)` (IN), `joinedload(Post.author)` (JOIN) | `raiseload("*")` or `relationship(lazy="raise")` |
| Hibernate / JPA / Spring Data | `JOIN FETCH`, `@EntityGraph`, `@BatchSize` or `hibernate.default_batch_fetch_size`; declare every association `FetchType.LAZY` (to-one defaults to EAGER) | `hibernate.generate_statistics=true` and assert the statement count; set `spring.jpa.open-in-view=false` (Spring Boot defaults to `true`, which hides lazy loads in the view) |
| EF Core | `Include()` / `ThenInclude()`, `AsSplitQuery()` for several collections | lazy loading is off unless `UseLazyLoadingProxies()` is called: do not call it |
| Prisma, Drizzle | Prisma `include` / nested `select`; Drizzle `db.query.posts.findMany({ with: { comments: true } })` | no lazy loading: an N+1 is your own loop of `findUnique` / `select` |
| TypeORM, Sequelize | TypeORM `find({ relations: { comments: true } })`, `leftJoinAndSelect`; Sequelize `include`, with `separate: true` for has-many | avoid TypeORM lazy relations (`Promise<T>` fields) |
| GORM | `Preload("Comments")` (IN), `Joins("Author")` (JOIN, to-one only) | no lazy loading |
| Ecto | `preload: [:author]` in the query, `Repo.preload(posts, :comments)` | never lazy: an unloaded relation is `%Ecto.Association.NotLoaded{}` |
| Dapper, sqlx, Diesel, Knex | write the JOIN, or a second query with `IN` / `= ANY($1)` and group the rows in a map by parent id | nothing is implicit |

- **Collection fetch plus pagination trap.** A JOIN to a to-many relation multiplies parent rows, so `LIMIT 20` no longer means 20 parents. Hibernate then loads every row and pages in memory with only a warning: set `hibernate.query.fail_on_pagination_over_collection_fetch=true`. Page the parents first, then load children with `IN` (the batch strategies above do this). In TypeORM use `take` / `skip`, not `limit` / `offset`, when the query has joins.
- **Projections, not entities.** Select only the columns the response needs, into a DTO (S12, P6): Django `values()` / `values_list()`, `select(...)`, `pluck`, `Select(x => new Dto(...))`, a JPQL constructor expression. Django `only()` / `defer()` still return entities, and reading a deferred field costs one query per row. For read-only queries skip change tracking (`AsNoTracking()`, Hibernate `StatelessSession`).

**Verify.** A test builds 3 parents, counts queries, builds 30, and asserts the same count (`assertNumQueries`, Hibernate statistics, `Bullet.raise = true`, a counting hook on the driver). In production, log the query count per request and alert on outliers (P16).

## 3. Indexing (P7)

**Rule.** Every frequent query has an index that serves its filter and its sort; every index earns its write cost. Why: without one the database reads the whole table on each call.

- **What to index:** columns in `WHERE`, in `JOIN ... ON`, in `ORDER BY`, and every foreign-key column. PostgreSQL does not create an index on the referencing side of a foreign key (deleting a parent row then scans the child table); MySQL InnoDB creates one automatically.
- **Composite column order: equality, then sort, then range.** `WHERE tenant_id = ? AND status = ? AND total_cents > ? ORDER BY created_at DESC` is served by `(tenant_id, status, created_at DESC, total_cents)`: the index returns rows already sorted, so no sort step runs and `LIMIT` stops early. An index serves a query through its leftmost columns: `(a, b)` helps `a = ?` and `a = ? AND b = ?`. For `b = ?` alone, create an index that starts with `b` (PostgreSQL 18+ and MySQL can skip-scan `(a, b)`, but only cheaply when `a` has few distinct values).
- **Covering:** include the selected columns so the table is not visited. PostgreSQL `CREATE INDEX ... ON t (a, b) INCLUDE (c)` gives `Index Only Scan` (with `Heap Fetches: 0` once the table is vacuumed); in MySQL append the columns to the key and look for `Using index`.
- **Partial** (PostgreSQL; MySQL has none): `CREATE INDEX ... ON t (tenant_id, email) WHERE deleted_at IS NULL`. Smaller, and used only by queries that repeat the predicate.
- **Expression:** PostgreSQL `CREATE INDEX ... ON users (lower(email))`; MySQL `CREATE INDEX i ON users ((LOWER(email)))` (double parentheses). The query must use the identical expression.
- **Write cost:** every index is maintained on each `INSERT`, `DELETE` and `UPDATE` of its columns. Add one for a measured query; drop unused ones (PostgreSQL `pg_stat_user_indexes.idx_scan = 0`, MySQL `sys.schema_unused_indexes`).

| An index exists but is not used because… | Fix |
|---|---|
| a function or cast wraps the column: `lower(email) = ?`, `date(created_at) = ?` | expression index, or a range on the bare column: `created_at >= ? AND created_at < ?` |
| the pattern starts with a wildcard: `LIKE '%term%'` | trigram or full-text index (below) |
| the parameter type differs from the column type (number bound to a `varchar` column, mismatched collations in a join) | bind the parameter with the column's type |
| the predicate matches a large share of the table (boolean, status) | partial index on the rare value, or a composite with a selective column |
| the filter column is not at the left of the index | a new index in equality / sort / range order |
| table statistics are stale after a bulk load | `ANALYZE t` (PostgreSQL), `ANALYZE TABLE t` (MySQL) |

**Contains-search** (`'%term%'`), in order of effort: (1) PostgreSQL `pg_trgm`: `CREATE INDEX ... USING GIN (name gin_trgm_ops)` serves `LIKE` / `ILIKE '%term%'`; require at least 3 characters, because shorter patterns scan the whole index. (2) Full-text: PostgreSQL `tsvector` column + GIN index + `websearch_to_tsquery($1)`; MySQL `FULLTEXT` index + `MATCH(col) AGAINST (? IN NATURAL LANGUAGE MODE)`. (3) A search engine when you need ranking, typo tolerance or facets: it is a second copy to keep in sync, and it must apply the same tenant and permission filters (S8).

**Verify.** The plan (section 4) shows the index and no sort or filter step that discards most rows.

## 4. Reading a query plan in five steps (P7, P1)

1. **Get the real SQL and parameters** from the query log or the ORM (Django `QuerySet.explain()`, Rails `to_sql`, Laravel `toRawSql()`), and run it against production-sized data: plans change with row counts.
2. **Run it.** PostgreSQL `EXPLAIN (ANALYZE, BUFFERS) <query>`; MySQL `EXPLAIN ANALYZE <query>` (`SELECT`, `TABLE`, multi-table `UPDATE` / `DELETE` only). `ANALYZE` executes the statement, so wrap a write in `BEGIN; ... ROLLBACK;`. Plain `EXPLAIN` only estimates.
3. **Find the slowest node.** `actual time=first..last` is per loop and includes the node's children: a node's own cost is `last × loops` minus the same product for its children. Start at the innermost (most indented) nodes and work outward.
4. **Check its access path.** PostgreSQL: `Seq Scan` on a large table with a large `Rows Removed by Filter` means a missing index; `Index Scan`, `Index Only Scan` and `Bitmap Heap Scan` use one. MySQL tree output: `Table scan on t` is a full scan. MySQL tabular `EXPLAIN`: `type: ALL` is a full scan, `key: NULL` means no index, `Extra: Using filesort` or `Using temporary` means the sort or grouping is not served by an index.
5. **Compare estimates with reality and look for repetition.** `rows=` far from `actual rows=` (10× or more): refresh statistics (`ANALYZE t`; MySQL `ANALYZE TABLE t`). A large `loops=` on the inner side of a `Nested Loop` means that side runs once per outer row: it must be an index lookup on the join column, not a scan. `Sort Method: external merge  Disk:` means the sort spilled to disk: let an index provide the order, or select fewer columns.

Then change one thing, re-run, and record before and after (P1). To find candidates continuously: PostgreSQL `pg_stat_statements` (order by `total_exec_time`), `log_min_duration_statement`, `auto_explain`; MySQL `slow_query_log` with `long_query_time`.

## 5. Pagination (P7, S13)

**Rule.** Every list query has a `LIMIT` clamped on the server and a total order. Why: an unbounded list is a memory and denial-of-service problem; an order with ties skips and repeats rows between pages.

- **Maximum page size:** clamp `limit` to a server constant (for example default 20, maximum 100). No `limit=0` or `all`.
- **Stable order:** end every `ORDER BY` with a unique column (the primary key). Keyset sort columns must be `NOT NULL`.
- **Offset** makes the database read and discard the skipped rows, so cost grows with depth, and rows shift when data is inserted. Use it only for small bounded sets, with a maximum offset.
- **Keyset** continues after the last row seen. Cost does not depend on depth, but there is no "jump to page N". Return the last row's `(created_at, id)` as an opaque cursor, validate it when it comes back (S2), and still filter by tenant: a cursor is not authorization. Put the timestamp into the cursor as the database's full-precision text (`created_at::text`): PostgreSQL stores microseconds, a JavaScript `Date` keeps milliseconds, and a truncated value skips or repeats rows.
- **`COUNT(*)` reads every matching row** on each request. Prefer "has next page" (fetch `limit + 1` rows), or a capped count: `SELECT count(*) FROM (SELECT 1 FROM posts WHERE tenant_id = $1 LIMIT 1001) AS s`. To test existence use `SELECT EXISTS (...)` or the ORM's `exists()`, never `count() > 0`.

```sql
-- BAD: reads and throws away 200 000 rows; ties on created_at make the order unstable
SELECT id, title, created_at FROM posts
WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT 20 OFFSET 200000;

-- GOOD (PostgreSQL): keyset with id as tie-breaker. $2, $3 = created_at and id of the previous page's last row;
-- the first page omits the row comparison. 21 = page size 20 + 1 row that tells whether a next page exists.
-- Index: CREATE INDEX posts_tenant_created_id ON posts (tenant_id, created_at DESC, id DESC);
SELECT id, title, created_at FROM posts
WHERE tenant_id = $1 AND (created_at, id) < ($2, $3)
ORDER BY created_at DESC, id DESC LIMIT 21;

-- GOOD (MySQL): the expanded comparison lets the optimizer use the whole index
SELECT id, title, created_at FROM posts
WHERE tenant_id = ? AND (created_at < ? OR (created_at = ? AND id < ?))
ORDER BY created_at DESC, id DESC LIMIT 21;
```

Mixed directions (`a ASC, b DESC`) also need the expanded form. Built-in keyset helpers: Laravel `cursorPaginate()`, Django REST framework `CursorPagination`, Spring Data `Window<T>` with `ScrollPosition.keyset()`. The request and response shape of paging parameters is owned by `references/api-design.md`.

**Verify.** With several rows sharing one `created_at`, walking all pages returns every id exactly once. `limit=100000` returns at most the maximum. The plan shows an index scan and no sort.

## 6. Bounded reads and streaming (P5)

**Rule.** A result that can grow is either limited or consumed as a stream. Why: `findAll()`, `.all()` and `SELECT` without `LIMIT` load the whole table into memory once the table is large.

- **Drivers buffer the full result by default** (psycopg, node-postgres `pool.query`, PostgreSQL JDBC, PHP PDO for MySQL). To stream, ask for it: psycopg `conn.cursor(name="export")` (server-side cursor, `itersize` rows per round trip); node `pg-cursor`; JDBC `setFetchSize(n)` with autocommit off; SQLAlchemy `execution_options(yield_per=1000)`; Django `.iterator(chunk_size=2000)` (on MySQL the driver still loads the whole result: iterate by key instead); Hibernate `scroll()`; EF Core `AsAsyncEnumerable()`; Ecto `Repo.stream` inside a transaction. Go `rows.Next()` streams already.
- **Batch iteration by key** for jobs: `WHERE id > :last ORDER BY id LIMIT 1000`, repeated. Helpers: Rails `find_each`, Laravel `chunkById` / `lazyById`, GORM `FindInBatches`. Prefer it to one long cursor for work that takes minutes: no transaction stays open, and the job can resume from `:last`.
- **Chunked export:** rows, encoder and output are a pipeline with backpressure; never build the whole file in memory. Large exports run as a background job that writes to object storage (see the export playbook in `references/playbooks.md`). Escape formula characters in CSV cells (S3, `references/security.md`).

**Verify.** Run the path against 10× the expected rows and watch peak memory stay flat (`references/verification.md`).

## 7. Bulk writes (P6)

**Rule.** Write many rows with few statements. Why: a loop of single inserts pays one round trip and one commit per row.

- **Multi-row insert:** `INSERT INTO t (a, b) VALUES ($1, $2), ($3, $4), ...` or the library call: Django `bulk_create(objs, batch_size=1000)`, Rails `insert_all`, Prisma `createMany`, Ecto `Repo.insert_all`, GORM `CreateInBatches(rows, 1000)`, sqlx `QueryBuilder::push_values`, Hibernate `hibernate.jdbc.batch_size` (insert batching is disabled for `IDENTITY` ids: use a sequence).
- **Batch size:** 500 to 5 000 rows per statement. Hard bounds: rows × columns ≤ 65 535 parameters (PostgreSQL, and MySQL server-side prepared statements); in MySQL the statement must also fit `max_allowed_packet`.
- **Largest loads:** PostgreSQL `COPY t (a, b) FROM STDIN` (psycopg `cursor.copy()`, pgx `CopyFrom`). MySQL `LOAD DATA INFILE`; the `LOCAL` form needs `local_infile` enabled on server and client (off by default), and a client that allows it can be asked by the server for any file it can read: enable it only on the import job's connection, to a server verified with TLS.
- **Upsert** replaces "SELECT, then INSERT or UPDATE", which races (S14). It needs a unique index on the conflict columns. PostgreSQL: `INSERT ... ON CONFLICT (tenant_id, sku) DO UPDATE SET qty = EXCLUDED.qty`; one statement cannot update the same row twice, so de-duplicate the batch by the conflict key first. MySQL: `INSERT ... VALUES (...) AS new ON DUPLICATE KEY UPDATE qty = new.qty` (`VALUES(col)` is deprecated).
- **Transaction size:** commit per batch in imports, backfills and mass `UPDATE` / `DELETE` (short locks, replicas keep up). Use one transaction for everything only when all-or-nothing is required and the row count is bounded.
- **Bulk APIs skip model validation and callbacks** (`insert_all`, `bulk_create`, `update_all`, `ExecuteUpdateAsync`): validate before (S2) and keep the tenant predicate in the statement (S8).

**Verify.** The statement count in the log is `ceil(rows / batch_size)`, not `rows`.

## 8. Transactions in brief (S14)

Owner: `references/concurrency-resilience.md` (isolation levels, locks, idempotency keys, retries). The minimum at this layer:

- A check-then-act on shared data is one conditional statement, a unique constraint, or `SELECT ... FOR UPDATE` inside a transaction. Example: `UPDATE accounts SET balance = balance - $1 WHERE id = $2 AND tenant_id = $3 AND balance >= $1`, then require exactly 1 affected row.
- The default isolation level (`READ COMMITTED` in PostgreSQL, `REPEATABLE READ` in MySQL InnoDB) does not stop a lost update done as read-modify-write in application code.
- Keep transactions short: no HTTP call, file upload or user wait inside one. It pins a pooled connection and holds locks (P10).
- On a serialization failure or deadlock (PostgreSQL SQLSTATE `40001` / `40P01`, MySQL error 1213) retry the whole transaction, a bounded number of times.

## 9. Connection handling (P7, P11)

**Rule.** One deliberately sized pool per process, with timeouts at every level. Why: connections are the database's scarcest resource; an unbounded or leaking pool takes the database down for every client.

- **One pool per process**, created at startup and shared. Never open a connection, an engine or a client inside a request handler. Under a pre-forking server (gunicorn `--preload`, uWSGI without `lazy-apps`) create the pool in the worker after the fork: two processes writing to one inherited socket corrupt the protocol.
- **Arithmetic:** `pool_max × processes (instances × workers) + other clients (migrations, cron, admin, each replica separately) ≤ max_connections − reserved`. Defaults: PostgreSQL `max_connections` 100 with 3 reserved for superusers; MySQL 151. Example: 8 instances × 4 workers × pool 10 = 320, which exceeds 100: shrink the pool to 2 per worker or add a pooler.
- **Bigger is not faster.** A total of about `2 × database CPU cores` active connections usually gives the best throughput (HikariCP "About Pool Sizing"). Library defaults: HikariCP `maximumPoolSize` 10, node-postgres `max` 10, SQLAlchemy `pool_size` 5 plus `max_overflow` 10, pgxpool `MaxConns` max(4, CPUs). Go `database/sql` is unlimited until you call `SetMaxOpenConns`.
- **Acquire timeout:** fail fast (503) instead of queueing forever. HikariCP `connectionTimeout` (default 30 s: lower it), node-postgres `connectionTimeoutMillis` (default 0 = wait forever: set it), SQLAlchemy `pool_timeout`, sqlx `acquire_timeout`.
- **Lifetime:** recycle connections before any firewall, load balancer or server idle limit cuts them: HikariCP `maxLifetime`, Go `SetConnMaxLifetime`, pgxpool `MaxConnLifetime`, SQLAlchemy `pool_recycle` and `pool_pre_ping=True`, node-postgres `maxLifetimeSeconds`.
- **Always release:** `with`, `using`, try-with-resources, `defer rows.Close()`, `finally { client.release() }`. One leaked connection per error path exhausts the pool.
- **Server-side timeouts**, set per role or session rather than globally. PostgreSQL: `ALTER ROLE app_web SET statement_timeout = '5s'`, plus `lock_timeout`, `idle_in_transaction_session_timeout` and (17+) `transaction_timeout`; all default to 0 = off. MySQL: `max_execution_time` (milliseconds, read-only `SELECT` only), `innodb_lock_wait_timeout` (row locks), `lock_wait_timeout` (metadata locks; default one year). Add the client-side query timeout or context deadline as well (P11).
- **Transaction-mode poolers** (PgBouncer `pool_mode = transaction`, managed proxies) hand the server connection to another client after each transaction. Session state therefore breaks: `SET` (use `SET LOCAL` inside a transaction), session advisory locks (use `pg_advisory_xact_lock`), `LISTEN`, `WITH HOLD` cursors, SQL-level `PREPARE`, temp tables kept across transactions. Driver-level prepared statements need PgBouncer ≥ 1.21 with `max_prepared_statements > 0` (psycopg: 3.2+, PgBouncer ≥ 1.22 and libpq 17+); otherwise disable them in the driver (psycopg `prepare_threshold=None`, PostgreSQL JDBC `prepareThreshold=0`). Django: wrap each `.iterator()` in `transaction.atomic()` or set `"DISABLE_SERVER_SIDE_CURSORS": True` in `DATABASES`, because its server-side cursors outlive the transaction. Run migrations over a direct connection.
- **Serverless functions:** instances multiply, each with its own pool. Create the client at module scope (reused by warm invocations), set the pool maximum to 1–2 per instance, and connect through a pooler or the provider's proxy (PgBouncer, Amazon RDS Proxy), never directly from thousands of instances.

**Verify.** Under a load test, the server-side connection count (`pg_stat_activity`, `SHOW PROCESSLIST`) stays below the limit, and a killed database produces fast errors, not hung requests.

## 10. Schema choices that prevent bugs (S14, S12)

**Rule.** Put every invariant the database can enforce into the schema. Why: application checks are bypassed by races, by a second service, by scripts and by bugs; constraints are not.

| Data | Use | Never |
|---|---|---|
| Money | integer minor units in `bigint`, or `numeric(19,4)` / `DECIMAL(19,4)`, plus a currency column | `float`, `double`, `real`; PostgreSQL `money` (locale-dependent) |
| Points in time | PostgreSQL `timestamptz`; MySQL `DATETIME(6)` holding UTC with the session `time_zone = '+00:00'` (`TIMESTAMP` ends in 2038). Convert to the user's zone at the edge | local time without a zone; a date in a string column |
| Required values | `NOT NULL`, with a default where one is meaningful | nullable because nobody decided |
| Domain rules | `CHECK (quantity >= 0)`, `CHECK (status IN ('new', 'paid', 'void'))` | validation in application code only |
| Uniqueness | `UNIQUE` index; per tenant `(tenant_id, email)`; case-insensitive on `lower(email)`. `NULL`s never collide: make the columns `NOT NULL` (or PostgreSQL 15+ `UNIQUE NULLS NOT DISTINCT`) | "SELECT first, then INSERT" |
| References | `FOREIGN KEY` with a deliberate `ON DELETE` action, plus an index on the referencing column | orphans cleaned up by a job |
| Enumerations | `text` + `CHECK`, or a lookup table with a foreign key. A PostgreSQL `ENUM` type can gain values but never lose one | integers whose meaning lives only in code |

**Identifiers**

| Type | Good | Cost |
|---|---|---|
| `bigint` identity / `AUTO_INCREMENT` | smallest and fastest; inserts append to the index | enumerable, reveals volume; plain `int` overflows at 2.1 billion |
| UUIDv7 (time-ordered, RFC 9562; PostgreSQL 18+ `uuidv7()`) | can be generated anywhere; inserts still append | 16 bytes; reveals creation time |
| random UUIDv4 as primary key | unguessable | each insert lands on a random index page: page splits, cache misses, more WAL. In MySQL InnoDB the table is stored in primary-key order, so the whole table is written randomly |

Store UUIDs as `uuid` (PostgreSQL) or `BINARY(16)` (MySQL), not `CHAR(36)`. **An unguessable id is not authorization** (S8): ids leak through logs, exports and shared links, so every query still checks owner or tenant. A common shape is a `bigint` primary key inside and a random public id in a second unique column.

**Soft delete (`deleted_at`) pitfalls:** every query must filter (use a default scope or a view, and partial indexes `WHERE deleted_at IS NULL`); a unique constraint keeps blocking the deleted value (PostgreSQL: unique partial index `WHERE deleted_at IS NULL`; MySQL: add a generated column `live TINYINT AS (IF(deleted_at IS NULL, 1, NULL))` and make the unique index `(tenant_id, email, live)`, because rows with a `NULL` key part never collide); foreign keys still point at "deleted" rows; and it is not erasure: a privacy deletion request needs a real delete or anonymisation (S12).

**Verify.** A test inserts the invalid row directly (negative amount, duplicate email, missing parent) and the database rejects it.

## 11. Safe migrations (P7)

**Rule.** A migration never blocks reads or writes for more than a moment, and every application version that is running works against the schema before and after it. Why: rolling deploys run old and new code together, and one blocking `ALTER` on a large table is an outage.

**Expand / contract:** (1) expand: add the new nullable column, table or index; (2) deploy code that writes both and reads the new one with a fallback; (3) backfill in batches; (4) add constraints and switch reads; (5) contract: drop the old thing in a later release, once no running code uses it. A rename is add + copy + drop, never `RENAME COLUMN` in the same deploy as the code change.

| Change | PostgreSQL | MySQL 8.4 / 9.7 InnoDB |
|---|---|---|
| Add a nullable column, or one with a constant default | metadata only. A volatile default (`clock_timestamp()`, `gen_random_uuid()`), an identity column or a stored generated column rewrites the table: add a plain column, backfill, then set the default | `ALGORITHM=INSTANT` (the default) |
| Add an index | `CREATE INDEX CONCURRENTLY` (not in a transaction block; a failed build leaves an `INVALID` index: drop it and retry). Plain `CREATE INDEX` blocks writes | `ALTER TABLE ... ADD INDEX ..., ALGORITHM=INPLACE, LOCK=NONE` |
| Add a foreign key or `CHECK` | `ADD CONSTRAINT ... NOT VALID`, then `VALIDATE CONSTRAINT` in a second statement (it scans without blocking reads or writes) | foreign key: in place only with `SET foreign_key_checks = 0` (existing rows are then not checked: find orphans with a query first); otherwise it copies the table and blocks writes. `CHECK`: request `ALGORITHM=INPLACE, LOCK=NONE`; if refused, use an online schema-change tool |
| Make a column `NOT NULL` | 18+: `ADD CONSTRAINT ... NOT NULL col NOT VALID`, then validate. Up to 17: add `CHECK (col IS NOT NULL) NOT VALID`, validate, `SET NOT NULL` (the scan is skipped), drop the check | rebuilds the table in place; writes continue; fails if a `NULL` remains |
| Add a unique constraint | `CREATE UNIQUE INDEX CONCURRENTLY`, then `ADD CONSTRAINT ... UNIQUE USING INDEX` | add the unique index in place |
| Change a column type | rewrites the table under `ACCESS EXCLUSIVE`: add a new column, backfill, swap | copies the table and blocks writes: new column and backfill, or `gh-ost` / `pt-online-schema-change` |
| Drop a column | quick, but old code that still selects it fails: contract phase only | same |

- **MySQL: always write `ALGORITHM=INSTANT`, or `ALGORITHM=INPLACE, LOCK=NONE`.** The statement then fails when that algorithm is not possible, instead of silently falling back to `ALGORITHM=COPY`, which blocks writes for the whole copy.
- **Lock timeout in the migration session.** Every DDL needs a short exclusive lock; while it waits behind a long transaction, all later queries on the table queue behind it. Set `SET lock_timeout = '5s'` (PostgreSQL) or `SET SESSION lock_wait_timeout = 5` (MySQL) and retry on failure.
- **Backfill in batches** of 1 000–10 000 rows by primary-key range, one transaction per batch, idempotent (`WHERE new_col IS NULL`), pausing when replica lag grows. Never one `UPDATE` over the whole table.
- **Migration tools wrap each migration in a transaction**; switch that off for `CONCURRENTLY`: Rails `disable_ddl_transaction!`, Django `atomic = False` with `AddIndexConcurrently`, Ecto `@disable_ddl_transaction true`, Laravel `public $withinTransaction = false;`. MySQL commits implicitly at every DDL statement, so a failed MySQL migration is not rolled back.
- **Rollback plan:** expand steps are undone by dropping what was added. Contract steps destroy data: take them only after a backup and one full release without use. Never edit an applied migration; add a new one. Time the migration on a production-sized copy first.

```sql
-- BAD: one deploy. Rewrites the table under an exclusive lock, blocks writes during the index build,
-- breaks running code that reads "name", and scans orders while holding its lock.
ALTER TABLE users ALTER COLUMN age TYPE bigint;
CREATE INDEX users_email_idx ON users (email);
ALTER TABLE users RENAME COLUMN name TO full_name;
ALTER TABLE orders ADD CONSTRAINT orders_user_fk FOREIGN KEY (user_id) REFERENCES users (id);

-- GOOD (PostgreSQL): short or non-blocking steps, as separate migrations, not inside one transaction
SET lock_timeout = '5s';
ALTER TABLE users ADD COLUMN full_name text;                       -- expand: metadata only
CREATE INDEX CONCURRENTLY users_email_idx ON users (email);        -- writes continue
ALTER TABLE orders ADD CONSTRAINT orders_user_fk
  FOREIGN KEY (user_id) REFERENCES users (id) NOT VALID;           -- no scan, short lock
ALTER TABLE orders VALIDATE CONSTRAINT orders_user_fk;             -- scans without blocking writes
UPDATE users SET full_name = name                                  -- backfill: one id range per transaction
WHERE id > $1 AND id <= $2 AND full_name IS NULL;
-- a later release, when no running code reads "name": ALTER TABLE users DROP COLUMN name;
-- the type change of "age" takes the same path: new bigint column, backfill, switch reads, drop the old one
```

**Verify.** Run the migration against a production-sized copy while a script reads and writes the table; no statement waits longer than the lock timeout. The previous application version passes its tests against the migrated schema.

## 12. Tenant scoping (S8, S12)

**Rule.** Every query on tenant-owned data carries `tenant_id = <value from the authenticated session>`, never a value from the body, the query string or a client-set header. Why: a single query without the predicate shows one customer's data to another. How the tenant is derived from the session is owned by `references/auth-identity.md`.

1. **Fetch by id and tenant in one query:** `WHERE id = $1 AND tenant_id = $2`. Not found means 404, whether the row is absent or belongs to someone else.
2. **Make the scope mandatory in the data layer.** Repository functions take the tenant as a required argument, or the ORM adds it: Laravel global scope, Hibernate `@TenantId`, EF Core `HasQueryFilter`, Ecto `prepare_query/3`, a Prisma `$extends` query extension, a Django manager. Know what bypasses it: `unscoped`, `withoutGlobalScopes()`, `IgnoreQueryFilters()`, raw SQL, bulk updates, and joins (each joined tenant-owned table needs its own predicate).
3. **Writes set the tenant in code.** Take `tenant_id` and the owner from the session and build the row from an allowlist of fields. `create(req.body)` or `update($request->all())` lets the caller set `tenant_id`, `role` or `is_admin` (mass assignment).
4. **Put the tenant in keys.** Unique constraints and indexes start with `tenant_id`; a composite foreign key `(tenant_id, order_id) REFERENCES orders (tenant_id, id)` makes a cross-tenant reference impossible (it requires `UNIQUE (tenant_id, id)` on `orders`).
5. **PostgreSQL row-level security as a backstop** against a forgotten predicate:

```sql
ALTER TABLE invoices ENABLE ROW LEVEL SECURITY;
ALTER TABLE invoices FORCE ROW LEVEL SECURITY;     -- without FORCE the table owner bypasses the policy
CREATE POLICY tenant_isolation ON invoices
  USING (tenant_id = current_setting('app.tenant_id')::bigint)
  WITH CHECK (tenant_id = current_setting('app.tenant_id')::bigint);
-- per request, as the first statement of the transaction; true = local to this transaction
SELECT set_config('app.tenant_id', $1, true);
```

The application role must not be a superuser and must not have `BYPASSRLS`: both skip every policy. A request that forgot to set the tenant fails closed: `current_setting` raises an error on a connection that never set it, and on a reused connection it returns `''`, which fails the `::bigint` cast (with a `text` tenant id it matches no row). Never use `current_setting('app.tenant_id', true)` with a fallback value. Use the transaction-local form: a session-level `SET` leaks to the next client behind a transaction-mode pooler, and to the next request on any pooled connection.

**Verify.** For each endpoint, a test creates data for tenants A and B and, authenticated as A: reads, updates and deletes B's id (expect 404 and no change), lists (only A's rows), and creates with B's `tenant_id` in the body (ignored or rejected). Do the same for background jobs and cache keys.

## 13. Accounts, encryption, secrets (S19, S11, S12, S10)

- **Least-privilege roles.** The application role has `SELECT`, `INSERT`, `UPDATE`, `DELETE` on its own tables only: no DDL, no superuser, no file or program access, not the table owner. A separate role runs migrations during deploy; a read-only role serves reports. An injection can then do only what the role can.
- **TLS with verification:** PostgreSQL `sslmode=verify-full` (`require` encrypts but does not verify the server), MySQL `ssl-mode=VERIFY_IDENTITY`.
- **Connection secrets** come from the environment or a secret manager, never from the repository; log host and database name, never the URL with its password. In production, query logging records statement text and duration, not bound values (they contain personal data and tokens). Storage and rotation: `references/supply-chain-deploy.md`.
- **Sensitive columns** (government ids, bank details, third-party tokens, health data): encrypt in the application with an AEAD from a vetted library and a key held in a KMS, before the value reaches the database. Disk or tablespace encryption protects a stolen disk, not a SQL injection or a leaked dump. For equality lookups store a keyed HMAC of the value in a second column. Passwords are hashed, not encrypted (`references/auth-identity.md`); algorithms and nonces: `references/security.md` (S10).
- **Backups, replicas and exports hold the same data:** same access rules, same encryption, a retention period.

**Verify.** Connected as the application role, `CREATE TABLE probe (id int)` fails with a permission error; a connection to a server with the wrong certificate fails.

## 14. Read replicas and staleness (S14)

Replication is asynchronous by default, so a replica can be milliseconds to minutes behind.

- **Read from the primary:** everything inside a transaction; a read that follows the same user's write (read-your-own-writes: use the primary for that request or pin the session to it for a few seconds); every check that guards a write, such as balance, stock, uniqueness or permission. A stale check is a race (S14).
- **Read from a replica:** lists, search, reports, exports. Monitor lag (`pg_stat_replication`, `SHOW REPLICA STATUS`) and fall back to the primary above a threshold. **Verify:** with replication paused, a write followed by a read of the same record through the API still returns the new value.

## 15. A cache in front of the database (P12)

Patterns, TTL choice, stampede protection and sizing are owned by `references/performance.md`. At the data layer:

- **Key = everything that changes the result:** a version, the tenant, the user or role when the result depends on permissions, and the parameters: `v2:tenant:42:product:981`.
- **Invalidate on write: delete the key after the transaction commits.** Deleting before commit lets a concurrent reader re-cache the old row; writing the new value instead of deleting can store a stale one under concurrency. Every write path must do it: bulk updates, background jobs, admin scripts. Keep a TTL as the backstop, because the delete can fail and a reader that loaded the old row just before the commit can still store it after the delete.
- **Cache DTOs, not ORM entities** (entities drag lazy relations and sensitive columns into the cache, S12). Do not cache a permission decision longer than a revoked permission may live.
- **Verify:** a test reads (fills the cache), writes, reads again and gets the new value; the same id requested by two tenants produces two keys.

## 16. Redis notes

- **Key names:** `app:tenant:type:id`, with the tenant always present (S12) and every part validated, so that user input cannot address another namespace.
- **A TTL on every cache, session, lock and rate-limit key:** `SET key value EX 300`; `TTL key` must never answer `-1` (no expiry) for them. Set `maxmemory`, and `maxmemory-policy allkeys-lru` on a cache-only instance. Keep the default `noeviction` (writes fail when memory is full) on an instance that holds queues, locks or sessions: eviction would silently delete them.
- **No `KEYS` in application code:** it is O(N) and blocks every other client while it runs. Iterate with `SCAN cursor MATCH prefix:* COUNT 1000`; for large collections use `HSCAN` / `SSCAN` / ranges instead of `HGETALL`, `SMEMBERS`, `LRANGE 0 -1`.
- **Pipelines** send many commands in one round trip (P6); send large jobs in batches of 1 000 to 10 000 commands. A pipeline is not atomic.
- **Atomicity:** one atomic command (`INCR`, `SET key value NX EX 30`, `HINCRBY`); `MULTI` / `EXEC` with `WATCH` for check-and-set (there is no rollback); or a Lua script via `EVAL` with keys in `KEYS[]` and values in `ARGV[]`, never built from input (S1).
- **Big keys** (values or collections of megabytes) block the server while they are read, sent or deleted. Split them, cap collections (`LTRIM`, `ZREMRANGEBYRANK`), delete with `UNLINK` (memory is freed in a background thread), find them with `redis-cli --bigkeys`.
- **Secure defaults (S19):** authentication and TLS on, private network only, one ACL user per service, client timeouts set (P11).

## 17. MongoDB and DynamoDB notes

**MongoDB**

- **Operator injection.** A JSON body `{"password": {"$ne": null}}` placed into a filter turns an equality into an operator. Validate every field to its scalar type first (S2) and reject keys that start with `$`. Mongoose: `mongoose.set('sanitizeFilter', true)` wraps such objects in `$eq`. Never pass input to `$where` or other server-side JavaScript; turn it off with `security.javascriptEnabled: false`.

```js
// BAD: the body {"code": {"$gt": ""}} turns the equality into an operator and matches some coupon
const bad = (tenantId, body) => coupons.findOne({ tenantId, code: body.code });
// GOOD: only a string reaches the filter; $eq treats its operand as a value, never as an operator
function findCoupon(tenantId, body) {
  if (typeof body.code !== "string" || body.code.length > 64) throw new HttpError(400, "invalid code");
  return coupons.findOne({ tenantId, code: { $eq: body.code } });
}
```

- **Schema validation in the database:** `db.createCollection("orders", { validator: { $jsonSchema: { ... } }, validationAction: "error" })`.
- **Performance:** compound indexes follow equality, sort, range; `explain("executionStats")` showing `COLLSCAN`, or `totalDocsExamined` far above `nReturned`, means a missing index. Always `limit()`; page with a range on the sort key, not a deep `skip()`. A document is at most 16 MB: no unbounded arrays inside one.
- **Atomicity (S14):** prefer one conditional update (`updateOne({ _id, tenantId, stock: { $gte: n } }, { $inc: { stock: -n } })` and check `modifiedCount`) to read-then-write.

**DynamoDB**

- **Design keys from the access patterns.** The partition key is high-cardinality and evenly used (`TENANT#42`, not a status or a date alone); the sort key orders the items inside it and serves range queries (`ORDER#2026-12-01#981`). Use `Query`; a `Scan` reads and bills the whole table.
- **Hot partitions:** one partition serves at most about 3 000 read units and 1 000 write units per second, so a key that takes most of the traffic (one very large tenant) is throttled. Spread it with a shard suffix (`TENANT#42#3`) and query the shards in parallel.
- **Limits to code for:** item ≤ 400 KB; `Query` and `Scan` return ≤ 1 MB per call (loop on `LastEvaluatedKey`, still with your own cap); `BatchWriteItem` ≤ 25 items, `BatchGetItem` ≤ 100 (resend `UnprocessedItems` / `UnprocessedKeys` with backoff); a transaction ≤ 100 items.
- **Safety:** values through `ExpressionAttributeValues`, attribute names through `ExpressionAttributeNames` taken from a map (S1); check-and-act with `ConditionExpression` (S14); the tenant in the partition key, with an IAM `dynamodb:LeadingKeys` condition as a backstop (S8).

## Checklist

1. Every value in every query is a bound parameter; no SQL text, including raw ORM fragments (the table in section 1), is built from request data. (S1)
2. Every sort column, direction, filter key and table name comes from a fixed map; unknown keys return 400. (S1)
3. `LIKE` input has its wildcards escaped; `IN` lists are bound and capped, and an empty list skips the query. (S1, S13)
4. Every read and write of tenant- or user-owned rows filters by the tenant / owner taken from the session, in the same statement; a missing filter value is rejected, never dropped; writes take fields from an allowlist. (S8)
5. Responses are built from selected columns or DTOs, not whole entities. (S12)
6. The query count of each endpoint does not grow with the number of rows returned. (P6)
7. Every list query has a clamped `LIMIT` and an `ORDER BY` ending in a unique column; deep pages use keyset. (P7, S13)
8. No code path loads an unbounded result into memory; exports and jobs stream or iterate in batches. (P5)
9. Each frequent query has a matching index, confirmed with `EXPLAIN ANALYZE` on realistic data. (P7, P1)
10. Bulk writes use multi-row statements or `COPY`, in bounded batches and bounded transactions. (P6)
11. Check-then-act is a conditional statement, a constraint or a row lock; money uses an exact type. (S14)
12. The pool size fits `max_connections`; acquire, statement, lock and idle-in-transaction timeouts are set. (P7, P11)
13. Migrations are expand / contract, take no long lock, backfill in batches, and have a rollback note. (P7)
14. The application's database role cannot run DDL; the connection uses verified TLS; no credential is in the repository or the logs. (S19, S11)
15. Cache keys include tenant and version, every key has a TTL, and writes delete the key after commit. (P12, S12)
