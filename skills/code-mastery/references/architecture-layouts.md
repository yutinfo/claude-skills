# Architecture layouts: folder trees and dependency rules

Read this when you create a project skeleton, add a module, or decide which file a piece of code belongs in.
The style is already chosen (by the project, or with `references/architecture.md`). In an existing project the tree on disk wins: use this file to place new code, not to move old code.

## Contents

[Three rules](#three-rules-for-every-layout) · [Where each concern goes](#where-each-concern-goes) · [Framework MVC](#framework-mvc) · [Layered service](#layered-service) · [Clean / Hexagonal](#clean--hexagonal) (worked example, names per language) · [Vertical slice](#vertical-slice) · [Modular monolith](#modular-monolith) · [CQRS](#cqrs-inside-a-module) · [Frontend and mobile](#frontend-and-mobile) · [Monorepo](#monorepo) · [Enforce the boundaries](#enforce-the-boundaries) · [Testing layout](#testing-layout) · [How to grow](#how-to-grow) · [Checklist](#checklist)

## Three rules for every layout

1. **Dependencies point one way.** Code that decides (business rules) never imports code that talks (HTTP, SQL, queues, SDKs). Why: rules stay testable without a server, and swapping a driver touches one folder.
2. **Every entry point is a thin adapter.** An HTTP route, CLI command, queue consumer, cron job and webhook all do the same four things: authenticate, validate, call one operation, map the result. A cron job or consumer passes a named system actor, never "no user". Why: a check that lives only in the HTTP controller is skipped by the queue consumer (S7, S8).
3. **Only one place builds objects.** `main`, `Program.cs` or the framework container reads configuration, opens pools and wires dependencies. Everything else receives them as arguments. Why: hidden globals hide missing timeouts and make tests share state.

## Where each concern goes

| Concern | MVC | Layered | Clean / Hexagonal | Vertical slice |
|---|---|---|---|---|
| Authentication (S7) | framework middleware, on by default | middleware | driving adapter, middleware | shared middleware |
| Shape validation (S2) | form request, form, DTO | handler | driving adapter (HTTP, CLI, consumer) | the slice's request schema |
| Business invariants | model or service | service | domain | the slice's handler |
| Authorization of this object (S8) | policy, plus a query scoped by owner / tenant | service, plus a scoped repository method | use case, plus a scoped port method | the slice's handler, plus a scoped query |
| Transaction (S14) | service | service | use case, through a port such as `UnitOfWork`; or one adapter method if one statement is enough | handler |
| Mapping to output (S12) | resource, serializer, DTO | handler | driving adapter | the slice's response type |
| Error to status code (S16) | the framework's global handler | one error middleware | driving adapter for known results, global handler for the rest | shared error middleware |
| Outbound timeouts (P11) | client configuration | repository or client | driven adapter, set in the composition root | shared client |
| Configuration, secrets (S11) | the framework's config files | `config` package, read once in `main` | composition root | composition root |

- **Domain code never reads environment variables, the clock or random numbers directly.** Pass values in, or a small `Clock` port. A test can then fix the time.
- **Never return the stored entity from an endpoint.** Map to an output type that lists its fields; otherwise the next column added to the table is published (S12).

## Framework MVC

**Dependency rule:** controllers call services and models; models and services never touch the request, session or response.

Keep the framework's own tree. Do not wrap it in a home-made Clean Architecture: you lose the generators, documentation and secure defaults. Laravel shown; the table gives the same places elsewhere, where "(yours)" marks a convention that the framework does not generate.
```text
app/
  Http/
    Controllers/OrderController.php     # 5-10 lines per action
    Requests/CancelOrderRequest.php     # validation rules
    Resources/OrderResource.php         # output fields, listed one by one
  Policies/OrderPolicy.php              # may this user act on this order?
  Models/Order.php                      # relations, casts, scopes, small invariants
  Services/CancelOrder.php              # one business operation (your folder)
  Queries/OverdueOrders.php             # one complex read (your folder)
  Jobs/SendCancellationMail.php         # slow or retryable work
bootstrap/app.php                       # middleware, exception rendering
config/  database/migrations/  routes/  tests/Feature/  tests/Unit/
```

| What | Rails | Laravel | Django | Spring Boot | ASP.NET Core |
|---|---|---|---|---|---|
| Input shape | `params.expect(...)` + model validations; form object with `ActiveModel::API` in `app/forms` (yours) | form request, `app/Http/Requests` | `forms.py`, or DRF `serializers.py` | `record` DTO + `@Valid` | DTO + data annotations: automatic 400 with `[ApiController]`; minimal APIs need `builder.Services.AddValidation()` (.NET 10+) |
| Object permission | `app/policies` with the Pundit gem | `app/Policies` + `Gate::authorize()` | scoped queryset + `get_object_or_404`; DRF `has_object_permission` | `@PreAuthorize` (needs `@EnableMethodSecurity`) or a check in the service | `AuthorizationHandler<TRequirement, TResource>` + `IAuthorizationService.AuthorizeAsync`; it does not throw, so check `.Succeeded` |
| Business operation | `app/services` (yours) | `app/Services` or `app/Actions` (yours) | `<app>/services.py` (yours) | `@Service` class | service class registered in `Program.cs` |
| Complex query | scope, or `app/queries` (yours) | local scope, or `app/Queries` (yours) | custom `QuerySet` + `.as_manager()` | Spring Data repository | query class over `DbContext` (yours) |
| Transaction | `Order.transaction do` in the service | `DB::transaction()` in the service | `transaction.atomic()` in the service | `@Transactional` on the service method | one `SaveChangesAsync()`, or `BeginTransactionAsync()` |
| Background work | `app/jobs` (Active Job; Solid Queue by default); set `self.enqueue_after_transaction_commit = true`, the default is `false` up to 8.1 | `app/Jobs`, dispatched with `->afterCommit()` | `tasks.py` with `django.tasks` (6.0+), enqueued in `transaction.on_commit` | message consumer or scheduler package | `BackgroundService` reading a durable queue |
| Output fields | jbuilder view or serializer | `app/Http/Resources` | template, or serializer with explicit `fields` | `record` DTO | `record` DTO |
| Errors | `rescue_from` in `ApplicationController` | `withExceptions()` in `bootstrap/app.php` | `handler500`; DRF `EXCEPTION_HANDLER` | `@RestControllerAdvice` returning `ProblemDetail` | `AddProblemDetails()` + `UseExceptionHandler()` |
| Configuration | `config/`, encrypted credentials | `config/*.php`; `env()` only there: elsewhere it ignores `.env` after `php artisan config:cache` | `settings.py`, reading the environment | `@ConfigurationProperties` + `@Validated` | options classes + `ValidateOnStart()` |

- **Django** ships task backends for development and testing only, and no worker. Install a production backend before relying on `django.tasks`.
- **Spring** `@Transactional`, `@Async` and `@PreAuthorize` do nothing when a method calls another method of the same object (`this.save()`): the proxy is bypassed. Put the annotated method on another bean. A checked exception commits the transaction unless you set `rollbackFor = Exception.class`.
- **Where fat-controller code moves.** Reading or shaping input → form request / form object / DTO. "May this user" → policy. Several writes, or a rule with a name → service. More than about three query conditions → scope or query object. Mail, PDF, third-party call → job, enqueued after commit. Building the response array → resource / serializer.
```php
<?php
// BAD: any order id works, every column is writable, mail blocks the request, the raw model is returned
public function cancel(Request $request, int $id)
{
    $order = Order::findOrFail($id);
    $order->update($request->all());
    Mail::to($order->email)->send(new OrderCancelled($order));
    return $order;
}
// GOOD: validation, permission, operation and mail each have a home
// CancelOrderRequest::authorize() is: return Gate::inspect('cancel', $this->route('order'));
// OrderPolicy::cancel() returns Response::denyAsNotFound() for a stranger's order
public function cancel(CancelOrderRequest $request, Order $order, CancelOrder $cancelOrder): Response
{
    $cancelOrder->handle($order, $request->validated('reason'));
    return response()->noContent();
}
```
- **Authorize in the form request, not after it.** Laravel runs `authorize()` before `rules()`. With `Gate::authorize()` in the controller body, a bad reason gets 422 for a stranger's order and 404 for a missing one, which reveals that the order exists. The generated `authorize()` returns `false`: replace it.
- `CancelOrder::handle` runs `Order::whereKey($order->id)->where('status', 'pending')->update([...])`, throws when the affected count is not 1 (rendered as 409), then calls `SendCancellationMail::dispatch($order->id)->afterCommit()`.
- **Commonest mistake:** moving the fat controller unchanged into one `OrderService` with 30 methods. Make one class or function per operation.
- **Verify:** open the changed controllers. An action containing a transaction, a loop with a query, or an HTTP client call is not thin yet.

## Layered service

**Dependency rule:** handler → service → repository; a layer calls only the one directly below, and nothing calls upward.
```text
# Go                                        # Node / TypeScript, under src/
cmd/api/main.go        # wiring only        main.ts                 # wiring, listen, shutdown
cmd/worker/main.go                          app.ts                  # middleware, routes; no listen()
internal/                                   config.ts               # parse env once, fail at start
  config/config.go                          http/
  httpapi/                                    middleware/auth.ts    # and errors.ts
    router.go          # middleware           orders.routes.ts      # schema, call, map
    orders.go          # decode, call       services/
    errors.go          # error -> status      orders.service.ts     # rules, authorization, tx
  orders/                                   repositories/
    service.go         # rules, authz, tx     orders.repo.ts        # SQL only
    order.go           # types, errors      db/pool.ts              # size and timeouts
  postgres/orders.go   # SQL only           test/
migrations/                                 migrations/
```
- **Go:** name packages after what they hold (`orders`, `postgres`), not `models`, `utils` or `handlers`. Declare the small interface in the package that *uses* it (`orders.Store`), and let `postgres` return a concrete type. Code under `internal/` cannot be imported from outside the parent directory of `internal/`; the compiler enforces it.
- **Node / TypeScript:** keep `app.ts` free of `listen()`, so tests can start the app on a free port. The service never receives `req` or `res`.
- **Transactions** start in the service. The repository accepts the transaction handle as an argument, so two repositories can share one transaction. No network call to a third party inside it (P7, P10).
- **Errors:** the repository turns driver errors into the service's own errors (`ErrNotFound`, `ErrConflict`); the handler maps those to status codes. An unknown error becomes a generic 500 with a correlation id (S16).
- **Repository methods take the tenant or owner as a parameter:** `Get(ctx, tenantID, id)`, never `Get(ctx, id)`. An unscoped read then cannot be written by accident (S8).
- **Commonest mistake:** a service whose methods only forward to the repository while authorization sits in the handler. Either the service owns the rules, or drop it and let the handler call the repository until there is a rule.
- **Verify:** search the service folder for the web framework's import and the handler folder for the database driver's import. Both must return nothing.

## Clean / Hexagonal

**Dependency rule:** imports point inward: adapters → application → domain; the domain imports nothing but `shared/`, and the application reaches the outside only through interfaces (ports) that it declares itself.
```text
src/
  main.ts                                # composition root: the only file that knows everything
  platform/                              # config.ts, http.ts (auth, rate limit, error handler)
  shared/                                # tiny kernel: Money, Clock
  modules/orders/
    index.ts                             # public API for other modules
    domain/order.ts                      # entity and invariants
    application/
      order-store.ts                     # port
      cancel-order.ts                    # use case
    adapters/
      http/cancel-order-route.ts         # driving adapter
      postgres/pg-order-store.ts         # driven adapter
```
```ts
// domain/order.ts: no imports
export type Order = { id: string; customerId: string; status: "pending" | "paid" | "shipped" | "cancelled"; cancelReason: string | null; version: number };
export function cancel(order: Order, reason: string): Order | "not_cancellable" {
  if (order.status !== "pending") return "not_cancellable"; // a paid order goes through the refund use case
  return { ...order, status: "cancelled", cancelReason: reason };
}
// application/order-store.ts: the port speaks domain types, never rows or driver types
import type { Order } from "../domain/order.ts";
export interface OrderStore {
  find(tenantId: string, orderId: string): Promise<Order | null>;
  /** Writes only if the stored version still equals order.version; false = someone changed it first. */
  update(tenantId: string, order: Order): Promise<boolean>;
}
// application/cancel-order.ts: authorization lives here, so a CLI or queue consumer cannot skip it
import { cancel } from "../domain/order.ts";
import type { OrderStore } from "./order-store.ts";
export type Actor = { userId: string; tenantId: string; permissions: ReadonlySet<string> };
export type CancelOrder = (actor: Actor, cmd: { orderId: string; reason: string }) => Promise<"cancelled" | "not_found" | "not_cancellable" | "conflict">;
export const makeCancelOrder = (orders: OrderStore): CancelOrder => async (actor, cmd) => {
  const order = await orders.find(actor.tenantId, cmd.orderId);
  const allowed = order && (order.customerId === actor.userId || actor.permissions.has("orders:cancel_any"));
  if (!allowed) return "not_found"; // same answer for "missing" and "not yours"
  const next = cancel(order, cmd.reason);
  if (next === "not_cancellable") return next;
  return (await orders.update(actor.tenantId, next)) ? "cancelled" : "conflict";
};
```
```ts
// adapters/postgres/pg-order-store.ts: SQL and column names stop here
import type { Pool } from "pg";
import type { OrderStore } from "../../application/order-store.ts";
export const makePgOrderStore = (pool: Pool): OrderStore => ({
  async find(tenantId, orderId) {
    const { rows } = await pool.query(`SELECT id, customer_id AS "customerId", status, cancel_reason AS "cancelReason", version
      FROM orders WHERE tenant_id = $1 AND id = $2`, [tenantId, orderId]);
    return rows[0] ?? null;
  },
  async update(tenantId, order) {
    const { rowCount } = await pool.query(`UPDATE orders SET status = $1, cancel_reason = $2, version = version + 1
      WHERE tenant_id = $3 AND id = $4 AND version = $5`, [order.status, order.cancelReason, tenantId, order.id, order.version]);
    return rowCount === 1;
  },
});
// adapters/http/cancel-order-route.ts: validate, call, map
import { z } from "zod";
import type { RequestHandler } from "express";
import type { Actor, CancelOrder } from "../../application/cancel-order.ts";
const Command = z.strictObject({ orderId: z.uuid(), reason: z.string().trim().min(1).max(500) });
const STATUS = { not_found: 404, not_cancellable: 409, conflict: 409 } as const;
export const cancelOrderRoute = (cancelOrder: CancelOrder): RequestHandler => async (req, res) => {
  const command = Command.safeParse({ ...req.body, orderId: req.params.orderId });
  if (!command.success) { res.status(400).json({ error: "invalid_request" }); return; }
  const result = await cancelOrder(res.locals.actor as Actor, command.data);
  if (result === "cancelled") res.status(204).end();
  else res.status(STATUS[result]).json({ error: result });
};
```
```ts
// main.ts: composition root
import express from "express";
import { Pool } from "pg";
import { loadConfig } from "./platform/config.ts";
import { errorHandler, rateLimit, requireActor } from "./platform/http.ts";
import { cancelOrderRoute } from "./modules/orders/adapters/http/cancel-order-route.ts";
import { makePgOrderStore } from "./modules/orders/adapters/postgres/pg-order-store.ts";
import { makeCancelOrder } from "./modules/orders/application/cancel-order.ts";
const config = loadConfig(); // validates the environment and throws when a value is missing
const pool = new Pool({ connectionString: config.databaseUrl, max: 10,
  connectionTimeoutMillis: 2_000, statement_timeout: 5_000, query_timeout: 6_000 });
pool.on("error", (err) => console.error("idle pg client failed", err.message)); // unhandled, this event ends the process
const app = express().disable("x-powered-by");
app.use(rateLimit, requireActor, express.json({ limit: "16kb" }));
app.post("/orders/:orderId/cancel", cancelOrderRoute(makeCancelOrder(makePgOrderStore(pool))));
app.use(errorHandler);
app.listen(config.port);
```
- **Behaviour (this code was run):** a stranger's order 404, an unknown field 400, no session 401, an already paid order 409, an unreachable database 503; four simultaneous cancels gave one 204 and three 409 (the version check, S14). The SQL ran on PostgreSQL 19 (PGlite).
- **`platform/http.ts` must provide:** `rateLimit`, by client address because it runs before authentication (behind a proxy set Express `trust proxy` to the exact hop count or proxy addresses, never `true`: otherwise all clients share one bucket, or each can forge its address); `requireActor` verifies the session or token, sets `res.locals.actor`, and answers 401 otherwise; `errorHandler` keeps a 4xx `err.status` (malformed JSON 400, oversized body 413), maps a database timeout or refused connection to 503 and everything else to 500, with a generic body and a correlation id. If the session lives in a cookie, add CSRF protection (S15). With two or more modules, move the `orders` wiring from `main.ts` into `createOrdersModule(pool)`, exported by `modules/orders/index.ts`.
- **Several writes in one use case:** add a port `UnitOfWork { run<T>(work: (stores: Stores) => Promise<T>): Promise<T> }`. The adapter opens the transaction and passes stores bound to it.
- **Expected outcomes are return values; surprises are exceptions.** "Not found" is a result, a dead database is an exception.
- **Commonest mistakes:** (1) a port that mirrors the ORM (`findMany(where)`, `IQueryable`, `Pageable`), which leaks the database inward; name port methods after what the use case needs. (2) Rings around plain CRUD, giving four files per field; use layered there.

### The same rings in other languages

| Language | Domain | Use case and port | Adapters | Composition root |
|---|---|---|---|---|
| Go | `internal/orders/order.go` | `internal/orders/cancel.go`; small `interface` declared there | `internal/orders/httpapi`, `internal/orders/postgres` | `cmd/api/main.go` |
| Java / Kotlin | `orders.domain` | `orders.application`: `CancelOrderUseCase`, `interface OrderStore` | `orders.adapter.web`, `orders.adapter.persistence` (`in` is a Kotlin keyword: avoid `adapter.in`) | `@Configuration` class with `@Bean` methods |
| C# | project `Shop.Domain` | project `Shop.Application`: `CancelOrderHandler`, `IOrderStore` | projects `Shop.Infrastructure`, `Shop.Api` | `Program.cs` in `Shop.Api` |
| Python | `orders/domain/order.py`, frozen dataclass | `orders/application/cancel_order.py`; `typing.Protocol` | `orders/adapters/http.py`, `orders/adapters/postgres.py` | `main.py` or `bootstrap.py` |
| PHP | `src/Orders/Domain` | `src/Orders/Application`: `CancelOrderHandler`, `interface OrderStore` | `src/Orders/Infrastructure/Http`, `.../Persistence` | Symfony `config/services.yaml`; Laravel service provider with `$this->app->bind()` |
| Rust | crate `orders-domain` | crate `orders-app`; `trait OrderStore` | crates `orders-postgres`, `orders-http` | binary crate `api`, `main.rs` |
| Ruby (Hanami) | `slices/orders/` plain objects, `structs/` | `slices/orders/operations/`; the port is duck-typed, so pin it with a shared spec | `slices/orders/actions/`, `repos/`, `relations/` | the slice container: `include Deps["..."]` |
| Swift | target `OrdersDomain` | target `OrdersApplication`; `protocol OrderStore: Sendable` | targets `OrdersPostgres`, `OrdersHTTP` | executable target `App` |
| Dart / Flutter | `lib/domain/models` | `lib/domain/use_cases`; `abstract interface class OrderRepository` | `lib/data/repositories`, `lib/data/services`; `lib/ui` | `main.dart` or the DI setup |
| Elixir (Phoenix) | `MyApp.Orders.Order` (schema, changesets) | context module `MyApp.Orders`, taking `%Scope{}` first; a `behaviour` only for outside services | `MyAppWeb` controllers and LiveViews; `MyApp.Payments.StripeClient` | `MyApp.Application` + `config/runtime.exs` |

- **Rust:** a trait with a native `async fn` cannot be used as `dyn` (error E0038). Make the use case generic over the port (`struct CancelOrder<S: OrderStore>`), or use the `async-trait` crate. For a generic port called from `tokio::spawn` or an axum handler, declare `fn find(&self, ...) -> impl Future<Output = ...> + Send`; a plain `async fn` in the trait fails with "future cannot be sent between threads safely". The adapter may still write `async fn`.
- **Phoenix:** idiomatic contexts call `Repo` directly. Do not add a repository layer. Phoenix 1.8 generators already pass the scope as the first argument; keep it in every context function (S8).
- **C#:** separate projects make the compiler enforce the rule: `Shop.Domain.csproj` has no `ProjectReference` and no EF Core package.

## Vertical slice

**Dependency rule:** a slice may import `shared/` and `platform/`, never another slice.
```text
src/
  platform/                    # auth, db pool, error middleware, config
  shared/                      # kernel: Money, Clock, ids
  features/orders/
    cancel-order/
      route.ts                 # path, method, auth requirement, input schema
      handler.ts               # authorize, rule, transaction, query, output type
      cancel-order.test.ts     # through HTTP, with a real database
    list-orders/  ...
    order-rules.ts             # rules used by two or more order slices
```
- **Inside a slice, write the simplest thing.** One slice may be plain SQL, the next may use a domain object.
- **What may enter `shared/`:** code used by three or more slices, without business decisions, that changes less often than its users. Two slices with similar code keep two copies.
- **Security code is the exception: never copy it.** Authentication, tenant scoping, the error format and body limits live in `platform/` and are applied to every route by default. A public route opts out by name (`auth: "public"`), so a review can list all of them (S7).
- **Commonest mistake:** slice A calls slice B's handler. Permission checks then run for the wrong caller, and transactions nest. Move the common rule into `order-rules.ts`, or publish an event.
- **Verify:** a test that lists the registered routes and fails on any route that neither requires authentication nor appears in an explicit public list.

## Modular monolith

**Dependency rule:** a module imports only the public API file of another module, and the module graph has no cycles.
```text
src/
  main.ts                      # builds each module, passes public APIs to the modules that need them
  platform/  shared/
  modules/
    orders/
      index.ts                 # PUBLIC: createOrdersModule(), type OrdersApi, event types
      domain/  application/  adapters/       # private
      migrations/              # touches only the schema "orders"
    billing/
      index.ts                 # PUBLIC
      service.ts  repo.ts  routes.ts  migrations/   # a simple module may stay layered
```
1. **No import of another module's internals.** Enforce it with a tool from [the table below](#enforce-the-boundaries); a convention lasts until the first deadline.
2. **No access to another module's tables:** no join, no foreign key, no shared ORM entity. One database is fine: give each module its own schema (PostgreSQL) or table prefix (`orders_`). For a hard guarantee give each module its own database role with grants on its own schema only (S19).
3. **The public API is small, takes the caller, and accepts batches.** `getOrderTotals(actor, ids)` keeps authorization in the owning module (S8) and prevents one call per row (P6). It returns DTOs, never entities.
4. **Synchronous call when the answer is needed now, in-process event when it is not.** Publish after commit. A plain in-process event is lost if the process dies; when that matters, use an outbox (`references/concurrency-resilience.md`).
5. **One transaction stays inside one module.** An operation across modules is a sequence with compensation. If two modules always need one transaction, they are one module.
```ts
// BAD: billing reads a table that orders owns; an orders migration breaks it, and orders' access rules are skipped
const report = await db.query(
  `SELECT i.id, o.total_cents FROM billing.invoices i
     JOIN orders.orders o ON o.id = i.order_id WHERE i.tenant_id = $1`, [actor.tenantId]);
// GOOD: one page of its own rows (limit is capped at the edge), then one batched call to the owner
const { rows: invoices } = await db.query(
  "SELECT id, order_id FROM billing.invoices WHERE tenant_id = $1 ORDER BY id LIMIT $2", [actor.tenantId, limit]);
const totals = await orders.getOrderTotals(actor, invoices.map((i) => i.order_id)); // Map<orderId, cents>
const page = invoices.map((i) => ({ id: i.id, totalCents: totals.get(i.order_id) ?? null }));
```
- To sort or filter by another module's data, keep a copy: subscribe to its events and maintain your own read table (next section).
- **Spring Modulith** implements this layout. Each direct sub-package of the application package is a module, its nested packages are internal, and `ApplicationModules.of(Application.class).verify()` in a test rejects cycles and access to internals. `@ApplicationModuleListener` runs a listener asynchronously, after commit, in a new transaction; add an event registry starter such as `spring-modulith-starter-jpa` to record unfinished deliveries.
- **Commonest mistake:** a `shared/` or `common/` folder that collects entities until every module depends on it. Business types belong to one module.

## CQRS inside a module

**Dependency rule:** commands go through the domain; queries skip it and read the database straight into output types; neither imports the other.
```text
modules/orders/
  domain/order.ts                    # used by commands only
  commands/cancel-order.ts           # authorize, load, decide, save; returns id or status
  queries/list-orders.ts             # one SQL statement -> OrderListItem[]; scoped, LIMIT
  read-models/
    order-summary.projection.ts      # event -> upsert into orders.order_summary
    rebuild-order-summary.ts         # recreate the table from the source of truth
```
- **Level 1, enough for most modules:** the same tables, separate code paths. No bus, no second database.
- **Level 2, when a measured read is too slow or joins too much:** a read table maintained by a projection. It is stale for a moment: return the new state from the command, or show "pending". The projection must tolerate the same event twice and out of order (store the source version and ignore older ones, S14).
- **Queries need authorization too.** They bypass the domain, so the tenant and owner filter must be in the SQL itself (S8), and every list has a LIMIT (P7).
- **Commonest mistake:** adding a command bus, a query bus and event sourcing together. Each is a separate decision; see `references/architecture.md`.

## Frontend and mobile

**Dependency rule (web):** `app` → `features` → `shared`; a feature never imports another feature. Compose features in the route.
```text
src/
  app/                         # routes, providers, layout: composition only
  features/checkout/
    api.ts                     # requests; response schemas parsed here
    components/  hooks/  model.ts
    index.ts                   # public surface, named exports only
  shared/                      # ui/, lib/, api-client.ts: one HTTP client: base URL, timeout, credentials
  server/                      # code that must never reach the browser
```
- **Checks in the UI are for display.** The server decides (S8). Everything in the bundle is public, including environment variables inlined at build time (S11).
- **Next.js:** put `import "server-only"` at the top of modules that use secrets or the database; importing one from a Client Component then fails the build.
- **Keep `index.ts` small.** One file that re-exports a whole library can pull all of it into every page. Check with the bundle analyzer (P15).
- **Mobile:** presentation / domain / data. Flutter: `lib/ui/<feature>/` (`view_models/`, `widgets/`), `lib/domain/models/` and `lib/domain/use_cases/`, `lib/data/repositories/` (source of truth: cache, offline, retry), `lib/data/services/` (HTTP and platform wrappers) and `lib/data/model/` (API DTOs, mapped before they leave `data/`). Android: the same three as packages or Gradle modules. The official Flutter and Android guides call the domain layer optional, and in the Android guide it depends on the data layer. In Clean Architecture it is the reverse: `domain` declares the repository interface and `data` implements it. Follow what the project does; do not mix the two. Token storage and rendering belong to `references/client-side.md`.

## Monorepo

**Dependency rule:** apps import packages; packages import lower packages; nothing imports an app.
```text
apps/
  web/  admin/  api/  worker/          # deployable; each has its own env and secrets
packages/
  contracts/                           # request/response schemas shared by api and web
  ui/                                  # components, no data fetching
  db/                                  # server only: schema, client
pnpm-workspace.yaml                    # packages: ["apps/*", "packages/*"]
pnpm-lock.yaml                         # exactly one lockfile, at the root
```
- **Declare what a package exposes.** `"exports": { ".": "./src/index.ts" }` in `package.json` makes a deep import such as `@acme/db/src/client` fail to resolve. Depend on siblings with `"workspace:*"`, never `../../packages/db`.
- **Keep server code out of client apps.** Tag packages (`scope:server`, `scope:web`, `scope:shared`) and forbid `web → server` with a tool. A client app that imports `packages/db` can ship credentials or schema (S11).
- **CI builds only what changed** (`nx affected -t test`, `turbo run test --affected`), but run the full suite on the main branch.
- **Split by reason to change, not by file type.** A `types` or `utils` package that everything imports rebuilds everything. **Commonest mistake:** extracting a package for one consumer. Keep it a folder until a second app needs it.

## Enforce the boundaries

Prefer the compiler (separate projects, crates, targets, `internal`), then a lint step in CI. Versions checked 2026-12; the project's manifest decides.

| Ecosystem | Tool | Status, and what to know |
|---|---|---|
| JS / TS | `dependency-cruiser` | 18.9; configuration below. Reads TypeScript 2 to 6 and 7.1+, not 7.0 |
| JS / TS | `eslint-plugin-boundaries` | 7.4; rule `boundaries/dependencies` with `policies` (older examples use the deprecated `boundaries/element-types`). For `.ts` files it needs the `typescript-eslint` parser, whose 8.77 release accepts TypeScript below 6.1 only |
| JS / TS monorepo | `@nx/eslint-plugin` | 24.1; rule `@nx/enforce-module-boundaries`, `depConstraints` over project tags. A project whose tags match no constraint can depend on nothing; a leftover `sourceTag: "*"` constraint that allows `"*"` lets untagged projects import anything |
| Java / Kotlin (JVM) | ArchUnit | 1.5; `archunit-junit5` or `archunit-junit6`; `layeredArchitecture()`, `onionArchitecture()` |
| Spring | Spring Modulith | 2.2; `ApplicationModules.of(...).verify()`; `@ApplicationModule(allowedDependencies = ...)` |
| JVM | jMolecules | 2.1; annotations and types naming DDD and hexagonal roles. It checks nothing alone: add `jmolecules-archunit`; Spring Modulith runs those rules when it is on the classpath |
| .NET | project references, then `TngTech.ArchUnitNET` | 0.13; add the `.xUnit`, `.xUnitV3`, `.NUnit` or `.MSTestV2` package. The older `NetArchTest.Rules` had its last release (1.3.2) in 2021 |
| Python | `import-linter` | 2.18; configuration below; command `lint-imports` |
| PHP | `deptrac/deptrac` | 4.7, needs PHP 8.2 to run; `deptrac.php`, `vendor/bin/deptrac analyse`. The package `qossmic/deptrac` is abandoned |
| Go | `internal/` directories, `depguard` | compiler-enforced. `internal/orders/internal/store` is private to `internal/orders`. Add `depguard` in golangci-lint v2 for the direction inside a module: `linters.settings.depguard.rules` with `files`, `allow`, `deny`. Package entries are string prefixes (`internal/orders` also matches `internal/ordersx`); end one with `$` for an exact match. A non-empty `allow` blocks everything unlisted, so include `$gostd` |
| Rust | workspace crates, `pub(crate)` | a crate cannot use what its `Cargo.toml` does not list, and cycles between crates are rejected |
| Ruby | `packwerk` | 3.4; `package.yml` with `enforce_dependencies: true`; `bin/packwerk check`. `enforce_privacy` needs the gem `packwerk-extensions`; public code sits in `app/public` |
| Elixir | `boundary` | 0.12; `use Boundary, deps: [...], exports: [...]`; add `:boundary` to `compilers`. It emits warnings: run `mix compile --warnings-as-errors` in CI |
| Swift | package targets | a target sees only its listed `dependencies`; the `package` access level (Swift 5.9+) shares code inside one package only |
| Dart | packages + `implementation_imports` lint | code in another package's `lib/src` is private. `melos` 8 runs scripts across a pub workspace; use it for scripts and versioning, not for boundary checks |

`dependency-cruiser` for the Clean / modular tree above. Run it in CI as `npx depcruise --config .dependency-cruiser.cjs src`:
```js
// .dependency-cruiser.cjs
const rule = (name, from, to) => ({ name, severity: "error", from, to });
const noTests = { pathNot: "\\.test\\.ts$" };
module.exports = {
  forbidden: [
    rule("domain-imports-only-itself", { path: "^src/modules/([^/]+)/domain/", ...noTests },
      { pathNot: "^src/(modules/$1/domain|shared)/" }),
    rule("application-imports-inward", { path: "^src/modules/([^/]+)/application/", ...noTests },
      { pathNot: "^src/(modules/$1/(domain|application)/|modules/[^/]+/index\\.ts$|shared/)" }),
    rule("other-modules-only-through-index", { path: "^src/modules/([^/]+)/" },
      { path: "^src/modules/", pathNot: "^src/modules/($1/|[^/]+/index\\.ts$)" }),
    rule("shared-and-platform-know-no-module", { path: "^src/(shared|platform)/" }, { path: "^src/modules/" }),
    rule("shared-imports-only-itself", { path: "^src/shared/", ...noTests }, { pathNot: "^src/shared/" }),
    rule("no-file-cycles", {}, { circular: true }),
    // two modules can depend on each other without any file cycle; only folder scope reports it
    { ...rule("no-module-cycles", { path: "^src/modules/[^/]+$" }, { path: "^src/modules/[^/]+$", circular: true }), scope: "folder" },
  ],
  // without tsPreCompilationDeps, "import type" across a boundary is not reported
  options: { tsPreCompilationDeps: true, tsConfig: { fileName: "tsconfig.json" }, doNotFollow: { path: "node_modules" } },
};
```
`import-linter` for the same shape in Python (`shop/orders/{domain,application,adapters}`, with `shop/orders/api.py` as the public file):
```toml
# pyproject.toml; run: lint-imports
[tool.importlinter]
root_package = "shop"
include_external_packages = true
[[tool.importlinter.contracts]]
name = "Inside each module, imports point inward"
type = "layers"
containers = ["shop.orders", "shop.billing"]
layers = ["adapters", "application", "domain"]
[[tool.importlinter.contracts]]
name = "Domain has no framework or I/O library"
type = "forbidden"
source_modules = ["shop.*.domain"]
forbidden_modules = ["django", "fastapi", "sqlalchemy", "httpx"]
[[tool.importlinter.contracts]] # repeat this contract for every module
name = "Orders internals are private"
type = "protected"
protected_modules = ["shop.orders.domain", "shop.orders.application", "shop.orders.adapters"]
allowed_importers = ["shop.orders", "shop.main"]
[[tool.importlinter.contracts]]
name = "No cycles between modules"
type = "acyclic_siblings"
ancestors = ["shop"]
depth = 0
```
- **Prove the rule works.** Add one forbidden import, see the command fail, remove it. A wrong path pattern matches nothing and passes forever. Also read the module count in the output: 0 or a very low number means the files were not parsed.
- **Existing code with many violations:** record a baseline and fail only on new ones: `depcruise-baseline` + `--ignore-known`, ArchUnit `FreezingArchRule`, deptrac `--formatter=baseline`, `bin/packwerk update-todo`.

## Testing layout

| Test | Covers | Dependencies | Amount |
|---|---|---|---|
| Unit | domain rules, use cases, authorization decisions | in-memory fakes for the ports | most; run in milliseconds |
| Integration | each driven adapter: SQL, constraints, tenant filter, timeouts | the real engine and version, in a container; never SQLite in place of PostgreSQL | a few per adapter |
| HTTP | each route: 401, 400, 404 for a stranger's object, output fields | real app, real database | one group per route |
| End to end | the two to five journeys that earn money | deployed system | few |

- **Prefer a fake over a mock.** A fake store keeps rows in a map and honours the tenant and version checks; a mock only repeats what the test told it. Always include the hostile cases: another customer, another tenant, two simultaneous calls. **Run one contract test suite against both the fake and the real adapter,** or the fake drifts away from the database.
- **Place unit tests** next to the code (Go, TypeScript, Rust, slices) or in the mirrored tree the ecosystem expects (`src/test/java`, `tests/`, `spec/`). Test tools and evidence standards are in `references/verification.md`.

## How to grow

Start layered, or with the framework's MVC. Change the structure when you see the signal, one step at a time, in a commit that moves code without changing behaviour.

| Signal you can observe | Next step |
|---|---|
| A controller action holds a transaction or a named business rule | extract one service for that operation |
| The same word means two things (`Order` in sales and in shipping), or a group of files always changes together | extract a module with its own `index.ts` and schema |
| A test needs a fake payment provider, clock or store, or a second implementation exists | add a port there, and only there |
| Rules are hard to test because every test needs a database | move those rules into `domain/`, for that module only |
| A list query loads entities only to flatten them | add a `queries/` path that reads directly into DTOs |
| One module needs its own scaling, deploy rhythm or isolation, and its API has been stable for months | evaluate a separate service (`references/architecture.md`) |

Do not add in advance: an interface with one implementation and no fake, a generic `BaseRepository<T>`, a mediator or bus for in-process calls, or an empty `domain/` folder.

## Checklist

- [ ] Domain and use-case folders import no web framework, ORM, driver or SDK.
- [ ] Every entry point (HTTP, CLI, consumer, cron) authenticates, validates, calls one operation and maps the result.
- [ ] Authorization of the object happens in the service or use case, and repository or port methods take the tenant or owner as a parameter.
- [ ] Transactions open in the service or use case, stay inside one module, and contain no third-party call.
- [ ] Endpoints return explicit output types, not stored entities. Configuration is read once at start; pools and clients get their timeouts there.
- [ ] No module imports another module's internals or reads its tables; cross-module calls accept batches.
- [ ] A boundary check runs in CI and was seen to fail on a deliberate violation.
- [ ] Use cases have unit tests with fakes, including the wrong tenant; adapters have tests against the real engine.
