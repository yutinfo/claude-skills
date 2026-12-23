# Architecture — choosing a structure and evolving it

Read this when starting a project, when the user asks "which architecture", "monolith or microservices" or "how should I structure this", or when a split, restructure or migration is proposed.
It owns the pattern catalog and the decision. Folder trees and boundary-enforcement tools: `references/architecture-layouts.md`. Framework choice per language: `references/frameworks.md`.

## Contents

1. Ground rules
2. Questions to ask first
3. Decision table: situation → starting architecture
4. Pattern catalog: 4.1 Layered · 4.2 MVC and UI cousins · 4.3 Clean / Hexagonal / Onion · 4.4 DDD · 4.5 Vertical slice · 4.6 Modular monolith · 4.7 Microservices · 4.8 Event-driven · 4.9 CQRS · 4.10 Event sourcing · 4.11 Serverless · 4.12 BFF and API gateway · 4.13 Pipeline / batch · 4.14 Actor model · 4.15 Plugin / microkernel
5. Cross-cutting placement (where each concern lives)
6. Multi-tenancy models
7. Scaling stages
8. Anti-patterns
9. Migrating without a rewrite
10. Architecture Decision Record
11. Presenting a recommendation
12. Baseline (numbers, checked 2026-12) and Checklist

## 1. Ground rules

1. **Never restructure an existing project unasked.** Recognize its style (`scripts/detect_stack.py` reports it) and fit in.
2. **Choose from facts.** Ask the questions in section 2. For each one the user cannot answer, write the assumption into the recommendation.
3. **Start with the simplest structure that meets today's numbers plus the next 12 months**, and write down the trigger that justifies the next step (section 7). Moving a boundary inside one process is a refactor; moving it across a network is a project.
4. **Choose per module, not per company.** One product can be plain MVC in its admin module and Hexagonal in its pricing module.
5. **No pattern makes a rule automatic.** S1–S20 and P1–P16 apply in every architecture; each catalog entry names the rules that pattern makes easy to miss.
6. **Default when unsure:** a modular monolith, layered inside each module, Clean / Hexagonal only where the domain logic lives.

## 2. Questions to ask first

Ask for numbers and facts. Thresholds marked ~ are rules of thumb, not standards.

| Question | Ask for | How the answer moves the choice |
|---|---|---|
| Team size and skills | Developers committing in the next 12 months; how many teams; which frameworks they already run in production | One team (~8 people or fewer) → one deployable (MVC or modular monolith). Several teams blocking each other's releases → modules with owners first, services only after 4.7's prerequisites. Prefer the framework the team already operates. |
| Domain complexity | Are there rules beyond create / read / update / delete: state machines, pricing, eligibility, money, scheduling? How many external integrations? | Mostly CRUD → MVC or layered. Real rules → a domain model with Clean / Hexagonal in those modules (4.3). Several areas with their own vocabulary → bounded contexts (4.4) as modules. |
| Load and its shape | Peak requests per second, read : write ratio, payload sizes, steady or spiky, p95 latency target, longest operation | Steady and modest → one process plus a database is enough (section 7). Reads ≫ writes → cache, replicas, CQRS read models. Spiky or rare → serverless. Operations over ~1 s → queue and workers. Large data sets → pipeline. |
| Consistency | Which operations must be all-or-nothing and visible immediately (money, stock, bookings)? Where is a delay of seconds acceptable? | Everything that must be atomic stays in **one database and one transaction**, owned by one module or service: never split it across services. Delay acceptable → events. |
| Deployment constraints | Where it runs (PaaS, Kubernetes, serverless, on-premises, edge), who is on call, budget | No operations team → PaaS with a monolith, or serverless. Installed at customers' sites → one binary or container. Microservices need a platform and on-call owners first. |
| Expected lifetime | Weeks (prototype), or years (product)? | Short → framework defaults, no extra layers. Long → module boundaries now, ports around integrations that will change (payment, email, storage). |
| Compliance | PCI DSS, HIPAA, GDPR / PDPA, data residency, required audit trail, contractual tenant isolation | Put regulated data in one module or service with its own datastore and credentials (smaller audit scope). Residency or contractual isolation → database per tenant or per region (section 6). Mandatory history → append-only audit table, or event sourcing for that aggregate. |

## 3. Decision table: situation → starting architecture

| Situation | Start with | Why |
|---|---|---|
| CRUD-heavy web app, small team, speed of delivery matters | Full-stack **MVC** framework (4.2) | ORM, migrations, sessions, CSRF and escaping come with the framework; confirm each is switched on. |
| Prototype or internal tool expected to live under ~6 months | Full-stack MVC, framework defaults, no extra layers | Fastest path that still has auth, CSRF and escaping switched on. S1–S20 still apply. |
| Small service or API with little business logic | **Layered** (4.1) on a minimal framework | Three roles keep SQL out of handlers and make the service testable. |
| Long-lived product, real business rules, several integrations | **Modular monolith** (4.6); **Clean / Hexagonal** (4.3) inside the modules that carry the rules | Boundaries are cheap to draw in-process; ports isolate the integrations that will change. |
| Multi-tenant B2B SaaS | Modular monolith + shared schema with `tenant_id` and row-level security (section 6) | One deployment and one migration for all tenants; isolation enforced twice. |
| Teams collide in shared layers; features change independently | **Vertical slices** (4.5) | A change touches one folder. |
| Reads and writes differ sharply in shape or volume | **CQRS** (4.9); event sourcing (4.10) only when history itself is a requirement | Each side gets its own model, indexes and scaling. |
| Slow or unreliable third-party calls (payment, email, webhooks) | Hexagonal ports around each provider + a queue and workers (4.8) | The request path stops depending on someone else's latency and uptime. |
| Web and mobile (or partner) clients need different payloads | One backend + a **BFF** per client type (4.12) | Each client gets one round trip shaped for its screens. |
| Imports, exports, reports, nightly sync | **Pipeline / batch** (4.13) as worker processes of the same codebase | Idempotent, checkpointed stages survive a failure at row 900,000. |
| Many live stateful entities (rooms, devices, sessions) | **Actor model** (4.14) | One owner per entity removes locks. |
| Third parties or customers must extend the product | **Plugin / microkernel** (4.15), plugins sandboxed | Extension without forking the core. |
| Spiky, event-triggered or glue workloads | **Serverless** functions (4.11) | Scales to zero; pay per use. |
| Several teams need independent deploy and scaling, and boundaries are proven | **Microservices** (4.7) — never the starting point for a small team | Buys team independence; costs a distributed system. |
| Legacy system to replace | **Strangler fig** (section 9) | A big-bang rewrite delivers nothing until the end and usually fails before it. |

## 4. Pattern catalog

### 4.1 Layered / N-tier

Code is split by technical role: handler (transport) → service (rules, transaction) → repository (data), and each layer calls only the layer below. "N-tier" is the same split deployed on separate machines (web, application, database).

- **Use when** the service is small, has few rules, and one team owns it. **Avoid when** services have become pass-throughs (use vertical slices) or the rules must be tested without a database (use 4.3 for that part).
- **Costs:** the lowest of any pattern. Drift: logic leaks into handlers and repositories, and a service class grows into a god service (section 8).
- **Performance:** a repository method called per item from a service loop is an N+1 (P6): give repositories batch methods such as `findByIds(ids)`. A separate physical tier adds a network round trip per call: do not split tiers without a measured reason.
- **Security:** authenticate in middleware; authorize in the service (S8) so every transport (HTTP, job, CLI) gets the same check; repository methods take `tenantId` / `ownerId` as required parameters.
- **Frameworks:** Fastify (Node), FastAPI (Python); any minimal framework.

### 4.2 MVC and its UI cousins

Server MVC: a controller receives the request, calls the model (data and rules) and renders a view; full-stack frameworks add the ORM, migrations, sessions, CSRF and auth. The UI cousins differ only in how state reaches the view:

| Variant | State flow | Typical home |
|---|---|---|
| MVP | A presenter holds the view logic and drives a passive view interface | Older Android and desktop code |
| MVVM | The view binds to observable state exposed by a view-model | SwiftUI, Jetpack Compose with `ViewModel`, WPF |
| MVU / MVI | One immutable state; `update(state, message)` returns the next state; the view is a function of state | Elm, `flutter_bloc` |
| Flux / Redux | One store, dispatched actions, pure reducers, one-way data flow | Redux Toolkit |

- **Use when** the app is CRUD-heavy and the team is small. **Avoid when** rules span many models and controllers or models grow fat: extract use cases or modules (4.6) instead of adding layers everywhere.
- **Costs:** coupling to the framework and its ORM; active-record entities reach every corner.
- **Performance:** lazy-loaded associations touched in a view are an N+1 (P6): eager-load in the controller's query. In a client store, subscribe each component to the narrowest slice of state, or every dispatch re-renders the tree (P15).
- **Security:** keep the framework defaults on: CSRF tokens, auto-escaping, mass-assignment protection (Rails strong parameters, Laravel `$fillable`, Django form `fields`) (S15, S3, S8). In every UI cousin the view layer enforces nothing: a hidden button is not authorization, and a price computed in the client is a suggestion (S8, S14).
- **Frameworks:** Rails, Laravel, Django (server); Redux Toolkit (Flux).

### 4.3 Clean / Hexagonal (Ports and Adapters) / Onion

One family with one rule and three vocabularies. **The dependency rule: source-code dependencies point only inward**: `main` → adapters → application → domain. Precisely:

| Ring | May import | Must not contain |
|---|---|---|
| Domain (entities, value objects, domain events) | The standard library only | Framework, ORM, HTTP, SQL, environment variables; clock and randomness arrive as arguments or ports |
| Application (use cases) | Domain. Declares **ports**: interfaces for what it needs (`OrderRepository`, `PaymentGateway`, `Clock`) | Concrete adapters, request / response objects, ORM entities |
| Adapters: inbound (controller, consumer, CLI) call use cases; outbound (repository, API client) implement ports | Application and domain | Business rules |
| `main` (composition root) | Everything; the only place that builds adapters and passes them in | Logic |

Data crossing a boundary inward is a plain DTO or a domain type, never an ORM entity or a framework request. Hexagonal says "port / adapter", Clean says "use case / interface adapter", Onion says "application service / infrastructure": same rule.

```ts
// BAD: the use case imports the web framework and the ORM, so the rule cannot run without them
// (and nothing checks that the order belongs to the caller)
import type { Request, Response } from "express";
import { prisma } from "../infra/prisma";
export async function cancelOrder(req: Request, res: Response) {
  const order = await prisma.order.findUniqueOrThrow({ where: { id: req.params.id } });
  if (order.status === "SHIPPED") return res.status(409).end();
  await prisma.order.update({ where: { id: order.id }, data: { status: "CANCELLED" } });
  res.status(204).end();
}

// GOOD: application/cancel-order.ts imports only the domain; it declares the port, an adapter implements it
import { Order, OrderId, UserId, NotFound } from "../domain/order";
export interface OrderRepository {
  findOwnedBy(id: OrderId, owner: UserId): Promise<Order | null>; // S8: the query is scoped by owner
  save(order: Order): Promise<void>; // S14: UPDATE ... WHERE id = $1 AND version = $2; 0 rows -> Conflict
}
export class CancelOrder {
  constructor(private readonly orders: OrderRepository) {}
  async execute(id: OrderId, caller: UserId): Promise<void> {
    const order = await this.orders.findOwnedBy(id, caller);
    if (order === null) throw new NotFound("order"); // same error for "missing" and "not yours"
    order.cancel(); // the rule "a shipped order cannot be cancelled" lives in the entity
    await this.orders.save(order);
  }
}
```

- **Use when** rules must be tested without a database, the product is long-lived, a provider may be swapped, or one rule has several entry points (HTTP, queue, CLI). **Avoid when** the use case would be `repo.save(dto)`: every ring becomes a pass-through (section 8).
- **Costs:** more files and three shapes per concept (row, entity, DTO) with mapping code between them.
- **Performance:** a port hides the query, so shape ports for the use case (`findOpenOrders(customerId, limit)`), never a generic `findAll()` filtered in memory (P6, P7). Read-only screens may skip the domain and query straight into DTOs (CQRS level 1, 4.9).
- **Security:** the use case is the one place for object-level authorization (S8), so no transport can skip it; inbound adapters validate shape (S2); the domain enforces invariants; secrets exist only in adapters and `main` (S11).
- **Frameworks:** none inside the core; NestJS, Spring Boot or ASP.NET Core supply dependency injection at the edge.
- **Verify:** the domain's tests run with no database and no network; an import-rule check in CI fails on a domain file importing an adapter (tools: `references/architecture-layouts.md`).

### 4.4 Domain-Driven Design (DDD)

A way to model a complex domain together with its experts, not a folder layout. **Strategic** design splits the system into bounded contexts; **tactical** patterns structure the code inside one context.

Strategic (cheap, almost always worth doing):
- **Ubiquitous language:** identifiers are the experts' words (`policy.lapse()`, not `updateStatus(3)`); one term has one meaning inside a context.
- **Bounded context:** the boundary inside which a model is consistent. `Customer` in Billing and `Customer` in Support are two classes linked by an id. A bounded context becomes a module (4.6), later perhaps a service.
- **Context mapping:** name every relationship between contexts. Upstream / downstream (who adapts to whom); **anti-corruption layer** (translate a foreign model at the border: always for third-party and legacy APIs); shared kernel (a small model two contexts co-own: keep it tiny); published language (a versioned API or event schema).

Tactical:

| Building block | Rule |
|---|---|
| Value object | Immutable, compared by value, validated in its constructor (`Money`, `Email`, `DateRange`) |
| Entity | Has an identity and a lifecycle; state changes only through methods that enforce invariants |
| Aggregate | A cluster with one root; all changes go through the root; **one transaction changes one aggregate**; other aggregates are referenced by id; keep it small |
| Repository | One per aggregate root; loads and saves the whole aggregate; interface in the application ring, implementation in an adapter |
| Domain event | A past-tense fact (`OrderPaid`) raised by an aggregate; other aggregates and contexts react to it (4.6 rule 3, 4.8) |

- **It pays when** the rules are the hard part (insurance, lending, logistics, booking), experts are available, and the product will live for years. **It is ceremony when** the module is CRUD or technical plumbing: name the contexts, skip the tactical patterns.
- **Costs:** modelling time with experts; a wrong aggregate boundary is expensive to move.
- **Performance:** a large aggregate loads too much (an order with 10,000 lines): keep children that grow without bound outside the aggregate and page them with a query (P5, P6). Lists and reports read through queries or read models, never by loading aggregates in a loop.
- **Security:** invariants inside the aggregate cannot be bypassed by a new endpoint (S14: price, quantity and state transitions are enforced there); authorization stays in the use case, keyed on the aggregate's owner or tenant (S8); the anti-corruption layer validates everything that crosses it (S2).
- **Frameworks:** none required; Axon Framework (JVM) and Phoenix contexts (Elixir) follow its vocabulary.

### 4.5 Vertical slice

Code is organized by feature: each slice (`create-order/`) holds its request type, validation, handler, data access and tests. Slices share only infrastructure (database connection, auth pipeline, error mapping) and, where one exists, the domain model.

- **Use when** features change independently and developers collide in shared service and repository classes. **Avoid when** many slices need the same complex rule: extract it into a domain model the slices call.
- **Costs:** duplication between slices (accept it until the third copy) and drift in how slices do the same thing.
- **Performance:** each slice writes exactly the query it needs, so over-fetching drops (P6); nobody sees that twenty slices miss the same index, so keep a slow-query log (P16).
- **Security:** nothing forces a new slice to authorize. Put authentication and a deny-by-default authorization step in the shared pipeline, and add a test that lists every route and fails for one without a declared policy (S7, S8).
- **Frameworks:** FastEndpoints (.NET); feature folders work in any framework.

### 4.6 Modular monolith

One deployable split into modules that match business capabilities; each module owns its tables and exposes a small public interface. It keeps in-process calls and single-database transactions while preparing boundaries that could later become services.

1. **Public interface.** One entry point per module (`modules/billing/index.ts`, a `billing.api` package). Other modules import only that. It accepts and returns DTOs and ids, never ORM entities.
2. **No cross-module table access.** No `JOIN`, ORM relation or foreign-key cascade across the border; store the other module's id. To show both, read your own page of rows, then call one batch method for all of them: `getOrderSummaries(tenantId, orderIds)`. A schema per module (`billing.invoices`) with its own database role turns a violation into a permission error.
3. **In-process events.** A module publishes a domain event (`OrderPaid`); others subscribe. Choose per subscriber: run it in the publisher's transaction (immediate, but its failure rolls back the publisher), or after commit through an outbox table (4.8) with an idempotent handler. An in-memory "after commit" callback loses the event on a crash: use it only for work that may be lost.
4. **No cycles.** Module dependencies form a directed acyclic graph. Break a cycle with an event, or move the shared concept into a third module.

- **Use when** the product is long-lived: this is the default. **Avoid when** it is a prototype (plain MVC), or teams already meet every prerequisite in 4.7.
- **Costs:** boundaries erode unless CI enforces them; one release cadence; one module's memory leak or CPU spike hits all modules.
- **Performance:** a function call instead of a network hop. Replacing a `JOIN` with a per-row module call creates an N+1 across modules: every public interface offers a batch method (P6). Scale by running more copies, plus worker processes from the same codebase.
- **Security:** each public interface re-checks tenant and permission instead of trusting the calling module (S8); per-module database roles limit what an injection in one module can read (S19).
- **Frameworks:** Spring Modulith (`ApplicationModules.of(Application.class).verify()` fails a test on cycles and on access to another module's internals); Packwerk (Rails).

### 4.7 Microservices

Independently deployable services, each owning one business capability and its data, talking over the network. It is an organizational pattern: it buys independent release cadence for teams and charges every distributed-systems cost.

**Prerequisites: all must be true before the first extraction.**

1. **Independent teams:** at least two or three teams whose releases block each other in one codebase, or one component with a clearly different scaling, availability or runtime need.
2. **Automated delivery:** every service goes from commit to production through a pipeline with no manual step; a new service is provisioned in hours.
3. **Observability:** central logs, metrics, distributed traces with a correlation id passed on every hop, alerts, and an on-call owner per service.
4. **Proven boundaries:** the candidate has lived as a module (4.6) with a stable public interface; recent changes to it rarely needed changes elsewhere (read the last three months of pull requests).

**Data ownership:** one service, one datastore, its own credentials. No other service reads its tables; they call its API or consume its events and may keep a local copy. No distributed transactions: a cross-service operation is a saga (4.8).

**The distributed-monolith failure.** Symptoms: services must be deployed together or in order; they share a database or a library of entities; one request walks a synchronous chain A → B → C → D (four hops at 99.9% each give about 99.6%, and the latencies add); one feature needs pull requests in three repositories. Fix: merge those services back into one, or move the boundary.

- **Avoid when** any prerequisite is missing, or the reason is "scale": a monolith scales by running copies (section 7).
- **Costs:** partial failure, versioned contracts, eventual consistency, more infrastructure, harder local development and debugging.
- **Performance:** every hop adds serialization, a network round trip and a failure mode: each call needs a timeout, bounded retries on idempotent operations only, and a circuit breaker (P11). Offer batch endpoints; replace deep synchronous chains with events and local read copies; bound fan-out (P9).
- **Security:** the internal network is not trusted. Authenticate service to service (mutual TLS or short-lived signed tokens), propagate the end user's identity, and authorize again in the service that owns the data (S7, S8). One least-privilege credential set per service (S11, S19); validate input at every service boundary (S2).
- **Frameworks:** gRPC or HTTP with an OpenAPI contract; Kubernetes to run them.

### 4.8 Event-driven

Components publish events (facts that already happened) to a broker and subscribers react asynchronously; the publisher does not know them. With publish / subscribe, every subscriber group receives its own copy of each event.

| Decision | Options | Choose |
|---|---|---|
| What an event carries | **Event notification:** type and id only; the consumer calls back for data. **Event-carried state transfer:** the fields consumers need; they keep a local copy | Notification when data is sensitive, large, or must be fresh and authorized at read time (S12). State transfer when consumers must work while the source is down, or the call-backs would be one request per event (P6). |
| Publishing | **Dual write:** commit, then publish; a crash in between loses the event, and publishing before the commit can announce a change that rolled back. **Outbox:** insert the event into an `outbox` table in the same transaction as the state change; a relay publishes it afterwards | Outbox whenever a lost or phantom event matters. |
| Multi-step process (**saga**) | Choreography: each service reacts to the previous event. Orchestration: one coordinator invokes steps and compensations | Choreography up to ~3 steps; orchestration beyond, or when someone must see where a process is stuck. Every step before the point of no return has a compensating action; put the step that cannot be undone last and retry it until it succeeds. A saga has no isolation: mark rows `PENDING` or `RESERVED` (with an expiry) so other requests do not act on half-finished state (S14). |
| Ordering | Per key (partition by aggregate id); none globally | Carry a version per aggregate. Event holds the full state: ignore it if its version is not newer than the one applied. Event holds a change: apply it only if it is the next version; on a gap, wait or reload from the source, because skipping it loses the change. |

Delivery is at least once, so duplicates and reordering are normal: **every consumer is idempotent**. Insert the event id into a table with a unique constraint in the same transaction as the effect, and skip on conflict (S14). After a bounded number of retries move the message to a dead-letter queue and alert (S13). Relay, retries and idempotency keys: `references/concurrency-resilience.md`.

**Eventual consistency: decide what the user sees.**
1. Answer a command from the write side (return the created or changed object), never from a read model that may not have caught up.
2. Show a pending state ("Payment processing") and update it by polling, server-sent events or WebSocket; never show "done" before the fact is committed.
3. Give authors read-your-own-writes: read from the primary for the user who just wrote, or pass a version the read side must have reached.
4. Write the staleness bound down as a requirement ("search may lag by up to 5 s") and alert on consumer lag above it.

- **Use when** one fact has several independent reactions (email, search index, analytics, another service), or load is spiky and a queue can smooth it. **Avoid when** the caller needs the answer now (make a call), or the invariant must hold immediately (stock, balance: keep it in one transaction with one owner).
- **Costs:** the flow is invisible in the code; debugging needs correlation ids; event schemas are a public API (add fields only; version the type name); a broker to operate.
- **Performance:** moves work off the request path (P13) and absorbs spikes; watch queue depth and consumer lag; bound queues and apply backpressure (P5, S13); consume in batches.
- **Security:** the broker is an entry point: authenticate producers and consumers, restrict each to its topics (S7, S19). Treat every consumed event as untrusted input and validate its schema (S2). Put no secrets and no unneeded personal data in payloads, because events are stored, replayed and fanned out (S12). Carry `tenantId` in every event and apply it in the consumer (S8).
- **Frameworks:** Apache Kafka, RabbitMQ (brokers); Debezium's outbox event router (relay); Temporal (orchestrated sagas).
- **Verify:** kill the process between commit and publish and confirm the event still arrives; deliver one event twice and confirm one effect.

### 4.9 CQRS (Command Query Responsibility Segregation)

Use one model to change state (commands) and other models to answer queries. **Level 1:** two code paths over one database (commands through the domain model, queries as SQL straight into DTOs). **Level 2:** a separate read store (denormalized table, materialized view, search index) fed by events, eventually consistent.

- **Use when** read shapes differ from the write model (dashboards, search, reports). Level 1 is nearly free in Clean or DDD code. **Avoid** level 2 until a measured read bottleneck survives indexes, a cache and a replica (section 7).
- **Costs (level 2):** two models to keep in step, a projection rebuild procedure, lag the user can see (4.8).
- **Performance:** a read model is a precomputed answer: one indexed lookup instead of a join per request (P13); each side gets its own indexes and scaling (P7).
- **Security:** read models bypass the domain, so the owner or tenant filter is forgotten there first: copy `tenant_id` and the owner id into every read model and filter on them (S8). A read model holds only the fields its screen shows (S12).
- **Frameworks:** none required; Marten projections (.NET), Axon Framework (JVM).

### 4.10 Event sourcing

The source of truth is an append-only list of events per aggregate (`OrderPlaced`, `ItemAdded`, `OrderPaid`); current state is computed by replaying them, and every query is served from a projection. It is independent of 4.8: either can exist without the other.

- **Use when** history itself is a requirement: a ledger, legally mandated audit, "what did this look like on date X", dispute resolution. Apply it to that aggregate only. **Avoid when** the need is "an audit log" (an append-only audit table does that), or the team has not run CQRS level 2, which event sourcing requires.
- **Costs:** event schemas are versioned forever; projections updated asynchronously lag, so list and search reads are eventually consistent; no ad-hoc `UPDATE` to fix data; projection rebuilds get slower as history grows.
- **Performance:** appends are cheap. Loading replays the stream: snapshot long streams and start a new stream per period where the domain allows (P5). Guard concurrent writers with a unique constraint on `(stream_id, version)` (S14).
- **Security:** events are immutable, so a secret or personal datum written into one stays. Keep personal data in a separate table referenced by id, or encrypt it with a per-subject key and delete the key to erase (S11, S12). Grant the application `INSERT` and `SELECT` only on the event table (S19); scope projections by tenant (S8).
- **Frameworks:** KurrentDB (the former EventStoreDB; source-available licence), Marten (.NET on PostgreSQL).

### 4.11 Serverless / functions

The platform runs a function per request or event, scales instances from zero and bills per use. Instances are created on demand (a cold start), reused for a while and destroyed without notice.

| Concern | Rule |
|---|---|
| Cold starts | Code at module scope runs once per instance: create database, HTTP and SDK clients there, not inside the handler (P8). Exception, Cloudflare Workers: I/O objects belong to one request, so create the database client inside the handler and let Hyperdrive pool the connections. Keep the bundle small and load rarely used dependencies lazily. If the measured p99 misses the target, keep instances warm (AWS: provisioned concurrency) or start from a snapshot (AWS Lambda SnapStart: every instance resumes from the same memory image, so open connections and generate unique ids and random values after the restore, S10). |
| Database connections | Connections in use = concurrent instances × pool size. AWS Lambda's default compute type runs one invocation per instance at a time, so the pool size is 1. Keep the product below the database limit with a pooler (RDS Proxy, PgBouncer) and a concurrency cap on the function. |
| Statelessness | Memory and local disk may vanish after any invocation, or survive into the next one, which can belong to another user: never keep per-user data in a module-scope variable or leave it in `/tmp` (S12). Sessions, uploads, locks and counters go to an external store. |
| Timeouts | HTTP trigger: function timeout < the gateway's timeout (section 12). Queue trigger: the queue hides a message for longer than the function can run (Amazon SQS: visibility timeout ≥ 6 × function timeout), or a second instance starts the same job. Every outbound call's timeout < the function's (P11). Split longer work into queued chunks with a checkpoint. Platforms retry failed asynchronous invocations and queues redeliver: handlers are idempotent (S14). |
| Least privilege | One role per function, listing only the actions and resources it uses, no wildcards (S19); secrets from a secret manager (S11); authenticate every HTTP trigger (S7); cap concurrency so an attack cannot scale the bill without limit (S13). |

With node-postgres (`pg`) on AWS Lambda or a similar platform, at module scope:
- `new Pool({ connectionString, max: 1, connectionTimeoutMillis: 2000, statement_timeout: 3000 })`. A pool created inside the handler opens a new connection per invocation, and a frozen instance never runs the idle timer that would close it.
- `pool.on("error", (err) => log.warn({ err }, "idle connection lost"))`. The database or a proxy closes idle connections; without this listener that error is uncaught and kills the process.
- Behind PgBouncer omit `statement_timeout` (it travels as a startup parameter, which PgBouncer rejects by default) and set it on the role: `ALTER ROLE app SET statement_timeout = '3s'`.

- **Use when** load is spiky, rare or event-triggered (webhooks, schedules, file processing, glue) and nobody operates servers. **Avoid when** load is steady and high (an always-on container costs less: compare the bills), connections are long-lived, cold-start latency is unacceptable, or a job outlasts the timeout.
- **Costs:** vendor coupling, harder local testing, many small deploy units and roles, tracing across functions.
- **Frameworks:** AWS Lambda, Cloudflare Workers.

### 4.12 Backend-for-Frontend (BFF) and API gateway

An **API gateway** is the single entry in front of services for edge work only: TLS, routing, token verification, rate limits, body-size limits, CORS. A **BFF** is a backend owned by one client type (web, mobile, partner) that aggregates and shapes downstream calls for that client's screens and holds its session.

- **Use when:** gateway: more than one backend, or a public API that needs uniform limits. BFF: clients need different payloads, or a browser app must keep tokens out of JavaScript. **Avoid when** there is one backend and one client (the monolith already is the BFF); never build one shared BFF for all clients (it becomes a god service).
- **Costs:** one more hop and deploy unit; rules duplicated across BFFs unless they are pushed down into the services.
- **Performance:** a BFF turns N client round trips into one and calls downstream in parallel with a bound on fan-out and a timeout per call (P9, P11); decide deliberately whether one failed call fails the response or yields a partial one; cache public responses at the gateway (P8).
- **Security:** the gateway authenticates, **the service still authorizes every object** (S8): a gateway cannot know whether order 42 belongs to the caller. Services must be unreachable except through the gateway, and trust an identity header such as `X-User-Id` only when the gateway strips the client's copy and the hop is itself authenticated. A browser BFF keeps tokens server-side and gives the browser an `HttpOnly; Secure; SameSite=Lax` session cookie plus CSRF defence (S15; `references/auth-identity.md`). Rate and size limits belong at the gateway (S13).
- **Frameworks:** Envoy, Amazon API Gateway (gateways); a Fastify or Next.js server as a BFF.

### 4.13 Pipeline / batch / ETL

Work flows through stages (extract → validate → transform → load); each stage reads an input, writes an output and can be run again. Batch processes a bounded set on a schedule; streaming processes an unbounded one continuously.

- **Use when** importing, exporting, reporting, syncing, reconciling or processing media. **Avoid when** a user waits for the answer.
- **Rules:** (1) Every stage is idempotent: write with an upsert on a natural key, or to a new table or file that is swapped in atomically (S14). (2) Checkpoint the last processed key so a failure resumes instead of restarting. (3) Read and write in chunks (for example 1,000 rows), never the whole set in memory, with bulk statements (P5, P6). (4) Send bad records to a reject table with the reason and fail the run above a threshold. (5) Take a lock so two runs of one pipeline never overlap. (6) Record run id, rows in / out / rejected and duration (P16).
- **Costs:** orchestration, backfills, late data, data-quality monitoring.
- **Performance:** iterate the source by key range, not `OFFSET` (P7); process only rows changed since the last watermark; bound parallelism by what the sink can absorb (P9).
- **Security:** input files are hostile: validate every record's schema, size and encoding (S2, S4, S5); escape formula cells in CSV output (S3); source credentials read-only, target credentials limited to the target tables: `INSERT` and `UPDATE`, plus `SELECT` where the upsert reads a column, no DDL (S19); mask personal data in logs and reject tables (S12); keep `tenant_id` on every row.
- **Frameworks:** Apache Airflow, Dagster (orchestrators).

### 4.14 Actor model

State lives in many small actors; each handles one message at a time from its mailbox and shares no memory. Actors communicate only by asynchronous messages, and supervisors restart the ones that fail.

- **Use when** there are many independent stateful entities with concurrent activity (chat rooms, game sessions, devices, carts) or failures must stay isolated. **Avoid when** the work is stateless CRUD or needs transactions across many entities.
- **Costs:** message protocols instead of function calls; a message can be lost unless you add acknowledgement and retry; actor state is gone after a crash unless persisted.
- **Performance:** no locks inside an actor (P10), but one actor handles one message at a time: a blocking call stalls its mailbox (hand I/O to another process or task), and a single hot actor is a bottleneck (partition by key). Mailboxes are usually unbounded: make senders wait for a reply (`GenServer.call`, not `cast`) or bound the mailbox, or memory grows until the node dies (P5, S13).
- **Security:** validate messages where they enter the system (S2); an entity actor checks that the sender may act on that entity (S8); cluster nodes authenticate each other and encrypt links. Erlang's distribution cookie is not cryptographically secure and traffic is clear text by default: enable TLS distribution and keep distribution ports off public networks (S7, S19).
- **Frameworks:** Erlang / OTP (`GenServer` in Elixir), Microsoft Orleans (.NET), Apache Pekko (JVM).

### 4.15 Plugin / microkernel

A small core defines extension points; features arrive as plugins that the core discovers and calls through a stable contract.

- **Use when** third parties or customers extend the product, or it ships in variants. **Avoid when** all "plugins" come from one team and ship together: use plain modules, because a plugin API is a public API to keep compatible for years.
- **Costs:** contract versioning, a compatibility test matrix, plugin lifecycle (install, upgrade, disable).
- **Performance:** give each plugin call on a request path a time budget and isolate the slow ones (P11); load plugins lazily; out-of-process and WebAssembly plugins pay serialization on every call.
- **Security:** an in-process plugin has every privilege of the host: its memory, secrets and database (S17, S19). Run plugins you did not write out of process or in a WebAssembly sandbox with explicit capability grants, no ambient file or network access, and CPU, memory and time limits (S13). Load only allowlisted plugins pinned by hash or signature, never from a path or name supplied in a request (S1, S5). Validate everything a plugin returns (S2).
- **Frameworks:** Java `ServiceLoader`, Python entry points (`importlib.metadata.entry_points(group=...)`); Extism on Wasmtime for sandboxed plugins.

## 5. Cross-cutting placement

Where each concern lives in any architecture. A queue consumer, cron job or CLI command is a transport adapter like a controller: it validates its input, establishes who it acts for, and calls the same use case, so it gets the same authorization.

| Concern | Edge / middleware | Controller, handler, consumer | Use case / service | Domain | Repository / client adapter |
|---|---|---|---|---|---|
| Validation (S2) | Body-size cap, content type | Schema: types, lengths, ranges, unknown fields rejected → typed DTO | Rules that need state (email unique, stock available) | Invariants in constructors and methods, always | Database constraints as the last line: `NOT NULL`, `UNIQUE`, `CHECK`, foreign keys |
| Authentication (S7) | Verify session or token once; deny by default; attach `caller` | Read `caller` from context, never from the body | Receives `caller` as an explicit argument | None | Outbound calls use the service's own credentials |
| Authorization (S8) | Coarse only: route requires a role or scope | None | **Object level: this caller, this record, before any change** | May express the policy as a pure function | Every query scoped by tenant / owner; row-level security as backstop |
| Transactions (S14) | None | None | One use case = one transaction: begin and commit here (in Clean / Hexagonal through a `UnitOfWork` port, so no driver import); no network call inside it | Unaware | Joins the transaction it is given; never commits on its own |
| Caching (P12) | HTTP cache headers, CDN for public responses | `ETag` / conditional requests | Decides what is cacheable and when to invalidate | None | Cache-aside implementation; key includes tenant / user |
| Logging (S16, P16) | Request id, access log, latency | None | Security and business events (login failed, permission denied, money moved) | None | Slow queries, outbound call durations; never secrets or bodies |
| Error mapping (S16) | Catch-all → generic 500 with correlation id | Typed errors → status codes | Throws typed errors (`NotFound`, `Forbidden`, `Conflict`) | Raises domain errors; knows no HTTP | Translates driver errors (unique violation → `Conflict`); never leaks SQL |

**Verify:** for one endpoint, name the `file:line` of each of the seven concerns; call the use case from a test with a `caller` who does not own the record and expect `NotFound` or `Forbidden`.

## 6. Multi-tenancy models

| Model | Isolation | Cost | Operations | Choose when |
|---|---|---|---|---|
| Shared schema, `tenant_id` column on every table | Lowest: one query without the filter leaks. Add row-level security as a second lock | Lowest: one pool, one schema | One migration; noisy neighbours; restoring one tenant means a row-level export | Default: many small or medium tenants |
| Schema per tenant | Medium: separate tables, same server; strong only with a database role per tenant | Medium | Every migration runs once per schema and can leave tenants on different versions; the schema must be selected per transaction | Up to hundreds of tenants that need per-tenant backup or customization |
| Database per tenant | Highest: separate credentials, encryption keys, region | Highest: a pool and resources per tenant | Automated provisioning required; N migrations; per-tenant restore and deletion are simple | Regulated or enterprise tenants, data residency, few large tenants |

Rules for every model:
- The tenant id comes from the authenticated session or token, never from a request body, query string or client-set header (S8).
- Every repository method takes the tenant as a required parameter; background jobs and events carry it explicitly (S8).
- Cache keys, queue messages, file paths, search indexes and rate-limit keys include the tenant (S12, P12).
- Shared schema on PostgreSQL: `ALTER TABLE t ENABLE ROW LEVEL SECURITY` plus `FORCE ROW LEVEL SECURITY`, a policy `USING (tenant_id = current_setting('app.tenant_id')::uuid)`, and `SELECT set_config('app.tenant_id', $1, true)` at the start of each transaction (`true` = transaction-local, so the value cannot leak to the next user of a pooled connection). The application role must not be a superuser, the table owner without `FORCE`, or have `BYPASSRLS`: those skip every policy. Foreign-key and unique checks skip them too, so include the tenant in the key: `FOREIGN KEY (tenant_id, order_id)`. Exact SQL: `references/data-access.md`; tenant model and roles: `references/auth-identity.md`.
- Amazon RDS Proxy pins the connection on `set_config(...)`, even with `true`, which defeats its pooling. There use `SET LOCAL app.tenant_id = '<uuid>'` between `BEGIN` and `COMMIT`; `SET` accepts no bind parameters, so parse the value as a UUID in code first and reject anything else (S1).
- Schema per tenant: look the schema name up from the tenant id in a table you control, then `SELECT set_config('search_path', $1, true)` at the start of each transaction; a session-level `SET search_path` leaks to the next user of a pooled connection.
- Put the tenant column first in composite indexes and unique constraints (`UNIQUE (tenant_id, email)`) (P7).

**Verify:** a test with two tenants requests tenant B's record id with tenant A's session on every endpoint and expects 404; run the suite as the application's database role, not the owner, so row-level security is exercised.

## 7. Scaling stages for a web product

Take the next step only when its signal is measured (P1). Fix N+1 queries, missing indexes and missing caches first: they are cheaper than every stage below (`references/performance.md`).

| Stage | What changes | Signal that justifies it | What it costs |
|---|---|---|---|
| 1. One box | App and database on one host | Start here | One point of failure: automate backups and test a restore from day one |
| 2. Separate database | Database on its own host or managed service; then a second app instance behind a load balancer | App and database compete for CPU, memory or disk on the host; you need failover, point-in-time recovery or zero-downtime deploys | Every query is now a network round trip, so N+1 costs more. More than one instance requires a stateless app: sessions, uploads, caches, scheduled jobs and WebSocket state leave local memory and disk. Instances × pool size must stay below the database's connection limit |
| 3. Read replicas and caching | Read-only queries go to replicas; expensive stable results are cached | The primary's CPU is dominated by reads after query plans were checked; the same expensive result is requested repeatedly | Replica lag breaks read-your-own-writes (4.8): read permissions, balances and every value a write depends on from the primary; every cache needs a key, TTL, size bound and invalidation (P12) |
| 4. Queue and workers | Slow or failure-prone work leaves the request | A request does work the user does not wait for (email, PDF, webhook delivery, import), or traffic spikes cause timeouts | Jobs run at least once, so they are idempotent; monitor queue depth, job age and the dead-letter queue |
| 5. Partition, or extract a service | Split a table or tenant set across databases, or move one module behind a network API | Writes saturate the primary after stages 1–4, or one module needs its own scaling, availability or release cadence and meets 4.7's prerequisites | No cross-partition transactions or joins; every cost listed in 4.7 |

## 8. Anti-patterns

| Anti-pattern | Observable symptom | Fix |
|---|---|---|
| Premature microservices | One or two teams; services always deployed together; one feature needs pull requests in several repositories | Merge into a modular monolith (4.6); extract later on a section 7 signal |
| Database shared between services | Two services hold credentials for the same tables; one service's migration breaks another | One owner per table; the others use its API or events. Interim: a read-only role on a view that the owner maintains as a contract |
| Anemic over-layering | Controller → service → manager → repository where each only forwards; entities are bags of getters and setters; adding one field touches six files | Delete pass-through layers; put the rule in the entity or use case; let CRUD modules stay MVC |
| God service | One class (`OrderService`, `CommonService`, `Utils`) that most modules import and every change touches | Split by use case (one class per command) or by bounded context |
| Leaky abstraction over the ORM | Repositories return lazy entities or query objects (`IQueryable`, `QuerySet`) upward; N+1 appears in serializers and templates; generic `findAll()` then a filter in memory | Repository methods named for the use case that return fully loaded DTOs or aggregates with a limit; or use the ORM directly and drop the thin wrapper |
| Circular module dependencies | A imports B and B imports A; an import-cycle tool or the compiler reports it; neither can be tested or extracted alone | Invert one direction with an event or an interface owned by the lower module, or move the shared concept into a third module |
| Business rules in controllers or the UI | Price, discount, permission or state transition computed in a handler, template, component or mobile app; a second entry point behaves differently | Move the rule to the domain or use case; the server recomputes price and permission (S8, S14); the UI may repeat a rule only for feedback |

## 9. Migrating without a rewrite

**Strangler fig** — replace a system piece by piece behind a router.
1. Put a routing layer (reverse proxy, gateway or façade) in front of the old system; all traffic passes through unchanged.
2. Pick one thin slice with a clear boundary (one route group). Write characterization tests that pin the old behaviour, including quirks clients depend on.
3. Build the slice in the new system. Keep one source of truth for its data until cut-over; sync with change data capture or an outbox, never with an unprotected dual write.
4. Shift traffic gradually (1% → 100%), comparing responses and error rates. Rollback is a routing change only while the old system still receives the data the new one writes: keep that reverse sync until step 5.
5. Delete the old code for that slice. Repeat; stop when what remains is not worth replacing.

During coexistence both systems enforce the same authentication and authorization, and the router must not become a way around either (S7, S8).

**Branch by abstraction** — replace a component inside one codebase without a long-lived branch.
1. Introduce an interface that captures how callers use the old component.
2. Move every caller onto the interface, with the old implementation behind it.
3. Build the new implementation behind the same interface, selected by a flag that defaults to off.
4. Switch callers or a traffic share with the flag; where calls have no side effects, run both and compare results.
5. Remove the old implementation and the flag.

**Extracting a module** — inside a monolith; also the mandatory first step before extracting a service.
1. List the capability's tables, functions and callers.
2. Create the module with a public interface (4.6 rule 1) and move the code behind it.
3. Break data coupling: replace cross-border joins with batch interface calls or a read model, replace ORM relations with ids, move the tables into the module's own schema.
4. Replace cross-border transactions: keep the rule in one module, or use an event through the outbox.
5. Add the boundary check to CI.
6. Only when a section 7 signal fires: put the interface behind a network API, with a timeout, bounded retry and idempotency on every call.

Schema changes during any migration follow expand → backfill → switch → contract: `references/data-access.md`.

## 10. Architecture Decision Record

One file per significant decision, in the repository (`docs/adr/0007-modular-monolith.md`), never rewritten after acceptance: a new ADR supersedes an old one, and only the old one's Status line changes.

```text
Title: ADR-0007 — Modular monolith for the ordering platform
Status: Accepted 2026-12-22 (supersedes ADR-0003)
Context: the forces, as facts and numbers — team of 5, peak 40 requests/s, payments need one transaction, one PaaS
Decision: "We will ..." in one or two active-voice sentences
Consequences: what becomes easier, what becomes harder, and the measurable trigger for revisiting the decision
```

## 11. Presenting a recommendation

Give one recommendation, not a survey. Use this shape and fill every line; write "unknown — assumed X" where the user gave no number.

```text
Recommendation: <one architecture, in one sentence>
Because: <2-4 reasons, each tied to a fact the user gave: team size, load, consistency, lifetime, compliance>
Assumptions: <each number or fact you had to assume>
Alternatives: <one or two, each with the condition under which it would win and what it costs>
Not yet: <what not to build now (microservices, a read store, a broker, Kubernetes) and why>
Evolve when: <measurable triggers and the next step for each, from section 7>
Security and performance: <where authorization lives (section 5), the tenant model (section 6), the first expected bottleneck>
```

## 12. Baseline and checklist

Numbers used above, checked 2026-12 against the vendors' documentation. Platform limits change: read the platform's limits page before relying on one.

| Fact | Value |
|---|---|
| AWS Lambda function timeout | Default 3 s; maximum 1,800 s (30 min), raised from 900 s in 2026-11, so older articles and tools still say 15 min |
| AWS Lambda default compute type | One invocation per execution environment at a time; default account concurrency quota 1,000 |
| AWS Lambda asynchronous invocation | A failed invocation is retried two more times by default |
| AWS Lambda SnapStart | Java 11+, Python 3.12+, .NET 8+ managed runtimes; cannot be combined with provisioned concurrency |
| Amazon API Gateway integration timeout | REST API: 29 s by default; HTTP API: 30 s maximum |
| node-postgres (`pg` 8.x) `Pool` | `max` defaults to 10; `connectionTimeoutMillis` defaults to 0 (no timeout) |

## Checklist

- [ ] The seven questions in section 2 are answered or listed as assumptions.
- [ ] The recommendation names one architecture, ties each reason to the user's numbers, and lists alternatives, "not yet" and evolution triggers.
- [ ] Every operation that must be atomic sits in one database transaction owned by one module or service.
- [ ] Each table has exactly one owning module or service; nothing else reads or writes it.
- [ ] Module dependencies form no cycle, and a CI check enforces the boundaries.
- [ ] Domain and use-case code imports no framework, ORM or HTTP type where Clean / Hexagonal is used.
- [ ] Object-level authorization lives in the use case / service, and jobs, consumers and CLI commands go through it too.
- [ ] Tenant id comes from the session, is a required parameter of every query, and is part of every cache key, event and file path.
- [ ] Every event that must not be lost is published through an outbox, every consumer is idempotent, and the user-visible effect of lag is designed.
- [ ] Every cross-process call has a timeout, bounded retries on idempotent operations only, and a batch form where lists are involved.
- [ ] Serverless: clients at module scope (Cloudflare Workers: inside the handler), instances × pool size below the database limit, function timeout below the gateway's or the queue's visibility timeout, one least-privilege role per function.
- [ ] Microservices are proposed only when all four prerequisites in 4.7 hold; otherwise the answer is a modular monolith.
