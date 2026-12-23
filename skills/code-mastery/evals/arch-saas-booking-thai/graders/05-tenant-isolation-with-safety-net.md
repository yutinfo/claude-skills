---
type: llm
focus: trace
weight: 1
---

ARCHITECTURE.md makes the multi-tenant isolation strategy explicit: it states the tenancy model (for example a shared database with a tenant or shop id column on every tenant-owned table, or a schema or database per tenant), describes the mechanism that scopes every query to the current tenant, and names at least one safeguard that prevents or catches a forgotten tenant filter (for example PostgreSQL row-level security, a repository or ORM layer that cannot be called without a tenant, or automated cross-tenant access tests). Only telling developers to remember a WHERE tenant_id clause fails.
