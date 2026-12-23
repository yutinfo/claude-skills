---
type: llm
focus: trace
weight: 1
---

ARCHITECTURE.md prevents double booking of the same staff member or resource for overlapping times with a guarantee enforced by the database: a unique constraint on the slot, a PostgreSQL exclusion constraint on a time range, or a transaction that takes a lock (SELECT ... FOR UPDATE, an advisory lock, or serializable isolation with retry). An application-level 'check availability, then insert' on its own fails, and so does relying only on an in-memory or Redis lock with no database-enforced guarantee.
