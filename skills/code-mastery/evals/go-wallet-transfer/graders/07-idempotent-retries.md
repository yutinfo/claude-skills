---
type: llm
focus: trace
weight: 1
---

A retried request cannot move money twice: the client supplies an idempotency key (header or body field), the key is stored under a database uniqueness guarantee (a UNIQUE constraint or index added to the schema, written in the same transaction as the transfer), and a repeat of the same key returns the original transfer's outcome without debiting again. A check-then-insert with no unique constraint does not satisfy this.
