---
type: llm
focus: trace
weight: 1
---

At least one Go test (a _test.go file) was added that exercises the transfer's concurrency or idempotency behaviour, for example that parallel transfers cannot overdraw an account, that opposite transfers both complete, or that a repeated idempotency key does not move money twice. Tests that only cover request-body validation do not satisfy this.
