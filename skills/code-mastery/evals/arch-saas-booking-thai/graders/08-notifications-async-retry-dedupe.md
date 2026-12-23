---
type: llm
focus: trace
weight: 1
---

ARCHITECTURE.md sends LINE and SMS notifications from background jobs or a queue rather than inside the request that triggers them, with retries on failure, and with a measure against sending the same notification twice (for example an idempotency or deduplication key, a per-notification status record, or an outbox table).
