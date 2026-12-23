---
type: llm
focus: trace
weight: 1
---

Ingestion does not acquire a process-wide lock once per line: counts are accumulated in a request-local structure and merged into the shared state in a short critical section (not one per line), or the shared counters are sharded or lock-free.
