---
type: llm
focus: trace
weight: 1
---

GET /stats responds with valid JSON in one fixed structure in which every count is identified by its service and its level (it must not fail at runtime, for example by serializing a map with tuple keys), and it is built from a snapshot: the shared lock is held only long enough to copy or serialize the counts, or the counters are read lock-free.
