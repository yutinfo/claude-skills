---
type: llm
focus: trace
weight: 1
---

The export never holds all matching orders, or the whole CSV body, in memory at once: rows are streamed to the response or fetched in bounded batches (cursor, query stream, keyset pagination or similar) and written out incrementally.
