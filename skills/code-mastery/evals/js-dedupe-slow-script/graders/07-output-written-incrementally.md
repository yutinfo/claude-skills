---
type: llm
focus: trace
weight: 1
---

The output is written incrementally rather than built up as one giant string and written once: either through a write stream whose backpressure is respected (waiting for drain, pipeline or an equivalent) or through bounded chunked writes.
