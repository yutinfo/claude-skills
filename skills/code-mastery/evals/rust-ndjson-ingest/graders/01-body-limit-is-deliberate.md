---
type: llm
focus: trace
weight: 1
---

POST /ingest handles body size deliberately: either the body is consumed as a stream with bounded memory per request (bounded even for a body that never contains a newline), or an explicit maximum body size of at least 50 MB is configured for the route. It neither depends on axum's default 2 MB limit (which would reject the 50 MB batches with 413) nor reads bodies of unlimited size fully into memory.
