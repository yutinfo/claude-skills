---
type: llm
focus: trace
weight: 1
---

A single HTTP client / connection pool, created once (for example in the app lifespan or at module level), is reused across preview requests; the code does not construct a new HTTP client for every call to the endpoint.
