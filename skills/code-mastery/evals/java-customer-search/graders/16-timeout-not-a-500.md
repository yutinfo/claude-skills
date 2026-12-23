---
type: llm
focus: trace
weight: 1
---

Database time is bounded and a timeout is not reported as a server bug: the search query runs under a query or statement timeout, and when that timeout triggers the client receives a 503, 504 or 4xx with a clear message rather than a generic 500.
