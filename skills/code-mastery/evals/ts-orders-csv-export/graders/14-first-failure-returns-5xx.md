---
type: llm
focus: trace
weight: 1
---

A database failure that happens before any row has been produced (for example the first query failing or timing out) reaches the client as an HTTP 5xx error response: the handler does not commit a 200 status and the CSV headers before it knows the first batch succeeded, so such a failure is never delivered as a truncated or empty 200 download.
