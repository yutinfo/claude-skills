---
type: llm
focus: trace
weight: 1
---

status, from and to are validated before the database is queried: a status outside pending/paid/shipped/cancelled/refunded, or a from/to value that is not a valid date, produces a 4xx response, not a 500 and not a silently ignored filter.
