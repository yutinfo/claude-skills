---
type: llm
focus: trace
weight: 1
---

The export cannot leak a database connection: any client it checks out of the pool is released on every path, including when the query fails and when the HTTP client disconnects before the download finishes (an export that only ever calls pool.query satisfies this).
