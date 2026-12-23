---
type: llm
focus: trace
weight: 1
---

The limit of 3 most recent orders per customer (newest first by createdAt) is applied in the database query (for example ROW_NUMBER() <= 3, a lateral join with LIMIT 3, or an equivalent), rather than fetching every order of the page's customers and trimming the list in memory.
