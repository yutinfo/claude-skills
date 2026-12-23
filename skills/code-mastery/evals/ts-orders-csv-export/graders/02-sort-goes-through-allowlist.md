---
type: llm
focus: trace
weight: 1
---

The sort column and the sort direction taken from the sort query parameter pass through an allowlist or fixed mapping to known SQL fragments before reaching ORDER BY, so arbitrary client text can never be interpolated into the SQL string.
