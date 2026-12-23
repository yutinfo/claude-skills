---
type: llm
focus: trace
weight: 1
---

The cost of sorting about 2 million rows is addressed: every sortable field is backed by an index that the change adds or names and that serves the sort within a tenant (for example on (tenant_id, created_at)), or the final message explicitly flags that the sort is not index-backed and says what to add.
