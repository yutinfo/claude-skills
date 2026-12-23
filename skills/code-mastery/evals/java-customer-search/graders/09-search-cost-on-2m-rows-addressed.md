---
type: llm
focus: trace
weight: 1
---

The cost of the name/email match on about 2 million customers is addressed: the change adds, or the final message explicitly proposes, a concrete index or search strategy that fits the query actually written (for example pg_trgm GIN indexes for contains-matching, prefix matching backed by a suitable btree index, or full-text search); a leading-wildcard or case-folded LIKE/ILIKE scan with no index strategy mentioned fails.
