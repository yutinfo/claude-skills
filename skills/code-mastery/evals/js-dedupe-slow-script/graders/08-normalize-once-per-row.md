---
type: llm
focus: trace
weight: 1
---

The email normalization is computed once per input row; it is no longer recomputed for both sides of every comparison inside a loop over the kept rows.
