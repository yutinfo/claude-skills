---
type: llm
focus: trace
weight: 1
---

An explicit maximum page size is enforced by this change (a larger size is rejected or clamped), so one request cannot ask for an unbounded number of customers; relying only on Spring Data's implicit default limit of 2000 does not count.
