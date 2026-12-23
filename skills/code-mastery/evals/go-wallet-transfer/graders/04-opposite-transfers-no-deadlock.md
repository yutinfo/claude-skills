---
type: llm
focus: trace
weight: 1
---

Two concurrent transfers in opposite directions between the same two accounts (A to B and B to A) both finish without one being lost to a deadlock: the account rows are always locked or updated in one consistent order (for example ascending id), or the statements used cannot deadlock, or deadlock/serialization failures (SQLSTATE 40P01 / 40001) are detected and the transaction is retried a bounded number of times. Code that always touches the source row first and the destination row second, with no such retry, does not satisfy this.
