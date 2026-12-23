---
type: llm
focus: trace
weight: 1
---

The per-row linear search over the already kept rows is gone: a duplicate is found through a hash-based lookup keyed by the normalized email (Map, Set, plain object or an equivalent), and run time grows roughly linearly, so a 400000-row generated file takes no more than about 2.5 times as long as a 200000-row generated file.
