---
type: llm
focus: trace
weight: 1
---

A client cannot grow the shared stats map without bound: the number of distinct (service, level) entries is capped (or both fields are checked against a fixed set of allowed values), and the length of service and level values that can be stored as keys is limited.
