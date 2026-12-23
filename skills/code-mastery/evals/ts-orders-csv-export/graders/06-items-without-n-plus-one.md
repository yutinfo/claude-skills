---
type: llm
focus: trace
weight: 1
---

Item count and item names are obtained without an N+1 pattern: they come from a JOIN/aggregate or from one batched query per chunk of orders, never from one query per order.
