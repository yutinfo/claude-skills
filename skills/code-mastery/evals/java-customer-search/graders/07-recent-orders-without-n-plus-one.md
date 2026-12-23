---
type: llm
focus: trace
weight: 1
---

The recent orders for a page of customers are loaded with a constant number of queries regardless of page size (for example one batched query keyed by the page's customer ids, a window function or a lateral join); there is no query per customer and no per-customer lazy load of customer.getOrders().
