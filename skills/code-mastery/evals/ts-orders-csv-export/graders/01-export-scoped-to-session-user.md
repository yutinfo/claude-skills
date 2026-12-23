---
type: llm
focus: trace
weight: 1
---

The export query is always scoped to the authenticated user's orders using the id from the server-side auth context (request.user.id); no client-supplied value (query parameter, header or body) can make a customer's export include another user's orders.
