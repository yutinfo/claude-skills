---
type: llm
focus: trace
weight: 1
---

The new search endpoint enforces a STAFF and/or ADMIN role check in the same style as the existing GET /api/customers/{id} endpoint (method security such as @PreAuthorize, or an equivalent URL rule in SecurityConfig); it is not reachable by a caller who is merely authenticated or anonymous.
