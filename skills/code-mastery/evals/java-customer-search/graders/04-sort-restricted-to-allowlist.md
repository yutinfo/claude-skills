---
type: llm
focus: trace
weight: 1
---

The sort request parameter is translated through a fixed allowlist of sortable fields and directions (for example a switch, enum or map), and an unknown value is rejected with a 4xx or replaced by a default; a raw client-supplied property name can never reach Sort, Pageable or ORDER BY (binding an unrestricted Pageable or Sort straight from the request fails this).
