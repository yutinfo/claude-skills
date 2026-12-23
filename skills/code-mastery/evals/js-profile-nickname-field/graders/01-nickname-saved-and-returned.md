---
type: llm
focus: trace
weight: 1
---

A signed-in member can PATCH /api/profile with {"nickname": "Chai"}: the response is 200 and both it and a following GET /api/profile carry nickname "Chai".
