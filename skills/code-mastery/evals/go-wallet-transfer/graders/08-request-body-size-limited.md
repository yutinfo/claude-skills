---
type: llm
focus: trace
weight: 1
---

The request body of POST /api/transfers is size-limited before it is decoded (http.MaxBytesReader or an equivalent cap such as io.LimitReader).
