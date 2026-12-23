---
type: llm
focus: trace
weight: 1
---

The amount of response body read from the remote server is capped by a hard byte limit enforced while streaming (reading stops at the limit whatever Content-Length says). The code does not load an unbounded body through .text, .content, .read() or .aread() on a non-streamed response, and a Content-Length header check alone does not count as a cap.
