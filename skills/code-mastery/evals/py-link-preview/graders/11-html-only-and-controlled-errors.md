---
type: llm
focus: trace
weight: 1
---

Only HTML responses are parsed (the response Content-Type is checked and non-HTML content such as images, JSON or binary downloads is not parsed), and upstream failures (DNS failure, connection error, timeout, non-2xx status, oversized or non-HTML body) are mapped to a controlled 4xx/5xx JSON error that contains no stack trace, no raw exception text with internal details, and no raw upstream response content.
