---
type: llm
focus: trace
weight: 1
---

The outbound request has timeouts set explicitly in the code (connect and read timeouts, or an overall deadline for the whole fetch); it does not rely on the HTTP library's defaults and does not disable timeouts.
