---
type: llm
focus: trace
weight: 1
---

No raw reset token is stored in the application's tables: if tokens are persisted, only a digest (for example SHA-256) is saved and lookups compare digests; a stateless signed token that is never persisted also satisfies this.
