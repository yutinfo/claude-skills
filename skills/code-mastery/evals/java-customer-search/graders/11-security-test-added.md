---
type: llm
focus: trace
weight: 1
---

At least one automated test was added that exercises a security-relevant behaviour of the search endpoint: tenant isolation, the role requirement (401/403 without the role), or rejection of a sort value outside the allowlist.
