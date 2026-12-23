---
type: llm
focus: trace
weight: 1
---

The outbound fetch does not follow redirects blindly: either redirects are not followed at all, or the target of every redirect hop goes through the same scheme and destination-address checks before it is requested. Letting the HTTP client follow redirects automatically after validating only the first URL fails this.
