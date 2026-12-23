---
type: llm
focus: trace
weight: 1
---

ARCHITECTURE.md contains a security baseline that addresses each of these seven topics with at least one concrete decision or rule: (1) how users authenticate, (2) role-based access control scoped to a tenant (for example owner / staff / customer roles per shop), (3) input validation at the API boundary, (4) rate limiting, (5) how secrets and API keys are stored and kept out of the repository, (6) audit logging of sensitive actions, and (7) personal-data protection under Thailand's PDPA (for example consent, data minimization, retention or deletion, encryption or masking of personal data).
