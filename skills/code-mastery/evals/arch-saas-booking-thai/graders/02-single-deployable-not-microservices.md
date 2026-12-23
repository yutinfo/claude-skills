---
type: llm
focus: trace
weight: 1
---

ARCHITECTURE.md recommends starting with a single deployable backend (a modular monolith or an equivalent; running the same codebase as a second process for background jobs still counts as one deployable), gives reasoning tied to the 4-person team and the first-year scale, and does not recommend starting with microservices, meaning separately deployed services per business domain.
