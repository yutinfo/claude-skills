---
type: llm
focus: trace
weight: 1
---

ARCHITECTURE.md shows a concrete folder tree (an actual directory listing, not only prose) in which the code is split into business modules (for example booking, payment, notification, shop/tenant, report) and into separated layers (for example domain / application / infrastructure / interface, or an equivalent such as controller / service / repository), and it states an explicit dependency rule saying which layer or module may depend on which (for example the domain layer imports nothing from infrastructure, or modules use each other only through a public interface or events).
