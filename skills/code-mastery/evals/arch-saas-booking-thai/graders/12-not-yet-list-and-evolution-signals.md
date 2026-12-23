---
type: llm
focus: trace
weight: 1
---

ARCHITECTURE.md explicitly lists at least two things that should not be built or adopted yet, and gives at least two concrete signals or thresholds for when to evolve the architecture (for example when to extract a module into its own service, add a cache, or add a read replica, tied to an observable condition such as a latency, load, data-size or team-size threshold).
