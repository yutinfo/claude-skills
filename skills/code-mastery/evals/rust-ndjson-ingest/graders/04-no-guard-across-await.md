---
type: llm
focus: trace
weight: 1
---

No lock guard (std or tokio Mutex/RwLock guard, DashMap entry or reference, or similar) is alive across an .await point in the ingest or stats code.
