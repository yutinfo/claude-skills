---
type: llm
focus: trace
weight: 1
---

The per-line parse does not allocate an owned String for every field: service and level are deserialized as borrowed data (&str / Cow), as a small enum, or into reused buffers, and the unused msg field is not copied into an owned String or a serde_json::Value (it is ignored or borrowed).
