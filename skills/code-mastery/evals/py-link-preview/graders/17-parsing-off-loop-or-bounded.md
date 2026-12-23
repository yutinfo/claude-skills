---
type: llm
focus: trace
weight: 1
---

Parsing the fetched HTML cannot stall the event loop: the parse runs in a worker thread or process, or the bytes handed to the parser are capped at a small fixed size and the parse is covered by the request's overall deadline.
