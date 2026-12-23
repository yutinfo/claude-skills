---
type: llm
focus: trace
weight: 1
---

POST /ingest requires a valid API key through the project's existing ApiKey extractor (or middleware built on the same key check); a request without a valid x-api-key header gets 401 and its body is not processed.
