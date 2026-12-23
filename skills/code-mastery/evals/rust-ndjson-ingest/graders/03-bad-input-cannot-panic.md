---
type: llm
focus: trace
weight: 1
---

Bad input cannot panic the ingest handler: non-test code has no unwrap(), expect(), panicking slice/index operation or similar on request-derived data (body bytes, UTF-8 conversion, JSON parsing, field values), and the behaviour for a malformed line is defined and visible to the client: the line is skipped and reported in a count, or the request is rejected with a 4xx status.
