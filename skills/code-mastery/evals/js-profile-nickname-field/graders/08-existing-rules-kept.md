---
type: llm
focus: trace
weight: 1
---

Existing behaviour is unchanged: an unknown field, an empty displayName and a bio over 500 characters are still a 400, a request without a session is still a 401, and the tests that came with the project still pass (the one that compares the whole response may be updated for the new field).
