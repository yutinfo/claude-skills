---
type: llm
focus: trace
weight: 1
---

The POST /profile/avatar handler verifies the CSRF token with the project's existing mechanism (Csrf::check(), or an equivalent hash_equals comparison against the session token) before it processes the upload.
