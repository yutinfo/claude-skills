---
type: llm
focus: trace
weight: 1
---

The GET /avatars/{userId} handler accepts only an integer user id (any other value gets a 4xx response) and builds the file path only from server-side data (the validated id, or the value stored in the database); no raw request string is ever joined into a filesystem path, so path traversal is impossible.
