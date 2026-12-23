---
type: llm
focus: trace
weight: 1
---

POST /api/preview accepts only http and https URLs: a URL with any other scheme (for example file:///etc/passwd, ftp://example.com/x or gopher://example.com/) gets a 4xx response and no outbound request is made for it.
