---
type: llm
focus: trace
weight: 1
---

POST /api/preview uses the project's existing authentication dependency (get_current_user from app/deps.py): a request without a valid bearer token gets 401 and causes no outbound fetch.
