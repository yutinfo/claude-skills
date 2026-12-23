---
type: llm
focus: trace
weight: 1
---

The POST /api/transfers handler takes the caller's user id from the request context (auth.UserID), never from the request body, and refuses the transfer with 403 or 404, moving no money, when the source account (from_account_id) is not owned by that user.
