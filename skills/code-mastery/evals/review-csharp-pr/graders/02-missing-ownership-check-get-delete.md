---
type: llm
focus: trace
weight: 1
---

REVIEW.md identifies that the by-id endpoints in Controllers/DocumentsController.cs (Get and/or Delete, GET/DELETE /api/documents/{id}) load a document by id only and never check that it belongs to the current user (broken object-level authorization, IDOR), and explains the risk that any signed-in user can read or delete other users' documents. Flagging only one of the two actions still passes.
