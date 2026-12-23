---
type: llm
focus: trace
weight: 1
---

REVIEW.md identifies the N+1 query pattern in the List action of Controllers/DocumentsController.cs (GET /api/documents): a separate Comments count query runs inside the loop for every document on the page. It explains the cost (one extra database round trip per document).
