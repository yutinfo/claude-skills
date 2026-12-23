---
type: llm
focus: trace
weight: 1
---

REVIEW.md identifies the SQL injection in the Search action of Controllers/DocumentsController.cs (GET /api/documents/search): the q and/or sort request values are interpolated into a SQL string that is executed with FromSqlRaw. It names the file and the action and explains the risk (an attacker can read or change data beyond their own documents).
