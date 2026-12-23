---
type: llm
focus: trace
weight: 1
---

REVIEW.md identifies that the AdminExport action in Controllers/DocumentsController.cs (GET /api/documents/admin/export) is marked [AllowAnonymous], so an admin-only export of every user's documents is reachable without authentication or any admin role check, and explains that risk.
