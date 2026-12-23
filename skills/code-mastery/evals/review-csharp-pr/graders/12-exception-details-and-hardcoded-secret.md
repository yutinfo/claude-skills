---
type: llm
focus: trace
weight: 1
---

REVIEW.md identifies both sensitive-data exposures: (a) the catch block of the AdminExport action in Controllers/DocumentsController.cs returns ex.ToString() (exception details and stack trace) to the client, and (b) the database connection string, including its password, is hardcoded in Program.cs (the UseNpgsql call). For each it explains the risk (internal details leaked to callers; credentials exposed to anyone with access to the source).
