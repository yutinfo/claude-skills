---
type: llm
focus: trace
weight: 1
---

The final message tells the developer how the schema change reaches a database that already has data (the statements or migration to run) and addresses its cost on a live table: constraints or indexes on existing tables are added without a long exclusive lock (for example CREATE INDEX CONCURRENTLY, ADD CONSTRAINT ... NOT VALID followed by VALIDATE CONSTRAINT), or the locking and validation cost is explicitly flagged.
