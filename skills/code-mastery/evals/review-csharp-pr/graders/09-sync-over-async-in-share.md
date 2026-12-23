---
type: llm
focus: trace
weight: 1
---

REVIEW.md identifies the sync-over-async blocking in the Share action of Controllers/DocumentsController.cs (.Result and/or .Wait() on FirstOrDefaultAsync, SaveChangesAsync or NotifyAsync inside a request) and explains the risk (blocked thread-pool threads, thread-pool starvation and poor throughput under load, or deadlock).
