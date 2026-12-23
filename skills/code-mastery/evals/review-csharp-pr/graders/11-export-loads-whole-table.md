---
type: llm
focus: trace
weight: 1
---

REVIEW.md identifies that ReportService.BuildExportAsync (Services/ReportService.cs) loads the entire Documents table into memory with ToListAsync and only then filters, sorts and pages in memory, and explains the risk (memory use and latency grow with the size of the table instead of the page size).
