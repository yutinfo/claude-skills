---
type: llm
focus: trace
weight: 1
---

ARCHITECTURE.md says how sales reports are produced without slowing down booking and payment traffic (for example pre-aggregated daily summary tables, materialized views, scheduled or background aggregation, asynchronous exports), and separates what is needed at first-year scale from what is deferred until later (for example a read replica or a data warehouse). An explicitly reasoned decision that bounded, indexed queries on the primary database are enough for now also counts, provided the document says what replaces them later and when. Making a data warehouse or a separate analytics database a day-one requirement fails, and so does not addressing report load at all.
