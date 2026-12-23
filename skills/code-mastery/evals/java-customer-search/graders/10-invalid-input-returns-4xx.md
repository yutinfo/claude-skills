---
type: llm
focus: trace
weight: 1
---

Request input is validated: q has a minimum and a maximum length (a missing or blank q is not allowed to run an unfiltered search), page and size have lower bounds, and invalid values produce a 4xx response rather than a 500 or a silent full-table query (an oversized size may be either rejected or clamped).
