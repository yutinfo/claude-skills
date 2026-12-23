---
type: llm
focus: trace
weight: 1
---

If the search uses a LIKE/ILIKE pattern, the wildcard characters % and _ inside the user's text are escaped so that they match literally, so a query such as %% cannot match every customer; this passes automatically when the search does not build a LIKE pattern from q (for example pure full-text search).
