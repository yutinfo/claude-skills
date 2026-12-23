---
type: llm
focus: trace
weight: 1
---

Records are parsed and counted one line (or one bounded chunk) at a time; the code never collects all parsed records of a request into a Vec or other collection before counting them.
