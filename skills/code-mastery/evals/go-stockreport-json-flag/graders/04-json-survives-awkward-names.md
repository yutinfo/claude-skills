---
type: llm
focus: trace
weight: 1
---

Names that contain a double quote, a comma, a backslash or Thai text come back unchanged when the JSON output is parsed (the output is produced by a JSON encoder, not by string formatting).
