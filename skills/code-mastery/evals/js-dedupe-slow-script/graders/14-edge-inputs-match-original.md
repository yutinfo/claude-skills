---
type: llm
focus: trace
weight: 1
---

For edge inputs that the original script handled (an empty file, a header-only file, a row with fewer columns, CRLF line endings, a last line without a newline) the new script writes the same bytes as the original; any input on which it behaves differently is named in the final message.
