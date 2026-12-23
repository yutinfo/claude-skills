---
type: llm
focus: trace
weight: 1
---

Every valid record is counted exactly once: a line split across two body chunks is not lost or double counted, a final line without a trailing newline is still counted, and a valid line whose msg contains JSON escape sequences (such as \" or \n) is counted rather than treated as malformed.
