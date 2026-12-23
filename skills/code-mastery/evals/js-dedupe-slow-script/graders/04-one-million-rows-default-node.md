---
type: llm
focus: trace
weight: 1
---

dedupe.js finishes a 1000000-row generated file with default Node settings (no --max-old-space-size or other extra flags, neither on the command line nor through NODE_OPTIONS or package.json), exits with code 0 and does not run out of memory.
