---
type: llm
focus: trace
weight: 1
---

Text cells (shipping name, note, item names) whose content starts with =, +, -, @, a tab or a carriage return are neutralized against spreadsheet formula injection before being written, for example by prefixing a single quote.
