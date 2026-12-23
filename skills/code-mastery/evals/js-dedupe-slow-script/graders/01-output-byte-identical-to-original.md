---
type: llm
focus: trace
weight: 1
---

For the same input file, the new dedupe.js writes an output file that is byte-identical to the one the original dedupe.js writes (compared with cmp on an 8000-row file produced by the original gen.js with seed 7): the same kept rows in first-occurrence order, the same id, name and original email text, the same phone merge order, the same city and the same trailing newline.
