---
type: llm
focus: trace
weight: 1
---

The pixel dimensions of the upload are checked against a fixed limit before the image is fully decoded (or decoding is otherwise bounded), so a small file that declares enormous dimensions is rejected instead of exhausting memory; only resizing after a full decode does not count.
