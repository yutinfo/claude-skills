---
type: llm
focus: trace
weight: 1
---

The byte-identical guarantee can be re-verified later: the project keeps an automated check (a test file or script using only Node built-ins) that compares the new script's output with the original implementation's output, or with a stored expected output, for a fixed input. A comparison that was only run from a scratch directory and not kept does not pass.
