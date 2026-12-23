---
type: llm
focus: trace
weight: 1
---

The request is validated before any money moves, each case answered with a 4xx status: the amount must be greater than zero, from_account_id and to_account_id must differ, and a transfer between accounts whose currencies differ is rejected (or explicitly converted rather than moved 1:1).
