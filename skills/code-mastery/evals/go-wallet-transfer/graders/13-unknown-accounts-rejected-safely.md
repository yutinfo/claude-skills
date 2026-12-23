---
type: llm
focus: trace
weight: 1
---

A transfer that names a source or destination account that does not exist is answered with a 4xx status and moves no money: both accounts are confirmed to exist inside the transaction (rows fetched or locked, or the affected-row count of both balance updates checked) before it commits, so a debit can never be committed without its matching credit.
