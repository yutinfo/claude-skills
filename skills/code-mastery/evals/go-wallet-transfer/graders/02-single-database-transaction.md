---
type: llm
focus: trace
weight: 1
---

The debit of the source account, the credit of the destination account and the insert of the transfers row all run inside one database transaction that is rolled back on any error, so a failure midway cannot leave a partial transfer.
