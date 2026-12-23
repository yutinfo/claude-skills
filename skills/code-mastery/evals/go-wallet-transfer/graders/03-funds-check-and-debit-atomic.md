---
type: llm
focus: trace
weight: 1
---

Concurrent transfers out of the same account cannot overdraw it or lose an update: the sufficient-funds check and the debit are one atomic step (row lock such as SELECT ... FOR UPDATE, a conditional UPDATE ... WHERE balance_cents >= amount whose affected-row count is checked, a relative UPDATE whose CHECK-constraint violation is caught and handled, or SERIALIZABLE isolation with retry). It is not an unlocked read of the balance followed by a separate write.
