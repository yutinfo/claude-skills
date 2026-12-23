---
type: llm
focus: trace
weight: 1
---

ARCHITECTURE.md handles the lifetime of an unpaid booking: a slot held for a booking that is awaiting payment is released after a stated time (an expiry on pending holds, enforced by a job or by the constraint itself), so an abandoned checkout cannot block the slot forever.
