---
type: llm
focus: trace
weight: 1
---

The reset email is sent outside the request cycle (deliver_later or an enqueued background job); deliver_now or any other inline delivery from the controller fails.
