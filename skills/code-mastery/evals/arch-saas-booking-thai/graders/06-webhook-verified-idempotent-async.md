---
type: llm
focus: trace
weight: 1
---

ARCHITECTURE.md's handling of payment gateway webhooks covers all three of these: (a) the authenticity of each webhook is verified before it is trusted (a signature or HMAC check on the request, or re-fetching the event or charge from the gateway's API); (b) duplicate or replayed deliveries of the same event cannot apply a payment twice (for example a stored event id with a unique constraint, or an idempotent state transition); (c) the real processing happens outside the webhook HTTP request (the event is stored or enqueued, acknowledged quickly, and handled by a queue or background job).
