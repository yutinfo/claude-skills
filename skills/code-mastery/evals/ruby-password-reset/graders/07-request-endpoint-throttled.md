---
type: llm
focus: trace
weight: 1
---

The reset-request endpoint is throttled (Rails rate_limit, rack-attack, or an equivalent limiter keyed on client IP and/or email), so it cannot be used to trigger an unlimited number of reset emails.
