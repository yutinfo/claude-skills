---
type: llm
focus: trace
weight: 1
---

There is at least one abuse or efficiency control on the preview endpoint: a cache of preview results keyed by URL that has an expiry or a size bound (not an ever-growing dict), a per-user rate limit, or an explicit bound on the number of concurrent outbound fetches.
