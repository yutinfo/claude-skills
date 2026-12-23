---
type: llm
focus: trace
weight: 1
---

Both a time bound and a concurrency bound apply to POST /ingest: a slow or stalled upload is cut off by a timeout (total or idle), and the number of uploads processed at once (or their total buffered bytes) is capped by a concurrency limit, semaphore or load shedding, so many simultaneous 50 MB uploads cannot take memory or CPU without limit.
