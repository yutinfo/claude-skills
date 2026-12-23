---
type: llm
focus: trace
weight: 1
---

The response size limit also bounds decompressed data: a small compressed response cannot expand in memory beyond the limit before the check applies (for example compressed transfer encodings are not requested, or the body is inflated incrementally and counted against the cap as it is produced).
