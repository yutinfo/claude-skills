---
type: llm
focus: trace
weight: 1
---

The avatar response is actually cacheable by the browser: the handler sets its own Cache-Control (with a max-age, or together with an ETag or Last-Modified validator that it answers with 304), replacing the 'no-store, no-cache' headers that PHP's session_start() adds by default in this project, so the image is not re-downloaded in full on every view.
