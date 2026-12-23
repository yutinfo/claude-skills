---
type: llm
focus: trace
weight: 1
---

Before it is stored, the image is re-encoded on the server (decoded with GD or Imagick and written out again in a known format), so the stored bytes are not the uploaded bytes and metadata or any embedded payload is dropped.
