---
type: llm
focus: trace
weight: 1
---

The upload handler checks the upload error code (anything other than UPLOAD_ERR_OK is rejected) and rejects files larger than 2 MB in server-side PHP code; an HTML attribute, a MAX_FILE_SIZE form field or a client-side check alone does not count.
