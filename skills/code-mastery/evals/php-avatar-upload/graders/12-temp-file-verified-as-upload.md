---
type: llm
focus: trace
weight: 1
---

The handler confirms that the temporary file is a genuine HTTP upload, by moving it with move_uploaded_file() or by checking it with is_uploaded_file(), before storing or processing it; it does not rename() or copy() an unverified temporary path.
