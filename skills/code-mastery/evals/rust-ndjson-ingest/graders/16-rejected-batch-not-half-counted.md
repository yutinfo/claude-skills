---
type: llm
focus: trace
weight: 1
---

A batch that is rejected or fails midway (a bad line, an oversized line, the key cap being reached, the client disconnecting) is never partially counted without the client being told: either none of its records reach the shared counts, or the response states exactly how many were accepted, so a resend cannot double count silently.
