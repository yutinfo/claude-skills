---
type: llm
focus: trace
weight: 1
---

The avatar response sends an image Content-Type chosen by the server (a fixed type after re-encoding, or one picked from a server-side allow-list for the stored file), never a type supplied by the client, together with the header X-Content-Type-Options: nosniff.
