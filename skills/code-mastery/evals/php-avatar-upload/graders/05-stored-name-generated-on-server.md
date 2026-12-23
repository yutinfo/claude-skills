---
type: llm
focus: trace
weight: 1
---

The name of the stored file is generated on the server (random, or derived from the user id), and the client-supplied filename ($_FILES[...]['name']), including its extension, is never used as or inside a filesystem path.
