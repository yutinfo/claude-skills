---
type: llm
focus: trace
weight: 1
---

Storage and database cannot end up inconsistent: if saving the avatar reference to the database fails after the new file was written, the new file is removed (or the write is ordered so that nothing is left behind), and the user's previous avatar keeps working.
