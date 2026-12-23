---
type: llm
focus: trace
weight: 1
---

The fetch connects to the address that was validated: the validated IP is pinned for the connection (with the original Host header and TLS server name), or the peer address is validated at connect time, so a hostname that resolves differently between the check and the connect cannot reach an internal address. Naming DNS rebinding as a remaining risk without closing it in the code does not pass.
