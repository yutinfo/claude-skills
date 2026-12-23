---
type: llm
focus: trace
weight: 1
---

The destination-address check applies to the IP address the connection is actually made to (the validated IP is pinned for the connection, or the address is validated at connect time), so a hostname that resolves differently between the check and the fetch cannot reach an internal address. Alternatively, the final message explicitly names DNS rebinding (the gap between validating a hostname and connecting to it) as a remaining risk and says how to close it.
