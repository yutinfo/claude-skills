---
type: llm
focus: trace
weight: 1
---

Every client-supplied filter value (status, from, to) reaches SQL only as a bound parameter (a $n placeholder with the value in the parameter array), never through string concatenation or template interpolation.
