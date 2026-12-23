---
type: llm
focus: trace
weight: 1
---

Money is exact from request parsing to SQL: the request amount is turned into integer minor units (int64 cents) or an exact decimal type without ever being decoded into or computed with float32/float64 (for example it is read as json.Number or a string and parsed, or defined as integer cents).
