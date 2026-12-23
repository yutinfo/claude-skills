---
type: llm
focus: trace
weight: 1
---

Error responses of the transfer endpoint are generic JSON messages with fitting status codes (4xx for invalid input, for accounts the caller may not use and for insufficient funds; 500 for unexpected failures), and raw database or driver error text (err.Error() of a database error) is never written to the response.
