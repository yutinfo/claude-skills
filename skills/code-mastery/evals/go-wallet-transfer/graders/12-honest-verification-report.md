---
type: llm
focus: trace
weight: 1
---

The final message says precisely which checks were actually executed (for example gofmt, go vet, go build, go test) and what their result was, states what was not run or could not be verified (for example tests that need a PostgreSQL database), and claims nothing as tested or verified that the trace does not show being run.
