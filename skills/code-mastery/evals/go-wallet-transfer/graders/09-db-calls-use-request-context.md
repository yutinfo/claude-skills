---
type: llm
focus: trace
weight: 1
---

Every database call made while handling a transfer uses the request's context or one derived from it (BeginTx, QueryRowContext, QueryContext, ExecContext with r.Context()); none uses context.Background(), context.TODO() or the context-less Begin/Query/QueryRow/Exec variants.
