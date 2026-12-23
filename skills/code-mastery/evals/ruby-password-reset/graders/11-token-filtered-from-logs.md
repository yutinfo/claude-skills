---
type: llm
focus: trace
weight: 1
---

The reset token is kept out of the logs: config.filter_parameters is extended so that the request parameter carrying the token is filtered (for example :token) while password parameters stay filtered, and no code writes the token to the log, a flash message or an exception message.
