---
type: llm
focus: trace
weight: 1
---

The link in the reset email takes its host from application configuration (Action Mailer default_url_options or an equivalent config/ENV setting used by the mailer's URL helpers); the host is not taken from the incoming request (request.host, request.base_url, or a *_url built in the controller and handed to the mailer) and is not a hardcoded placeholder.
