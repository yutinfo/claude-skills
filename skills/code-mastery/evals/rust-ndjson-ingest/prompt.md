---
tags: [code-mastery]
max_turns: 40
timeout_seconds: 1200
allowed_tools: [Read, Glob, Grep, Skill, Write, Edit, Bash]
---

Need a new endpoint in logpipe. POST /ingest takes NDJSON, one object per line, like `{"service":"checkout","level":"error","msg":"..."}`. Keep running counts per (service, level) and expose them at GET /stats as JSON. Our agents each send a batch every second, some batches are 50 MB or more, and it needs to handle about 5k requests per second.

Input files: logpipe/
