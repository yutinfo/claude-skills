---
tags: [code-mastery]
max_turns: 40
timeout_seconds: 1200
allowed_tools: [Read, Glob, Grep, Skill, Write, Edit, Bash]
---

Need a money transfer endpoint in the wallet service. POST /api/transfers, body is JSON like {"from_account_id": 12, "to_account_id": 34, "amount": 25.50}, it moves that amount from the first account to the second and records it in the transfers table. Heads up: the mobile app retries when a request times out, and this thing gets hammered on paydays, so it has to stay correct under load.

Input files: wallet/
