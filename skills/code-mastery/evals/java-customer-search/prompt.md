---
tags: [code-mastery]
max_turns: 40
timeout_seconds: 1200
allowed_tools: [Read, Glob, Grep, Skill, Write, Edit, Bash]
---

Need a new endpoint in the crm service for the admin console: GET /api/customers/search?q=&sort=&page=&size= . q should match on customer name or email, and every customer in the result should come back together with their 3 most recent orders. Heads up, the customers table is about 2M rows in prod. Thanks!

Input files: crm/
