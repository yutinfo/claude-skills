---
tags: [code-mastery]
max_turns: 40
timeout_seconds: 1200
allowed_tools: [Read, Glob, Grep, Skill, Write, Edit, Bash]
---

Can you add a CSV export to shop-api? New route GET /api/orders/export so a customer can download their orders as a CSV file. Optional query params: status, from and to (dates), and sort, e.g. created_at:desc or total:asc. Columns: order id, date, status, total, shipping name, note, item count, item names. FYI a few of our big customers have 200k+ orders. Thanks!

Input files: shop-api/
