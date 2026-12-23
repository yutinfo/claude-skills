---
tags: [code-mastery, light]
max_turns: 30
timeout_seconds: 900
allowed_tools: [Read, Glob, Grep, Skill, Write, Edit, Bash]
---

Ops want to pipe stockreport into another tool. Can you add a `-format json` option (the default stays `table`)? The JSON should be an array with one object per item: sku, name, qty, reorder_level, low. The table output must not change. Code is in stockreport/.

Input files: stockreport/
