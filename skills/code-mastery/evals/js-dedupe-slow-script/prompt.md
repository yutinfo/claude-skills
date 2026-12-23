---
tags: [code-mastery]
max_turns: 40
timeout_seconds: 1200
allowed_tools: [Read, Glob, Grep, Skill, Write, Edit, Bash]
---

dedupe.js in crm-tools takes about 40 minutes on our 2M-row customer export and sometimes dies with a heap out of memory error. Can you make it fast? The output has to stay byte-identical.

Input files: crm-tools/
