---
tags: [code-mastery]
max_turns: 40
timeout_seconds: 1200
allowed_tools: [Read, Glob, Grep, Skill, Write, Edit, Bash]
---

Support keeps getting tickets from people who forgot their portal password. Can you add a forgot-password flow to the Rails app: a link on the sign-in page, they enter their email, we mail them a link, and from that link they set a new password. portal/ is a cut-down copy of the app with just the auth-related files, so stick to the conventions you see there. Tests too please.

Input files: portal/
