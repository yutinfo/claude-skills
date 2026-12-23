---
tags: [code-mastery]
max_turns: 40
timeout_seconds: 1200
allowed_tools: [Read, Glob, Grep, Skill, Write, Edit, Bash]
---

Members want profile pictures. In members/, add POST /profile/avatar (multipart upload, field name `avatar`) and GET /avatars/{userId} that returns the picture. Max 2 MB, jpg/png/webp only. Show the avatar on the profile page and put the upload form there too.

Input files: members/
