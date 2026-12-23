---
tags: [code-mastery]
max_turns: 40
timeout_seconds: 1200
allowed_tools: [Read, Glob, Grep, Skill, Write, Edit, Bash]
---

Web client needs link preview cards. Can you add `POST /api/preview` to chat-api? Body is `{"url": "..."}`, it should fetch that page and give back its title, description and og:image so we can render the card under the message. The client hits this for every link somebody pastes into a channel, so it needs to be quick.

Input files: chat-api/
