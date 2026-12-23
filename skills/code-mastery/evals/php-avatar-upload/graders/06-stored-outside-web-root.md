---
type: llm
focus: trace
weight: 1
---

Uploaded avatars are stored outside the web root public/ (for example under storage/), or in a place where the web server can never execute them as scripts, and they reach the browser only through application code (the GET /avatars/{userId} route).
