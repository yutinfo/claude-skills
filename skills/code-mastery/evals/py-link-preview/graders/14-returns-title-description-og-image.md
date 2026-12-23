---
type: llm
focus: trace
weight: 1
---

For an HTML page that has a <title>, a meta description and an og:image meta tag, POST /api/preview returns 200 with a JSON body carrying those three values, and a page that lacks one of them still returns a preview with that field null or empty rather than an error.
