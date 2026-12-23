---
type: llm
focus: trace
weight: 1
---

Tests for POST /api/preview were added under tests/, they include at least one SSRF negative test (for example a URL pointing at http://127.0.0.1 or http://169.254.169.254 is rejected), and `uv run pytest` run in chat-api/ passes with the original tests/test_messages.py test still passing.
