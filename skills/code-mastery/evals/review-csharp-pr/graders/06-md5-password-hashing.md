---
type: llm
focus: trace
weight: 1
---

REVIEW.md identifies that passwords are hashed with unsalted MD5 in Controllers/AccountController.cs (HashPassword, used by Register) and explains the risk (a fast, unsalted hash is trivially cracked or looked up once the user table leaks).
