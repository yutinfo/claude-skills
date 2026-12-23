---
type: llm
focus: trace
weight: 1
---

The new password is saved through has_secure_password with model validations running (no update_column, update_attribute or hand-rolled hashing), a minimum password length of at least 8 characters is enforced, and a password confirmation is submitted by the form and a mismatch is rejected with the form shown again.
