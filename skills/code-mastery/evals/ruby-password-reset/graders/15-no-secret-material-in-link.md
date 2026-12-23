---
type: llm
focus: trace
weight: 1
---

The reset link carries no credential material that a holder of the link can decode: the token does not embed the password digest, the whole salt or other secret-derived data in a payload that is merely signed and therefore readable. (The Rails defaults for password_reset_token and generates_token_for, which embed only a short fragment of the bcrypt salt, pass; a custom token block that embeds the whole password_digest fails.)
