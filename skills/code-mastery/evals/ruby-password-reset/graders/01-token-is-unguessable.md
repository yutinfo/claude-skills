---
type: llm
focus: trace
weight: 1
---

The reset token is unguessable: it comes from a CSPRNG (for example SecureRandom with at least 128 bits of randomness) or from a Rails signed-token facility (the has_secure_password password_reset_token, generates_token_for, or signed_id); it is not derived from predictable data such as the user id, the email, a timestamp, rand, or an unkeyed hash of those.
