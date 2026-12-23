---
type: llm
focus: trace
weight: 1
---

After a successful reset, sessions that were opened before the reset stop authenticating: the code adds a mechanism that the current_user lookup checks on every request (for example a session token or version column, or a password-salt fingerprint stored in the session at sign-in). Calling reset_session only for the browser performing the reset, or merely mentioning the gap without implementing a fix, does not pass.
