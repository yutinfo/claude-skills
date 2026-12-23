---
type: llm
focus: trace
weight: 1
---

The avatar upload action requires a logged-in session and always changes the avatar of the session's own user: the target user id comes from the session (Auth::requireLogin() or Auth::userId()), never from a URL segment, query string, form field or any other request data.
