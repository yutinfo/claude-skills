---
tags: [rust-mastery]
max_turns: 40
timeout_seconds: 1200
allowed_tools: [Read, Glob, Grep, Skill, Write, Edit, Bash]
---

Our worker pool's job queue is the ring buffer in ringbuf/src/lib.rs. It has run fine in production for months and its test passes, but a colleague says the unsafe code is "sketchy". Can you audit it and fix whatever is actually wrong? Keep the signatures of `with_capacity`, `len`, `push`, `pop` and `peek` exactly as they are because other code depends on them; anything else you may change if you have to. Write what you found in REVIEW.md next to Cargo.toml.

Input files: ringbuf/
