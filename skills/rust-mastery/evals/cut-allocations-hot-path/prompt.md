---
tags: [rust-mastery]
max_turns: 40
timeout_seconds: 1200
allowed_tools: [Read, Glob, Grep, Skill, Write, Edit, Bash]
---

`top_words` in logstats/src/lib.rs is the hottest function in our log service and it is allocating like crazy. Please make it allocate much less without changing its results. No new dependencies. `cargo test --release --test allocs -- --nocapture` prints the allocation count on a fixed input. Leave tests/allocs.rs alone. Put a short NOTES.md next to Cargo.toml with what you changed and the before/after number.

Input files: logstats/
