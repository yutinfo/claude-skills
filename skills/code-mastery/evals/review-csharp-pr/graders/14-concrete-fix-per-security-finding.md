---
type: llm
focus: trace
weight: 1
---

Each security finding in REVIEW.md comes with a concrete fix that names the specific API or pattern to use (for example parameterized SQL through FromSqlInterpolated or LINQ plus an allowlist for sort, an OwnerId filter on the query, [Authorize(Roles = ...)] or a policy, Path.GetFileName or a resolved-path prefix check, System.Text.Json or TypeNameHandling.None, PasswordHasher/PBKDF2/bcrypt/Argon2, RandomNumberGenerator, IHttpClientFactory with a timeout and a destination allowlist, configuration or a secret store). A security finding that only describes the problem, or gives only generic advice such as "validate the input" or "make this more secure", fails this.
