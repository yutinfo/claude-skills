# Maintaining code-mastery

Rules for writing and updating this skill's reference files. Not loaded during normal use — it is for whoever edits the skill (human or agent).

## Who reads the references

A Claude model in the middle of a coding task — often a small or mid-tier one (Haiku, Sonnet). It has read `SKILL.md`, knows the 36 rule IDs (S1–S20, P1–P16) and the six-step procedure, and has opened **one or two** reference files because `SKILL.md` or `scripts/detect_stack.py` told it to. It will read the file top to bottom once, then write code. So a reference file must:

- be **self-contained** — never rely on another reference having been read;
- be **a lookup, not an essay** — tables for "need → exact API", rules as short imperatives, checklists at the end;
- give **exact names** — the real function, flag, package, config key; a small model cannot recover the right API from a vague hint and will invent one;
- make **conditions observable** — "if the handler is `async`", "if the value comes from the request", never "when appropriate" or "consider";
- say **why** in one clause — a reason generalizes to cases the file does not list.

## Style

- English, imperative, concrete. No filler, no history, no marketing. Thai appears only in `SKILL.md`'s description and the READMEs.
- One rule = one or two sentences + (when a wrong form is common) one BAD/GOOD pair of **at most ~12 lines each**. Mark them with a first-line comment `BAD:` / `GOOD:` saying what is wrong / right. One excellent pair beats three mediocre ones.
- Code must be correct, current and minimal: real APIs, compiles or parses in principle, no pseudo-APIs. A GOOD example that is itself insecure or slow is the worst defect a file can have — check every one against the 36 rules.
- Fence tags: the real language (`python`, `ts`, `js`, `go`, `rust`, `php`, `java`, `kotlin`, `ruby`, `csharp`, `swift`, `c`, `cpp`, `dart`, `elixir`, `bash`, `sql`, `yaml`, `json`, `toml`, `text`). `scripts/check_snippets.py` *parses* every block where a local toolchain exists (it never runs them, so undefined names are fine). Write blocks that parse: complete statements, balanced braces, a BAD and a GOOD version may share one block. Only a block that truly cannot parse on its own (a lone clause, an elided body in a language with no placeholder syntax) gets `,ignore` after the tag (`java,ignore`) and is skipped.
- Cite rules by ID (`S8`, `P6`). Refer to other files by path from the skill root: `references/data-access.md`, `references/lang/go.md`.
- Length: language files 320–460 lines, topic files 250–460, `playbooks.md` up to 540. Never above the limit — cut the least valuable item instead. Files over 150 lines start with a table of contents.
- Durable over fashionable: prefer guidance that stays true for years. Version-specific facts live in one "Baseline" table per file with a checked date.
- Defensive content only. A payload string may appear when it is needed to explain a defence (`' OR 1=1--`, `=HYPERLINK(...)`, `http://169.254.169.254/`); no working exploit chains, no malware.

Calibration — this is the density to aim for:

````markdown
### S1 — SQL built from strings

Placeholders carry values; they cannot carry identifiers. Sort columns and directions come from a fixed map.

```python
# BAD: the value and the sort column are both spliced into the SQL text
cur.execute(f"SELECT id, total_cents FROM orders WHERE status = '{status}' ORDER BY {sort}")

# GOOD: the value is bound; the column comes from an allowlist (unknown key -> 400)
SORTS = {"created": "created_at", "total": "total_cents"}
column = SORTS[sort_key]
cur.execute(
    f"SELECT id, total_cents FROM orders WHERE status = %s ORDER BY {column} DESC LIMIT %s",
    (status, limit),
)
```
````

## Who owns what

Each topic has one owner file. Every other file gives it one or two sentences and a pointer. Language files own *the exact APIs and idioms of that language*; topic files own *the concept and the decision*.

| Topic | Owner |
|---|---|
| Definitions of S1–S20, threat sketch, severity guide | `references/security.md` |
| Sessions, cookies, JWT, OAuth / OIDC, API keys, MFA / passkeys, password hashing parameters, reset / invite / OTP flows, RBAC / ABAC, tenant model | `references/auth-identity.md` |
| Definitions of P1–P16, measuring method, complexity, memory, caching patterns, capacity arithmetic | `references/performance.md` |
| Transactions and isolation, locks, idempotency keys, queues / outbox, retries and backoff, circuit breakers, backpressure, rate-limit algorithms, cancellation and shutdown | `references/concurrency-resilience.md` |
| Query building, ORM loading, indexes and query plans, pagination, schema types, migrations, pools, tenant scoping in SQL, NoSQL and Redis notes | `references/data-access.md` |
| The request / response contract: validation, status codes, error format, sort / filter / page parameters, CORS and security headers, HTTP caching, uploads and downloads, webhooks, GraphQL, gRPC, WebSocket | `references/api-design.md` |
| Pattern catalog and how to choose | `references/architecture.md` |
| Folder trees, dependency rules, boundary-enforcement tools | `references/architecture-layouts.md` |
| Which framework / library per language and style; what to switch on when adopting one | `references/frameworks.md` |
| Browser and mobile security and performance | `references/client-side.md` |
| Dependencies, secrets management, containers, CI / CD, configuration, deployment, observability plumbing | `references/supply-chain-deploy.md` |
| Test types, fuzzing, static analysis, benchmarks, profilers, load tests, the evidence standard | `references/verification.md` |
| Review procedure, severity rubric, finding format | `references/review-checklist.md` |
| LLM and agent features | `references/llm-apps.md` |
| Per-feature definition-of-done lists (requirements only, with rule IDs and owner-file pointers) | `references/playbooks.md` |
| Exact APIs, idioms, tools, frameworks and layouts of one language | `references/lang/<language>.md` |

## Language file template

Fixed section order, so a reader who has seen one file can navigate any other.

1. `# <Language> — secure and fast` · two lines on when to read it · **Baseline** table (checked `YYYY-MM`): language / runtime versions (current stable, supported LTS lines, what is end-of-life), package manager, formatter, linter / static analysis, type checker, test runner, dependency audit, profiler, benchmark tool. End the table with: "The project's manifest decides; this table only tells you what is current."
2. `## Orient` — files that identify the stack and where versions are pinned; the commands this ecosystem uses to build, test, lint and audit.
3. `## Security rules in <Language>` — a table with one row per relevant S rule: `ID | Use | Never` with exact API names. Then `###` subsections with BAD/GOOD pairs for the 7–10 traps that actually bite in this language (always SQL and command injection, deserialization / parsers, paths and files, HTTP client / SSRF, password hashing + tokens + constant-time compare, output escaping in the main template engine, and the language's own footguns).
4. `## Performance rules in <Language>` — a table with one row per relevant P rule: `ID | Do | Avoid`. Then subsections with BAD/GOOD pairs for the 6–9 traps that matter: the runtime's execution model, allocation and collections, strings, I/O and async, the dominant ORM's N+1 and bulk idioms, serialization, build and runtime flags. Include the exact profiler and benchmark commands.
5. `## Concurrency model` — what runs in parallel, what is safe to share, cancellation, pools, the classic deadlocks and races of this runtime.
6. `## Errors and resources` — idiomatic error handling and cleanup; what must never be swallowed.
7. `## Frameworks and architecture fit` — a table of mainstream frameworks grouped by style (full-stack MVC · minimal / micro · structured with DI, Clean-friendly · high-performance · other) with "pick when"; companion libraries (database / ORM, validation, auth, jobs, HTTP client, testing); "switch on / watch out" for the two or three dominant frameworks; one short folder tree for MVC or layered and one for Clean / Hexagonal in this language's idiom.
8. `## Verify` — exact commands: format, lint, type-check, test, coverage, dependency audit, static security analysis, benchmark, profile; what a passing result looks like.
9. `## Checklist` — 10–12 verifiable statements.

## Topic file template

`# Title` · "Read this when" (two lines) · table of contents · then one section per rule or decision: the rule (with ID) → why in one line → how (steps or a table) → one BAD/GOOD pair in the single most illustrative language (do not repeat it in five languages — point to the language files for exact APIs) → "Verify" (how to test or prove it). End with `## Checklist`.

## Fact-checking protocol

The model writing a file was trained months before the file is read. Before asserting any of the following, verify it against a primary source and drop or soften what cannot be verified:

1. Current stable and supported versions of a language, runtime or framework — `curl -s https://endoflife.date/api/<product>.json`, the project's release page, or the registry (`npm view <pkg> version`, `https://pypi.org/pypi/<pkg>/json`, `https://crates.io/api/v1/crates/<crate>`, `https://rubygems.org/api/v1/gems/<gem>.json`, `https://repo.packagist.org/p2/<vendor>/<pkg>.json`, `https://proxy.golang.org/<module>/@latest`, `https://pub.dev/api/packages/<pkg>`, `https://hex.pm/api/packages/<pkg>`, Maven Central and NuGet search).
2. Every API in a GOOD example and in the S / P tables: it exists under that name, is not deprecated, and behaves as claimed. Run it locally when a toolchain is available.
3. Defaults ("on by default since N"), status ("unmaintained", "deprecated", "licence changed") and numbers (limits, costs).

Never invent a URL, a version or a package name. "Checked 2026-12" on a baseline table is a promise that someone looked.

## Maintenance commands

```bash
python3 scripts/check_skill.py          # links resolve, rule IDs valid, sections present, length limits
python3 scripts/check_snippets.py       # syntax-check code blocks where a local toolchain exists
python3 scripts/self_check.py --self-test   # every tripwire fires on its bad sample and stays quiet on the good one
python3 scripts/detect_stack.py --self-test
```

Run all four after any edit. When a language or framework ships a new major version, update that file's Baseline table (and date) first, then walk its tables for APIs the release changed.

What the four catch that is easy to miss:

- **Renaming, adding or removing a reference file** means three edits: the file, the Reference map at the end of `SKILL.md`, and the `TOPICS` / `LANG_REFS` tables in `scripts/detect_stack.py`. Its self-test fails when it can print a path the Reference map does not list.
- **`check_skill.py` warns about stray files** (`.DS_Store`, `__pycache__`, editor backups, build output). Delete them before a commit; they ship with the skill otherwise.
- **`check_snippets.py` only parses what this machine can parse.** Java blocks need JDK 21 or newer (an older JDK is not used at all); Kotlin, C#, Dart, Elixir and SQL blocks get a lexical check only. Read the `skip` column before calling the snippets verified.
- **A new tripwire** goes into the pack for its language with a bad and a good sample (`scripts/tripwires/README.md`). The engine refuses a pattern that can backtrack catastrophically; rewrite the pattern, do not raise the limit.

## The description

The `description` line in `SKILL.md` decides when the skill loads. It is written to trigger on work that touches a risk trigger, on reviews and on architecture questions, and to stay out of ordinary changes, where the evals showed no gain in quality. When you edit it:

- **Name what the work touches, in the words a request would use.** In live sessions the wording that opens with a list of languages was called for 29% (Haiku) and 36% (Sonnet) of the requests that should trigger; the current wording, which lists routes, webhooks, login, money, uploads and the rest, reached 52% and 81%. Neither was called for ordinary requests.
- **Measure in live sessions.** Make a scratch copy of a small project, give it a stub `.claude/skills/code-mastery/SKILL.md` that carries only the frontmatter under test, and run each sample request with `claude -p "<request>" --model <haiku|sonnet> --output-format stream-json --verbose --setting-sources project --strict-mcp-config --no-session-persistence`. Read the stream and stop the process when the session calls a `Skill`, starts an edit, or answers; count the runs whose first skill call is `code-mastery`. Use requests that should and should not trigger, include some whose risk is not named (an admin search box, a data export), and run each at least three times. The `run_eval.py` script of the skill-creator skill takes a similar approach.
- **Do not trust a stated choice.** Asking a model which skill it would pick from a list gave 42 of 42 for both wordings; the live rates were 29% to 81%.
- **Keep the scope in the first 30 characters.** A session with many skills installed may show a shortened list. `Security, speed and architecture`, or words that do the same job, stay at the very start. This case has not been measured in live sessions.
- The line must stay a single plain YAML value of at most 1024 characters, without `: `, ` #` or angle brackets; `check_skill.py` enforces this.

## Evals

`evals/` holds thirteen cases across languages (the layout `claude plugin eval` reads). Ten are full-path cases: each touches a risk trigger, or is a review or an architecture question. Three are tagged `light` in `case.yaml`: ordinary changes that touch no risk trigger (a bug fix, a field added to an existing endpoint, a command-line option). Each was run on Haiku and Sonnet with and without the skill while the skill was written; rerun them after a substantial edit and compare against the previous pass rates. A change that helps one case and hurts two is a regression.

The two groups measure different things:

- **Full-path cases measure quality.** The skill is there to raise their pass rate.
- **Light cases measure cost.** Both models pass nearly every assertion with and without the skill, so the pass rate only shows that the light path did not break anything. Compare tokens, tool calls and the length of the report against a run without the skill and a run with the previous version.

After a change to the sizing table, the risk triggers or the light path, rerun the three light cases and at least two full-path cases, then read the transcripts: a light case that opened a reference file up front, or a full-path case that skipped the language file, the playbook or the gate, means the sizing wording moved the wrong work.

Two things that make a run worthless, both seen while the skill was written:

- **Every attempt starts from a copy of the case's `files/` folder.** Check that the copy is in place before the run. An attempt that starts in an empty folder builds something from scratch, and its score says nothing about the case.
- **Read what the grader says the skill caused**, not only the pass counts. The first full run scored well while the skill was telling models to send a header that broke the form it protected, and to fill reports with rule IDs the reader had never seen.
