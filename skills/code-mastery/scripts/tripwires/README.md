# Tripwire pack contract

One file per pack: `tripwires/NAME.py`, Python 3.8+, standard library only, defining `RULES`, a list of
dicts. The engine loads it with `runpy.run_path`; packs cannot import each other. A pack never reads
files, the network or the inspected project: it only looks at the `ctx` it is given.

Precision over recall. `fix` = wrong in application code at least 9 times in 10. `check` = worth a
second look at least 6 times in 10. A shape that cannot reach that bar is left out.

## Add a rule

1. Write the `good` samples first: the nearest safe look-alikes. Then the `bad` ones.
2. Look for the same problem in the other packs (`--list-rules`) and reuse its message and level.
3. Pick one matcher, the simplest that works. Name the rule `<language>-<problem>`.
4. Run `--self-test --pack NAME`, then scan real projects and read the hits. A false positive becomes
   a `good` sample; a rule that stays below its bar is demoted or deleted.
5. Run the full `--self-test`.

## Fields

Exactly one matcher (`pattern`, `multiline`, `call`, `check`). An unknown field is an error.

| Field | Meaning |
|---|---|
| `id` * | Unique slug over all packs: `py-sql-fstring`. |
| `rule` * | Canonical ID `S1`..`S20`, `P1`..`P16`, with the meaning it has in SKILL.md. |
| `level` * | `"fix"` or `"check"`. |
| `langs` * | List of language keys. `any` = every scanned text file. |
| `pattern` | Regex, searched on each line of the view. One finding per line. |
| `multiline` | Regex, searched in the whole view with `re.M`. Bound every gap: `[\s\S]{0,400}?`. Reported where the match starts. |
| `call` | Dict: `callee` (regex for the text just before `(`), `args_match` (must match), `args_missing` (must not match), `max_chars` (default 4000). |
| `check` | Function `check(ctx)` that yields `(line, message_or_None)`; line 0 = the whole file. |
| `view` | `"code"` (default), `"nostr"` or `"raw"`: what the matcher and `unless` see. |
| `flags` | `"i"`: case-insensitive, for every regex of the rule. |
| `paths` | Regex on the relative path (`/` separators). |
| `requires`, `excludes` | Regex (`re.M`, code view) that must / must not match somewhere in the file. |
| `unless` | Regex that drops a finding. Searched in the whole matched line (`pattern`, `check`), in the matched text (`multiline`), in `callee(arguments)` (`call`). |
| `unless_near` | `(regex, n)`, n = 0-200: the same, on the lines from n above to n below. |
| `embedded` | `True` (rules with `shell` in `langs`): also run on Dockerfile `RUN` lines and on `run:` steps of GitHub workflows. |
| `in_tests` | `True`: findings in test code count too. Default: listed under IN TESTS only. |
| `max_per_file` | 1-1000, default 10. What is left out is announced. |
| `mask_excerpt` | `True`: never print the matched text. Set it on every rule that finds secrets. |
| `message` * | At most 110 characters: what is wrong. True of every hit. |
| `fix` * | At most 160 characters: what to write instead, with the exact API. |
| `ref` * | One of the 29 reference paths of SKILL.md, e.g. `references/lang/python.md`. |
| `bad`, `good` * | At least 2 samples each: a text, or `("Dockerfile", text)` to give one sample its own file name. |
| `sample_name` | File name for the samples, when `paths` or the name decides. |

`*` = required. Language keys: python, javascript, typescript, vue, svelte, go, rust, php, ruby, erb,
java, kotlin, csharp, razor, swift, c, cpp, dart, elixir, heex, shell, sql, dockerfile, yaml, json, toml,
terraform, env, xml, html, ini, makefile, gradle, any. A file has one key: script code in `.vue` needs
`["javascript", "typescript", "vue"]`; a `.h` file is `c`. CMake files are `makefile`; `.npmrc`,
`.yarnrc`, `pip.conf` and `requirements*.txt` are `ini`.

## The three views

Same lines and columns in each, so an offset or a line number is valid in all of them.

- `raw`: the file as it is (CRLF read as LF, lines cut at 4000 characters).
- `code`: comments are spaces.
- `nostr`: the inside of string literals is spaces too. The quotes stay, and interpolated code stays:
  `f"  {name} "`, `` ` ${id} ` ``, `"  #{x} "`, `$name` in Dart and Kotlin. In PHP and shell strings
  `$name` is blanked: use `code` there. Blade text is not blanked.

## The ctx object

- `ctx.path`, `ctx.rel` (relative POSIX path), `ctx.lang` (one key, or None).
- `ctx.text` / `lines`, `ctx.code` / `code_lines`, `ctx.nostr` / `nostr_lines`. Line n is `lines[n - 1]`.
- `ctx.tracked`: True when git holds the file or would add it, False when git ignores it, None when
  unknown. Set for `.env` files and key stores only. A key store (`.jks`, `.p12`, `.pfx`, `.keystore`)
  is seen by its name: its text is empty.
- `ctx.calls(callee_regex, view="code")` yields `(line, callee_text, args_text)`, over many lines and
  nested. Definitions and unclosed calls are skipped. Anchor the callee: `(?<![\w.])run`.
- `ctx.call_spans(callee_regex)` yields `(start, open, close)`: offsets of the callee and both brackets.
- `ctx.block_after(line)` returns `(first, last)`, 1-based and inclusive, or None. Brace languages: from
  the line of `{` to the line of its `}`. Indentation languages: the deeper lines below the header.
- `ctx.grep(rx, view="code")` yields `(line, match)`; `ctx.has(regex, view="code")` is True on any
  match; `ctx.may_match(rx, view="code")` is False when the compiled regex cannot match (cheap: ask
  before a loop over the lines); `ctx.line_of(offset)`.

## Speed

- A regex with a repeated group that can match the same text in two ways is refused: `(a+)+`,
  `(\s*\w*)*`. Two unbounded gaps next to each other and a word without a left edge are slow too:
  write `(?<![\w.])[\w.]+\s*=`.
- The self-test runs every regex, matcher and module-level regex on hostile input, in CPU seconds:
  0.25 for a regex, 1 for a helper regex, 0.5 for a matcher on 4000 characters, 1 on 60 KB.
- Regexes of a rule are compiled with `re.M`: use `\A` for "start of the arguments", not `^`. Helper
  regexes are timed with `finditer`: anchor one that you only use with `match` with `\A`.
- In a scan, a rule that raises or uses more than 3 CPU seconds on a file is reported as a Note; after
  three such files it is switched off. From 200 files up the files are shared among processes: a
  `check` function must not keep state between files.

## What the engine does with a hit

- Same line and same canonical rule: a language pack beats `any`, then `fix` beats `check`.
- `--changed` reports a hit when a line between its start and its end was changed. A `check` hit covers
  the yielded line only: yield the line that carries the defect.
- Skipped: vendored and generated directories, lockfiles, minified files, known browser libraries,
  logs, `.claude/worktrees` and `.worktrees`. A file named on the command line is not skipped by path.
- Test code is decided by the path (`tests/`, `test_x.py`, `x.spec.ts` ...).
- Suppression: `code-mastery: ignore[S1,py-os-system] reason` in a comment on the reported line, or
  alone on the line above. The reason needs 3 non-space characters.

## Test

    python3 scripts/self_check.py --self-test --pack NAME     (one pack, under 10 seconds)
    python3 scripts/self_check.py --self-test                 (engine and all packs)
    python3 scripts/self_check.py --pack NAME PATH            (read the hits on real code)

A failure names the pack, the rule, the field or sample number and what was expected. Samples are never
executed. In a scan a broken pack is listed under PACK ERRORS and the others still run.

## Example

```python
REF = "references/lang/python.md"
RULES = [
    {
        "id": "demo-requests-no-timeout", "rule": "P11", "level": "fix", "langs": ["python"],
        "call": {"callee": r"\brequests\.(?:get|post)", "args_missing": r"\btimeout\s*="},
        "requires": r"^\s*import requests\b",
        "unless": r"\(\s*\*\*|,\s*\*\*",
        "message": "requests call without timeout=: it waits forever when the server stalls",
        "fix": "requests.get(url, timeout=(3.05, 10))", "ref": REF,
        "bad": ["import requests\nr = requests.get(url)\n", "import requests\nr = requests.post(\n    url,\n)\n"],
        "good": ["import requests\nr = requests.get(url, timeout=5)\n", "import requests\nr = requests.get(url, **kw)\n"],
    },
]
```
