# Shell — secure and fast

Read this when you write or change a Bash or POSIX `sh` script, or a shell fragment inside a `Dockerfile` (`RUN`), a `Makefile` recipe or a CI workflow (`run:`). PowerShell has a short note under "Structure and tooling".

**First rule: shell is for gluing programs together.** Write the task in Python, Go or another real language instead when any of these is true: it needs data structures (records, nested lists, maps of maps); it does arithmetic on untrusted input; it handles JSON beyond one `jq` call, or parses CSV, YAML, XML or HTML; or it grows past about 100 lines. Shell has no types and weak error propagation, and every expansion is an injection point; past that size the rules below cannot be enforced by reading.

## Contents

- [Orient](#orient)
- [Security rules in Shell](#security-rules-in-shell): strict mode · quoting and filenames · eval and nested interpreters · JSON and SQL · validation · temp files and locks · secrets · downloads · destructive commands · CI, Dockerfile, Makefile · portability
- [Performance rules in Shell](#performance-rules-in-shell): forks and awk · sets and joins · bounded parallelism · pipelines · timing
- [Concurrency model](#concurrency-model) · [Errors and resources](#errors-and-resources) · [Structure and tooling](#structure-and-tooling) · [Verify](#verify) · [Checklist](#checklist)

**Baseline** (checked 2026-12)

| Item | Current | What it means for you |
|---|---|---|
| Bash | 5.3 (released 2025-07, patch level 5.3.20) | Linux images ship 5.2 or 5.3. Version gates used below: 4.0 `mapfile`, `declare -A`, `${v^^}`; 4.2 `lastpipe`; 4.3 `wait -n`, `declare -n`; 4.4 `inherit_errexit`, `${v@Q}`; 5.0 `$EPOCHREALTIME` (the profiler, see "Timing and profiling") |
| macOS | `/bin/bash` is 3.2.57; `/bin/sh` is that Bash in POSIX mode; the interactive default is zsh (5.9) | `#!/bin/bash` gets 3.2 forever. Userland is BSD: `sed -i` needs a suffix argument, no `date -d`, no `grep -P`, no `flock`; macOS 27 has `timeout` and `sha256sum`; older releases may not |
| POSIX `sh` | POSIX.1-2024 adds `set -o pipefail`, `read -d`, `find -print0`, `xargs -0`, `$'…'` | Not everywhere yet: dash (`/bin/sh` on Debian and Ubuntu) accepts `set -o pipefail` only from 0.5.13; Debian 13 and Ubuntu 24.04 ship 0.5.12, which exits with "Illegal option". busybox `sh` (Alpine) accepts it. `local` and `[[ ]]` are still not POSIX |
| Linter | ShellCheck 0.12.0 | `hadolint` 2.17 has it built in (Dockerfile `RUN`); `actionlint` 1.7 runs it on workflow `run:` steps only when the `shellcheck` binary is on `PATH` |
| Formatter | shfmt 3.15.0 | Reads `.editorconfig`, but ignores it as soon as one formatting flag such as `-i 2` is given |
| Test runner | bats-core 1.14.0 | Helper libraries: `bats-support`, `bats-assert`, `bats-file` |
| Benchmark, JSON | hyperfine 2.0.0 · jq 1.8.2 | hyperfine 2.x runs commands **without** a shell by default; add `-S` for pipes or shell syntax (1.x used `sh -c` by default) |
| GNU Make | 4.4.1 | macOS `/usr/bin/make` is 3.81: it ignores `.ONESHELL` and `.SHELLFLAGS` (added in 3.82) |
| Task runners | just 1.60.0 · Task 3.55.0 | See "Task runners" for when each fits |
| PowerShell | 7.7 current, 7.6 LTS · PSScriptAnalyzer 1.25.0 | 7.4 and 7.5 reached end of life on 2026-11-10. Lint: `Invoke-ScriptAnalyzer -Path . -Recurse` |
| Dependency audit | none exists for shell | Pin tool versions in the CI image and verify every download by checksum (S17) |

The project's manifest decides; this table only tells you what is current.

## Orient

- **Which shell runs the code?** Read the shebang. `#!/bin/sh` means POSIX only: no arrays, no `[[ ]]`, no `<<<`, no `<( )`. `#!/usr/bin/env bash` means Bash; then find the oldest Bash it must run on (a macOS developer machine means 3.2 unless Homebrew Bash is installed).
- **Fragments have no shebang.** Dockerfile `RUN` runs `/bin/sh -c` (dash on Debian and Ubuntu, busybox on Alpine). A Makefile recipe runs each line in its own `/bin/sh -c`. A GitHub Actions `run:` step runs `bash -e {0}` when `shell:` is absent (no pipefail) and `bash --noprofile --norc -eo pipefail {0}` when `shell: bash` is written.
- **Files to look for:** `.shellcheckrc`, `.editorconfig`, `test/*.bats`, `Makefile`, `justfile`, `Taskfile.yml`, `.github/workflows/*.yml`, `Dockerfile`.
- **Commands:** `bash -n file` (syntax), `shellcheck file`, `shfmt -d .`, `bats test/`. Probe first: `bash --version; command -v shellcheck shfmt bats jq`.

## Security rules in Shell

S7–S9, S12, S15 and S18 have no shell-specific form: a script that needs sessions, per-object permissions or password storage is in the wrong language (first rule).

| ID | Use | Never |
|---|---|---|
| S1 | An array for every argument list: `cmd=(rsync -a -- "$src" "$dst"); "${cmd[@]}"`. Data reaches a nested interpreter as an argument or environment variable: `sh -c 'gzip -- "$1"' sh "$f"`, `find … -exec sh -c '…' sh {} +`, awk `ENVIRON["x"]`, `jq --arg`. Dispatch on input with `case`. `printf -v "$name"`, `${!name}` or `declare -n` only after `name` matched `^[A-Za-z_][A-Za-z0-9_]*$` | `eval`; `sh -c "… $var …"`; `ssh host "cmd $var"`; `find -exec sh -c "… {} …"`; `sed "s/$a/$b/"`; an awk program built in double quotes; `xargs` without `-0`; `source` of a file another user can write |
| S2 | Anchored allowlists: `case` patterns or `[[ $v =~ $re ]]`; a digits-only `case` check before any arithmetic; a length cap with `${#v}`; `getopts` for options | Unvalidated strings in `(( ))`, `$(( ))`, `[[ -eq ]]`, `let`, `declare -i` or an array subscript: Bash evaluates them as expressions and runs `$(…)` found inside. The same happens to an unvalidated variable *name* in `read "$name"` or `unset "$name"` |
| S3 | `printf '%s\n' "$v"`; `printf '%q'` or `${v@Q}` when Bash will re-parse the text; `jq -n --arg` to emit JSON; `jq -r '@sh'`, `'@uri'`, `'@csv'` to encode output | `echo "$v"` (a value of `-n` or `-e`, or one with backslashes, changes the output); a variable as the `printf` format; JSON, YAML, SQL or HTML built by concatenation |
| S4 | `jq` for JSON (`jq -e` fails on `null` or `false`); config read as `KEY=value` lines with `while IFS='=' read -r key value` and a `case` allowlist of keys | `source` or `eval` to load config or `.env` files from outside the repo; JSON, YAML or CSV parsed with `grep`, `sed`, `cut` |
| S5 | `--` before operands, or a `./` prefix; globs written `./*.log`; `find -print0` with `xargs -0` or `read -r -d ''`; `mktemp` and `mktemp -d`; `umask 077`; `chmod 600` for secrets; `"${dir:?}"` in every `rm -rf`; `cd -- "$d" \|\| exit`; containment by `cd -- "$p" && pwd -P` then a prefix `case` | Parsing `ls`; `for f in $(find …)`; fixed names in `/tmp` such as `/tmp/out.$$`; `chmod 777`; unchecked `cd`; `rm -rf "$dir/"*` |
| S6 | `curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 --connect-timeout 10 --max-time 60 --max-filesize 10485760` (before curl 8.4.0 the size cap works only when the server declares the length); the host comes from a `case` allowlist | `curl -k` / `--insecure`; `wget --no-check-certificate`; a URL whose host comes from input; `--location` without `--proto '=https'` (a redirect may leave HTTPS) |
| S10 | `sha256sum -c` (older macOS: `shasum -a 256 -c`); `gpg --verify file.sig file`; `openssl rand -hex 32` for tokens | `$RANDOM` for anything unguessable (15 bits); `md5sum` or `sha1sum` for integrity; `--insecure` |
| S11 | Secrets read from a file or stdin: `token=$(< "$TOKEN_FILE")`; passed on stdin or in a file: `docker login --password-stdin`, `curl --header @"$hdr_file"`; `VAR=value cmd` to scope a secret to one child; `{ set +x; } 2>/dev/null` before touching one; Docker `RUN --mount=type=secret` | A secret in argv (`curl -u "u:$PW"`, `mysql -p"$PW"`, `--token "$T"`): any user sees it in `ps`. `set -x` over secrets; `ARG` or `ENV` secrets; `export` of a secret for the whole script; printing one to a CI log |
| S13 | `timeout 30 cmd` (check `command -v timeout`); `curl --max-time`; `xargs -P "$jobs"`; `head -c` to cap input; retry loops with a counter and `sleep` | `cmd &` in an unbounded loop; `while ! cmd; do :; done`; reading an untrusted file whole into a variable |
| S14 | `flock -n 9` on a file descriptor (Linux), or `mkdir -- "$lockdir"` (atomic and portable; macOS has no `flock`); publish by `mktemp` in the destination directory then `mv -f`; `set -C` (noclobber) to create exclusively | Check-then-create (`[ -e "$f" ] \|\| touch "$f"`); `sort f > f`; a PID file without a lock |
| S16 | `set -euo pipefail` plus an explicit `\|\| die "…"` on every command that matters; messages to stderr; `exit 2` for usage errors; one `trap cleanup EXIT` | A blanket `\|\| true` or `2>/dev/null`; `set +e` for a whole script; `exit 0` after a failure; secrets or full command lines in error messages |
| S17 | Download to a file, verify checksum or signature, then run; pinned versions; Dockerfile `ADD --checksum=sha256:… URL dest`; `command -v tool` checks at start | `curl … \| sh`, `curl … \| sudo bash`, `wget -O- … \| sh`; installers fetched from a moving `latest` URL |
| S19 | In cron, root and sudo scripts: `PATH=/usr/sbin:/usr/bin:/sbin:/bin; export PATH` and `unset -v CDPATH BASH_ENV ENV GLOBIGNORE`; `sudo -- /usr/bin/systemctl restart app` backed by a sudoers line naming that exact command; scripts and their directories writable by the owner only | The setuid bit on a script; `sudo bash` on a script in a group- or world-writable directory; `sudo` with a command string from input; `.` or a relative directory in `PATH` |
| S20 | Show a model-generated command to the user, or run only commands from a fixed `case` allowlist with array arguments | Piping LLM output into `bash`, `sh -c` or `eval` |

### Strict mode is a net, not error handling (S16)

Bash scripts start with `set -euo pipefail` and `shopt -s inherit_errexit 2>/dev/null || true` (Bash 4.4+; harmless on 3.2; without it `v=$(false; echo hi)` succeeds). In `#!/bin/sh` write `set -eu`: dash before 0.5.13 has no pipefail. Keep the default `IFS` and set it per command (`IFS= read -r line`): a global `IFS=$'\n\t'` does not replace quoting.

| Option | Effect | Where it does not protect you |
|---|---|---|
| `-e` errexit | Exit when a command fails | Off inside `if` / `while` / `until` conditions, after `!`, and left of `&&` / `\|\|`, including the whole body of a function called there. `local v=$(cmd)` and `export v=$(cmd)` return 0: write `local v; v=$(cmd) \|\| return 1`. A failure inside an argument, `echo "$(cmd)"`, is ignored. In Bash 4 and 5, `((i++))` exits the script when `i` was 0 |
| `-u` nounset | Expanding an unset variable is an error | An empty value passes: use `"${v:?message}"`. Optional arguments need `"${1:-}"`. Before Bash 4.4, `"${arr[@]}"` on an empty array is an error: write `${arr[@]+"${arr[@]}"}` |
| `-o pipefail` | A pipeline fails when any stage fails | `cmd \| head -n 1` and `cmd \| grep -q x` end with status 141 when the reader exits first: use `grep -q x < <(cmd)` or capture the output first |

```bash
# BAD: set -e does not stop this
build() { make all; cp out/app "$dest"; }      # make fails, cp still runs when called as below
if build; then echo "built"; fi                # -e is off for the whole function body

# GOOD: every command whose failure matters is checked where it runs (die is used in every example below)
die() { printf '%s: %s\n' "${0##*/}" "$*" >&2; exit 1; }
build() { make all || return 1; cp -- out/app "$dest" || return 1; }
build || die "build failed"
```

### Quoting, arrays and hostile filenames (S1, S5)

An unquoted expansion is split on `IFS` and then every word is expanded as a glob. Quote all of them: `"$var"`, `"$(cmd)"`, `"${arr[@]}"`, `"$@"`. A string cannot hold a list of arguments; an array can. In `#!/bin/sh` the only array is the positional list: `set -- "$a" "$b"; cmd "$@"`. A filename may contain anything except `/` and NUL, so NUL is the only safe delimiter.

```bash
# BAD: every expansion splits and globs; a file named "-rf" or "*" becomes an option or a list
opts="--exclude *.tmp --verbose"
rsync $opts $src $dest
for f in $(find "$dir" -name '*.bak'); do mv $f $archive; done

# GOOD: an array for the argument list, a NUL-delimited stream for names, -- before operands
opts=(--exclude '*.tmp' --verbose)
rsync "${opts[@]}" -- "$src" "$dest"
while IFS= read -r -d '' f; do
  mv -- "$f" "$archive"/
done < <(find "${dir:?}" -type f -name '*.bak' -print0)
```

- Option injection: a value that starts with `-` is read as an option. Put `--` before the first operand (`chmod -- 644 "$f"`: BSD `chmod 644 -- "$f"` fails); for tools that ignore `--`, prefix the path: `case $f in -*) f=./$f ;; esac`. Write globs as `./*.txt`, never `*.txt`.
- One directory needs only a glob: `shopt -s nullglob; for f in "${dir:?}"/*.bak; do …`. `nullglob` gives zero iterations on no match, `failglob` an error; `#!/bin/sh` has neither, so start the body with `[ -e "$f" ] || continue`.
- Read lines with `while IFS= read -r line || [ -n "$line" ]; do … done < "$file"`: `IFS=` keeps leading spaces, `-r` keeps backslashes, and the `||` part keeps a last line that has no newline.
- Quote the right-hand side of `==` inside `[[ ]]`: in `[[ $given == $expected ]]` the right side is a glob pattern, so an `expected` of `*` matches everything.

### Never `eval`; data never becomes program text (S1)

```bash
# BAD: each line hands a variable to a second parser (a shell, the remote shell, awk)
eval "$cmd $args"
ssh "$host" "systemctl restart $svc"
find . -name '*.log' -exec sh -c "gzip {}" \;
awk "/$needle/ {print \$1}" "$file"

# GOOD: data travels as arguments or environment; the program text is a constant in single quotes
case $svc in api|worker|web) ;; *) die "unknown service" ;; esac     # allowlist first
printf -v remote_cmd 'systemctl restart -- %q' "$svc"                 # %q: the remote shell re-parses it
ssh -o BatchMode=yes -o ConnectTimeout=10 -- "$host" "$remote_cmd" < /dev/null
find . -type f -name '*.log' -exec sh -c 'for f do gzip -- "$f"; done' sh {} +
needle=$needle awk 'index($0, ENVIRON["needle"]) { print $1 }' < "$file"   # < : awk reads an operand like a=b as an assignment
```

- `ssh` joins its arguments with spaces and the remote login shell parses the result again, so an array does not survive it. `%q` and `${v@Q}` produce Bash quoting: validate with an allowlist as well.
- `awk -v name="$v"` processes backslash escapes (`C:\new` arrives with a newline). Use `ENVIRON["name"]` for arbitrary data. `sed` has no data channel at all: build a `sed` program only from constants or from values that passed a `case` allowlist.

### JSON and SQL (S1, S3)

```bash
# BAD: a quote or backslash in $name or $email breaks out of the string
body="{\"name\": \"$name\", \"age\": $age}"
psql -c "SELECT id FROM users WHERE email = '$email'"

# GOOD: jq builds the JSON; psql quotes :'email' as a literal (stdin or -f only; -c does not expand it)
case $age in ''|*[!0-9]*) die "age must be an integer" ;; esac
body=$(jq -n --arg name "$name" --argjson age "$age" '{name: $name, age: $age}') || die "cannot build JSON"
psql -X -v ON_ERROR_STOP=1 -v email="$email" <<'SQL'
SELECT id FROM users WHERE email = :'email';
SQL
```

Send it with `curl --data-binary @- … <<<"$body"`. `--arg` always makes a JSON string; `--argjson` requires valid JSON and fails otherwise. psql's `:'name'` is client-side quoting, not a bound parameter: anything beyond one statement with one or two values belongs in a real language with bound parameters (`references/data-access.md`). Both tools receive these values in argv: pass a secret to `jq` through the environment and read it as `env.NAME`.

### Validate first; arithmetic runs code (S2)

```bash
# BAD: Bash evaluates the string as an expression; the input  a[$(id >&2)]  runs id
count=$1
total=$(( count * 2 ))

# GOOD: allowlist the shape, cap the length, then compute
case $count in ''|*[!0-9]*) die "count must be a non-negative integer" ;; esac
(( ${#count} <= 9 )) || die "count is too large"
total=$(( 10#$count * 2 ))           # 10# stops a leading zero from meaning octal
name_re='^[a-z][a-z0-9_-]{0,31}$'
[[ $name =~ $name_re ]] || die "invalid name"
```

`[ "$count" -gt 10 ]` (single brackets) does not evaluate expressions, but it prints an error and returns 2 on bad input: still validate. Keep the regex in a variable and leave `$name_re` unquoted; a quoted right-hand side of `=~` is matched as a literal string. Set `LC_ALL=C` before matching letter ranges: in a UTF-8 locale Bash 3.2 lets `B` match `[a-z]`.

### Temp files, cleanup and locks (S5, S14)

```bash
# BAD: predictable name in a shared directory (symlink attack), no cleanup, racy lock, half-written output
tmp=/tmp/report.$$
if [ ! -e /tmp/job.lock ]; then touch /tmp/job.lock; run_job > "$out_dir/report.txt"; fi

# GOOD: private names, one cleanup trap, an atomic lock, an atomic publish
umask 077
tmp='' lockdir=''
cleanup() {
  [[ -z $tmp ]] || rm -f -- "$tmp"
  [[ -z $lockdir ]] || rmdir -- "$lockdir"
}
trap cleanup EXIT
mkdir -- "$state_dir/job.lock" 2>/dev/null || die "locked: $state_dir/job.lock"
lockdir=$state_dir/job.lock                   # set after mkdir won: the loser must not remove the winner's lock
tmp=$(mktemp "$out_dir/.report.XXXXXX") || die "mktemp failed"
run_job > "$tmp" || die "job failed"
chmod -- 644 "$tmp"
mv -f -- "$tmp" "$out_dir/report.txt"         # same directory, so the rename is atomic
```

- On Linux prefer `exec 9> "$state_dir/job.lock"; flock -n 9 || die "locked"`: the kernel releases it even after `SIGKILL`, which leaves a `mkdir` lock behind for an operator to remove. Start background children with `9>&-`, or they keep the lock after the script ends.
- Bash runs the `EXIT` trap on `SIGINT` and `SIGTERM` too; dash does not. `trap 'exit 130' INT; trap 'exit 143' TERM` makes cleanup run in both. A second `trap … EXIT` replaces the first: keep one `cleanup` function.

### Secrets (S11)

```bash
# BAD: visible in `ps` to every local user, and in the CI log when `set -x` is on
curl -u "admin:$PASSWORD" "$url"

# GOOD: tracing off; the secret comes from a file and leaves in a 0600 file
{ set +x; } 2>/dev/null
umask 077
token=$(< "$TOKEN_FILE") || die "cannot read the token file"
hdr=$(mktemp) || die "mktemp failed"          # remove "$hdr" in cleanup()
printf 'Authorization: Bearer %s\n' "$token" > "$hdr"
curl --fail --silent --show-error --proto '=https' --max-time 30 --header @"$hdr" -- "$url"
```

`printf` and `echo` are builtins, so their arguments never reach the process list; an external command's arguments always do. An exported variable is inherited by every child process: prefer `TOKEN=$token cmd` for the one command that needs it. In GitHub Actions, map secrets through `env:` and mask derived values with `echo "::add-mask::$value"`.

### Download, verify, then run (S17, S6)

```bash
# BAD: curl -s https://example.com/install.sh | sh     (runs whatever the server or a cut transfer delivers)
# GOOD: pinned version, HTTPS only, bounded, checksum compared before anything executes
version=1.4.2
url="https://example.com/releases/v$version/tool-linux-amd64"
expected_sha256=$(< "$repo_root/checksums/tool-$version.sha256") || die "no pinned checksum"
curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
  --connect-timeout 10 --max-time 300 --retry 3 --output "$tmpdir/tool" -- "$url" || die "download failed"
printf '%s  %s\n' "$expected_sha256" "$tmpdir/tool" | sha256sum -c - >/dev/null || die "checksum mismatch"
install -m 0755 -- "$tmpdir/tool" "$bin_dir/tool"
```

The checksum must come from a different trust path than the file (committed to the repo, or a signed release note), not from the same directory listing at run time. `--retry` repeats only transient failures; keep it for idempotent GETs.

### Destructive commands (S5)

```bash
# BAD: with BUILD_DIR empty this is `rm -rf /*`
rm -rf "$BUILD_DIR/"*

# GOOD: :? aborts on unset or empty; both paths are resolved; the target must be strictly inside the base
base=$(cd -- "${WORKSPACE:?}" >/dev/null && pwd -P) || die "no workspace"
real=$(cd -- "${BUILD_DIR:?}" >/dev/null && pwd -P) || die "no build directory"
case $real/ in "$base"/?*/) ;; *) die "refusing to delete outside $base" ;; esac
rm -rf -- "${real:?}"/*
```

Guard the base as well: with an empty base the `case` pattern becomes `/?*/` and accepts every directory. `set -u` catches only unset, `"${v:?}"` catches unset and empty. After an unchecked `cd` that fails, the next command runs in the wrong directory: write `cd -- "$d" || die …` or `(cd -- "$d" && make)`; the `>/dev/null` is there because `cd` prints a path when `CDPATH` is set or the argument is `-`.

### Shell inside CI workflows, Dockerfiles and Makefiles (S1, S11)

All three paste text into a script **before** a shell parses it: `${{ … }}` in a workflow, `$(VAR)` in a Makefile, `{{var}}` in a justfile or Taskfile. Quotes around the paste do not help, because the value can contain the closing quote. Pass the value through the environment and expand it as a quoted shell variable. More in `references/supply-chain-deploy.md`.

```yaml
# BAD: the PR title is spliced into the script text; a title such as  "; id; "  runs as a command
- run: |
    echo "PR: ${{ github.event.pull_request.title }}"

# GOOD: the expression lands in env; the script sees only a quoted variable
- shell: bash                       # explicit: adds -o pipefail
  env:
    PR_TITLE: ${{ github.event.pull_request.title }}
  run: |
    printf 'PR: %s\n' "$PR_TITLE"
```

Attacker-controlled fields include `github.event.pull_request.title` and `.body`, `github.head_ref` (the branch name), `github.event.issue.title`, `github.event.comment.body`, commit messages and author names. Never write such a value to `$GITHUB_ENV` or `$GITHUB_OUTPUT` unvalidated: a newline in it defines extra variables.

- Dockerfile: put `SHELL ["/bin/bash", "-o", "pipefail", "-c"]` before the first `RUN` that has a pipe. An image without Bash (Alpine): `RUN set -o pipefail && …`.
- Dockerfile: one layer, `RUN apt-get update && apt-get install -y --no-install-recommends curl && rm -rf /var/lib/apt/lists/*`. A separate `update` layer goes stale in the cache.
- Dockerfile: never a secret in `ARG` or `ENV`: both stay readable in the image history. Use `RUN --mount=type=secret,id=npm_token,env=NPM_TOKEN npm ci`; `env=` needs `# syntax=docker/dockerfile:1` (1.10+) as the first line of the file.
- Makefile: start the file with `SHELL := bash`, `.SHELLFLAGS := -eu -o pipefail -c`, `.ONESHELL:` and `.DELETE_ON_ERROR:` (removes a half-written target when its recipe fails), and list every target that is not a file in `.PHONY:`.
- Makefile: without `.ONESHELL` (and always on macOS make 3.81, which ignores it and `.SHELLFLAGS`) every recipe line is a separate `/bin/sh -c`: `cd` and variables do not carry over, and there is no `-e` or pipefail. Write `cd infra && ./apply.sh` on one line; it is correct in both modes.
- Makefile: `$$` is a shell `$`; `$(TARGET_ENV)` would be pasted as text. A variable given on the command line (`make deploy TARGET_ENV=prod`) is also exported to the recipe: read it as `"$$TARGET_ENV"` and check it with a `case` allowlist.

### Portability pitfalls that become bugs

| Construct | Breaks on | Portable form |
|---|---|---|
| `[[ ]]`, arrays, `<<<`, `<( )`, `local`, `function f` under `#!/bin/sh` | dash (accepts only `local`); busybox `sh` accepts some of them, depending on its build | `[ ]` with every operand quoted, `case`, `set --` and `"$@"`; or change the shebang to Bash |
| `declare -A`, `mapfile`, `${v^^}`, `${v,,}`, `wait -n`, `declare -n`, `${v@Q}`, `lastpipe` | macOS Bash 3.2 | Gate at the top on the version the feature needs (see Baseline): `(( BASH_VERSINFO[0] * 100 + BASH_VERSINFO[1] >= 404 )) \|\| die "Bash 4.4+ required"`; or use `tr`, a `while read` loop, `xargs -P` |
| `sed -i 's/a/b/' f` | BSD `sed` (takes the script as the backup suffix) | `sed 's/a/b/' "$f" > "$tmp" && mv -f -- "$tmp" "$f"`, or `sed -i.bak` (works in both) |
| `date -d '…'`, `grep -P`, `readlink -f` | BSD `date`; BSD and busybox `grep`; macOS before 12.3 | Dates: parse in Python. Regex: `grep -E`. Paths: `cd -- "$d" && pwd -P` |
| `timeout`, `flock`, `sha256sum`, `nproc` | Missing on some macOS versions (`flock` and `nproc` on all) and on minimal images | Check at start: `command -v flock >/dev/null \|\| die "flock is required"` |

## Performance rules in Shell

| ID | Do | Avoid |
|---|---|---|
| P1 | `hyperfine --warmup 3`, `time`, an xtrace with timestamps: exact commands under "Timing and profiling" | "Faster" with no numbers; one cold-cache run |
| P2 | `sort` once, then `comm` or `join`; an awk hash (`seen[$0]++`); `grep -F -f patterns.txt file`; `declare -A` lookups (Bash 4.0+) | A loop inside a loop over two files; one `grep` per item (O(n·m) plus a process each) |
| P4 | Builtins and parameter expansion inside loops: `${p##*/}`, `${p%/*}`, `${f%.*}`, `${s//a/b}`, `$(( ))`, `[[ $s == *x* ]]`, `printf -v var`, `$(< file)` | `basename`, `dirname`, `cut`, `sed`, `expr`, `echo … \| tr` once per item; `$(cat file)`; `cat file \| cmd` |
| P5 | Streams: `producer \| awk … \| sort`; `mapfile -t lines < file` (Bash 4.0+) only for input with a known bound | `data=$(cat big.log)`; `for line in $(cat file)`; a `while read` loop over a large file (`read` is slow and the body usually forks) |
| P6 | One process for the whole input: a single `awk` or `jq` pass, `find … -exec cmd {} +`, `xargs -0 cmd` (many arguments per run), one `ssh` session that runs the whole batch | `find -exec cmd {} \;`; `grep … \| awk …` chains that one awk can do; starting `python3`, `node`, `jq`, `aws` or `kubectl` once per item (interpreter start-up every time) |
| P8 | One `curl` call with several URLs reuses the connection; `curl --parallel --parallel-max 4` for many downloads; `--compressed` | A new `curl` or `ssh` process per item |
| P9 | `xargs -0 -n 1 -P "$jobs"`; GNU `parallel -j "$jobs"`; `jobs=$(getconf _NPROCESSORS_ONLN)` | `cmd &` for every item; several jobs appending to one file |
| P11 | `timeout 30 cmd`; `curl --connect-timeout 10 --max-time 60 --retry 3 --retry-max-time 120`; `ssh -o ConnectTimeout=10 -o BatchMode=yes`; `read -t 5` | A network command with no time limit; `--retry-all-errors` on a POST |
| P12 | Run an expensive command once and keep the result (`now=$(date +%s)` before the loop); a cache file written with `mktemp` + `mv` | The same `git`, `kubectl` or `aws` query inside a loop |
| P13 | Stop early: `grep -q`, `grep -m 1`, awk `exit`; filter before sorting | `sort` before `grep`; reading a whole file to take the first match |
| P14 | `LC_ALL=C` in front of `sort`, `grep`, `awk`, `comm`, `join`: byte comparison, deterministic on every machine | Different locales for `sort` and for the `comm` or `join` that reads its output |

### Forks dominate: builtins, or one awk pass (P4, P5, P6)

Starting a process costs a millisecond or more; a builtin costs microseconds. Measured once on macOS with Bash 3.2: `basename` plus `expr` for 2 000 paths took 15 s, `${p##*/}` plus `$((n + 1))` 0.03 s. The two loops below on a 5 000-line log: BAD 40 s, GOOD under 0.02 s.

```bash
# BAD: several processes per line
while read -r line; do
  ip=$(echo "$line" | cut -d' ' -f1)
  echo "$line" | grep -q ' 500 ' && echo "$ip"
done < access.log | sort | uniq -c | sort -rn | head

# GOOD: one awk process filters, splits and counts; sort sees only the summary
awk '$9 == 500 { hits[$1]++ } END { for (ip in hits) print hits[ip], ip }' access.log |
  LC_ALL=C sort -rn | awk 'NR <= 10'          # reads to the end: head could end the pipeline with status 141
```

A `while read` loop is right only when the body must run a command per line and the input is small (hundreds of lines). Bash 5.3 adds `${ cmd; }`, a command substitution that does not fork; use it only when the script already requires 5.3.

### Sets and joins: sort once (P2)

Never run `grep` once per line of another file: that is O(n·m) plus a process per line. Sort each side once and merge, with one locale for both: `export LC_ALL=C; comm -23 <(sort -u all.txt) <(sort -u active.txt)` prints the lines only in `all.txt`. `join` needs both inputs sorted on the join field. `grep -F` is the fast form when the pattern is not a regex; use `rg -F` on large trees when `command -v rg` succeeds. Under `LC_ALL=C` uppercase sorts before lowercase and case-insensitive matching covers ASCII only: use it for machine keys, not for text shown to people.

### Bounded parallelism (P9, S13)

```bash
# BAD: 10 000 files start 10 000 processes at once
for f in "$dir"/*.png; do convert_one "$f" & done
# GOOD: at most $jobs processes; xargs exits non-zero when any run fails; -r skips empty input
jobs=$(getconf _NPROCESSORS_ONLN)
export -f convert_one                          # for a Bash function; call a script file directly instead
find "$dir" -type f -name '*.png' -print0 |
  xargs -0 -r -n 1 -P "$jobs" bash -c 'convert_one "$1"' _ || die "a conversion failed"
```

Plain `wait` returns 0 even when jobs failed; `wait "$pid"` returns that job's status. A pool built on `wait -n` (Bash 4.3+) must not count jobs by its return value: before 5.3 it can skip a job that already finished and return 127. Loop on `jobs -rp` for the limit and let each job record its own failure in a file. Give each job its own output file and concatenate at the end.

### Pipelines, subshells and lost variables (P4)

- Every stage of a pipeline runs in a subshell: after `cmd | while …; do n=$((n + 1)); done`, `n` still has its old value. Feed the loop with `done < <(cmd)`, or use `shopt -s lastpipe` (Bash 4.2+, scripts only).
- To count, use the tool: `n=$(grep -cF -- "$needle" "$file") || [[ $? -eq 1 ]] || die "grep failed"` (`grep` exits 1 for no match, 2 for an error).
- `set -e` and pipefail do not see the exit status of `<(cmd)`: when the producer can fail, write its output to a `mktemp` file and check the status before reading it. In every other case prefer a pipe (no disk, both sides run concurrently), unless the data is read twice.

### Timing and profiling (P1)

- Compare: `hyperfine --warmup 3 './old.sh in.txt' './new.sh in.txt'`. Warm-up runs fill the file cache; report the mean and the range it prints. `time` is a Bash keyword and times a whole pipeline.
- Find the slow line: `PS4='+ $EPOCHREALTIME ${BASH_SOURCE##*/}:$LINENO: ' bash -x ./report.sh 2> trace.log` (Bash 5.0+). The largest gap between two consecutive timestamps is the slow line. Never trace a script while it handles secrets.

## Concurrency model

- Every pipeline stage, `( … )`, `$( … )` and `cmd &` is a separate process. Nothing is shared: results come back through files, pipes and exit statuses only. `{ …; }` groups commands without a fork.
- `cmd & pid=$!` then `wait "$pid"` returns that job's status. Background jobs outlive the script: in `cleanup`, stop the ones you started (`kill "$pid" 2>/dev/null || true`).
- Bash runs a trap only after the current foreground command returns. For a long child, run it in the background and `wait "$pid"`, so that `SIGTERM` is handled at once.
- Classic races: check-then-create on files (use `flock`, `mkdir` or `set -C`); `cmd file > file` (the shell truncates the file before `cmd` reads it: write to `mktemp` then `mv`, or `sort -o file file`); two cron runs overlapping (take a `flock -n` lock first).
- Classic hang: `ssh` or `ffmpeg` inside a `while read` loop consumes the loop's stdin and the loop ends after one line. Give the command `< /dev/null` (or `ssh -n`).

## Errors and resources

- `cmd || die "what failed"`; to branch on a failure, `if ! out=$(cmd); then …; fi`. `die` inside `$( )` or a pipeline stage ends only that subshell: check the outer command too.
- Exit statuses: 0 success, 1 failure, 2 usage error. 126 and 127 mean "not executable" and "not found"; 128+N means killed by signal N (130 `SIGINT`, 143 `SIGTERM`). Do not use values above 125 for your own errors.
- Declare every function variable `local`: a forgotten one overwrites the caller's. stdout carries data only; logs, progress and errors go to stderr. A function returns data on stdout and success through `return`.
- Never swallow: `cd`, `mktemp`, `curl`, `cp`, `mv`, `tar`, and every command inside `$( )`. Write `|| true` or `2>/dev/null` only on a line where failure is expected, with a comment saying why.
- Release what you acquire in one `cleanup` run by `trap cleanup EXIT`: temp files, lock directories, background jobs. `cleanup` must work before the resource exists and must release only what this run acquired.

## Structure and tooling

### Script template

```bash
#!/usr/bin/env bash
# compress-logs: gzip *.log files older than DAYS days under DIR.
set -euo pipefail
shopt -s inherit_errexit 2>/dev/null || true
unset -v CDPATH

log() { printf '%s: %s\n' "${0##*/}" "$*" >&2; }
die() { log "$*"; exit 1; }
usage() { printf 'Usage: %s [-n DAYS] DIR\n' "${0##*/}"; }

tmpdir=''
cleanup() { [[ -z $tmpdir ]] || rm -rf -- "$tmpdir"; }
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

main() {
  local days=7 opt dir
  while getopts ':n:h' opt; do
    case $opt in
      n) days=$OPTARG ;;
      h) usage; exit 0 ;;
      *) usage >&2; exit 2 ;;
    esac
  done
  shift $((OPTIND - 1))
  (( $# == 1 )) || { usage >&2; exit 2; }
  dir=$1
  case $days in '' | *[!0-9]*) die "DAYS must be a non-negative integer" ;; esac
  case $dir in -*) dir=./$dir ;; esac
  [[ -d $dir ]] || die "not a directory: $dir"
  command -v gzip >/dev/null || die "missing dependency: gzip"
  tmpdir=$(mktemp -d) || die "mktemp failed"          # scratch space, removed by cleanup
  find "$dir" -type f -name '*.log' -mtime "+$days" -exec gzip -- {} + || die "gzip failed"
}

main "$@"
```

`getopts` has no long options. For `--days 7`, loop with `while (( $# > 0 )); do case $1 in … esac; done`, end at `--`, and send every unknown `-*` to `usage >&2; exit 2`.

### A collection of scripts

- One entry point `bin/tool` parses arguments, sources `lib/*.sh` and calls `main "$@"`; tests live in `test/*.bats`.
- Locate `lib/` from the script's own path, never from the working directory: `ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." >/dev/null && pwd -P) || exit 1`, then `source "$ROOT/lib/log.sh"`. A bare `source log.sh` searches `PATH`.
- Files in `lib/` define functions and do no work at top level. Each starts with a double-load guard: `[[ -n ${_LIB_LOG_SH:-} ]] && return 0`, then `readonly _LIB_LOG_SH=1`.

### Task runners

| Tool | Pick when | Watch out |
|---|---|---|
| `make` | Targets are files built from other files; it must work with nothing installed | Each line is its own shell; tabs; `$$`; macOS ships 3.81 |
| `just` | A project command menu with arguments (`just deploy prod`); no file dependency tracking needed | Each recipe line is a new shell unless the recipe starts with a shebang; `{{arg}}` is pasted as text: use `set positional-arguments` and `"$1"`, or `{{quote(arg)}}`; set `set shell := ["bash", "-euo", "pipefail", "-c"]` |
| Task (`Taskfile.yml`) | The same tasks must run on Windows without Bash (it embeds the `mvdan/sh` interpreter); up-to-date checks from `sources:` / `generates:` | `{{.VAR}}` is pasted as text: pass values through `env:`; the interpreter is not full Bash |

### PowerShell note

- Pipelines carry .NET objects, not text: select properties (`Where-Object`, `Select-Object`, `ConvertFrom-Json`) instead of parsing strings.
- Start every script with `Set-StrictMode -Version Latest` and `$ErrorActionPreference = 'Stop'`. External programs do not throw on failure: set `$PSNativeCommandUseErrorActionPreference = $true` (PowerShell 7.4+) or test `$LASTEXITCODE` after each one.
- Never pass untrusted input to `Invoke-Expression` (`iex`), and never download-and-`iex`. Call external programs with an argument array, one element per argument: `& $exe @argList`. Validate parameters with `[ValidateSet()]`, `[ValidatePattern()]`, `[ValidateRange()]`.

## Verify

```bash
bash -n script.sh                           # syntax only; exit 0 means it parses, nothing more
shellcheck -x script.sh lib/*.sh            # exit 0 clean, 1 findings, 2 unreadable file, 3 or 4 bad invocation
shellcheck -o check-set-e-suppressed,check-extra-masked-returns script.sh   # optional checks: errexit gaps
shfmt -d .                                  # style comes from .editorconfig; exit 0 and no diff means formatted
bats test/                                  # exit 0 and "N tests, 0 failures"
hadolint Dockerfile                         # ShellCheck on every RUN
actionlint                                  # untrusted ${{ }} detection, plus ShellCheck when it is installed
```

ShellCheck findings worth the most: SC2086 / SC2046 / SC2068 (unquoted expansion), SC2115 (`rm -rf "$v/"*`), SC2164 (unchecked `cd`), SC2155 (`local v=$(…)` masks the status), SC2012 / SC2045 (parsing `ls`), SC2162 (`read` without `-r`), SC2294 (`eval`), SC2029 (`ssh` expands on the client), SC2156 (`{}` inside `sh -c`), SC2035 (glob may start with `-`), SC2059 (variable as `printf` format), SC2038 (`find | xargs` without `-0`), SC2031 (variable changed in a subshell), SC2064 (trap in double quotes), SC2337 (`grep -q` under pipefail), SC3010 / SC3043 (Bash syntax under `#!/bin/sh`). Fix them; silence one only on its own line with a reason: `# shellcheck disable=SC2086 # word splitting intended: flags list`.

```bash,ignore
bats_require_minimum_version 1.5.0

setup() {
  tool=$BATS_TEST_DIRNAME/../bin/compress-logs
  cd "$BATS_TEST_TMPDIR" && mkdir logs
}

@test "compresses old logs with hostile names" {
  touch -t 202001010000 'logs/a b.log' logs/-rf.log 'logs/star*.log' $'logs/new\nline.log'
  run -0 "$tool" -n 1 logs
  [ -f 'logs/a b.log.gz' ]        # one check per line: in `[ a ] && [ b ]` a failing first check is ignored
  [ -f logs/-rf.log.gz ]
  [ -f 'logs/star*.log.gz' ]
  [ -f $'logs/new\nline.log.gz' ]
}
```

`run -N` asserts the exit status; `$output` holds what the command printed. Add three more tests: an empty directory (`run -0`), a missing argument (`run -2`), and `-n 'a[$(touch pwned)]'` (`run -1`, then `[ ! -e pwned ]`). Under Bash 3.2 a failing `[[ ]]` does not fail a test unless it is the last line: use `[ ]`. A script meant for macOS must pass under `/bin/bash` 3.2, and a `#!/bin/sh` script under `dash`, not only under the developer's shell.

## Checklist

1. The task fits shell (first rule): no data structures, no untrusted arithmetic, one `jq` call at most, about 100 lines.
2. The script starts with a shebang and `set -euo pipefail` (`set -eu` in POSIX `sh`), and every command whose failure matters also has an explicit `|| die` or `if !`.
3. Every expansion is double-quoted; argument lists are arrays; `"$@"`, never `$*`; `printf '%s'`, never `echo`, for data.
4. No `eval`; no variable inside the text of `sh -c`, `ssh`, `find -exec sh -c`, `awk`, `sed`, a SQL statement or a JSON document.
5. Every external value passed an anchored `case` or `[[ =~ ]]` allowlist, and a digits-only check before any arithmetic.
6. Operands follow `--` or start with `./`; file lists come from globs or `-print0` with `-0` / `read -d ''`; `ls` output is never parsed.
7. Temp files come from `mktemp`; one `trap cleanup EXIT` removes them and releases only locks this run took; locks use `flock` or `mkdir`; outputs are published by `mv` within one directory.
8. No secret appears in argv, in `set -x` output, in `ARG` / `ENV` or in a CI log; secret files are mode 600.
9. Every `rm -rf` uses `"${var:?}"` and a resolved, non-empty base; every `cd` is checked; nothing is piped from `curl` into a shell; each download has a checksum and each `curl` has `--fail`, `--proto '=https'` and `--max-time`.
10. Workflow `${{ }}` values, make variables and task-runner templates reach the script through environment variables only.
11. No process is started once per line or per file where one `awk`, `xargs -0` or `find -exec … {} +` can do the whole input; parallel work has a fixed limit.
12. `bash -n`, `shellcheck` (exit 0) and `shfmt -d` (no diff) pass, and the bats tests cover a space, a leading dash, a newline, a glob character and empty input.
