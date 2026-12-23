# Supply chain and deployment — from dependency to running service

**Read this when** you add or update a dependency, write a Dockerfile, a CI workflow, configuration, infrastructure code or a deployment, or handle a secret outside application code.
It covers S11, S17, S19, P14 and P16. Exact APIs of one language are in `references/lang/<language>.md`.

## Contents

- [Baseline](#baseline) · [Adding a dependency](#adding-a-dependency-s17) · [Lockfiles, clean installs, audits](#lockfiles-clean-installs-audits-s17) · [Install-time code](#install-time-code-s17) · [Updates and cooldown](#updates-and-cooldown-s17)
- [Provenance and integrity](#provenance-and-integrity-s17) · [Private registries](#private-registries-and-dependency-confusion-s17) · [Secrets](#secrets-s11) · [Configuration](#configuration-s19-p14)
- [Containers](#containers-s19-p14) · [CI and CD security](#ci-and-cd-security-s11-s17-s19) · [The CI gate](#the-ci-gate-s17-p16)
- [Runtime platform](#runtime-platform-s13-s15-p11) · [Match the container limits](#match-the-container-limits-p14) · [Zero-downtime deploys](#zero-downtime-deploys-s16-p16) · [Observability](#observability-p16-s12)
- [Backups](#backups-s19) · [Infrastructure as code](#infrastructure-as-code-s19) · [Kubernetes](#kubernetes-s19-p14) · [Checklist](#checklist)

## Baseline

Checked 2026-12. The project's own files decide; this table only tells you what is current.

| Item | State |
|---|---|
| npm | 12 blocks dependency install scripts, git and remote-URL dependencies by default. **Node 22, 24 and 26 still bundle npm 10 or 11, which run install scripts** |
| pnpm / Yarn / Bun | pnpm 12, Yarn 4, Bun 1.5. All three restrict dependency scripts by default (Bun allows a built-in list) |
| Python tools | pip 26.3, uv 0.14 (`uv audit` is experimental), Poetry 2.5 |
| Composer / Bundler / Cargo | Composer 2.11, Bundler 4.1, Cargo 1.100. All three have a release-age cooldown setting |
| GitHub Actions | `actions/checkout` v7 refuses to check out fork code under `pull_request_target` and `workflow_run`. Since 2026-12-02 `pull_request_target` is blocked by default in public repositories, **not in private ones** |
| Secret scanners | gitleaks 8 gets security patches only; its author moved to `betterleaks` 2. TruffleHog 3 is active |
| Signing | cosign 3 (Sigstore), `actions/attest` v4 |
| Kubernetes | 1.35 to 1.38 are supported; 1.34 is end-of-life |

## Adding a dependency (S17)

Every package runs with your privileges, and so does everything it pulls in. Go through the list in order; at the first bad answer do not install: pick another package or ask the user.

1. **Is it needed?** Check the standard library and the dependencies already in the lockfile first. Write a ten-line helper yourself, but never write your own crypto, parser, sanitizer or auth.
2. **Is the name exact?** Look it up on the registry and follow the repository link from the project's official documentation back to the package. Do this *before* any install command.
3. **Is it the well-known one?** Compare first-publish date, download count, repository and maintainers. A package that is days old, has few downloads or has no repository is a stop: ask the user.
4. **Is it maintained?** A release or answered issues in the last 12 months, no "archived" or "deprecated" flag, no open critical advisory.
5. **Is the licence allowed?** MIT, BSD, ISC and Apache-2.0 are normally fine. GPL, AGPL, SSPL, BUSL, "custom" or no licence: ask the user.
6. **What does it bring along?** Count the transitive packages and prefer the option with fewer. Does any of them run code at install time? See [Install-time code](#install-time-code-s17).

**A package name that came from a model, a forum or a README is unverified — including one you thought of yourself.** Models invent plausible names, often the same ones each time, and attackers register them (*slopsquatting*). *Typosquatting* does the same with misspellings. "The install succeeded" proves only that somebody registered the name.

```bash
# npm: must exist, be old enough, and point to the expected repository
npm view express name time.created repository.url license deprecated scripts
curl -fsS https://api.npmjs.org/downloads/point/last-week/express

# PyPI: -f makes a missing package (404) fail
curl -fsS https://pypi.org/pypi/requests/json | python3 -c 'import json,sys; i=json.load(sys.stdin)["info"]; print(i["name"], i["version"], i["project_urls"])'
```

Other registries: `https://crates.io/api/v1/crates/<name>` (send a `User-Agent`), `https://proxy.golang.org/<module>/@latest`, `https://repo.packagist.org/p2/<vendor>/<name>.json`, `https://rubygems.org/api/v1/gems/<name>.json`, `https://pub.dev/api/packages/<name>`, `https://hex.pm/api/packages/<name>`.

**Verify:** the diff contains the manifest *and* the lockfile, and the report names each new direct dependency with the reason for it.

## Lockfiles, clean installs, audits (S17)

Commit the lockfile of every application. In CI and image builds use the command that **fails** when manifest and lockfile disagree; a plain `install` may silently resolve something new.

| Ecosystem | Commit | CI install (refuses to change the lock) | Audit |
|---|---|---|---|
| npm | `package-lock.json` | `npm ci` (npm 11 and older: add `--ignore-scripts`) | `npm audit --audit-level=high`, then `npm audit signatures` (needs `node_modules`) |
| pnpm | `pnpm-lock.yaml` | `pnpm install --frozen-lockfile` | `pnpm audit --audit-level high` |
| Yarn 4 | `yarn.lock` | `yarn install --immutable` (Yarn 1: `--frozen-lockfile`) | `yarn npm audit --all --recursive` |
| Bun | `bun.lock` | `bun ci` | `bun audit --audit-level=high` |
| pip | `requirements.txt` with hashes (`uv pip compile --generate-hashes`) | `pip install --require-hashes --only-binary :all: -r requirements.txt` | `pip-audit --disable-pip -r requirements.txt` (builds nothing; needs the hashes) |
| uv | `uv.lock` | `uv sync --locked` (`--frozen` skips the staleness check) | `uv audit --locked`, or `osv-scanner` |
| Poetry | `poetry.lock` | `poetry check --lock && poetry sync` | `osv-scanner` |
| Cargo | `Cargo.lock` | `cargo build --locked` (also `test`, `install`) | `cargo audit`, or `cargo deny check` |
| Go | `go.mod`, `go.sum` | `go mod verify && go build ./...` (does not edit `go.mod` by default) | `govulncheck ./...` |
| Composer | `composer.lock` | `composer validate --no-check-all --no-check-publish && composer install --no-interaction` | `composer audit --locked` |
| Bundler | `Gemfile.lock` | `BUNDLE_FROZEN=true bundle install` | `bundle-audit check --update` |
| Maven | no lockfile: exact versions only, enforcer rules `banDynamicVersions` and `requirePluginVersions` | `mvn -B --strict-checksums verify` | `osv-scanner`, or OWASP `dependency-check-maven` |
| Gradle | `gradle.lockfile`, `gradle/verification-metadata.xml` | `./gradlew build` with `lockMode = LockMode.STRICT`; never `--write-locks` in CI | `osv-scanner` |
| NuGet | `packages.lock.json` (`RestorePackagesWithLockFile=true`) | `dotnet restore --locked-mode` | restore reports NU1901–NU1904: set NU1903 and NU1904 in `WarningsAsErrors` |
| Dart / Flutter | `pubspec.lock` | `dart pub get --enforce-lockfile` (same flag for `flutter pub get`) | `osv-scanner` |
| Mix | `mix.lock` | `mix deps.get --check-locked` | `mix hex.audit`, `mix deps.audit` (package `mix_audit`) |
| SwiftPM | `Package.resolved` | `swift build --force-resolved-versions` | `trivy fs .`, or Dependabot alerts |

- **`composer install` alone fails only when the lock cannot satisfy `composer.json`.** After a removed package or a widened constraint it prints a warning and exits 0; the `composer validate` in front of it fails in every case.
- **Review the lockfile diff in every pull request.** A changed hash for an unchanged version, a `resolved` URL on another host, or a package nobody asked for is a stop.
- `osv-scanner scan source -r .` reads most of these lockfiles in one run: use it for a repository with several languages.
- For NuGet set `NuGetAuditMode=all`; before `net10.0` the default covers direct packages only.
- For production images leave out development dependencies: `npm ci --omit=dev`, `uv sync --locked --no-dev`, `composer install --no-dev`, `BUNDLE_WITHOUT=development:test`.
- An audit finding is fixed by upgrading. If no fix exists, record the advisory ID, why it is not reachable, and a review date in the tool's ignore file. Never switch the audit off or append `|| true`.

**Verify:** change a version in the manifest without touching the lockfile and run the CI install command: it must exit non-zero.

## Install-time code (S17)

An install script runs on developer machines and CI runners, next to their credentials, before any test or review. Block scripts by default and allow named packages.

| Tool | Restrict |
|---|---|
| npm 12+ | Blocked by default. List with `npm approve-scripts --allow-scripts-pending`, approve one with `npm approve-scripts <pkg>` (writes `allowScripts` in `package.json`). Set `strict-allow-scripts=true` so CI fails on an unreviewed script |
| npm 11 and older | `npm ci --ignore-scripts`, or `ignore-scripts=true` in `.npmrc`; then `npm rebuild <pkg> --ignore-scripts=false` for the few that need a native build |
| pnpm 11+ | `allowBuilds:` map in `pnpm-workspace.yaml`; an unlisted build script fails the install |
| Yarn 4 | `enableScripts: false` (the default); allow one package with `dependenciesMeta.<pkg>.built: true` |
| Bun | `trustedDependencies` in `package.json`; an explicit list (or `[]`) replaces the built-in one |
| pip / uv | Wheels run nothing at install, source distributions run build code: `--only-binary :all:` / `uv sync --locked --no-build --no-install-project`, then `uv sync --locked` to add your own package (`--no-build` alone fails on it) |
| Composer | `config.allow-plugins` lists trusted plugins by name, never `true`; `--no-plugins --no-scripts` for untrusted code |
| Cargo, Gradle, Maven, Bundler, Mix, SwiftPM | Build scripts, plugins, native extensions and macros run with no allowlist. Review new ones and build without deploy credentials |

One-off runners (`npx`, `pnpm dlx`, `bunx`, `uvx`) execute whatever the name resolves to right now: pin the version (`npx prettier@<exact version>`). Never pipe a downloaded script into a shell; download it, verify its published signature or checksum, then run it.

**A malicious version was installed?** Treat that machine or runner as compromised: stop it, rotate every credential it could read (registry, cloud, Git, SSH, `.env`) from a clean machine, pin the last good version, and search other lockfiles and images for the bad one. Removing the package is not enough.

## Updates and cooldown (S17)

- **Let a bot open the updates**: Dependabot (`.github/dependabot.yml`) or Renovate. Group minor and patch updates into one weekly pull request, keep each major separate, and include the `docker` and `github-actions` ecosystems. Automerge only patch updates, and only when the whole [CI gate](#the-ci-gate-s17-p16) is required.
- **Wait before adopting a new release.** Most malicious releases are found within hours or days. Use 7 days for normal updates and **no delay for security fixes**: exempt that one package (npm 11.17+ `min-release-age-exclude`, pnpm `minimumReleaseAgeExclude`, uv `exclude-newer-package`), never the whole setting. The cooldown acts when versions are resolved: a version already in the lockfile installs regardless.
- **Stay on supported versions** of the language, framework, database and base image. Check `https://endoflife.date/api/<product>.json` and plan the upgrade six months before end-of-life.

| Tool | Cooldown of 7 days (note the units) |
|---|---|
| Dependabot | `cooldown: { default-days: 7 }` (3 days if unset; security updates are exempt) |
| Renovate | `"minimumReleaseAge": "7 days"` |
| npm 11.10+ | `.npmrc`: `min-release-age=7` (days). npm 10, bundled with Node 22, does not have the setting |
| pnpm | `pnpm-workspace.yaml`: `minimumReleaseAge: 10080` (minutes; 1440 by default) |
| Yarn 4 | `.yarnrc.yml`: `npmMinimalAgeGate: "7d"` |
| Bun | `bunfig.toml`: `[install]` `minimumReleaseAge = 604800` (seconds) |
| pip 26.1+ / uv / Poetry 2.4+ | `--uploaded-prior-to P7D` / `[tool.uv]` `exclude-newer = "7 days"` / `solver.min-release-age = 7` |
| Composer 2.11+ | `config.policy.cooldown.period`: `"7 days"` |
| Bundler 4.0.13+ | `bundle config set cooldown 7` |
| Cargo 1.100+ | `.cargo/config.toml`: `[registry]` `global-min-publish-age = "7 days"` |
| Hex 2.5+ | `mix hex.config cooldown 7d` |

## Provenance and integrity (S17)

A lockfile hash proves that you got the same bytes as last time. Provenance proves who built them and from which source.

- **Consume:** `npm audit signatures` checks registry signatures and provenance attestations. pnpm's `trustPolicy: no-downgrade` rejects a release with weaker publishing evidence than earlier ones.
- **Publish packages** with *trusted publishing* (OIDC from CI; npm, PyPI and others support it), not with a stored registry token. Require two-factor authentication on the publishing accounts.
- **Refer to images by digest**, `name:tag@sha256:…`. A tag can be moved, a digest cannot. The deployment must use the digest that CI built and scanned.
- **Sign and attest what you ship.** On GitHub: `actions/attest` with the permissions `id-token: write`, `attestations: write` and (for images) `artifact-metadata: write`, checked with `gh attestation verify oci://<image>@sha256:… --repo <owner>/<repo> --signer-workflow <owner>/<repo>/.github/workflows/<file>`. Elsewhere: `cosign sign <image>@sha256:…`.
- **A signature is useful only if the expected signer is checked:** `cosign verify <image>@sha256:… --certificate-identity=<workflow URL> --certificate-oidc-issuer=<issuer>`. Verify at deploy or cluster admission, not only at build.
- **Generate an SBOM per release** and keep it with the artifact: `syft <image> -o spdx-json=sbom.spdx.json`. When a new CVE appears, `grype sbom:./sbom.spdx.json` tells you whether you ship it.

## Private registries and dependency confusion (S17)

If a private name can also be resolved from a public registry, an attacker publishes that name with a higher version and your build takes it. Bind every private name to exactly one source.

| Tool | Do |
|---|---|
| npm, pnpm | Use a scope that you own on the public registry: `@acme:registry=https://npm.acme.example/` in `.npmrc` |
| pip | One `--index-url` pointing to a proxy that serves both. **Never `--extra-index-url` for private packages**: pip takes the best version from any index |
| uv | `[[tool.uv.index]]` with `explicit = true`, plus `[tool.uv.sources]` for each private package |
| Maven, Gradle | A repository manager as the only mirror; in Gradle `exclusiveContent` or `content { includeGroup(…) }` |
| NuGet | `<packageSourceMapping>` in `NuGet.Config` |
| Go | `GOPRIVATE=git.acme.example/*` |
| Composer, Bundler | Custom repository first (canonical by default) / a `source "https://…" do … end` block per private gem |

Keep the registry token in the environment or a build secret, never in a committed `.npmrc`, `pip.conf`, `auth.json` or `NuGet.Config`. **Verify:** every private package in the lockfile has your registry's URL.

## Secrets (S11)

**Where a secret must never be:** the repository (any branch, any commit), an image layer or build argument, a CI log, a URL, a command-line argument (visible in the process list), an error message, or a client bundle. Anything named `NEXT_PUBLIC_*`, `VITE_*`, `EXPO_PUBLIC_*` or compiled into a mobile app is public.

**Where it belongs**, best first:

1. **No secret at all: workload identity.** The platform gives the workload a short-lived token (cloud role for the instance or pod, OIDC from CI). Nothing to store, leak or rotate.
2. **A secret manager** (AWS Secrets Manager, Google Secret Manager, Azure Key Vault, HashiCorp Vault, OpenBao), read at startup by a role that can read only its own secrets.
3. **Injected at runtime** as a mounted file or environment variable. Prefer a file: environment variables reach child processes and crash dumps.
4. **`.env` for local development only**: listed in `.gitignore` *and* `.dockerignore`, with a committed `.env.example` that holds names and dummy values.

- One secret per service and per environment. Production credentials never exist on a laptop or in a pull-request job.
- **Rotation must need no downtime:** accept old and new together, deploy the new one, then revoke the old one. Rotate on a schedule, when a person leaves, and after any suspicion.
- **Scan twice:** before commit (the `gitleaks` or `betterleaks` hook through `pre-commit`) and in CI over the full history (`gitleaks git .`, `betterleaks git .`, or `trufflehog git file://. --results=verified,unknown --fail`; check out with `fetch-depth: 0`). Turn on the host's push protection. **Verify:** commit a fake key in a real format (scanners skip documented example keys) on a scratch branch: hook and CI job must both fail.

**When a secret leaks**, in this order:

1. **Revoke or rotate it now.** It is compromised from the moment it was pushed; deleting the commit does not help, because clones, forks and caches keep it.
2. Read the provider's access logs for use since the leak, and treat whatever it could reach as exposed.
3. Remove it from the code and load it from the right place.
4. Rewrite history (`git filter-repo`) only for data that cannot be revoked, such as personal data.
5. Add the scanner rule or hook that would have caught it.

If you find a secret while working, tell the user at once with `file:line` and the kind of secret. Never repeat its value in a reply, a log or a commit message.

## Configuration (S19, P14)

Configuration comes from the environment, is validated **once at startup**, and a missing or invalid value stops the process. A default that is convenient in development becomes a hole in production.

```ts
// BAD: a known signing key when the variable is missing; "false" is a truthy string
export const badConfig = {
  sessionSecret: process.env.SESSION_SECRET || "dev-secret",
  debugErrors: Boolean(process.env.DEBUG_ERRORS),
};

// GOOD: typed and validated once; prints the names of bad variables, never their values
import { z } from "zod";

const Env = z.object({
  NODE_ENV: z.enum(["development", "test", "production"]),
  PORT: z.coerce.number().int().min(1).max(65535).default(8080),
  DATABASE_URL: z.url({ protocol: /^postgres(ql)?$/ }),
  SESSION_SECRET: z.string().min(32),
  DEBUG_ERRORS: z.stringbool().default(false),
});
const env = Env.safeParse(process.env);
if (!env.success) {
  console.error("invalid configuration:", env.error.issues.map((i) => i.path.join(".")).join(", "));
  process.exit(1);
}
export const config = env.data;
```

- Defaults must be the **production-safe** value: debug off, TLS verification on, CORS closed, admin port on localhost. A secret has no default.
- Production mode is explicit: `NODE_ENV=production`, `APP_DEBUG=false`, `DEBUG=False`, `RAILS_ENV=production`, `ASPNETCORE_ENVIRONMENT=Production`. Debug pages and the source maps of a private app are not reachable.
- Build once and promote the same artifact through every environment. Only configuration differs.
- **Feature flags:** evaluate them on the server, define the value to use when the flag service is down, give each an owner and a removal date. A flag hides a feature; it is not an authorization check (S8).

**Verify:** start the service with one required variable missing: it must exit non-zero and name the variable.

## Containers (S19, P14)

```dockerfile
# BAD: moving tag, build tools and .env shipped, token stored in a layer, runs as root, signals go to npm
FROM node:latest
ARG NPM_TOKEN
COPY . .
RUN echo "//npm.acme.example/:_authToken=${NPM_TOKEN}" > .npmrc && npm install
CMD npm start
```

```dockerfile
# syntax=docker/dockerfile:1
# GOOD: pinned base, two stages, secret mounted only during the install, numeric non-root user, exec-form CMD
FROM node:24-trixie-slim@sha256:fc3d17e5f2086c620cceb5410af6a7b1e44e6e3079865fbd991101784c896fe6 AS build
WORKDIR /app
COPY package.json package-lock.json ./
# required=true: without it a missing secret is ignored and npm asks the public registry. All packages public? Drop the mount
RUN --mount=type=secret,id=npmrc,target=/root/.npmrc,required=true npm ci --ignore-scripts
COPY . .
RUN npm run build && npm prune --omit=dev --ignore-scripts

FROM node:24-trixie-slim@sha256:fc3d17e5f2086c620cceb5410af6a7b1e44e6e3079865fbd991101784c896fe6
ENV NODE_ENV=production
WORKDIR /app
COPY --from=build /app/package.json ./
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/dist ./dist
USER 1000:1000
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s CMD ["node", "-e", "fetch('http://127.0.0.1:8080/healthz',{signal:AbortSignal.timeout(2000)}).then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"]
CMD ["node", "--max-old-space-size-percentage=75", "dist/server.js"]
```

Build it with `docker build --secret id=npmrc,src=$HOME/.npmrc .`. The base digest above was current in 2026-12: never copy it unchecked, look up today's with `docker buildx imagetools inspect node:24-trixie-slim` and let the update bot move it.

- **Smallest base that runs the app.** Static binaries (Go, Rust with musl): `scratch` or `gcr.io/distroless/static-debian13:nonroot`. Interpreted languages: the `-slim` image. Alpine uses musl: test native modules on it.
- **Secrets only through `RUN --mount=type=secret`.** `ARG`, `ENV` and `COPY` persist in the image, even if a later layer deletes the file.
- **Files stay owned by root**, so the running process cannot rewrite its own code. Use a numeric `USER`: Kubernetes `runAsNonRoot` cannot verify a name.
- **`.dockerignore`** contains at least `.git`, `.env*`, `node_modules` (or `target`, `.venv`, `vendor`), `*.pem`, `*.key`, test data and local databases.
- **Dependency files first, source second**, so the install layer is cached.
- **PID 1 must handle `SIGTERM`.** Use the exec form of `CMD` and a signal handler in the app; add `docker run --init` if the app starts child processes.
- **Run it locked down:** `docker run --read-only --tmpfs /tmp --cap-drop=ALL --security-opt=no-new-privileges --memory=512m --cpus=1 --pids-limit=256 …`. Never `--privileged`, and never mount `/var/run/docker.sock`: it gives root on the host.
- **Publish only what must be public.** `-p 5432:5432` listens on all interfaces and can bypass the host firewall; use `-p 127.0.0.1:5432:5432`.
- **Lint, scan and rebuild:** `hadolint Dockerfile`, `trivy image --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 <image>`. Rebuild weekly even without code changes: base-image fixes arrive only on rebuild.

**Verify:** `docker run --rm <image> id -u` is not 0; `docker history --no-trunc <image>` shows no secret; the app starts with `--read-only`.

## CI and CD security (S11, S17, S19)

A CI runner executes code from dependencies and pull requests and often holds the keys to production. Assume that any step can be hostile and give each job only what it needs.

```yaml
# BAD: a fork's code runs with secrets and a write token; the PR title is spliced into the shell; @main can change
on: pull_request_target
permissions: write-all
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@main
        with: { ref: "${{ github.event.pull_request.head.sha }}" }
      - run: echo "${{ github.event.pull_request.title }}" && npm install && npm test
        env: { DEPLOY_KEY: "${{ secrets.DEPLOY_KEY }}" }
```

```yaml
# GOOD: no secrets for pull requests, read-only token, actions pinned by commit, deploy is separate and uses OIDC
on:
  pull_request:
  push: { branches: [main] }
permissions: {}
jobs:
  test:
    runs-on: ubuntu-24.04
    timeout-minutes: 15
    permissions: { contents: read }
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with: { persist-credentials: false }
      - uses: actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce # v7.2.0
        with: { node-version-file: .node-version, package-manager-cache: false }
      - run: npm ci --ignore-scripts
      - run: npm run lint && npm test && npm audit --audit-level=high
  deploy:
    needs: test
    if: github.event_name == 'push' && github.ref == 'refs/heads/main'
    runs-on: ubuntu-24.04
    timeout-minutes: 20
    environment: production
    concurrency: { group: deploy-production, cancel-in-progress: false }
    permissions: { contents: read, id-token: write }
    steps:
      - uses: aws-actions/configure-aws-credentials@789683517d297d8e6dae7a179e3ab5483a61a739 # v6.3.3
        with: { role-to-assume: "${{ vars.DEPLOY_ROLE_ARN }}", aws-region: ap-southeast-1 }
      - run: aws sts get-caller-identity # replace with the rollout of the digest from the build job (see below)
```

- **Pin every third-party action to a full commit SHA** with the version in a comment. Tags get re-pointed: in March 2026 an attacker moved 76 of 77 version tags of `aquasecurity/trivy-action` to credential-stealing code. The `gh actions-lock` lockfile (`.github/workflows/actions.lock`) also covers transitive actions. Resolve a SHA with `git ls-remote https://github.com/<owner>/<repo> 'refs/tags/<tag>' 'refs/tags/<tag>^{}'`; if a `^{}` line appears (annotated tag), use that one.
- **Hand over the digest, not a tag:** the build job (step `id: push`, `docker/build-push-action`) declares `outputs: { digest: "${{ steps.push.outputs.digest }}" }`, scans and signs that digest; the deploy job has `needs: [test, build]`, sets `env: { DIGEST: "${{ needs.build.outputs.digest }}" }` and rolls out `<image>@$DIGEST`.
- **Pull requests from forks get no secrets and no write token.** Use `pull_request`. If you truly need `pull_request_target` or `workflow_run` (to label or comment), never check out, build or execute the pull request's code or artifacts in it, and never set `allow-unsafe-pr-checkout: true`.
- **Never put `${{ … }}` with user-controlled text inside `run:`** (title, branch name, issue body). Pass it through `env:` and use `"$TITLE"`: that is S1 for CI.
- **OIDC trust policies match the exact subject:** repository *and* branch or environment. A wildcard lets any branch deploy. GitHub repositories created, renamed or transferred after 2026-07-15 use a subject that contains owner and repository IDs: copy the real `sub` value.
- **Separate build and deploy credentials.** The job that runs dependency code cannot reach production. Release jobs restore no caches: a less trusted job on the same branch could have written them.
- **Protect the main branch:** review by someone else, required checks, no force push, code owners for `.github/`, `Dockerfile` and infrastructure code. Protect the deploy environment with required reviewers.
- **Logs:** secrets are masked only in their exact form, so never print the environment, use `set -x` near a secret, or upload a workspace that contains `.env`.
- **An AI agent that reads issue, pull-request or comment text is open to prompt injection:** read-only token, no secrets, no deploy rights (`references/llm-apps.md`).
- Self-hosted runners: ephemeral, and never for public repositories.
- **Verify:** `actionlint` and `zizmor .github/workflows` report nothing, and a pull request from a fork cannot read a secret. Other CI systems have the same controls: protected variables, protected branches, OIDC tokens, pinned includes.

## The CI gate (S17, P16)

Minimum set, in this order. All are **required** checks: one that cannot block a merge gets ignored.

| # | Check | Fails when |
|---|---|---|
| 1 | Clean install from the lockfile | manifest and lockfile disagree |
| 2 | Format and lint | any difference or any error |
| 3 | Type-check or compile, with warnings as errors in new projects | any error |
| 4 | Unit and integration tests against the real database engine | any failure |
| 5 | Secret scan over the full history | any finding not in the reviewed baseline |
| 6 | Dependency audit (table above) | high or critical with a fix available |
| 7 | Static analysis: CodeQL, Semgrep, or the language's own tool | a new high-severity finding |
| 8 | Infrastructure and image scan: `trivy config .`, `trivy image` | high or critical with a fix available |
| 9 | Migration check: apply to an empty and to a populated database | error, or a lock held longer than your limit |
| 10 | Smoke test of the built image: start it, call the health endpoint | not ready in time |

- **Performance checks:** put stable, cheap ones in the pull request (bundle-size limit, query count per request, allocation count). Shared runners are too noisy for wall-clock limits: run benchmarks and load tests nightly or before a release and compare with a stored baseline. How to measure: `references/verification.md`.
- Run the dependency audit daily on the main branch too: new advisories appear without any commit.

## Runtime platform (S13, S15, P11)

- **TLS** ends at the edge with 1.2 as minimum and 1.3 enabled, automatic certificate renewal (public certificates last at most 200 days, 100 from 2027-03-15), an alert before expiry, and a redirect from HTTP to HTTPS. Encrypt the hop behind the proxy if it leaves the host or private network. Header values (HSTS, CSP): `references/api-design.md`.
- **Edge limits:** body size, header size, request rate per IP, connection count. The application still enforces its own per-user limits (`references/concurrency-resilience.md`).
- **Proxy headers are client input until a trusted proxy sets them.** The edge must overwrite or correctly append `X-Forwarded-For`, `X-Forwarded-Proto` and `X-Forwarded-Host`. Configure the framework with the exact proxy addresses or hop count (Express `app.set("trust proxy", 1)`), never "trust all": otherwise clients forge their IP and bypass rate limits. The application port must not be reachable around the proxy.
- **Timeouts shrink inward:** client > proxy > application > database or downstream call, so the inner layer fails first and can answer with a 503 or 504. nginx's `proxy_read_timeout` is 60 s by default. For **idle keep-alive the order is reversed**: the application's keep-alive timeout must be longer than the load balancer's idle timeout, or you get sporadic 502s.
- **Health endpoints**, unauthenticated, without versions or error details:
  - *Liveness* `/healthz`: the process responds. **Never check the database here**, or a database outage restarts every instance.
  - *Readiness* `/readyz`: can serve traffic now (pool connected, migrations compatible, not shutting down). Check only what every request needs: a shared optional dependency here takes all instances out at once. Cache the result for a few seconds.
- **Graceful shutdown on `SIGTERM`:** fail readiness, keep serving a few seconds until the load balancer has noticed, stop accepting, finish in-flight requests within a limit, stop taking jobs, close pools, exit, all inside the platform's grace period (Kubernetes 30 s, `docker stop` 10 s by default). Code: `references/concurrency-resilience.md`. **Verify:** restart one instance under load: no failed request.
- **Autoscale on what saturates:** CPU for computing, concurrency or queue age for waiting work. Set a maximum, and check that maximum instances × pool size stays below the database's connection limit (`references/data-access.md`).

## Match the container limits (P14)

A runtime that sizes itself for the host instead of the container is throttled or killed for memory. Leave 20–30 % of the memory limit for everything outside the managed heap.

| Runtime | CPU | Memory | Details |
|---|---|---|---|
| Node.js | One main thread: scale by replicas; `UV_THREADPOOL_SIZE` (default 4) for fs, DNS, crypto | `--max-old-space-size-percentage=75` (uses the container limit), or `--max-old-space-size=<MiB>` | `references/lang/javascript-typescript.md` |
| JVM | Reads the CPU limit; check with `-Xlog:os+container=trace` | The heap defaults to 25 % of the limit: set `-XX:MaxRAMPercentage=70` | `references/lang/java.md` |
| Go | `GOMAXPROCS` follows the cgroup limit since 1.25 (and `go 1.25` or later in `go.mod`); otherwise set it yourself | `GOMEMLIMIT` at about 90 % of the limit; it is not derived from the container | `references/lang/go.md` |
| Python | `os.cpu_count()` and `os.process_cpu_count()` ignore the CPU quota: set the worker count explicitly (`WEB_CONCURRENCY`; gunicorn defaults to 1) | Workers × memory per worker < limit; recycle with `--max-requests` | `references/lang/python.md` |
| PHP-FPM | `pm.max_children` limits concurrency | `pm.max_children` × measured memory per worker < limit; OPcache on | `references/lang/php.md` |
| Ruby (Puma) | `WEB_CONCURRENCY` workers, `RAILS_MAX_THREADS` threads | Workers × memory per worker < limit; `preload_app!` | `references/lang/ruby.md` |
| .NET | Reads the CPU limit | GC heap limit is 75 % of the container limit; `DOTNET_GCHeapHardLimitPercent` takes a **hexadecimal** value | `references/lang/csharp.md` |
| BEAM | Schedulers respect the quota since OTP 23; `+sbwt none` reduces busy waiting under a quota | No heap cap: bound mailboxes and ETS tables | `references/lang/elixir.md` |
| Rust | `available_parallelism()` reads the cgroup quota | No heap cap: bound buffers and queues; build with `--release` | `references/lang/rust.md` |

**Verify:** run a load test at the real limits and watch throttled CPU time and peak memory, not only the average.

## Zero-downtime deploys (S16, P16)

| Strategy | Use when | Cost |
|---|---|---|
| Rolling | The default: old and new run side by side for minutes | Both versions must work with the same schema and messages |
| Blue-green | You need an instant switch back | Double capacity during the switch |
| Canary | High traffic or a risky change: 1–5 % first, compare error rate and latency, then continue | Needs per-version metrics |

- **Old and new code always overlap**, so every change to the schema, API, queue message, cache format or session must work with both. Schema changes go in separate deploys: expand (add nullable column or table) → deploy code that writes both → backfill in batches → switch reads → contract (drop). Details: `references/data-access.md`.
- Run migrations as **one separate job before** the rollout, with a lock timeout and their own database role. The application role has no DDL rights.
- **Roll back by redeploying the previous digest**, not by building again. Never plan to undo a destructive migration: that is why "contract" comes last, days later.
- Define the abort condition before you start (for example: 5xx above 1 % or p95 above twice the baseline for 5 minutes) and let the pipeline roll back on it. **Verify:** run the previous version's tests against the migrated schema.

## Observability (P16, S12)

- **Logs:** one JSON object per line to stdout with timestamp, level, service, version, `trace_id`, route template, status and duration. Log security events (login failure, denied access, permission change) with user ID and outcome.
- **Never log** passwords, tokens, cookies, `Authorization` headers, full request bodies, card or identity numbers. Use an allowlist of fields, not a blocklist. Set retention and restrict who can read logs.
- **Correlation:** accept or create a W3C `traceparent` at the edge, pass it to every outbound call and queued job, and return the ID in error responses. Treat an incoming ID as input: check its format and length before logging it.
- **Metrics:** request rate, error rate, duration histograms (p50, p95, p99) per route, plus saturation: pool usage, queue age, memory, throttling. Labels have few distinct values: the route template, never a user ID or raw URL.
- **Tracing:** use the OpenTelemetry SDK and send OTLP to a collector. Configure with `OTEL_SERVICE_NAME`, `OTEL_EXPORTER_OTLP_ENDPOINT` and `OTEL_TRACES_SAMPLER=parentbased_traceidratio` with `OTEL_TRACES_SAMPLER_ARG=0.1`; the default samples everything. Exclude SQL parameters and URL query strings that may hold secrets.
- **Alert on symptoms users feel** (error rate, latency, failed payments, queue age, backup or certificate too old), each with an owner and a first step to take.
- Metrics, profiling and admin endpoints (`/metrics`, `/debug/pprof`, `/actuator`) are not public (S19). **Verify:** trigger one error and find its log line and trace from the ID in the response.

## Backups (S19)

- Decide with the user how much data may be lost and how long a restore may take; that sets backup frequency and method. Unknown? Daily full backup plus point-in-time recovery for a production database.
- Keep copies encrypted, in another account or region, with credentials the application does not have and with deletion protection. An attacker who owns the application must not be able to delete the backups.
- **A backup that was never restored is not a backup.** Restore into an empty environment on a schedule, check row counts, record the time it took, and alert when the newest successful backup is too old.
- Replication is not a backup: it copies a mistaken `DELETE` within milliseconds.

## Infrastructure as code (S19)

- **Nothing public by default.** Block public access on storage buckets at account level; serve public files through a CDN or signed URLs. Databases and caches have no public address.
- **No `0.0.0.0/0` or `::/0`** except ports 80 and 443 on the load balancer. Never on 22, 3389, 5432, 3306, 6379, 9200 or 27017. Reach administration through a VPN, bastion or the cloud's session service.
- **Roles name exact actions and resources.** `"Action": "*"` or `"Resource": "*"` needs a written reason. One role per service.
- Encryption at rest for disks, databases, buckets, snapshots and state. Audit logging on, in a separate account.
- Block the instance-metadata path for SSRF: require IMDSv2 on AWS (`metadata_options { http_tokens = "required" }`).
- **State and plan files contain secrets in plain text.** Use a remote backend with encryption, locking, versioning and narrow access; never commit `*.tfstate` or a plan file. `sensitive = true` only hides the console output; to keep values out of state use `ephemeral` values and write-only arguments (Terraform 1.10 / 1.11 and later).
- Pin provider and module versions and commit `.terraform.lock.hcl`. Review the plan before apply; **verify** with `trivy config .` or `checkov -d .` in CI.

## Kubernetes (S19, P14)

```yaml
# GOOD: pod template fragment that meets the "restricted" Pod Security Standard
spec:
  automountServiceAccountToken: false
  terminationGracePeriodSeconds: 45
  securityContext:
    runAsNonRoot: true
    seccompProfile: { type: RuntimeDefault }
  containers:
    - name: api
      image: "registry.acme.example/api@sha256:<digest that CI built and scanned>"
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities: { drop: [ALL] }
      resources:
        requests: { cpu: 250m, memory: 256Mi }
        limits: { memory: 512Mi }
      readinessProbe: { httpGet: { path: /readyz, port: 8080 }, periodSeconds: 5, timeoutSeconds: 2 }
      livenessProbe: { httpGet: { path: /healthz, port: 8080 }, periodSeconds: 10, failureThreshold: 6 }
      lifecycle: { preStop: { sleep: { seconds: 5 } } }
```

- Enforce it per namespace with the labels `pod-security.kubernetes.io/enforce: restricted` (rejects pods) and `pod-security.kubernetes.io/warn: restricted` (also reports Deployments). Mount an `emptyDir` with a `sizeLimit` where the app must write.
- **Memory limit always; CPU request always.** A CPU limit throttles: set one for untrusted or noisy workloads, or when a runtime must see it to size its threads (Go, JVM, .NET).
- The `preStop` sleep gives load balancers time to stop sending traffic before `SIGTERM`. A slow start gets a `startupProbe`, not a long liveness delay. Kubernetes ignores Docker's `HEALTHCHECK`.
- **Every pod can talk to every pod until a `NetworkPolicy` selects it.** Start with default-deny for ingress and egress, then allow named flows. It works only if the network plugin enforces policies.
- **`Secret` objects are base64, not encrypted:** turn on encryption at rest, restrict `get` and `list` with RBAC, keep plain manifests out of git (External Secrets Operator, Sealed Secrets or SOPS).
- No `cluster-admin` for workloads or CI, no `hostPath`, `hostNetwork` or `privileged`. At least two replicas with a `PodDisruptionBudget` for a service that must stay up. **Verify:** `kubectl apply --dry-run=server -f .` prints no PodSecurity warning.

## Checklist

- [ ] Every new package was looked up on its registry before installing; name, repository, age and licence match the well-known project. (S17)
- [ ] The lockfile is committed and CI uses the install command that fails on a mismatch. (S17)
- [ ] Dependency install scripts are blocked except for a named list, and new releases wait 7 days unless they fix a vulnerability. (S17)
- [ ] No secret is in the repository, an image layer, a build argument, a log or a client bundle; a scanner checks commits and CI. (S11)
- [ ] The service refuses to start with missing or invalid configuration; debug is off and no secret has a default. (S19)
- [ ] The image is multi-stage, pinned by digest, runs as a numeric non-root user, and works with a read-only filesystem and no capabilities. (S19)
- [ ] CI jobs have explicit minimal `permissions`, actions are pinned by commit SHA, and pull-request code never sees a secret. (S17, S19)
- [ ] The gate (lint, types, tests, audit, secret scan, static analysis, image scan) is required on the main branch. (S17)
- [ ] Heap, worker and thread settings are derived from the container's CPU and memory limits, with 20–30 % memory headroom. (P14)
- [ ] Liveness does not depend on the database, readiness does, and `SIGTERM` drains within the grace period. (P11)
- [ ] Old and new versions run together against the same schema, and rollback is a redeploy of the previous digest. (S16)
- [ ] Logs carry a trace ID and no secrets or personal data; alerts fire on user-visible symptoms; the last restore test has a date. (P16, S12)
