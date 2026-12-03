# Config, IaC, containers, CI/CD

Judge every item by exposure: what does this setting let someone reach, and who is that
someone (internet, any tenant, anyone on the network, a compromised pod, a PR author)?
A permissive setting on a dev-only compose file is a note; the same setting on the production
manifest is a finding.

## Application configuration

- Debug / development mode in production configs; verbose error pages; profiling endpoints.
- Default or example credentials left in (`admin/admin`, `changeme`, sample `.env` committed
  with real values).
- Framework secrets (`SECRET_KEY`, `APP_KEY`, JWT secret, session secret) hard-coded or
  shared between environments.
- Security middleware disabled: CSRF, host checking, TLS redirect, secure cookies.
- CORS allowing all origins with credentials. Trusting `X-Forwarded-*` from any client.
- Database / cache / broker without auth or bound to all interfaces (Redis, MongoDB,
  Elasticsearch, RabbitMQ management, Memcached).
- Admin consoles on the public listener (Spring Actuator, Django admin, phpMyAdmin, Adminer,
  Jupyter, Kibana, pgAdmin, Flower, Sidekiq web).
- Logging of request bodies, tokens or passwords.

## Dockerfile and images

- Runs as root (no `USER`), or `USER root` at the end.
- Secrets in `ENV`, `ARG`, `COPY .env`, or added then deleted in a later layer (still in the
  image history). Missing `.dockerignore` that would keep `.git`, `.env`, keys out.
- `FROM image:latest` or an unpinned / unofficial base; very old base images.
- `ADD` from a URL; `curl | sh`; package installs without verification.
- Unnecessary tools in the final image (compilers, shells, package managers) — use
  multi-stage builds.
- Ports exposed that should be internal.

## docker-compose

- `privileged: true`, `network_mode: host`, `pid: host`, added capabilities (`SYS_ADMIN`).
- `/var/run/docker.sock` mounted into a container (root on the host).
- Host paths mounted read-write (`/`, `/etc`, home directories).
- Databases published on `0.0.0.0` (`"5432:5432"` instead of `"127.0.0.1:5432:5432"`).
- Credentials inline in the file.

## Kubernetes / Helm

- Pod security: `privileged`, `allowPrivilegeEscalation: true`, `runAsUser: 0` / no
  `runAsNonRoot`, `hostNetwork / hostPID / hostIPC`, `hostPath` volumes, extra capabilities,
  writable root filesystem.
- RBAC: `cluster-admin` bindings to service accounts, wildcard verbs / resources, `secrets`
  get / list for workloads that do not need it, default service account token auto-mounted.
- Secrets in plain manifests or ConfigMaps; secrets passed as env vars to everything.
- No NetworkPolicy (every pod can reach every pod); Services of type `LoadBalancer` /
  `NodePort` for internal components; Ingress without TLS or auth for admin UIs.
- No resource limits (noisy-neighbour DoS); images by mutable tag; `imagePullPolicy`.
- Dashboard, kubelet, etcd reachable.

## Terraform / CloudFormation / cloud

- Network: security groups / firewall rules open to `0.0.0.0/0` on SSH, RDP, database, or
  admin ports; public subnets for data stores.
- Storage: public buckets / containers (`acl = "public-read"`, public access block off),
  no encryption at rest, no versioning on buckets holding state or backups.
- IAM: `Action: "*"` / `Resource: "*"`, `iam:PassRole` with wildcards, trust policies with
  `Principal: "*"`, long-lived access keys, roles assumable cross-account without conditions.
- Data: databases `publicly_accessible = true`, unencrypted, default master credentials in
  variables; snapshots shared publicly.
- Compute: instance metadata v1 enabled (SSRF → credentials); user-data containing secrets.
- State: Terraform state in the repo or in an unencrypted, public or unlocked backend — state
  holds secrets in plaintext.
- Logging / audit trails disabled; no MFA delete; KMS keys with open policies.
- Serverless: function URLs without auth; over-broad execution roles; env vars with secrets.

## CI/CD (GitHub Actions, GitLab CI, Jenkins, others)

- **Untrusted code with secrets**: `pull_request_target` or `workflow_run` that checks out and
  runs PR code; self-hosted runners on public repos; GitLab pipelines for forks with protected
  variables exposed.
- **Expression injection**: `${{ github.event.issue.title }}`, PR titles, branch names,
  commit messages interpolated into `run:` scripts. Should go through `env:` instead.
- **Third-party actions** pinned by tag or branch rather than full commit SHA.
- **Permissions**: `permissions: write-all` or missing (defaults may be broad); long-lived
  cloud keys in secrets instead of OIDC.
- Secrets echoed to logs, written to artifacts, or passed to steps that run PR-controlled code.
- Caches or artifacts shared between trusted and untrusted pipelines (cache poisoning).
- Deploy steps reachable from non-protected branches; no required review.
- Jenkins: script console exposed, anonymous read, credentials in job configs.

## Web server / reverse proxy

- nginx / Apache / Caddy: directory listing; `alias` without trailing slash (path traversal
  off-by-slash); `proxy_pass` to a user-influenced host; missing `X-Forwarded-For` hygiene;
  weak TLS protocols / ciphers; version banners; default vhost serving the app for any Host
  (host header attacks); static locations exposing `.git`, `.env`, backups; `merge_slashes off`.
- Headers to expect on HTML responses: `Strict-Transport-Security`, a `Content-Security-Policy`
  that is not `unsafe-inline`-everything, `X-Content-Type-Options: nosniff`, frame protection,
  `Referrer-Policy`. Missing headers are low severity on their own; mention them once, grouped.
- Request smuggling surface: mixed HTTP versions / proxies with different parsing.

## Desktop / mobile packaging

- Tauri (`tauri.conf.json`, `capabilities/*.json`): `csp: null` or containing `unsafe-inline` /
  `unsafe-eval`; fs / shell / http scopes of `**` or `$HOME/**`; `shell.open: true` with no
  regex; `dangerousRemoteDomainIpcAccess`; `withGlobalTauri: true` together with remote
  content; updater without `pubkey` or over HTTP; devtools enabled in release.
- Electron: see vuln-classes §17.
- Android manifest: `debuggable`, `allowBackup`, `usesCleartextTraffic`, exported components.
- iOS `Info.plist`: `NSAllowsArbitraryLoads`.
- Secrets compiled into the client: assume anything shipped to a user is public.

## Operating system / server (when the target is a host the user owns)

Only with access the user has given. Look at: listening services and their bind addresses;
SSH config (`PermitRootLogin`, password auth); sudoers (`NOPASSWD: ALL`); world-writable files
in service paths; cron jobs running writable scripts as root; SUID binaries outside the
distribution set; unattended upgrades; firewall default policy; outdated kernel / packages;
services running as root that need not; credentials in shell history and dotfiles.
