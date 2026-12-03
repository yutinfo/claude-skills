# Probing a running system

## Before anything

Active probing sends traffic to a machine someone operates. Doing it to a system without
permission can be illegal and can break things, so the bar is explicit:

1. The user said in this conversation that they own the target or are authorized to test it.
2. The user named the exact hosts / URLs. Scope is that list and nothing else — not sibling
   subdomains, not hosts found in config, not third-party services the app calls (payment
   providers, SSO, cloud APIs, CDNs).
3. If the target looks like production of a real business and the user's authorization is
   vague, ask once and plainly: which environment, and is testing it approved?

Record the authorization statement and scope in `findings.json` under `meta.scope` so the
report shows what was tested under what permission.

Localhost and containers the user just started are in scope once the user names them.

## What "non-destructive" means here

Allowed:
- Plain GET / HEAD / OPTIONS requests, and the app's own normal requests with benign values.
- Reading response headers, TLS parameters, banners, error pages.
- Requesting a short list of well-known paths that should not be public.
- One request to confirm a specific finding from the code (e.g. calling an endpoint without a
  token to confirm it answers), using harmless values and a read operation where possible.
- A light TCP connect check of common ports on a host the user named, when they asked for it.

Not allowed, even if asked — tell the user these need a dedicated, scheduled penetration test:
- Password guessing, credential stuffing, token brute force.
- Load, flood, or anything meant to exhaust resources.
- Payloads that write, delete or corrupt data, or that execute commands on the server.
- Pulling real user data out to "prove" a leak. Show that the door opens; do not walk through.
  One record with fields redacted, or just the response size and shape, is enough evidence.
- Pivoting from the named host to others reachable through it.
- Entering credentials into the target. If authenticated testing is needed, the user logs in
  and supplies a session for a test account they created for this purpose.

Keep the rate low (the script sleeps between requests). Stop if the target starts returning
errors that suggest it is struggling, and tell the user.

## Running the probe

```bash
python3 scripts/live_probe.py --authorized --target https://app.staging.example.com \
    [--target https://api.staging.example.com] [--ports] --out secops-out/live.json
```

`--authorized` is a deliberate speed bump: pass it only after the conditions above hold.
`--ports` adds a connect check of ~25 common service ports; use it when the user asked about
the host itself, not just the web app.

The script checks: HTTP → HTTPS redirect, TLS version and certificate validity / expiry,
legacy TLS acceptance, security headers, cookie flags, technology banners, CORS behaviour with
a foreign origin, allowed methods, a short list of sensitive paths (with soft-404 detection
and content signatures, so a login redirect is not reported as an exposed file), and GraphQL
introspection.

## Interpreting results

`live.json` contains `observations` (raw) and `leads` (pre-classified). Treat leads the same
way as code leads — verify before reporting:

- **Exposed `.git` / `.env` / backups / heap dumps**: usually High–Critical. Confirm by the
  content signature, not the status code. Do not download the whole thing.
- **CORS reflecting arbitrary origins with credentials**: High if the app uses cookie auth for
  the API; Low / Info if auth is by bearer header only.
- **Missing security headers**: Low, one grouped finding. HSTS missing on a login site is the
  one worth a separate line.
- **Cookie flags**: missing `HttpOnly` on a session cookie is Medium when XSS is plausible;
  missing `Secure` matters when any HTTP listener exists.
- **Banners / version disclosure**: Info, unless the version has a known serious CVE — then the
  finding is the outdated software, with the banner as evidence.
- **Legacy TLS (1.0 / 1.1) accepted, expired or mismatched certificate**: Medium.
- **Open ports**: the finding is the service that should not be reachable (database, cache,
  admin, debug), not the open port itself. Say what answered.
- **GraphQL introspection / API docs exposed**: Info to Low, higher if it reveals internal or
  admin operations that turn out to be callable.

## Combining with the code

The strongest findings come from both sides: the code shows an unauthenticated route or a
missing ownership check; one benign request to the running system shows it responds. Record
both the trace and the request / response summary as evidence, and set confidence to
`confirmed`.

If only the live side was tested (no source), say so in the limitations; black-box coverage
of logic and authorization flaws is far lower than with source.
