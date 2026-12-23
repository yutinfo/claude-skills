# Authentication, sessions and authorization

Read this when the code decides **who the caller is** or **what they may do**: login, sessions, cookies, JWT, OAuth / OIDC, API keys, passwords, MFA, reset / invite / magic-link flows, roles, tenants, admin tools, service-to-service calls. It owns rules S7, S8 and S9.
Use the framework's or identity provider's mechanism first (S7) and hand-write only what it lacks, to the requirements below. Exact APIs per language: `references/lang/<language>.md`.

## Contents

1. [Baseline](#baseline) · 2. [Choose the mechanism](#choose-the-mechanism) · 3. [Sessions and cookies](#sessions-and-cookies) · 4. [JWT done right](#jwt-done-right) · 5. [OAuth 2.x and OpenID Connect](#oauth-2x-and-openid-connect) · 6. [API keys](#api-keys) · 7. [Passwords](#passwords) · 8. [Login hardening and MFA](#login-hardening-and-mfa) · 9. [Account flows](#account-flows) · 10. [Authorization](#authorization) · 11. [Multi-tenancy](#multi-tenancy) · 12. [Admin and impersonation](#admin-and-impersonation) · 13. [Service-to-service identity](#service-to-service-identity) · 14. [Authorization test matrix](#authorization-test-matrix) · 15. [Checklist](#checklist)

## Baseline

Checked 2026-12. Numbers quoted in this file come from these sources.

| Source | Status | Settles |
|---|---|---|
| OAuth 2.1 | **Not an RFC.** Active IETF Internet-Draft `draft-ietf-oauth-v2-1-18` (2026-12-11) | Consolidates OAuth 2.0 and its security practices into one document |
| RFC 9700 (BCP 240, 2025-01) | Published; normative today | OAuth 2.0 security: PKCE, exact redirect matching, no implicit, no password grant |
| RFC 10017 (BCP, 2026-08) | Published | OAuth for browser-based apps: backend-for-frontend first |
| RFC 8725 (BCP 225) · RFC 9068 · RFC 9864 | Published | JWT validation rules · JWT access tokens (`typ: at+jwt`) · algorithm name `Ed25519` replaces the deprecated `EdDSA` |
| NIST SP 800-63B-4 (2025-07) | Final | Password length and policy, SMS as a "restricted" authenticator, reauthentication times |
| OWASP Password Storage Cheat Sheet | Living document | Hashing parameters in [Passwords](#passwords) |
| OWASP API Security Top 10, 2023 edition (latest) | Published | API1 BOLA, API3 BOPLA, API5 BFLA |
| OWASP Top 10:2025 | Published | A01 Broken Access Control, A07 Authentication Failures |
| W3C Web Authentication Level 3 | Recommendation (2026-08-25) | Passkey ceremony checks in [Login hardening and MFA](#login-hardening-and-mfa) |

## Choose the mechanism

**S7.** Pick by client type. A stateless token is not "more modern" than a session; it trades revocation for not calling the issuer.

| Client | Use | Credential lives in | Never |
|---|---|---|---|
| Server-rendered browser app | Server-side session, opaque id in a cookie | `__Host-` `HttpOnly` cookie | JWT as the session |
| SPA + your own API | Same cookie session, served by the API or a backend-for-frontend (BFF) | Same cookie | Tokens in `localStorage` / `sessionStorage` |
| SPA + external identity provider | BFF: the backend is the OAuth client, keeps the tokens, gives the browser a cookie session (RFC 10017's first choice) | Tokens server-side; cookie in the browser | Implicit flow |
| Mobile / desktop app | Authorization code + PKCE in the system browser; access token 5–15 min + rotating refresh token | iOS Keychain / Android Keystore | Embedded WebView login, password grant, a client secret in the app |
| CLI or device without a browser | OAuth device authorization grant (RFC 8628) | OS keychain | Asking for the password |
| Third party acting for your user | Authorization code + PKCE, scoped | Their backend | Collecting the user's password |
| Third party / script acting for an account | Scoped API key (see [API keys](#api-keys)) | Their secret manager | Key in a URL |
| Service-to-service | mTLS, workload identity, or OAuth client credentials (see [Service-to-service identity](#service-to-service-identity)) | Platform-issued, short-lived | One shared static secret |

Opaque token or JWT for an API? Opaque (random string, looked up or introspected per RFC 7662) when instant revocation matters and the API can reach the issuer; JWT when a verifier must work without calling the issuer and a stale window of minutes is acceptable.

## Sessions and cookies

**S7, S9.** The session id is a temporary password: unguessable, rotated when privilege changes, dead on logout.

| Requirement | Rule |
|---|---|
| Id | At least 128 bits from a CSPRNG (32 random bytes is the simple choice); no user id, timestamp or meaning inside. Created by the server only: never accept an id from a URL, a form field or a pre-login cookie value |
| Store | Server-side (database / Redis): `user_id`, `created_at`, `last_seen_at`, authentication level. Key the store by `SHA-256(id)` so a leaked store does not yield usable ids |
| Rotation | New id, old record deleted, at: login, MFA completion, role or privilege change, password change. This is the fix for **session fixation** |
| Rotation call | `session_regenerate_id(true)` (PHP) · `$request->session()->regenerate()` (Laravel) · `reset_session` (Rails) · `req.session.regenerate(cb)` (express-session) · Django's `login()` already calls `cycle_key()` |
| Idle timeout | 15–30 min ordinary apps, 2–5 min high-value (OWASP). Checked on the server against `last_seen_at`, not by cookie `Max-Age` |
| Absolute timeout | 4–8 h for a workday app (OWASP); NIST AAL2: reauthenticate within 24 h, 1 h inactivity. Checked against `created_at` |
| Logout | Delete the server record, then clear the cookie. Password change, password reset and MFA change delete **all other** sessions of that user |
| "Remember me" | A separate random token, stored hashed, rotated on each use, revocable; sensitive actions still require a fresh login |

The session cookie, complete: `Set-Cookie: __Host-sid=<id>; Path=/; Secure; HttpOnly; SameSite=Lax`

| Attribute | Effect | Rule |
|---|---|---|
| `HttpOnly` | JavaScript cannot read it | Always: an XSS cannot copy the id out |
| `Secure` | Sent over HTTPS only | Always |
| `SameSite` | `Lax`: sent on top-level cross-site GET navigation only. `Strict`: never cross-site | Set it explicitly. `Lax` at minimum; `Strict` for admin surfaces and API-only cookies. `None` only for genuine cross-site embedding, with `Secure` |
| `__Host-` prefix | Browser rejects the cookie unless it has `Secure`, `Path=/` and no `Domain` | Use it: a sibling subdomain can no longer overwrite the session cookie |
| `Domain` · `Path` | `Domain` widens the cookie to all subdomains; `Path` limits which request paths receive it | Omit `Domain`. `Path=/` (required by `__Host-`); `Path` is not a security boundary, because script on the same origin reaches every path |

- `SameSite` is defence in depth, not the CSRF defence. Every cookie-authenticated state change still needs one (S15, `references/security.md`).
- Client-side cookie sessions (signed or encrypted payload: Rails `CookieStore`, Flask default) cannot be revoked and replay after logout. Use a server-side store when logout must be final.

**Verify:** tests assert that (1) the cookie value differs before and after login, (2) the pre-logout id gets 401 afterwards, (3) the `Set-Cookie` header carries every flag above, (4) a session older than the absolute timeout is rejected even when active.

## JWT done right

**S7.** Do not use a JWT as the session of a first-party browser app: it cannot be revoked before `exp`, and every check below becomes your job. Use it when an API must verify callers without calling the issuer.

Reject the token unless **all** of these pass:

| Check | Rule | Attack it stops |
|---|---|---|
| Algorithm | Fixed allowlist in code: `["RS256"]`, `["ES256"]` or `["Ed25519"]` (issuers older than RFC 9864 emit the same algorithm as `"EdDSA"`; pin the one your issuer emits). Never read from the token header; never `none` | Unsigned tokens |
| One key type per verifier | Never allow `HS*` together with `RS*` / `ES*` | RS / HS confusion: token signed with HS256 using the public key as the secret |
| Key | From your configured JWKS URL or key file, selected by `kid`. Ignore the token's `jku`, `x5u`, `x5c`, `jwk` headers; treat `kid` as untrusted input | Attacker-supplied key |
| `exp` | Required and enforced; `nbf` honoured; clock leeway at most 60 s | Eternal tokens |
| `iss` | Exact match with the one issuer you trust | Tokens from another tenant or environment |
| `aud` | Contains this API's own identifier | A token issued for another API replayed here |
| Token type | Access tokens only: when the issuer follows RFC 9068, require header `typ: at+jwt` (jose option `typ: "at+jwt"`). An OIDC ID token is not an API credential | ID token used as access token |

```ts
import { createRemoteJWKSet, decodeJwt, jwtVerify } from "jose";

// BAD: decodeJwt only base64-decodes; anyone can write their own "sub" and "role"
function identifyBad(token: string) {
  return decodeJwt(token).sub;
}

// GOOD: signature, pinned algorithm, issuer, audience and expiry are all enforced
const JWKS = createRemoteJWKSet(new URL(config.jwksUrl), { timeoutDuration: 5000 }); // module scope: keys are cached
async function identify(token: string): Promise<string> {
  const { payload } = await jwtVerify(token, JWKS, {
    algorithms: ["RS256"],
    issuer: config.issuer,
    audience: config.apiAudience,
    requiredClaims: ["exp", "sub"], // jose checks exp only when present, so require it
    clockTolerance: 30,
  });
  if (typeof payload.sub !== "string") throw new Error("sub is not a string"); // jose checks presence, not type
  return payload.sub; // any thrown error -> 401 with a generic body (S16)
}
```

- **HS256** only when issuer and verifier are the same service; the secret is at least 32 random bytes from the secret manager (S11).
- **Payload is readable by anyone** (base64url, not encryption): no secrets, no personal data beyond an opaque `sub`. Keep it small; it travels on every request (P8).
- **Lifetimes:** access token 5–15 min. Refresh token: opaque random, stored hashed, single-use and rotated, with a fixed maximum lifetime for the whole chain that rotation never extends.
- **Refresh rotation with reuse detection:** (1) store `SHA-256(token)`, `family_id`, `user_id`, `client_id`, `expires_at`, `used_at`, `revoked_at`; (2) on refresh, one conditional `UPDATE … SET used_at = now WHERE token_hash = ? AND used_at IS NULL AND revoked_at IS NULL AND expires_at > now` (S14); (3) one row updated: issue a new access token and a new refresh token in the same family; (4) zero rows and the hash exists with `used_at` set: the token was replayed, so set `revoked_at` on **every** row of the family (step 2 then also refuses the thief's unused successor), log a security event, force login; (5) logout and credential change revoke the family the same way.
- **Refresh retries:** clients run one refresh at a time (single-flight), or two parallel calls trip step 4. A client that retries after a lost response trips it too and must log in again: accept that by default. Only when those forced logins are a measured problem, let a token whose `used_at` is less than 10 s old mint one more successor instead of revoking, and state in the report that a replay inside that window goes undetected.
- **Revocation:** pick one and name it in the report.

| Strategy | Cost | Use when |
|---|---|---|
| Short `exp` only | None; stolen token lives up to 15 min | Low-risk APIs |
| Per-user `tokens_valid_after` timestamp compared with `iat` | One cached lookup per request | "Log out everywhere", password change |
| Denylist of `jti` with TTL = remaining lifetime | One cache lookup per request | Revoking single tokens |
| Opaque token + introspection | One call or cache hit per request | Instant revocation is a requirement |

- **Storage.** Browser: best is no token in the browser (BFF cookie session). Otherwise access token in memory only, refresh token in an `HttpOnly; Secure; SameSite=Strict` cookie with `Path` limited to the refresh endpoint. Never `localStorage` / `sessionStorage`: any XSS reads them. Mobile: Keychain / Keystore-backed storage, never plain preferences or files. Details: `references/client-side.md`.
- **JWKS and rotation.** Cache the key set in memory; on an unknown `kid` refetch at most once per cooldown (jose: 30 s), with a timeout (P11). As issuer: publish the new key in the JWKS before signing with it, and keep the old key published until the last token signed with it has expired.

**Verify:** tests send (1) a token with `alg: none`, (2) an HS256 token signed with the public key, (3) expired, (4) wrong `aud`, (5) wrong `iss`, (6) no `exp`, (7) one flipped signature character. Each must return 401.

## OAuth 2.x and OpenID Connect

**S7.** OAuth 2.1 is still a draft (see Baseline). Its rules are already binding through RFC 9700 and enforced by current libraries and providers, so write "OAuth 2.0 with RFC 9700 practices", not "the OAuth 2.1 standard". Use a maintained OAuth / OIDC client library (`references/frameworks.md`); never hand-roll the flow.

| Rule | Detail |
|---|---|
| One flow | Authorization code + PKCE with `code_challenge_method=S256` for **every** client: server web app, SPA, mobile. The `plain` method is forbidden |
| Never | Implicit grant (`response_type=token`) and resource owner password credentials grant (`grant_type=password`): RFC 9700: implicit SHOULD NOT be used, password grant MUST NOT be used; the OAuth 2.1 draft omits both |
| `state` | Random per request, bound to the browser session, compared on the callback (login CSRF). Keep the PKCE `code_verifier` in the same server-side session record; a public client keeps it in memory or `sessionStorage` until the callback, never in the URL |
| `nonce` (OIDC) | Random per request; must equal the `nonce` claim of the returned ID token |
| Redirect URI | Authorization server: exact string match against registered URIs, no wildcards or prefixes (only the port of a native app's loopback URI may vary). Client: send a configured constant, never one built from the request `Host` |
| Native apps | System browser (not a WebView); redirect to a claimed `https` URL (Universal Link / App Link) or `http://127.0.0.1:<port>` (RFC 8252) |
| Authorization code | Single use, lifetime at most 10 min |
| Client authentication | Confidential clients authenticate at the token endpoint, preferably `private_key_jwt` or mTLS. SPAs and mobile apps are public clients: no secret exists, do not ship one |
| Tokens in transit | `Authorization: Bearer` header; never a URL query parameter |
| Refresh tokens, public clients | Rotated on every use or sender-constrained (DPoP, RFC 9449), with a maximum lifetime |
| Several identity providers | Check the `iss` response parameter (RFC 9207) or use a distinct redirect URI per provider (mix-up attack) |

**ID token validation (OIDC Core §3.1.3.7):** signature with the issuer's keys and a pinned algorithm; `iss` exact; `aud` contains your `client_id` and no untrusted audience; `azp`, when present, equals your `client_id`; `exp` in the future; `nonce` equals the one you sent. Then key the local account on the pair (`iss`, `sub`). Never link accounts by `email` unless `email_verified` is `true` *and* you trust that provider for that domain: otherwise an attacker registers the victim's address at another provider and takes over the account.

**ID token vs access token.** The ID token tells the *client* who logged in; it is never sent to an API. The access token is for the *API*; the client does not parse it.

**Scopes vs roles.** A scope (`invoices:read`) limits what the *client application* was delegated to do. A role or permission says what the *user* may do. The API checks both, and then still checks the object (S8): a valid scope never proves that this invoice belongs to this caller.

**Verify:** tests for callback with missing or wrong `state` (rejected), replayed code (rejected), ID token with wrong `nonce` / `aud` (rejected); the registered redirect URI list contains no wildcard.

## API keys

**S7, S11.** An API key is a password for a machine: random, hashed at rest, scoped, replaceable.

1. **Generate** 32 bytes from a CSPRNG, encoded base62 or base64url, behind a recognisable prefix: `acme_live_<random>`. The prefix lets secret scanners and log redaction find leaked keys.
2. **Show once**, at creation. Store `SHA-256(key)` in a uniquely indexed column plus a short non-secret key id for display. A fast hash is correct here because the key has 256 bits of entropy; a password hash would make every request cost a login.
3. **Look up by the hash** (`WHERE key_hash = ?`); never compare raw keys with `==`.
4. **Scope** each key: permissions, tenant, optional IP allowlist, `expires_at`, `created_by`, `last_used_at`. Default to the least permission.
5. **Rotate without downtime:** allow two active keys per client; revoking deletes or flags the row and takes effect on the next request.
6. **Transport** in `Authorization: Bearer <key>` or a dedicated header. Never in a URL (access logs, `Referer`, browser history) and never in browser or mobile code.
7. Rate-limit per key (S13); log the key id, never the key (S11). The key authenticates the client; every object is still authorized (S8).

**Verify:** the database holds no raw key; a revoked or expired key returns 401; a key scoped to tenant A returns 404 for tenant B's objects.

## Passwords

**S9.** Slow, salted, memory-hard hashing through a library that emits a self-describing string (algorithm, parameters, salt). Minimum parameters from the OWASP Password Storage Cheat Sheet:

| Algorithm | Minimum (any listed set is equivalent) | Use when |
|---|---|---|
| **Argon2id** | m=19456 KiB (19 MiB), t=2, p=1 · or m=47104, t=1 · m=12288, t=3 · m=9216, t=4 · m=7168, t=5 (all p=1) | Default for new systems |
| scrypt | N=2^17, r=8, p=1 · or N=2^16, p=2 · N=2^15, p=3 · N=2^14, p=5 · N=2^13, p=10 (all r=8) | Argon2id is unavailable |
| bcrypt | Work factor 10 or more; input limited to 72 bytes | Legacy systems only |
| PBKDF2 | HMAC-SHA-256 with 600,000 iterations · HMAC-SHA-512 with 220,000 | FIPS-140 is required |

- **Tune upward** on production hardware as far as one hash stays under 1 second (OWASP). Hashing is CPU- and memory-bound: in an async runtime run it on a worker thread (P9), and bound concurrent hashes so `memory × concurrency` fits in RAM (S13).
- **Rehash on login.** After a successful verify, if the stored string uses older parameters or an older algorithm, hash the just-verified password with current settings and store it. Legacy MD5 / SHA-1 hashes: wrap them now (`argon2id(old_hash)`), flag the row, replace on the next login.
- **bcrypt's 72-byte limit:** bytes past 72 are ignored, or the library raises. Enforce a 72-byte maximum, or prefer Argon2id. If pre-hashing is unavoidable, OWASP's form is `bcrypt(base64(hmac-sha384(password, pepper)))`; never feed raw digest bytes (a NUL byte truncates) or an unkeyed hash.
- **Pepper (optional, defence in depth):** a random key from the secret manager, never in the database, applied as HMAC over the password before hashing or over the finished hash. Store a pepper version per row: a pepper cannot be rotated without the user's password.
- **Policy (NIST SP 800-63B-4):** minimum 15 characters when the password is the only factor, minimum 8 when MFA is required; accept at least 64 characters, all Unicode and spaces, counting one character per code point; normalize to Unicode NFC before hashing, at set and at verify (the same password typed on two keyboards can differ in bytes); **no composition rules** (no "one digit, one symbol"); **no periodic expiry**, force a change only on evidence of compromise; no hints or security questions. Cap the accepted length (for example 128 characters) so hashing cost is bounded.
- **Breached-password check** when a password is set or changed: send the first 5 hex characters of its SHA-1 to `https://api.pwnedpasswords.com/range/<prefix>` with header `Add-Padding: true` and compare the returned suffixes locally (k-anonymity: the password never leaves). Timeout 2 s (P11); on failure fall back to a local list of common passwords.
- Allow paste and password managers. Never log, email, return or silently truncate a password.

```python
import hashlib, secrets
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

# BAD: fast unsalted hash, == leaks timing, the early return reveals which emails exist
def check_login_bad(repo, email, password):
    user = repo.find_by_email(email)
    if user is None:
        return "unknown email"
    return hashlib.sha256(password.encode()).hexdigest() == user.password_hash

# GOOD: Argon2id, the same work for known and unknown accounts, rehash when outdated
ph = PasswordHasher()  # argon2-cffi defaults (m=65536, t=3, p=4) exceed the OWASP minimum
DUMMY_HASH = ph.hash(secrets.token_urlsafe(32))

def check_login(repo, email: str, password: str):
    user = repo.find_by_email(email)
    stored = (user.password_hash if user else None) or DUMMY_HASH  # unknown or passwordless (SSO-only): still one hash
    try:
        ph.verify(stored, password)
    except (VerificationError, InvalidHashError):
        return None  # caller answers "Invalid email or password" in every failure case
    if stored is DUMMY_HASH:
        return None
    if ph.check_needs_rehash(stored):
        repo.set_password_hash(user.id, ph.hash(password))
    return user
```

**Verify:** stored values start with `$argon2id$`; a test logs in with an old-parameter hash and asserts the stored hash changed; a 15-character passphrase without digits is accepted; a breached password is refused.

## Login hardening and MFA

**S9, S13.** Assume the attacker has a list of valid emails and a billion leaked passwords.

- **Uniform answers.** Unknown account, wrong password, locked account, unverified account: same status code, same body (`Invalid email or password`), comparable time. The same applies to registration and reset ("If the address exists, we sent a link").
- **Throttle on two keys at once**, counted in a shared store (Redis / database), never in process memory:

| Key | Starting point | Catches |
|---|---|---|
| Per account | Keyed by the normalized submitted identifier, **whether or not that account exists** (throttling only real accounts reveals which ones are real). Delay doubling after 5 consecutive failures (1 s, 2 s, 4 s … capped at 15 min); NIST's ceiling is 100 consecutive failures before the authenticator is disabled | Guessing one account from many IPs |
| Per IP / device | A fixed budget of failures per minute across all accounts | Password spraying: many accounts, one try each |

- **Backoff, not permanent lockout.** A hard lock lets anyone lock out a victim by failing on purpose. Locks expire by themselves, and a completed password reset clears them. Algorithms: `references/concurrency-resilience.md`.
- **Credential-stuffing signals:** many distinct usernames from one IP or network, one username from many IPs, a failure ratio far above normal, known-breached pairs, a new device or country for the account. Respond by stepping up (MFA, CAPTCHA) and emailing the user on a new-device login. MFA is the primary defence.

| Factor | Strength | Implementation rules |
|---|---|---|
| WebAuthn / passkeys | Phishing-resistant: the credential is bound to your origin. Prefer it | Use a WebAuthn library, never hand-written parsing. Challenge: at least 16 random bytes, server-stored, single-use. Verify challenge, origin, RP ID and signature; store credential id, public key and signature counter (when either the stored or the new value is non-zero and the new one is not greater, flag a possible cloned key; synced passkeys send 0). Require user verification when the passkey is the only factor. Let users register several |
| TOTP (RFC 6238) | Good; can be phished in real time | 160-bit random secret, encrypted at rest (it cannot be hashed). 6 digits, 30 s step. Accept at most one step either side. Reject a time step already accepted. Throttle attempts. Enable only after the user proves one valid code |
| Recovery codes | Backup only | 10 codes of 24 random base32 characters (120 bits), shown once in groups of 4. Strip separators and uppercase the input, store `SHA-256(code)` per user, and consume with the single-use conditional `UPDATE` of [Account flows](#account-flows): one indexed lookup per attempt. A code under 112 bits must instead go through the password hasher (NIST), which costs one slow hash per unused code per attempt: avoid it. Throttle attempts like passwords; regenerating invalidates the old set |
| SMS / voice code | **Weak:** SIM swap, number porting, SS7 interception, phishing; NIST classes it "restricted" | Fallback only, never for high-value accounts; throttle sends (cost and harassment) |
| Push approval | Prone to approval fatigue | Require number matching |

- **State machine:** after the password step the session is `mfa_pending` and can reach only the MFA endpoints. On success rotate the session id and mark it fully authenticated.
- **Step-up:** require a login or MFA within the last 5–15 minutes before: password, email or MFA change, API key creation, payouts, data export, role grants.
- **Post-login redirect** (`next`, `return_to`): accept only a relative path that starts with one `/` and is not `//` or `/\`, or a URL on an allowlist (S15). Otherwise the login page becomes a phishing relay.
- Adding, changing or removing a factor requires an existing factor, notifies the user by email, and ends other sessions. A password reset must not disable MFA.

**Verify:** tests show identical status and body for unknown and known emails; the 6th rapid failure is delayed or refused; a TOTP code is rejected on second use; an `mfa_pending` session gets 401 on a normal endpoint.

## Account flows

**S9, S14.** Every emailed link or code is a credential. Requirements shared by all flows:

1. **Token:** 32 bytes from a CSPRNG, base64url (`secrets.token_urlsafe(32)`). Not derived from the user id, time or a counter.
2. **At rest:** store only `SHA-256(token)` with `user_id`, `purpose`, `expires_at`, `used_at`. A database leak then yields no usable links.
3. **Purpose-bound:** a verification token cannot reset a password. A new token invalidates older unused tokens of the same purpose.
4. **Single use, atomically:** one conditional `UPDATE` (below). Zero rows means reject.
5. **Enumeration-resistant:** same response and timing whether or not the account exists. Enqueue the email (P13) so the send time does not differ.
6. **Host-header safe:** build the link from configuration (`APP_BASE_URL`), never from `Host` or `X-Forwarded-Host`. Otherwise a forged header mails the victim a link to the attacker's domain.
7. **Throttle** requests per account and per IP (S13). A request alone changes nothing on the account.
8. **`GET` shows a form, `POST` consumes.** Mail scanners prefetch links. Send `Referrer-Policy: same-origin` on the landing page (`no-referrer` makes the browser post the form with `Origin: null`, which origin-based CSRF checks such as Rails' reject) and load no third-party scripts there.
9. **Afterwards:** delete all sessions and refresh tokens of the user when a credential changed, and notify the user by email.
10. **Short numeric codes** (6 digits is only 20 bits): from a CSPRNG, bound to the account and purpose, stored as HMAC-SHA-256 under a server key (a bare hash of 6 digits is reversed by enumeration) and compared in constant time (S10). At most 5 attempts, counted **before** comparing by an atomic `UPDATE … SET attempts = attempts + 1 WHERE … AND attempts < 5` (zero rows: reject and invalidate), so parallel guesses cannot pass the cap (S14).

```sql
-- GOOD: checks unused + unexpired + purpose and marks the token used in one statement
UPDATE account_tokens
SET used_at = CURRENT_TIMESTAMP
WHERE token_hash = $1 AND purpose = 'password_reset'
  AND used_at IS NULL AND expires_at > CURRENT_TIMESTAMP
RETURNING user_id;
-- MySQL / MariaDB have no UPDATE … RETURNING: require exactly 1 affected row, then SELECT user_id by token_hash
```

| Flow | Default expiry | Flow-specific requirements |
|---|---|---|
| Registration + email verification | 24 h | Same on-screen answer for a new and an already-registered address; mail the existing owner "you already have an account". Nothing that trusts the email works before verification |
| Password reset | 15–60 min | New password passes the full policy; then delete every session, every reset token, and clear login backoff. Do not log the user in automatically; MFA still applies at the next login |
| Email change | 1 h | Step-up first. Verify the **new** address by token before switching. Notify the **old** address with a way to object. End other sessions |
| Invitation | 3–7 days | Bound to the invited email, tenant and role. The inviter must be allowed to grant that role. The accepting account must control that email. Revocable |
| Magic link | 10–15 min | Equivalent to a password. Bind to the requesting browser (a cookie set on request, required on use) so a forwarded or phished link fails. Rotate the session |
| One-time code (email / SMS) | 5–10 min | Requirement 10, plus a resend throttle |

**Verify:** tests for each flow: token works once and fails the second time; fails after expiry; fails for another purpose; response for an unknown email equals the response for a known one; a request with `Host: evil.example` still produces a link to the configured host; old sessions get 401 after a reset.

## Authorization

**S8.** Deny by default, decide on the server on every request, and decide about *this object*, not only about this route.

| Model | Decision input | Pick when |
|---|---|---|
| RBAC | User's roles, mapped to permissions | A few stable roles. Check permissions (`invoice:approve`) in code and map roles to permissions in one place; never scatter `if role == "admin"` |
| ABAC | Attributes of user, object and context | Rules depend on data: "managers approve invoices under 10,000 in their own department" |
| ReBAC (relationship-based) | A graph: user → member of team → owner of folder → parent of document | Sharing, nested groups or folders, per-object grants |

Most applications need RBAC for functions plus ownership / tenant (one relationship) for objects. All three levels must hold:

| Level | Question | OWASP API Top 10 2023 | Enforce with |
|---|---|---|---|
| Function | May this caller use this operation at all? | API5 **BFLA** (Broken Function Level Authorization) | A guard or policy on every route, admin routes included; a route with no declared policy fails closed |
| Object | May this caller touch **this** record? | API1 **BOLA** (Broken Object Level Authorization, also IDOR) | Owner / tenant scoping in the query **and** a policy check in the service layer, for every id in the path, query, body, nested or bulk |
| Property | Which fields may this caller read or write? | API3 **BOPLA** (Broken Object Property Level Authorization: excessive data exposure + mass assignment) | An output DTO per audience (S12) and an input allowlist schema |

```python
# BAD: any logged-in user reads any invoice by changing the id (BOLA)
def get_invoice_bad(cur, caller, invoice_id: int):
    cur.execute("SELECT id, total_cents, status FROM invoices WHERE id = %s", (invoice_id,))
    return cur.fetchone()

# GOOD (owner-only resource): tenant and owner come from the authenticated context and scope the query itself
def get_invoice(cur, caller, invoice_id: int):
    cur.execute(
        "SELECT id, total_cents, status FROM invoices"
        " WHERE id = %s AND tenant_id = %s AND owner_id = %s",
        (invoice_id, caller.tenant_id, caller.user_id),
    )
    row = cur.fetchone()
    if row is None:
        raise NotFound()  # the same 404 for "does not exist" and "not yours"
    return row
```

- **Identity comes only from the verified session or token.** Never from the body, the query, a hidden field or a client-sent header such as `X-User-Id` / `X-Tenant-Id`.
- **Three places, each for a reason:** the route guard stops anonymous and wrong-role callers early; the service-layer check covers every entry point (HTTP, GraphQL resolver, job, CLI); the scoped query makes a forgotten check return nothing.
- **Every path to the data:** lists, search, counts, exports, autocomplete, file downloads and bulk endpoints are scoped too. For `/orders/{id}/items/{itemId}` verify that the item belongs to the order and the order to the caller.
- **404 or 403:** 404 when the caller may not know the object exists; 403 when they can see it but not perform the action.
- **An unguessable id (UUID) is not authorization.** Hiding a button is not authorization.
- **State is part of the rule** ("only a draft may be edited"): put it in the conditional `UPDATE … WHERE status = 'draft'` so check and write are atomic (S14).
- **Fresh decisions:** read roles from the database or a short-TTL cache keyed by user and tenant (P12). A role baked into a long-lived token outlives its revocation.
- **Fail closed:** when the policy lookup errors or times out, deny (S16). Log denials with user id, action and object id.
- **Mass assignment (BOPLA):** never pass the request body to the ORM (`User.update(**body)`, `Object.assign(user, req.body)`, `Model::create($request->all())`). Build the write from a validated allowlist schema that rejects unknown fields (S2), one schema per audience. `role`, `is_admin`, `tenant_id`, `owner_id`, `status`, `price`, `balance`, `email_verified` are never client-writable.

```python
from pydantic import BaseModel, ConfigDict, Field

# BAD: every key in the body reaches the row: {"role": "admin"} or {"tenant_id": 7} is accepted
def update_profile_bad(repo, caller, body: dict):
    repo.update_user(caller.user_id, **body)

# GOOD: an allowlist schema; an unknown key such as "role" is a 400; the id comes from the session
class ProfileUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    display_name: str = Field(min_length=1, max_length=80)
    locale: str = Field(pattern="^(en|th)$")

def update_profile(repo, caller, body: dict):
    data = ProfileUpdate.model_validate(body)  # ValidationError -> 400
    repo.update_user(caller.user_id, display_name=data.display_name, locale=data.locale)
```

**Verify:** the [test matrix](#authorization-test-matrix), plus one test that walks the route table and fails for any route with neither a policy nor an entry in an explicit public list.

## Multi-tenancy

**S8, S12.** One missed filter leaks a customer's data to another customer. Make the filter structural, not remembered.

1. **Tenant id comes from the authenticated context only** (session, token claim, API key row). A tenant slug in the URL or an `X-Tenant-Id` header is a request: verify on every request that the caller is a member of that tenant.
2. **Every tenant-owned table has `tenant_id NOT NULL`, and every query filters on it** through one mechanism (repository base class, ORM global scope), not by hand per query. Include `tenant_id` in unique keys and foreign keys (`UNIQUE (tenant_id, email)`), so a row cannot reference another tenant's row. SQL details: `references/data-access.md`.
3. **PostgreSQL row-level security as a backstop** for a forgotten filter: `ENABLE` **and** `FORCE ROW LEVEL SECURITY` on every tenant-owned table (without `FORCE` the table owner bypasses the policy); one policy `USING (tenant_id = current_setting('app.tenant_id'))` with the setting cast to the column's type; per request, inside the transaction, `SELECT set_config('app.tenant_id', $1, true)`, where `true` makes it transaction-local so a pooled connection cannot carry it to the next request. The application's database role is not the table owner, not a superuser and has no `BYPASSRLS` (superusers and `BYPASSRLS` roles skip every policy, even with `FORCE`). With the setting missing, queries fail or return nothing: closed, not open. RLS backs up rule 2; it does not replace it. Full SQL: `references/data-access.md`, section 12.

4. **Carry the tenant everywhere data goes:**

| Place | Rule |
|---|---|
| Cache | Tenant id in every key: `t:{tenant_id}:invoice:{id}` (P12) |
| Queue messages and background jobs | The message carries `tenant_id`; the worker re-establishes tenant context (and the RLS setting) before touching data, and clears it after |
| Files / object storage | Server-built prefix `tenants/{tenant_id}/…`; authorize before serving or signing a URL (S5) |
| Search indexes, exports, reports, webhooks | Filtered by tenant in the query, never after fetching |
| Request context | Request-scoped (context object, async-local), never a module-level global that a concurrent request or reused worker can inherit |
| Logs, rate limits, quotas | Tagged and counted per tenant |

5. **Cross-tenant access for support staff** is a separate, explicit, audited path (next section), never a missing filter.

**Verify:** fixtures always contain two tenants. For every endpoint, tenant A's credentials against tenant B's ids return 404; list endpoints never contain B's rows; a job enqueued for A changes nothing of B; a cache entry written for A is not served to B.

## Admin and impersonation

**S8, S19.** Admin features are the highest-value target; treat them as a separate product.

- **Separate surface:** own route prefix or host, not reachable from the public internet where possible (VPN, IP allowlist, identity-aware proxy). MFA mandatory, short idle timeout, `SameSite=Strict` cookie, no shared accounts.
- **Step-up** before role grants, exports, impersonation, tenant deletion and payouts.
- **Role changes:** nobody grants a role above their own or edits their own roles; the last admin of a tenant cannot be removed.
- **Impersonation** is a new session carrying both `actor_id` (the staff member) and `subject_id` (the user), never a login with the user's credentials. It needs its own permission and a recorded reason, expires within 60 minutes, shows a visible banner, and cannot change the password, email or MFA, view secrets or payment data, or target another admin.
- **Audit trail**, append-only (the application role has no `UPDATE` / `DELETE` on it): actor, impersonated subject, action, object id, tenant, time, source IP, allowed or denied, old and new value for permission changes. Events: login success and failure, MFA / password / email change, role grant and revoke, API key creation and revocation, impersonation start and stop, exports, authorization denials. No passwords, tokens or secrets in it (S11).

**Verify:** a normal user gets 404 or 403 on every admin route; an impersonation session cannot change the password; each admin action in a test leaves exactly one audit row with both ids.

## Service-to-service identity

**S7, S11.** "It is on the internal network" is not identity. Each service proves who it is with a short-lived credential it did not copy from another service.

| Option | How | Notes |
|---|---|---|
| mTLS | Both sides present certificates from an internal CA; the caller is identified by the certificate SAN (for example a SPIFFE ID `spiffe://<trust-domain>/<workload>`) and checked against a per-endpoint allowlist | Certificates are short-lived and rotated automatically (service mesh, SPIRE). If a proxy terminates TLS, it sets the identity header and strips any inbound copy |
| Workload identity | The platform issues the credential: cloud IAM workload roles, Kubernetes projected service-account tokens (audience-bound, expiring) | No stored secret |
| OAuth client credentials | One client per service; `private_key_jwt` or mTLS client authentication; access tokens 5–15 min with `aud` = the target service and scopes per operation | Cache the token until shortly before expiry (P12); do not fetch one per request |

- **Never:** one static `INTERNAL_API_KEY` shared by all services; long-lived tokens copied between environments; trusting `X-User-Id` from any caller that is not the authenticated gateway.
- **Keep the end user in the decision.** Forward the user's token or exchange it (RFC 8693) so the downstream service authorizes the *user* as well as the calling service (S8). A service's own broad rights must not act on a user's unverified say-so.
- A static third-party secret that cannot be avoided lives in the secret manager, one per service, rotated (S11): `references/supply-chain-deploy.md`.

**Verify:** a call without a credential, with an expired one, and with another service's credential each return 401 or 403; no secret value appears in more than one service's configuration.

## Authorization test matrix

**S8.** Authorization bugs are absent checks, which no linter or type checker sees. Enumerate the cells and test each one.

1. **Actors:** anonymous (no token, expired token, tampered token), owner, another user in the same tenant, a user in another tenant, each role, tenant admin, suspended user.
2. **Resources × actions:** every route, including list, export, bulk and nested ones.
3. **Fill every cell with the expected status** before writing code. The "other user's object" and "other tenant's object" rows are mandatory for every route that takes an id.
4. **Table-driven test;** a denied write also asserts that nothing changed. A new route without rows fails review. The example below assumes this policy: owner and tenant admin read and write, the viewer role reads every invoice of its tenant, everyone else gets 404.

| Actor, against owner A's invoice in tenant T1 | `GET` | `PATCH` | `DELETE` |
|---|---|---|---|
| Anonymous / expired / tampered token | 401 | 401 | 401 |
| Owner A | 200 | 200 | 204 |
| User B, tenant T1, not owner | 404 | 404 | 404 |
| User C, tenant T2 | 404 | 404 | 404 |
| Viewer role, T1 | 200 | 403 | 403 |
| Tenant admin, T1 | 200 | 200 | 204 |
| Owner A sending `owner_id`, `tenant_id` or `role` in the body | – | 400 | – |

```python
import pytest

CASES = [  # (actor, method, expected status) against an invoice owned by alice in tenant t1
    ("anonymous", "GET", 401), ("alice", "GET", 200), ("alice", "DELETE", 204),
    ("bob_same_tenant", "GET", 404), ("bob_same_tenant", "DELETE", 404),
    ("carol_other_tenant", "GET", 404), ("carol_other_tenant", "PATCH", 404),
    ("viewer_t1", "GET", 200), ("viewer_t1", "PATCH", 403),
]

@pytest.mark.parametrize("actor,method,expected", CASES)
def test_invoice_authorization(client_for, alice_invoice, load_invoice, actor, method, expected):
    response = client_for(actor).request(method, f"/invoices/{alice_invoice.id}", json={"status": "void"})
    assert response.status_code == expected
    if expected >= 400:
        assert load_invoice(alice_invoice.id) == alice_invoice  # a denied request changed nothing
```

## Checklist

- [ ] Every non-public route authenticates; a route without a declared policy fails closed, and a test enforces it. (S7)
- [ ] Session id: CSPRNG, rotated at login and privilege change, deleted server-side at logout; idle and absolute timeouts enforced on the server. (S7)
- [ ] Session cookie is `__Host-`, `Secure`, `HttpOnly`, explicit `SameSite`, no `Domain`; state-changing requests have a CSRF defence. (S7, S15)
- [ ] JWT verification pins the algorithm and requires signature, `exp`, `iss` and `aud`; `none`, HS / RS confusion and ID tokens are rejected by tests. (S7)
- [ ] OAuth uses authorization code + PKCE (`S256`), `state`, exact redirect URIs; no implicit or password grant; ID token `nonce` and `aud` checked. (S7)
- [ ] No token in `localStorage` / `sessionStorage` or in a URL; refresh tokens are rotated, hashed at rest and revoked as a family on reuse. (S7, S11)
- [ ] Passwords use Argon2id (or scrypt / bcrypt / PBKDF2) at or above the table's parameters, are rehashed on login, and follow length-not-composition policy. (S9)
- [ ] Login, registration and reset answer identically for known and unknown accounts; failures are throttled per account and per IP. (S9, S13)
- [ ] Reset, verification, invitation and magic-link tokens: CSPRNG, stored hashed, expiring, single-use via a conditional `UPDATE`, links built from the configured host. API keys: CSPRNG, stored hashed, scoped, revocable, never in a URL. (S9, S14)
- [ ] Credential change (password, email, MFA) ends all other sessions and refresh tokens and notifies the user. (S9)
- [ ] Every read and write is checked against this caller: scoped query plus policy check; identity and tenant come only from the authenticated context. (S8)
- [ ] Writes use an allowlist schema; responses use DTOs; privilege fields are not client-writable. (S8, S12)
- [ ] Tenant id is in every query, cache key, queue message and file path; two-tenant tests exist for every endpoint. (S8, S12)
- [ ] Admin and impersonation actions require step-up, are time-boxed and write an append-only audit row with actor and subject. (S8, S19)
- [ ] Services authenticate each other with short-lived, per-service credentials; no shared static secret. (S7, S11)
- [ ] The authorization matrix test includes the "other user's object" and "other tenant's object" rows and passes. (S8)
