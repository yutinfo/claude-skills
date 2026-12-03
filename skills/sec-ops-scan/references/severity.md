# Severity and confidence

Rate what an attacker can actually do to *this* system as deployed, not the textbook worst
case for the bug class. Two questions decide it: how bad is the outcome, and how hard is it to
get there.

## Severity

| Level | Meaning | Typical examples |
|---|---|---|
| **critical** | Full compromise or mass data loss, by an unauthenticated or any low-privilege user, with no unusual preconditions. Fix now. | Pre-auth RCE; SQL injection on a public endpoint; auth bypass to admin; valid cloud / production credentials committed; exposed `.git` or `.env` with live secrets; deserialization of untrusted data reachable pre-auth |
| **high** | Serious breach of confidentiality, integrity or availability for many users or for the core asset, needing only ordinary access or a likely precondition. Fix this sprint. | IDOR exposing other users' data; stored XSS in a page admins view; SSRF reaching internal services / metadata; privilege escalation user → admin; path traversal reading arbitrary files; JWT signature not verified; reachable dependency CVE with public exploit |
| **medium** | Real impact but limited in scope, or needing a meaningful precondition (victim interaction, specific role, race, another bug). Schedule it. | Reflected XSS; CSRF on a meaningful action; weak password hashing; missing rate limit on login; open redirect usable for token theft; verbose errors leaking internals; container running privileged; legacy TLS |
| **low** | Weakens defenses or leaks a little; not directly exploitable on its own. Fix opportunistically. | Missing security headers; cookie without `SameSite`; version disclosure; weak randomness in a non-security context; dependency CVE in unreachable code; unpinned CI action |
| **info** | Hardening advice or an observation worth knowing. No vulnerability by itself. | Introspection enabled on an API that is public anyway; no security.txt; dev-only issues clearly not shipped |

Adjust **down** one level when: exploitation needs admin or equivalent already; the code is
dev / test only and demonstrably not deployed; a compensating control you verified blocks the
realistic path. Adjust **up** when: the asset is especially sensitive (payments, health data,
credentials, signing keys); the bug is wormable or trivially automatable at scale; it
completes a chain (rate the chain separately).

Do not inflate. A report where everything is High is a report where nothing is; readers
calibrate on the first finding they check.

## CVSS 3.1

Give a vector and score when you can justify each metric from what you saw; otherwise leave
`cvss` out rather than guess. Quick guide:

- `AV` Network / Adjacent / Local / Physical — where the attacker must be.
- `AC` Low / High — High only if success depends on conditions outside the attacker's control
  (a race, a specific configuration, a MITM position).
- `PR` None / Low / High — privileges needed before the attack.
- `UI` None / Required — does a victim have to do something?
- `S` Unchanged / Changed — Changed when impact crosses a security boundary (XSS: server bug,
  browser impact; container escape; SSRF into another system).
- `C` `I` `A` None / Low / High — High means total loss for the affected component.

Score bands: 9.0–10 critical, 7.0–8.9 high, 4.0–6.9 medium, 0.1–3.9 low. If your rubric
level and the CVSS band disagree, re-check both; if they still disagree, keep the rubric level
and say why in one sentence (CVSS ignores business context).

## Confidence

| Level | Requirement |
|---|---|
| **confirmed** | Complete source → sink trace read from code with every hop cited and no effective guard, *or* reproduced with a benign request against an in-scope system. |
| **likely** | Trace is complete in code, but one runtime fact is assumed (a config value, a deployment detail, a framework default). State the assumption. |
| **possible** | The sink is dangerous and input plausibly reaches it, but a hop is unverified (dynamic dispatch, code not in the repo). Keep only when impact would be high or critical, and state exactly what to check to settle it. |

Never present `possible` as fact. In the Thai report these appear as ยืนยันแล้ว / น่าจะเป็นไปได้สูง /
ต้องตรวจสอบเพิ่ม.

## Effort (for the remediation plan)

- **S** — hours: a config change, a one-line check, a library upgrade without breaking changes.
- **M** — days: touching several call sites, adding a shared helper, a migration, rotating a
  secret with coordination.
- **L** — weeks: redesigning authorization, replacing a framework or a serialization format,
  re-architecting tenancy.

Order the remediation plan by risk removed per unit of effort: critical / high with effort S
first, then the remaining critical / high, then cheap mediums, then the rest. Group findings
that share one fix into one plan item.
