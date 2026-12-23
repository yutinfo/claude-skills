# Client side — browser and mobile

**Read this when** the code renders UI in a browser or a mobile app, runs in a WebView, ships a JavaScript bundle, or is a server action / loader that feeds a UI.
It covers S3, S7, S11, S15 and P15 as they apply on the client. Exact language APIs are in `references/lang/`.

One fact decides most questions here: **the user, and any attacker who scripts the page or repackages the app, controls everything on the client.** Client code improves experience; only the server enforces.

## Contents

- **Security:** [Baseline](#baseline) · [XSS: output by context](#xss-output-by-context) · [Rich text and user HTML](#rich-text-and-user-html) · [URLs, links and redirects](#urls-links-and-redirects) · [Content-Security-Policy and Trusted Types](#content-security-policy-and-trusted-types) · [Tokens and session storage](#tokens-and-session-storage) · [CSRF and CORS from the client's side](#csrf-and-cors-from-the-clients-side) · [postMessage and other windows](#postmessage-and-other-windows) · [Third-party scripts](#third-party-scripts) · [Secrets and configuration in bundles](#secrets-and-configuration-in-bundles) · [Server actions, loaders and server components](#server-actions-loaders-and-server-components) · [Service workers and cached pages](#service-workers-and-cached-pages)
- **Browser performance:** [Core Web Vitals](#core-web-vitals) · [Rendering strategy](#rendering-strategy) · [Ship less JavaScript](#ship-less-javascript) · [Images, fonts and CSS](#images-fonts-and-css) · [Main thread and layout](#main-thread-and-layout) · [Long lists](#long-lists) · [State, re-renders and network](#state-re-renders-and-network)
- **Mobile and proof:** [Mobile security](#mobile-security) · [Mobile performance](#mobile-performance) · [Verify](#verify) · [Checklist](#checklist)

## Baseline

Checked 2026-12. Browser columns give the first supporting version.

| Item | Status |
|---|---|
| `Element.setHTML()` / `Sanitizer` | Chrome and Edge 146, Firefox 148, **not in Safari**: feature-detect and keep DOMPurify as the fallback |
| Trusted Types | Chrome and Edge 83, Firefox 148, Safari 26 |
| `Integrity-Policy` header | Chrome and Edge 138, Firefox 145, Safari 26 |
| `scheduler.yield()` | Chrome and Edge 129, Firefox 142, not in Safari: needs a fallback |
| `SameSite=Lax` when the attribute is missing | Default in Chrome and Edge only; Firefox and Safari do not apply it. Always set `SameSite` yourself |
| Current majors | React 19, Next.js 16, Vue 3, Nuxt 4, Svelte 5, SvelteKit 3, Angular 22, Astro 7, Vite 8 |
| Patched floor: Next.js | 16.4.5 or 15.5.29 (15 is supported until 2027-01). Earlier versions carry critical unauthenticated RCEs and cross-user cache leaks; 14 and older get no fix: upgrade |
| Patched floor: `react-server-dom-*` | 19.3.1, 19.2.9, 19.1.10 or 19.0.9 (CVE-2026-126187, RCE). Next.js bundles its own copy: upgrade `next`, not only `react` |
| Patched floor: others | DOMPurify 3.5.0, Astro 7.4.7 (RCE below 7.2.8), Nuxt 4.6.4 (RCE below 4.5.1), SvelteKit 3.1.1, React Router 8.5.1 or 7.18.5, `@angular/ssr` 22.1.7, Vite 8.3.7 |

The project's manifest decides; this table only tells you what is current. A patched floor is the lowest version without a known advisory on the checked date, **not a target**: advisories appear monthly, so install the newest patch of the major and run the dependency audit (S17).

## XSS: output by context

**S3.** Frameworks escape text and attribute values. They do not make a URL, raw HTML, a style or a script safe.

| Framework | Escaped by default | Escape hatch: treat as dangerous | `javascript:` in a bound `href` |
|---|---|---|---|
| React 19 | `{value}`, attributes | `dangerouslySetInnerHTML`, `ref.current.innerHTML` | Blocked. **React 18 and older: not blocked** |
| Vue 3 / Nuxt | `{{ value }}`, `:attr` | `v-html`, `innerHTML` in render functions, user text used as a `template` | Not blocked |
| Svelte 5 | `{value}`, attributes | `{@html value}` | Not blocked |
| Angular | `{{ value }}`; `[innerHTML]` and URLs are sanitized | `bypassSecurityTrustHtml` / `Script` / `Style` / `Url` / `ResourceUrl`, `nativeElement.innerHTML` | Sanitized |
| Astro | `{value}`, attributes | `set:html` | Not blocked |
| Plain DOM | `textContent`, `setAttribute` on non-URL, non-`on*` names | `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `setHTMLUnsafe`, `eval`, `new Function`, `setTimeout("string")` | Not blocked |

| Sink | Do |
|---|---|
| Data for a script in server-rendered HTML | `<script type="application/json">` holding `JSON.stringify(data).replace(/</g, "\\u003c")`; without the replace, `</script>` inside a string ends the block |
| Style | Bind single properties (`style={{ color }}`) from an allowlist or a format check; never a whole user-supplied CSS string, which can overlay the page and leak data through `url()` |
| Attribute names, `{...props}`, `v-bind="obj"` | Never spread an object that came from a request or the database: it can carry `dangerouslySetInnerHTML`, `innerHTML` or `on*` handlers |
| User-uploaded SVG or HTML | Never inline it, and never open it through `URL.createObjectURL`: a `blob:` page runs in your origin. Use `<img src>`, served from a separate origin |

## Rich text and user HTML

**S3.** Store the original, sanitize at output with a maintained library and an explicit allowlist, and do not modify the string afterwards. Hand-written regex filters always lose to the HTML parser.

```tsx
// BAD: any stored <img onerror=...> or <a href="javascript:..."> runs for every reader
export function CommentUnsafe({ html }: { html: string }) {
  return <div dangerouslySetInnerHTML={{ __html: html }} />;
}

// GOOD: a small allowlist; scripts, handlers, styles and javascript: URLs are removed
const RICH_TEXT = {
  ALLOWED_TAGS: ["p", "br", "strong", "em", "a", "ul", "ol", "li", "code", "pre", "blockquote"],
  ALLOWED_ATTR: ["href"],
  ALLOW_DATA_ATTR: false, // data-* and aria-* pass by default, even with ALLOWED_ATTR set
  ALLOW_ARIA_ATTR: false,
};
export function Comment({ html }: { html: string }) {
  return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html, RICH_TEXT) }} />;
}
```

- **If the user only needs plain text, do not render HTML at all.** `white-space: pre-wrap` keeps line breaks.
- **On the server** DOMPurify needs a DOM: use a current `jsdom`. Its maintainers warn that `happy-dom` leads to XSS. `sanitize-html` works without a DOM.
- **Markdown:** `marked` does not sanitize; pass its output through DOMPurify. `react-markdown` is safe by default until `rehype-raw` is added.
- **Native API:** `if ("setHTML" in Element.prototype) el.setHTML(html, { sanitizer: { elements: RICH_TEXT.ALLOWED_TAGS, attributes: RICH_TEXT.ALLOWED_ATTR } }); else el.innerHTML = DOMPurify.sanitize(html, RICH_TEXT);`. Without the option it is XSS-safe but lets headings, tables and `div` through. `setHTMLUnsafe()` does not protect you.
- **Full user documents** (email bodies, HTML previews): `<iframe sandbox srcdoc="...">` with no `allow-scripts` and no `allow-same-origin`.

## URLs, links and redirects

**S3, S15.** A URL from a user, an API or the query string is checked by parsing it, never by `startsWith("/")`, `includes("example.com")` or a regex. `//evil.example` and `/\evil.example` both start with a slash and both leave your site.

```ts
const APP_ORIGIN = "https://app.example.com";

// GOOD: for an href built from user data. Returns null -> render plain text, not a link
export function safeHref(raw: string): string | null {
  const url = URL.parse(raw, APP_ORIGIN);
  return url && ["https:", "http:", "mailto:"].includes(url.protocol) ? url.href : null;
}

// GOOD: for ?next= after login. The parsed, absolute URL must sit on our own origin
export function returnUrl(raw: string | null): string {
  const url = URL.parse(raw ?? "/", APP_ORIGIN)?.href;
  return url?.startsWith(`${APP_ORIGIN}/`) ? url : `${APP_ORIGIN}/`;
}
```

- Navigate to the **returned** value, never to `raw`. The trailing `/` in the prefix check stops `https://app.example.com.evil.example`.
- `URL.parse` returns `null` on failure (Chrome and Firefox 126, Safari 18). For older targets wrap `new URL(raw, base)` in `try`.
- The same check covers `location.href = x`, `router.push(x)`, `window.open(x)`, `<iframe src>` and `<form action>`. An `iframe`, `script` or WebView source needs a host allowlist, not only a scheme check.
- Keep tokens and personal data out of URLs: they land in history, logs and `Referer` (S11).

## Content-Security-Policy and Trusted Types

**S15.** CSP is the second line: it stops an injected script from running after an escaping mistake. A strict policy trusts scripts by nonce or hash. Host allowlists are routinely bypassed through a script already hosted on an allowed domain.

```text
Content-Security-Policy: script-src 'nonce-{RANDOM}' 'strict-dynamic'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; report-uri /csp-reports; report-to csp
Reporting-Endpoints: csp="https://app.example.com/csp-reports"
```

| Decision | Rule |
|---|---|
| Nonce or hash | HTML rendered per request: a nonce, at least 128 random bits, **new for every response**. Static HTML: `'sha256-...'` hashes of the inline scripts |
| Caching | Never let a CDN or shared cache store HTML that contains a nonce: every visitor would get the same one. In Next.js nonces force dynamic rendering |
| `'strict-dynamic'` | Scripts loaded by a trusted script are trusted; host entries and `'self'` in `script-src` are then ignored |
| `'unsafe-inline'` in `script-src` | Removes the XSS protection: injected inline scripts and `onerror=` run. Browsers ignore it when a nonce or hash is present. Move `onclick="..."` to `addEventListener`; allow `'unsafe-eval'` in development only |
| Styles | `el.style.color = x` is allowed; a `style="..."` attribute in server-rendered HTML is blocked by a strict `style-src`. If you need those, allow only `style-src-attr 'unsafe-inline'` |
| Delivery | Response header. In a `<meta>` tag `frame-ancestors` and `Report-Only` do not work |

**Rollout:** send `Content-Security-Policy-Report-Only` with the final policy, fix the reported violations until only browser-extension noise remains, then switch the header name. A report-only policy protects nobody, so set a date for the switch. Browsers without `report-to` (Firefox before 149) use `report-uri`; the others ignore it. Test the login: Chrome applies `form-action` to redirects after a form post too, so `'self'` blocks a form that redirects to an identity provider until you list that origin. HSTS, `nosniff` and `Referrer-Policy` are in `references/api-design.md`.

**Trusted Types** turn DOM XSS into a type error: with `require-trusted-types-for 'script'`, assigning a string to `innerHTML` throws. Start it in report-only mode. DOMPurify returns a `TrustedHTML` value with `RETURN_TRUSTED_TYPE: true` and needs `trusted-types dompurify` in the policy. A `default` policy that returns its input unchanged switches the protection off.

## Tokens and session storage

**S7, S11.** Session design is owned by `references/auth-identity.md`. What the client must know:

| Place | Can XSS read it? | Can XSS use it? | CSRF exposure | Use for |
|---|---|---|---|---|
| Cookie `__Host-…; Secure; HttpOnly; SameSite=Lax; Path=/` | No | **Yes**, while the page is open | Yes: needs a defence | Browser sessions: the default |
| JavaScript memory | Yes, with effort | Yes | No | A short-lived access token when an API needs a bearer header |
| `sessionStorage` / `localStorage` / IndexedDB | Yes, one line | Yes, and from the attacker's machine until expiry | No | Preferences and drafts, never tokens |

The precise trade-off: `HttpOnly` stops the token from being **copied out**; it does not stop injected script from **sending requests as the user**, reading the responses, or fetching a CSRF token first. It shortens and contains an XSS; it does not neutralize one. Preventing XSS comes first, and sensitive actions (change email, password or payout) need fresh authentication on the server.

- An SPA with its own backend: let the backend hold the OAuth tokens and give the browser a session cookie (backend-for-frontend).
- On logout: end the session **on the server**, then clear client state: query cache, IndexedDB, service-worker caches.

## CSRF and CORS from the client's side

**S15.** If the browser attaches the credential by itself (cookie, Basic auth, client certificate), every state-changing request needs a CSRF defence. A bearer header set by your own code does not. Server-side CORS configuration is in `references/api-design.md`.

1. State changes only on `POST` / `PUT` / `PATCH` / `DELETE`, never on `GET`.
2. Use the framework's mechanism and send its token from `fetch` in a header. SvelteKit and Astro (form content types) and Next.js server actions check `Origin` themselves; **Next.js route handlers do not**.
3. No framework support: the server accepts a state change only when `Sec-Fetch-Site` is `same-origin` or `Origin` is in an exact allowlist (needed when the API is on another subdomain), and rejects everything else.
4. `SameSite=Lax` or `Strict` is a second layer: a sibling subdomain counts as same-site.

| CORS belief | Reality |
|---|---|
| "CORS protects my API" | It only controls which origins' scripts may **read** responses. `curl`, servers and mobile apps ignore it. Authenticate |
| "CORS blocks CSRF" | A form post or a `text/plain` fetch is sent and executed without a preflight; only reading the answer is blocked |
| "Reflect the `Origin` header to fix the error" | With `Access-Control-Allow-Credentials: true` that lets every website read the user's data. Compare against an exact list |

## postMessage and other windows

**S2, S15.** Any window that holds a reference to yours can send it messages. The receiver checks **origin**, **source** and **shape**; the sender names the exact target origin.

```ts
// BAD: any site can send this, and the reply goes to whatever page now sits in the frame
window.addEventListener("message", (event) => {
  if (event.data.type === "payment-token") submitToken(event.data.token);
});
frame.contentWindow?.postMessage({ type: "init", locale: "en" }, "*");

// GOOD: exact origin, the expected window, a validated shape, a named target
const WIDGET_ORIGIN = "https://pay.example.com";
const PaymentMessage = z.strictObject({ type: z.literal("payment-token"), token: z.string().min(1).max(200) });
window.addEventListener("message", (event) => {
  if (event.origin !== WIDGET_ORIGIN || event.source !== frame.contentWindow) return;
  const message = PaymentMessage.safeParse(event.data);
  if (message.success) submitToken(message.data.token);
});
frame.contentWindow?.postMessage({ type: "init", locale: "en" }, WIDGET_ORIGIN);
```

- Compare origins with `===`. `origin.includes("example.com")` and `endsWith("example.com")` accept `evil-example.com`.
- A sandboxed iframe without `allow-same-origin` has `event.origin === "null"`, which every sandboxed frame shares: check `event.source`. Messages to it need the target `"*"`, the only valid use of `"*"`: send nothing secret.
- `target="_blank"` links imply `noopener` in current browsers; `window.open` does not: `window.open(url, "_blank", "noopener")`. For untrusted links add `rel="noopener noreferrer"`.

## Third-party scripts

**S15, S17.** A script tag from another company runs with your origin's full power: it reads the DOM, keystrokes and web storage, and acts as the user.

| Situation | Do |
|---|---|
| Library from a CDN | Bundle or self-host it. If it must be remote: pin the exact version and add `integrity="sha384-..." crossorigin="anonymous"`; `Integrity-Policy: blocked-destinations=(script)` then blocks every script without integrity metadata |
| Vendor script that changes without notice (chat, ads, analytics) | SRI cannot work. Put it in `<iframe sandbox="allow-scripts">` on another origin, or drop it |
| `allow-scripts` with `allow-same-origin` on a same-origin frame | Never: the framed page can remove its own sandbox |
| Tag manager | Everyone with publish rights can deploy code to production. Restrict and review publishing; disable custom HTML tags |
| Login, payment and account pages | No analytics, chat or tag-manager scripts |
| Speed | `async` or `defer` always; load chat and video embeds on click behind a static placeholder |

## Secrets and configuration in bundles

**S11.** Everything in the bundle, the source map, the HTML payload or the app binary is public. Minifying and obfuscating do not change that.

- **Compiled into the browser bundle:** Next.js `NEXT_PUBLIC_*`, Vite `VITE_*`, Expo `EXPO_PUBLIC_*`, Astro `PUBLIC_*`, SvelteKit `PUBLIC_*` (`$env/*/public`, deprecated in 3) and variables declared `public: true` in `src/env.ts`, Nuxt `runtimeConfig.public`.
- **Public by design:** OAuth client IDs, publishable payment keys, analytics IDs, Firebase config. They identify the project; protection comes from referrer / app restrictions, quotas and server rules. Restrict each key to the APIs it needs: an unrestricted Google Maps or Firebase key also pays for Gemini calls once that API is enabled in the project.
- **Never on the client:** secret payment keys, LLM keys, SMTP or database credentials, signing keys, service accounts. If the UI needs such an API, add a backend endpoint that authenticates, validates, rate-limits and calls it.
- Never rename a secret to a public prefix to make an `undefined` go away. In Next.js add `import "server-only"` to modules that read secrets, so a client import fails the build.
- Production source maps: off by default in Next.js and Vite. For an error tracker use Vite `build.sourcemap: "hidden"`, upload the maps, and delete them before deploy.

## Server actions, loaders and server components

**S7, S8, S12.** A function marked `"use server"`, a SvelteKit remote function or form action, a React Router loader or action, and a route handler are all **public HTTP endpoints**. A hidden button, a layout check or a middleware / `proxy.ts` redirect does not protect them.

```ts
"use server";

// BAD: callable by anyone, for any project, with any columns
export async function updateProject(id: string, data: Record<string, unknown>) {
  await db.project.update({ where: { id }, data });
}

// GOOD: authenticate, validate, authorize in the statement, return only what the UI needs
const RenameInput = z.strictObject({ projectId: z.uuid(), name: z.string().trim().min(1).max(100) });
export async function renameProject(input: unknown) { // argument types are not checked at run time
  const user = await requireUser(); // throws or redirects when there is no valid session
  const parsed = RenameInput.safeParse(input);
  if (!parsed.success) return { ok: false, error: "invalid" };
  const { rowCount } = await pool.query(
    "UPDATE projects SET name = $1 WHERE id = $2 AND owner_id = $3",
    [parsed.data.name, parsed.data.projectId, user.id],
  );
  return rowCount === 1 ? { ok: true } : { ok: false, error: "not_found" };
}
```

- **Props cross the wire.** Everything passed from a server component to a client component, or returned by a loader, is readable in the page source even when it is not displayed. Pass `{ id, name }`, never the database row.
- **Per-user data and shared caches (P12).** The user ID is part of the cache key or the result is not cached. In Next.js `use cache`, read the session outside and pass `userId` as an argument; never build a per-user page as static or ISR.
- **Module-level variables are shared by all requests** on the server. A `let currentUser` or a global store leaks one user's data to another: create stores per request.
- Rate-limit actions that send mail, call paid APIs or run heavy queries (S13). Next.js caps an action body at 1 MB by default; do not raise it for uploads, use a dedicated upload route.

## Service workers and cached pages

**S12.** The Cache API ignores `Cache-Control` and does not know users: whatever you `put` is served to the next person on that device.

- Cache versioned static assets and public pages only, and delete old caches in `activate`. Skip any request to `/api/`, any request with an `Authorization` header, and any response with `Cache-Control: private` or `no-store`.
- If offline access to personal data is a requirement: a separate cache or IndexedDB database per user ID, deleted at logout.
- Logout response: `Clear-Site-Data: "cache", "storage"`. `"storage"` also removes service workers and `localStorage`.
- Authenticated HTML and JSON: `Cache-Control: private, no-store` when sensitive, so no CDN and no Back button shows it after logout. The price is that the page may lose the back/forward cache, so do not put `no-store` on public pages.

## Core Web Vitals

**P1, P15.** Judge by the 75th percentile of real page loads, mobile and desktop separately.

| Metric | Good | Poor | What moves it |
|---|---|---|---|
| LCP: main content visible | ≤ 2.5 s | > 4 s | Server response time (TTFB, aim ≤ 0.8 s), the LCP image being in the initial HTML and prioritized, its size, render-blocking CSS and JS |
| INP: response to input | ≤ 200 ms | > 500 ms | Long tasks, heavy event handlers, large re-renders, DOM size |
| CLS: visual stability | ≤ 0.1 | > 0.25 | Images and ads without reserved space, late banners, font swaps, animating `top` / `height` |

Fix LCP in the order it is spent: TTFB, then the delay before the image starts loading, then its download, then the render delay. Compressing an image does not help when the browser discovers it late.

## Rendering strategy

| Content of this route (choose per route, not per application) | Strategy |
|---|---|
| Same for everyone, changes on deploy (marketing, docs, blog) | Static, on a CDN, with almost no JavaScript (Astro, or static routes) |
| Same for everyone, changes hourly (catalogue, news) | Static with revalidation (ISR) or a CDN cache with `s-maxage` and `stale-while-revalidate` |
| Personal or per-request, must appear fast or be indexed | Server-rendered with streaming: send the shell, stream slow parts behind `<Suspense>` |
| Mostly static page with a few interactive widgets | Islands (Astro `client:visible`) or server components with small client components |
| Tool behind a login, long sessions, no SEO | Client-only SPA with route-level code splitting |

Server rendering with full hydration still ships and runs all the JavaScript: the page looks ready before it responds. Keep `"use client"` on the smallest leaf components, not on the layout. Start independent server fetches together (`Promise.all`), each with a timeout (P11).

## Ship less JavaScript

| Do | How |
|---|---|
| Split by route and by interaction | `const Editor = lazy(() => import("./Editor"))` for editors, charts, maps and modals; wrap in `<Suspense>` with a placeholder of the same size |
| Look at the bundle before optimizing | Vite: `npx vite-bundle-visualizer`. Next.js 16 (Turbopack): `npx next analyze`, in older 16.x `npx next experimental-analyze`. `@next/bundle-analyzer` is for webpack builds only |
| Keep tree shaking working | ES modules, named imports, `"sideEffects": false` in your own packages; `import { debounce } from "lodash-es"`, not `import _ from "lodash"` |
| Prefer the platform | `Intl` for dates and numbers, `<dialog>`, `popover`, CSS for animation, `fetch`, `structuredClone` |

## Images, fonts and CSS

```html
<!-- LCP image: in the initial HTML, never lazy, high priority, dimensions reserve the space -->
<img src="/hero-1200.avif" width="1200" height="600" alt="Autumn collection" fetchpriority="high"
     srcset="/hero-600.avif 600w, /hero-1200.avif 1200w, /hero-2000.avif 2000w"
     sizes="(min-width: 1200px) 1200px, 100vw">
<!-- Below the fold -->
<img src="/card-400.avif" width="400" height="300" alt="Wool coat" loading="lazy" decoding="async">
```

- AVIF or WebP; add `<picture>` with a JPEG source for old browsers. Never send a 3000 px original into a 300 px slot.
- Exactly one image gets `fetchpriority="high"`. A CSS background or a JavaScript-inserted hero is found late: use `<img>`, or `<link rel="preload" as="image">`.
- Next.js 16 `<Image>`: `priority` is deprecated. Use `loading="eager"` with `fetchPriority="high"`, or `preload`. Restrict `images.remotePatterns` to exact hosts: the optimizer fetches URLs from your server (S6).
- Fonts: self-hosted WOFF2, subset, at most two families. `font-display: swap` plus a fallback font with `size-adjust` avoids invisible text and layout shift. Preload only the one font used above the fold; the tag needs `crossorigin`, or the file is fetched twice.
- Critical CSS: inline what the first screen needs (under about 14 KB compressed) and load the rest without blocking. No `@import` in CSS: it creates a chain of requests.
- Reserve space for ads, embeds and banners with `min-height` or `aspect-ratio`; animate only `transform` and `opacity`.

## Main thread and layout

**P9, P15.** A task over 50 ms blocks input. Reading layout (`offsetHeight`, `getBoundingClientRect`, `scrollTop`) after writing styles forces a synchronous reflow; in a loop that is one reflow per element.

```ts
// BAD: write, read, write, read: one forced reflow per card
for (const card of cards) card.style.width = `${card.parentElement!.clientWidth / 2}px`;

// GOOD: all reads, then all writes
const widths = cards.map((card) => card.parentElement!.clientWidth / 2);
cards.forEach((card, i) => { card.style.width = `${widths[i]}px`; });

// GOOD: long work in slices of about 30 ms, so clicks are handled in between
const yieldToMain = (): Promise<void> =>
  (globalThis as any).scheduler?.yield?.() ?? new Promise((resolve) => setTimeout(resolve, 0));

export async function processAll<T>(items: T[], work: (item: T) => void) {
  let deadline = performance.now() + 30;
  for (const item of items) {
    if (performance.now() >= deadline) { await yieldToMain(); deadline = performance.now() + 30; }
    work(item);
  }
}
```

- In an event handler: update the UI first, yield, then do analytics, saving and heavy work.
- Parsing, searching or image work over about 50 ms in total goes to a Web Worker; pass `ArrayBuffer`s as transferables, not copies.
- Debounce text input (150–300 ms); use `{ passive: true }` for `touchstart` / `wheel`; use `IntersectionObserver` and `ResizeObserver` instead of `scroll` handlers that measure.
- Remove listeners, timers, observers and subscriptions in the cleanup function (`useEffect` return, `onUnmounted`); `addEventListener(..., { signal })` removes a group with one `abort()`.

## Long lists

**P5, P7, P15.** Page on the server first: no client technique repairs a 50 000-row response. Virtualize when more than about 100 complex rows or 1 000 DOM nodes stay mounted.

```tsx
// BAD: downloads everything, mounts every row, and index keys mix up row state after a sort
export function OrdersSlow({ rows }: { rows: Row[] }) {
  return <ul>{rows.map((row, i) => <li key={i}>{row.name}</li>)}</ul>;
}

// GOOD: rows arrive in cursor pages of 50; only visible rows exist in the DOM; keys are stable IDs
export function Orders({ rows }: { rows: Row[] }) {
  const parent = useRef<HTMLDivElement>(null);
  const getItemKey = useCallback((i: number) => rows[i]!.id, [rows]);
  const list = useVirtualizer({
    count: rows.length, getScrollElement: () => parent.current, estimateSize: () => 48, getItemKey, overscan: 8,
  });
  return (
    <div ref={parent} style={{ height: 600, overflow: "auto" }}>
      <ul style={{ height: list.getTotalSize(), position: "relative", margin: 0, padding: 0 }}>
        {list.getVirtualItems().map((item) => (
          <li key={item.key} aria-setsize={rows.length} aria-posinset={item.index + 1}
              style={{ position: "absolute", top: 0, width: "100%", height: item.size, transform: `translateY(${item.start}px)` }}>
            {rows[item.index]!.name}
          </li>
        ))}
      </ul>
    </div>
  );
}
```

`useVirtualizer` is from `@tanstack/react-virtual`. Fetch the next page when the last virtual item comes into view. Virtualized rows are invisible to the browser's find-in-page, so offer a server-side search. For long articles and simple pages, plain pagination or CSS `content-visibility: auto` with `contain-intrinsic-size` is enough.

## State, re-renders and network

| Problem | Do |
|---|---|
| A keystroke re-renders the page | Keep state in the lowest component that uses it |
| A store update re-renders everything | Select the narrowest value: `useStore((s) => s.cart.count)`, not `useStore()`. Split contexts by how often they change |
| Memoized child still re-renders | An inline object, array or function prop is new on every render. Lift it out, or use `useMemo` / `useCallback` |
| `memo` everywhere "for speed" | Profile with the React DevTools Profiler and memoize what it shows. With React Compiler 1.0 enabled, remove none and add none without a measurement |
| Filtering a big list blocks typing | `useDeferredValue` or `startTransition`, plus virtualization |
| Waterfall: child fetches after parent rendered | Fetch at route level (loader, server component), in parallel |
| The same request from several components | TanStack Query, SWR or the framework cache; set `staleTime` (the TanStack default treats data as stale at once and refetches on focus). Clear it when the user changes, or the next user sees the previous one's data |
| An old search response overwrites a newer one | Abort the previous request: `fetch(url, { signal: AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)]) })` |
| Optimistic update | Keep the previous state, roll back on error, refetch when settled. Never for payments or stock: wait for the server |
| Double submit | Disable the button **and** send an idempotency key; only the server side is a guarantee (S14) |

## Mobile security

**S7, S11, S12.** The app binary can be unpacked and the traffic of the attacker's own device can be read. The server authorizes every request, recomputes prices and limits, and trusts no flag from the app.

| Topic | Do | Never |
|---|---|---|
| Tokens, iOS | Keychain with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` (background use: `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`). Items survive an uninstall: delete them on first launch (no flag in `UserDefaults` yet) | `UserDefaults`, plist, files |
| Tokens, Android | Encrypt with a non-exportable key in the Android Keystore (Tink for the encryption) | Plain `SharedPreferences` or external storage; `EncryptedSharedPreferences` in new code (deprecated) |
| Backup, Android | On by default. Exclude token files in `android:dataExtractionRules`, under both `<cloud-backup>` and `<device-transfer>` (Android 12+), and in `android:fullBackupContent` (Android 11 and lower) | Relying on `android:allowBackup="false"`: on Android 12+ some devices still copy the data in a device-to-device transfer |
| Tokens, cross-platform | `expo-secure-store`, `react-native-keychain`, `flutter_secure_storage` | `AsyncStorage`, `shared_preferences`: unencrypted |
| Transport | TLS only; keep ATS on; `cleartextTrafficPermitted="false"` | A `TrustManager`, `badCertificateCallback` or `onReceivedSslError` that accepts everything, debug builds included |
| Certificate pinning | Apple and Google both advise against it for most apps: a changed key locks out every installed version. Only for high-risk apps: pin public keys, include a backup pin, set an `expiration` in `<pin-set>` (iOS: `NSPinnedDomains`), rehearse the rotation | Pinning one leaf certificate |
| Deep links | Universal Links / App Links (`android:autoVerify="true"`): verified by domain. Treat every parameter as hostile input; ask for confirmation before a state change; OAuth with PKCE through `ASWebAuthenticationSession` or Custom Tabs | Secrets in a custom scheme (`myapp://`), which any app can register; loading a link's `url` parameter in a WebView |
| Android components | `android:exported="false"` unless needed; `PendingIntent.FLAG_IMMUTABLE`; `android:filterTouchesWhenObscured="true"` on confirm and pay buttons (overlay attacks) | Forwarding an `Intent` received in an extra |
| WebView navigation | Check `https` and an exact host allowlist **before** `loadUrl()`, and again in `shouldOverrideUrlLoading` / `WKNavigationDelegate` | `shouldOverrideUrlLoading` as the only check: it is not called for `loadUrl()` or for POST; OAuth login inside a WebView |
| WebView settings | JavaScript off if unused; local files through `WebViewAssetLoader`; web debugging off in release | `setAllowUniversalAccessFromFileURLs(true)` |
| Native bridge | `WebViewCompat.addWebMessageListener` with exact origins; on iOS check `message.frameInfo.securityOrigin`; expose few, narrow functions | `addJavascriptInterface` when any third-party content can load: every frame gets the object |
| Screen leakage | Android `FLAG_SECURE` on sensitive screens; iOS: cover the window when the scene becomes inactive | Card numbers or codes in notifications; tokens, bodies or personal data in release logs and crash reports |
| Root / jailbreak detection, obfuscation | A speed bump. For abuse control verify Play Integrity or App Attest verdicts **on the server** | Using a local check as authorization |

**Biometrics must unlock a key, not set a boolean.** Wrong: `if try await context.evaluatePolicy(...) { isUnlocked = true }` followed by reading a token from ordinary storage. A hooked process can force that `true`; it cannot make the secure hardware release a key.

```swift
// GOOD: the Keychain itself demands biometry on every read; new enrolment invalidates the item
func saveRefreshToken(_ token: Data) throws {
    guard let access = SecAccessControlCreateWithFlags(
        nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .biometryCurrentSet, nil
    ) else { throw KeychainError.accessControl }
    let item: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: "session", kSecAttrAccount as String: "refresh",
        kSecAttrAccessControl as String: access, kSecValueData as String: token,
    ]
    let status = SecItemAdd(item as CFDictionary, nil) // errSecDuplicateItem: SecItemDelete, then add
    guard status == errSecSuccess else { throw KeychainError.status(status) }
}
```

Android equivalent: a Keystore key with `setUserAuthenticationRequired(true)` and `setInvalidatedByBiometricEnrollment(true)`, used through `BiometricPrompt.CryptoObject(cipher)` with `setAllowedAuthenticators(BIOMETRIC_STRONG)`; decrypt with `result.cryptoObject`, never act on `onAuthenticationSucceeded` alone. Provide a fallback to full login when the key was invalidated.

## Mobile performance

**P15.** Measure a **release** build on a slow physical device. Debug builds and simulators mislead.

| Topic | Target and method |
|---|---|
| Startup | Google Play flags a cold start of 5 s or more, warm 2 s, hot 1 s: treat these as failure, not as targets. Initialize SDKs lazily, no network or disk wait before the first frame, show cached content. Android: R8 plus a Baseline Profile |
| Frame budget | 16 ms at 60 Hz, 11 ms at 90 Hz, 8 ms at 120 Hz, for everything on the UI thread. Android calls a frame over 700 ms frozen |
| Main thread | No JSON parsing of large bodies, database, file or crypto work: `Dispatchers.IO` / `Default`, Swift `@concurrent` functions or actors, Dart `Isolate.run` |
| Lists and rebuilds | `LazyColumn` with `key`, `RecyclerView` with `ListAdapter`, SwiftUI `List` with stable IDs, `ListView.builder`, React Native `FlatList` or FlashList. Never a `ScrollView` / `Column` over unbounded data. No sorting or formatting inside the build / body function |
| Images | Decode at display size: Coil or Glide, `preparingThumbnail(of:)`, Flutter `cacheWidth`. A 4000 × 3000 photo takes 48 MB decoded, whatever its file size. Bound memory and disk caches |
| Background work | `WorkManager`, `BGTaskScheduler`. The system defers and stops it: make jobs resumable and idempotent. Android 15 limits `dataSync` foreground services to 6 h per day |
| Network | One shared client; batch small calls and analytics; paginate; `ETag`; a timeout on every call; retry with backoff and jitter (`references/concurrency-resilience.md`) |
| Offline | Local database as the source for the UI, sync in the background with idempotency keys; the server resolves conflicts. Bound the size, wipe it at logout |
| Leaks | Dispose controllers, listeners, streams and timers (`dispose`, `onCleared`, `deinit`); `[weak self]` in stored closures; never hold an `Activity` in a singleton |

## Verify

| Claim | Proof |
|---|---|
| User content is escaped | Store `"><img src=x onerror=alert(1)>` and a `javascript:alert(1)` link in every user-editable field; view every page that shows them, emails and admin screens included |
| CSP works | DevTools console is clean, an injected inline `<script>` is blocked, and the nonce differs between two requests |
| No secret in the bundle | Build, then search the output for the secret's value and for `sk_`, `BEGIN PRIVATE KEY`, internal hosts; unzip the APK / IPA and repeat |
| Actions are protected | Replay the request with `curl`: no cookie, another user's cookie, an extra field, a foreign `Origin` |
| Redirects are closed | `?next=//evil.example`, `/\evil.example`, `https://app.example.com.evil.example` |
| Cached data is private | Log in as A, log out, log in as B, press Back, go offline |
| Speed in the lab | `npx lighthouse <url>`, DevTools Performance with 4× CPU slowdown. Lighthouse reports Total Blocking Time as the stand-in for INP |
| Speed in the field | `web-vitals`: `onLCP(send); onINP(send); onCLS(send)`, with `send` using `navigator.sendBeacon` and the path without its query string. CLS is reported by Chromium browsers only |
| It stays fast | CI budgets: `size-limit` with a `limit` per bundle; `@lhci/cli` with `"largest-contentful-paint": ["error", { "maxNumericValue": 2500 }]` |
| Mobile | Macrobenchmark and Perfetto; Instruments and MetricKit; `flutter run --profile`. Security: OWASP MASVS / MASTG |

## Checklist

- [ ] Every raw-HTML sink (`dangerouslySetInnerHTML`, `v-html`, `{@html}`, `innerHTML`) receives sanitized or constant content. (S3)
- [ ] Every user-influenced URL in `href`, `src`, a redirect or a WebView passed a parsed scheme or origin check. (S3, S15)
- [ ] A nonce- or hash-based CSP without `'unsafe-inline'` in `script-src` is enforced, or its rollout date is in the report. (S15)
- [ ] No token in web storage, URLs, logs or unencrypted mobile storage; logout ends the server session and clears client caches. (S7, S11, S12)
- [ ] Every action, loader and route handler authenticates, validates and authorizes on its own. (S2, S7, S8)
- [ ] No secret in the bundle, source maps, props or app binary; checked by searching the build output. (S11)
- [ ] `message` listeners check origin, source and shape; `"*"` is used only toward a sandboxed null-origin frame, without secrets. (S2, S15)
- [ ] Per-user responses never enter a shared cache, a static page or a service-worker cache. (S12, P12)
- [ ] The LCP image is in the HTML, prioritized and not lazy; every image has dimensions. (P15)
- [ ] Lists are paginated on the server and virtualized when long; keys are stable IDs. (P5, P7, P15)
- [ ] Every request has a timeout, and stale responses are aborted. (P11)
- [ ] LCP, INP and CLS were measured, lab or field named, or the report says "not measured". (P1, P15)
