# Front end: caching, third-party scripts, browser storage, desktop apps

(Added for the barunson-security-scan skill.)

## Caching personalised responses (cross-user data leaks)

One of the most damaging and least visible bugs: a response that contains one user's data is
stored by a cache and served to the next visitor.

- **Next.js App Router**: a page or route handler that reads the session (`cookies()`,
  `headers()`, `auth()`) and is also forced static (`export const dynamic = 'force-static'`,
  `generateStaticParams` over private records, `export const revalidate = N`) or uses
  `fetch(..., { cache: 'force-cache' })` / `unstable_cache` keyed without the user: Critical if
  personal data is in it.
- **Pages Router**: `getStaticProps` that fetches user-specific or order data.
- **HTTP caching**: `Cache-Control: public`, `s-maxage` or CDN rules (Vercel, Cloudflare,
  CloudFront) on `/api/me`, `/order/*`, `/invite/*/guests`, account pages. Personalised responses
  need `Cache-Control: private, no-store`.
- **Service workers** caching API responses that contain personal data on shared devices.

The lead `cache-personalised` marks a JavaScript/TypeScript file that both reads the visitor's
session (`cookies()`, `auth()`, `getServerSession`, `req.user`…) and asks for caching or
pre-building (`force-static`, `revalidate`, `unstable_cache`, `'use cache'`, `force-cache`,
`Cache-Control: public` / `s-maxage`, `getStaticProps`, `generateStaticParams`). Both in one
file is not proof: check that the cached value actually depends on the user and that the cache
key does not include the user. Caches configured outside the code (CDN rules, a reverse proxy
`proxy_cache`) are in `infrastructure-and-ci.md` and the owner's console list.

## Third-party scripts and trackers

- Ad pixels, analytics, session replay and chat widgets run with full access to the page.
  On pages that show or collect personal data (order forms, RSVP, admin), check that:
  session replay masks all inputs and text (`maskAllInputs`, Clarity/Hotjar masking on),
  no personal data is sent as event properties or `identify()` traits, and URLs on those pages
  contain no personal data. See `personal-data.md` for severity and the 처리위탁 disclosure.
- Scripts loaded from a CDN without Subresource Integrity (`integrity=`) on pages handling
  payments or personal data: Low/Medium.
- Content-Security-Policy missing on such pages: Low (raise to Medium if XSS is also present).

## Browser storage and client bundles

- Tokens in `localStorage` (`token-in-localstorage` lead), profiles and contact details in
  storage (`pii-client-storage`): see `authentication.md` and `personal-data.md`.
- Server-only secrets referenced in browser code (`secret-in-client-code` lead): in Next.js a
  non-`NEXT_PUBLIC_` variable is undefined in the browser (a bug, not a leak) unless the value
  is passed through props or a public variable; check how the value reaches the component.
- Source maps in production (`next-config-risk` lead) expose the full source: Low, Medium if the
  source contains secrets or internal endpoints.
- Personal data embedded in the initial HTML (`__NEXT_DATA__`, server-rendered JSON, hydration
  props) is visible to anyone who views the page source, even if the UI hides it.

## Search engines, crawlers and link previews

Leads: `sitemap-personal-pages`, `robots-allow-all`, `search-indexing`, `html-page-with-pii`.

- **Sitemaps** (`sitemap.xml` routes, Next.js `app/sitemap.ts`, `next-sitemap`, Django
  sitemaps, static `<urlset>` files) must list only pages meant for the public. A sitemap built
  from a customers / members / orders / invitations query publishes every personal page and
  defeats unguessable IDs. Tier it with the search-engine rules in `personal-data.md`.
- **robots.txt** (`public/robots.txt`, a `/robots.txt` route, Next.js `app/robots.ts`) that
  allows everything is fine for a marketing site, but not when admin or personal pages are
  reachable without login. `robots.txt` is advisory: also send `X-Robots-Tag: noindex` or
  `<meta name="robots" content="noindex">` on those pages, and above all require login.
- **Titles and meta tags**: a name, phone or e-mail in `<title>`, `meta description`, `og:*` or
  `twitter:*` appears in search results and in KakaoTalk/Slack link previews.
- **Absolute URLs built from the `Host` header** (`req.get('host')`) in sitemaps, canonical
  links or e-mails can be poisoned when a cache sits in front; use a configured site URL.

## Images and remote content

- `next.config` `images.remotePatterns` with `hostname: '**'` turns the image optimiser into an
  open proxy (SSRF-like, bandwidth abuse): Medium. `dangerouslyAllowSVG: true` with user images:
  stored XSS (High).
- User-uploaded SVG/HTML served from the main domain: stored XSS (High).

## Electron and desktop wrappers

- `nodeIntegration: true`, `contextIsolation: false`, `sandbox: false` or `webSecurity: false`
  in a window that loads remote or user content: any XSS becomes code execution on the user's
  computer (Critical).
- `shell.openExternal(url)` with an unvalidated URL: command execution via `file:` or custom
  protocols (High). Allowlist `https:`.
- IPC handlers in the preload exposing broad file-system or shell access to the renderer: High.
- Auto-update over HTTP or without signature verification: High.
