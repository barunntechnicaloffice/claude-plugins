# Account flows, sessions and business logic

(Added for the barunson-security-scan skill.) Scanners find almost none of these. They are the
bugs that let someone take over an account or get something for free, and AI assistants write
them often because the happy path works.

## Sign-up, login and account recovery

- **Password reset**: the token must be random (`crypto.randomBytes`/`secrets`), single-use,
  expire within about 30 minutes, be stored hashed, and be invalidated after use or after a
  password change. A reset link built from the request's `Host` header (`host-header` lead) lets
  an attacker send victims a reset link that points to the attacker's domain: High.
- **OTP / 인증번호** (SMS, e-mail): at least 6 digits, short expiry, limited attempts per code
  and per phone number, and the check done on the server. A code returned in the API response,
  checked in the browser, or with unlimited attempts: Critical.
- **Account enumeration**: login, sign-up and reset answering differently for "no such user"
  vs "wrong password" reveals who is a customer (Low; Medium where the user list itself is
  sensitive, such as a guest list).
- **Brute force**: no rate limit or lockout on login, OTP or reset: Medium (see `rate-limiting.md`).
- **Changing e-mail, phone or password** without re-entering the password or a fresh OTP: Medium.
- **Sessions**: a new session ID after login (no session fixation), server-side invalidation on
  logout and password change, reasonable expiry, refresh tokens rotated. A JWT that never expires
  and cannot be revoked: Medium.
- **Remember-me / magic links**: long random tokens, single use, not in logs.

## Social login (Kakao, Naver, Google, Apple) and OAuth

- The server must verify the token with the provider (or verify the ID token's signature,
  `aud` = our client ID, `iss`, `exp`). Trusting a user ID or e-mail sent by the browser after
  "Kakao login succeeded" lets anyone log in as anyone: Critical.
- `state` parameter checked (CSRF on login); PKCE for public clients; `redirect_uri` exact-match
  allowlist, not a prefix or wildcard.
- Linking a social account to an existing account by e-mail address alone, when the provider
  does not guarantee the e-mail is verified: account takeover (High).
- Client secrets and admin keys (Kakao admin key, Naver client secret) stay on the server.
- **"Staff only" by Google login** (lead `sso-domain-check`). The `hd` parameter in the login
  URL is only a hint to Google's account chooser; anyone can remove it and sign in with a
  personal Gmail. The server must check, after verifying the ID token, that the `hd` claim
  equals the company domain (and `email_verified` is true), or check the e-mail against a list
  of staff. Checking that the address *ends with* `@company.com` on an unverified e-mail, or in
  the browser only, is not a check. A staff tool that accepts any Google account: 🛑 when it
  shows customer data. The same applies to Microsoft (`tid` claim) and to "allowed domains"
  settings of auth libraries: find where the server enforces them.
- An OAuth app whose consent screen is "external" for a tool meant for staff: console setting,
  goes to `owner-console-checklist.md`.

## Authorization beyond "is logged in"

- **Function-level**: admin and staff endpoints check the role on the server, every time.
  Hiding a menu, checking `localStorage.role` (`client-side-authz` lead) or a role claim the
  client can edit is not a check.
- **Object-level (IDOR)**: see `injection-and-web.md`.
- **Tenant/brand isolation**: in systems serving several brands, partners or shops, every query
  filters by the caller's tenant. A missing tenant filter is cross-customer data exposure: High.
- **Impersonation / "login as user"** features for staff: role-checked, logged, visibly marked.

## Business logic and money

- **Prices, discounts, points, coupons** come from the server. Negative or zero quantities,
  fractional quantities, huge quantities that overflow, and currency mix-ups must be rejected.
- **Race conditions**: using a coupon, spending points, issuing a limited item or confirming a
  payment must be atomic (a database transaction or conditional update such as
  `updateOne({ _id, used: false }, { $set: { used: true } })`). Two parallel requests spending the
  same coupon or points twice: High.
- **Idempotency**: payment confirmation and webhooks handled twice must not deliver twice.
- **State machines**: an order cannot jump from "draft" to "shipped" or be edited after it was
  sent to print because the client sent a new status. Check allowed transitions on the server.
- **Free paid features**: premium templates, watermark-free downloads, print-ready files or AI
  generations unlocked by a client flag or a guessable URL: High.
- **Refunds and cancellations**: ownership checked, amount computed by the server, cannot be
  repeated.
- **Mass actions** (send SMS to all guests, bulk delete): rate-limited, confirmed, owner-only.

## Files and generated documents

- Download links for print files, proofs and exported PDFs: random, expiring, owner-checked.
- Generated documents that embed personal data (invitations, receipts) are personal data:
  same access rules as the database.

## Sharing a local server ("can you look at my screen?")

Leads `tunnel-exposure` and `listen-all-interfaces`. Vibe-coded apps are often shown to
colleagues or customers straight from a laptop:

- **Tunnels** (ngrok, `cloudflared tunnel`, localtunnel, Tailscale funnel, Gradio
  `share=True`, VS Code port forwarding set to public). The local server, with its debug mode,
  seed accounts and real database connection, is then on the internet under a guessable or
  logged URL. In a script, README or `package.json` command: 🔶 when the app has no login or
  runs in debug mode, 🛑 when it serves real customer data. When you cannot tell which data
  it serves (the connection is in a `.env` you do not read): 🔶 with that condition written
  out. The tunnel is its own finding, next to the open routes it exposes. Recommend the tunnel's own access
  control (password, e-mail allow-list) or a proper staging deployment.
- **`0.0.0.0` / `--host`**: the server answers everyone on the same Wi-Fi, office or café
  network. Fine in a container behind a proxy; on a laptop it makes every "no login" finding
  reachable by neighbours today. `local_runtime` shows whether it is listening right now.
- **Debug servers left running** (Flask/Django debug, Next.js dev server, Streamlit, Jupyter
  without a token) on a machine with real data: the debugger or notebook is remote code
  execution for anyone who can reach the port.
