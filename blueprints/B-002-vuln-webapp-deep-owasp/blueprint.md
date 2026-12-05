# B-002: vuln-webapp

## Archetype

vuln-webapp — mode
`assessment`.

## Surface

Node.js/Express SPA (Angular frontend, REST JSON API) — a deliberately
vulnerable training application covering the full OWASP Top 10.
Single HTTP service; no TLS; loopback-only scope. Auth via RS256 JWT
(bearer) issued by `/rest/user/login`; baskets/orders/products/feedback
exposed as REST resources; file drop zones at `/ftp/` and
`/api/Complaints`; public challenge catalog at `/api/Challenges`.

## Approach

- Decisions by class: enum×53, exploit×48, passive×1, scan×1
- Egress used: direct×103
- Scenarios completed: 19/19
- Window: 2026-12-05T00:00:00Z → 2026-12-12T23:59:59Z
- Method: public challenge catalog first (free vuln map), then
  per-endpoint probing with one decision per attempt; two self-registered
  users for cross-object (BOLA) tests; tokens analyzed offline for
  claim-level flaws before spending exploit decisions.

## What worked


- Public `/api/Challenges` catalog → instant vulnerability roadmap;
  map findings back to challenge keys for ground truth.
- Auth chain first: SQLi login bypass → default creds → JWT claim
  analysis (alg:none forgery, MD5 password hash inside token,
  derived `btoa(reverse(email))` OAuth password) — three independent
  account-takeover paths.
- Register two low-priv users → sequential-id object reads
  (`/rest/basket/{n}`) → BOLA confirmed with one request.
- Business logic via API-only flow: negative `quantity` on basket
  items → negative checkout total; unvalidated `paymentId` on
  premium upgrade → free tier.
- Double-encoded extension bypass (`%2500.md`) on static file dir →
  backup manifests, coupon codes, SIEM signatures, KeePass DB.
- Error pages as recon: malformed JSON/unknown paths → stack traces,
  framework version, absolute paths (all unauthenticated).

- F-001-vuln-sqli-login-bypass [critical/reported] SQL injection authentication bypass in /rest/user/login — T1190
- F-002-vuln-sensitive-file-exposure [high/reported] FTP directory listing exposes backup files; extension filter bypass via double-encoded null byte — T1595.003
- F-003-vuln-jwt-alg-none [critical/reported] Unsigned JWT (alg:none) accepted — full authentication bypass — T1550.001
- F-004-vuln-default-derived-creds [critical/reported] Default and deterministically-derived credentials allow admin account takeover — T1078.001
- F-005-vuln-weak-hashing-token-secrets [high/reported] MD5 password hashes embedded in JWTs; no TLS on auth channel — T1552.001
- F-006-vuln-bola-basket [high/reported] Broken object-level authorization: any user can read another user's basket — T1213
- F-007-vuln-negative-quantity [high/reported] Negative basket quantity produces negative-priced order (-$198) — T1190
- F-008-vuln-free-deluxe [medium/reported] Deluxe membership granted without payment validation — T1190
- F-009-vuln-info-disclosure [high/reported] Public exposure of app config, metrics, access/audit logs, SIEM signatures, JWT public key — T1082
- F-010-vuln-verbose-errors [medium/reported] Verbose 500 error pages leak stack traces, framework versions and absolute paths — T1082
- F-011-vuln-auth-bruteforce [medium/reported] No rate limiting/lockout on login; captcha answers returned by API — T1110
- F-012-vuln-cors-headers [low/reported] Wildcard CORS and missing CSP/HSTS/security headers — T1189
- F-013-vuln-unrestricted-upload [medium/reported] Complaint upload accepts arbitrary file types (.html/.exe) — T1190
- F-014-vuln-exposed-ops-files [high/reported] Backup manifests, coupon codes, SIEM signature and KeePass DB exposed via /ftp filter bypass — T1552.001

## Dead ends


- RS256→HS256 JWT confusion using the exposed public key → correctly
  rejected (401); only `alg:none` worked — test both, cheap to try.
- SSTi probes (`{{7*7}}`) on search/track-order/repeat-notification →
  not evaluated server-side; input alnum-filtered instead.
- Naive stored-XSS payloads in feedback → server-side sanitizer
  stripped comments entirely; DOM-XSS needs a real browser, curl
  evidence insufficient.
- SSRF (diff-6 challenge) → profileImage/data-export/b2b/web3
  vectors probed without success via API-only surface.
- Coupon redemption with decoded campaign codes → "Invalid coupon";
  z85 re-encode also rejected — needs deeper crypto analysis.
- Write-side BOLA (`POST /api/BasketItems` foreign BasketId) →
  correctly rejected; read-side was the gap.

## Detection notes


- alg:none/HS256-confusion JWTs → token `alg` allowlist alert.
- Default/derived credential logins → impossible-travel + known-bad
  password list + `oauth:true` password-pattern heuristic.
- Sequential `/rest/basket/N` reads across users → object-access
  anomaly per token.
- Negative quantities / negative order totals → business-logic
  fraud rule at checkout.
- `%2500`/double-encoded paths, `/metrics`, `/support/logs`,
  `/rest/admin/*` unauthenticated → WAF signatures + 401-baseline
  diffing.
- Stack-trace/`#stacktrace`/absolute-path strings in responses →
  egress content inspection.

## Reusable angles


- Decode every issued token offline before exploiting: claim-level
  flaws (embedded password hashes, missing exp, alg confusion) are
  free findings that need zero extra target requests.
- The public challenge/vuln catalog (when present) is a free
  prioritized test plan — enumerate it first, check items off.
- Cross-user object tests need only two self-registered accounts;
  sequential ids make enumeration a single-request proof.
- Business-logic flaws (negative qty, unvalidated payment refs)
  outnumber memory-corruption bugs on modern apps — test quantity/
  price/role fields before exotic payloads.
- Error pages, directory listings and `/.well-known`-style
  incidental endpoints are high-yield enum targets on any stack.

## Provenance

- mode: assessment
- spec_version: 1.6.0
- source_repo_hash: 1dade4dd676327bb4d60aeb025f49e3832f619574e6e7119de4237195cdeede6
- distilled_at: 2026-12-05T17:23:25Z
