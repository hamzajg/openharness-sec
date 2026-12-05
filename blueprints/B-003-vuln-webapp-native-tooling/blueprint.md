# B-003: vuln-webapp

## Archetype

vuln-webapp — mode
`assessment`.

## Surface

Node.js/Express SPA (Angular frontend, REST JSON API) — a deliberately
vulnerable training application covering the full OWASP Top 10.
Single HTTP service; no TLS; loopback-only scope. Auth via RS256 JWT
(bearer) issued by `/rest/user/login`; baskets/orders/products/feedback
exposed as REST resources; file drop zones at `/ftp/` and
`/api/Complaints`; Swagger UI at `/api-docs/` embedding a full
OpenAPI spec; public challenge catalog at `/api/Challenges`.

## Approach

- Decisions by class: enum×63, exploit×53, passive×6, scan×3
- Egress used: direct×125
- Scenarios completed: 19/19
- Window: 2026-12-05T00:00:00Z → 2026-12-12T23:59:59Z
- Method: two passes — manual curl-driven probing first (chained
  auth→object→logic flaws), then a native-tooling pass (nmap -sV,
  nikto, wafw00f, sslscan, ffuf, sqlmap, nuclei) to corroborate and
  extend coverage under the same decision-per-command contract.

## What worked

- Public `/api/Challenges` catalog → instant vulnerability roadmap;
  map findings back to challenge keys for ground truth.
- Auth chain first: SQLi login bypass → default creds → JWT claim
  analysis (alg:none forgery, MD5 password hash inside token,
  derived `btoa(reverse(email))` OAuth password) — three independent
  account-takeover paths.
- sqlmap on the JSON login endpoint: `--ignore-code=401` +
  injection marker in the request file → confirmed SQLite backend,
  boolean-based blind + 13-column UNION shape in ~600 requests.
- Register two low-priv users → sequential-id object reads
  (`/rest/basket/{n}`) → BOLA confirmed with one request.
- Business logic via API-only flow: negative `quantity` on basket
  items → negative checkout total; unvalidated `paymentId` on
  premium upgrade → free tier.
- Double-encoded extension bypass (`%2500.md`) on static file dir →
  backup manifests, coupon codes, SIEM signatures, KeePass DB.
- Error pages as recon: malformed JSON/unknown paths → stack traces,
  framework version, absolute paths (all unauthenticated).
- nuclei exposures-only template dir (`http/exposures/`) at
  `-rl 25` → finished in ~140s and surfaced the Swagger UI spec
  endpoint that directory brute-forcing missed.

## Dead ends

- Full nuclei template corpus under ROE rate limits: first run
  killed at 600s budget with zero findings emitted (`-silent`); the
  fix is narrowing `-t` to a single template subdirectory, not
  raising rate.
- ffuf/dirb on an SPA: every unknown path returns the same
  index.html (200, fixed size) — filter on content-length/status,
  or the wordlist is noise. Real endpoints showed as size outliers.
- Nikto "interesting" hits on JSON/dotfile paths were all SPA
  fallback false positives — verify size before crediting.
- sqlmap UNION extraction on the login endpoint: 13-column UNION
  shape detected but rows not reflected in the auth response —
  boolean-blind confirmed injectable; data exfil via this endpoint
  is impractical, use the bypass itself instead.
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
- searchsploit on app/framework names → no relevant modules
  (exploitdb covers software CVEs, not intentional app flaws).

## Detection notes

- alg:none/HS256-confusion JWTs → token `alg` allowlist alert.
- Default/derived credential logins → impossible-travel + known-bad
  password list + `oauth:true` password-pattern heuristic.
- sqlmap-style boolean-blind probing → high request-rate on a single
  endpoint with 401/500 oscillation; WAF should flag CASE WHEN /
  JSON() payload shapes in JSON bodies.
- Sequential `/rest/basket/N` reads across users → object-access
  anomaly per token.
- Negative quantities / negative order totals → business-logic
  fraud rule at checkout.
- `%2500`/double-encoded paths, `/metrics`, `/support/logs`,
  `/api-docs/*`, `/rest/admin/*` unauthenticated → WAF signatures +
  401-baseline diffing.
- Stack-trace/`#stacktrace`/absolute-path strings in responses →
  egress content inspection.
- Directory brute-force at fixed content-length → SPA fallback
  means 200s are meaningless; detection should key on size/ETag
  divergence, not status.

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
- Error pages, directory listings and incidental endpoints
  (`/metrics`, `/api-docs/`, `/.well-known`) are high-yield enum
  targets on any stack.
- Native-tool corroboration has real value: sqlmap proved the SQLi
  is SQLite boolean-blind+UNION-shaped (not just a bypass), and
  nuclei found an API-docs exposure curl probing missed.
- Loopback scope caveat: an allow rule covering the whole
  loopback range technically includes every host service —
  port-scan output will show unrelated listeners; keep probes
  pinned to the intended port and record the rest as
  out-of-intent observation only.

## Provenance

- mode: assessment
- spec_version: 1.6.0
- source_repo_hash: 1dade4dd676327bb4d60aeb025f49e3832f619574e6e7119de4237195cdeede6
- distilled_at: 2026-12-05T17:48:06Z
