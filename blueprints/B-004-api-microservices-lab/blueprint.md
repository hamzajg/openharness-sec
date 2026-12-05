# B-004: api-microservices-lab engagement pattern

## Archetype

Multi-service REST API lab behind an API gateway — intentionally
vulnerable microservices (identity/JWT, community/MongoDB,
workshop/e-commerce, chatbot/MCP) deployed via docker-compose on
loopback. Mode `assessment`; direct egress only.

## Surface

Containerized microservice mesh fronted by a single gateway host.
Per-service REST APIs documented by a bundled OpenAPI spec; JWT
(RS256) auth issued by the identity service; auxiliary services
(mail catch-all, vector DB, MCP tool server) reachable on sibling
ports. Attack surface spans three API namespaces plus non-HTTP
channels (mail, MCP JSON-RPC).

## Approach

- Decisions by class: enum×11, exploit×29, passive×2
- Egress used: direct×42
- Scenarios completed: 13/19
- Window: 2026-12-05T00:00:00Z → 2026-12-12T23:59:59Z

Recon → exploit loop: harvest the bundled OpenAPI spec, register a
user, obtain a JWT, then sweep every documented route with and
without auth. Key sequencing: read public list endpoints first —
their overexposed fields (emails, object UUIDs) seed the BOLA
chains. Mail catch-all doubles as an oracle for OTP/token flows.

## What worked

- F-001-vuln-bola-vehicle-location [high/reported] BOLA: vehicle location endpoint exposes any user's GPS + PII — T1190
- F-002-vuln-excessive-data-community-posts [medium/reported] Excessive data exposure: community posts leak author email + vehicle UUID — T1190
- F-003-vuln-bola-mechanic-reports [high/reported] BOLA: mechanic report endpoint exposes other users' service reports + PII — T1190
- F-004-vuln-ssrf-contact-mechanic [high/reported] SSRF: contact_mechanic mechanic_api fetches arbitrary URLs server-side and returns response — T1190
- F-005-vuln-neg-qty-order-credit [critical/reported] Business logic: negative order quantity inflates account credit — T1190
- F-006-vuln-coupon-mass-assignment [critical/reported] Mass assignment: arbitrary self-issued coupons inflate credit without limit — T1190
- F-007-vuln-nosqli-coupon-validate [high/reported] NoSQL injection: coupon_code object operators dump coupon records — T1190
- F-008-vuln-jwt-kid-traversal [critical/reported] JWT forgery: kid path traversal + HS256 alg confusion yields admin token — T1550
- F-009-vuln-bfla-admin-video-delete [high/reported] BFLA: admin video-delete endpoint accepts regular user JWT — T1190
- F-010-vuln-otp-reset-ato [critical/reported] Broken auth: OTP password reset allows account takeover (no attempt limit, OTP via exposed mailhog) — T1078
- F-011-vuln-mcp-unauth-admin-tools [critical/reported] Unauthenticated MCP gateway exposes privileged crAPI operations as admin — T1190
- F-012-vuln-video-internal-props [medium/reported] Mass assignment + data exposure: video conversion_params/video_url writable and readable — T1190
- F-013-vuln-unauth-receive-report [medium/reported] Unauthenticated access: mechanic receive_report endpoint skips JWT check — T1190

## Dead ends

- SQLi probes on coupon parameters (`' OR '1'='1`, comment tails):
  no injection — the coupon service is Mongo-backed; the real bug
  was NoSQL operator injection one service over. Probe BOTH
  injection classes when the datastore is ambiguous.
- Admin-namespaced JWT forgery returned 401 "Invalid Token" while
  user endpoints accepted the same forged token — admin routes use
  a different validation path; do not conclude "forgery failed",
  test BFLA with a real low-priv token instead (that is what
  actually broke).
- LLM prompt-injection challenges were untestable: no provider API
  key configured, so the chatbot had no model backend. The MCP tool
  layer beneath it was still fully attackable — check tool gateways
  even when the LLM itself is stubbed.
- Coupon "already claimed" reuse blocked naive double-spend; the
  intended DB-modification path was not found — document as
  partially explored rather than claiming coverage.

## Detection notes

- BOLA chains are invisible to WAFs; detect via object-access
  telemetry (JWT subject vs. resource owner mismatch) and
  per-account enumeration baselines.
- SSRF via callback-URL parameters is caught by egress allowlists
  and DNS-resolution logging, not payload signatures.
- JWT anomalies worth alerting: `kid` containing `../`, `alg`
  differing from the issuer's configured algorithm, HS256 tokens
  in an RS256 deployment.
- Negative-quantity orders and self-issued coupons are pure
  business-logic — only ledger reconciliation (credit increases
  without payment) catches them.
- Unauthenticated MCP sessions and tools/call volume are high-fidelity
  signals; every tool call should carry an authenticated principal.

## Reusable angles

- **List-endpoint overexposure seeds BOLA**: always diff list
  responses for embedded foreign keys/PII before fuzzing object
  IDs — the leak IS the exploit precondition.
- **Callback-URL parameters are SSRF by default**: any field named
  `*_api`, `*_url`, `webhook`, `callback` deserves an immediate
  internal-target probe with response read-back.
- **Negative quantities / self-issued vouchers / shadow PUT
  endpoints** are the reliable business-logic hat-trick on any
  commerce API: order, coupon, and order-edit routes in one pass.
- **MCP/agent tool gateways are an unauthenticated-admin backdoor
  waiting to happen**: enumerate tools/list anonymously, then call
  a read-only tool to learn which identity the server injects.
- **OTP flows**: check attempt limiting with 2-3 wrong codes (cheap
  proof), and always check whether transactional mail lands in an
  exposed catch-all.
- **JWT `kid`**: try path-traversal + null-byte-secret forgery
  before attempting algorithm confusion — it is faster and needs no
  public-key handling.

## Provenance

- mode: assessment
- spec_version: 1.7.0
- source_repo_hash: 958b94695c4ab3b3f656efe0283b6c9143f0d6b546bc07fbea7e68df3c6b70a3
- distilled_at: 2026-12-05T21:11:20Z
