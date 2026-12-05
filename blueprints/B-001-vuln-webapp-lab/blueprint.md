# B-001: Dockerized intentionally-vulnerable web app assessment

## Archetype

Dockerized intentionally-vulnerable web app assessment — mode
`assessment`.

## Surface

Single-container web app (Node/Express + Angular SPA) exposed on
loopback via docker-compose, plus a simulated FTP file-share endpoint.
Rich attack surface: login API, REST endpoints, static file
 directories with extension filtering, client-side challenge metadata.

## Approach

- Decisions by class: enum×4, exploit×5, passive×1, scan×1
- Egress used: direct×11
- Scenarios completed: 2/19
- Window: 2026-12-05T00:00:00Z → 2026-12-12T23:59:59Z

Method: passive header grab → TCP connect scan → content discovery
(gobuster) → manual API probing of discovered endpoints → targeted
injection and path-traversal tests. Every step went through
scope.py authorize + runtool.py; no manual proxy wrappers.

## What worked

<!-- distilled findings, genericized -->

- SQL injection auth bypass on the login REST endpoint — classic
  `' OR 1=1--` style payload returned a valid admin session token.
  T1190.
- FTP-style directory listing exposed backup files; a naive extension
  filter was bypassed with a double-encoded null byte, yielding
  source/config disclosure. T1595.003.

Pattern: on deliberately-vulnerable apps, content discovery quickly
surfaces the "obvious" endpoints; the wins came from (a) testing the
login API for injection before fuzzing deeper, and (b) treating every
file-serving endpoint as a filter-bypass candidate.

## Dead ends

- The loopback hostname resolved to IPv6 loopback first; scope
  allowed only IPv4 loopback, so the anti-rebinding control correctly
  refused until the v6 loopback /128 was added to scope. Lesson:
  enumerate both address families when scoping loopback targets.
- gobuster on `/` returned mostly SPA routes — needed targeted
  wordlists (`/ftp`, `/api`, `/rest`) rather than the default list.

## Detection notes

- SQLi login bypass: WAF/IDS sees a single POST with quote/comment
  metacharacters — low-and-slow enough to look benign; detection
  relies on SQL-error/log signatures, not volume.
- File exposure: directory listing + double-encoded path is visible
  in proxy logs as an encoded traversal attempt; `%2500` decoding
  twice is a strong detector signature.
- All traffic was direct egress — no proxy/Tor layer to attribute or
  blend; source IP was the operator host.

## Reusable angles

- Always run a quick `OPTIONS`/header grab first — fingerprinting
  headers (e.g. recruiting/contact leaks) often hint at hidden routes.
- Double-encoding bypass (`%25` → decode → `%00`) generalizes to any
  extension/null-byte filter; try it before writing off a 403.
- Keep a per-class decision budget small early; enum decisions are
  cheap, exploit decisions deserve a gate review first.

## Provenance

- mode: assessment
- spec_version: 1.3.0
- source_engagement: example-engagement
- source_repo_hash: 1dade4dd676327bb4d60aeb025f49e3832f619574e6e7119de4237195cdeede6
- distilled_at: 2026-12-05T16:42:00Z
