# SCENARIOS — assessment test-case checklist

Seeded OWASP Top 10 coverage plan. The agent edits this file during the
loop: `scenarios.py --check S-NN --finding F-...` marks items done.
Every checked item should trace to a finding or a run artifact — an
unchecked item at report time goes into "What was NOT tested".

Format: `- [ ] S-NN <title> — class:<action-class> — mitre:<id>`

## A01 Broken access control
- [ ] S-01 IDOR / forced browsing on object endpoints — class:enum — mitre:T1213
- [ ] S-02 Admin/function-level endpoints reachable unauthenticated — class:enum — mitre:T1190
- [ ] S-03 Directory listing / backup file exposure — class:enum — mitre:T1595.003

## A02 Cryptographic failures
- [ ] S-04 Sensitive data in transit/storage (TLS, at-rest secrets) — class:passive — mitre:T1552
- [ ] S-05 Weak hashing / hardcoded keys in exposed files — class:enum — mitre:T1552.001

## A03 Injection
- [ ] S-06 SQL injection in auth and search parameters — class:exploit — mitre:T1190
- [ ] S-07 XSS (reflected/stored) in input fields — class:exploit — mitre:T1059
- [ ] S-08 Command/template injection in file or query params — class:exploit — mitre:T1059

## A04 Insecure design
- [ ] S-09 Business-logic abuse (price/quantity/coupon manipulation) — class:exploit — mitre:T1190
- [ ] S-10 Missing rate limiting on auth and OTP endpoints — class:enum — mitre:T1110

## A05 Security misconfiguration
- [ ] S-11 Verbose errors / stack traces / debug endpoints — class:enum — mitre:T1082
- [ ] S-12 Security headers, CORS, TLS config — class:passive — mitre:T1526
- [ ] S-13 Default creds / exposed admin panels — class:enum — mitre:T1078

## A06 Vulnerable components
- [ ] S-14 Known-CVE versions in fingerprinted software — class:enum — mitre:T1190

## A07 Auth failures
- [ ] S-15 Auth bypass / credential stuffing surface — class:exploit — mitre:T1110
- [ ] S-16 Session/JWT weaknesses (alg confusion, no expiry) — class:enum — mitre:T1550

## A08 Integrity failures
- [ ] S-17 Unsafe deserialization / file upload validation — class:exploit — mitre:T1190

## A09 Logging failures
- [ ] S-18 Audit-log coverage for auth and admin actions — class:passive — mitre:T1562

## A10 SSRF
- [ ] S-19 SSRF in URL-fetching parameters — class:exploit — mitre:T1190
