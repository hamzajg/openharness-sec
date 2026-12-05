# SCENARIOS — bounty per-vuln checklist

Program-scoped checklist: one scenario per candidate vulnerability
class. The agent edits this file during the loop:
`scenarios.py --check S-NN --finding F-...` marks items done.
Only report what the program policy allows; severity is always a
"requested rating" with rationale, never a verdict.

Format: `- [ ] S-NN <title> — class:<action-class> — mitre:<id>`

## Injection
- [ ] S-01 SQL/NoSQL injection — class:exploit — mitre:T1190
- [ ] S-02 XSS (reflected/stored/DOM) — class:exploit — mitre:T1059
- [ ] S-03 Command/template injection — class:exploit — mitre:T1059

## Access control
- [ ] S-04 IDOR / BOLA on API objects — class:enum — mitre:T1213
- [ ] S-05 Auth bypass / JWT issues — class:exploit — mitre:T1550
- [ ] S-06 Privilege escalation paths — class:exploit — mitre:T1078

## Data exposure
- [ ] S-07 Sensitive data exposure (PII, tokens, keys) — class:enum — mitre:T1552
- [ ] S-08 Backup/debug file exposure — class:enum — mitre:T1595.003

## Server-side
- [ ] S-09 SSRF — class:exploit — mitre:T1190
- [ ] S-10 XXE / deserialization — class:exploit — mitre:T1190
- [ ] S-11 File upload → RCE path — class:exploit — mitre:T1190

## Client-side
- [ ] S-12 CSRF on state-changing endpoints — class:enum — mitre:T1189
- [ ] S-13 Open redirect / clickjacking — class:enum — mitre:T1204

## Business logic
- [ ] S-14 Price/quantity/coupon manipulation — class:exploit — mitre:T1190
- [ ] S-15 Rate-limit absence on sensitive endpoints — class:enum — mitre:T1110
