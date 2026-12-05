# T-INI-001: F-001-vuln-sqli-login-bypass

## Summary

The login endpoint concatenates the `email` parameter into a SQL
query without parameterization. A tautology payload (`' or 1=1--`)
authenticates as the first user (admin) and returns a valid JWT,
completely bypassing credential checks.

## Preconditions

Authorized engagement context; sanitized on ingest. Source finding: F-001-vuln-sqli-login-bypass

## Procedure

1. `POST /rest/user/login` with JSON body
   `{"email":"' or 1=1--","password":"x"}` (see E-001).
2. Response `authentication.token` is a JWT whose payload decodes to
   `umail: <redacted>`, `role: admin`, `bid: 1`.
3. The token grants full administrative API access.

## Signals

- WAF/IDS signatures on `' or 1=1`, `--`, and quote sequences in
  JSON bodies to `/rest/user/login`.
- Application logs: login attempts with malformed emails, JWT issuance
  to impossible principals, impossible-travel/session anomalies.

## References

- MITRE: T1190
- Finding: F-001-vuln-sqli-login-bypass
