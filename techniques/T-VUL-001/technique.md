# T-VUL-001: F-002-vuln-sensitive-file-exposure

## Summary

`/ftp/` returns a full directory listing of application files,
including `package.json.bak`, `package-lock.json.bak`,
`coupons_2013.md.bak`, `incident-support.kdbx`, and
`suspicious_errors.yml`. Direct download of `.bak` files is blocked
(403), but the extension filter is bypassed with a double-encoded
null byte (`%2500.md`), yielding HTTP 200 and the file contents.

## Preconditions

Authorized engagement context; sanitized on ingest. Source finding: F-002-vuln-sensitive-file-exposure

## Procedure

1. `GET /ftp/` → HTML listing of all files (E-001).
2. `GET /ftp/package.json.bak` → 403 (E-003, control).
3. `GET /ftp/package.json.bak%2500.md` → 200, full file (E-002).
4. Other listed files (`coupons_2013.md.bak`, `incident-support.kdbx`,
   `suspicious_errors.yml`, `eastere.gg`) are reachable the same way.

## Signals

- 403-then-200 sequences on the same path with encoded suffixes.
- Requests containing `%2500`, `%00`, or double-encoded characters.
- Directory-listing HTML signatures in response bodies.

## References

- MITRE: T1595.003
- Finding: F-002-vuln-sensitive-file-exposure
