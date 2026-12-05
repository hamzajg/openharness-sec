# T-DSC-001: Web content discovery

## Summary
Discover hidden paths, endpoints, and virtual hosts on an in-scope web
service using wordlist-driven enumeration (gobuster/ffuf/dirb).
Action class `enum`; `rate_limit.enum` and `noise_ceiling` apply.

## Preconditions
- `enum` class permitted; target URL in scope (URL-prefix or host match)
- wordlist selected for the identified stack (not the default big list)

## Procedure
1. Authorize per tool: `scope.py --action=authorize --targets <url> --action-class enum --tool gobuster`
2. `runtool.py --decision <id> -- gobuster dir -u <url> -w <wordlist> -t <threads-under-ROE>`
3. ffuf variant: `ffuf -u <url>/FUZZ -w <wordlist> -rate <n>`
4. Triage hits: status codes, sizes, interesting names → follow-up
   `enum` decisions for deeper paths; real vulns → `exploit` class.

## Signals
- Classic web-scanning signature: sequential GETs at constant rate,
  uniform UA, 404 bursts. WAF/IDS rules key on request rate and
  wordlist fingerprints.
- Defenses: rate-limit triggered blocks, tarpit responses, UA
  filtering. Tool-side `-rate`/`-t` should sit under ROE limits.

## References
- playbooks/recon-osint.md Phase 3
- tradecraft/evasion.md (enum table)
- MITRE T1595.003 (Wordlist Scanning)
