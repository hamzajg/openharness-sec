# T-REC-001: Passive subdomain & host enumeration

## Summary
Enumerate subdomains and resolve live hosts using exclusively
third-party data sources (CT logs, passive DNS, search engines). No
packets are sent to the target — the action class is `passive` and it
is permitted even during quiet hours.

## Preconditions
- validated.json exists; scope covers the apex domain
- tools: subfinder, dnsx, httpx (or equivalents)

## Procedure
1. `scope.py --action=authorize --targets <apex> --action-class passive --tool subfinder`
2. `runtool.py --decision <id> -- subfinder -d <apex> -silent -o subs.txt`
3. `dnsx -l subs.txt -a -resp -o resolved.txt` (validates + wildcard filter)
4. `httpx -l resolved.txt -title -tech-detect -status-code -o live.txt`
5. Feed live.txt into Phase-3 enum decisions; dead ends into "NOT tested".

## Signals
- Defenders see nothing at the target (no packets) — detection is at
  the *third-party* layer: unusual subfinder/httpx user-agents hitting
  crt.sh, hackertarget, etc. Rarely alerted on.
- After-the-fact: enumeration results presage scanning; correlate
  passive-API query logs if you operate them.

## References
- playbooks/recon-osint.md Phase 1
- MITRE T1595 (Active Scouting — passive subset)
