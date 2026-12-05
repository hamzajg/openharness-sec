# T-REC-002: TCP connect-scan port enumeration

## Summary
Identify open TCP ports on in-scope hosts with a full connect scan.
Under `egress: tor` (proxychains) this is the *only* viable nmap mode —
SYN scans require raw sockets that cannot traverse SOCKS.

## Preconditions
- `scan` class permitted by ROE; `rate_limit.scan` governs pacing
- nmap installed; for Tor egress, `source.egress` must include `tor`
  and tor + proxychains4 running (tradecraft/egress.md)

## Procedure
1. Authorize: `scope.py --action=authorize --targets <ip> --action-class scan --tool nmap [--egress tor]`
2. Direct: `runtool.py --decision <id> -- nmap -sT -Pn --top-ports 1000 -T3 <ip>`
3. Tor: `runtool.py --decision <id> -- nmap -sT -Pn --top-ports 100 -T2 <ip>`
   (runtool injects `proxychains4 -f tradecraft/proxychains-tor.conf`)
4. On interesting ports, follow with service-version scan
   (`-sV --version-light`) as a separate `scan` decision.

## Signals
- Connect scans complete the TCP handshake then close — visible to
  host IDS as many short-lived connections; `-T2`/rate limits reduce
  the burst signature.
- Via Tor: source IP is an exit relay; target logs show Tor exit, not
  operator IP — but timing correlation is still possible.
- `-Pn` skips host discovery: fewer ICMP/ARP artifacts.

## References
- tradecraft/evasion.md (scan table)
- playbooks/recon-osint.md Phase 2
- MITRE T1046 (Network Service Discovery)
