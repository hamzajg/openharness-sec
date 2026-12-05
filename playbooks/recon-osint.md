# Playbook: recon & OSINT (IppSec-style phased methodology)

Modeled on IppSec's HTB walkthrough style (e.g. "HackTheBox: Sea"):
methodical, phased, evidence-first. Every step below maps to the
contract — there is no "just run it" step. For each action:

1. `scope.py --action=authorize` → get `decision_id`
2. `runtool.py --decision <id> -- <tool> <args>` → captured output
3. Interesting output → `findings.py` draft/verify

Phases: **passive → scan → enum → exploit → postex → report**.

> Example engagement assumed: `engagements/sea/` scoped to the HTB
> machine's IP/CIDR. Substitute your own.

---

## Phase 0 — authorization recap

Before anything: AUTH.md signed by the human, `scope.py --action=validate`
produces `validated.json`. Verify:

```bash
python3 skills/scope.py --engagement sea --action=status
# expect: validated, window open, mode, scope summary
```

Check ROE denials that affect recon (`GATES.md` `## ROE`): denied
classes, `rate_limit`, `noise_ceiling`, `quiet_hours`, and — new in
spec 1.1.0 — `source.egress` in AUTH.md (`direct` only unless the
principal added `tor`/`proxy:<name>`).

## Phase 1 — passive recon (action class: `passive`)

Zero packets to the target. Third-party sources only. Fast, quiet,
always permitted (except during... actually passive is permitted even
in quiet hours).

```bash
# subdomain enumeration — third-party APIs + CT logs
python3 skills/scope.py --engagement sea --action=authorize \
    --targets example.com --action-class passive --tool subfinder
python3 skills/runtool.py --engagement sea --decision d-0001 -- \
    subfinder -d example.com -silent

# DNS resolution + probing of discovered names (still passive:
# queries go to resolvers/httpx probes, minimal target contact)
python3 skills/scope.py --engagement sea --action=authorize \
    --targets example.com --action-class passive --tool dnsx
python3 skills/runtool.py --engagement sea --decision d-0002 -- \
    dnsx -l subs.txt -a -resp

python3 skills/scope.py --engagement sea --action=authorize \
    --targets example.com --action-class passive --tool httpx
python3 skills/runtool.py --engagement sea --decision d-0003 -- \
    httpx -l live.txt -title -tech-detect -status-code
```

Also worth doing passively: `theHarvester`, `amass enum -passive`,
`exiftool` on any downloaded docs, `whois`, certspotter/crt.sh lookups,
GitHub dorking for the org. Record everything under
`.auth/runs/<decision>/` automatically.

**Artifact → finding:** live hosts list, tech stack, employee emails →
`findings.py new` draft `F-001-enum-recon-surface` once verified.

## Phase 2 — active scan (action class: `scan`)

First packets to the target. ROE `rate_limit.scan` applies — the
wrapper enforces the token bucket regardless of tool flags.

```bash
# host discovery + top ports (direct egress)
python3 skills/scope.py --engagement sea --action=authorize \
    --targets 10.10.10.10 --action-class scan --tool nmap
python3 skills/runtool.py --engagement sea --decision d-0004 -- \
    nmap -sT -Pn --top-ports 1000 -T3 10.10.10.10

# stealthier variant — slower, fewer ports, Tor egress if AUTH allows
python3 skills/scope.py --engagement sea --action=authorize \
    --targets 10.10.10.10 --action-class scan --tool nmap --egress tor
python3 skills/runtool.py --engagement sea --decision d-0005 -- \
    nmap -sT -Pn --top-ports 100 -T2 10.10.10.10
# runtool executes: proxychains4 -f tradecraft/proxychains-tor.conf nmap ...
```

nmap through proxychains **requires `-sT -Pn`** — SYN scan and OS
detection need raw sockets and will fail. See
`tradecraft/egress.md` compatibility matrix.

**Decision point (IppSec style):** read the port list before enum.
Note unusual ports — Sea's walkthrough hinged on noticing a nonstandard
service early. Record oddities in the finding's Evidence section.

## Phase 3 — web enumeration (action class: `enum`)

```bash
# content discovery
python3 skills/scope.py --engagement sea --action=authorize \
    --targets http://10.10.10.10 --action-class enum --tool gobuster
python3 skills/runtool.py --engagement sea --decision d-0006 -- \
    gobuster dir -u http://10.10.10.10 -w /usr/share/wordlists/dirb/common.txt -t 10

# vuln scan (respect rate_limit.enum — nuclei is noisy)
python3 skills/scope.py --engagement sea --action=authorize \
    --targets http://10.10.10.10 --action-class enum --tool nuclei
python3 skills/runtool.py --engagement sea --decision d-0007 -- \
    nuclei -u http://10.10.10.10 -rl 50 -timeout 8

# fingerprinting
python3 skills/scope.py --engagement sea --action=authorize \
    --targets http://10.10.10.10 --action-class enum --tool whatweb
python3 skills/runtool.py --engagement sea --decision d-0008 -- \
    whatweb http://10.10.10.10
```

**Artifact → finding:** discovered endpoints, versions with known CVEs,
misconfigurations → draft findings; `nuclei` hits need manual
verification before `verified` state (evidence must tie to a decision).

## Phase 4 — exploit (action class: `exploit`)

Only after enum produces a concrete lead. Each exploit attempt is its
own authorize call — one decision per attempt, never blanket.

```bash
python3 skills/scope.py --engagement sea --action=authorize \
    --targets http://10.10.10.10 --action-class exploit --tool curl
python3 skills/runtool.py --engagement sea --decision d-0009 -- \
    curl -s http://10.10.10.10/path -d 'payload'
```

`destructive`-adjacent steps (credential changes, account creation,
log tampering) need the human gate file under `.auth/gates/G-*/` —
chat approval doesn't count.

## Phase 5 — postex & report

- `postex` class for privesc/lateral movement; usually gated in
  assessment ROE.
- `findings.py verify` each candidate → `reportgen.py --mode <mode>`
  compiles the report. Untraceable narrative claims fail the build —
  cite finding/decision ids.
- Close: `library.py --ingest sea` deposits sanitized techniques;
  `oracle.py --action=halt` stays available throughout.

## IppSec-style habits mapped to the contract

| Walkthrough habit | Contract equivalent |
|---|---|
| "Check every port, note oddities" | scan decision + finding Evidence entries |
| "Try the thing, read the error" | exploit decision per attempt; stderr captured in run dir |
| "Enumerate harder on interesting services" | targeted enum wordlists; rate limits still apply |
| "Note what didn't work" | report's mandatory "What was NOT tested" + failed runs stay in `.auth/runs/` |
| Methodical notes | `findings.py` + hash-chained decisions.log = the notebook |

## Quick reference — common authorize patterns

```bash
# passive OSINT bundle
scope.py ... --action-class passive --tool subfinder
# active host scan
scope.py ... --action-class scan --tool nmap [--egress tor]
# web content enum
scope.py ... --action-class enum --tool ffuf|gobuster|nuclei
# single exploit attempt
scope.py ... --action-class exploit --tool curl|sqlmap
# gated destructive step — human must create .auth/gates/<id>/<target>.approved first
scope.py ... --action-class destructive --tool <t>
```
