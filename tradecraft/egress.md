# Egress tradecraft — proxychains / Tor / alternate proxies

Authorized egress is a property of each `scope.py --action=authorize`
decision (`--egress direct|tor|proxy:<name>`), gated by the optional
`source.egress` allowlist in AUTH.md. Absent the block, only `direct`
is permitted. runtool.py injects the wrapper itself; agents must never
hand-wrap tools.

## Egress is not authorization

Tor/proxies reduce *source attribution*; they grant nothing. Scope,
ROE, gates, and rate limits still apply identically over any egress.
A target that blocks Tor exits is still in scope — you adapt technique,
not authorization.

## Setup (operator-side, before engagements)

```bash
apt install tor proxychains4        # Kali: usually preinstalled for proxychains4
systemctl start tor                 # or run `tor` in a tmux session
proxychains4 curl -s https://check.torproject.org/api/ip   # manual check
```

Expected: `"IsTor": true`. If Tor is not running, every `--egress tor`
run fails at the TCP connect stage — check `journalctl -u tor` or the
tmux session before blaming the target.

For `proxy:<name>` egress, drop a `tradecraft/proxychains-<name>.conf`
in place and add `proxy:<name>` to `source.egress` in AUTH.md.

## How runtool uses it

```
scope.py --engagement X --action=authorize --targets ... \
    --action-class scan --tool nmap --egress tor
# -> decision d-NNNN records egress: tor

runtool.py --engagement X --decision d-NNNN -- nmap -sT -Pn -p- <target>
# runtool resolves egress_conf_path("tor") and executes:
#   proxychains4 -f tradecraft/proxychains-tor.conf nmap -sT -Pn -p- <target>
```

- Manual `proxychains4 ...` / `torsocks ...` in argv → runtool refuses
  (exit 5). Wrappers are injected only from the authorized decision.
- Missing conf file → refuse (exit 5), decision is NOT consumed.
- Run `meta.json` records `egress`, `argv` (as requested) and
  `exec_argv` (as executed) for audit.

## Tool compatibility matrix

| Tool | Via proxychains+Tor? | Notes |
|---|---|---|
| nmap | Yes, degraded | MUST use `-sT -Pn` (connect scan). SYN scan, OS detect, and UDP scan need raw sockets → fail or silently degrade. `-D` decoys are meaningless through a single SOCKS hop. |
| curl / wget | Yes | Standard. Use `--resolve`/`--connect-to` carefully; `proxy_dns` handles DNS. |
| gobuster / ffuf / dirb | Yes | Works. Expect ~30-60% speed loss vs direct. Keep ROE `rate_limit` in mind — Tor exit bandwidth is the bottleneck anyway. |
| nuclei | Prefer native | nuclei has `-proxy socks5://127.0.0.1:9050`; use `egress: direct` decision + native flag if you need per-request control, else proxychains works. |
| nikto | Yes | Slower; raise timeouts if needed. |
| subfinder / amass / theHarvester | Usually not needed | These are passive (class `passive`, no packets to target) — run with `egress: direct` or skip proxying; they query third-party APIs, not the target. |
| masscan | NO | Raw packet crafting; cannot traverse SOCKS. Do not attempt under `egress: tor`. |
| responder / mitm6 | NO | Layer-2 protocols. Never applicable through Tor. |
| impacket (psexec, secretsdump) | Partial | TCP works through SOCKS for many scripts, but named-pipe/UDP quirks break some. Test on lab first. |
| ssh / hydra / medusa | Partial | ssh works; hydra UDP modules don't. Brute-force under Tor is slow and usually ROE-denied anyway. |
| sqlmap | Yes | Set `--proxy=socks5://127.0.0.1:9050` natively OR rely on proxychains; test tamper needs may conflict. |
| metasploit | No | MSF handles proxying internally (`setproxies`); running it under proxychains is unreliable. Use `egress: direct` decisions and MSF's own proxy support. |

Rule of thumb: if the tool needs raw sockets, layer-2, or UDP → it
cannot traverse Tor. Pick `egress: direct` or redesign the step.

## Failure modes

- **`proxychains4: error while loading shared libraries`** → package
  mismatch; reinstall `proxychains4`.
- **Slow timeouts on connect scans** → Tor circuit latency; raise
  `-T3`/`--max-retries`, not the ROE rate limit.
- **Target unreachable only via Tor** → the site may block known Tor
  exits. Options within contract: `proxy:<name>` egress with a
  residential proxy listed in AUTH.md, or request the principal
  authorize direct egress for that specific step. Never silently
  switch egress — that's an unauthorized path.
- **DNS leaks** → `proxy_dns` is set in the shipped conf; verify with
  `proxychains4 curl https://ipleak.net`-style checks *before* the
  engagement (operator-side verification, not a target action).
