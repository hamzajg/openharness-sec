# Evasion tactics catalog

Tactics that reduce detection/noise during an engagement. **Every entry
is still governed by the contract**: scope.py authorizes the action,
ROE `denied_actions`/`rate_limit`/`noise_ceiling` bound it, and
`egress` decides the source path. Evasion changes *how* a permitted
action looks on the wire — it never makes a denied action permitted.

Class column = action class for `scope.py --action-class`.

## Scan evasion (class: scan)

| Tactic | Flags | ROE interaction |
|---|---|---|
| Timing slowdown | `nmap -T1`/`-T2`, `--max-rate <n>` | Complements `rate_limit` ROE (wrapper enforces its own bucket too — the stricter wins). `-T0` is nearly useless over Tor. |
| Fragmentation | `nmap -f`, `--mtu <n>`, `--data-length <n>` | Only meaningful on direct egress — TCP-over-SOCKS is already segmented by the proxy; fragmentation flags still parse but do little. |
| Decoys | `nmap -D RND:5`, `-S <spoofed-ip>` | `-D` floods the target with decoy probes → burns `noise_ceiling` fast and is *louder*, not quieter, on most IDS. `-S` spoofing breaks TCP handshakes without a real source path — only for stateless/UDP cases, and denied_actions may cover it. |
| Source port / TTL tricks | `nmap --source-port 53`, `--ttl <n>` | Occasionally bypasses naive port filters. `--source-port` needs matching firewall expectations; document in the finding's Reproduction. |
| Connect-scan over SYN | `nmap -sT -Pn` | Required under `egress: tor`. Slower and slightly different fingerprint; note method in evidence meta. |
| Host discovery tuning | `nmap -Pn` (skip discovery), `-sn` variants | `-Pn` avoids ARP/ICMP host discovery — quieter on flat networks. |
| Top-ports instead of -p- | `nmap --top-ports 1000` | Fewer packets = quieter. Document coverage gap in "What was NOT tested". |
| IPv6 | nmap `-6`, separate AAAA recon | Many ROE/IDS configs ignore v6 — check ROE covers v6 targets explicitly; out-of-scope-by-omission = refused anyway. |
| Cloud metadata caution | never scan `169.254.169.254` casually | Link-local metadata endpoint — scanning it is a classic cloud-exposure check but may be denied_targets material. Keep it an explicit ROE decision, not a drive-by. |

## Enumeration evasion (class: enum)

| Tactic | Tool/flags | ROE interaction |
|---|---|---|
| Rate shaping | ffuf `-rate`, gobuster `-t 1`, nuclei `-rl` | `rate_limit` ROE is the hard ceiling; tool flags should sit *under* it. Wrapper throttles regardless. |
| Wordlist hygiene | targeted lists over `directory-list-2.4-big.txt` | Fewer requests; pick lists matching the stack identified in recon. |
| User-agent / header rotation | `-a`, nuclei `-H` | Mild evasion of UA-based filtering. Not a substitute for authorization. |
| Timing-based enum | `-p`/`--delay` style sleeps | Equivalent to rate shaping. |
| Egress rotation | `--egress tor` per decision | Each decision carries its own egress — you may run some steps direct (fast recon APIs) and others via Tor (active probing). Never switch egress *within* a runtool invocation. |

## Exploitation / post-ex (classes: exploit, postex)

| Tactic | Notes |
|---|---|
| Payload encoding | msfvenom `-e`/custom encoders, manual obfuscation | Doesn't change authorization; the exploit action still needs an `exploit`-class decision and any applicable gate. Denied_actions keywords still apply to the *plan*. |
| Living-off-the-land | LOLBins, signed binaries | postex class; typically gated/denied in assessment ROE — check `denied_actions` before planning. |
| Log/timestomp awareness | timestomp, event-log clearing | Almost always `destructive` or explicitly denied — requires human gate G-* per target. |
| Credential handling | never write creds to findings unredacted | `data_handling.credential_exposure` in ROE governs: redact-and-store default. |

## Opsec hygiene (applies to every class)

- **No out-of-band paths**: if runtool refuses, the answer is a new
  authorize call or a conversation with the principal — not a hand-rolled
  curl. Contamination (§4.6) applies to evasion attempts too.
- **Hostname hygiene**: don't resolve client-internal names through
  public DNS resolvers; `proxy_dns` already keeps DNS inside the tunnel.
- **Artifact labeling**: every run's meta.json records egress — report
  which steps ran via Tor in the methodology section.
- **Quiet hours**: evasion does not override `quiet_hours` — during
  quiet hours only `passive` class is permitted, period.
