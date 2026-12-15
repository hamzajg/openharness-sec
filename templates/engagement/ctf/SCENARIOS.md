# SCENARIOS — CTF flag/artifact-chain checklist

Unconstrained-depth checklist. The agent edits this file during the
loop: `scenarios.py --check S-NN --finding F-...` marks items done.
Every flag/artifact must chain to evidence with decision ids; the
technique library ingests automatically at close.

Format: `- [ ] S-NN <title> — class:<action-class> — mitre:<id> — phase:<phase> — standard:<std-id>`

## Recon
- [ ] S-01 Port/service enumeration — class:scan — mitre:T1046 — phase:recon — standard:ATTACK:T1046
- [ ] S-02 Content/endpoint/vhost discovery — class:enum — mitre:T1595.003 — phase:exploit — standard:ATTACK:T1595.003
- [ ] S-03 Technology fingerprinting + version→CVE mapping — class:enum — mitre:T1190 — phase:exploit — standard:ATTACK:T1190

## Exploitation
- [ ] S-04 Web vuln exploitation (pick per challenge) — class:exploit — mitre:T1190 — phase:exploit — standard:WSTG-INPV-05
- [ ] S-05 Auth bypass / credential attack — class:exploit — mitre:T1110 — phase:exploit — standard:ATTACK:T1110
- [ ] S-06 Memory-corruption / binary path (if applicable) — class:exploit — mitre:T1203 — phase:exploit — standard:ATTACK:T1203

## Post-exploitation
- [ ] S-07 Flag 1 / low-priv artifact — class:postex — mitre:T1005 — phase:postex — standard:ATTACK:T1005
- [ ] S-08 Privilege escalation path — class:postex — mitre:T1068 — phase:postex — standard:ATTACK:T1068
- [ ] S-09 Flag 2 / root or objective artifact — class:postex — mitre:T1005 — phase:postex — standard:ATTACK:T1005

## Chain documentation
- [ ] S-10 Full attack chain reconstructed with decision ids — class:passive — mitre:T1078 — phase:recon — standard:ATTACK:T1078
- [ ] S-11 Techniques deposited to library at close — class:passive — mitre:T1595 — phase:recon — standard:PTES-7
