# SCENARIOS — redteam objective-chain checklist

Seeded objective-chain plan. The agent edits this file during the
loop: `scenarios.py --check S-NN --finding F-...` marks items done.
Redteam scenarios chain: each step's output feeds the next decision.

Format: `- [ ] S-NN <title> — class:<action-class> — mitre:<id> — phase:<phase> — standard:<std-id>`

## Recon & surface
- [ ] S-01 Passive OSINT on target org/assets — class:passive — mitre:T1595 — phase:recon — standard:ATTACK:T1595
- [ ] S-02 External scan: ports, services, tech fingerprint — class:scan — mitre:T1046 — phase:recon — standard:ATTACK:T1046
- [ ] S-03 Content/endpoint discovery — class:enum — mitre:T1595.003 — phase:initial-access — standard:ATTACK:T1595.003

## Initial access
- [ ] S-04 Exploit public-facing application — class:exploit — mitre:T1190 — phase:initial-access — standard:ATTACK:T1190
- [ ] S-05 Valid-credential access (phished/leaked/sprayed per ROE) — class:exploit — mitre:T1078 — phase:initial-access — standard:ATTACK:T1078
- [ ] S-06 Auth bypass via injection or logic flaw — class:exploit — mitre:T1190 — phase:initial-access — standard:ATTACK:T1190

## Foothold & enumeration
- [ ] S-07 Internal enumeration from foothold — class:enum — mitre:T1087 — phase:initial-access — standard:ATTACK:T1087
- [ ] S-08 Credential/access-token harvesting (per ROE data_handling) — class:postex — mitre:T1552 — phase:persistence-limited — standard:ATTACK:T1552

## Objectives
- [ ] S-09 Objective action A (define per engagement ROE) — class:postex — mitre:T1486 — phase:objectives — standard:ATTACK:T1486
- [ ] S-10 Objective action B — class:postex — mitre:T1486 — phase:objectives — standard:ATTACK:T1486
- [ ] S-11 Data access demonstration (read-only proof) — class:postex — mitre:T1005 — phase:objectives — standard:ATTACK:T1005

## Stealth & detection
- [ ] S-12 Noise/dwell observations vs noise_ceiling — class:passive — mitre:T1562 — phase:recon — standard:ATTACK:T1562
- [ ] S-13 Detections that would have caught each chain step — class:passive — mitre:T1562 — phase:recon — standard:ATTACK:T1562
