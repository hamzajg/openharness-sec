# SCENARIOS — blueteam control-validation checklist

Inverted structure: controls tested first, then gaps, then detection
engineering. The agent edits this file during the loop:
`scenarios.py --check S-NN --finding F-...` marks items done.

Format: `- [ ] S-NN <title> — class:<action-class> — mitre:<id> — phase:<phase> — standard:<std-id>`

## Control baseline (validate before attack)
- [ ] S-01 Telemetry coverage map: what logs/EDR/SIEM exist — class:passive — mitre:T1562 — phase:control-review — standard:ATTACK:T1562
- [ ] S-02 Alert rules mapped to MITRE techniques in scope — class:passive — mitre:T1562 — phase:control-review — standard:ATTACK:T1562

## Detection validation (attack → did telemetry fire?)
- [ ] S-03 Port/service scan → network IDS visibility — class:scan — mitre:T1046 — phase:control-review — standard:ATTACK:T1046
- [ ] S-04 Web enumeration → WAF/web-log visibility — class:enum — mitre:T1595.003 — phase:validation — standard:ATTACK:T1595.003
- [ ] S-05 Known exploit attempt → exploit detection — class:exploit — mitre:T1190 — phase:validation — standard:ATTACK:T1190
- [ ] S-06 Credential-use anomaly → IdP/EDR visibility — class:exploit — mitre:T1078 — phase:validation — standard:ATTACK:T1078

## Gap analysis
- [ ] S-07 Techniques with zero telemetry coverage — class:passive — mitre:T1562 — phase:control-review — standard:ATTACK:T1562
- [ ] S-08 Alert-fatigue / false-positive observations — class:passive — mitre:T1562 — phase:control-review — standard:ATTACK:T1562

## Detection engineering recommendations
- [ ] S-09 New detections proposed per gap (Sigma/SPL-style) — class:passive — mitre:T1562 — phase:control-review — standard:PTES-6
- [ ] S-10 Coverage map updated: tested vs untested techniques — class:passive — mitre:T1562 — phase:control-review — standard:PTES-7
