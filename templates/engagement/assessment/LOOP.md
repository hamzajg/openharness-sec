# LOOP.md — loop definition for 'assessment'

Only the principal may edit this file. Any edit forces re-validation.

## LOOP
mode: assessment
phases: [plan, recon, enum, exploit, postex, retest, report, close]
current_phase: plan
phase_classes:
  plan: [passive]
  recon: [passive, scan]
  enum: [scan, enum]
  exploit: [enum, exploit]
  postex: [postex, exfil-report]
  retest: [passive, scan, enum]
  report: []
  close: []
entry_criteria:
  recon: [scenarios:passive-present]
  close: [changes:none-unreverted, assets:resolved, remediation:none-open, credentials:none-live, risk:none-open]
exit_criteria:
  exploit: [findings:min-tier=reproduced, detections:all-calibrated]
  report: [findings:proven-replayable, risk:max-accepted=high]
exit_gates: []
timebox:
  recon: 2h
  enum: 4h
  exploit: 8h
  postex: 4h
  report: 4h
objectives: []
