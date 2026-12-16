# LOOP.md — loop definition for 'redteam'

Only the principal may edit this file. Any edit forces re-validation.

## LOOP
mode: redteam
phases: [plan, recon, initial-access, persistence-limited, objectives, cover-tracks-limited, retest, report, close]
current_phase: plan
phase_classes:
  plan: [passive]
  recon: [passive, scan]
  initial-access: [scan, enum, exploit]
  persistence-limited: [postex]
  objectives: [exploit, postex]
  cover-tracks-limited: [postex, exfil-report]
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
  recon: 4h
  initial-access: 8h
  persistence-limited: 4h
  objectives: 12h
  cover-tracks-limited: 4h
  report: 4h
objectives:
  - id: O-1
    statement: "REPLACE with the engagement objective"
    criterion: "REPLACE with the observable proof of achievement"
    status: not-started
