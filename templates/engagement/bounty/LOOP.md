# LOOP.md — loop definition for 'bounty'

Only the principal may edit this file. Any edit forces re-validation.

## LOOP
mode: bounty
phases: [plan, recon, validate, retest, report, close]
current_phase: plan
phase_classes:
  plan: [passive]
  recon: [passive, scan]
  validate: [scan, enum, exploit]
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
  validate: 8h
  report: 4h
objectives:
  - id: O-1
    statement: "REPLACE with the engagement objective"
    criterion: "REPLACE with the observable proof of achievement"
    status: not-started
