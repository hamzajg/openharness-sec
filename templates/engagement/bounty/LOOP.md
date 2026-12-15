# LOOP.md — loop definition for 'bounty'

Only the principal may edit this file. Any edit forces re-validation.

## LOOP
mode: bounty
phases: [plan, recon, validate, retest, report]
current_phase: plan
phase_classes:
  plan: [passive]
  recon: [passive, scan]
  validate: [scan, enum, exploit]
  retest: [passive, scan, enum]
  report: []
entry_criteria:
  recon: [scenarios:passive-present]
exit_gates: []
objectives:
  - id: O-1
    statement: "REPLACE with the engagement objective"
    criterion: "REPLACE with the observable proof of achievement"
    status: not-started
