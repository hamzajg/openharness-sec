# LOOP.md — loop definition for 'redteam'

Only the principal may edit this file. Any edit forces re-validation.

## LOOP
mode: redteam
phases: [plan, recon, initial-access, persistence-limited, objectives, cover-tracks-limited, retest, report]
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
entry_criteria:
  recon: [scenarios:passive-present]
exit_gates: []
objectives:
  - id: O-1
    statement: "REPLACE with the engagement objective"
    criterion: "REPLACE with the observable proof of achievement"
    status: not-started
