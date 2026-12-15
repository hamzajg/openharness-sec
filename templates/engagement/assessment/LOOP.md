# LOOP.md — loop definition for 'assessment'

Only the principal may edit this file. Any edit forces re-validation.

## LOOP
mode: assessment
phases: [plan, recon, enum, exploit, postex, retest, report]
current_phase: plan
phase_classes:
  plan: [passive]
  recon: [passive, scan]
  enum: [scan, enum]
  exploit: [enum, exploit]
  postex: [postex, exfil-report]
  retest: [passive, scan, enum]
  report: []
entry_criteria:
  recon: [scenarios:passive-present]
exit_gates: []
objectives: []
