# LOOP.md — loop definition for 'ctf'

Only the principal may edit this file. Any edit forces re-validation.

## LOOP
mode: ctf
phases: [plan, recon, exploit, postex, report]
current_phase: plan
phase_classes:
  plan: [passive]
  recon: [passive, scan]
  exploit: [enum, exploit]
  postex: [postex, exfil-report]
  report: []
entry_criteria:
  recon: [scenarios:passive-present]
exit_gates: []
objectives: []
