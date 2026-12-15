# LOOP.md — loop definition for 'blueteam'

Only the principal may edit this file. Any edit forces re-validation.

## LOOP
mode: blueteam
phases: [plan, control-review, telemetry-map, validation, detection-gap, retest, report]
current_phase: plan
phase_classes:
  plan: [passive]
  control-review: [passive, scan]
  telemetry-map: [passive]
  validation: [enum, exploit]
  detection-gap: [passive]
  retest: [passive, scan, enum]
  report: []
entry_criteria:
  control-review: [scenarios:passive-present]
exit_gates: []
objectives: []
