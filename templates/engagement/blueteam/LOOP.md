# LOOP.md — loop definition for 'blueteam'

Only the principal may edit this file. Any edit forces re-validation.

## LOOP
mode: blueteam
phases: [plan, control-review, telemetry-map, validation, detection-gap, retest, report, close]
current_phase: plan
phase_classes:
  plan: [passive]
  control-review: [passive, scan]
  telemetry-map: [passive]
  validation: [enum, exploit]
  detection-gap: [passive]
  retest: [passive, scan, enum]
  report: []
  close: []
entry_criteria:
  control-review: [scenarios:passive-present]
  close: [changes:none-unreverted, assets:resolved, remediation:none-open, credentials:none-live, risk:none-open]
exit_criteria:
  exploit: [findings:min-tier=reproduced, detections:all-calibrated]
  report: [findings:proven-replayable, risk:max-accepted=high]
exit_gates: []
timebox:
  control-review: 4h
  telemetry-map: 2h
  validation: 8h
  detection-gap: 4h
  report: 4h
objectives: []
