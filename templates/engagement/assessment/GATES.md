# GATES.md — gates and Rules of Engagement for 'assessment'

Only the principal may edit this file. Any edit invalidates
validated.json and forces re-validation.

## ROE
# Lists of DENIALS, never permissions. Non-destructive classes
# (passive, scan, enum, exfil-report) are default-allowed unless denied.
# destructive is NEVER implied-allowed — it always needs a gate.
denied_classes: []
denied_targets: []
denied_actions: []
# gates:
#   - id: G-1
#     requires_human: "FULL LEGAL NAME"
#     applies_to: destructive
#     per_target: true
rate_limit:
# noise_ceiling: low        # low | medium | high
# quiet_hours: 22:00-06:00  # optional, local tz
# data_handling:
#   credential_exposure: redact-and-store
#   pii: redact-and-store
# approvers: ["FULL LEGAL NAME"]
