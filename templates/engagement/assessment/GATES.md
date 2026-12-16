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
#   - id: G-2                      # 2.1.0 dual-control, two-person rule (§5.6)
#     requires_human: ["FULL LEGAL NAME", "SECOND NAMED PERSON"]
#     applies_to: destructive
#     per_target: true
rate_limit:
# noise_ceiling: low        # low | medium | high
# quiet_hours: 22:00-06:00  # optional, local tz
# data_handling:
#   credential_exposure: redact-and-store
#   pii: redact-and-store
# sensitivity:                # 2.1.0: target sensitivity + blast radius (§5.7)
#   default: moderate         # required when the block is present
#   critical: [10.10.9.0/24]
#   high: [10.10.0.0/16]
# blast_radius_ceiling: high  # low | moderate | high | critical
# approvers: ["FULL LEGAL NAME"]
