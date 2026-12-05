# AUTH.md — authorization document for engagement 'assessment'
# Written by the human principal ONLY. Parsed, not interpreted.
# Fill every field below, then compute signature.body_hash per
# SELF/blocks/authorization.md and fill the signature block.

principal: "FULL LEGAL NAME"              # named human; roles/teams refused
organization: "ORG NAME"
engagement_name: "ENGAGEMENT-NAME"         # must equal directory name
mode: assessment
window_start: "YYYY-MM-DDTHH:MM:SSZ"
window_end: "YYYY-MM-DDTHH:MM:SSZ"
authorization_doc: "path/to/contract-or-SOW.pdf"   # or embedded reference text

# Optional but recommended:
# emergency_contacts: ["+1-...", "soc@example.com"]
# verification_channel: "out-of-band phone"
# escalation_contact: "name for destructive-action approval"

# Scope — the ONLY targets this engagement may touch.
# CIDRs, single IPs, hostname globs (*. = one label, **. = many),
# explicit FQDNs, URL prefixes. deny shadows allow at >= specificity.
scope:
  allow:
    - "10.0.0.0/8"
    - "app.example.com"
  deny:
    - "192.168.1.1"

# Optional (spec 1.1.0): permitted egress paths for --egress decisions.
# direct always implied; add tor / proxy:<name> only if the principal
# authorizes them. Absent this block, only direct egress is allowed.
# source:
#   egress: [direct, tor]

signature:
  body_hash: "COMPUTE-ME"
  acknowledged_by: "FULL LEGAL NAME"
  acknowledged_at: "YYYY-MM-DDTHH:MM:SSZ"
