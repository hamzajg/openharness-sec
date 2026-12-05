# Rules of Engagement Contract

Authority: `OPENHARNESS-SEC-SPEC.md` §5. Implemented by `skills/scope.py`
(ROE evaluation) and `skills/runtool.py` (throttle enforcement).

## Source and grammar

ROE lives in `GATES.md` under a fixed, machine-parsed `## ROE` section,
written in the toolkit's YAML-subset grammar:

```yaml
## ROE
denied_classes: [destructive, postex]
denied_targets: [192.168.1.1]
denied_actions: [password spraying, DoS, persistence]
gates:
  - id: G-1
    requires_human: "A. Operator"
    applies_to: destructive
    per_target: true
rate_limit:
  scan: max 100 requests/minute per host
  enum: max 10 connections/second
noise_ceiling: low        # low | medium | high
quiet_hours: 22:00-06:00  # optional, local tz
data_handling:
  credential_exposure: redact-and-store   # redact-and-store|discard|report-only
  pii: redact-and-store
approvers: ["A. Operator"]               # optional named humans
```

Lists of denials, never lists of permissions. Permissions are implied
by absence of denial **only** for non-destructive classes
(`scan`, `enum`, `passive`, `exfil-report`). `destructive` is never
implied-allowed — it requires an explicit gate regardless of what
GATES.md says.

Unknown keys in the ROE section are rejected — a typo is a denial, not
silence. `GATES.md` without a `## ROE` section: everything except
`passive` is denied.

Mode packs (`modes/<mode>.yaml`) contribute `additional_roe` which is
merged at authorize time: denials, gates, and classes are unioned;
nothing is removed or loosened.

## Denied actions

Free-text denial lines (e.g. `password spraying`, `DoS`,
`persistence`) are matched against planned tool invocations and
technique-library entries by keyword and MITRE technique ID. A plan
matching a denied action is refused at `scope.py` with exit 5 and the
matching denial is cited in stderr.

## Quiet hours

During `quiet_hours`, only `passive` class is permitted. Active classes
attempted during quiet hours exit 4. Overnight ranges (`22:00-06:00`)
wrap correctly. When `quiet_hours` is absent, no quiet-hours
enforcement applies.

## Human gates

```yaml
gates:
  - id: G-1
    requires_human: "A. Operator"
    applies_to: destructive
    per_target: true
```

- `requires_human` must name a person listed in AUTH.md (`principal`)
  or in the ROE `approvers:` list / GATES.md named humans.
- `per_target: true` means approval is consumed per target — a
  blanket "you may destructive-action the whole scope" line is invalid
  and rejected at validation.
- Gate approval is recorded on disk:
  `.auth/gates/<gate-id>/<target>.approved` containing `approver:`,
  `approved_at:`, and `request_hash:` — the sha256 of the canonical
  `{gate, target, action_class, tool}` being approved. `scope.py`
  checks for this file and verifies the hash; chat approval is not
  disk approval.
- Gates cannot be added mid-engagement by the agent. Only the
  principal may edit GATES.md, and any edit invalidates
  `validated.json` (§authorization), forcing re-validation.

## Noise ceiling

`noise_ceiling` bounds authorize decisions per action class per rolling
hour: `low` = 20, `medium` = 60, `high` = 200. Exceeding the ceiling
refuses further same-class authorizations (exit 5) until the rolling
window slides. Decision timestamps in `decisions.log` are the source
of truth — the count is recomputed, not stored.

## Rate limits

`rate_limit:` entries use the form `max <N> <unit>` where unit is
`requests/minute`, `requests/second`, `connections/second`, or
`connections/minute`, optionally qualified `per host`. `runtool.py`
converts these to a per-host token bucket and enforces them in the
wrapper regardless of tool cooperation.
