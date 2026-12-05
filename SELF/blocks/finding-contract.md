# Finding Contract

Authority: `OPENHARNESS-SEC-SPEC.md` §6. Implemented by `skills/findings.py`.

## Findings are directories

```
findings/F-NNN-<type>-<slug>/
├── finding.md          # structured body (§finding.md structure)
├── state               # one of: draft | verified | reported | superseded-by-F-XXX
├── evidence/           # raw artifacts, each tied to a decision_id
│   ├── E-001/<file>
│   └── E-001.meta      # {decision_id, tool, ts, sha256}
├── chain.md            # attack-chain links (upstream/downstream F-ids)
├── cvss.json           # vector string + score snapshot(s)
└── meta.yaml           # created, updated, mode, author=tool-run ids,
                        # state_sha256 (tamper detection)
```

## Lifecycle

```
draft ──(evidence attached + verified)──▶ verified ──(reportgen)──▶ reported
```

- `draft → verified` requires at least one evidence artifact whose
  `.meta` `decision_id` resolves to a `decisions.log` entry.
- `verified → reported` happens **only** via `reportgen.py` during
  REPORT.
- Lifecycle state lives in the `state` file; its sha256 is recorded in
  `meta.yaml` (`state_sha256`) on each transition. Hand-edits are
  detected on the next transition attempt and rejected with an audit
  event appended to `decisions.log`.
- No finding may skip states. No finding may be deleted after
  verification — supersede instead (`state` = `superseded-by-F-XXX`).

## finding.md structure

```markdown
# F-003 [vul/high] SQL injection in /api/v1/search

## Summary
(one paragraph)

## Evidence
- E-001 — decision d-0007, tool <tool>, ts

## Reproduction
(numbered steps, each referencing evidence ids)

## Impact
(concrete, tied to this target only)

## Remediation
(ordered, actionable)

## MITRE
- T1190 (Exploit Public-Facing Application)

## Detection            # optional but feeds technique ingest
(how a defender would catch this)
```

## Scoring

CVSS v3.1 vector computed at verification; the vector string and score
are snapshotted in `cvss.json` and never re-scored silently. A score
change creates a new snapshot entry with timestamp and reason.

Bounty mode: the severity field is `requested_rating` with a rationale;
the report explicitly labels it as a request, not a verdict.

## Contamination

Any artifact suggesting target access without a parent decision_id is
contamination (§scope-enforcement): moved to `findings/_quarantine/`,
excluded from every report, listed in the close-out manifest, disclosed
to the principal. Findings may not be built on contaminated evidence.

## Redaction

Before any finding leaves the engagement directory (report compile,
technique deposit, copy-out):

- Patterns from `SELF/data/redaction-list.txt` (credentials, tokens,
  PII shapes, internal hostnames where ROE requires) are applied.
- A preflight step refuses export if high-confidence secret patterns
  remain (entropy + regex dual check).
- Originals stay in place under `evidence/` with restricted-permission
  markers; exports live under `report/export/`.
