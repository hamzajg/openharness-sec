# Finding Contract

Authority: `OPENHARNESS-SEC-SPEC.md` §6. Implemented by `skills/findings.py`.

## Findings are directories

```
findings/F-NNN-<type>-<slug>/
├── finding.md          # structured body (§finding.md structure)
├── state               # draft | verified | reported | fixed | re-opened
│                       #   | closed | superseded-by-F-XXX   (§6.2/§6.7)
├── evidence/           # raw artifacts, each tied to a decision_id
│   ├── E-001/<file>
│   ├── E-001/command.txt   # executed CLI + explanation + exit status
│   └── E-001.meta      # {decision_id, tool, command, argv, egress,
│                       #  exit_code, elapsed_seconds, note, ts, sha256}
├── chain.md            # attack-chain links (upstream/downstream F-ids)
├── cvss.json           # vector string + score snapshot(s)
└── meta.yaml           # created, updated, mode, author=tool-run ids,
                        # validation_tier, retest history (§6.2/§6.7),
                        # state_sha256 (tamper detection)
```

## Lifecycle

```
draft ──(evidence + verified)──▶ verified ──(reportgen)──▶ reported
                                                            │
                                 (retest, §6.7) ────────────┤
                                                            ▼
                                       reported ──▶ fixed ──▶ closed
                                              └──▶ re-opened ──▶ (report)
```

- `draft → verified` requires at least one evidence artifact whose
  `.meta` `decision_id` resolves to a `decisions.log` entry, and a
  `validation_tier` of at least `reproduced` (see Validation tiers).
- `verified → reported` happens **only** via `reportgen.py` during
  REPORT.
- `verified`/`reported → fixed | re-opened` happens **only** via
  `findings.py --retest` during RETEST (§6.7); `fixed → closed` at
  REPORT or CLOSE once the principal attests the fix.
- Lifecycle state lives in the `state` file; its sha256 is recorded in
  `meta.yaml` (`state_sha256`) on each transition. Hand-edits are
  detected on the next transition attempt and rejected with an audit
  event appended to `decisions.log`.
- No finding may skip states. No finding may be deleted after
  verification — supersede instead (`state` = `superseded-by-F-XXX`).

## Validation tiers

Verification sets a `validation_tier`, recorded in `meta.yaml`:

```
suspected    # a lead: no evidence artifact yet — cannot leave draft
reproduced   # >=1 evidence artifact with a valid decision_id
proven       # impact demonstrated AND tied to an objective/anchor
```

`--verify` requires at least `reproduced`. The `proven` tier
additionally requires the finding's `## Impact` to cite a demonstration
artifact and, for objectives-driven modes, to be anchored to an
objective (§2.5) — a finding that only shows a response difference stays
`reproduced`. The tier is data: `reportgen.py` prints it and the
objectives matrix (§7.5) counts only `proven` findings toward an
objective's achievement.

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
  remain (entropy + regex dual check) or if any ROE `data_handling`
  policy (§roe-contract) is violated.
- Originals stay in place under `evidence/` with restricted-permission
  markers; exports live under `report/export/`.

## Retest lifecycle

After a report is delivered and remediation claimed, the engagement
re-enters the loop through the RETEST phase (reachable only from
REPORT). Retest re-runs only what the mode's `phase_classes` permit for
that phase — never `exploit`-class against a target whose authorization
window has closed.

`findings.py --retest F-NNN --result fixed|still-vulnerable
[--decision d-NNNN] [--note "..."]`:

- is legal only for a finding in `verified` or `reported` state;
- `fixed` → state `fixed`, recorded in `meta.yaml` retest history with
  the decision id of the (non-destructive) re-check;
- `still-vulnerable` → state `re-opened`, which re-enters the report set
  and must carry fresh evidence before the next REPORT;
- appends a `finding`/`retest` decision to `decisions.log`.

A `fixed` finding becomes `closed` only when the principal attests the
fix (a `--note` alone does not close it). The report's remediation
section prints the retest verdict per finding; an untested remediation
is labelled `not-retested`, never assumed fixed.

## Loot and credential lifecycle

Material captured during POSTEX (hashes, credentials, session tokens,
data extracts, config files) is **loot**, tracked separately from
findings:

```
loot/
├── LOOT.manifest                 # hash-chained index, one line per item
└── L-001/<file>                  # (redact-and-store only)
```

Each item records id, source decision id, policy class
(`credential_exposure` | `pii` | `other`), sha256, and handling per the
ROE `data_handling` policy. Loot is accumulated under
`pentest/<name>/loot/` and:

- is excluded from reports by default — a report references a loot item
  only by id and policy class, never by value;
- under `discard`, is never persisted (recorded by hash only);
- under `report-only`, is destroyed at CLOSE after an attestation line
  (who destroyed it, when, item hash) is written to `LOOT.manifest` —
  destruction is mandatory, not best-effort;
- any loot placed outside `loot/` or missing from `LOOT.manifest` is
  contamination (§scope-enforcement).
