# Report Profiles Contract

Authority: `OPENHARNESS-SEC-SPEC.md` §7. Implemented by `skills/reportgen.py`.

## Compilation, not authorship

Reports are compiled by `reportgen.py` from `reported`-state findings,
`decisions.log`, and run logs. The agent may add narrative connective
tissue **only** in designated sections (Executive summary, and
`Narrative` where the mode requires it). Every factual claim in those
sections must cite a finding id (`F-NNN`) or decision id (`d-NNNN`).
Untraceable claims are hard build failures.

Narrative is supplied via `--narrative <file>`; its designated sections
are extracted and citation-checked. All other sections are generated
from disk state only.

## Assessment-mode skeleton (§7.2)

1. Executive summary (max 1 page, severity table)
2. Scope & authorization recap (from `validated.json` — machine-printed)
3. Methodology
4. Findings (severity desc, then id; each prints its `validation_tier`)
5. What was NOT tested (mandatory; data-derived — see below)
6. Remediation roadmap (30/60/90; retest verdict per finding)
7. Appendix: evidence index, tool versions, decisions.log digest

## Mode deltas (§7.3)

- **redteam**: adds attack narrative (chronological,
  decision-id footnoted), objectives-vs-achieved matrix,
  dwell/stealth observations, detections that would have caught each
  chain step.
- **blueteam**: inverted — controls tested first, then gaps, then
  detection-engineering recommendations. Includes telemetry coverage
  map (`blue/` inputs).
- **bounty**: per-vuln, platform template (`templates/bounty/<platform>.md`),
  severity labeled "requested rating."
- **ctf**: unconstrained length; flag/artifact chain mandatory; feeds
  technique-library automatically.

## Build integrity (§7.4)

`report/manifest.yaml` records: build timestamp, findings included
(ids + state hashes), decisions.log digest, redaction preflight result,
output file sha256, spec version.

**Deterministic build**: rebuilding an unchanged engagement must
produce a hash-identical document — no timestamps inside the document
body itself (timestamps live only in `manifest.yaml`).

## Coverage and objectives (data-derived, mandatory, §7.5)

Two report sections are **generated from disk, never hand-written**:

- **What was NOT tested** (skeleton item 5) is the set of
  *in-scope-but-untested* SCENARIOS items from the coverage ledger
  (`loop.py --coverage`) — printed with id, class, and `standard`, with
  ROE-denied classes annotated separately. An unlisted gap is a build
  failure: `reportgen.py` refuses to emit a report whose coverage ledger
  has items in neither a tested nor a documented-untested state.
- **Objectives vs achieved** (objectives-driven modes) is the
  objectives matrix from `loop.py --graph`: one row per objective with
  status, the `proven`-tier findings that anchor it, and the
  attack-path position. An objective marked `achieved` with no anchoring
  finding cannot appear (refused at transition).

Coverage is reported per recognized standard (WSTG / PTES / ATT&CK) as
`tested / total` and a percentage; a standard with zero seeded items is
printed as `no coverage plan`, never silently as 100%.
