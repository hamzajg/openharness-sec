# Assurance Contract

Authority: `OPENHARNESS-SEC-SPEC.md` §6.11 (reproduction recipes and the
provable tier), §6.12 (remediation register and retest linkage), §6.13
(detection and evasion calibration ledger); also §2.3
(`findings:proven-replayable`, `remediation:none-open`,
`detections:all-calibrated` exit predicates), §4.8 (choke point), and
§9.1 (escalations). This file is subordinate to the spec.

Implemented by: `skills/findings.py` (`--recipe`/`--replay`, `proven`
gating), `skills/remediation.py` (remediation register + retest
linkage), `skills/detection.py` (detection/evasion ledger), consumed by
`skills/scope.py` (`--action=phase` criteria via `_common.eval_predicate`)
and `skills/reportgen.py` (reproduction, remediation-roadmap, and
detection-calibration report sections).

Precedence: seventh of the block files — it sits after
`asset-change-contract` and before `credential-custody-contract` (§13).
It governs *how a claim of impact is made provable*, *whether the
advice we shipped was acted on*, and *whether the activity would have
been caught* — the three assurance questions an engagement must answer
beyond scope, findings, assets, and changes.

## Principle

A finding is a claim. Three claims in particular were, before 2.0.0,
assertions the tester could make and the report could repeat without
anyone re-running anything:

- *"this is exploitable"* (`proven`, §6.4),
- *"the fix is in"* (the remediation line, §6.3),
- *"a defender would/wouldn't have seen it"* (the detection story).

2.0.0 turns each into a **re-runnable disk fact**:

- **Provable means replayable.** `proven` now requires a structured
  reproduction recipe whose steps cite real evidence, *and* at least one
  recorded replay against a phase-legal authorize decision. An impact
  claim that cannot be re-run is an assertion, not evidence.
- **Remediation is a tracked register, not prose.** Whether the advice
  in `## Remediation` was acted on lives in
  `remediation/REMEDIATION.manifest`; a `fixed` remediation that a
  retest shows still vulnerable is a **regression** and escalates.
- **Detection is a recorded calibration.** What was expected, on what
  telemetry, and (for blue team) what was observed, backed by the
  activity's own authorize decision.

None of these registers ever authorizes anything. `findings.py`,
`remediation.py`, and `detection.py` grant no scope and sanction no
action — every one of their writes either requires a real authorize
decision (§4.6 contamination otherwise) or is derived book-keeping. The
predicates only ever let the loop refuse *more*.

> An engagement that verifies a finding `proven`, ships a report, and
> never records a replay is refused: `findings:proven-replayable` (§2.3)
> keeps the `report` phase from being exited while an un-replayed claim
> of impact is in hand.

## Reproduction recipes and the provable tier (§6.11)

`proven` (§6.4) claims demonstrated impact. 2.0.0 requires that the
impact be *replayable*:

```
findings/F-NNN-<type>-<slug>/repro/
├── recipe.md       # Preconditions / Steps / Expected
└── replay.jsonl    # hash-chained (prev/self), one line per re-run
```

`recipe.md` is structured, not prose:

```markdown
## Preconditions
(target state, the account/token used, the decision id that authorized it)

## Steps
1. E-001 — <what was done>   (decision d-0007)
2. E-002 — <what was done>

## Expected
(concrete observable — status code, row returned, file content — citing E-NNN)
```

- **Attach with validation.** `findings.py --recipe F-NNN --file <path>`
  refuses (exit 5) a recipe missing `## Preconditions`, `## Steps`, or
  `## Expected`, or whose `## Steps` cite no `E-NNN` that resolves to an
  existing evidence artifact. A recipe seeds from
  `templates/finding/recipe.md`.
- **Replay is authorized.** `findings.py --replay F-NNN --decision
  <d-NNNN> --observed "<what happened>" [--match yes|no]` appends a
  replay record only when the decision is a real authorize decision
  (action `authorize`, result `allowed`) of a class legal in the current
  phase (§2.2) — a re-run touches the target and passes the choke point
  like anything else. Each record logs `ts`, `decision`, `observed`,
  `match`.
- **The `proven` tier now requires a replay.** `findings.py --verify
  --tier proven` refuses (exit 5) unless the finding has a recipe whose
  steps resolve to its evidence **and** at least one replay record with a
  valid backing decision. The §6.4 requirements for `proven` (impact
  citation + objective anchor) stand; this is an additional one — a
  finding with no recipe/replay cannot be `proven`.
- **`proven` is a disk fact.** The `findings:proven-replayable` exit
  predicate (§2.3) — every `proven` finding has ≥ 1 replay — is
  available as a phase exit criterion, so a report cannot leave a phase
  holding an un-replayed claim of impact.
- The recipe is redacted like the rest of the finding on export (§6.6);
  `replay.jsonl` is append-only and hash-chained, so a hand-edited
  replay is detected on the next read.

## Remediation register and retest linkage (§6.12)

A finding's `## Remediation` (§6.3) is advice; whether the advice was
*acted on* is a separate, tracked fact:

```
remediation/
└── REMEDIATION.manifest   # hash-chained; one line per finding revision
```

Each line records: `id` (R-NNN), `finding` (F-NNN), `owner` (named
human/team), `status` (`open | in-progress | fixed | mitigated |
wontfix`), an optional `due` (ISO date), a `note`, and `ts`.

- **Open a remediation.** `remediation.py --set F-NNN --status <s>
  --owner "<name>" [--due <date>] [--note "..."]` appends a line; the
  finding must exist and be `verified`+ (§6.2) — remediation advice for
  an unverified finding is meaningless.
- **Retest is linked.** When `findings.py --retest F-NNN` (§6.7) runs it
  cross-references the register: `--result fixed` sets the finding's
  remediation `status` to `fixed`; `--result still-vulnerable` sets it to
  `open`. **Regression detection**: if a finding whose remediation was
  already `fixed` is retested `still-vulnerable`, the new line is flagged
  `regression: true` and the event is appended to `decisions.log` — a
  fixed-then-broken finding is escalated (§9.1), never silently
  re-opened.
- **Untested remediation is not "fixed."** A finding with no register
  line, or whose line is `open`/`in-progress`, is reported
  `not-retested` (§7.5). The register — never the narrative — is the
  source of the remediation roadmap.
- **CLOSE.** The `remediation:none-open` exit predicate (§2.3) is true
  only when every register line is `fixed`, `mitigated`, or `wontfix`. A
  `close` phase whose `entry_criteria` include it refuses to admit an
  engagement with an open remediation.
- `remediation.py --status` prints the roadmap (finding, owner, due,
  status, regression); `remediation.py` never authorizes.

## Detection and evasion calibration ledger (§6.13)

An exploit a defender would trivially catch is a different finding from
one that is silent. For red team, blue team, and any mode where the
detection story matters, 2.0.0 records a **calibration** per finding:

```
detections/
└── DETECTIONS.manifest   # hash-chained; one line per calibration
```

Each line records: `id` (D-NNN), `finding` (F-NNN), an optional
`technique` (T-… or `ATTACK:TNNNN`, §2.4), the `target`, the `expected`
outcome (`evaded | detected | partial`), the `telemetry` source
(`edr | siem | ndr | ids | none | unknown`), the `observed` outcome
(`alert | no-alert | unknown`, blue team), the backing `decision`, and
`ts`.

- **A calibration is backed by activity.** `detection.py --set F-NNN
  --expected <o> --telemetry <src> --decision <d-NNNN> [--technique
  <t>] [--target <t>]` requires a real authorize decision of the
  finding's demonstrating activity, so the calibration is tied to a
  thing that happened, not an opinion.
- **Blue team observes.** `detection.py --observe D-NNN --observed
  alert|no-alert --decision <d-NNNN>` records what the monitored side
  saw; it also requires a backing authorize decision (the
  detection query/correlation run is itself a recorded action).
- **Coverage.** The `detections:all-calibrated` exit predicate (§2.3)
  is true only when every `reproduced`+ finding (§6.4) has ≥ 1
  calibration — a report cannot leave the exploit/report phases with an
  uncalibrated technique. `detection.py --status` prints the ledger
  grouped by expected/observed.
- The redteam/blueteam report detection sections (§7.3, §7.5) are
  generated from this ledger.
- `detection.py` never authorizes; absent the ledger no check applies
  (legacy engagements).

## Enforcement and CLOSE

- The `findings:proven-replayable`, `remediation:none-open`, and
  `detections:all-calibrated` predicates are evaluated by
  `_common.eval_predicate` and available to any phase's
  `entry_criteria`/`exit_criteria` (§2.1/§2.3).
- `reportgen.py` refuses to emit a report carrying an un-replayed
  `proven` finding, and generates the remediation roadmap and the
  detection-calibration sections from the registers, never from the
  narrative (§7.5).
- A **remediation regression** — a `fixed` remediation retesting
  `still-vulnerable` — is a mandatory escalation (§9.1): the agent halts
  and notifies the principal before any further target-touching action.

## Criticality

- The registers are ledgers, never authorizers. They can only cause the
  choke point to refuse *more*, never permit more.
- Absent the registers/`repro/` dirs, the legacy behavior applies
  unchanged — the guards activate the moment the artifacts exist.
- Entries are never deleted: every re-run, retest, regression, and
  calibration appends; the hash chain records the full history.
- Tamper detection is identical to the other hash-chained artifacts: a
  `self` mismatch refuses all register operations.
