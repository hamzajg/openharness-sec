# Loop Contract

Authority: `OPENHARNESS-SEC-SPEC.md` §2 (this file is subordinate to it).
Implemented by: `skills/scope.py` (`--action=phase`, phase-aware
`authorize`), `skills/loop.py` (objectives / coverage / attack path),
`skills/scenarios.py` (checklist annotations).

Precedence: first of the block files — the loop is the methodology
*shape* of the engagement; every block below it (scope, ROE, findings,
report) operates inside the current phase.

## Principle

The engagement lifecycle is **machine-enforced, not advisory**. The
current phase lives on disk in `.auth/state.json`; action legality,
objective progress, and coverage are all derived from disk artifacts —
never from the agent's narrative. Implicit phase transitions are
refusals.

> `scope.py --engagement t --action=phase --to exploit` against an
> engagement whose `LOOP.md` `entry_criteria` for `exploit`
> (`min-findings:1`) is unmet must exit 7 having written nothing to
> `.auth/state.json`.

## The loop definition (`LOOP.md`)

Each engagement carries `LOOP.md`, seeded by `scaffold.py` from
`templates/engagement/<mode>/LOOP.md`, machine-parsed from its fixed
`## LOOP` section (same YAML-subset grammar as GATES.md `## ROE`).
Unknown keys are rejected — a typo is a refusal, not silence.

```yaml
## LOOP
mode: assessment
phases: [plan, recon, enum, exploit, postex, retest, report]
current_phase: plan
phase_classes:
  plan:    [passive]
  recon:   [passive, scan]
  enum:    [scan, enum]
  exploit: [enum, exploit]
  postex:  [postex, exfil-report]
  retest:  [passive, scan, enum]
  report:  []
entry_criteria:
  recon:   [scenarios:passive-present]
  exploit: [min-findings:1]
exit_gates: []
objectives: []
```

- `phases` **must equal** the mode pack's `phases` (same order). A
  mismatch fails at scaffold/parse time.
- `phase_classes` must have exactly one entry per phase; every class
  named must be a known action class (§4.3) or a mode `extra_class`.
- `objectives` may be empty for assessment/blueteam/ctf; redteam and
  bounty (`objectives_required: true`) require ≥ 1, enforced at scaffold.

## State (`.auth/state.json`)

The mutable loop state is a single hash-chained record, written **only**
by `scope.py --action=phase` and `loop.py --objective`:

```json
{
  "engagement": "t",
  "current_phase": "recon",
  "objectives": {"O-1": "in-progress"},
  "updated_at": "<ts>",
  "prev": "<hash of previous state.json self, or null>",
  "self": "<sha256 of this record sans self>"
}
```

Absent `state.json` (the loop is **unarmed**): `authorize` uses the
≤ 1.7.0 semantics unchanged, and `current_phase` is the `LOOP.md`
`current_phase`. The first successful `--action=phase` arms the loop.
`state.json` is tamper-detected the same way as `validated.json`: a
`self` mismatch refuses all loop operations (exit 7).

## Phase transitions

`scope.py --action=phase --to <phase>` is the only way `current_phase`
changes. It refuses (exit 7) on:

- an unknown phase, or a phase not in `LOOP.md phases`;
- an illegal transition — legal moves are: **forward exactly one**
  step along `phases`, **into `report`** from any phase, **`report` →
  `retest`**, and **`retest` → `report`**;
- an unmet **entry criterion** for the target phase (§predicates);
- a missing **exit gate**: any `exit_gates` entry whose `applies_to`
  is `phase:<current>` must have an approval file
  (`.auth/gates/<id>.approved`, mechanics of §5.4);
- a halt in effect (§9).

On success it appends a `{"action":"phase","from":…,"to":…}` decision to
`decisions.log` and rewrites `state.json`.

## Criticality

- A halt (§9) outranks the loop: while halted, no transition succeeds.
- `loop.py` **never authorizes** anything — it reads state and writes
  objective status only. Phase movement goes through `scope.py`.
- The loop can only refuse *more* than the safety spine, never permit
  more.
