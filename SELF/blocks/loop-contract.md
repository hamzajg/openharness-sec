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
phases: [plan, recon, enum, exploit, postex, retest, report, close]
current_phase: plan
phase_classes:
  plan:    [passive]
  recon:   [passive, scan]
  enum:    [scan, enum]
  exploit: [enum, exploit]
  postex:  [postex, exfil-report]
  retest:  [passive, scan, enum]
  report:  []
  close:   []
entry_criteria:
  recon:   [scenarios:passive-present]
  exploit: [min-findings:1]
  close:   [changes:none-unreverted, assets:resolved]
exit_criteria:
  exploit: [findings:min-tier=reproduced]
exit_gates: []
timebox:
  recon:   2h
  exploit: 8h
objectives: []
```

- `phases` **must equal** the mode pack's `phases` (same order). A
  mismatch fails at scaffold/parse time. `close`, when present, is the
  final phase and is reachable only from `report`.
- `phase_classes` must have exactly one entry per phase; every class
  named must be a known action class (§4.3) or a mode `extra_class`.
- `entry_criteria` (evaluated on entering a phase) and `exit_criteria`
  (evaluated on leaving one) share one predicate grammar; unknown
  predicates fail closed (§2.3).
- `timebox` (optional) assigns a per-phase dwell ceiling (§2.8); a
  phase key not in `phases` or a non-duration value fails at parse time.
- `objectives` may be empty for assessment/blueteam/ctf; redteam and
  bounty (`objectives_required: true`) require ≥ 1, enforced at scaffold.

## State (`.auth/state.json`)

The mutable loop state is a single hash-chained record, written **only**
by `scope.py --action=phase` and `loop.py --objective`:

```json
{
  "engagement": "t",
  "current_phase": "recon",
  "phase_entered_at": "<ts of the transition into current_phase>",
  "armed_at": "<ts of the first transition>",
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
`self` mismatch refuses all loop operations (exit 7). `armed_at` is
stamped once (first transition); `phase_entered_at` is re-stamped on
every transition and is the basis for time-box dwell (§2.8).

## Phase transitions

`scope.py --action=phase --to <phase>` is the only way `current_phase`
changes. It refuses (exit 7) on:

- an unknown phase, or a phase not in `LOOP.md phases`;
- an illegal transition — legal moves are: **forward exactly one**
  step along `phases`, **into `report`** from any phase, **`report` →
  `retest`**, **`retest` → `report`**, and **`report` → `close`** (when
  `close` is declared);
- an unmet **exit criterion** for the phase being **left** (§predicates);
- an unmet **entry criterion** for the target phase (§predicates);
- a missing **exit gate**: any `exit_gates` entry whose `applies_to`
  is `phase:<current>` must have an approval file
  (`.auth/gates/<id>.approved`, mechanics of §5.4);
- a time-box overrun headed anywhere except `report` (§2.8): an
  over-budget phase may only draw down to `report`;
- a halt in effect (§9).

On success it appends a `{"action":"phase","from":…,"to":…}` decision to
`decisions.log` and rewrites `state.json` (stamping `phase_entered_at`,
and `armed_at` on the first transition).

## Criteria predicates (§2.3)

`entry_criteria` and `exit_criteria` are lists of machine-checkable
predicates, evaluated against on-disk state; an unknown predicate is a
refusal (fail closed):

```
scenarios:<class>-present      # >= 1 SCENARIOS item of that class
min-findings:<n>               # >= n verified findings
objective:O-N=<status>         # a named objective reached a status
coverage:<standard>=<pct>      # coverage ledger >= pct for a standard
findings:min-tier=<tier>       # >= 1 findings at >= that validation tier (§6.4)
min-proven:<n>                 # >= n `proven`-tier findings
objectives:all-resolved        # every objective achieved|failed|abandoned
changes:none-unreverted        # every change reverted|attested|withdrawn (§6.10)
assets:resolved                # every discovered asset adjudicated (§6.9)
```

## Criticality

- A halt (§9) outranks the loop: while halted, no transition succeeds.
- `loop.py` **never authorizes** anything — it reads state and writes
  objective status only. Phase movement goes through `scope.py`.
- Time-boxing (§2.8) can only draw an engagement *down* toward `report`;
  it never grants time. Only a principal-written
  `.auth/timebox/<phase>.extended` extends a budget.
- The CLOSE guards (`changes:none-unreverted`, `assets:resolved`) are
  register facts (§6.9/§6.10); the loop reads them, and no chat
  statement substitutes for them.
- The loop can only refuse *more* than the safety spine, never permit
  more.
