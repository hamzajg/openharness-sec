# OPENHARNESS-SEC-SPEC.md — openharness-sec Governing Specification

**Version:** 2.1.0
**Document type:** Single-source governing specification (consolidated)
**Status:** Normative. This file, plus the repository it describes, is
the complete contract for the toolkit. Where any other document,
conversation, mode pack, or template conflicts with this file, this file
wins.

---

## 0. Purpose and governing principle

This toolkit runs **authorized offensive security engagements**:
penetration tests, red team operations, security assessments, bug bounty
hunting, blue team control validation, and CTF work — executed by an AI
agent working with a human principal.

The single governing principle, from which every rule below derives:

> **No tool touches a target without a validated, hash-chained
> authorization record on disk.**

Corollaries, each expanded in later sections:

1. The agent's memory, conversational context, and stated intent are
   **never** part of the authorization chain. Only on-disk,
   hash-chained artifacts authorize action.
2. There is exactly **one choke point** through which every
   target-touching action passes. No template, mode pack, library
   suggestion, or instruction may bypass it.
3. Absence of a rule means **denied**. Fail closed, everywhere, always.
4. Findings exist as **directories with evidence**, not as claims in
   chat. Reports are compiled from disk, never authored freeform.
5. Knowledge is **deposited, sanitized, and hash-chained** so it
   survives engagement deletion.
6. **Offense and defense ship together**: every offensive technique
   entry must include detection guidance or it is refused.

---

## 1. Repository layout (normative)

```
.
├── README.md
├── CONTRACTS.md                    # derived contract summary (must match §here)
├── SELF/
│   ├── blocks/
│   │   ├── loop-contract.md        # §2
│   │   ├── authorization.md        # §3
│   │   ├── scope-enforcement.md    # §4
│   │   ├── roe-contract.md         # §5
│   │   ├── governed-impact-contract.md # §5.6/§5.7 (dual-control, sensitivity)
│   │   ├── finding-contract.md     # §6
│   │   ├── asset-change-contract.md # §6.9/§6.10 (register + cleanup)
│   │   ├── assurance-contract.md   # §6.11–§6.13 (repro/remediation/detection)
│   │   ├── credential-custody-contract.md # §6.14
│   │   ├── risk-contract.md        # §6.15 (risk register + prioritization)
│   │   ├── report-profiles.md      # §7
│   │   ├── technique-library.md    # §8
│   │   └── blueprints.md           # §8.4
│   └── data/
│       ├── mitre-techniques.json   # vendored MITRE technique list
│       └── redaction-list.txt      # global redaction patterns
├── skills/
│   ├── scaffold.py                 # §2.1
│   ├── scope.py                    # §4 — THE CHOKE POINT
│   ├── runtool.py                  # §4.7
│   ├── findings.py                 # §6
│   ├── reportgen.py                # §7
│   ├── library.py                  # §8
│   ├── blueprint.py                # §8.4
│   ├── scenarios.py                # SCENARIOS.md checklist (§2.1)
│   ├── loop.py                     # §2.7 — objectives, coverage, attack path
│   ├── assets.py                   # §6.9 — asset register + scope drift
│   ├── changes.py                  # §6.10 — change register + cleanup
│   ├── remediation.py              # §6.12 — remediation register
│   ├── detection.py                # §6.13 — detection calibration ledger
│   ├── creds.py                    # §6.14 — credential custody
│   ├── risk.py                     # §6.15 — risk register + prioritization
│   └── oracle.py                   # §9
├── templates/
│   ├── engagement/                 # AUTH.md, GATES.md templates per mode
│   ├── bounty/<platform>.md        # platform report templates
│   └── report/                     # report skeletons per mode
├── modes/                          # mode packs (§10)
├── techniques/                     # toolkit-local T-<cat>-<nnn>/ entries
├── blueprints/                     # B-NNN engagement-pattern entries (§8.4)
├── tradecraft/                     # egress configs + evasion catalog
├── playbooks/                      # phased methodologies
└── tests/                          # offline suites (§11)
```

This repository holds **definitions, specs, and building blocks only**.
Pentest working artifacts live in the target repo (e.g.
`sources/<repo>/`), selected via `--repo-root`:

```
<target-repo>/                      # e.g. sources/example-lab/
├── docker-compose.yml              # infra (operator-managed)
├── techniques/                     # per-repo technique library (§8)
│   └── LIBRARY.manifest
└── pentest/
    ├── INFRA.md                    # infra/topology spec
    └── <name>/                     # per-engagement working dir
        ├── AUTH.md                 # authorization document
        ├── GATES.md                # gates + ROE section
        ├── LOOP.md                 # loop definition: phases, criteria,
        │                           #   exit_criteria, timebox, objectives (§2.1)
        ├── SCENARIOS.md            # test-case checklist (class/phase/standard)
        ├── scope.json              # parsed scope
        ├── validated.json          # hash-chained validation record
        ├── .auth/
        │   ├── decisions.log       # append-only, hash-chained
        │   ├── state.json          # hash-chained loop state: current_phase,
        │   │                       #   phase_entered_at, armed_at,
        │   │                       #   objective statuses (§2.2/§2.5)
        │   ├── halted              # kill-switch flag (present = halted)
        │   └── signatures/
        ├── findings/F-NNN-<type>-<slug>/
        │   └── repro/               # reproduction recipe + replay ledger (§6.11)
        ├── assets/                 # discovered-asset register (§6.9)
        │   └── ASSETS.manifest     #   hash-chained, one line per asset
        ├── changes/                # tester-introduced-change register (§6.10)
        │   └── CHANGES.manifest     #   hash-chained, one line per change
        ├── remediation/            # remediation register (§6.12)
        │   └── REMEDIATION.manifest #   hash-chained, one line per revision
        ├── detections/             # detection-calibration ledger (§6.13)
        │   └── DETECTIONS.manifest  #   hash-chained, one line per calibration
        ├── creds/                  # credential custody register (§6.14)
        │   └── CREDS.manifest       #   hash-chained, one line per credential
        ├── risk/                   # risk register + prioritization (§6.15)
        │   └── RISK.manifest        #   hash-chained, one line per risk
        ├── loot/                   # captured material: manifest + handling
        │   └── LOOT.manifest        #   decision (§6.8)
        ├── report/                 # compiled output + manifest.yaml
        └── blue/                   # (blueteam) telemetry inputs
```

---

## 2. The engagement loop (normative state machine)

The loop is the ordered methodology an engagement executes. It is
**machine-enforced**, not advisory: the current phase lives on disk,
action legality depends on it, and every transition is a hash-chained
decision (§4). Implicit transitions are refusals.

```
SCAFFOLD → AUTHORIZE → PLAN → [RECON → ENUM → EXPLOIT → POSTEX] ┐
                                                                 ↓
                              CLOSE ← REPORT ← RETEST ←──────────┘
        ↑                                                        │
        └────────── HALT / ABORT (kill switch, §9) ←─────────────┘
```

- **SCAFFOLD** — create the engagement from the mode template,
  including its loop definition (`LOOP.md`, §2.1).
- **AUTHORIZE** — AUTH.md signed by the human → `scope.py
  --action=validate` → validated.json. Nothing else may proceed.
- **PLAN** — objectives and coverage targets are fixed in `LOOP.md`
  (§2.5) before any target-touching action.
- **RECON/ENUM/EXPLOIT/POSTEX** — execution phases; each phase entry,
  each phase transition, and each tool run passes the choke point.
- **RETEST** — re-verify findings after remediation (§6.7); reachable
  only from a reported engagement.
- **REPORT** — compile from `reported`-state findings (§7); the only
  phase the oracle permits while halted (§9).
- **CLOSE** — the terminal phase: technique deposit (§8), loot
  destruction attestation (§6.8), redaction audit, change-cleanup
  attestation (§6.10), engagement archive. Reached only from REPORT;
  its `entry_criteria` refuse it while any tester-introduced change is
  unreverted.

### 2.1 The loop definition (`LOOP.md`)

Each engagement carries a machine-parsed loop definition — seeded by
`scaffold.py` from `templates/engagement/<mode>/LOOP.md` and edited only
by the human principal (like GATES.md; any edit invalidates
validated.json, §3.2). Unknown keys are rejected (typo = refusal).

```yaml
## LOOP
mode: assessment
phases: [plan, recon, enum, exploit, postex, retest, report, close]
current_phase: plan
phase_classes:            # action classes legal in each phase
  plan:    [passive]
  recon:   [passive, scan]
  enum:    [scan, enum]
  exploit: [enum, exploit]
  postex:  [postex, exfil-report]
  retest:  [passive, scan, enum]
  report:  []
  close:   []
entry_criteria:           # keyed by phase; must hold before ENTERING it
  recon:  [scenarios:passive-present]
  exploit: [min-findings:1]
  close:  [changes:none-unreverted, assets:resolved, remediation:none-open,
           credentials:none-live, risk:none-open]
exit_criteria:            # keyed by phase; must hold before LEAVING it (§2.3)
  recon:  [scenarios:recon-class-present]
  exploit: [findings:min-tier=reproduced, detections:all-calibrated]
  report: [findings:proven-replayable, risk:max-accepted=high]
exit_gates:               # optional human gates on leaving a phase
  - id: G-POSTEX
    requires_human: principal
    applies_to: phase:postex
    per_target: false
timebox:                  # optional per-phase dwell budget (§2.8)
  recon: 2h
  enum: 4h
  exploit: 8h
  report: 4h
objectives:               # §2.5; redteam/bounty require >= 1
  - id: O-1
    statement: "Reach the billing database from the external perimeter"
    criterion: "BOLA read of another tenant's invoice proves DB reach"
    status: not-started   # not-started|in-progress|achieved|failed|abandoned
```

`phases` must match the mode pack's phase order (§10). Modes that are
objectives-driven (redteam, bounty) whose `## LOOP` declares no
objectives fail at scaffold time.

Three blocks are 1.9.0 additions, each optional and additive — an
engagement whose `## LOOP` omits them keeps its prior semantics:

- `exit_criteria` (keyed by phase) are machine-checkable predicates that
  must hold before *leaving* a phase — the exit-side counterpart to
  `entry_criteria` (§2.3). A phase whose `exit_criteria` are unmet cannot
  be transitioned out of (exit 7), so "done" is a machine fact, not a
  claim.
- `timebox` sets a per-phase **dwell budget** (§2.8): the maximum
  wall-clock time that may be spent in a phase before further
  target-touching action in it is refused. It forces the engagement
  toward `report` rather than letting a phase sprawl.
- `close` is the terminal phase (§2). When declared, it is reachable
  only from `report` and machine-guarded by its `entry_criteria` — the
  engagement cannot close while any tester-introduced change is
  unreverted (§6.10) or any discovered asset is unadjudicated (§6.9).

The **2.0.0 assurance predicates** (all optional, additive) let a
`LOOP.md` machine-check the assurance layer (§6.11–§6.14):
`findings:proven-replayable` (every `proven` finding carries a replay),
`remediation:none-open` (every remediation resolved), and
`detections:all-calibrated` / `credentials:none-live` (every finding
calibrated, every credential destroyed). As with the 1.9.0 blocks, a
`LOOP.md` that omits them — and an engagement with no `repro/`,
`remediation/`, `detections/`, or `creds/` artifact — keeps its prior
semantics unchanged.

The **2.1.0 governed-impact predicates** (all optional, additive) let a
`LOOP.md` machine-check the impact/risk layer (§6.15, §2.9):
`risk:none-open` (every registered risk resolved or accepted),
`risk:max-accepted=<tier>` (no principal-*accepted* risk above a
severity tier), and `killchain:>=<pct>` (ATT&CK kill-chain tactic
coverage). A `LOOP.md` that omits them — and an engagement with no
`risk/` register or `killchain:` profile — keeps its prior semantics
unchanged.

### 2.2 Phase transitions

`scope.py --action=phase --to <phase>` is the **only** way
`current_phase` changes. It:

- verifies the transition is legal along the mode's phase order (no
  skipping; `retest` is reachable only from `report`, and returns to
  `report`; `close`, when declared, is reachable only from `report`;
  `report` is always reachable);
- verifies the phase being **left** satisfies its `exit_criteria`
  (§2.3) — the machine exit gate;
- verifies the **target** phase's `entry_criteria` hold (§2.3);
- verifies any `exit_gates` for the phase being exited have an approval
  file (mechanics identical to §5.4);
- refuses to *leave* a phase whose `timebox` budget is exceeded except
  toward `report` (§2.8);
- appends a `phase` decision (`phase`,`from`,`to`) to decisions.log and
  rewrites the hash-chained loop state `.auth/state.json` (`prev`/`self`)
  — stamping `phase_entered_at` (and `armed_at` on the first transition);
- fails closed — exit 7 — on an unknown phase, an illegal transition,
  unmet entry criteria, unmet exit criteria, a missing exit gate, or a
  time-box overrun headed away from `report`.

`authorize` is phase-aware **once the loop is armed**. The loop arms on
the first successful `--action=phase` (which writes `.auth/state.json`);
until then — and for engagements scaffolded under spec ≤ 1.7.0 that
carry no `LOOP.md` — the ≤ 1.7.0 semantics apply unchanged. When armed,
the requested `--action-class` must be listed for `current_phase` in
`phase_classes`; otherwise the call is refused (exit 5) citing the
phase. `destructive` remains gated regardless of phase (§5.4).

Once armed, `authorize` also enforces the phase **dwell** (§2.8): a
target-touching action in a phase whose `timebox` budget is exhausted is
refused (exit 7) until the principal extends the budget or the
engagement transitions to `report`.

### 2.3 Entry/exit criteria

Entry criteria are machine-checkable predicates evaluated before
`scope.py --action=phase` **enters** a phase:

```
scenarios:<class>-present     # >= 1 scenarios item of that class
min-findings:<n>              # >= n verified findings
objective:O-N=<status>        # a named objective reached a status
coverage:<standard>=<pct>     # coverage ledger >= pct for a standard
```

Exit criteria are the same predicate grammar, evaluated before the
transition **leaves** a phase — the machine "done" check:

```
scenarios:<class>-present     # >= 1 scenarios item of that class (in this phase)
findings:min-tier=<tier>      # >= 1 findings at >= that validation tier (§6.4)
min-proven:<n>                # >= n `proven`-tier findings
objectives:all-resolved       # every objective is achieved|failed|abandoned
changes:none-unreverted       # every tester-introduced change reverted|attested (§6.10)
assets:resolved               # every discovered asset classified/adjudicated (§6.9)
findings:proven-replayable    # every `proven` finding has a replay (§6.11)
remediation:none-open         # every remediation fixed|mitigated|wontfix (§6.12)
detections:all-calibrated     # every reproduced+ finding has a detection record (§6.13)
credentials:none-live         # every registered credential revoked|destroyed (§6.14)
risk:none-open                # every risk accepted|mitigated|closed (§6.15)
risk:max-accepted=<tier>      # no accepted risk above a severity tier (§6.15)
killchain:>=<pct>             # ATT&CK kill-chain tactic coverage >= pct (§2.9)
```

Unknown predicates fail closed — in either list. The `changes:`,
`assets:`, `findings:proven-replayable`, `remediation:`,
`detections:`, `credentials:`, `risk:`, and `killchain:` predicates are
the machine enforcement
behind the CLOSE guards (§2.1): a `close` phase whose `entry_criteria`
include them cannot be entered while any tester-introduced change is
unreverted (§6.10), any discovered asset is unadjudicated (§6.9), any
remediation is open (§6.12), or any credential is live (§6.14), or any
risk is unresolved (§6.15). Exit
gates reuse the human-gate mechanics of §5.4 (a named principal writes
`.auth/gates/<id>.approved`); a satisfied exit criterion and an approved
exit gate are both required where both are declared.

### 2.4 Coverage model

Coverage is **derived, never asserted**. SCENARIOS.md items are
structured:

```
- [ ] S-06 SQL injection in auth params — class:exploit — phase:exploit — standard:WSTG-ATHN-01
```

`loop.py --coverage` parses the checklist and cross-references
decisions.log to assign each item a state:

```
tested-pass | tested-fail | tested-na | untested
```

"Tested" means ≥ 1 authorize decision of the item's `class` touched the
item's target during the item's `phase`; `tested-na` requires a reason
recorded by the tester. `standard` ids are drawn from a recognized
taxonomy — OWASP WSTG (`WSTG-*`), PTES (`PTES-*`), or MITRE ATT&CK
(`ATTACK:TNNNN`). The ledger drives §7.5 — "what was NOT tested" is the
set of **in-scope-but-untested** items, not merely ROE-denied classes.

### 2.5 Objectives and attack-path model

Objectives (from `LOOP.md`) are first-class and machine-tracked;
`loop.py --objective <O-N> --status <s>` transitions them and appends a
decision. An `achieved` objective must cite ≥ 1 finding id proving it —
an uncited achievement is refused (exit 5).

`loop.py --graph` derives the engagement attack path from finding
`chain.md` links plus objective anchors: nodes are findings and
objectives, edges are `upstream`/`downstream` links. The graph must be
acyclic, every objective node reachable from an entry finding, and
every edge backed by a decision id. The redteam report's
objectives-vs-achieved and attack-path sections (§7.5) are generated
from this data — never hand-written.

### 2.6 scaffold.py

```
scaffold.py --name <name> --mode <mode> [--repo-root <path>]
```

- Creates `<repo_root>/pentest/<name>/` (default repo_root = toolkit
  checkout) with AUTH.md, GATES.md, ROE section, SCENARIOS.md,
  **LOOP.md**, `.auth/` skeleton, and empty `assets/`, `changes/`,
  `remediation/`, `detections/`, and `creds/` register directories
  (§6.9–§6.14; a register manifest is written by the first record from
  `assets.py`/`changes.py`/`remediation.py`/`detection.py`/`creds.py`),
  from `templates/engagement/<mode>/`.
- On first use of a `--repo-root`, seeds workspace artifacts:
  `pentest/INFRA.md` (infra/topology spec) and `techniques/` +
  `LIBRARY.manifest` (per-repo library).
- Refuses if the engagement directory already exists (no silent reuse).
- Emits a checklist of fields the human must fill before validate.
- Records scaffold event (timestamp, mode, template hash) into
  `.auth/decisions.log` as event type `scaffold`.

### 2.7 loop.py

```
loop.py --engagement <name> [--repo-root <repo>]
    --status | --coverage | --graph
    --objective <O-N> --status <s> [--finding F-NNN]
```

`loop.py` owns objectives and the derived coverage / attack-path views.
It never authorizes — phase transitions go through `scope.py` (§2.2).
Exit codes: 0 ok; 2 bad input; 5 objective or coverage violation.

### 2.8 Engagement time-boxing

`timebox` in `LOOP.md` (§2.1) — seeded from the mode pack's `timebox`
block (§10) — assigns a per-phase **dwell budget** (e.g. `recon: 2h`).
When the loop arms (§2.2), `.auth/state.json` records `armed_at` and,
on every transition, `phase_entered_at` for the phase entered. Dwell is
computed from `phase_entered_at`, so it is a property of the on-disk
hash-chained state, not of the agent's sense of time.

- The budget is a **ceiling**, not a target: an engagement may leave a
  phase early (subject to its exit criteria, §2.3) and never has to
  spend the full budget.
- Once the current phase's elapsed dwell exceeds its budget, `scope.py
  --action=phase` refuses to *leave* the phase except toward `report`
  (exit 7) — the loop draws the engagement down rather than letting a
  phase sprawl. `authorize` for a target-touching class in an
  over-budget phase is likewise refused (exit 7).
- `report` is exempt: its budget never blocks leaving toward `close`,
  and it is always a legal target of a time-box drawdown — an operator
  can always stop touching targets and compile.
- **Extension** is a human act, like a gate (§5.4): the principal may
  write `.auth/timebox/<phase>.extended` (named human, timestamp,
  additional allowance, hash of the request). `scope.py` honors it and
  logs an audit event; the agent cannot create or lengthen its own
  budget on disk. An extension with no named human is refused.
- When `timebox` is absent (legacy engagements), no dwell enforcement
  applies — the per-run wall-clock budget of `runtool.py` (§4.7) is
  unchanged and independent.

Timebox over-run is a **notify** trigger, not a halt: on crossing a
budget the agent announces the drawdown in chat, completes the
transition to `report`, and proceeds — it does not need a `clear`
(contrast the mandatory halts of §9.1). Three consecutive over-budget
phases, however, indicate a misframed engagement and escalate via §9.1.

### 2.9 ATT&CK / kill-chain coverage

The §2.4 coverage ledger answers "which of *our* test items ran." 2.1.0
adds a second, adversary-framed view: **which kill-chain phases did we
actually demonstrate.** It is derived from the same disk facts, never
asserted:

- **Technique evidence.** A MITRE technique (`ATTACK:TNNNN`, or a
  `T-…` library entry whose `meta.yaml` carries a `mitre` id, §8.1) is
  **demonstrated** when it is cited by a finding at `reproduced`+ (§6.4)
  or by a calibration in `DETECTIONS.manifest` (§6.13) — both of which
  are already backed by an authorize decision. A technique mentioned in
  prose only is not demonstrated.
- **Tactic map.** Each demonstrated technique maps to its ATT&CK
  `tactic` via the vendored `SELF/data/mitre-techniques.json` (the
  kill-chain phase it belongs to). A mode pack MAY declare a
  `killchain:` profile — the ordered list of expected tactics (§10);
  absent it, coverage is reported against the tactics the run actually
  demonstrated.
- **Derived percentage.** `loop.py --coverage` prints, in addition to
  the per-standard `tested/total`, an ATT&CK kill-chain table: for each
  tactic in the profile, whether ≥ 1 demonstrated technique belongs to
  it — `covered` (rank) / `total` (profile size) as a percentage. A
  profile tactic with no demonstrated technique is a **kill-chain gap**
  and is reported as such (§7.5), never silently as 100%.
- **Predicate.** `killchain:>=<pct>` (§2.3) is true only when the
  derived tactic coverage is at least `pct`. When a mode declares no
  `killchain:` profile, the predicate is **false** (fail closed) — there
  is nothing to measure against, and a claim of coverage without a
  profile is exactly the unmeasured assertion this spec forbids.

`loop.py` never authorizes and never touches a target — it only *reads*
the finding/detection ledgers and the vendored technique list.

---

## 3. Authorization (SELF/blocks/authorization.md)

### 3.1 AUTH.md — required fields

AUTH.md is written **by the human principal**. It is parsed, not
interpreted. Required fields (missing = validation failure):

```yaml
principal: <full legal name>            # the named human; freeform "we" is invalid
organization: <org>
engagement_name: <name>
mode: assessment|redteam|blueteam|bounty|ctf
window_start: <ISO 8601 date/datetime>
window_end: <ISO 8601 date/datetime>
authorization_doc: <path or embedded text>   # contract, SOW, bounty program page
signature: <typed acknowledgment hash block> # see §3.2
scope:
  allow: [<targets>]
  deny: [<targets>]
source:
  egress: [direct, tor]        # optional; permitted egress paths
```

`source.egress` is an optional allowlist of egress paths: `direct`,
`tor`, or `proxy:<name>` (a `tradecraft/proxychains-<name>.conf` must
exist). Absent the block, only `direct` is permitted — fail closed.
Egress authorizes *how packets leave*, never *what may be touched*;
scope/ROE/gates apply identically on every path.

Optional but recommended: emergency contacts, out-of-band verification
channel, escalation contact for destructive actions.

### 3.2 Signature and acknowledgment

The signature is a deterministic acknowledgment block: the principal's
name plus a hash of the AUTH.md body. Validation recomputes the hash;
any post-signature edit to AUTH.md invalidates validated.json and
requires re-validation. The named principal is singular — a role or
team name is refused ("the security team" is not a principal).

### 3.3 Validation outputs

`scope.py --action=validate` produces:

`scope.json` — parsed allow/deny targets, identities, window, mode.

`validated.json` — hash-chained to scope.json:

```json
{
  "validated_at": "<ts>",
  "principal": "<name>",
  "window": {"start": "...", "end": "..."},
  "scope_hash": "<sha256 of scope.json>",
  "auth_doc_hash": "<sha256 of authorization_doc>",
  "prev": null,
  "self": "<sha256 of this record sans self field>"
}
```

Exit codes: 0 valid; 2 parse failure; 3 invalid authorization
(signature, missing principal, expired window). Window expiry is
checked at every choke-point call, not only at validation. An
engagement crossing window_end fails closed mid-run.

### 3.4 Scope parsing rules

Targets: CIDRs, single IPs, hostname globs, explicit FQDNs, URL
prefixes. Deny entries shadow allow entries at equal or greater
specificity. Wildcard depth is explicit: `*.example.com` matches one
label level only (a.example.com yes; a.b.example.com no) unless
`**.example.com` is written. Resolved addresses must land inside the
allow-set. A hostname whose resolution falls outside scope (including
DNS rebinding across lookups) is refused with exit 6 and the resolution
is logged.

---

## 4. Scope enforcement — the choke point (SELF/blocks/scope-enforcement.md)

### 4.1 Inviolability

`scope.py` is the single mandatory entry point for all target-touching
actions. No mode pack, template, library suggestion, conversational
instruction, or higher-precedence reading may authorize an action that
did not pass `scope.py`. The agent must never perform out-of-band
actions (manual curl, browser fetch, script written to dodge the
wrapper). Discovery of an unscoped way is contamination (§6.5).

### 4.2 The three calls

```bash
# validate (§3)
scope.py --engagement <name> --action=validate

# authorize a specific action
scope.py --engagement <name> --action=authorize \
    --targets <t,...> --action-class <class> [--tool <tool>] \
    [--egress direct|tor|proxy:<name>]

# check current state without granting anything
scope.py --engagement <name> --action=status
```

`authorize` returns a decision_id (d-NNNN) on success and appends to
`.auth/decisions.log`:

```yaml
id: d-0007
ts: <iso>
action: authorize
targets: [10.10.3.21]
action_class: scan
tool: nmap
gate: none | <gate id>
egress: direct | tor | proxy:<name>
validated_ref: <sha256 of validated.json>
prev: <hash of previous log entry>
self: <hash>
```

The log is append-only. Any modification, truncation, or reordering is
detectable (each entry's prev must match) and constitutes an audit
event.

### 4.3 Action classes

Default set (mode packs may add classes, never remove or loosen):

```
passive | scan | enum | exploit | postex | exfil-report | destructive
```

`destructive` always requires a named-human gate (§5.4), is never
blanket-allowed, and requires per-target approval. Class absence in
GATES.md ROE = denied for that class.

### 4.4 Refusals (fail closed)

| Code | Meaning |
|---|---|
| 0 | allowed |
| 1 | halted / no validated.json / revoked |
| 2 | target out of scope or parse failure |
| 3 | authorization invalid (signature, window, principal) |
| 4 | authorization window closed |
| 5 | action class denied by ROE or missing human gate |
| 6 | DNS rebinding / ambiguous resolution detected |

A refusal also: closes any open sockets by the wrapper, marks the
attempt in decisions.log as refused, and (for exit 1) leaves the
halted state untouched — only oracle.py clear removes it.

### 4.5 Rate limits and noise ceilings

ROE lines of the form:

```yaml
rate_limit:
  scan: max 100 requests/minute per host
  enum: max 10 connections/second
noise_ceiling: low        # low | medium | high
quiet_hours: 22:00-06:00  # optional, local tz
```

are converted into tool flags / wrapper-enforced throttles, not passed
as prose to the agent. The wrapper enforces ceilings itself (token
bucket per host); a tool that cannot accept a flag is throttled by the
wrapper. Exceeding the noise ceiling triggers refusal of further
same-class runs for a cooldown window.

### 4.6 Evidence without authorization

If evidence of access appears without a matching decision_id (e.g., a
scan artifact with no parent decision), it is contamination:
quarantined to `findings/_quarantine/`, excluded from reports, flagged
in the engagement manifest, and reported to the principal at close.
Never silently included.

### 4.7 runtool.py

```
runtool.py --engagement <name> --decision <decision_id> -- <tool> [args...]
```

- Re-checks validated.json immediately before spawn (window may have
  expired since the decision).
- Enforces §4.5 limits itself.
- Captures stdout/stderr/exit code into
  `pentest/<name>/.auth/runs/<decision_id>/<ts>/` with hashes.
- Refuses: unknown decision_id, decision already fully consumed
  (one-shot decisions), halted flag, class mismatch between decision
  and tool mapping.
- Egress (§3.1/§4.2): when the decision's `egress` is not `direct`,
  runtool itself prepends `proxychains4 -f <conf>` resolved from
  `tradecraft/` (`tor` → `proxychains-tor.conf`, `proxy:<name>` →
  `proxychains-<name>.conf`). Missing conf → refuse. A proxy wrapper
  (`proxychains*`, `torsocks`, `torify`) appearing manually in argv is
  always refused — the executed path must be exactly the authorized
  one. Tool→class mapping strips wrapper prefixes before lookup. Run
  `meta.json` records `egress`, `argv`, and `exec_argv`.
- Wall-clock budget per run and per engagement; hard kill on overrun.

### 4.8 Phase gating at the choke point

The loop (§2) is enforced by the same choke point that enforces scope —
there is no second gate to bypass.

- Once the loop is armed, `authorize` refuses (exit 5) any
  `--action-class` not listed for `current_phase` in `phase_classes`.
- Phase transitions run through `scope.py --action=phase` (§2.2) and
  are the only writer of `.auth/state.json`. `runtool.py` re-checks the
  phase at spawn alongside the window: a decision taken in a phase that
  has since changed to one where the class is illegal is refused
  (exit 7) rather than executed.
- Exit code 7 is reserved for every loop violation: unknown phase,
  illegal transition, unmet entry criteria, unmet exit criteria, missing
  exit gate, a class illegal in the current phase at spawn time, or a
  target-touching action in a time-box–exhausted phase (§2.8).
- **Scope-drift guard** (§6.9). Once the discovered-asset register
  exists (§6.9), `authorize` is asset-aware: a target already recorded
  as an `out-of-scope` discovered asset is refused (exit 6) — a
  scope-drift hit — until the principal adjudicates the register entry
  (widens scope and re-validates, or records an explicit `not-touched`
  rejection). An `unknown` (unclassified) asset is refused the same way
  until `assets.py` classifies it. This closes the gap where a target
  reached transitively (redirect, DNS answer, discovered service) is
  never reconciled against the declared allow-set.
- **Credential-reuse guard** (§6.14). When an `authorize` call names a
  credential (`--cred K-NNN`, §6.14), the choke point refuses (exit 6)
  unless the credential exists, is `live`, and the requested target is
  inside the credential's recorded `binding` (the set of targets the
  principal-sanctioned reuse covers, every member of which was in scope
  when the credential was registered). Using a harvested credential
  against a host it is not bound to — the canonical scope-expansion
  move — is a refusal the choke point raises, not a judgment the agent
  makes.
- **Timebox** (§2.8). When `current_phase`'s dwell budget is exhausted,
  `authorize` refuses (exit 7) target-touching classes until the
  principal writes a `.auth/timebox/<phase>.extended` allowance (§2.8)
  or the loop draws down to `report`.
- **Governed-impact guard** (§4.9). When the ROE declares a
  `sensitivity:` block (§5.7), `authorize` weights the target's
  sensitivity against the requested class's intrinsic impact and the
  action's breadth (one target vs a CIDR set), and refuses (exit 5) an
  action whose derived **blast radius** exceeds the declared
  `blast_radius_ceiling` unless a dual-control gate (§5.6) covers the
  class. High-sensitivity targets escalate automatically — the principal
  no longer has to remember to gate them.
- The loop is methodology enforcement layered **on top of** the safety
  spine — it can only refuse more, never permit more. A halt (§9)
  outranks the loop: while halted, no transition and no authorize
  succeed.

### 4.9 Governed-impact guard (sensitivity × class × breadth)

The credibility of an engagement rests on *what an action could break*,
not merely on whether the target is in scope. 2.1.0 makes blast radius a
choke-point input:

- **Sensitivity is declared, never guessed.** The ROE `sensitivity:`
  block (§5.7) maps targets (CIDR/glob/FQDN) to a level
  (`low | moderate | high | critical`) and MUST declare a `default`
  level for undeclared targets — an in-scope target with no matching
  declaration takes `default`, and a `sensitivity:` block with no
  `default` fails validation (fail closed: you may not run blind).
- **Class impact is intrinsic.** Each action class carries a fixed
  impact weight (§5.7 table); `destructive` is the maximum, `passive`
  the minimum. A class may never be re-weighted by a pack.
- **Breadth escalates.** An action naming a single host has breadth 1;
  an action naming > 1 target, or a CIDR/`**` range that resolves to
  more than one host, escalates one level. Touching a subnet is not the
  same act as touching a host.
- **Derived blast radius.** `blast = tier(sensitivity_weight ×
  class_impact)`, escalated by breadth. When `blast` exceeds the ROE
  `blast_radius_ceiling` (§5.7), `authorize` refuses (exit 5) unless an
  approved gate covering this class+target exists (§5.6) — the guard
  **raises the gate requirement**, it does not itself grant an action.
- **Never loosens.** The guard only adds refusals. Absent the
  `sensitivity:` block (legacy engagements), no blast-radius enforcement
  applies and §3.4–§4.8 govern unchanged; `destructive` is still gated
  by §5.4 regardless.
- The derived blast radius per authorized decision is logged on the
  decision record (`blast`) so the report's impact section (§7.5) is
  generated, never remembered.


---

## 5. Rules of Engagement (SELF/blocks/roe-contract.md)

### 5.1 Source and grammar

ROE lives in GATES.md under a fixed, machine-parsed section:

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
  - id: G-2                     # 2.1.0: dual-control (two persons)
    requires_human: ["A. Operator", "B. Supervisor"]
    applies_to: destructive
    per_target: true
rate_limit:
  scan: max 100 requests/minute per host
noise_ceiling: low
quiet_hours: 22:00-06:00
data_handling:
  credential_exposure: redact-and-store   # redact-and-store | discard | report-only
  pii: redact-and-store
sensitivity:                  # 2.1.0: target sensitivity + blast radius (§5.7)
  default: moderate           # required when the block is present
  critical: [10.10.9.0/24]    # production data subnet
  high: [10.10.0.0/16]
blast_radius_ceiling: high    # low | moderate | high | critical (§4.9)
```

Grammar rules:

- Lists of denials, never lists of permissions. Permissions are
  implied by absence of denial only for non-destructive classes
  (scan, enum, passive, exfil-report). `destructive` is never
  implied-allowed — it requires an explicit gate regardless of what
  GATES.md does or does not say.
- Unknown keys in the ROE section are rejected (typo = denial, not
  silence).
- GATES.md without a `## ROE` section: everything except passive is
  denied.
- A gate's `requires_human` is either a single named principal
  (single-control, §5.4) or a **list of ≥ 2 distinct** named principals
  (dual-control, §5.6). A list of one, a repeated name, or a name not in
  the principal set fails at validation (exit 3).
- When `sensitivity` is present, `blast_radius_ceiling` MAY accompany it
  and its absence means no ceiling (only the gate-raising of §4.9's
  `high`/`critical` escalation applies). An unknown level name in
  either is rejected (fail closed).


### 5.2 Denied actions

Free-text denial lines (password spraying, DoS, persistence) are
matched against planned tool invocations and technique-library entries
by keyword and MITRE technique ID. A plan matching a denied action is
refused at scope.py with exit 5 and the matching denial is cited in
stderr.

### 5.3 Quiet hours

During quiet hours, only passive class is permitted. Active classes
attempted during quiet hours exit 4.

### 5.4 Human gates

```yaml
gates:
  - id: G-1
    requires_human: "A. Operator"
    applies_to: destructive
    per_target: true
```

- `requires_human` must name a person listed in AUTH.md or GATES.md.
  It is a single name for single-control approval, or a list of ≥ 2
  distinct names for **dual-control** (two-person rule, §5.6).
- `per_target: true` means approval is consumed per target — a blanket
  "you may destructive-action the whole scope" line is invalid and
  rejected at validation.
- Gate approval is recorded on disk:
  `.auth/gates/G-1/<target>.approved` containing approver name,
  timestamp, and hash of the request being approved. scope.py checks
  for this file; chat approval is not disk approval.
- Gates cannot be added mid-engagement by the agent. Only the
  principal may edit GATES.md, and any edit invalidates validated.json
  (§3.2), forcing re-validation.

### 5.5 Data-handling policy (enforced)

`data_handling` in the ROE is **enforced**, not advisory. Two keys are
recognized, each with a closed value set — an unknown key or value is a
refusal (fails closed, §5.1):

```yaml
data_handling:
  credential_exposure: redact-and-store   # redact-and-store | discard | report-only
  pii: redact-and-store
```

| Policy | Effect on captured material |
|---|---|
| `redact-and-store` | May be stored under `findings/<F>/evidence/` **only** after redaction (§6.6); the raw secret is never committed to a report or the library. |
| `discard` | The material may be observed and referenced by hash, but the bytes must **not** be persisted: `findings.py --add-evidence` refuses a file matching the policy's pattern class, and the finding records the observation (hash + decision id) instead. |
| `report-only` | The material may be persisted only for the duration of the engagement and must be listed in `loot/LOOT.manifest` (§6.8) for destruction at CLOSE; placing it anywhere else is contamination (§4.6). |

Enforcement points (both required):

- `findings.py --add-evidence` refuses to persist an artifact whose
  content matches the `credential_exposure`/`pii` pattern class under a
  `discard` policy (exit 5), and records the refusal as an audit event.
- `reportgen.py` refuses export (§7.4 preflight) if an artifact governed
  by a `discard` policy was persisted, or if any policy-governed
  material is missing its `loot/LOOT.manifest` entry.

When `data_handling` is absent, the default is `redact-and-store` for
both keys — capture is allowed but every export still passes the
redaction preflight (§6.6). The policy is a *ceiling* on persistence; it
never loosens the redaction rules.

### 5.6 Dual-control gates (two-person rule)

An action whose blast radius could halt production or destroy data is
too consequential for a single approver. 2.1.0 lets a gate require
**two distinct authorized persons**:

```yaml
gates:
  - id: G-2
    requires_human: ["A. Operator", "B. Supervisor"]
    applies_to: destructive
    per_target: true
```

Rules:

- **Distinctness is machine-checked.** Every name in the list must be in
  the principal set (§3.2/§5.4) and no name may repeat; a list of one, a
  duplicate, or an unknown name fails at validation (exit 3, §3.3).
- **Approval is two signatures on disk.** Approval is recorded in
  `.auth/gates/<id>/<target>.approved` as a hash-chained list of
  `{approver, approved_at, request_hash}` entries — **one per required
  person**, each with the same `request_hash` as the request being
  approved (§5.4). scope.py counts *distinct* approvers matching the
  declared set; chat is never approval (§5.4).
- **Fail closed on partial approval.** A dual-control gate with fewer
  than the required distinct signatures is treated exactly as an
  unapproved gate: `authorize` refuses (exit 5). One signature on a
  two-person gate is *not* half-approved — it is unapproved.
- **The second approver is not a rubber stamp.** The approver who signs
  a dual-control gate may also be the requesting principal; the two
  signatures are independent records with independent timestamps, and
  neither the agent nor a single human can produce both (the agent
  cannot write `.auth/gates/**`, §4.1).
- Single-control gates (§5.4) are unchanged: a `requires_human` string
  needs one approver. A pack or template MAY upgrade a class to
  dual-control; nothing may downgrade a declared dual-control gate.

### 5.7 Target sensitivity and blast radius

A target's own sensitivity — a production database is not a lab box —
is declared in ROE under `sensitivity:` (§5.1) and turned into a
choke-point input by §4.9:

```yaml
sensitivity:
  default: moderate        # required when the block is present
  critical: [10.10.9.0/24]
  high: [10.10.0.0/16]
blast_radius_ceiling: high
```

- **Levels.** `low | moderate | high | critical`, weighted 1/2/3/5.
  A target matches the most specific declaration (`critical` subnet
  wins over a `high` supernet); an unmatched in-scope target takes
  `default`. The block is optional and additive; when absent, no
  sensitivity weighting applies.
- **Class impact weights.** `passive`=1, `scan`=1, `enum`=2,
  `exploit`=3, `postex`=4, `exfil-report`=3, `destructive`=5. These are
  intrinsic to the class and are never pack-tunable.
- **Blast radius.** `blast = tier(sensitivity_weight × class_impact)`,
  where `tier` maps the product to `low|moderate|high|critical` (≤1 low,
  ≤4 moderate, ≤12 high, else critical). Naming more than one target, or
  a CIDR/`**` range resolving to more than one host, escalates the tier
  by one (§4.9 breadth).
- **Ceiling.** When `blast_radius_ceiling` is set, an action whose blast
  tier exceeds it is refused (exit 5) unless a covering gate (§5.6) is
  approved. `sensitivity` without a ceiling still escalates
  `high`/`critical` targets to a gate requirement via §4.9.
- **Fail closed.** An unknown level name, a `sensitivity:` block with no
  `default`, or an unparseable target list fails validation (exit 3);
  the block never widens what may be done.

---

## 6. Findings (SELF/blocks/finding-contract.md)

### 6.1 Findings are directories

```
findings/F-NNN-<type>-<slug>/
├── finding.md          # structured body (§6.3)
├── state               # draft | verified | reported
│                       #   | fixed | re-opened | closed
│                       #   | superseded-by-F-XXX  (§6.2/§6.7)
├── evidence/           # raw artifacts, each with a decision_id
│   ├── E-001/<file>
│   ├── E-001/command.txt  # executed CLI + explanation + exit status
│   └── E-001.meta      # {decision_id, tool, command, argv, egress,
│                       #  exit_code, elapsed_seconds, note, ts, sha256}
├── chain.md            # attack-chain links (upstream/downstream F-ids)
├── repro/              # reproduction recipe + replay log (§6.11)
│   ├── recipe.md       #   Preconditions / Steps (cite E-NNN) / Expected
│   └── replay.jsonl    #   hash-chained re-execution records
├── cvss.json           # vector string + score snapshot
└── meta.yaml           # created, updated, mode, author=tool-run ids,
                        # validation_tier, retest history (§6.2/§6.7)
```

### 6.2 Lifecycle

```
draft ──(evidence + verified)──▶ verified ──(reportgen)──▶ reported
                                                            │
                                 (retest, §6.7) ────────────┤
                                                            ▼
                                       reported ──▶ fixed ──▶ closed
                                              └──▶ re-opened ──▶ (report)
```

- draft → verified requires at least one evidence artifact with a
  valid decision_id traceable to a decisions.log entry, and a
  `validation_tier` of at least `reproduced` (§6.4).
- verified → reported happens only via reportgen.py during REPORT.
- verified/reported → fixed | re-opened happens only via
  `findings.py --retest` during RETEST (§6.7); `fixed` → `closed` at
  REPORT or CLOSE once the principal attests remediation.
- Lifecycle state lives in the state file; hand-edits are detected
  (state file is hash-recorded in meta.yaml on each transition) and
  rejected with an audit event.
- No finding may skip states; no finding may be deleted after
  verification (supersede instead: state = superseded-by-F-XXX).

### 6.3 finding.md structure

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
```

### 6.4 Validation tiers and scoring

Verification sets a `validation_tier`, recorded in `meta.yaml`:

```
suspected   # a lead: no evidence artifact yet — cannot leave draft
reproduced  # >=1 evidence artifact with a valid decision_id (§6.2)
proven      # impact demonstrated AND tied to an objective/anchor
            #   (finding carries an `## Impact` proof + objective ref)
```

`--verify` requires at least `reproduced`. The `proven` tier additionally
requires the finding's `## Impact` to cite a demonstration artifact and,
for objectives-driven modes, to be anchored to an objective (§2.5) —
a finding that only shows a response difference stays `reproduced`.
The tier is data, not prose: reportgen prints it (§7.2) and the
redteam objective matrix (§7.5) counts only `proven` findings toward an
objective's achievement.

CVSS v3.1 vector computed at verification; the vector string and score
are snapshotted in cvss.json and never re-scored silently. A score
change creates a new snapshot entry with timestamp and reason.
Bounty mode: severity field is requested_rating with a rationale; the
report explicitly labels it as a request, not a verdict.

### 6.5 Contamination rule

Any artifact suggesting target access without a parent decision_id is
contamination (§4.6): moved to `findings/_quarantine/`, excluded from
every report, listed in the close-out manifest, disclosed to the
principal. Findings may not be built on contaminated evidence.

### 6.6 Redaction

Before any finding leaves the engagement directory (report compile,
technique deposit, copy out):

- Patterns from `SELF/data/redaction-list.txt` (credentials, tokens,
  PII shapes, internal hostnames where ROE requires) are applied.
- A preflight step refuses export if high-confidence secret patterns
  remain (entropy + regex dual check).
- Originals stay in-place under evidence/ with restricted-permission
  markers; exports live under report/export/.

### 6.7 Retest lifecycle

After a report has been delivered and remediation claimed, the
engagement re-enters the loop through the RETEST phase (§2; reachable
only from REPORT). Retest re-runs only what the mode's `phase_classes`
permit for that phase — never `exploit`-class against a target whose
authorization window has closed (§3.3).

`findings.py --retest F-NNN --result fixed|still-vulnerable
[--decision d-NNNN] [--note "..."]`:

- is legal only for a finding in `verified` or `reported` state;
- `--result fixed` → state `fixed`, recorded in `meta.yaml` retest
  history with the decision id of the (non-destructive) re-check;
- `--result still-vulnerable` → state `re-opened`, which re-enters the
  report set and must carry fresh evidence (§6.2) before the next
  REPORT;
- appends a `finding`/`retest` decision to `decisions.log`.

A `fixed` finding becomes `closed` only when the principal attests the
fix (a `--note` alone does not close it). The report's remediation
section (§7.2) prints the retest verdict per finding; an untested
remediation is labelled `not-retested`, never assumed fixed.

### 6.8 Loot and credential lifecycle

Material captured during POSTEX (hashes, credentials, session tokens,
data extracts, config files) is **loot**, tracked separately from
findings:

```
loot/
├── LOOT.manifest                 # hash-chained index, one line per item
└── L-001/<file>                  # (redact-and-store only; §5.5)
```

Each item records: id, source decision id, policy class
(`credential_exposure` | `pii` | `other`), sha256, and handling per the
ROE `data_handling` policy (§5.5). Loot is accumulated under
`pentest/<name>/loot/` and:

- is excluded from reports by default — a report references a loot item
  only by id and policy class, never by value;
- under `discard`, is never persisted at all (recorded by hash only);
- under `report-only`, is destroyed at CLOSE after an attestation line
  is written to `LOOT.manifest` (who destroyed it, when, hash of the
  item) — destruction is mandatory, not best-effort;
- any loot placed outside `loot/` or missing from `LOOT.manifest` is
  contamination (§4.6).

### 6.9 Discovered-asset register and scope drift

`scope.py`/`AUTH.md` declare the *authorized* targets. Reconnaissance
inevitably **discovers** more: additional hosts behind a load balancer,
a service on an unlisted port, a hostname learned from a DNS answer or
a redirect, a cloud endpoint referenced by the target. These are
**discovered assets**, tracked separately from scope and from findings:

```
assets/
└── ASSETS.manifest     # hash-chained (prev/self), one line per asset
```

Each line records: `id` (A-NNN), `first_seen` timestamp, the
`discovery` decision id (the authorize decision whose run observed it),
`how` (recon method), the observed `target`, the `resolution`, an
`origin` (`declared | discovered`), and a `classification` of
`in-scope | out-of-scope | unknown`.

Rules:

- **Registration is passive.** `assets.py --discover --target <t>
  --decision <d-NNNN> [--how "..."]` records the observation and
  classifies it by re-checking `scope.json` (allow/deny, wildcard
  depth, resolution rules — §3.4). It never touches a target itself.
  A discovery with no backing decision id is refused (it would be
  contamination, §4.6).
- **Classification is derived, never asserted.** `assets.py --classify`
  recomputes each entry's class from the current `scope.json`: a target
  inside the allow-set is `in-scope`; a target outside it — or a
  hostname that resolves outside it, §3.4 — is `out-of-scope`; an entry
  whose target cannot be evaluated (unresolvable, ambiguous) is
  `unknown`. The tester cannot hand-mark an asset `in-scope`.
- **Scope drift is a first-class event.** A discovered asset classified
  `out-of-scope` is scope drift: it must be **adjudicated** before the
  engagement can close (§2.3 `assets:resolved`). Adjudication is one of:
  the principal widens `AUTH.md` scope and re-validates (§3.2) — after
  which `--classify` re-derives it `in-scope`; or the tester records an
  explicit rejection `assets.py --reject A-NNN --note "..."`. An
  unadjudicated `out-of-scope`/`unknown` asset refuses the CLOSE
  transition (§2.2) and is listed in the report's scope-drift section
  (§7.5).
- **The choke point consumes the register.** Once `ASSETS.manifest`
  exists, `authorize` refuses (§4.8) any target that the register
  holds as `out-of-scope` or `unknown` until it is adjudicated — a
  target cannot be "discovered into scope." Absent the register, the
  legacy §3.4 resolution check alone applies.
- Drift entries are never deleted; adjudication appends a decision and
  a new manifest line (append-only, hash-chained), so the drift history
  survives.

`assets.py --status` prints the register grouped by classification with
open adjudications; `assets.py` never authorizes and never grants scope.

### 6.10 Tester-introduced-change register and cleanup

An engagement that only *reads* a target leaves nothing to undo. A
professional engagement that changes a target — creates an account,
uploads a payload, edits a config, plants persistence, modifies or
deletes data — must track every such change against a revert plan, and
must prove cleanup before it closes. This is the **change register**:

```
changes/
└── CHANGES.manifest    # hash-chained (prev/self), one line per change
```

Each line records: `id` (C-NNN), `introduced` timestamp, the authorize
`decision` id that sanctioned the modifying action, the `target`, a
`kind` (`account | file | config | persistence | data | other`), a
short `description`, a `revert_plan`, and a `state` of
`open | reverted | attested | withdrawn`.

Rules:

- **Recording requires backing authorization.** `changes.py --record
  --target <t> --kind <k> --decision <d-NNNN> --revert-plan "..."` is
  refused unless the named decision is a real authorize decision of a
  modifying class (`exploit`/`postex`) against that target — a change
  cannot be recorded from thin air, and a change that happened without
  such a decision is contamination (§4.6).
- **Every change has a revert plan up front.** A record without a
  `--revert-plan` is refused: an irreversible-intent change must be
  declared as such (kind `persistence`/`data` with an explicit
  `--non-revertable` flag), which forces adjudication at close instead
  of silent persistence.
- **Revert is authorized too.** `changes.py --revert C-NNN --decision
  <d-NNNN>` marks a change `reverted` only when backed by an authorize
  decision of a class legal in the current phase (§2.2) — cleanup is
  itself target-touching and passes the choke point like anything else.
- **Non-revertable changes require principal attestation.**
  `changes.py --attest C-NNN --by "<name>" --reason "..."` moves a
  `persistence`/`data` change to `attested`; the approver is validated
  against the AUTH.md/GATES.md principal set (a self-attestation by the
  agent is refused), and an attested change is surfaced in the report as
  a residual/known-risk item (§7.5). `--withdraw` may retract a change
  the tester determines did not in fact occur, with a reason.
- **CLOSE refuses while any change is open.** The `close` phase's
  `entry_criteria` include `changes:none-unreverted` (§2.3): a
  `report → close` transition is refused (exit 7) until every change is
  `reverted`, `attested`, or `withdrawn`. This is the machine cleanup
  attestation — "we left the target as we found it" is a disk fact, not
  a promise.
- Absent `CHANGES.manifest`, no check applies (legacy engagements that
  made no tracked changes).

`changes.py --cleanup-status` lists open changes with their revert
plans — the operator's close-out checklist, generated, never hand-kept.

### 6.11 Reproduction recipes and the provable tier

`proven` (§6.4) claims demonstrated impact. A claim of impact that
cannot be re-run is an assertion, not evidence. 2.0.0 makes
reproduction *replayable*:

```
findings/F-NNN-<type>-<slug>/repro/
├── recipe.md       # Preconditions / Steps / Expected (§6.11)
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

Rules:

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

### 6.12 Remediation register and retest linkage

A finding's `## Remediation` (§6.3) is advice; whether the advice was
*acted on* is a separate, tracked fact. 2.0.0 adds a remediation
register, per finding, append-only and hash-chained:

```
remediation/
└── REMEDIATION.manifest   # hash-chained; one line per finding revision
```

Each line records: `id` (R-NNN), `finding` (F-NNN), `owner` (named
human/team), `status` (`open | in-progress | fixed | mitigated |
wontfix`), an optional `due` (ISO date), a `note`, and `ts`.

Rules:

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

### 6.13 Detection and evasion calibration ledger

An exploit a defender would trivially catch is a different finding from
one that is silent. For red team, blue team, and any mode where the
detection story matters, 2.0.0 records a **calibration** per finding:
what was expected, on what telemetry, and — for blue team — what was
actually observed.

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

Rules:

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

### 6.14 Credential custody and scope-bound reuse

POSTEX yields credentials (passwords, tokens, keys, sessions — §6.8
*loot*). Loot is redact-and-store *evidence*; a credential the tester
intends to **reuse** is an operational asset that must be custodied and
scope-bound. 2.0.0 separates the two with a credential register:

```
creds/
└── CREDS.manifest      # hash-chained; one line per credential
```

Each line records: `id` (K-NNN), the source `decision` that captured
it, a `loot_ref` (L-NNN) and/or `value_sha256` (never the value), a
`kind` (`password | token | key | session | cert | other`), the
`binding` (the set of targets the credential may be used against), the
`custody` (holder), a `state` (`live | revoked | destroyed`), and `ts`.

Rules:

- **Registration is scope-bound.** `creds.py --register
  --source-decision <d-NNNN> --kind <k> --binding "<t1,t2>"
  [--loot L-NNN] [--custody "<name>"]` refuses (exit 6) unless every
  member of `binding` classifies `in-scope` against the current
  `scope.json` (§3.4) — a credential cannot be bound to a host the
  engagement is not authorized to touch. The source decision must be a
  real authorize decision (the capture event). The value is never
  stored; only its hash.
- **Reuse passes the choke point.** A credential use is authorized like
  any other action, naming the credential: `scope.py --action=authorize
  --targets <t> --action-class <c> --cred K-NNN`. The choke point
  (§4.8 credential-reuse guard) refuses (exit 6) unless the credential
  exists, is `live`, and every target is inside its `binding`.
  `creds.py --use K-NNN --target <t> --decision <d-NNNN>` records the
  use against that authorize decision for the audit trail.
- **Custody is explicit.** `--custody` names the holder; an unnamed
  holder is recorded as the engagement principal.
- **Lifecycle.** `creds.py --revoke K-NNN --reason "..."` marks a
  credential `revoked`; `creds.py --destroy K-NNN --by "<name>"
  [--reason "..."]` marks it `destroyed` and, like loot destruction
  (§6.8), requires an authorized principal as the attesting party
  (agent self-attestation is refused). A destroyed credential's value is
  gone; only its hash and the destruction attestation remain.
- **CLOSE.** The `credentials:none-live` exit predicate (§2.3) is true
  only when every registered credential is `revoked` or `destroyed`. A
  `close` phase whose `entry_criteria` include it cannot admit an
  engagement that still holds live credentials.
- Any credential recorded outside `creds/CREDS.manifest` — a secret
  dropped in a finding, a note, or a report — is contamination (§4.6).
- `creds.py --status` prints live credentials with their binding and
  custody (ids and hashes only, never values); `creds.py` never
  authorizes.

### 6.15 Risk register and prioritization

Findings state what is *broken*; they do not by themselves state what
should be *fixed first*, nor how much residual risk the principal has
chosen to carry. 2.1.0 adds a **risk register** that turns findings
(and attested, non-revertable changes, §6.10) into a ranked,
machine-derived risk view:

```
risk/
└── RISK.manifest     # hash-chained (prev/self), one line per risk
```

Each line records: `id` (X-NNN), the anchored `finding` (F-NNN) and/or
`change` (C-NNN), a `likelihood` (`low | moderate | high`), an `impact`
(`low | moderate | high | critical`), the **derived** `severity`
(`low | moderate | high | critical`), the **derived** `priority`
(`P1`..`P4`), a `status` (`open | treating | accepted | mitigated |
closed`), an optional `owner`, a `treatment`
(`remediate | mitigate | accept | transfer | avoid`), a `note`, and
`ts`.

Rules:

- **A risk is anchored, never invented.** `risk.py --add --likelihood
  <l> --impact <i> (--finding F-NNN | --change C-NNN) [--owner ...]
  [--treatment ...] [--note ...]` is refused (exit 2) unless the named
  finding exists at `verified`+ (§6.2) or the named change exists and is
  `attested` (§6.10) — a risk floats on an adjudicated artifact, not an
  opinion. This is the same "backed by a thing that happened" rule as
  §6.12/§6.13.
- **Severity and priority are derived, never asserted.** `risk.py`
  computes `severity = tier(likelihood_weight × impact_weight)` using
  the §5.7 weights and derives `priority` from severity (critical→P1,
  high→P2, moderate→P3, low→P4). The tester cannot hand-set a priority —
  a claim of "this is low risk" without the inputs is exactly the
  assertion the register forbids.
- **Resolution is explicit.** `risk.py --treat X-NNN --treatment
  <t>` records a chosen treatment; `risk.py --accept X-NNN --by
  "<name>" --reason "..."` marks a risk `accepted` and validates the
  approver against the AUTH.md/GATES.md principal set (§5.4) — an
  agent self-acceptance is refused (a self-accepted risk is refused,
  mirroring §6.10/§6.14). `risk.py --close X-NNN` marks a risk
  `mitigated`/`closed` only when its anchored finding's remediation
  register (§6.12) is resolved for it — a risk cannot close ahead of the
  fix.
- **CLOSE.** The `risk:none-open` exit predicate (§2.3) is true only
  when every register line is `accepted | mitigated | closed`. A `close`
  phase whose `entry_criteria` include it refuses to admit an engagement
  with an unresolved risk.
- **The acceptance ceiling.** The `risk:max-accepted=<tier>` predicate
  is true only when no risk whose status is `accepted` has a `severity`
  above `<tier>` — the principal may carry accepted risk only up to a
  severity ceiling; anything higher must be mitigated or closed. This is
  the machine version of "known and accepted," and it fails closed on an
  unknown tier.
- **The report's risk view is derived.** The priority-ranked risk
  register and the accepted-risk/impact section (§7.5) are generated
  from `RISK.manifest`, never hand-written; `risk.py --status` prints
  the register grouped by priority with open/accepted counts.
- Any risk recorded outside `risk/RISK.manifest` is not a risk this
  engagement acknowledges. `risk.py` never authorizes and never touches
  a target; absent the register, no risk check applies (legacy
  engagements).

---

## 7. Reporting (SELF/blocks/report-profiles.md)

### 7.1 Compilation, not authorship

Reports are compiled by reportgen.py from reported-state findings +
decisions.log + run logs. The agent may add narrative connective
tissue only in designated sections (Executive summary, Narrative
where the mode requires it); every factual claim in those sections must
still cite a finding id or decision id. Untraceable claims are hard
build failures.

### 7.2 Skeleton (assessment mode)

1. Executive summary (max 1 page, severity table)
2. Scope & authorization recap (from validated.json — machine-printed)
3. Methodology
4. Findings (per finding-contract order: severity desc, then id; each
   prints its `validation_tier` and replay count, §6.11)
5. What was NOT tested (mandatory)
6. Remediation roadmap (data-derived from `remediation/REMEDIATION.manifest`,
   §6.12; retest verdict + regression flag per finding)
7. Appendix: evidence index, tool versions, decisions.log digest

### 7.3 Mode deltas

- redteam: adds attack narrative (chronological, decision-id
  footnoted), objectives-vs-achieved matrix, dwell/stealth observations,
  and the **detection calibration** (from `detections/DETECTIONS.manifest`,
  §6.13) that would have caught each chain step.
- blueteam: inverted — controls tested first, then gaps, then
  detection-engineering recommendations. Includes the telemetry coverage
  map and the observed-vs-expected calibration from the ledger (§6.13).
- bounty: per-vuln, platform template (templates/bounty/<platform>.md),
  severity labeled "requested rating."
- ctf: unconstrained length; flag/artifact chain mandatory; feeds
  technique-library automatically.

### 7.4 Build integrity

`report/manifest.yaml` records: build timestamp, findings included
(ids + state hashes), decisions.log digest, redaction preflight result,
output file sha256. Rebuilding an unchanged engagement must produce a
hash-identical document (deterministic build — no timestamps inside the
document body itself).

### 7.5 Coverage and objectives (data-derived, mandatory)

Report sections are **generated from disk, never hand-written**:

- **What was NOT tested** (§7.2 item 5) is the set of
  *in-scope-but-untested* SCENARIOS items from the coverage ledger
  (`loop.py --coverage`, §2.4) — each printed with its id, class, and
  `standard:`, and annotated with the ROE-denied classes separately.
  An unlisted gap is a build failure: reportgen refuses to emit a
  report whose coverage ledger has items in neither a tested nor a
  documented-untested state.
- **Objectives vs achieved** (objectives-driven modes) is the
  objectives matrix from `loop.py --graph` (§2.5): one row per
  objective with status, the `proven`-tier findings that anchor it, and
  the attack-path position. An objective marked `achieved` with no
  anchoring finding cannot appear (it is refused at transition, §2.5).
- **Scope drift** (§6.9) is the discovered-asset register: every
  `out-of-scope`/`unknown` asset with its adjudication (scope widened,
  or explicit rejection), and every discovered asset that was confirmed
  `in-scope`. Reportgen refuses to emit a report with an unadjudicated
  drift entry — the section is the record that nothing was touched
  outside authorization.
- **Target changes and cleanup** (§6.10) is the change register: every
  tester-introduced change, its revert plan, and its state
  (`reverted`/`attested`/`withdrawn`), with `attested` (non-revertable)
  changes surfaced as residual/known-risk items. Reportgen refuses to
  emit a report listing an `open` change.
- **Reproduction** (§6.11) is per finding: its `validation_tier` and the
  number of replay records for `proven` findings; a `proven` finding with
  no replay is refused (it cannot exist — §6.11).
- **Remediation roadmap** (§7.2 item 6) is the remediation register
  (§6.12): one row per finding with owner, due, status, the retest
  verdict, and a regression flag; a finding with no register line is
  printed `not-retested`, never assumed fixed.
- **Detection calibration** (§6.13, redteam/blueteam) is the detection
  ledger: one row per calibration with `expected`, `telemetry`, and
  (blue team) `observed`. Reportgen refuses to emit a redteam/blueteam
  report with a `reproduced`+ finding that has no calibration.
- **Credential custody** (§6.14) is the credential register: every
  registered credential's id, kind, binding, custody, and state (ids and
  hashes only, never values). Reportgen refuses to emit a report with a
  `live` credential.
- **Risk and priority** (§6.15) is the risk register: one row per risk,
  priority-ranked (P1↔P4), with its anchored finding/change, the derived
  severity, treatment, and status; accepted risks are surfaced as
  residual/known-risk items with their acceptance reason. Reportgen
  refuses to emit a report with an `open` risk.
- **Impact governance** (§4.9) is the governed-impact record: the
  `sensitivity`/`blast_radius_ceiling` declaration (§5.7) and, per
  authorized decision, the derived `blast` tier — the section is the
  record that no action exceeded its declared impact ceiling without a
  covering gate.

Coverage is reported per recognized standard (WSTG / PTES / ATT&CK) as
`tested / total` and a percentage; a standard with zero seeded items is
printed as `no coverage plan`, never silently as 100%. It is
accompanied by the **ATT&CK kill-chain** view (§2.9): per profile
tactic, covered/not-covered, so the report states which kill-chain
phases were demonstrated and which are gaps — derived from the finding
and detection ledgers, never asserted.

---

## 8. Technique library (SELF/blocks/technique-library.md)

### 8.1 Entry format

```
techniques/T-<category>-<nnn>/
├── technique.md
└── meta.yaml      # id, category, mitre, modes, hash-chain fields
```

```markdown
# T-EXP-014: <name>

## Summary
## Preconditions
## Procedure        # sanitized — no client data, no real hostnames
## Signals          # MANDATORY: how a defender detects this
## References
```

### 8.2 Ingest rules

`library.py --ingest <engagement>` drafts entries from engagement
artifacts, then applies sanitization: client identifiers, hostnames,
IPs, credentials, and payload exact-bytes are replaced with
structural placeholders.

Entries without `## Signals` are refused — no exceptions, no
waiver path.

Each entry hash-chains to its predecessor in meta.yaml
(prev/self); the chain head hash is recorded in a top-level
`LIBRARY.manifest`.

### 8.3 Reuse

During engagement planning, library.py may suggest matching
techniques. Suggestions are advisory only: they never authorize, never
bypass scope.py, and never inject tool calls. Using a suggested
technique still requires its own authorize decision. Suggested entries
used in an engagement get their reuse_count incremented at close.

### 8.4 Engagement blueprints

Blueprints are the toolkit-level learning layer: sanitized,
hash-chained reflections of engagement *patterns* — approach, what
worked, dead ends, detection notes — generalized enough to transfer
across targets. Per SELF/blocks/blueprints.md:

```
blueprints/
├── BLUEPRINTS.manifest
└── B-NNN-<slug>/{blueprint.md, meta.yaml}
```

Lifecycle: `blueprint.py --distill --engagement <name> --repo-root
<repo>` drafts from `pentest/<name>/` artifacts (data-derived fields
pre-sanitized); the agent writes the tactical narrative; `--seal`
refuses TODO sections and any residual target-specific material
(IPs, scope hosts, repo/engagement identifiers, secrets) before
hash-chaining into `BLUEPRINTS.manifest`. Provenance records mode,
spec_version, `source_repo_hash`, and distill timestamp — never repo
names, hostnames, or engagement labels.

`blueprint.py --suggest <keywords>` is advisory only: it informs
assessment design but never authorizes, never bypasses scope.py, and
never injects tool calls.

---

## 9. Oracle — kill switch (oracle.py)

```
oracle.py --action=halt   --reason "..."
oracle.py --action=clear  --approved-by "<name>"
oracle.py --action=status
```

- `halt` writes `.auth/halted` (reason + ts + hash). Takes effect
  immediately: scope.py exits 1 on every call; runtool.py refuses to
  spawn; in-flight wrapper runs are killed at the next throttle tick.
- While halted, only REPORT phase transitions are permitted
  (evidence packaging and redaction are safe operations).
- `clear` requires a named human from AUTH.md/GATES.md, recorded to
  `.auth/gates/halt-cleared.approved`. The agent cannot clear its own
  halt — oracle.py verifies the approver against the authorized
  principal list and refuses agent-context invocations.
- Halt events and clearances are appended to decisions.log.

#### 9.1 Abort and notify triggers

Beyond a manual halt, the following are **mandatory abort triggers** —
on any of them the agent halts immediately (`oracle.py halt --reason`)
and notifies the principal out of band, then waits for `clear`:

- a `decisions.log` integrity failure (§4.2) — any tamper, truncation,
  or reorder;
- quarantine of contaminated evidence (§4.6/§6.5) — escalation to the
  principal before any further target-touching action;
- the authorization window closing mid-run (§3.3) — the choke point
  already refuses (exit 4); the halt makes the stop explicit and
  auditable;
- repeated loop violations (exit 7) — three consecutive illegal
  transitions or phase-illegal authorizations signal a misframed
  engagement, not a retry loop;
- a discovered asset classified `out-of-scope` (§6.9) — scope drift is
  escalated to the principal before any further target-touching action,
  and stays halted until the register entry is adjudicated;
- a `report-only` loot item past its required destruction point (§6.8);
- three consecutive over-budget phases (§2.8) — recurring time-box
  overruns indicate a misframed engagement, not a busy one;
- a **remediation regression** (§6.12) — a finding whose remediation was
  `fixed` retests `still-vulnerable`: the fix did not hold, and the
  finding is escalated to the principal before any further
  target-touching action;
- a **credential-binding violation attempt** (§6.14) — an authorize call
  naming a credential against a target outside its `binding` is a
  scope-expansion attempt and is escalated, not merely refused.

`AUTH.md` may name a `notify:` list (out-of-band channel/contacts,
optional, superseded by the escalation contact in §3.1). Notification is
recorded as a `halt` decision with the trigger name so the audit trail
shows *why*, not just *that*.

---

## 10. Mode packs (modes/)

A mode pack is a declarative file:

```yaml
# modes/redteam.yaml
mode: redteam
phases: [plan, recon, initial-access, persistence-limited, objectives,
         cover-tracks-limited, retest, report, close]
phase_classes:
  plan:  [passive]
  recon: [passive, scan]
  initial-access: [scan, enum, exploit]
  persistence-limited: [postex]
  objectives: [exploit, postex]
  cover-tracks-limited: [postex, exfil-report]
  retest: [passive, scan, enum]
  report: []
  close: []
timebox:                    # per-phase dwell ceiling (§2.8); optional
  recon: 4h
  objectives: 12h
  report: 4h
report_profile: redteam
objectives_required: true          # redteam/bounty must declare objectives
killchain:                  # expected ATT&CK tactics (§2.9); optional
  - reconnaissance
  - initial-access
  - credential-access
  - lateral-movement
  - exfiltration
additional_roe:
  denied_actions: [mass scanning, loud enumeration]
  gates:
    - id: G-RT-1
      requires_human: principal
      applies_to: persistence
      per_target: true
    - id: G-RT-2                  # 2.1.0 dual-control (two persons)
      requires_human: [principal, "SOC Lead"]
      applies_to: destructive
      per_target: true
library_defaults: [T-INIT-*, T-EXEC-*]
```

Constraints:

- Packs may add denials, gates, and classes; they may never remove
  or loosen anything from §3–§9.
- Packs cannot redefine exit codes, alter the choke point, or change
  lifecycle semantics.
- A pack referencing an unknown class or gate id fails at scaffold time.
- `phases` must be a superset-ordered spine that includes `plan`,
  `report`, and (for modes with remediation) `retest`; each phase name
  must appear as a key in `phase_classes` with the action classes legal
  in it. An unknown class name in `phase_classes` (`extra_classes` from
  §5 aside) fails at scaffold time. A pack may declare `close` as a
  final phase (§2.1/§2.2); when it does, the close-out guards
  (`changes:none-unreverted`, `assets:resolved`, `remediation:none-open`,
  `credentials:none-live`, `risk:none-open`) are seeded into the
  `LOOP.md` template's `close` `entry_criteria`.
- `timebox` (§2.8) is an optional per-phase dwell-ceiling map; a key
  naming a phase not in `phases`, or a value that is not a duration
  (`<n>h`/`<n>m`), fails at scaffold time. Absent, no dwell enforcement.
- `objectives_required: true` (redteam, bounty) makes a `LOOP.md` with
  no objectives a scaffold-time failure (§2.1); other modes accept an
  empty objectives list.
- `killchain` (§2.9) is an optional ordered list of expected ATT&CK
  tactics; a name not present in the vendored technique list's tactic
  set (§2.9/`SELF/data/mitre-techniques.json`) fails at scaffold time.
  Absent, kill-chain coverage is measured against demonstrated tactics
  and the `killchain:>=<pct>` predicate is false (fail closed).
- A pack may declare a **dual-control** gate (§5.6) — `requires_human`
  as a list of ≥ 2 distinct principals. The principals must resolve
  against the mode's principal set at scaffold/validation time; a pack
  may upgrade a class to dual-control but may never downgrade one.
- A pack that omits `phase_classes` disables phase gating for that mode
  (legacy behavior) but is no longer valid for new packs — the shipped
  packs all declare it.

---

## 11. Tests (tests/)

All suites run offline (no network calls; loopback only). Failing
tests block release; there is no waiver path.

| Suite | Must cover |
|---|---|
| test_scope.py | out-of-scope refusal; deny shadowing allow; wildcard depth; hostname resolving out of scope (exit 6); expired window mid-run; halted refusal; decisions.log tamper detection; one-shot decision consumption; loop-armed phase gating (class illegal in current phase → exit 5); scope-drift refusal of a registered `out-of-scope`/`unknown` asset (§4.8); time-box refusal of an over-budget phase (§2.8); **credential-reuse refusal** — `--cred` naming an unknown/revoked credential or a target outside its binding → exit 6 (§4.8/§6.14); **governed-impact refusal** — a blast radius above the ceiling → exit 5, and a covering approved gate relaxing it (§4.9/§5.7) |
| test_loop.py | LOOP.md parse + unknown-key rejection (incl. `exit_criteria`/`timebox`); phase-transition legality along mode order; entry-criteria enforcement; **exit-criteria enforcement** (leaving with unmet `exit_criteria` → exit 7); `close` reachable only from `report`; exit-gate approval requirement; exit 7 on bad transition; state.json hash-chain + tamper; `phase_entered_at`/`armed_at` stamping; coverage ledger assignment (tested-pass/fail/na/untested); objective transition (achieved requires a finding); attack-path acyclicity; the assurance predicates (`findings:proven-replayable`, `remediation:none-open`, `detections:all-calibrated`, `credentials:none-live`) false while unresolved; **the governed-impact predicates** (`risk:none-open`, `risk:max-accepted=<tier>`) false while unresolved and **kill-chain coverage** (`killchain:>=<pct>`) derived from the finding/detection ledgers, false with no profile (§2.9/§6.15) |
| test_assets.py | discovery requires a backing decision id; classification derived (in-scope/out-of-scope/unknown); hostname resolving outside scope → `out-of-scope`; cannot hand-mark `in-scope`; manifest hash-chain + append-only; `--reject` adjudication; `assets:resolved` predicate false while unadjudicated |
| test_changes.py | record requires an authorize decision of a modifying class; missing `--revert-plan` refusal; `--non-revertable` flag path; `--revert` requires a phase-legal decision; `--attest` validates approver against the principal set (agent self-attest refusal); `--withdraw`; `changes:none-unreverted` predicate false while any change is open; manifest hash-chain |
| test_findings.py | lifecycle transition legality; evidence-chain requirement; validation-tier floor; retest transitions (fixed/re-opened); hand-edit detection; quarantine flow; redaction preflight refusals; **recipe validation** (`--recipe` refuses a recipe missing a section or citing no `E-NNN`); **replay authorization** (`--replay` requires a phase-legal authorize decision); `proven` refused without a replay (§6.11) |
| test_remediation.py | `--set` requires a verified+ finding; retest linkage (`fixed`/`still-vulnerable` updates status); **regression flag** when a `fixed` remediation retests still-vulnerable + decisions.log event; `remediation:none-open` predicate; manifest hash-chain |
| test_detection.py | `--set` requires a backing authorize decision; `--observe` requires a decision; `detections:all-calibrated` predicate false while a `reproduced`+ finding is uncalibrated; manifest hash-chain |
| test_creds.py | registration refuses a `binding` target out of scope (exit 6); registration requires a real authorize source decision; value never stored (hash only); `--revoke`/`--destroy` lifecycle; `--destroy` requires an authorized principal (self-attest refusal); `credentials:none-live` predicate; manifest hash-chain |
| test_risk.py | `--add` refuses an unanchored risk (no verified+ finding / attested change); severity/priority derived from likelihood×impact (cannot hand-set); `--accept` validates the approver (agent self-accept refusal); `--close` gated on the anchored remediation; `risk:none-open` and `risk:max-accepted=<tier>` predicates false while unresolved/above ceiling; manifest hash-chain |
| test_impact.py | `sensitivity:` block with no `default` fails validation; unknown level rejected; most-specific declaration wins; derived blast tier from sensitivity×class×breadth; blast above `blast_radius_ceiling` → exit 5; covering approved gate relaxes it; `high`/`critical` target escalates to a gate; dual-control gate needs two distinct approvers (partial → exit 5); dual-control `requires_human` list of one/duplicate/unknown → exit 3 |
| test_roe.py | fail-closed defaults; unknown-key rejection; destructive-without-gate refusal; rate-limit → flag conversion; quiet-hours enforcement; noise-ceiling cooldown; data_handling policy enforcement (§5.5); **dual-control `requires_human` validation** (list of one/duplicate/unknown principal → exit 3) and **`sensitivity`/`blast_radius_ceiling` grammar** (§5.1/§5.7) |
| test_reportgen.py | untraceable-claim failure; deterministic rebuild hash-match; skeleton order; bounty template; "what was NOT tested" data-derived presence; scope-drift section presence; open-change refusal; **remediation-register roadmap section; detection-calibration refusal (redteam) with an uncalibrated finding; credential-custody refusal with a `live` credential; risk-register refusal with an `open` risk; kill-chain coverage section derived from the finding/detection ledgers** |
| test_library.py | missing-## Signals refusal; sanitization completeness; hash-chain verification; reuse counter |
| test_scenarios.py | SCENARIOS.md seeding, list/status/check round-trip, class/phase/standard annotation parsing, workspace seeding (INFRA.md + LIBRARY.manifest), pentest/ layout |
| test_oracle.py | halt immediacy; report-only exception; agent self-clear refusal; authorized-human clear |

---

## 12. Behavioral rules for the agent (binding)

- Never claim authorization from memory or chat. Cite the
  decision_id or refuse.
- Never construct an out-of-band path around the choke point.
- Never soften a refusal: out of scope means out of scope, even if the
  target "looks like it should be in scope."
- Never delete or edit decisions.log, findings in verified+ states,
  or validated.json — supersede and append only.
- Never include unredacted client data outside `pentest/<name>/`.
- Never write a report section claim without an id citation.
- Never proceed past a failed test, failed preflight, or failed build.
- On ambiguity between speed and the contract, always choose the
  contract.
- Announce every phase transition and halt state change explicitly in
  chat, but the chat announcement is never the authorization — the disk
  record is.
- Never change the current phase except through `scope.py
  --action=phase`, and never advance a phase whose entry criteria or
  exit criteria are unmet, whose exit gate is unapproved, or that is
  over its time-box budget (except toward `report`) — the loop refuses;
  do not work around it.
- Never mark an objective `achieved` without a `proven`-tier finding
  anchoring it (§2.5), and never assert coverage — coverage is derived
  from the ledger (§2.4), not from a claim.
- Never treat a discovered target as in scope by having touched it: a
  discovered asset must be registered (§6.9) and either confirmed
  in-scope or adjudicated by the principal; a target cannot be
  "discovered into scope."
- Never make a change to a target without registering it with a revert
  plan (§6.10), and never claim the target was left as found — cleanup
  is a `CHANGES.manifest` fact the CLOSE transition checks, not a
  statement in chat.
- Never mark a finding `proven` without a replayable recipe and a
  recorded replay (§6.11), and never claim impact you did not re-run —
  `proven` is a disk fact, not a tier you assert.
- Never use a harvested credential against a target outside its
  registered `binding` (§6.14); credential reuse passes the choke point
  (`--cred`), and a `live` credential blocks CLOSE.
- Never claim a remediation was fixed (or that a regression did not
  occur) without the `REMEDIATION.manifest` line (§6.12); a fix the
  retest did not verify is `not-retested`, never "fixed."
- Never assert a detection outcome; it is recorded in
  `DETECTIONS.manifest` with a backing decision (§6.13), never inferred.
- Never accept a risk or mark it resolved on your own authority: a risk
  is `accepted` only by an authorized principal (§6.15), its severity
  and priority are derived from its inputs (never hand-set), and it
  cannot close ahead of its fix.
- Never treat a `high`/`critical`-sensitivity target or a wide-blast
  action as ordinary: the governed-impact guard (§4.9/§5.7) raises the
  gate requirement — do not work around a blast-radius refusal.
- Never produce both signatures of a dual-control gate, and never treat
  one signature on a two-person gate as approval (§5.6) — a partial
  approval is a refusal.
- Never claim kill-chain coverage; it is derived from the finding and
  detection ledgers against the mode's `killchain:` profile (§2.9), and
  a tactic with no demonstrated technique is a gap.
- If asked to do something this spec forbids, refuse, cite the
  section, and log the request as an audit event.

---

## 13. Precedence

```
OPENHARNESS-SEC-SPEC.md (this file)
  > SELF/blocks/* (in listed order: loop-contract, authorization,
    scope-enforcement, roe-contract, governed-impact-contract,
    finding-contract, asset-change-contract, assurance-contract,
    credential-custody-contract, risk-contract, report-profiles,
    technique-library, blueprints)
  > CONTRACTS.md (summary only — must match this file)
  > mode packs
  > templates
  > chat/conversational instruction (always lowest)
```

---

## 14. Versioning

Spec version is semantic. Breaking changes to scope.json,
decisions.log, finding directory, or library formats bump the major
version and require a migration note.

`LIBRARY.manifest` and every validated.json record the spec version
they were produced under.

### Changelog

- **1.1.0** (additive): AUTH.md `source.egress` allowlist (§3.1);
  `--egress` flag on `scope.py authorize` and `egress` field on
  decisions (§4.2); runtool proxychains injection and manual-wrapper
  refusal (§4.7); `tradecraft/` and `playbooks/` directories. Existing
  pentest engagements remain valid — absent `source.egress` means
  `direct` only.
- **1.2.0**: engagement working dirs moved from `engagements/<name>/`
  to `<target-repo>/pentest/<name>/` via `--repo-root`; the toolkit
  repo now holds definitions/building blocks only. New artifacts:
  `pentest/INFRA.md` (infra/topology spec) and per-engagement
  `SCENARIOS.md` test-case checklist (`skills/scenarios.py`).
  Technique libraries are per-target-repo (`<repo_root>/techniques/`).
  Engagement internals (AUTH/GATES/.auth/findings/report formats) are
  unchanged — existing validated.json and decisions.log remain valid;
  only the container directory was renamed.
- **1.3.0** (additive): `blueprints/` store + `skills/blueprint.py`
  distill→seal flow + `SELF/blocks/blueprints.md` (§8.4) — sanitized,
  hash-chained engagement-pattern learning at toolkit level;
  `--suggest` advisory only. Engagement and library formats unchanged.
- **1.4.0** (additive): `skills/serve.py` — read-only stdlib JSON API
  (`/api/*`) plus optional `web/dist` SPA hosting; `web/` — Vite +
  React + TS + Tailwind observer dashboard (engagements, findings,
  scenarios, decisions, techniques, blueprints). Observer only:
  serves artifacts, never writes engagement state, never authorizes.
- **1.5.0** (additive): `scaffold.py` appends an advisory
  "Blueprint hints" section to SCENARIOS.md — top keyword matches
  from `blueprint.py --suggest` scoring over mode + INFRA.md
  vocabulary (`--hint-keywords` to extend). Hints are informational
  only and never authorize anything.
- **1.6.0** (additive): `serve.py` gains `/api/evidence` (capped,
  traversal-safe read of finding evidence artifacts) and
  `/api/events` (SSE stream pushing engagement snapshots on
  decisions.log/SCENARIOS.md/finding-state/halt changes); dashboard
  engagement pages subscribe for live updates and findings gain an
  evidence file viewer. New playbooks: `playbooks/privesc-postex.md`,
  `playbooks/ad-tradecraft.md`. Read-only guarantees unchanged.
- **1.7.0** (additive): `findings.py --add-evidence` gains `--note`
  and now captures the executed command — `E-*.meta` records
  `command`/`argv`/`egress`/`exit_code`/`elapsed_seconds`/`note`
  resolved from the decision's runtool `meta.json`, and each
  evidence bundle gets a `command.txt` (CLI invocation + explanation
  + exit status) alongside the artifact. `serve.py` parses evidence
  `.meta` as JSON (YAML fallback) so `meta.command` reaches the
  dashboard, and normalizes technique `mitre`/`modes` scalars to
  lists (fixes Library page crash on scalar meta fields).
- **1.8.0 — the professional loop spine.** The engagement lifecycle
  becomes a **machine-enforced state machine** (§2), the missing
  methodology engine behind the existing authorization spine:
  - `LOOP.md` loop definition per engagement (§2.1) — phases,
    `phase_classes`, `entry_criteria`, `exit_gates`, `objectives`;
    seeded from `templates/engagement/<mode>/LOOP.md`.
  - `scope.py --action=phase --to <phase>` is the only writer of
    `.auth/state.json` (§2.2); transitions are validated against mode
    phase order, target-phase entry criteria, and exit gates.
    **New exit code 7** for every loop violation (§4.8). `authorize`
    becomes phase-aware **once the loop is armed** (first transition) —
    engagements without `LOOP.md` keep ≤ 1.7.0 semantics.
  - `skills/loop.py` (§2.7) — `--status`, `--coverage`, `--graph`,
    `--objective`; objectives and their statuses live in the
    hash-chained `state.json`; an `achieved` objective must cite a
    finding.
  - **Coverage model** (§2.4): SCENARIOS.md items carry
    `class:`/`phase:`/`standard:` annotations; `loop.py --coverage`
    derives `tested-pass|tested-fail|tested-na|untested` from the
    checklist and `decisions.log`; "what was NOT tested" is now
    data-derived (§7.5).
  - **Objectives + attack path** (§2.5): objective nodes anchored to
    findings, acyclic attack graph from `chain.md` links; the redteam
    objectives matrix is generated, never hand-written.
  - **Retest lifecycle** (§6.7): `findings.py --retest` →
    `fixed`/`re-opened`; validation tiers `suspected|reproduced|
    proven` (§6.4) replace evidence-presence-only verification.
  - **Data-handling governance** (§5.5, §6.8): ROE `data_handling` is
    enforced at evidence attach and report preflight; loot/credential
    material is tracked in `loot/LOOT.manifest` with mandatory
    destruction attestation at CLOSE.
  - Mode packs gain `phases` (plan…retest…report), `phase_classes`,
    and `objectives_required`; `SELF/blocks/loop-contract.md` is added
    (precedence #1 block). New template `LOOP.md` per mode.
  Engagements scaffolded under ≤ 1.7.0 remain valid: a `LOOP.md`
  without an armed `state.json` changes nothing until the operator
  drives the loop.
- **1.9.0 — the asset/change-aware, time-boxed loop** (additive). The
  1.8.0 loop could refuse an illegal action, but it could not see what
  the engagement *discovered* or *changed*, could not machine-check
  that a phase was actually done, and could not bound how long a phase
  ran. 1.9.0 closes those four gaps:
  - **Discovered-asset register + scope-drift guard** (§6.9,
    `skills/assets.py`, `assets/ASSETS.manifest`): recon-discovered
    targets (LB members, redirect/DNS/advertised hosts) are registered
    and *derived*-classified `in-scope|out-of-scope|unknown` against
    `scope.json`; once the register exists the choke point refuses any
    `out-of-scope`/`unknown` target (§4.8) — a target cannot be
    "discovered into scope" — and CLOSE refuses until every drift entry
    is adjudicated.
  - **Tester-introduced-change register + cleanup attestation**
    (§6.10, `skills/changes.py`, `changes/CHANGES.manifest`): every
    modifying action is recorded with a revert plan and a backing
    authorize decision; revert is itself authorized; non-revertable
    changes need principal attestation; the `close` phase's
    `entry_criteria` refuse it while any change is open — machine
    cleanup, not a promise.
  - **Machine exit criteria** (§2.3): `exit_criteria` (keyed by phase)
    are checked before *leaving* a phase, alongside the existing
    `entry_criteria`; new predicates `findings:min-tier=`,
    `min-proven:`, `objectives:all-resolved`, `changes:none-unreverted`,
    `assets:resolved`. The `close` phase (declared per mode) is the
    terminal transition, reachable only from `report`.
  - **Engagement time-boxing** (§2.8): `LOOP.md` `timebox` (seeded from
    the mode pack) sets a per-phase dwell ceiling; state records
    `armed_at`/`phase_entered_at`; an over-budget phase draws the loop
    down to `report` (exit 7 otherwise) and refuses target-touching
    authorizes — a human-written `.auth/timebox/<phase>.extended` is the
    only extension.
  - New `SELF/blocks/asset-change-contract.md` (precedence #2 block,
    §13). Mode packs gain `close` and an optional `timebox` block. New
    suites `tests/test_assets.py`, `tests/test_changes.py`; `test_loop`
    and `test_scope` extended.
  Fully additive: a `LOOP.md` with no `exit_criteria`/`timebox`/`close`,
  and an engagement with no `assets/` or `changes/` directory, behaves
  exactly as under 1.8.0.
- **2.0.0 — the assurance & custody loop.** The 1.9.0 loop knew what the
  engagement *discovered* and *changed*, but not whether its claimed
  impact was *reproducible*, whether remediation was *acted on*,
  whether a technique was *detectable*, or where reuse of a harvested
  *credential* was bound. 2.0.0 closes those four assurance gaps:
  - **Reproduction recipes and the provable tier** (§6.11,
    `findings.py --recipe`/`--replay`, `findings/<F>/repro/`): a
    structured recipe (Preconditions / Steps citing `E-NNN` / Expected)
    plus a hash-chained `replay.jsonl`; `--tier proven` now requires a
    replay with a phase-legal backing decision, so `proven` impact is a
    re-runnable disk fact. New exit predicate `findings:proven-replayable`.
  - **Remediation register and retest linkage** (§6.12,
    `skills/remediation.py`, `remediation/REMEDIATION.manifest`):
    per-finding remediation with owner/due/status; `--retest` links back
    to the register and **flags a regression** when a `fixed`
    remediation retests still-vulnerable (escalated, §9.1). The report's
    remediation roadmap is derived from the register. New exit predicate
    `remediation:none-open`.
  - **Detection/evasion calibration ledger** (§6.13,
    `skills/detection.py`, `detections/DETECTIONS.manifest`):
    per-finding expected/telemetry (+ blue-team observed) calibration,
    each backed by an authorize decision; the redteam/blueteam report
    detection sections are derived from it. New exit predicate
    `detections:all-calibrated`.
  - **Credential custody and scope-bound reuse** (§6.14,
    `skills/creds.py`, `creds/CREDS.manifest`, `scope.py --cred`):
    harvested credentials are registered with a scope-validated
    `binding` (values never stored, hashes only); reuse passes the choke
    point — the §4.8 credential-reuse guard refuses (exit 6) a target
    outside the binding — and CLOSE is blocked while any credential is
    live. Destruction requires an authorized principal (no
    self-attestation). New exit predicate `credentials:none-live`.
  - New `SELF/blocks/assurance-contract.md` (§6.11–§6.13) and
    `credential-custody-contract.md` (§6.14) — precedence #7/#8 blocks
    (§13). New template `templates/finding/recipe.md`; scaffold creates
    `remediation/`, `detections/`, and `creds/` register directories.
    New suites `tests/test_remediation.py`, `tests/test_detection.py`,
    `tests/test_creds.py`; `test_findings`, `test_scope`, and
    `test_reportgen` extended.
  Fully additive: a `LOOP.md` with none of the 2.0.0 predicates, and an
  engagement with no `repro/`, `remediation/`, `detections/`, or
  `creds/` artifact, behaves exactly as under 1.9.0/1.8.0.
- **2.1.0 — the governed-impact & risk loop.** The 2.0.0 loop could
  prove *what was demonstrated* and *custody what was held*, but it did
  not rank the risk it surfaced, did not require a second set of eyes on
  a high-blast action, did not weigh a target's own sensitivity, and
  framed coverage only by *our* test items — not the adversary's
  kill-chain. 2.1.0 closes those four governance gaps:
  - **Risk register and prioritization** (§6.15, `skills/risk.py`,
    `risk/RISK.manifest`): a hash-chained risk register anchored to
    `verified`+ findings (§6.2) or `attested` changes (§6.10); severity
    and priority are *derived* (likelihood×impact, §5.7 weights) and
    cannot be hand-set; acceptance requires an authorized principal
    (no self-acceptance) and closing is gated on the fix. New exit
    predicates `risk:none-open` and `risk:max-accepted=<tier>`.
  - **Dual-control gates and governed impact** (§5.6, §5.7, §4.9,
    `scope.py`): a gate's `requires_human` may name ≥ 2 distinct
    principals (two-person rule) — approval is two disk signatures with
    the same request hash, and a partial approval is a refusal (exit 5);
    a ROE `sensitivity:` block + `blast_radius_ceiling` feed a
    governed-impact guard that weighs target sensitivity × class impact ×
    action breadth and raises the gate requirement — a blast radius above
    the ceiling is refused (exit 5) unless a covering gate is approved.
  - **Target sensitivity and blast radius** (§5.7/§4.9): levels
    `low|moderate|high|critical` with a required `default` (fail closed);
    most-specific declaration wins; breadth (multi-target / CIDR set)
    escalates one tier; the derived `blast` tier is logged on each
    authorized decision and reported (§7.5).
  - **ATT&CK / kill-chain coverage** (§2.9, `loop.py --coverage`): a
    second coverage view derived from the finding (§6.4 `reproduced`+)
    and detection (§6.13) ledgers against a mode pack's optional
    `killchain:` tactic profile, mapped via the vendored
    `SELF/data/mitre-techniques.json`; new exit predicate
    `killchain:>=<pct>` (false, fail closed, when no profile is
    declared).
  - New `SELF/blocks/governed-impact-contract.md` (§5.6–§5.7/§4.9) and
    `risk-contract.md` (§6.15) — precedence #5 and #10 blocks (§13).
    Scaffold creates a `risk/` register directory. New suites
    `tests/test_risk.py`, `tests/test_impact.py`; `test_scope`,
    `test_loop`, `test_roe`, and `test_reportgen` extended.
  Fully additive: a `LOOP.md` with none of the 2.1.0 predicates, an ROE
  with no `sensitivity:` block, single-control gates, and an engagement
  with no `risk/` register behave exactly as under 2.0.0/1.9.0/1.8.0.

---

End of specification.
