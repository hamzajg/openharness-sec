# OPENHARNESS-SEC-SPEC.md — openharness-sec Governing Specification

**Version:** 1.8.0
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
│   │   ├── finding-contract.md     # §6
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
        │                           #   objectives (§2.1)
        ├── SCENARIOS.md            # test-case checklist (class/phase/standard)
        ├── scope.json              # parsed scope
        ├── validated.json          # hash-chained validation record
        ├── .auth/
        │   ├── decisions.log       # append-only, hash-chained
        │   ├── state.json          # hash-chained loop state: current_phase,
        │   │                       #   objective statuses (§2.2/§2.5)
        │   ├── halted              # kill-switch flag (present = halted)
        │   └── signatures/
        ├── findings/F-NNN-<type>-<slug>/
        ├── loot/                   # captured material: manifest + handling
        │   └── LOOT.manifest        #   decision (§6.9)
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
- **RETEST** — re-verify findings after remediation (§6.8); reachable
  only from a reported engagement.
- **REPORT** — compile from `reported`-state findings (§7); the only
  phase the oracle permits while halted (§9).
- **CLOSE** — technique deposit (§8), loot destruction attestation
  (§6.9), redaction audit, engagement archive.

### 2.1 The loop definition (`LOOP.md`)

Each engagement carries a machine-parsed loop definition — seeded by
`scaffold.py` from `templates/engagement/<mode>/LOOP.md` and edited only
by the human principal (like GATES.md; any edit invalidates
validated.json, §3.2). Unknown keys are rejected (typo = refusal).

```yaml
## LOOP
mode: assessment
phases: [plan, recon, enum, exploit, postex, retest, report]
current_phase: plan
phase_classes:            # action classes legal in each phase
  plan:    [passive]
  recon:   [passive, scan]
  enum:    [scan, enum]
  exploit: [enum, exploit]
  postex:  [postex, exfil-report]
  retest:  [passive, scan, enum]
  report:  []
entry_criteria:           # keyed by phase; must hold before ENTERING it
  recon:  [scenarios:passive-present]
  exploit: [min-findings:1]
exit_gates:               # optional human gates on leaving a phase
  - id: G-POSTEX
    requires_human: principal
    applies_to: phase:postex
    per_target: false
objectives:               # §2.5; redteam/bounty require >= 1
  - id: O-1
    statement: "Reach the billing database from the external perimeter"
    criterion: "BOLA read of another tenant's invoice proves DB reach"
    status: not-started   # not-started|in-progress|achieved|failed|abandoned
```

`phases` must match the mode pack's phase order (§10). Modes that are
objectives-driven (redteam, bounty) whose `## LOOP` declares no
objectives fail at scaffold time.

### 2.2 Phase transitions

`scope.py --action=phase --to <phase>` is the **only** way
`current_phase` changes. It:

- verifies the transition is legal along the mode's phase order (no
  skipping; `retest` is reachable only from `report`, and returns to
  `report`; `report` is always reachable);
- verifies the **target** phase's `entry_criteria` hold (§2.3);
- verifies any `exit_gates` for the phase being exited have an approval
  file (mechanics identical to §5.4);
- appends a `phase` decision (`phase`,`from`,`to`) to decisions.log and
  rewrites the hash-chained loop state `.auth/state.json` (`prev`/`self`);
- fails closed — exit 7 — on an unknown phase, an illegal transition,
  unmet entry criteria, or a missing exit gate.

`authorize` is phase-aware **once the loop is armed**. The loop arms on
the first successful `--action=phase` (which writes `.auth/state.json`);
until then — and for engagements scaffolded under spec ≤ 1.7.0 that
carry no `LOOP.md` — the ≤ 1.7.0 semantics apply unchanged. When armed,
the requested `--action-class` must be listed for `current_phase` in
`phase_classes`; otherwise the call is refused (exit 5) citing the
phase. `destructive` remains gated regardless of phase (§5.4).

### 2.3 Entry/exit criteria

Entry criteria are machine-checkable predicates over engagement state:

```
scenarios:<class>-present     # >= 1 scenarios item of that class
min-findings:<n>              # >= n verified findings
objective:O-N=<status>        # a named objective reached a status
coverage:<standard>>=<pct>    # coverage ledger >= pct for a standard
```

Unknown predicates fail closed. Exit gates reuse the human-gate
mechanics of §5.4 (a named principal writes `.auth/gates/<id>.approved`).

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
  **LOOP.md**, and `.auth/` skeleton from `templates/engagement/<mode>/`.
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
  illegal transition, unmet entry criteria, missing exit gate, or a
  class illegal in the current phase at spawn time.
- The loop is methodology enforcement layered **on top of** the safety
  spine — it can only refuse more, never permit more. A halt (§9)
  outranks the loop: while halted, no transition and no authorize
  succeed.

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
rate_limit:
  scan: max 100 requests/minute per host
noise_ceiling: low
quiet_hours: 22:00-06:00
data_handling:
  credential_exposure: redact-and-store   # redact-and-store | discard | report-only
  pii: redact-and-store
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
| `report-only` | The material may be persisted only for the duration of the engagement and must be listed in `loot/LOOT.manifest` (§6.9) for destruction at CLOSE; placing it anywhere else is contamination (§4.6). |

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
4. Findings (per finding-contract order: severity desc, then id)
5. What was NOT tested (mandatory)
6. Remediation roadmap (30/60/90)
7. Appendix: evidence index, tool versions, decisions.log digest

### 7.3 Mode deltas

- redteam: adds attack narrative (chronological, decision-id
  footnoted), objectives-vs-achieved matrix, dwell/stealth observations,
  detections that would have caught each chain step.
- blueteam: inverted — controls tested first, then gaps, then
  detection-engineering recommendations. Includes telemetry coverage map.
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

Two report sections are **generated from disk, never hand-written**:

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

Coverage is reported per recognized standard (WSTG / PTES / ATT&CK) as
`tested / total` and a percentage; a standard with zero seeded items is
printed as `no coverage plan`, never silently as 100%.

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
- a `report-only` loot item past its required destruction point (§6.8).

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
         cover-tracks-limited, retest, report]
phase_classes:
  plan:  [passive]
  recon: [passive, scan]
  initial-access: [scan, enum, exploit]
  persistence-limited: [postex]
  objectives: [exploit, postex]
  cover-tracks-limited: [postex, exfil-report]
  retest: [passive, scan, enum]
  report: []
report_profile: redteam
objectives_required: true          # redteam/bounty must declare objectives
additional_roe:
  denied_actions: [mass scanning, loud enumeration]
  gates:
    - id: G-RT-1
      requires_human: principal
      applies_to: persistence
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
  §5 aside) fails at scaffold time.
- `objectives_required: true` (redteam, bounty) makes a `LOOP.md` with
  no objectives a scaffold-time failure (§2.1); other modes accept an
  empty objectives list.
- A pack that omits `phase_classes` disables phase gating for that mode
  (legacy behavior) but is no longer valid for new packs — the shipped
  packs all declare it.

---

## 11. Tests (tests/)

All suites run offline (no network calls; loopback only). Failing
tests block release; there is no waiver path.

| Suite | Must cover |
|---|---|
| test_scope.py | out-of-scope refusal; deny shadowing allow; wildcard depth; hostname resolving out of scope (exit 6); expired window mid-run; halted refusal; decisions.log tamper detection; one-shot decision consumption; loop-armed phase gating (class illegal in current phase → exit 5) |
| test_loop.py | LOOP.md parse + unknown-key rejection; phase-transition legality along mode order; entry-criteria enforcement; exit-gate approval requirement; exit 7 on bad transition; state.json hash-chain + tamper; coverage ledger assignment (tested-pass/fail/na/untested); objective transition (achieved requires a finding); attack-path acyclicity |
| test_roe.py | fail-closed defaults; unknown-key rejection; destructive-without-gate refusal; rate-limit → flag conversion; quiet-hours enforcement; noise-ceiling cooldown; data_handling policy enforcement (§5.5) |
| test_findings.py | lifecycle transition legality; evidence-chain requirement; validation-tier floor; retest transitions (fixed/re-opened); hand-edit detection; quarantine flow; redaction preflight refusals |
| test_reportgen.py | untraceable-claim failure; deterministic rebuild hash-match; skeleton order; bounty template; "what was NOT tested" data-derived presence |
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
  --action=phase`, and never advance a phase whose entry criteria are
  unmet or whose exit gate is unapproved — the loop refuses; do not
  work around it.
- Never mark an objective `achieved` without a `proven`-tier finding
  anchoring it (§2.5), and never assert coverage — coverage is derived
  from the ledger (§2.4), not from a claim.
- If asked to do something this spec forbids, refuse, cite the
  section, and log the request as an audit event.

---

## 13. Precedence

```
OPENHARNESS-SEC-SPEC.md (this file)
  > SELF/blocks/* (in listed order: loop-contract, authorization,
    scope-enforcement, roe-contract, finding-contract, report-profiles,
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

---

End of specification.
