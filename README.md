# openharness-sec

**openharness-sec — Offensive Security Engagement Framework**

A file-contracted, tool-enforced framework for running authorized
offensive security engagements: penetration tests, red team operations,
security assessments, bug bounty hunting, blue team validation, and CTF
work. Every action the agent takes against a target is gated by an
on-disk authorization chain — nothing happens on a verbal say-so.

---

## What this is

This toolkit is built around one governing principle:

> **No tool touches a target without a validated, hash-chained
> authorization record on disk.**

The agent's judgment, memory, and conversational intent are explicitly
NOT part of the authorization chain. Only `scope.json` +
`validated.json` + the hash-chained `decisions.log` decide what is
permitted.

Everything else in this toolkit exists to serve that principle:

- **Scope enforcement** is the single choke point. Every phase
  transition, every tool invocation, every escalation passes through
  `scope.py` first.
- **ROE (Rules of Engagement)** are machine-parsed from GATES.md.
  Absence of a rule means "denied," never "permitted."
- **Findings are directories**, not chat claims. A report is compiled
  from what exists on disk, with full evidence traceability.
- **Knowledge is deposited**, not discarded. Every engagement feeds
  sanitized, hash-chained technique entries back into the library.

---

## Repository layout

```
.
├── README.md                        # this file
├── CONTRACTS.md                     # governing contract, precedence order
├── SELF/
│   ├── blocks/                      # authority documents (the law)
│   │   ├── authorization.md         # who may authorize, what evidence is required
│   │   ├── scope-enforcement.md     # the choke point: scope.py spec
│   │   ├── roe-contract.md          # rules of engagement grammar + defaults
│   │   ├── finding-contract.md      # findings as directories, lifecycle, scoring
│   │   ├── loop-contract.md         # LOOP.md grammar, exit criteria, timebox
│   │   ├── asset-change-contract.md # asset register + scope drift, change cleanup
│   │   ├── report-profiles.md       # per-mode report compilation rules
│   │   ├── technique-library.md     # knowledge deposit + reuse contract
│   │   └── blueprints.md            # engagement-pattern learning contract (§8.4)
│   └── data/
│       ├── mitre-techniques.json    # vendored MITRE technique list
│       └── redaction-list.txt       # global redaction patterns
├── skills/
│   ├── scaffold.py                  # engagement scaffolding
│   ├── scope.py                     # THE CHOKE POINT — validate/authorize/phase/audit
│   ├── runtool.py                   # tool execution wrapper (rate-limits, budget)
│   ├── findings.py                  # finding lifecycle + CVSS + redaction
│   ├── reportgen.py                 # report compilation from findings
│   ├── library.py                   # technique library ingest/suggest/export
│   ├── blueprint.py                 # engagement blueprints: distill/seal/suggest
│   ├── scenarios.py                 # SCENARIOS.md checklist tracking
│   ├── loop.py                      # objectives, coverage ledger, attack path
│   ├── assets.py                    # discovered-asset register + scope drift
│   ├── changes.py                   # tester-introduced-change register + cleanup
│   ├── serve.py                     # read-only JSON API + SPA host (:7338)
│   └── oracle.py                    # halt/clear kill switch
├── templates/
│   ├── engagement/                  # scaffolding templates per mode
│   ├── bounty/                      # platform-specific report templates
│   └── report/                      # report skeletons per mode
├── modes/                           # mode packs (assessment, redteam, bounty, ctf, blueteam)
├── tradecraft/                      # egress configs + evasion catalog
├── playbooks/                       # phased methodologies (recon-osint, privesc-postex, ad-tradecraft)
├── techniques/                      # toolkit-local technique library (T-<cat>-<nnn>/)
├── blueprints/                      # B-NNN engagement-pattern entries + manifest
├── web/                             # observer dashboard (Vite + React + TS + Tailwind)
└── tests/                           # offline test suites
```

This repo holds **definitions, specs, and building blocks only**.
Pentest working artifacts live in the target repo under `sources/`
(or any `--repo-root`):

```
sources/<repo>/                  # e.g. sources/example-lab/
├── docker-compose.yml           # infra (operator-managed)
├── techniques/                  # per-repo technique library
│   └── LIBRARY.manifest
└── pentest/
    ├── INFRA.md                 # infra/topology spec
    └── <name>/                  # per-engagement working dir
        ├── AUTH.md              # authorization document
        ├── GATES.md             # gates + ROE section
        ├── LOOP.md              # objective/coverage loop spec + timebox
        ├── SCENARIOS.md         # test-case checklist
        ├── scope.json           # parsed scope
        ├── validated.json       # hash-chained validation record
        ├── .auth/               # signatures, decisions.log, halted
        ├── assets/              # ASSETS.manifest — discovered assets + drift
        ├── changes/             # CHANGES.manifest — introduced-change register
        ├── findings/            # F-NNN-<type>-<slug>/ directories
        └── report/              # compiled output + manifest.yaml
```

---

## The authorization chain

Nothing is permitted until this chain is intact, in order:

```
AUTH.md written by the human principal
↓
scope.py --action=validate
→ parses AUTH.md into scope.json (allow/deny, identities, windows)
→ verifies signatures + named human + non-expired window
→ produces validated.json (hash-chained to scope.json)
↓
scope.py --action=authorize --targets ... --action-class ...
→ checks target ∈ (allow − deny), window open, ROE permits class
→ records decision in .auth/decisions.log (append-only, hash-chained)
→ returns decision_id
↓
runtool.py --decision -- ...
→ re-checks validated.json immediately before spawn
→ converts ROE rate limits into tool flags
→ enforces wall-clock budget + rate ceiling itself
↓
findings.py / reportgen.py / library.py
→ consume decision_ids, enforce evidence chains, redaction, compile
```

At every link: **fail closed**. Missing file, expired window, denied
class, halted flag, malformed line — exit non-zero, no tool runs, sockets
closed.

---

## Quick start

### 1. Scaffold an engagement (inside a target repo)

```bash
python skills/scaffold.py --name acme-pt-2025 --mode assessment \
    --repo-root sources/acme-target
```

Creates `sources/acme-target/pentest/acme-pt-2025/` with AUTH.md,
GATES.md, ROE section, and SCENARIOS.md templates — plus seeds
`pentest/INFRA.md` and `techniques/LIBRARY.manifest` in the target
repo on first use. Fill in AUTH.md (agent drafts, human signs) and
GATES.md before validating. Every subsequent skill call needs the
same `--repo-root sources/acme-target` (omitted below for brevity).

### 2. Validate authorization

```bash
python skills/scope.py --engagement acme-pt-2025 --action=validate
```

Requires: signed/acknowledged AUTH.md, named human principal, non-expired
authorization window. Produces validated.json. Exit 0 = authorized to
proceed; exit 2 = scope parse failure; exit 3 = authorization invalid.

### 3. Check before acting

```bash
python skills/scope.py --engagement acme-pt-2025 \
    --action=authorize --targets 10.10.3.21 --action-class scan
```

Returns a decision_id on success. Every tool run needs one.

### 4. Run tools

```bash
python skills/runtool.py --engagement acme-pt-2025 \
    --decision d-0007 -- nmap --top-ports 1000 10.10.3.21
```

Rate limits, budgets, and window checks are applied by the wrapper — the
tool is never trusted to self-limit.

### 4a. Egress (Tor / proxychains)

Egress is authorized per-decision, not improvised:

```bash
# AUTH.md must list it: source: { egress: [direct, tor] }
python skills/scope.py --engagement acme-pt-2025 \
    --action=authorize --targets 10.10.3.21 --action-class scan \
    --tool nmap --egress tor
python skills/runtool.py --engagement acme-pt-2025 \
    --decision d-0008 -- nmap -sT -Pn --top-ports 100 10.10.3.21
# runtool injects: proxychains4 -f tradecraft/proxychains-tor.conf nmap ...
```

Manual `proxychains4`/`torsocks` in argv is refused — runtool owns the
wrapper so the executed path is exactly what was authorized. See
`tradecraft/egress.md` (setup + per-tool compatibility) and
`tradecraft/evasion.md` (tactics catalog). Playbooks:
`playbooks/recon-osint.md` (IppSec-style phased recon),
`playbooks/privesc-postex.md` (foothold → privesc → lateral, ROE/gate
mapping), `playbooks/ad-tradecraft.md` (BloodHound paths, roasting,
delegation, tier-0 proof).

### 5. Record findings

```bash
python skills/findings.py --engagement acme-pt-2025 --new \
    --type vuln --severity high
```

Promote through draft → verified → reported via findings.py only.
Hand-edits to lifecycle state are detected and rejected.

### 6. Compile the report

```bash
python skills/reportgen.py --engagement acme-pt-2025 --mode assessment
```

Reads reported-state findings only. Untraceable claims are hard
failures. Output hash recorded in report/manifest.yaml.

### 7. Deposit techniques (engagement close)

```bash
python skills/library.py --ingest acme-pt-2025 \
    --repo-root sources/acme-target
```

Sanitizes, hash-chains, and appends technique entries to the target
repo's own `techniques/` library. Entries missing ## Signals
(blue-team perspective) are refused.

### 8. Distill a blueprint (toolkit learning layer)

```bash
python skills/blueprint.py --distill --engagement acme-pt-2025 \
    --repo-root sources/acme-target
# ... write the narrative sections in blueprints/B-NNN-<slug>/ ...
python skills/blueprint.py --seal B-NNN
```

Blueprints are sanitized, hash-chained reflections of engagement
*patterns* — approach, what worked, dead ends, detection notes —
generalized enough to transfer across targets. `--seal` refuses TODO
sections and any residual target-specific material (IPs, scope hosts,
repo/engagement identifiers, secrets); the draft-only token blocklist
is deleted on seal. `--suggest <keywords>` ranks blueprints
advisory-only — it never authorizes anything. `scaffold.py` seeds an
advisory "Blueprint hints" section into SCENARIOS.md at engagement
creation (keywords from mode + `pentest/INFRA.md` vocabulary, extend
with `--hint-keywords`), so planning starts from distilled patterns.

### Scenario tracking

`pentest/<name>/SCENARIOS.md` is the seeded test-case checklist
(OWASP Top 10 coverage for assessment, objective chains for redteam,
etc.). Track progress:

```bash
python skills/scenarios.py --engagement acme-pt-2025 \
    --repo-root sources/acme-target --status
python skills/scenarios.py --engagement acme-pt-2025 \
    --repo-root sources/acme-target --check S-06 \
    --finding F-001-vuln-sqli
```

Unchecked items at report time belong in "What was NOT tested".

### Dashboard (observer)

`skills/serve.py` exposes a read-only JSON API over the on-disk
artifacts and, when `web/dist` exists, hosts the built SPA:

```bash
python skills/serve.py            # http://127.0.0.1:7338
cd web && npm install && npm run dev   # vite dev server, proxies /api
```

Pages: Overview, Engagements (scope/decisions/scenarios/report —
live via `/api/events` SSE whenever decisions.log, SCENARIOS.md,
finding states or the halt flag change on disk), Findings (markdown
+ evidence chains + CVSS + per-file evidence viewer via
`/api/evidence`), Library (per-repo + toolkit techniques), Blueprints
(list + keyword suggest). The observer never writes engagement
state and never authorizes — every mutating action still goes
through the skills.

---

## Kill switch

Immediate halt of all target-touching activity:

```bash
python skills/oracle.py --action=halt --reason "operator request"
```

Writes `.auth/halted`. Every subsequent scope.py call exits 1;
runtool.py refuses to spawn; the oracle refuses every phase transition
except REPORT (evidence packaging/redaction remain safe).
Clearance requires a named human recorded in AUTH.md or GATES.md:

```bash
python skills/oracle.py --action=clear --approved-by "A. Operator"
```

The agent cannot clear its own halt.

---

## Modes

| Mode | Focus | Report length | Notes |
|---|---|---|---|
| assessment | breadth, remediation-forward | 10–20 pp | includes "what was NOT tested" |
| redteam | objectives, chains, dwell | 15–30 pp | attack narrative mandatory |
| blueteam | control validation, detection gaps | 10–25 pp | inverted structure |
| bounty | individual vulns for platform triage | per program | severity = "requested rating" |
| ctf | optimization, artifact chain | unconstrained | feeds technique-library |

Mode packs (`modes/`) supply phase ordering, report profile, and
additional ROE constraints — they cannot loosen anything set by
CONTRACTS.md or the authority blocks.

---

## Precedence order

When documents conflict, the higher-precedence document wins:

```
OPENHARNESS-SEC-SPEC.md
  > SELF/blocks/* (authorization → scope-enforcement → roe-contract
    → finding-contract → report-profiles → technique-library
    → blueprints)
  > CONTRACTS.md (summary — must match the spec)
  > mode packs
  > templates
  > chat/conversational instruction (always lowest)
```

No mode pack, template, or conversational instruction can override a
higher-precedence block. If a lower document claims otherwise, the lower
document is wrong.

---

## Exit codes (scope.py)

| Code | Meaning |
|---|---|
| 0 | allowed |
| 1 | halted / no validated.json / revoked — refuse |
| 2 | target out of scope / parse failure |
| 3 | authorization invalid (signature, window, missing principal) |
| 4 | authorization window closed (time-based) |
| 5 | action/class denied by ROE or missing human gate |
| 6 | DNS rebinding / ambiguous resolution detected |

---

## Tests

All test suites run offline. A failing test blocks release — no waiver
path exists.

```bash
python3 -m pytest tests/ -q
```

| Suite | Covers |
|---|---|
| test_scope.py | choke point: out-of-scope refusal, deny shadowing, wildcard depth, rebinding, halt, append-only decisions.log, scope-drift refusal, timebox refusal |
| test_loop.py | LOOP.md grammar, objective/coverage ledger, exit criteria, close phase, phase/timebox stamps |
| test_assets.py | discovered-asset register, derived drift classification, adjudication, choke-point consumption |
| test_changes.py | introduced-change register, revert plan, attestation, CLOSE cleanup refusal |
| test_roe.py | ROE grammar, fail-closed defaults, gate lines, rate conversion, noise ceiling |
| test_findings.py | lifecycle transitions, evidence chain, redaction preflight, CVSS snapshots |
| test_reportgen.py | traceability, skeleton order, redaction residual, rebuild hash-match |
| test_library.py | ingest lint, hash chain integrity, sanitization, reuse counters |
| test_egress.py | egress allowlist, proxychains injection, wrapper refusal |
| test_scenarios.py | SCENARIOS.md checklist, pentest/ + workspace seeding |
| test_blueprints.py | distill/seal sanitization gate, hash chain, advisory suggest |

---

## Safety posture summary

Fail closed everywhere. Absence of a rule = denial.
Files over memory. Nothing is authorized by what the agent "knows"
— only by what is on disk and hash-chained.
One choke point. Scope enforcement is unavoidable; library
suggestions, templates, and mode packs cannot bypass it.
Evidence without authorization is contamination. Triggers audit
review, not silent inclusion.
Destructive actions require a named human, per target, in writing.
Never blanket-allowed.
Every offensive technique entry ships with detection guidance.
Reports are compiled, not written. Every claim traces to a finding,
decision, or tool run.

---

## License & disclaimer

This toolkit is for authorized engagements only. Use requires a
valid, signed AUTH.md for every target you touch. Unauthorized use
against systems you do not own or lack written permission to test is
illegal in most jurisdictions. The framework's enforcement mechanisms are
designed to make unauthorized use fail loudly — but responsibility for
compliance remains with the operator.

Governing spec: `OPENHARNESS-SEC-SPEC.md` v2.1.0 — normative; where any other
document conflicts, the spec wins. See `CONTRACTS.md` for the derived
contract summary and `AGENTS.md` for build/test commands.
