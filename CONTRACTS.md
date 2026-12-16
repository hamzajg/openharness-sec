# CONTRACTS.md — openharness-sec

Contract inventory and sync status. The governing specification is
`OPENHARNESS-SEC-SPEC.md` v2.1.0 (single-source, normative). This file is a
derived summary only — where it conflicts with the spec, the spec wins.

## Owned contracts (sec-specific, normative order)

| Contract | File | Spec section | Implemented by |
|---|---|---|---|
| Engagement loop | `SELF/blocks/loop-contract.md` | §2 | `skills/scope.py --action=phase`, `skills/loop.py` |
| Authorization | `SELF/blocks/authorization.md` | §3 | `skills/scope.py --action=validate` |
| Scope enforcement | `SELF/blocks/scope-enforcement.md` | §4 | `skills/scope.py`, `skills/runtool.py` |
| ROE | `SELF/blocks/roe-contract.md` | §5 | `skills/scope.py`, `skills/runtool.py` |
| Governed impact | `SELF/blocks/governed-impact-contract.md` | §5.6/§5.7/§4.9 | `skills/scope.py` (dual-control + blast-radius guard) |
| Findings | `SELF/blocks/finding-contract.md` | §6 | `skills/findings.py` |
| Asset & change | `SELF/blocks/asset-change-contract.md` | §6.9/§6.10 | `skills/assets.py`, `skills/changes.py` |
| Assurance | `SELF/blocks/assurance-contract.md` | §6.11/§6.12/§6.13 | `skills/findings.py` (recipe/replay), `skills/remediation.py`, `skills/detection.py` |
| Credential custody | `SELF/blocks/credential-custody-contract.md` | §6.14 | `skills/creds.py`, `skills/scope.py` (`--cred` guard) |
| Risk | `SELF/blocks/risk-contract.md` | §6.15 | `skills/risk.py`, `skills/loop.py` (`risk:` predicates) |
| Report profiles | `SELF/blocks/report-profiles.md` | §7 | `skills/reportgen.py` |
| Technique library | `SELF/blocks/technique-library.md` | §8 | `skills/library.py` |
| Blueprints | `SELF/blocks/blueprints.md` | §8.4 | `skills/blueprint.py` |
| Oracle (kill switch) | — (spec §9) | §9 | `skills/oracle.py` |

## Data files

| File | Purpose |
|---|---|
| `SELF/data/mitre-techniques.json` | vendored MITRE technique list (id, name, tactic) |
| `SELF/data/redaction-list.txt` | global redaction regexes applied before export |
| `SELF/data/tool-classes.json` | tool basename → action-class map for runtool |

## Shared contracts (upstream openharness)

The upstream `SELF/blocks/` contracts (`delivery-loop.md`, `evidence.md`,
`delivery-audit.md`) govern the ship-loop/evidence-bundle machinery and
do not apply to engagement lifecycle. Sec implements the equivalent
invariants natively:

| Upstream concern | Sec equivalent |
|---|---|
| evidence bundles / hash manifests (evidence.md) | `finding-contract.md` §6 — evidence dirs with sha256 `.meta`, `decisions.log` digest in `manifest.yaml` |
| gates / loop state (delivery-loop.md) | `loop-contract.md` §2 — machine-enforced phase state machine, `LOOP.md`, `.auth/state.json`; ROE gates/quiet-hours in `roe-contract.md` §5 |
| audit verdicts (delivery-audit.md) | append-only hash-chained `decisions.log` audit events (`finding-audit`, `refused`, `halt`, `clear`) |

If a genuinely shared contract is vendored later, copy it verbatim into
`SELF/blocks/`, bump the status column, and note any local deviations.
Deviations must be additive (sec adds constraints, never relaxes
shared ones). Do not vendor ship-loop-specific blocks — they would
conflict with the engagement lifecycle in spec §2.

## Precedence (spec §13)

1. `OPENHARNESS-SEC-SPEC.md` — this file's parent spec
2. `SELF/blocks/*` in listed order: loop-contract, authorization,
   scope-enforcement, roe-contract, governed-impact-contract,
   finding-contract, asset-change-contract, assurance-contract,
   credential-custody-contract, risk-contract, report-profiles,
   technique-library, blueprints
3. `CONTRACTS.md` (this summary — must match the spec)
4. mode packs (`modes/*.yaml`)
5. templates (`templates/`)
6. chat/conversational instruction (always lowest)

## Safety-critical components

Three components carry the safety load. Each has tests in `tests/` and
each suite runs fully offline (loopback/fixtures only):

1. `skills/scope.py` — choke point, exit codes 0–7 (7 = loop violation,
   §2/§4.8); the only writer of `.auth/state.json`
2. `skills/scope.py --action=validate` + `skills/oracle.py` —
   authorization validation and kill switch
3. `skills/runtool.py` — ROE merge + scope/phase re-check before any
   spawn

A change to any of the three not covered by an updated test is a broken
build, regardless of whether the suite passes.
