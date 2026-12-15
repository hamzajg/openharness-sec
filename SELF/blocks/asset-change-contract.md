# Asset & Change Contract

Authority: `OPENHARNESS-SEC-SPEC.md` §6.9 (discovered-asset register) and
§6.10 (tester-introduced-change register); also §2.3 (`assets:`/
`changes:` exit/entry predicates) and §4.8 (scope-drift guard). This
file is subordinate to the spec.

Implemented by: `skills/assets.py` (discovered-asset register +
scope-drift classification), `skills/changes.py` (change register +
cleanup), consumed by `skills/scope.py` (`authorize` drift/time-box
refusal; `--action=phase` CLOSE guards) and `skills/reportgen.py`
(scope-drift and cleanup report sections).

Precedence: sixth of the block files — it sits after `finding-contract`
and before `report-profiles` (§13). It governs *what the engagement
found* (assets) and *what it changed* (changes), the two book-keeping
ledgers an engagement needs beyond scope, ROE, and findings.

## Principle

An authorized engagement is bounded by *declared* scope, but it
operates on a *discovered* world and it *changes* that world. Two
on-disk, hash-chained registers make both facts auditable:

- **Scope drift is never silent.** A target that was not declared —
  reached through a redirect, a DNS answer, a service advertisement, or
  a load balancer — is a **discovered asset**. It is registered and
  *derived*-classified against `scope.json`; the choke point refuses
  any `out-of-scope`/`unknown` asset, and the engagement cannot close
  until every drift entry is adjudicated by the principal.
- **Every change is reversible or attested.** A target-touching action
  that *modifies* a target is recorded with a revert plan and a backing
  authorize decision; cleanup is itself authorized; and CLOSE refuses
  while any change is open. "We left the target as we found it" is a
  `CHANGES.manifest` fact, not a promise.

Neither register ever authorizes anything. `assets.py` grants no scope;
`changes.py` sanctions no action — recording and reverting are
book-keeping, and every action still passes `scope.py`.

> An engagement that discovers `10.10.9.9` (outside its allow-set) and
> then tries `scope.py --action=authorize --targets 10.10.9.9` must be
> refused (exit 6) until the register entry is adjudicated — a target
> cannot be "discovered into scope."

## Discovered-asset register (`assets/ASSETS.manifest`)

Append-only, hash-chained JSONL, one line per asset:

```
id, first_seen, discovery (decision id), how, target, resolution,
origin (declared|discovered), classification (in-scope|out-of-scope|unknown),
adjudication (pending | in-scope | rejected), prev, self
```

- **Registration is passive and evidence-bound.** `assets.py --discover
  --target <t> --decision <d-NNNN> [--how "..."]` requires a real
  authorize decision id (the run that observed the asset). No decision
  → refused (§4.6 contamination).
- **Classification is derived.** `assets.py --classify` re-checks each
  target against `scope.json` allow/deny, wildcard depth, and
  resolution rules (§3.4): inside → `in-scope`; outside or resolving
  outside → `out-of-scope`; unevaluable → `unknown`. The tester cannot
  hand-mark `in-scope`.
- **Adjudication closes drift.** The principal either widens scope and
  re-validates (§3.2; `--classify` then re-derives `in-scope`) or the
  tester records `assets.py --reject A-NNN --note "..."`. Until then the
  entry is `pending` and `assets:resolved` is false (§2.3).

## Change register (`changes/CHANGES.manifest`)

Append-only, hash-chained JSONL, one line per change:

```
id, introduced, decision (authorize id), target,
kind (account|file|config|persistence|data|other),
description, revert_plan, state (open|reverted|attested|withdrawn),
revert_decision, prev, self
```

- **Recording requires a modifying decision.** `changes.py --record
  --target <t> --kind <k> --decision <d-NNNN> --revert-plan "..."` is
  refused unless the decision is a real authorize decision of class
  `exploit`/`postex` against that target (§4.6 otherwise).
- **Revert plan is mandatory.** No `--revert-plan` → refusal; an
  irreversible-intent change must declare `--non-revertable`
  (kind `persistence`/`data`), forcing attestation at close.
- **Revert is authorized.** `changes.py --revert C-NNN --decision
  <d-NNNN>` requires an authorize decision of a class legal in the
  current phase (§2.2) — cleanup is target-touching.
- **Non-revertable changes need a principal.** `changes.py --attest
  C-NNN --by "<name>" --reason "..."` validates the approver against the
  AUTH.md/GATES.md principal set and refuses agent self-attestation; an
  attested change is a residual/known-risk item in the report (§7.5).
  `--withdraw` retracts a change that did not occur, with a reason.

## Enforcement and CLOSE

- `scope.py authorize` refuses (exit 6) a target the register holds as
  `out-of-scope`/`unknown` and unadjudicated (§4.8).
- The `close` phase's `entry_criteria` include `changes:none-unreverted`
  and `assets:resolved` (§2.1/§2.3): `report → close` exits 7 until every
  change is closed (`reverted`/`attested`/`withdrawn`) and every drift
  entry is adjudicated.
- `reportgen.py` refuses to emit a report with an `open` change or an
  unadjudicated drift entry (§7.5).
- A discovered `out-of-scope` asset is a mandatory escalation (§9.1):
  the agent halts and notifies the principal before any further
  target-touching action.

## Criticality

- The registers are ledgers, never authorizers. They can only cause the
  choke point to refuse *more*, never permit more.
- Absent a register (no `ASSETS.manifest`/`CHANGES.manifest`), the
  legacy behavior applies unchanged — the guards activate the moment a
  register exists.
- Entries are never deleted: adjudication, revert, attestation, and
  withdrawal all append; the hash chain records the full history.
- Tamper detection is identical to the other hash-chained artifacts: a
  `self` mismatch refuses all register operations.
