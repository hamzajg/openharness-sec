# Risk Contract

Authority: `OPENHARNESS-SEC-SPEC.md` §6.15 (risk register and
prioritization); also §2.3 (`risk:` exit/entry predicates), §5.7 (the
severity weights), §6.10 (attested changes), and §6.12 (remediation
linkage). This file is subordinate to the spec.

Implemented by: `skills/risk.py` (risk register + prioritization),
consumed by `skills/loop.py` (`risk:` predicates), `skills/scope.py`
(`--action=phase` CLOSE guard), and `skills/reportgen.py` (risk report
section).

Precedence: tenth of the block files — it sits after
`credential-custody-contract` and before `report-profiles` (§13). It
governs what the engagement *ranks* and what residual risk the principal
*accepts*.

## Principle

A finding states what is broken; a risk register states what matters
most and what the principal has chosen to live with. 2.1.0 records it as
a derived, anchored ledger:

- **A risk is anchored, never invented.** Every entry anchors to a
  `verified`+ finding (§6.2) or an `attested` change (§6.10) — a risk
  floats on an adjudicated artifact, not an opinion.
- **Severity and priority are derived.** `severity = tier(likelihood ×
  impact)` using the §5.7 weights; `priority` follows severity
  (critical→P1, high→P2, moderate→P3, low→P4). Neither is hand-set — a
  claim of "low risk" without the inputs is exactly the assertion the
  register forbids.
- **Acceptance is a principal act.** A risk is `accepted` only when a
  named authorized principal signs it; an agent self-acceptance is
  refused. Closing is gated on the fix (§6.12).

`risk.py` never authorizes anything. It records and derives; the choke
point and loop refuse *more* on the strength of the register.

> An engagement with an `open` `P1` risk cannot leave `report` when its
> `exit_criteria` include `risk:max-accepted=high`, and cannot reach
> `close` while `risk:none-open` is unmet — a residual risk is either
> mitigated, closed, or explicitly accepted by the principal.

## Risk register (`risk/RISK.manifest`)

Append-only, hash-chained JSONL, one line per risk:

```
id (X-NNN), finding (F-NNN) and/or change (C-NNN),
likelihood (low|moderate|high), impact (low|moderate|high|critical),
severity (derived: low|moderate|high|critical), priority (derived: P1..P4),
status (open|treating|accepted|mitigated|closed),
owner (optional),
treatment (remediate|mitigate|accept|transfer|avoid),
note, ts, prev, self
```

## Rules

- **Anchoring.** `risk.py --add --likelihood <l> --impact <i>
  (--finding F-NNN | --change C-NNN) [--owner ...] [--treatment ...]
  [--note ...]` is refused (exit 2) unless the finding exists at
  `verified`+ (§6.2) or the change exists and is `attested` (§6.10).
- **Derived fields.** `severity` and `priority` are computed by the
  skill — the tester cannot pass them.
- **Resolution.**
  - `risk.py --treat X-NNN --treatment <t>` records the chosen treatment.
  - `risk.py --accept X-NNN --by "<name>" --reason "..."` marks a risk
    `accepted`, validating the approver against the AUTH.md/GATES.md
    principal set (§5.4); agent self-acceptance is refused.
  - `risk.py --close X-NNN` marks a risk `mitigated`/`closed` only when
    the anchored finding's remediation register (§6.12) is resolved for
    it — a risk cannot close ahead of the fix.
- **CLOSE.** The `risk:none-open` exit predicate (§2.3) is true only when
  every line is `accepted|mitigated|closed`. The
  `risk:max-accepted=<tier>` predicate is true only when no `accepted`
  risk has a `severity` above `<tier>` — accepted risk is capped by a
  severity ceiling and anything higher must be mitigated or closed. Both
  fail closed on an unknown tier.
- `risk.py --status` prints the register grouped by priority with
  open/accepted counts; `risk.py` never authorizes.

## Enforcement and CLOSE

- The `close` phase's `entry_criteria` include `risk:none-open`
  (§2.1/§2.3): `report → close` exits 7 until every risk is resolved or
  accepted. A `report` `exit_criteria` may include
  `risk:max-accepted=<tier>` to cap accepted severity.
- `reportgen.py` emits the priority-ranked risk section and the
  accepted/residual-risk items, and refuses to emit a report with an
  `open` risk (§7.5).
- An `accepted` `critical`/`high` risk is a residual/known-risk item the
  principal owns; it is surfaced, never hidden.

## Criticality

- The register is a ledger, never an authorizer. It can only cause the
  loop/choke point to refuse *more*, never permit more.
- Absent `risk/RISK.manifest`, no risk check applies (legacy engagements
  and engagements that registered no risk).
- Entries are never deleted: treat/accept/close append; the hash chain
  records the full history. Tamper detection is identical to the other
  hash-chained artifacts: a `self` mismatch refuses all register
  operations.
