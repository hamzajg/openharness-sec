# Governed Impact Contract

Authority: `OPENHARNESS-SEC-SPEC.md` §5.6 (dual-control gates), §5.7
(target sensitivity and blast radius), and §4.9 (the governed-impact
guard at the choke point); also §5.1 (ROE grammar) and §2.3. This file
is subordinate to the spec.

Implemented by: `skills/scope.py` (`authorize` dual-control gate check
and governed-impact refusal; `--action=phase` exit gates) and
`skills/reportgen.py` (impact-governance report section); ROE parsing in
`skills/_common.py` (`validate_roe_dict`).

Precedence: fifth of the block files — it sits after `roe-contract` and
before `finding-contract` (§13). It governs *how much an action may do*:
which actions need a second set of eyes, and how a target's own
sensitivity constrains the blast an action may have.

## Principle

Scope answers *whether* a target may be touched. This contract answers
*how hard*. Two controls make the answer a disk fact rather than an
operator's judgment:

- **Two-person rule for high-consequence actions.** A gate may require
  two *distinct* authorized persons; approval is two independent disk
  signatures, and one signature on a two-person gate is a refusal — not
  half-approval (§5.6).
- **Blast radius is derived, never guessed.** A target's declared
  `sensitivity`, the action class's intrinsic impact, and the action's
  breadth (one host vs a subnet) combine into a **blast tier**; an action
  above the declared `blast_radius_ceiling` is refused unless a covering
  gate is approved (§4.9/§5.7).

Neither control authorizes anything on its own: they can only cause the
choke point to refuse *more*, or to demand a stronger gate. Absent the
ROE `sensitivity:` block and with single-control gates, behavior is
exactly as before 2.1.0.

> An engagement whose ROE declares `default: moderate` and
> `blast_radius_ceiling: high`, then runs `scope.py --action=authorize
> --targets 10.10.9.0/24 --action-class postex` against a `critical`
> subnet, is refused (exit 5): `tier(5 × 4) = critical`, escalated by
> subnet breadth, exceeds the ceiling, and no covering gate is approved.

## Dual-control gates (`requires_human` as a list)

```yaml
gates:
  - id: G-2
    requires_human: ["A. Operator", "B. Supervisor"]   # >= 2 distinct
    applies_to: destructive
    per_target: true
```

- **Distinctness is machine-checked at validation.** Every name must be
  in the principal set (§3.2/§5.4) and no name may repeat; a list of one,
  a duplicate, or an unknown name fails validation (exit 3).
- **Approval is two signatures on disk.** `.auth/gates/<id>/<target>.approved`
  holds a hash-chained list of `{approver, approved_at, request_hash}`,
  one per required person, each with the same `request_hash` as the
  request being approved (§5.4). scope.py counts *distinct* approvers
  that match the declared set.
- **Partial approval is refusal.** A two-person gate with fewer than two
  matching distinct signatures is treated exactly as unapproved:
  `authorize` exits 5.
- **No downgrade.** A pack or template may upgrade a class to
  dual-control; nothing may downgrade a declared dual-control gate
  (§5.6/§10).

## Target sensitivity and blast radius

```yaml
sensitivity:
  default: moderate        # required when the block is present
  critical: [10.10.9.0/24]
  high: [10.10.0.0/16]
blast_radius_ceiling: high  # low | moderate | high | critical
```

- **Levels and weights.** `low|moderate|high|critical` → 1/2/3/5. The
  most specific declaration wins (a `critical` subnet beats a `high`
  supernet); an unmatched in-scope target takes `default`.
- **Class impact weights** (intrinsic, never pack-tunable): `passive`=1,
  `scan`=1, `enum`=2, `exploit`=3, `postex`=4, `exfil-report`=3,
  `destructive`=5.
- **Blast tier.** `tier(sensitivity_weight × class_impact)` with `tier`
  ≤1 → low, ≤4 → moderate, ≤12 → high, else critical. Naming > 1 target,
  or a CIDR/`**` range resolving to more than one host, escalates one
  tier (breadth).
- **Ceiling.** When `blast_radius_ceiling` is set, a blast tier above it
  is refused (exit 5) unless a covering gate is approved. `high`/`critical`
  targets escalate to a gate requirement even without a ceiling.

## Enforcement

- `scope.py authorize` computes the blast tier for the requested
  class/targets, records it on the decision (`blast`), and:
  - refuses (exit 5) when the tier exceeds `blast_radius_ceiling` and no
    covering approved gate exists (§4.9);
  - for a dual-control gate, refuses (exit 5) unless two distinct
    matching signatures are on disk (§5.6).
- `reportgen.py` emits the impact-governance section — the declaration
  and the per-decision `blast` tier — and never loosens any guard
  (§7.5).

## Criticality

- The controls are guards, never authorizers. They can only cause the
  choke point to refuse *more*, or to require a stronger gate.
- Absent a `sensitivity:` block, no blast-radius enforcement applies
  (legacy engagements); `destructive` is still gated by §5.4 regardless.
- A `sensitivity:` block with no `default`, an unknown level name, or an
  unparseable target list fails validation (exit 3) — you may not run
  blind against an undeclared target.
- Single-control gates are unchanged: a `requires_human` string needs one
  approver. Chat is never approval; only the disk signature is (§5.4).
