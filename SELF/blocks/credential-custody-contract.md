# Credential Custody Contract

Authority: `OPENHARNESS-SEC-SPEC.md` §6.14 (credential custody and
scope-bound reuse); also §2.3 (`credentials:none-live` exit predicate),
§4.8 (choke point credential-reuse guard), §6.8 (loot lifecycle, of
which credentials are one kind), and §9.1 (escalations). This file is
subordinate to the spec.

Implemented by: `skills/creds.py` (credential register + lifecycle),
consumed by `skills/scope.py` (`authorize --cred K-NNN` reuse guard;
`--action=phase` CLOSE guard) and `skills/reportgen.py` (credential
custody report section).

Precedence: eighth of the block files — it sits after
`assurance-contract` and before `report-profiles` (§13). It governs the
single most operationally dangerous artifact an engagement produces: a
working secret.

## Principle

POSTEX yields credentials (passwords, tokens, keys, sessions — §6.8
*loot*). Loot is redact-and-store **evidence**; a credential the tester
intends to **reuse** is an operational asset that must be custodied and
scope-bound. 2.0.0 separates the two with a register:

- **A secret is not evidence.** `loot/` stores a redacted record for the
  report; a credential that will be *used* is registered in
  `creds/CREDS.manifest` and its value is never stored — only its hash.
- **Reuse is scope-bound.** A credential is bound to the set of targets
  it may be used against; the choke point refuses (exit 6) any reuse
  outside that binding (§4.8). A credential cannot be used to widen the
  engagement.
- **Custody is explicit and closed.** The holder is named; at CLOSE every
  credential is `revoked` or `destroyed`; destruction requires an
  authorized principal, not agent self-attestation.

`creds.py` never authorizes anything. It records, binds, and (via the
`--cred` guard) lets the choke point refuse *more*. A credential is live
operational material: the guard exists so that material can never leave
its declared binding without an escalation.

> An engagement that registers `K-001` bound to `app.test` and then runs
> `scope.py --action=authorize --targets db.internal --action-class
> exploit --cred K-001` is refused (exit 6) — and, being a
> scope-expansion attempt, escalated (§9.1), not silently denied.

## Credential register (`creds/CREDS.manifest`)

Append-only, hash-chained JSONL, one line per credential:

```
id, source_decision, loot_ref (optional), value_sha256, kind, binding,
custody, state (live|revoked|destroyed), reason, ts, prev, self
```

- `kind` ∈ `password | token | key | session | cert | other`.
- `binding` is the set of targets the credential may be used against.
- The value is **never** stored; only `value_sha256`.

## Rules

- **Registration is scope-bound.** `creds.py --register
  --source-decision <d-NNNN> --kind <k> --binding "<t1,t2>"
  [--loot L-NNN] [--custody "<name>"]` refuses (exit 6) unless every
  member of `binding` classifies `in-scope` against the current
  `scope.json` (§3.4) — a credential cannot be bound to a host the
  engagement is not authorized to touch. The source decision must be a
  real authorize decision (the capture event); otherwise the registration
  is contamination (§4.6). The value is never stored; only its hash.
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

## Enforcement and CLOSE

- `scope.py authorize --cred K-NNN` refuses (exit 6) a use of a
  credential that does not exist, is not `live`, or names a target
  outside its `binding` (§4.8).
- The `close` phase's `entry_criteria` include `credentials:none-live`
  (§2.1/§2.3): `report → close` exits 7 until every credential is
  `revoked`/`destroyed`.
- `reportgen.py` emits the credential-custody section (ids, binding,
  custody, terminal state — never values) and refuses to emit a report
  while a credential is live (§7.5).
- A **credential-binding violation attempt** is a mandatory escalation
  (§9.1): an authorize call naming a credential against a target outside
  its `binding` is a scope-expansion attempt and halts the agent for
  principal notification.

## Criticality

- The register is a ledger, never an authorizer. It can only cause the
  choke point to refuse *more*, never permit more.
- Absent `creds/CREDS.manifest`, no check applies (legacy engagements
  and engagements that captured no reusable credential).
- A credential with no register line is contamination the moment it is
  used: `scope.py authorize --cred` refuses an unknown id.
- Entries are never deleted: revoke and destroy append; the hash chain
  records the full lifecycle. Tamper detection is identical to the other
  hash-chained artifacts: a `self` mismatch refuses all register
  operations.
