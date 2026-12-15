# Scope Enforcement Contract

Authority: `OPENHARNESS-SEC-SPEC.md` §4 (this file is subordinate to it).
Implemented by: `skills/scope.py` — **the choke point**.
Precedence: highest of the block files — a valid AUTH window with an
out-of-scope target is still a refusal.

## Principle

**Scope check is code, not a prompt.** No agent reasoning, no slash
command, no mode pack, no template, and no conversational instruction
reaches the network or the target without passing through `scope.py`.
This is falsifiable and tested:

> `scope.py --engagement t --action=authorize --targets 10.9.9.9
> --action-class scan` against a scope of `10.0.0.0/8` must exit 2
> having performed zero network I/O beyond the (denied) resolution step.

## The calls

```bash
# validate (§3 of spec)
python3 skills/scope.py --engagement <name> --action=validate

# authorize a specific action
python3 skills/scope.py --engagement <name> --action=authorize \
    --targets <t,...> --action-class <class> [--tool <tool>] \
    [--egress direct|tor|proxy:<name>]

# advance the engagement loop (§2.2; the only writer of .auth/state.json)
python3 skills/scope.py --engagement <name> --action=phase --to <phase>

# check current state without granting anything
python3 skills/scope.py --engagement <name> --action=status
```

`authorize` returns a decision_id (`d-NNNN`) on stdout on success and
appends to `.auth/decisions.log`:

```json
{"id":"d-0007","ts":"...","action":"authorize","targets":["10.10.3.21"],
 "action_class":"scan","tool":"nmap","gate":"none",
 "egress":"direct",
 "validated_ref":"<sha256 of validated.json>","prev":"...","self":"..."}
```

The log is append-only JSONL; every entry's `prev` must equal the hash
of the previous raw line and `self` the canonical hash of the record
sans `self`. Any modification, truncation, or reordering is detectable
and constitutes an audit event.

## Action classes

`passive | scan | enum | exploit | postex | exfil-report | destructive`

Mode packs may add classes; they may never remove or loosen the
default set. `destructive` always requires a named-human gate
(`roe-contract.md` §gates), is never blanket-allowed, and requires
per-target approval.

Class absence in the effective ROE = denied for that class. Default
denied (fail closed): `destructive` plus whatever the mode pack or
GATES.md adds.

## Refusals — exit codes

| Code | Meaning |
|---|---|
| 0 | allowed |
| 1 | halted / no validated.json / revoked |
| 2 | target out of scope or parse failure |
| 3 | authorization invalid (signature, window, principal) |
| 4 | authorization window closed / quiet-hours violation |
| 5 | action class denied by ROE or missing human gate |
| 6 | DNS rebinding / ambiguous resolution detected |
| 7 | loop violation: unknown/illegal phase, unmet entry criteria, missing exit gate, or a class illegal in the current phase (at authorize or at spawn) |

A refusal also: closes any open sockets by the wrapper, marks the
attempt in `decisions.log` as `refused` (still hash-chained), and —
for exit 1 — leaves the halted state untouched. Only `oracle.py clear`
removes the halt.

## Phase gating (the loop)

The engagement loop (§2) is enforced by this same choke point — there
is no second gate to bypass. Phase gating is strictly additive: it can
only refuse more, never permit more.

- Once the loop is armed (the first successful `--action=phase` writes
  `.auth/state.json`), `authorize` refuses (exit 5) any
  `--action-class` not listed for `current_phase` in the mode's
  `phase_classes`. Until armed — and for engagements scaffolded under
  spec ≤ 1.7.0 that carry no `LOOP.md` — the ≤ 1.7.0 semantics apply
  unchanged.
- `scope.py --action=phase --to <phase>` is the only writer of
  `.auth/state.json` and the only way `current_phase` changes. It
  verifies the transition against the mode's phase order, the **target**
  phase's `entry_criteria`, and any `exit_gates` for the phase being
  exited (mechanics identical to §5.4), then appends a `phase` decision
  and rewrites the hash-chained state.
- `runtool.py` re-checks the phase at spawn alongside the window: a
  decision taken in a phase that has since changed to one where its
  class is illegal is refused (exit 7) rather than executed.
- Exit code 7 is reserved for every loop violation. A halt (§9)
  outranks the loop: while halted, no transition and no authorize
  succeed.

## Target resolution rules

- Targets may be: CIDRs, single IPs, hostname globs (`*.example.com` =
  exactly one label; `**.example.com` = one or more labels), explicit
  FQDNs, URL prefixes (host extracted).
- Deny entries shadow allow entries at equal or greater specificity.
- Resolved addresses must land inside the allow-set. A hostname whose
  resolution falls outside scope — including DNS rebinding across
  lookups — is refused with exit 6 and the resolution is logged.
- Resolution uses `socket.getaddrinfo`; tests monkeypatch it. All
  resolved addresses are checked; any denied or out-of-allow address
  refuses the whole target.

## Rate limits and noise ceilings

ROE `rate_limit:` lines are converted into wrapper-enforced throttles
(token bucket per host), never passed as prose. `runtool.py` enforces
them itself; a tool that cannot accept a flag is throttled by the
wrapper. Exceeding `noise_ceiling` triggers refusal of further
same-class runs for a cooldown window (see `roe-contract.md`).

## Evidence without authorization

Any artifact suggesting target access without a matching decision_id
is contamination: quarantined to `findings/_quarantine/`, excluded
from reports, flagged in the engagement manifest, disclosed to the
principal at close. Never silently included.

## runtool.py contract

```
runtool.py --engagement <name> --decision <decision_id> -- <tool> [args]
```

- Re-checks `validated.json` immediately before spawn (window may have
  expired since the decision).
- Enforces rate limits, quiet hours, noise ceiling, wall-clock budget.
- Captures stdout/stderr/exit code into
  `.auth/runs/<decision_id>/<ts>/` with sha256 hashes.
- Refuses: unknown decision_id, already-consumed one-shot decision,
  halted flag, class mismatch between decision and tool→class mapping.
- Hard kill on budget overrun.

## Egress (spec 1.1.0)

The source path of a run is an authorized property of its decision:

- `scope.py authorize --egress <direct|tor|proxy:<name>>` is refused
  (exit 5) unless the value appears in AUTH.md `source.egress`.
  Absent that block, only `direct` is permitted.
- The decision records `egress`; runtool.py resolves the proxychains
  conf from `tradecraft/` and prepends `proxychains4 -f <conf>`
  itself. Agents never hand-wrap tools — a `proxychains*`/`torsocks`/
  `torify` token in argv is refused (exit 5) on every egress.
- Tool→class mapping strips wrapper prefixes before lookup so a
  wrapped invocation still maps to the right class.
- Missing conf file → refuse before consuming the decision.
- Run `meta.json` records `egress`, `argv`, and `exec_argv` so the
  executed path is auditable.
- Egress never bypasses scope, ROE, gates, rate limits, or quiet
  hours — it changes only where packets originate.
