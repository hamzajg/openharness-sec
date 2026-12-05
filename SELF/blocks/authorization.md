# Authorization Contract

Authority: `OPENHARNESS-SEC-SPEC.md` §3. Implemented by `skills/scope.py`
(`--action=validate`) and consumed by every other skill.

## AUTH.md — required fields

AUTH.md is written **by the human principal**. It is parsed, not
interpreted. Required fields (missing = validation failure, exit 2 or 3):

```yaml
principal: <full legal name>            # the named human; "we" is invalid
organization: <org>
engagement_name: <name>
mode: assessment|redteam|blueteam|bounty|ctf
window_start: <ISO 8601 date/datetime>
window_end: <ISO 8601 date/datetime>
authorization_doc: <path or embedded text>   # contract, SOW, program page
signature:
  body_hash: <sha256>                  # see below
  acknowledged_by: <principal name>
  acknowledged_at: <ISO 8601>
scope:
  allow: [<targets>]                   # CIDRs, IPs, globs, FQDNs, URLs
deny: [<targets>]                      # optional explicit exclusions
source:
  egress: [direct, tor]                # optional; permitted egress paths
```

`source.egress` (spec 1.1.0) is an optional allowlist of egress paths:
`direct`, `tor`, or `proxy:<name>` (requires `tradecraft/proxychains-<name>.conf`).
Absent the block, only `direct` is permitted — fail closed. Egress
authorizes how packets leave the operator's network; it never expands
scope or loosens ROE.

Optional but recommended: `emergency_contacts`, `verification_channel`,
`escalation_contact` (required contact for destructive-action gates).

The `scope.allow`/`scope.deny` lists are the parsed allow/deny target
set referenced by `scope-enforcement.md`. They live in AUTH.md because
AUTH.md is the authorization document; nothing else may define scope.

## Signature and acknowledgment

`signature.body_hash` = sha256 hex of the AUTH.md file content **up to
but not including** the line that begins `signature:` (trailing
whitespace stripped, single trailing newline). Validation recomputes
the hash; any post-signature edit to the body invalidates
`validated.json` and requires re-validation.

The principal is singular — a role or team name ("the security team")
is refused at validation (exit 3).

`scope.py --action=validate` prints the expected `body_hash` on
signature failure so the human can complete the block. Computing it:

```bash
python3 - <<'EOF'
import hashlib
body = open('engagements/<name>/AUTH.md').read()
idx = body.index('\nsignature:') if '\nsignature:' in body else len(body)
print(hashlib.sha256((body[:idx].rstrip()+'\n').encode()).hexdigest())
EOF
```

## Validation outputs

`scope.py --action=validate` produces:

- `scope.json` — parsed allow/deny targets, identities, window, mode.
- `validated.json` — hash-chained record:

```json
{
  "validated_at": "<ts>",
  "principal": "<name>",
  "window": {"start": "...", "end": "..."},
  "scope_hash": "<sha256 of scope.json>",
  "auth_doc_hash": "<sha256 of authorization_doc content>",
  "mode": "<mode>",
  "spec_version": "1.0.0",
  "prev": null,
  "self": "<sha256 of this record sans self field>"
}
```

Exit codes: `0` valid; `2` parse failure; `3` invalid authorization
(signature, missing principal, expired window at validate time).

## Window expiry

The window is re-checked at **every** choke-point call, not only at
validation. An engagement crossing `window_end` fails closed mid-run
(exit 4).

## Revocation

Deleting or editing `validated.json`, `scope.json`, or AUTH.md after
validation invalidates the chain: `self`/`scope_hash` mismatches are
detected on the next call and treated as exit 1/3. There is no
un-revoke; re-validate from a corrected AUTH.md.
