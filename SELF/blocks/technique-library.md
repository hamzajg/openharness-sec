# Technique Library Contract

Authority: `OPENHARNESS-SEC-SPEC.md` §8. Implemented by `skills/library.py`.

## Entry format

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

## Ingest rules

`library.py --ingest <engagement>` drafts entries from engagement
artifacts, then applies sanitization: client identifiers, hostnames,
IPs, credentials, and payload exact-bytes are replaced with structural
placeholders (`<target>`, `<host>`, `<ip>`, `<cred>`, `<payload>`).

Entries without `## Signals` are **refused** — no exceptions, no waiver
path. Offense and defense ship together: every offensive technique
entry must include detection guidance.

Each entry hash-chains to its predecessor in `meta.yaml`
(`prev`/`self`); the chain head hash is recorded in the top-level
`techniques/LIBRARY.manifest` together with the spec version.

## Reuse

During engagement planning, `library.py --suggest` may suggest matching
techniques. Suggestions are **advisory only**: they never authorize,
never bypass `scope.py`, and never inject tool calls. Using a suggested
technique still requires its own `authorize` decision.

Suggested entries recorded for an engagement get their `reuse_count`
incremented at close (`library.py --close <engagement>`), computed from
`.auth/library-suggested.json`.
