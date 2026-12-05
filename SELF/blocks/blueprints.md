# Blueprints Contract

Engagement blueprints are the toolkit-level learning layer: sanitized,
hash-chained reflections of engagement *patterns* — approach, what
worked, dead ends, detection notes — generalized enough to transfer
across targets. They sit above the per-repo technique libraries:
techniques are repo-local knowledge; blueprints are cross-repo tactical
thinking.

## Store

```
blueprints/
├── BLUEPRINTS.manifest      # entries + head + spec_version
└── B-NNN-<slug>/
    ├── blueprint.md
    ├── meta.yaml
    └── draft-tokens.txt     # draft-only; deleted by --seal
```

`BLUEPRINTS.manifest` has the same shape as `LIBRARY.manifest`:
ordered `entries`, `head` = self-hash of the last entry's meta.yaml,
`spec_version`. Every `meta.yaml` hash-chains `prev`/`self` exactly
like technique entries; `self` covers all fields except `self` and
`reuse_count`.

## Entry format — blueprint.md

```
# B-NNN: <archetype title>
## Archetype
## Surface
## Approach
## What worked
## Dead ends
## Detection notes
## Reusable angles
## Provenance
```

All eight sections are mandatory; a section still containing `TODO`
blocks sealing.

## Distill → seal lifecycle

1. `blueprint.py --distill --engagement <name> --repo-root <repo>`
   reads `pentest/<name>/` (validated.json, SCENARIOS.md status,
   verified+ findings, decisions.log class/egress histogram) and
   emits a draft: data-derived fields pre-filled and sanitized,
   narrative sections left for the agent.
2. The agent writes the tactical narrative — genericized ("SPA + REST
   API" not a product name).
3. `blueprint.py --seal B-NNN` refuses (exit 5) if any section is
   TODO or the text still contains target-specific material: IP
   literals, scope allow-hosts, the repo path/name, the engagement
   dir name, loopback literals, or high-confidence secrets
   (`secret_residuals`). The blocklist lives in draft-only
   `draft-tokens.txt` and is deleted on successful seal, so
   repo-identifying tokens never persist in the store. On pass it
   hash-chains the entry into `BLUEPRINTS.manifest`.

## Sanitization is the hard gate

A blueprint must be repo-agnostic. Provenance records only:
mode, spec_version, `source_repo_hash` (sha256 of the repo path —
traceable without naming it), and `distilled_at`. Engagement names
are likewise forbidden — they typically embed the target identity.
No repo names, hostnames, IPs, client identifiers, or payload
exact-bytes in content.

## Consumption — advisory only

`blueprint.py --suggest <keywords>` ranks blueprints by keyword
overlap. Suggestions are advisory: they inform assessment design and
scenario seeding but **never authorize anything** — every action still
passes `scope.py`, and every technique still needs its own decision.
Blueprints carry no tool calls and no scope.

## Integrity

`blueprint.py --verify` checks manifest head + per-entry
prev/self chain. Hand-edits to `meta.yaml` are detected. Blueprints
are append-only knowledge: supersede by distilling a new entry, never
edit a sealed one.
