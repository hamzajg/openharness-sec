# Reproduction recipe (SPEC §6.11)

Copy this into the finding's `repro/recipe.md` and fill every section.
`findings.py --recipe F-NNN --file <this>` refuses a recipe that is
missing any `## ` section or whose `## Steps` cite no evidence id.

## Preconditions

- Target state (accounts, tokens, versions, network position).
- The decision id that authorized the demonstration, e.g. `d-0007`.
- Any setup the re-run needs (a session, a seeded row, a reachable port).

## Steps

1. E-001 — what was done (decision d-0007)
2. E-002 — what was done
3. E-003 — what was done

Each numbered step cites the evidence artifact (`E-NNN`) it produced.

## Expected

The concrete observable that proves impact — an HTTP status and body, a
returned row, a file's contents — citing the step evidence, e.g.:

> `E-002` returns `HTTP 200` with the victim's session cookie in the body.
