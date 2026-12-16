# AGENTS.md — openharness-sec

openharness-sec offensive-security engagement toolkit. Governing spec:
`OPENHARNESS-SEC-SPEC.md` v2.1.0 (normative; wins all conflicts).

## Layout

- `skills/` — stdlib-only Python CLIs. `_common.py` is shared internals
  (hash chains, YAML-subset parser, redaction). Public skills:
  `scaffold.py`, `scope.py` (the choke point), `runtool.py`,
  `findings.py`, `reportgen.py`, `library.py`, `blueprint.py`,
  `scenarios.py`, `loop.py`, `assets.py`, `changes.py`,
  `remediation.py`, `detection.py`, `creds.py`, `risk.py`, `serve.py`,
  `oracle.py`.
- `SELF/blocks/` — authority contracts. `SELF/data/` — MITRE list,
  redaction patterns, tool→class map.
- `templates/` — engagement/bounty/report skeletons.
- `modes/` — mode packs (yaml subset).
- `techniques/` — toolkit-local hash-chained library +
  `LIBRARY.manifest`; each target repo gets its own `techniques/` +
  manifest (per-repo knowledge, spec 1.2.0).
- `tradecraft/` — proxychains/tor configs + egress/evasion docs.
- `playbooks/` — phased methodologies (e.g. `recon-osint.md`).
- `blueprints/` — toolkit-level learning: sanitized, hash-chained
  `B-NNN-<slug>/` engagement-pattern entries + `BLUEPRINTS.manifest`
  (spec §8.4). Distill from a finished engagement, write the
  narrative, `--seal` (refuses TODOs and target-specific residuals;
  draft-only `draft-tokens.txt` blocklist is deleted at seal).
  `--suggest` is advisory only — never authorizes anything.
  `scaffold.py` writes matching hints into SCENARIOS.md
  ("Blueprint hints (advisory)" section — plain bullets, never
  `- [ ]` items so scenario counts stay exact).
- `web/` — observer dashboard: Vite + React + TS + Tailwind v4,
  mirrors the parent openharness/web stack. `skills/serve.py` is the
  stdlib-only backend (GET `/api/*`, binds 127.0.0.1:7338, serves
  `web/dist` when built). Read-only — never writes engagement state.
  `/api/events` is an SSE stream of engagement snapshots on artifact
  changes; `/api/evidence` serves capped evidence file text.
- `pentest/` — toolkit-local engagements only; real engagements live
  in target repos at `sources/<repo>/pentest/<name>/` (AUTH.md,
  GATES.md, SCENARIOS.md, LOOP.md, scope.json, validated.json, `.auth/`
  incl. `state.json`, findings/ (`repro/` per finding), assets/
  (`ASSETS.manifest`), changes/ (`CHANGES.manifest`), remediation/
  (`REMEDIATION.manifest`), detections/ (`DETECTIONS.manifest`), creds/
  (`CREDS.manifest`), risk/ (`RISK.manifest`), loot/, report/). `sources/`
  itself is gitignored.
- `tests/` — offline unittest/pytest suites.

## Commands

- Tests: `python3 -m pytest tests/ -q` (or `python3 -m unittest`)
- Skill smoke: `python3 skills/<name>.py --help` must exit 0
- Web: `cd web && npm install && npm run build` (tsc + vite); dev
  server proxies `/api` → `127.0.0.1:7338` (`python3 skills/serve.py`)
- All skills accept `--repo-root <path>` pointing at the **target
  repo** — engagements resolve to `<repo>/pentest/<name>/` and the
  technique library to `<repo>/techniques/` (tests use temp dirs);
  templates/modes/SELF/tradecraft always read from the toolkit
  checkout.

## Conventions

- Python 3.13, **stdlib only** — no third-party imports in skills/.
- Machine-parsed yaml is a deliberately tiny subset (see `_common.py`
  docstring): `key: value`, `[a, b]` flow lists, `- item` block lists,
  one-level nesting, `#` comments. Anything else fails closed.
- `decisions.log` is append-only JSONL, hash-chained (`prev`/`self`).
  Never edit, truncate, or reorder it.
- AUTH.md is written by the human principal only; `signature.body_hash`
  covers the body before the `signature:` line.
- Egress: AUTH.md `source.egress` allowlist → `scope.py authorize
  --egress` → runtool injects `proxychains4 -f tradecraft/*.conf`.
  Manual proxy wrappers in argv are refused; never hand-wrap tools.
- Exit codes for scope.py: 0 ok, 1 halted/no-validation, 2 out-of-scope,
  3 invalid authorization, 4 window closed/quiet hours, 5 ROE/gate
  denial, 6 resolution rebinding/ambiguous, 7 loop violation.
- The engagement loop (§2) is machine-enforced: `LOOP.md` defines
  phases/`phase_classes`/`entry_criteria`/`exit_criteria`/`timebox`;
  `.auth/state.json` holds the current phase plus `armed_at`/
  `phase_entered_at`. Phase changes go **only** through `scope.py
  --action=phase`. Once armed, `authorize` refuses a class illegal in
  the current phase (and `runtool.py` re-checks at spawn) and refuses a
  time-boxed phase over budget. `close` (terminal phase) is refused
  while a change is open or a drift entry is unadjudicated.
- Discovered assets and tester-introduced changes are hash-chained
  registers: `assets.py` (`assets/ASSETS.manifest` — scope-drift
  classification; `out-of-scope`/`unknown` targets are refused at the
  choke point) and `changes.py` (`changes/CHANGES.manifest` — revert
  plan + authorized revert + principal attestation; CLOSE refuses an
  open change). Both are ledgers, never authorizers.
- Assurance is machine-enforced: `proven` requires a reproduction recipe
  (`findings/<F>/repro/recipe.md`) + ≥ 1 authorized replay
  (`--recipe`/`--replay`); `remediation.py` (`remediation/
  REMEDIATION.manifest`) tracks whether advice was acted on and flags a
  `fixed`-then-`still-vulnerable` **regression**;
  `detection.py` (`detections/DETECTIONS.manifest`) records the
  expected/observed detection calibration. Exit predicates
  `findings:proven-replayable`, `remediation:none-open`,
  `detections:all-calibrated`.
- Credentials are custodied: `creds.py` (`creds/CREDS.manifest`) binds
  each reusable secret (value never stored, hash only) to an in-scope
  target set; `scope.py authorize --cred K-NNN` refuses (exit 6) any
  reuse outside the binding. Exit predicate `credentials:none-live`.
- Impact is governed: a ROE `sensitivity:` block (§5.7) + optional
  `blast_radius_ceiling` feed the governed-impact guard — `authorize`
  derives a blast tier from target sensitivity × class impact × breadth
  (multi-target/CIDR escalates) and refuses (exit 5) above the ceiling
  unless a covering gate is approved. A gate's `requires_human` may be a
  list of ≥ 2 distinct principals (dual-control, §5.6): approval is two
  disk signatures with the same request hash, and a partial approval is a
  refusal (exit 5). Absent the block, behavior is unchanged.
- Risk is ranked, not asserted: `risk.py` (`risk/RISK.manifest`) anchors
  each risk to a `verified`+ finding or `attested` change; severity/
  priority are derived (likelihood×impact) and cannot be hand-set;
  acceptance requires an authorized principal (no self-acceptance). Exit
  predicates `risk:none-open`, `risk:max-accepted=<tier>`. ATT&CK
  kill-chain coverage is derived from the finding/detection ledgers
  against a mode pack's `killchain:` profile (§2.9); predicate
  `killchain:>=<pct>` is false with no profile.
- Findings are directories with lifecycle `draft → verified →
  reported`; retest adds `fixed | re-opened → closed`. `reported` only
  via reportgen.py; retest only via `findings.py --retest`.
- Reports are compiled deterministically — no timestamps in the body.
- No AI attribution in commits/PRs.
