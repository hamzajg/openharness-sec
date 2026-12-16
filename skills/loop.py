#!/usr/bin/env python3
"""loop.py — objectives, coverage ledger, attack path (SPEC §2.4–§2.7).

  loop.py --engagement <name> [--repo-root <repo>] --status
  loop.py --engagement <name> [--repo-root <repo>] --coverage
  loop.py --engagement <name> [--repo-root <repo>] --graph
  loop.py --engagement <name> [--repo-root <repo>] \
      --objective <O-N> --status <s> [--finding F-NNN]

loop.py owns objectives and the *derived* coverage / attack-path views.
It never authorizes anything — phase transitions go through
`scope.py --action=phase` (§2.2) and this skill only reads state and
writes objective status (§2.5).

Coverage is derived, never asserted: SCENARIOS.md items are
cross-referenced against decisions.log by class (§2.4).

The attack path is derived from finding `chain.md` links plus objective
anchors. `chain.md` lines name the current finding's neighbours:

    upstream: F-001, F-002      # edges F-001 -> this, F-002 -> this
    downstream: F-003           # edge this -> F-003

Exit codes: 0 ok; 2 bad input; 5 objective or coverage violation;
7 loop-state violation (missing/tampered state).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _common as C  # noqa: E402

OBJ_RE = re.compile(r"^O-\d+$")
FINDING_RE = re.compile(r"^F-\d{3}-[a-z0-9-]+$")


def eprint(m):
    print(m, file=sys.stderr)


def _empty_loop() -> dict:
    return {"mode": "", "phases": [], "current_phase": "",
            "phase_classes": {}, "entry_criteria": {}, "exit_criteria": {},
            "timebox": {}, "exit_gates": [], "objectives": []}


def load_loop_or_empty(eng_dir: Path) -> dict:
    """LOOP.md parse; absent -> empty loop. Bad parse raises."""
    loop = C.load_loop(eng_dir)
    return loop if loop is not None else _empty_loop()


# ---------------------------------------------------------------- views

def cmd_status(eng_dir: Path, loop: dict) -> int:
    state = C.load_loop_state(eng_dir)
    cur = C.effective_phase(eng_dir, loop)
    print(f"phase: {cur or '(none)'}")
    print(f"phases: {', '.join(loop.get('phases') or []) or '(none)'}")
    print("objectives:")
    declared = loop.get("objectives") or []
    if not declared:
        print("  (none)")
    for o in declared:
        oid = str(o.get("id"))
        st = C._loop_objective_status(eng_dir, loop, oid) or "not-started"
        print(f"  {oid}  {st}  {o.get('statement') or ''}")
    print(f"armed: {'yes' if state else 'no'}")
    return 0


def cmd_coverage(eng_dir: Path, loop: dict) -> int:
    cov = C.coverage_summary(eng_dir, loop)
    items = cov["items"]
    states = {}
    for it in items:
        states[it["state"]] = states.get(it["state"], 0) + 1
    print(f"items: {len(items)}  " + "  ".join(
        f"{k}={states[k]}" for k in sorted(states)))
    print("standards:")
    if not cov["standards"]:
        print("  (no coverage plan)")
    for std in sorted(cov["standards"]):
        s = cov["standards"][std]
        print(f"  {std}: {s['tested']}/{s['total']} ({s['pct']}%)")
    untested = cov["untested"]
    if untested:
        print("untested:")
        for it in untested:
            print(f"  {it['id']}  class:{it['class']}  "
                  f"phase:{it['phase']}  standard:{it['standard']}")
    # ATT&CK / kill-chain coverage (§2.9) — a second, adversary-framed
    # view derived from finding/detection facts, never asserted.
    kc = C.killchain_coverage(eng_dir, loop)
    print("kill-chain (ATT&CK tactics):")
    if not kc["has_profile"]:
        print("  (no killchain profile declared)")
    else:
        for t in kc["profile"]:
            print(f"  {t}: "
                  f"{'covered' if t in kc['covered'] else 'gap'}")
        print(f"  coverage: {len(kc['covered'])}/{len(kc['profile'])} "
              f"({kc['pct']}%)")
        if kc["gaps"]:
            print("  gaps: " + ", ".join(kc["gaps"]))
    return 0


# ---------------------------------------------------------------- graph

def parse_chain(chain_text: str) -> dict:
    """Return {'upstream': [ids], 'downstream': [ids]} for one chain.md."""
    up, down = [], []
    for line in chain_text.splitlines():
        line = line.strip().lstrip("-").strip()
        m = re.match(r"(upstream|downstream)\s*:\s*(.*)$", line)
        if not m:
            continue
        ids = re.findall(r"F-\d{3}[a-z0-9-]*", m.group(2))
        (up if m.group(1) == "upstream" else down).extend(ids)
    return {"upstream": up, "downstream": down}


def build_graph(eng_dir: Path, loop: dict) -> dict:
    """Derive nodes/edges from finding chain.md + objective anchors."""
    froot = Path(eng_dir) / "findings"
    findings = []
    if froot.is_dir():
        for d in sorted(froot.iterdir()):
            if d.is_dir() and d.name != "_quarantine":
                findings.append(d.name)
    edges = []  # (src, dst)
    for fid in findings:
        cp = froot / fid / "chain.md"
        if not cp.exists():
            continue
        links = parse_chain(cp.read_text(encoding="utf-8"))
        for up in links["upstream"]:
            edges.append((up, fid))
        for down in links["downstream"]:
            edges.append((fid, down))
    # objective anchors from decisions.log
    anchors = {}
    for rec in C.log_records(eng_dir):
        if rec.get("action") == "objective" and rec.get("objective"):
            anchors[str(rec["objective"])] = str(rec.get("finding") or "")
    nodes = list(findings)
    for o in (loop.get("objectives") or []):
        oid = str(o.get("id"))
        nodes.append(oid)
        anchor = anchors.get(oid)
        if anchor:
            edges.append((anchor, oid))
    # keep only edges whose endpoints are known nodes
    known = set(nodes)
    edges = [e for e in edges if e[0] in known and e[1] in known]
    return {"nodes": nodes, "edges": edges, "objectives": anchors}


def _has_cycle(nodes: list[str], edges: list[tuple]) -> bool:
    adj = {n: [] for n in nodes}
    for a, b in edges:
        adj.setdefault(a, []).append(b)
    WHITE, GREY, BLACK = 0, 1, 2
    color = {n: WHITE for n in nodes}

    def visit(n):
        color[n] = GREY
        for m in adj.get(n, []):
            if color.get(m) == GREY:
                return True
            if color.get(m) == WHITE and visit(m):
                return True
        color[n] = BLACK
        return False

    return any(color[n] == WHITE and visit(n) for n in list(color))


def cmd_graph(eng_dir: Path, loop: dict) -> int:
    g = build_graph(eng_dir, loop)
    nodes, edges = g["nodes"], g["edges"]
    adj = {n: [] for n in nodes}
    for a, b in edges:
        adj.setdefault(a, []).append(b)
    cyclic = _has_cycle(nodes, edges)
    # entry findings = findings with in-degree 0
    indeg = {n: 0 for n in nodes}
    for _, b in edges:
        indeg[b] = indeg.get(b, 0) + 1
    entries = [n for n in nodes if n.startswith("F-") and indeg.get(n, 0) == 0]
    # reachability from entry findings
    reach = set()
    stack = list(entries)
    while stack:
        n = stack.pop()
        if n in reach:
            continue
        reach.add(n)
        stack.extend(adj.get(n, []))
    unreachable = [n for n in nodes
                   if not n.startswith("F-") and n not in reach]
    out = {
        "nodes": sorted(nodes),
        "edges": sorted([list(e) for e in edges]),
        "acyclic": not cyclic,
        "entry_findings": sorted(entries),
        "unreachable_objectives": sorted(unreachable),
    }
    print(json.dumps(out, indent=2, sort_keys=True))
    if cyclic:
        eprint("attack path is cyclic")
        return 5
    if unreachable:
        eprint(f"unreachable objective node(s): {sorted(unreachable)}")
        return 5
    return 0


# ---------------------------------------------------------------- objective

def cmd_objective(eng_dir: Path, loop: dict, args) -> int:
    oid = str(args.objective or "")
    status = str(args.status if isinstance(args.status, str) else "")
    if not OBJ_RE.match(oid):
        eprint(f"bad objective id {oid!r} (want O-N)")
        return 2
    if status not in C.LOOP_STATE_VALID_STATES:
        eprint(f"status must be one of {C.LOOP_STATE_VALID_STATES}")
        return 2
    declared = {str(o.get("id")) for o in (loop.get("objectives") or [])}
    state = C.load_loop_state(eng_dir)
    if state:
        declared |= {str(k) for k in (state.get("objectives") or {})}
    if oid not in declared:
        eprint(f"objective {oid} is not declared in LOOP.md")
        return 2
    anchor = None
    if status == "achieved":
        fid = str(args.finding or "")
        if not fid or not FINDING_RE.match(fid):
            eprint("an achieved objective must cite a finding "
                   "(--finding F-NNN-...)")
            return 5
        if fid not in C.verified_finding_ids(eng_dir):
            eprint(f"finding {fid} is not a verified finding — it cannot "
                   "anchor an achieved objective")
            return 5
        anchor = fid
    # merge objectives and rewrite hash-chained state
    merged = {}
    if state:
        for k, v in (state.get("objectives") or {}).items():
            merged[str(k)] = str(v)
    for o in (loop.get("objectives") or []):
        merged.setdefault(str(o.get("id")), str(o.get("status")
                                               or "not-started"))
    merged[oid] = status
    cur = C.effective_phase(eng_dir, loop)
    C.append_log(eng_dir, {"action": "objective", "objective": oid,
                           "result": status, "finding": anchor})
    C.write_loop_state(eng_dir, cur, merged)
    print(f"{oid} -> {status}" + (f" (finding {anchor})" if anchor else ""))
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="loop.py")
    ap.add_argument("--engagement", required=True)
    ap.add_argument("--repo-root", default=None)
    ap.add_argument("--status", nargs="?", const=True, default=None,
                    help="show status; with --objective, the new status")
    ap.add_argument("--coverage", action="store_true")
    ap.add_argument("--graph", action="store_true")
    ap.add_argument("--objective", default=None)
    ap.add_argument("--finding", default=None)
    args = ap.parse_args(argv)

    eng_dir = C.engagement_dir(args.engagement, args.repo_root)
    if not eng_dir.is_dir():
        eprint(f"no such engagement {args.engagement} ({eng_dir})")
        return 2
    try:
        loop = load_loop_or_empty(eng_dir)
    except C.YamlSubsetError as e:
        eprint(f"LOOP.md parse failure: {e}")
        return 2

    if args.objective:
        return cmd_objective(eng_dir, loop, args)
    if args.coverage:
        return cmd_coverage(eng_dir, loop)
    if args.graph:
        return cmd_graph(eng_dir, loop)
    if args.status is True:
        return cmd_status(eng_dir, loop)
    eprint("choose --status | --coverage | --graph | "
           "--objective <O-N> --status <s>")
    return 2


if __name__ == "__main__":
    sys.exit(main())
