#!/usr/bin/env python3
"""changes.py — tester-introduced-change register + cleanup (SPEC §6.10).

  changes.py --engagement <name> [--repo-root <repo>] \
      --record --target <t> --kind <k> --decision <d-NNNN> \
      --revert-plan "..." [--non-revertable] [--description "..."]
  changes.py --engagement <name> [--repo-root <repo>] \
      --revert <C-NNN> --decision <d-NNNN>
  changes.py --engagement <name> [--repo-root <repo>] \
      --attest <C-NNN> --by "<name>" --reason "..."
  changes.py --engagement <name> [--repo-root <repo>] \
      --withdraw <C-NNN> --reason "..."
  changes.py --engagement <name> [--repo-root <repo>] --cleanup-status

The register (`changes/CHANGES.manifest`) is append-only and
hash-chained, one line per change. Recording requires a real authorize
decision of a modifying class (`exploit`/`postex`) against the target;
revert is itself authorized; non-revertable changes need principal
attestation. changes.py never authorizes.

Exit codes: 0 ok; 2 bad input; 5 policy violation (contamination /
illegal state / register tamper).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _common as C  # noqa: E402

KINDS = ("account", "file", "config", "persistence", "data", "other")
MODIFYING_CLASSES = ("exploit", "postex")
NON_REVERTABLE_KINDS = ("persistence", "data")


def eprint(m: str) -> None:
    print(m, file=sys.stderr)


def latest(changes: list[dict]) -> list[dict]:
    """Collapse the append-only register to the latest line per id."""
    by_id: dict[str, dict] = {}
    order: list[str] = []
    for c in changes:
        cid = str(c.get("id"))
        if cid not in by_id:
            order.append(cid)
        by_id[cid] = c
    return [by_id[i] for i in order]


def _load(eng_dir: Path) -> list[dict] | None:
    try:
        return C.load_changes(eng_dir)
    except C.YamlSubsetError as e:
        eprint(f"change register unreadable (fail closed): {e}")
        return None


def _find(changes: list[dict], cid: str) -> dict | None:
    return next((c for c in latest(changes) if str(c.get("id")) == cid), None)


def cmd_record(eng_dir: Path, args) -> int:
    target = str(args.target or "").strip()
    if not target:
        eprint("--record requires --target")
        return 2
    kind = str(args.kind or "").strip()
    if kind not in KINDS:
        eprint(f"kind must be one of {KINDS}")
        return 2
    non_revertable = bool(args.non_revertable)
    revert_plan = str(args.revert_plan or "").strip()
    if non_revertable:
        if kind not in NON_REVERTABLE_KINDS:
            eprint("--non-revertable requires kind persistence or data")
            return 2
    elif not revert_plan:
        eprint("--record requires a --revert-plan (or --non-revertable)")
        return 2

    did = str(args.decision or "").strip()
    rec = C.find_decision(eng_dir, did) if did else None
    if rec is None:
        eprint(f"decision {did or '(none)'} does not exist — a change "
              "cannot be recorded from thin air (§4.6)")
        return 5
    if not (rec.get("action") == "authorize"
            and rec.get("result") == "allowed"):
        eprint(f"decision {did} is not an allowed authorize record")
        return 5
    if str(rec.get("action_class")) not in MODIFYING_CLASSES:
        eprint(f"decision {did} class {rec.get('action_class')!r} is not a "
              f"modifying class {MODIFYING_CLASSES}")
        return 5
    if target not in [str(t) for t in (rec.get("targets") or [])]:
        eprint(f"decision {did} does not authorize target {target}")
        return 5

    changes = _load(eng_dir)
    if changes is None:
        return 5
    cid = C.next_change_id(eng_dir)
    entry = {
        "id": cid,
        "introduced": C.iso_now(),
        "decision": did,
        "target": target,
        "kind": kind,
        "description": str(args.description or ""),
        "revert_plan": revert_plan,
        "non_revertable": non_revertable,
        "state": "open",
    }
    C.append_chained(C.changes_manifest_path(eng_dir), entry)
    print(cid)
    return 0


def cmd_revert(eng_dir: Path, args) -> int:
    cid = str(args.revert or "").strip()
    changes = _load(eng_dir)
    if changes is None:
        return 5
    change = _find(changes, cid)
    if change is None:
        eprint(f"no such change {cid}")
        return 2
    if str(change.get("state")) != "open":
        eprint(f"change {cid} is {change.get('state')}, not open")
        return 5

    did = str(args.decision or "").strip()
    rec = C.find_decision(eng_dir, did) if did else None
    if rec is None:
        eprint(f"decision {did or '(none)'} does not exist")
        return 5
    if not (rec.get("action") == "authorize"
            and rec.get("result") == "allowed"):
        eprint(f"decision {did} is not an allowed authorize record")
        return 5

    # cleanup is target-touching: the class must be legal in the current
    # phase once the loop is armed (§2.2).
    try:
        loop = C.load_loop(eng_dir)
        state = C.load_loop_state(eng_dir) if loop is not None else None
    except C.YamlSubsetError as e:
        eprint(f"loop state unreadable (fail closed): {e}")
        return 5
    if loop is not None and state is not None:
        cur = C.effective_phase(eng_dir, loop)
        pcs = loop.get("phase_classes") or {}
        allowed = [str(x) for x in (pcs.get(cur) or [])]
        if pcs and str(rec.get("action_class")) not in allowed:
            eprint(f"cleanup class {rec.get('action_class')!r} is not legal "
                   f"in phase {cur!r} (allowed: {allowed})")
            return 5

    new = dict(change)
    new["state"] = "reverted"
    new["revert_decision"] = did
    C.append_chained(C.changes_manifest_path(eng_dir), new)
    print(f"{cid} -> reverted")
    return 0


def cmd_attest(eng_dir: Path, args) -> int:
    cid = str(args.attest or "").strip()
    changes = _load(eng_dir)
    if changes is None:
        return 5
    change = _find(changes, cid)
    if change is None:
        eprint(f"no such change {cid}")
        return 2
    if str(change.get("state")) != "open":
        eprint(f"change {cid} is {change.get('state')}, not open")
        return 5
    if not change.get("non_revertable"):
        eprint(f"change {cid} is revertable — attestation is for "
              "non-revertable (persistence/data) changes only")
        return 5
    approver = str(args.by or "").strip()
    principals = C.authorized_principals(eng_dir)
    if not approver or approver not in principals:
        eprint(f"attesting approver {approver!r} is not an authorized "
              "principal (self-attestation is refused)")
        return 5
    new = dict(change)
    new["state"] = "attested"
    new["attested_by"] = approver
    new["reason"] = str(args.reason or "")
    C.append_chained(C.changes_manifest_path(eng_dir), new)
    print(f"{cid} -> attested (by {approver})")
    return 0


def cmd_withdraw(eng_dir: Path, args) -> int:
    cid = str(args.withdraw or "").strip()
    changes = _load(eng_dir)
    if changes is None:
        return 5
    change = _find(changes, cid)
    if change is None:
        eprint(f"no such change {cid}")
        return 2
    if str(change.get("state")) != "open":
        eprint(f"change {cid} is {change.get('state')}, not open")
        return 5
    new = dict(change)
    new["state"] = "withdrawn"
    new["reason"] = str(args.reason or "")
    C.append_chained(C.changes_manifest_path(eng_dir), new)
    print(f"{cid} -> withdrawn")
    return 0


def cmd_cleanup_status(eng_dir: Path, args) -> int:
    changes = _load(eng_dir)
    if changes is None:
        return 5
    opens = [c for c in latest(changes) if str(c.get("state")) == "open"]
    if not opens:
        print("cleanup: no open changes")
        return 0
    print(f"cleanup: {len(opens)} open change(s)")
    for c in opens:
        plan = c.get("revert_plan") or (
            "NON-REVERTABLE — needs principal attestation"
            if c.get("non_revertable") else "(none)")
        print(f"  {c.get('id')}  {c.get('kind')}  {c.get('target')}  "
              f"revert: {plan}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="changes.py",
        description="Tester-introduced-change register (append-only, "
                    "hash-chained). Tracks changes + revert/cleanup; never "
                    "authorizes.")
    ap.add_argument("--engagement", required=True)
    ap.add_argument("--repo-root", default=None)
    ap.add_argument("--record", action="store_true")
    ap.add_argument("--revert", default=None, metavar="C-NNN")
    ap.add_argument("--attest", default=None, metavar="C-NNN")
    ap.add_argument("--withdraw", default=None, metavar="C-NNN")
    ap.add_argument("--cleanup-status", dest="cleanup_status",
                    action="store_true")
    ap.add_argument("--target", default=None)
    ap.add_argument("--kind", default=None)
    ap.add_argument("--decision", default=None)
    ap.add_argument("--revert-plan", dest="revert_plan", default=None)
    ap.add_argument("--non-revertable", dest="non_revertable",
                    action="store_true")
    ap.add_argument("--description", default=None)
    ap.add_argument("--by", default=None)
    ap.add_argument("--reason", default=None)
    args = ap.parse_args(argv)

    eng_dir = C.engagement_dir(args.engagement, args.repo_root)
    if not eng_dir.is_dir():
        eprint(f"no such engagement {args.engagement} ({eng_dir})")
        return 2

    if args.record:
        return cmd_record(eng_dir, args)
    if args.revert:
        return cmd_revert(eng_dir, args)
    if args.attest:
        return cmd_attest(eng_dir, args)
    if args.withdraw:
        return cmd_withdraw(eng_dir, args)
    if args.cleanup_status:
        return cmd_cleanup_status(eng_dir, args)
    eprint("choose --record | --revert <C-NNN> | --attest <C-NNN> | "
           "--withdraw <C-NNN> | --cleanup-status")
    return 2


if __name__ == "__main__":
    sys.exit(main())
