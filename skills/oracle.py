#!/usr/bin/env python3
"""oracle.py — kill switch (OPENHARNESS-SEC-SPEC §9).

  oracle.py --engagement <name> --action=halt --reason "..."
  oracle.py --engagement <name> --action=clear --approved-by "<name>"
  oracle.py --engagement <name> --action=status

halt writes .auth/halted. scope.py exits 1 on every call; runtool.py
refuses to spawn; only REPORT-phase work (evidence packaging, redaction,
report compilation) remains permitted while halted.

clear requires a named human from AUTH.md/GATES.md approvers AND the
--human-attested flag. The agent must never pass --human-attested; a
harness running in agent context must set OPENHARNESS_SEC_AGENT_CONTEXT=1, which
makes clear refuse outright.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _common as C  # noqa: E402


def principals_for(eng_dir: Path) -> set[str]:
    try:
        auth = C.parse_auth(eng_dir)
    except Exception:
        auth = {}
    try:
        roe = C.load_gates_roe(eng_dir)
    except Exception:
        roe = {}
    return C.authorized_principals(eng_dir, auth, roe)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="oracle.py")
    ap.add_argument("--engagement", required=True)
    ap.add_argument("--repo-root", default=None)
    ap.add_argument("--action", required=True,
                    choices=["halt", "clear", "status"])
    ap.add_argument("--reason", default="")
    ap.add_argument("--approved-by", default="")
    ap.add_argument("--human-attested", action="store_true",
                    help="attest the caller is the named human principal")
    args = ap.parse_args(argv)

    eng_dir = C.engagement_dir(args.engagement, args.repo_root)
    halted_flag = eng_dir / ".auth" / "halted"

    if args.action == "status":
        out = {"engagement": args.engagement,
               "halted": halted_flag.exists()}
        if halted_flag.exists():
            try:
                out["halt"] = C.read_json(halted_flag)
            except Exception:
                out["halt"] = {"unreadable": True}
        print(json.dumps(out, indent=2, sort_keys=True))
        return 0

    if args.action == "halt":
        record = {
            "reason": args.reason or "unspecified",
            "ts": C.iso_now(),
            "by": os.environ.get("USER", "unknown"),
        }
        record["self"] = C.sha256_text(C.canonical_json(record))
        C.write_json(halted_flag, record)
        C.append_log(eng_dir, {
            "action": "halt", "reason": record["reason"],
            "halted_ref": record["self"],
        })
        print(f"HALTED {args.engagement}: {record['reason']}")
        print("All target-touching actions now refuse (exit 1). "
              "Only REPORT-phase work is permitted. "
              "Clear requires a named human: oracle.py --action=clear "
              "--approved-by <principal> --human-attested")
        return 0

    # clear
    if os.environ.get("OPENHARNESS_SEC_AGENT_CONTEXT"):
        C.append_log(eng_dir, {"action": "clear", "result": "refused",
                               "reason": "agent context cannot clear",
                               "exit": 1})
        print("refused: agent-context invocations cannot clear a halt",
              file=sys.stderr)
        return 1
    if not args.human_attested:
        C.append_log(eng_dir, {"action": "clear", "result": "refused",
                               "reason": "missing --human-attested",
                               "exit": 1})
        print("refused: --human-attested required for clear",
              file=sys.stderr)
        return 1
    principals = principals_for(eng_dir)
    approver = args.approved_by.strip()
    if not approver or approver not in principals:
        C.append_log(eng_dir, {"action": "clear", "result": "refused",
                               "reason": f"unauthorized approver "
                                         f"'{approver}'", "exit": 1})
        print(f"refused: '{approver}' is not an authorized principal "
              f"{sorted(principals)}", file=sys.stderr)
        return 1
    # record clearance on disk
    approval = {
        "approver": approver,
        "cleared_at": C.iso_now(),
        "halt_ref": None,
    }
    if halted_flag.exists():
        try:
            approval["halt_ref"] = C.read_json(halted_flag).get("self")
        except Exception:
            pass
    gdir = eng_dir / ".auth" / "gates"
    gdir.mkdir(parents=True, exist_ok=True)
    C.write_yaml_file(gdir / "halt-cleared.approved", approval)
    if halted_flag.exists():
        halted_flag.unlink()
    C.append_log(eng_dir, {
        "action": "clear", "approved_by": approver,
        "result": "cleared",
    })
    print(f"halt cleared by {approver}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
