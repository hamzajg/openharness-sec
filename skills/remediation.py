#!/usr/bin/env python3
"""remediation.py — remediation register + retest linkage (SPEC §6.12).

  remediation.py --engagement <name> [--repo-root <repo>] \
      --set F-NNN --status open|in-progress|fixed|mitigated|wontfix \
      --owner "<name>" [--due <date>] [--note "..."]
  remediation.py --engagement <name> [--repo-root <repo>] --status

The register (`remediation/REMEDIATION.manifest`) is append-only and
hash-chained; each finding carries a stable R-NNN id and each `--set`
appends a revision line for it. A finding must exist and be verified+
(§6.2) — remediation advice for an unverified finding is meaningless.

`findings.py --retest` cross-references this register (§6.12): a
`fixed` verdict sets the remediation `fixed`; `still-vulnerable` sets it
`open`, and a previously-`fixed` remediation that retests
still-vulnerable is flagged a regression.

remediation.py never authorizes.

Exit codes: 0 ok; 2 bad input; 5 policy violation (unverified finding /
register tamper).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _common as C  # noqa: E402

STATUSES = ("open", "in-progress", "fixed", "mitigated", "wontfix")


def eprint(m: str) -> None:
    print(m, file=sys.stderr)


def _load(eng_dir: Path) -> list[dict] | None:
    try:
        return C.load_remediation(eng_dir)
    except C.YamlSubsetError as e:
        eprint(f"remediation register unreadable (fail closed): {e}")
        return None


def finding_state(eng_dir: Path, fid: str) -> str | None:
    sp = Path(eng_dir) / "findings" / fid / "state"
    if not sp.exists():
        return None
    return sp.read_text(encoding="utf-8").strip()


def cmd_set(eng_dir: Path, args) -> int:
    fid = str(args.set or "").strip()
    status = str(args.status or "").strip()
    owner = str(args.owner or "").strip()
    if status not in STATUSES:
        eprint(f"--status must be one of {STATUSES}")
        return 2
    if not owner:
        eprint('--set requires --owner "<name>"')
        return 2
    state = finding_state(eng_dir, fid)
    if state is None:
        eprint(f"no such finding {fid}")
        return 2
    if state not in C.VERIFIED_FINDING_STATES:
        eprint(f"remediation is for verified+ findings "
              f"({fid} is {state})")
        return 5
    if _load(eng_dir) is None:
        return 5
    existing = C.latest_remediation_for(eng_dir, fid)
    rid = str(existing["id"]) if existing else C.next_remediation_id(eng_dir)
    entry = {
        "id": rid,
        "finding": fid,
        "owner": owner,
        "status": status,
        "due": str(args.due or ""),
        "note": str(args.note or ""),
        "ts": C.iso_now(),
    }
    C.append_chained(C.remediation_manifest_path(eng_dir), entry)
    print(rid)
    return 0


def cmd_status(eng_dir: Path, args) -> int:
    items = _load(eng_dir)
    if items is None:
        return 5
    if not items:
        print("remediation: (no register)")
        return 0
    resolved = set(C.REMEDIATION_RESOLVED)
    print("remediation roadmap:")
    for r in items:
        status = str(r.get("status") or "?")
        flag = "" if status in resolved else " OPEN"
        reg = " REGRESSION" if r.get("regression") else ""
        due = f"  due {r.get('due')}" if r.get("due") else ""
        print(f"  {r.get('id')}  {r.get('finding')}  {status}{flag}{reg}  "
              f"owner={r.get('owner')}{due}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="remediation.py",
        description="Remediation register (append-only, hash-chained). "
                    "Tracks whether finding advice was acted on; never "
                    "authorizes.")
    ap.add_argument("--engagement", required=True)
    ap.add_argument("--repo-root", default=None)
    ap.add_argument("--set", metavar="F-NNN")
    ap.add_argument("--status", nargs="?", const=True, default=None,
                    metavar="STATUS",
                    help="new status with --set, or alone to print the "
                         "roadmap")
    ap.add_argument("--owner", default=None)
    ap.add_argument("--due", default=None)
    ap.add_argument("--note", default=None)
    args = ap.parse_args(argv)

    eng_dir = C.engagement_dir(args.engagement, args.repo_root)
    if not eng_dir.is_dir():
        eprint(f"no such engagement {args.engagement} ({eng_dir})")
        return 2

    if args.set:
        if not isinstance(args.status, str):
            eprint("--set requires --status <open|in-progress|fixed|"
                   "mitigated|wontfix>")
            return 2
        return cmd_set(eng_dir, args)
    if args.status is not None:
        return cmd_status(eng_dir, args)
    eprint("choose --set <F-NNN> --status <STATUS> --owner <name> | --status")
    return 2


if __name__ == "__main__":
    sys.exit(main())
