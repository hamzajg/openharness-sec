#!/usr/bin/env python3
"""risk.py — risk register and prioritization (SPEC §6.15).

  risk.py --engagement <name> [--repo-root <repo>] \
      --add --likelihood <l> --impact <i> (--finding F-NNN | --change C-NNN) \
      [--owner "<name>"] [--treatment <t>] [--note "..."]
  risk.py --engagement <name> [--repo-root <repo>] \
      --treat X-NNN --treatment <t> [--note "..."]
  risk.py --engagement <name> [--repo-root <repo>] \
      --accept X-NNN --by "<name>" --reason "..."
  risk.py --engagement <name> [--repo-root <repo>] \
      --close X-NNN [--as mitigated|closed]
  risk.py --engagement <name> [--repo-root <repo>] --status

The register (`risk/RISK.manifest`) is append-only and hash-chained, one
line per risk. A risk is anchored, never invented: `--add` is refused
(exit 2) unless the named finding exists at `verified`+ (§6.2) or the
named change exists and is `attested` (§6.10). `severity` and `priority`
are **derived** from `likelihood × impact` (§5.7 weights), never
hand-set. `--accept` marks a risk accepted and requires an authorized
principal (agent self-acceptance is refused). `--close` marks a risk
mitigated/closed only once its anchored finding's remediation (§6.12) is
resolved.

risk.py never authorizes and never touches a target.

Exit codes: 0 ok; 2 bad input / unanchored; 5 policy violation
(self-accept / premature close / register tamper); 6 anchor not on disk.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _common as C  # noqa: E402


def eprint(m: str) -> None:
    print(m, file=sys.stderr)


def _load(eng_dir: Path) -> list[dict] | None:
    try:
        return C.load_risk(eng_dir)
    except C.YamlSubsetError as e:
        eprint(f"risk register unreadable (fail closed): {e}")
        return None


def _find(eng_dir: Path, rid: str) -> dict | None:
    try:
        return C.find_risk(eng_dir, rid)
    except C.YamlSubsetError as e:
        eprint(f"risk register unreadable (fail closed): {e}")
        return None


def finding_anchor_ok(eng_dir: Path, fid: str) -> bool:
    try:
        return fid in C.verified_finding_ids(eng_dir)
    except Exception:
        return False


def change_anchor_ok(eng_dir: Path, cid: str) -> bool:
    try:
        changes = C.load_changes(eng_dir)
    except C.YamlSubsetError:
        return False
    for ch in changes:
        if str(ch.get("id")) == cid and str(ch.get("state")) == "attested":
            return True
    return False


def cmd_add(eng_dir: Path, args) -> int:
    likelihood = str(args.likelihood or "").strip()
    impact = str(args.impact or "").strip()
    if likelihood not in C.RISK_LIKELIHOODS:
        eprint(f"--likelihood must be one of {C.RISK_LIKELIHOODS}")
        return 2
    if impact not in C.RISK_IMPACTS:
        eprint(f"--impact must be one of {C.RISK_IMPACTS}")
        return 2
    fid = str(args.finding or "").strip()
    cid = str(args.change or "").strip()
    if bool(fid) == bool(cid):
        eprint("--add requires exactly one of --finding F-NNN or "
               "--change C-NNN")
        return 2
    if fid:
        if not finding_anchor_ok(eng_dir, fid):
            eprint(f"finding {fid} is not at verified+ (§6.2) — a risk "
                   "must anchor an adjudicated artifact")
            return 6
    else:
        if not change_anchor_ok(eng_dir, cid):
            eprint(f"change {cid} does not exist or is not attested (§6.10)")
            return 6
    treatment = str(args.treatment or "").strip()
    if treatment and treatment not in C.RISK_TREATMENTS:
        eprint(f"--treatment must be one of {C.RISK_TREATMENTS}")
        return 2
    severity = C.derived_severity(likelihood, impact)
    priority = C.derived_priority(severity)
    if _load(eng_dir) is None:
        return 5
    entry = {
        "id": C.next_risk_id(eng_dir),
        "finding": fid,
        "change": cid,
        "likelihood": likelihood,
        "impact": impact,
        "severity": severity,
        "priority": priority,
        "status": "open",
        "owner": str(args.owner or "").strip(),
        "treatment": treatment,
        "note": str(args.note or ""),
        "ts": C.iso_now(),
    }
    C.append_chained(C.risk_manifest_path(eng_dir), entry)
    print(f"{entry['id']} {severity.upper()} {priority} "
          f"(likelihood={likelihood} impact={impact})")
    return 0


def cmd_treat(eng_dir: Path, args) -> int:
    rid = str(args.treat or "").strip()
    risk = _find(eng_dir, rid)
    if risk is None:
        eprint(f"no such risk {rid}")
        return 2
    treatment = str(args.treatment or "").strip()
    if treatment not in C.RISK_TREATMENTS:
        eprint(f"--treatment must be one of {C.RISK_TREATMENTS}")
        return 2
    new = dict(risk)
    new["treatment"] = treatment
    if str(new.get("status")) in ("open",):
        new["status"] = "treating"
    if args.note is not None:
        new["note"] = str(args.note)
    C.append_chained(C.risk_manifest_path(eng_dir), new)
    print(f"{rid} -> treatment={treatment} status={new.get('status')}")
    return 0


def cmd_accept(eng_dir: Path, args) -> int:
    rid = str(args.accept or "").strip()
    risk = _find(eng_dir, rid)
    if risk is None:
        eprint(f"no such risk {rid}")
        return 2
    by = str(args.by or "").strip()
    principals = C.authorized_principals(eng_dir)
    if not by or by not in principals:
        eprint(f"accepting party {by!r} is not an authorized principal "
              "(agent self-acceptance is refused)")
        return 5
    new = dict(risk)
    new["status"] = "accepted"
    new["accepted_by"] = by
    new["reason"] = str(args.reason or "")
    C.append_chained(C.risk_manifest_path(eng_dir), new)
    print(f"{rid} -> accepted (by {by}; severity "
          f"{risk.get('severity')})")
    return 0


def cmd_close(eng_dir: Path, args) -> int:
    rid = str(args.close or "").strip()
    risk = _find(eng_dir, rid)
    if risk is None:
        eprint(f"no such risk {rid}")
        return 2
    as_status = str(args.as_ or "closed").strip()
    if as_status not in ("mitigated", "closed"):
        eprint("--as must be mitigated or closed")
        return 2
    fid = str(risk.get("finding") or "").strip()
    if fid:
        try:
            rem = C.latest_remediation_for(eng_dir, fid)
        except C.YamlSubsetError as e:
            eprint(f"remediation register unreadable (fail closed): {e}")
            return 5
        if rem is None or \
                str(rem.get("status")) not in C.REMEDIATION_RESOLVED:
            eprint(f"finding {fid}'s remediation is not resolved (§6.12) — "
                   "a risk cannot close ahead of the fix")
            return 5
    new = dict(risk)
    new["status"] = as_status
    C.append_chained(C.risk_manifest_path(eng_dir), new)
    print(f"{rid} -> {as_status}")
    return 0


def cmd_status(eng_dir: Path, args) -> int:
    items = _load(eng_dir)
    if items is None:
        return 5
    if not items:
        print("risk: (no register)")
        return 0
    order = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}
    items = sorted(items, key=lambda r: (order.get(str(r.get("priority")), 9),
                                         str(r.get("id"))))
    open_n = sum(1 for r in items if str(r.get("status")) not in
                 C.RISK_RESOLVED)
    acc_n = sum(1 for r in items if str(r.get("status")) == "accepted")
    print(f"risk register ({len(items)} risk(s); "
          f"{open_n} open; {acc_n} accepted):")
    for r in items:
        anchor = r.get("finding") or r.get("change") or "-"
        print(f"  {r.get('id')}  {r.get('priority')}  "
              f"{str(r.get('severity')).upper():8}  "
              f"status={r.get('status')}  anchor={anchor}  "
              f"treatment={r.get('treatment') or '-'}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="risk.py",
        description="Risk register (append-only, hash-chained). Anchored "
                    "risks; derived severity/priority; never authorizes.")
    ap.add_argument("--engagement", required=True)
    ap.add_argument("--repo-root", default=None)
    ap.add_argument("--add", action="store_true")
    ap.add_argument("--treat", metavar="X-NNN")
    ap.add_argument("--accept", metavar="X-NNN")
    ap.add_argument("--close", metavar="X-NNN")
    ap.add_argument("--status", action="store_true")
    ap.add_argument("--likelihood", default=None)
    ap.add_argument("--impact", default=None)
    ap.add_argument("--finding", default=None, metavar="F-NNN")
    ap.add_argument("--change", default=None, metavar="C-NNN")
    ap.add_argument("--owner", default=None)
    ap.add_argument("--treatment", default=None)
    ap.add_argument("--note", default=None)
    ap.add_argument("--by", default=None)
    ap.add_argument("--reason", default=None)
    ap.add_argument("--as", dest="as_", default=None)
    args = ap.parse_args(argv)

    eng_dir = C.engagement_dir(args.engagement, args.repo_root)
    if not eng_dir.is_dir():
        eprint(f"no such engagement {args.engagement} ({eng_dir})")
        return 2

    if args.add:
        return cmd_add(eng_dir, args)
    if args.treat:
        return cmd_treat(eng_dir, args)
    if args.accept:
        return cmd_accept(eng_dir, args)
    if args.close:
        return cmd_close(eng_dir, args)
    if args.status:
        return cmd_status(eng_dir, args)
    eprint("choose --add | --treat <X-NNN> | --accept <X-NNN> | "
           "--close <X-NNN> | --status")
    return 2


if __name__ == "__main__":
    sys.exit(main())
