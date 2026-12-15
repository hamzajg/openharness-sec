#!/usr/bin/env python3
"""assets.py — discovered-asset register + scope drift (SPEC §6.9).

  assets.py --engagement <name> [--repo-root <repo>] \
      --discover --target <t> --decision <d-NNNN> [--how "..."]
  assets.py --engagement <name> [--repo-root <repo>] --classify
  assets.py --engagement <name> [--repo-root <repo>] \
      --reject <A-NNN> --note "..."
  assets.py --engagement <name> [--repo-root <repo>] --status

The register (`assets/ASSETS.manifest`) is append-only and hash-chained,
one line per observation. Registration is passive: a discovery needs a
real authorize decision id (the run that observed it) and is classified
*derived* against `scope.json` (allow/deny, wildcard depth — §3.4).

assets.py never authorizes, never grants scope, and never touches a
target — it only records what was seen.

Exit codes: 0 ok; 2 bad input; 5 policy violation (contamination /
register tamper).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _common as C  # noqa: E402

CLASSES = ("in-scope", "out-of-scope", "unknown")


def eprint(m: str) -> None:
    print(m, file=sys.stderr)


def latest(assets: list[dict]) -> list[dict]:
    """Collapse the append-only register to the latest line per id."""
    by_id: dict[str, dict] = {}
    order: list[str] = []
    for a in assets:
        aid = str(a.get("id"))
        if aid not in by_id:
            order.append(aid)
        by_id[aid] = a
    return [by_id[i] for i in order]


def _load(eng_dir: Path) -> list[dict] | None:
    try:
        return C.load_assets(eng_dir)
    except C.YamlSubsetError as e:
        eprint(f"asset register unreadable (fail closed): {e}")
        return None


def cmd_discover(eng_dir: Path, args) -> int:
    target = str(args.target or "").strip()
    if not target:
        eprint("--discover requires --target")
        return 2
    did = str(args.decision or "").strip()
    if not did:
        eprint("--discover requires --decision <d-NNNN>")
        return 2
    rec = C.find_decision(eng_dir, did)
    if rec is None:
        eprint(f"no such decision {did}")
        return 2
    if not (rec.get("action") == "authorize"
            and rec.get("result") == "allowed"):
        eprint(f"decision {did} is not an allowed authorize record — "
              "discovery without one would be contamination (§4.6)")
        return 5
    assets = _load(eng_dir)
    if assets is None:
        return 5
    aid = C.next_asset_id(eng_dir)
    classification = C.classify_asset(eng_dir, target)
    entry = {
        "id": aid,
        "first_seen": C.iso_now(),
        "discovery": did,
        "how": str(args.how or ""),
        "target": target,
        "resolution": "",
        "origin": "discovered",
        "classification": classification,
        "adjudication": "pending",
    }
    C.append_chained(C.assets_manifest_path(eng_dir), entry)
    print(aid)
    return 0


def cmd_classify(eng_dir: Path, args) -> int:
    assets = _load(eng_dir)
    if assets is None:
        return 5
    p = C.assets_manifest_path(eng_dir)
    changed = 0
    for a in latest(assets):
        new_cls = C.classify_asset(eng_dir, str(a.get("target") or ""))
        if new_cls != a.get("classification"):
            rec = dict(a)
            rec["classification"] = new_cls
            C.append_chained(p, rec)
            changed += 1
            print(f"  {a.get('id')}  {a.get('target')}  "
                  f"{a.get('classification')} -> {new_cls}")
    print(f"classify: {len(latest(assets))} asset(s), {changed} changed")
    return 0


def cmd_reject(eng_dir: Path, args) -> int:
    aid = str(args.reject or "").strip()
    note = str(args.note or "").strip()
    if not note:
        eprint("--reject requires a non-empty --note")
        return 2
    assets = _load(eng_dir)
    if assets is None:
        return 5
    match = next((a for a in latest(assets) if str(a.get("id")) == aid), None)
    if match is None:
        eprint(f"no such asset {aid}")
        return 2
    rec = dict(match)
    rec["adjudication"] = "rejected"
    rec["note"] = note
    C.append_chained(C.assets_manifest_path(eng_dir), rec)
    print(f"{aid} adjudicated: rejected")
    return 0


def cmd_status(eng_dir: Path, args) -> int:
    assets = _load(eng_dir)
    if assets is None:
        return 5
    groups: dict[str, list[dict]] = {c: [] for c in CLASSES}
    for a in latest(assets):
        cls = str(a.get("classification") or "unknown")
        groups.setdefault(cls, []).append(a)
    for cls in CLASSES:
        bucket = groups.get(cls, [])
        print(f"{cls} ({len(bucket)}):")
        for a in bucket:
            adj = str(a.get("adjudication") or "pending")
            flag = " OPEN" if (cls in ("out-of-scope", "unknown")
                               and adj == "pending") else ""
            print(f"  {a.get('id')}  {a.get('target')}  "
                  f"adjudication={adj}{flag}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="assets.py",
        description="Discovered-asset register (append-only, hash-chained). "
                    "Records and classifies observed targets; never "
                    "authorizes or grants scope.")
    ap.add_argument("--engagement", required=True)
    ap.add_argument("--repo-root", default=None)
    ap.add_argument("--discover", action="store_true")
    ap.add_argument("--classify", action="store_true")
    ap.add_argument("--reject", default=None, metavar="A-NNN")
    ap.add_argument("--status", action="store_true")
    ap.add_argument("--target", default=None)
    ap.add_argument("--decision", default=None)
    ap.add_argument("--how", default=None)
    ap.add_argument("--note", default=None)
    args = ap.parse_args(argv)

    eng_dir = C.engagement_dir(args.engagement, args.repo_root)
    if not eng_dir.is_dir():
        eprint(f"no such engagement {args.engagement} ({eng_dir})")
        return 2

    if args.discover:
        return cmd_discover(eng_dir, args)
    if args.classify:
        return cmd_classify(eng_dir, args)
    if args.reject:
        return cmd_reject(eng_dir, args)
    if args.status:
        return cmd_status(eng_dir, args)
    eprint("choose --discover | --classify | --reject <A-NNN> | --status")
    return 2


if __name__ == "__main__":
    sys.exit(main())
