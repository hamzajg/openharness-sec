#!/usr/bin/env python3
"""detection.py — detection and evasion calibration ledger (SPEC §6.13).

  detection.py --engagement <name> [--repo-root <repo>] \
      --set F-NNN --expected evaded|detected|partial \
      --telemetry edr|siem|ndr|ids|none|unknown --decision <d-NNNN> \
      [--technique <t>] [--target <t>]
  detection.py --engagement <name> [--repo-root <repo>] \
      --observe D-NNN --observed alert|no-alert --decision <d-NNNN>
  detection.py --engagement <name> [--repo-root <repo>] --status

The ledger (`detections/DETECTIONS.manifest`) is append-only and
hash-chained, one line per calibration. A calibration is backed by the
demonstrating activity's authorize decision — it is tied to a thing that
happened, not an opinion. Blue team records what was observed.

detection.py never authorizes.

Exit codes: 0 ok; 2 bad input; 5 policy violation (bad/absent decision /
register tamper).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _common as C  # noqa: E402

EXPECTED = ("evaded", "detected", "partial")
TELEMETRY = ("edr", "siem", "ndr", "ids", "none", "unknown")
OBSERVED = ("alert", "no-alert", "unknown")


def eprint(m: str) -> None:
    print(m, file=sys.stderr)


def _load(eng_dir: Path) -> list[dict] | None:
    try:
        return C.load_detections(eng_dir)
    except C.YamlSubsetError as e:
        eprint(f"detection ledger unreadable (fail closed): {e}")
        return None


def cmd_set(eng_dir: Path, args) -> int:
    fid = str(args.set or "").strip()
    if not (Path(eng_dir) / "findings" / fid).is_dir():
        eprint(f"no such finding {fid}")
        return 2
    expected = str(args.expected or "").strip()
    if expected not in EXPECTED:
        eprint(f"--expected must be one of {EXPECTED}")
        return 2
    telemetry = str(args.telemetry or "").strip()
    if telemetry not in TELEMETRY:
        eprint(f"--telemetry must be one of {TELEMETRY}")
        return 2
    did = str(args.decision or "").strip()
    rec = C.find_decision(eng_dir, did) if did else None
    if rec is None or not (rec.get("action") == "authorize"
                           and rec.get("result") == "allowed"):
        eprint(f"calibration decision {did or '(none)'} is not an allowed "
              "authorize record — a calibration needs a backing activity "
              "(§6.13)")
        return 5
    if _load(eng_dir) is None:
        return 5
    did_new = C.next_detection_id(eng_dir)
    entry = {
        "id": did_new,
        "finding": fid,
        "technique": str(args.technique or ""),
        "target": str(args.target or ""),
        "expected": expected,
        "telemetry": telemetry,
        "observed": "unknown",
        "decision": did,
        "ts": C.iso_now(),
    }
    C.append_chained(C.detections_manifest_path(eng_dir), entry)
    print(did_new)
    return 0


def cmd_observe(eng_dir: Path, args) -> int:
    oid = str(args.observe or "").strip()
    observed = str(args.observed or "").strip()
    if observed not in OBSERVED:
        eprint(f"--observed must be one of {OBSERVED}")
        return 2
    items = _load(eng_dir)
    if items is None:
        return 5
    match = next((d for d in items if str(d.get("id")) == oid), None)
    if match is None:
        eprint(f"no such calibration {oid}")
        return 2
    did = str(args.decision or "").strip()
    rec = C.find_decision(eng_dir, did) if did else None
    if rec is None or not (rec.get("action") == "authorize"
                           and rec.get("result") == "allowed"):
        eprint(f"observation decision {did or '(none)'} is not an allowed "
              "authorize record (the correlation run is itself recorded)")
        return 5
    new = dict(match)
    new["observed"] = observed
    new["observe_decision"] = did
    new["ts"] = C.iso_now()
    C.append_chained(C.detections_manifest_path(eng_dir), new)
    print(f"{oid} -> observed={observed}")
    return 0


def cmd_status(eng_dir: Path, args) -> int:
    items = _load(eng_dir)
    if items is None:
        return 5
    if not items:
        print("detections: (no ledger)")
        return 0
    groups: dict[str, list[dict]] = {}
    for d in items:
        key = f"expected={d.get('expected')} observed={d.get('observed')}"
        groups.setdefault(key, []).append(d)
    print("detection calibration:")
    for key in sorted(groups):
        bucket = groups[key]
        print(f"  {key} ({len(bucket)}):")
        for d in bucket:
            print(f"    {d.get('id')}  {d.get('finding')}  "
                  f"telemetry={d.get('telemetry')}  "
                  f"technique={d.get('technique') or '-'}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="detection.py",
        description="Detection/evasion calibration ledger (append-only, "
                    "hash-chained). Records expected vs observed; never "
                    "authorizes.")
    ap.add_argument("--engagement", required=True)
    ap.add_argument("--repo-root", default=None)
    ap.add_argument("--set", metavar="F-NNN")
    ap.add_argument("--observe", metavar="D-NNN")
    ap.add_argument("--status", action="store_true")
    ap.add_argument("--expected", default=None)
    ap.add_argument("--telemetry", default=None)
    ap.add_argument("--observed", default=None)
    ap.add_argument("--technique", default=None)
    ap.add_argument("--target", default=None)
    ap.add_argument("--decision", default=None)
    args = ap.parse_args(argv)

    eng_dir = C.engagement_dir(args.engagement, args.repo_root)
    if not eng_dir.is_dir():
        eprint(f"no such engagement {args.engagement} ({eng_dir})")
        return 2

    if args.set:
        return cmd_set(eng_dir, args)
    if args.observe:
        return cmd_observe(eng_dir, args)
    if args.status:
        return cmd_status(eng_dir, args)
    eprint("choose --set <F-NNN> ... | --observe <D-NNN> ... | --status")
    return 2


if __name__ == "__main__":
    sys.exit(main())
