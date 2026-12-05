#!/usr/bin/env python3
"""scenarios.py — manage the pentest/<name>/SCENARIOS.md checklist.

  scenarios.py --engagement <name> [--repo-root <repo>]
      --list | --status | --check S-NN [--finding F-...] [--note "..."]

SCENARIOS.md is the seeded test-case checklist shipped with each
engagement template (grouped by OWASP Top 10 / mode objectives).
Items look like:

  - [ ] S-06 SQL injection ... — class:exploit — mitre:T1190
  - [x] S-01 ... — class:enum — mitre:T1213 → F-002-...

--check flips an item to [x] and appends the finding link. Advisory
only: scenarios never authorize anything — scope.py still gates every
target-touching action.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _common as C  # noqa: E402

_ITEM_RE = re.compile(r"^- \[(?P<mark>[ xX])\] (?P<rest>.*)$")
_ID_RE = re.compile(r"\bS-\d+\b")


def scenarios_path(eng_dir: Path) -> Path:
    return eng_dir / "SCENARIOS.md"


def parse_items(text: str) -> list[dict]:
    items = []
    for line in text.splitlines():
        m = _ITEM_RE.match(line)
        if not m:
            continue
        rest = m.group("rest")
        sid = _ID_RE.search(rest)
        items.append({
            "line": line,
            "done": m.group("mark") != " ",
            "id": sid.group(0) if sid else None,
            "rest": rest,
        })
    return items


def cmd_list(eng_dir: Path) -> int:
    p = scenarios_path(eng_dir)
    if not p.exists():
        print(f"no SCENARIOS.md in {eng_dir}", file=sys.stderr)
        return 2
    for it in parse_items(p.read_text(encoding="utf-8")):
        mark = "x" if it["done"] else " "
        print(f"[{mark}] {it['rest']}")
    return 0


def cmd_status(eng_dir: Path) -> int:
    p = scenarios_path(eng_dir)
    if not p.exists():
        print(f"no SCENARIOS.md in {eng_dir}", file=sys.stderr)
        return 2
    items = parse_items(p.read_text(encoding="utf-8"))
    done = sum(1 for i in items if i["done"])
    total = len(items)
    pct = (100 * done // total) if total else 0
    print(f"{done}/{total} scenarios checked ({pct}%)")
    unt = [i["id"] or i["rest"][:40] for i in items if not i["done"]]
    if unt:
        print("unchecked:", ", ".join(unt))
    return 0


def cmd_check(eng_dir: Path, sid: str, finding: str | None,
              note: str | None) -> int:
    p = scenarios_path(eng_dir)
    if not p.exists():
        print(f"no SCENARIOS.md in {eng_dir}", file=sys.stderr)
        return 2
    lines = p.read_text(encoding="utf-8").splitlines()
    hit = None
    for idx, line in enumerate(lines):
        m = _ITEM_RE.match(line)
        if m:
            idm = _ID_RE.search(m.group("rest"))
            if idm and idm.group(0) == sid:
                hit = idx
                break
    if hit is None:
        print(f"scenario {sid} not found", file=sys.stderr)
        return 2
    line = lines[hit]
    m = _ITEM_RE.match(line)
    rest = m.group("rest")
    suffix = ""
    if finding:
        suffix += f" → {finding}"
    if note:
        suffix += f" ({note})"
    lines[hit] = f"- [x] {rest}{suffix}"
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"checked {sid}" + (f" → {finding}" if finding else ""))
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="scenarios.py")
    ap.add_argument("--engagement", required=True)
    ap.add_argument("--repo-root", default=None)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--list", action="store_true")
    g.add_argument("--status", action="store_true")
    g.add_argument("--check", metavar="S-NN")
    ap.add_argument("--finding", default=None)
    ap.add_argument("--note", default=None)
    args = ap.parse_args(argv)

    eng_dir = C.engagement_dir(args.engagement, args.repo_root)
    if not eng_dir.is_dir():
        print(f"no such engagement {args.engagement} "
              f"({eng_dir})", file=sys.stderr)
        return 2

    if args.list:
        return cmd_list(eng_dir)
    if args.status:
        return cmd_status(eng_dir)
    return cmd_check(eng_dir, args.check, args.finding, args.note)


if __name__ == "__main__":
    sys.exit(main())
