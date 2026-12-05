#!/usr/bin/env python3
"""scaffold.py — create an engagement directory (OPENHARNESS-SEC-SPEC §2.1).

  scaffold.py --name <name> --mode <mode> [--repo-root <path>]

Refuses if the engagement directory already exists. Emits a checklist of
fields the human must fill before validate. Records a `scaffold` event
in .auth/decisions.log.
"""

from __future__ import annotations

import argparse
import hashlib
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _common as C  # noqa: E402


def template_hash(mode: str) -> str:
    tdir = C.template_file("engagement", mode)
    h = hashlib.sha256()
    for p in sorted(tdir.rglob("*")):
        if p.is_file():
            h.update(str(p.relative_to(tdir)).encode())
            h.update(p.read_bytes())
    return h.hexdigest()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="scaffold.py")
    ap.add_argument("--name", required=True)
    ap.add_argument("--mode", required=True,
                    choices=["assessment", "redteam", "blueteam",
                             "bounty", "ctf"])
    ap.add_argument("--repo-root", default=None)
    args = ap.parse_args(argv)

    # mode pack must exist and parse (unknown class/gate ids fail here)
    try:
        pack = C.load_mode_pack(args.mode)
    except C.YamlSubsetError as e:
        print(f"mode pack invalid: {e}", file=sys.stderr)
        return 2
    tdir = C.template_file("engagement", args.mode)
    if not tdir.is_dir():
        print(f"no engagement template for mode {args.mode}",
              file=sys.stderr)
        return 2

    eng_dir = C.engagement_dir(args.name, args.repo_root)
    if eng_dir.exists():
        print(f"refusing: {eng_dir} already exists (no silent reuse)",
              file=sys.stderr)
        return 2

    eng_dir.mkdir(parents=True)
    for item in tdir.iterdir():
        dest = eng_dir / item.name
        if item.is_dir():
            shutil.copytree(item, dest)
        else:
            shutil.copy2(item, dest)
    (eng_dir / ".auth").mkdir(exist_ok=True)
    (eng_dir / ".auth" / "gates").mkdir(exist_ok=True)
    (eng_dir / "findings").mkdir(exist_ok=True)
    (eng_dir / "report").mkdir(exist_ok=True)
    if args.mode == "blueteam":
        (eng_dir / "blue").mkdir(exist_ok=True)

    # scaffold event into decisions.log (hash-chained from genesis)
    C.append_log(eng_dir, {
        "action": "scaffold", "mode": args.mode,
        "template_hash": template_hash(args.mode),
        "spec_version": C.SPEC_VERSION,
    })

    # seed workspace-level artifacts inside the target repo (spec 1.2.0):
    # pentest/INFRA.md infra/topology spec + per-repo techniques library
    ws_root = Path(args.repo_root) if args.repo_root else C.code_root()
    pentest_dir = ws_root / "pentest"
    infra_tpl = C.template_file("pentest", "INFRA.md")
    infra_dst = pentest_dir / "INFRA.md"
    if infra_tpl.exists() and not infra_dst.exists():
        pentest_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(infra_tpl, infra_dst)
    tech_dir = ws_root / "techniques"
    man_dst = tech_dir / "LIBRARY.manifest"
    if not man_dst.exists():
        tech_dir.mkdir(parents=True, exist_ok=True)
        man_dst.write_text(
            "# LIBRARY.manifest — chain head for the technique library\n"
            "# entries: ordered list of technique ids (T-<CAT>-<nnn>)\n"
            "# head: self-hash of the last entry's meta.yaml\n"
            f"entries: []\nhead: null\nspec_version: {C.SPEC_VERSION}\n",
            encoding="utf-8")

    print(f"scaffolded {eng_dir}")
    if args.repo_root:
        print(f"workspace: {ws_root} (pentest/ + techniques/ are"
              " repo-local)")
    print("\nBefore validate, the human principal must fill in AUTH.md:")
    print("  [ ] principal            — full legal name (not a role)")
    print("  [ ] organization")
    print("  [ ] engagement_name      — must equal the directory name")
    print("  [ ] window_start/end     — ISO 8601")
    print("  [ ] authorization_doc    — contract/SOW/program reference")
    print("  [ ] scope.allow/deny     — targets this engagement may touch")
    print("  [ ] signature.body_hash  — see SELF/blocks/authorization.md")
    print("\nThen review GATES.md ## ROE (denials, gates, rate limits,"
          " quiet hours). Only the principal may edit GATES.md — any"
          " edit invalidates validated.json.")
    rr = f" --repo-root {args.repo_root}" if args.repo_root else ""
    print(f"\nNext: python3 skills/scope.py --engagement {args.name}{rr}"
          " --action=validate")
    return 0


if __name__ == "__main__":
    sys.exit(main())
