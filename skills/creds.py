#!/usr/bin/env python3
"""creds.py — credential custody register + scope-bound reuse (SPEC §6.14).

  creds.py --engagement <name> [--repo-root <repo>] \
      --register --source-decision <d-NNNN> --kind <k> \
      --binding "<t1,t2>" (--value <secret> | --value-file <path>) \
      [--loot L-NNN] [--custody "<name>"]
  creds.py --engagement <name> [--repo-root <repo>] \
      --use K-NNN --target <t> --decision <d-NNNN>
  creds.py --engagement <name> [--repo-root <repo>] \
      --revoke K-NNN --reason "..."
  creds.py --engagement <name> [--repo-root <repo>] \
      --destroy K-NNN --by "<name>" [--reason "..."]
  creds.py --engagement <name> [--repo-root <repo>] --status

The register (`creds/CREDS.manifest`) is append-only and hash-chained,
one line per credential. Registration is scope-bound: every member of
`--binding` must classify `in-scope` against scope.json (§3.4) or the
registration is refused (exit 6). The value is never stored — only its
sha256. Reuse passes the choke point (`scope.py authorize --cred K-NNN`).
Destruction requires an authorized principal (self-attestation refused).

creds.py never authorizes.

Exit codes: 0 ok; 2 bad input; 5 policy violation (bad decision /
self-attest / register tamper); 6 binding target out of scope.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _common as C  # noqa: E402

KINDS = ("password", "token", "key", "session", "cert", "other")


def eprint(m: str) -> None:
    print(m, file=sys.stderr)


def _load(eng_dir: Path) -> list[dict] | None:
    try:
        return C.load_creds(eng_dir)
    except C.YamlSubsetError as e:
        eprint(f"credential register unreadable (fail closed): {e}")
        return None


def _find(eng_dir: Path, kid: str) -> dict | None:
    try:
        return C.find_cred(eng_dir, kid)
    except C.YamlSubsetError as e:
        eprint(f"credential register unreadable (fail closed): {e}")
        return None


def cmd_register(eng_dir: Path, args) -> int:
    kind = str(args.kind or "").strip()
    if kind not in KINDS:
        eprint(f"--kind must be one of {KINDS}")
        return 2
    binding = [t.strip() for t in str(args.binding or "").split(",")
               if t.strip()]
    if not binding:
        eprint('--register requires --binding "<t1,t2>"')
        return 2
    did = str(args.source_decision or "").strip()
    rec = C.find_decision(eng_dir, did) if did else None
    if rec is None or not (rec.get("action") == "authorize"
                           and rec.get("result") == "allowed"):
        eprint(f"source decision {did or '(none)'} is not an allowed "
              "authorize record — a credential needs a capture event (§4.6)")
        return 5
    # scope-bound: every binding target must be in-scope (§3.4)
    out = [t for t in binding if C.classify_asset(eng_dir, t) != "in-scope"]
    if out:
        C.append_log(eng_dir, {"action": "cred", "result": "refused",
                               "reason": "binding out of scope",
                               "targets": out, "exit": 6})
        eprint(f"binding target(s) not in scope: {out} — a credential "
              "cannot be bound to a host the engagement may not touch")
        return 6
    value = args.value
    if value is None and args.value_file:
        src = Path(args.value_file)
        if not src.is_file():
            eprint(f"no such value file {src}")
            return 2
        value = src.read_text(encoding="utf-8").strip()
    if value is None:
        eprint("--register requires --value <secret> or --value-file <path>")
        return 2
    value_sha256 = C.sha256_text(str(value))
    if _load(eng_dir) is None:
        return 5
    kid = C.next_cred_id(eng_dir)
    custody = str(args.custody or "").strip()
    if not custody:
        try:
            custody = str(C.parse_auth(eng_dir).get("principal") or "")
        except Exception:
            custody = ""
    entry = {
        "id": kid,
        "source_decision": did,
        "loot_ref": str(args.loot or ""),
        "value_sha256": value_sha256,
        "kind": kind,
        "binding": binding,
        "custody": custody,
        "state": "live",
        "ts": C.iso_now(),
    }
    C.append_chained(C.creds_manifest_path(eng_dir), entry)
    print(kid)
    return 0


def cmd_use(eng_dir: Path, args) -> int:
    kid = str(args.use or "").strip()
    cred = _find(eng_dir, kid)
    if cred is None:
        eprint(f"no such credential {kid}")
        return 2
    target = str(args.target or "").strip()
    if not target:
        eprint("--use requires --target")
        return 2
    if target not in [str(x) for x in (cred.get("binding") or [])]:
        eprint(f"target {target} is outside {kid}'s binding")
        return 6
    did = str(args.decision or "").strip()
    rec = C.find_decision(eng_dir, did) if did else None
    if rec is None or not (rec.get("action") == "authorize"
                           and rec.get("result") == "allowed"):
        eprint(f"use decision {did or '(none)'} is not an allowed "
              "authorize record")
        return 5
    new = dict(cred)
    uses = list(new.get("uses") or [])
    uses.append({"ts": C.iso_now(), "target": target, "decision": did})
    new["uses"] = uses
    C.append_chained(C.creds_manifest_path(eng_dir), new)
    print(f"{kid} used against {target} (decision {did})")
    return 0


def cmd_revoke(eng_dir: Path, args) -> int:
    kid = str(args.revoke or "").strip()
    cred = _find(eng_dir, kid)
    if cred is None:
        eprint(f"no such credential {kid}")
        return 2
    new = dict(cred)
    new["state"] = "revoked"
    new["reason"] = str(args.reason or "")
    C.append_chained(C.creds_manifest_path(eng_dir), new)
    print(f"{kid} -> revoked")
    return 0


def cmd_destroy(eng_dir: Path, args) -> int:
    kid = str(args.destroy or "").strip()
    cred = _find(eng_dir, kid)
    if cred is None:
        eprint(f"no such credential {kid}")
        return 2
    by = str(args.by or "").strip()
    principals = C.authorized_principals(eng_dir)
    if not by or by not in principals:
        eprint(f"attesting party {by!r} is not an authorized principal "
              "(self-attestation is refused)")
        return 5
    new = dict(cred)
    new["state"] = "destroyed"
    new["destroyed_by"] = by
    new["reason"] = str(args.reason or "")
    C.append_chained(C.creds_manifest_path(eng_dir), new)
    print(f"{kid} -> destroyed (by {by}; value gone, hash retained)")
    return 0


def cmd_status(eng_dir: Path, args) -> int:
    items = _load(eng_dir)
    if items is None:
        return 5
    if not items:
        print("creds: (no register)")
        return 0
    print("credential custody:")
    for c in items:
        state = str(c.get("state") or "?")
        flag = " LIVE" if state == "live" else ""
        print(f"  {c.get('id')}  {c.get('kind')}  state={state}{flag}  "
              f"binding={c.get('binding')}  custody={c.get('custody')}  "
              f"sha256={str(c.get('value_sha256'))[:16]}…")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="creds.py",
        description="Credential custody register (append-only, "
                    "hash-chained). Scope-bound registration; never "
                    "authorizes.")
    ap.add_argument("--engagement", required=True)
    ap.add_argument("--repo-root", default=None)
    ap.add_argument("--register", action="store_true")
    ap.add_argument("--use", metavar="K-NNN")
    ap.add_argument("--revoke", metavar="K-NNN")
    ap.add_argument("--destroy", metavar="K-NNN")
    ap.add_argument("--status", action="store_true")
    ap.add_argument("--source-decision", dest="source_decision", default=None)
    ap.add_argument("--kind", default=None)
    ap.add_argument("--binding", default=None)
    ap.add_argument("--value", default=None,
                    help="the secret — hashed, never stored")
    ap.add_argument("--value-file", dest="value_file", default=None,
                    help="file containing the secret (hashed, not stored)")
    ap.add_argument("--loot", default=None, metavar="L-NNN")
    ap.add_argument("--custody", default=None)
    ap.add_argument("--target", default=None)
    ap.add_argument("--decision", default=None)
    ap.add_argument("--by", default=None)
    ap.add_argument("--reason", default=None)
    args = ap.parse_args(argv)

    eng_dir = C.engagement_dir(args.engagement, args.repo_root)
    if not eng_dir.is_dir():
        eprint(f"no such engagement {args.engagement} ({eng_dir})")
        return 2

    if args.register:
        return cmd_register(eng_dir, args)
    if args.use:
        return cmd_use(eng_dir, args)
    if args.revoke:
        return cmd_revoke(eng_dir, args)
    if args.destroy:
        return cmd_destroy(eng_dir, args)
    if args.status:
        return cmd_status(eng_dir, args)
    eprint("choose --register | --use <K-NNN> | --revoke <K-NNN> | "
           "--destroy <K-NNN> | --status")
    return 2


if __name__ == "__main__":
    sys.exit(main())
