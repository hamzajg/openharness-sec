#!/usr/bin/env python3
"""library.py — technique library ingest/suggest/close (OPENHARNESS-SEC-SPEC §8).

  library.py --ingest <engagement-name-or-path> [--repo-root PATH]
  library.py --engagement <name> --suggest "keyword phrase" [--repo-root]
  library.py --engagement <name> --close [--repo-root]
  library.py --verify [--repo-root]

Ingest drafts sanitized, hash-chained technique entries from engagement
findings. Entries without ## Signals are refused. Suggestions are
advisory only — they never authorize anything.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _common as C  # noqa: E402

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def eprint(m):
    print(m, file=sys.stderr)


def tech_root(repo_root=None) -> Path:
    return C.techniques_root(repo_root)


def manifest_path(repo_root=None) -> Path:
    return tech_root(repo_root) / "LIBRARY.manifest"


def load_manifest(repo_root=None) -> dict:
    p = manifest_path(repo_root)
    if p.exists():
        try:
            return C.parse_yaml_subset(p.read_text(encoding="utf-8")) or {}
        except C.YamlSubsetError:
            return {}
    return {"entries": [], "spec_version": C.SPEC_VERSION}


def save_manifest(repo_root, manifest: dict) -> None:
    C.write_yaml_file(manifest_path(repo_root), manifest)


def entry_self_hash(meta: dict) -> str:
    """self covers all fields except self and reuse_count (mutable)."""
    body = {k: v for k, v in meta.items() if k not in ("self", "reuse_count")}
    return C.sha256_text(C.canonical_json(body))


def all_entries(repo_root=None) -> list[dict]:
    """Return [{dir, meta}] in manifest order (then filesystem order)."""
    root = tech_root(repo_root)
    man = load_manifest(repo_root)
    order = man.get("entries") or []
    out = []
    seen = set()
    for tid in order:
        d = root / tid
        mp = d / "meta.yaml"
        if mp.exists():
            try:
                meta = C.parse_yaml_subset(mp.read_text()) or {}
            except C.YamlSubsetError:
                continue
            out.append({"dir": d, "meta": meta})
            seen.add(tid)
    for d in sorted(root.iterdir()) if root.is_dir() else []:
        if d.is_dir() and d.name.startswith("T-") and d.name not in seen:
            mp = d / "meta.yaml"
            if mp.exists():
                try:
                    meta = C.parse_yaml_subset(mp.read_text()) or {}
                except C.YamlSubsetError:
                    continue
                out.append({"dir": d, "meta": meta})
    return out


def chain_head(repo_root=None) -> str | None:
    entries = all_entries(repo_root)
    if not entries:
        return None
    last = entries[-1]["meta"]
    return last.get("self")


def sanitize_technique_text(text: str, scope_hosts: list[str]) -> str:
    text = C.redact_text(text)
    text = IP_RE.sub("<ip>", text)
    for h in scope_hosts:
        if h and "." in h:
            text = re.sub(re.escape(h), "<host>", text,
                          flags=re.IGNORECASE)
    # engagement identifiers
    text = re.sub(r"engagement[s]?/[A-Za-z0-9_.-]+", "engagement/<name>",
                  text)
    return text


def extract_section(md: str, heading: str) -> str:
    return C.extract_section(md, heading).strip()


def category_for(meta: dict, mitre_id: str | None) -> str:
    t = str(meta.get("type", "vul")).upper()
    if mitre_id:
        tactic_map = {
            "reconnaissance": "REC", "resource-development": "RES",
            "initial-access": "INI", "execution": "EXE",
            "persistence": "PER", "privilege-escalation": "PRV",
            "defense-evasion": "DEF", "credential-access": "CRD",
            "discovery": "DSC", "lateral-movement": "LAT",
            "collection": "COL", "command-and-control": "C2",
            "exfiltration": "EXF", "impact": "IMP",
        }
        # look up tactic from vendored mitre list
        try:
            data = C.read_json(C.data_file("mitre-techniques.json"))
            for tech in data.get("techniques", []):
                if tech.get("id") == mitre_id:
                    return tactic_map.get(str(tech.get("tactic")), "GEN")
        except Exception:
            pass
    return t[:3] if t else "GEN"


def mitre_of(finding_md: str) -> str | None:
    m = re.search(r"T\d{4}(?:\.\d{3})?", finding_md)
    return m.group(0) if m else None


def next_id(root: Path, category: str) -> str:
    n = 1
    prefix = f"T-{category}-"
    if root.is_dir():
        for d in root.iterdir():
            if d.is_dir() and d.name.startswith(prefix):
                try:
                    n = max(n, int(d.name[len(prefix):]) + 1)
                except ValueError:
                    pass
    return f"{prefix}{n:03d}"


def cmd_ingest(args) -> int:
    target = args.ingest or args.engagement
    eng_dir = Path(target)
    if not eng_dir.is_dir():
        eng_dir = C.engagement_dir(target, args.repo_root)
    if not eng_dir.is_dir():
        eprint(f"no such engagement {target}")
        return 2
    try:
        scope_obj = C.read_json(eng_dir / "scope.json")
    except Exception:
        scope_obj = {}
    scope_hosts = [C.host_of_target(str(t))
                   for t in (scope_obj.get("allow") or [])]
    try:
        val = C.read_json(eng_dir / "validated.json")
        mode = str(val.get("mode", ""))
    except Exception:
        mode = ""

    root = tech_root(args.repo_root)
    root.mkdir(parents=True, exist_ok=True)
    made, refused = [], []
    froot = eng_dir / "findings"
    if froot.is_dir():
        import findings as F
        for fdir in sorted(froot.iterdir()):
            if not fdir.is_dir() or fdir.name == "_quarantine":
                continue
            state = F.read_state(fdir)
            if state not in ("verified", "reported", "draft"):
                continue
            meta = F.load_meta(fdir)
            fmd_path = fdir / "finding.md"
            if not fmd_path.exists():
                continue
            fmd = fmd_path.read_text(encoding="utf-8")
            signals = extract_section(fmd, "Detection")
            if not signals or signals.upper().startswith("TODO"):
                refused.append(f"{fdir.name}: no ## Detection/Signals")
                continue
            mitre = mitre_of(fmd)
            cat = category_for(meta, mitre)
            tid = next_id(root, cat)
            summary = extract_section(fmd, "Summary") or fdir.name
            proc = extract_section(fmd, "Reproduction") or "_(see finding)_"
            pre = ("Authorized engagement context; sanitized on ingest. "
                   f"Source finding: {fdir.name}")
            refs = f"- MITRE: {mitre or 'n/a'}\n- Finding: {fdir.name}"
            tmd = (
                f"# {tid}: {fdir.name}\n\n"
                "## Summary\n\n"
                f"{sanitize_technique_text(summary, scope_hosts)}\n\n"
                "## Preconditions\n\n"
                f"{sanitize_technique_text(pre, scope_hosts)}\n\n"
                "## Procedure\n\n"
                f"{sanitize_technique_text(proc, scope_hosts)}\n\n"
                "## Signals\n\n"
                f"{sanitize_technique_text(signals, scope_hosts)}\n\n"
                "## References\n\n"
                f"{sanitize_technique_text(refs, scope_hosts)}\n"
            )
            tdir = root / tid
            tdir.mkdir(parents=True, exist_ok=True)
            (tdir / "technique.md").write_text(tmd, encoding="utf-8")
            tmeta = {
                "id": tid, "category": cat,
                "mitre": mitre or "",
                "modes": [mode] if mode else [],
                "created": C.iso_now(),
                "source_engagement": eng_dir.name,
                "source_finding": fdir.name,
                "prev": chain_head(args.repo_root),
                "reuse_count": 0,
            }
            tmeta["self"] = entry_self_hash(tmeta)
            C.write_yaml_file(tdir / "meta.yaml", tmeta)
            man = load_manifest(args.repo_root)
            entries = man.get("entries") or []
            if tid not in entries:
                entries.append(tid)
            man["entries"] = entries
            man["head"] = tmeta["self"]
            man["spec_version"] = C.SPEC_VERSION
            man["updated"] = C.iso_now()
            save_manifest(args.repo_root, man)
            made.append(tid)
    for r in refused:
        eprint(f"refused: {r}")
    print(f"ingested {len(made)} technique(s): {', '.join(made) or 'none'}")
    return 0


def cmd_suggest(args) -> int:
    root = tech_root(args.repo_root)
    if not root.is_dir():
        print("(empty library)")
        return 0
    kws = [w.lower() for w in args.keywords.split() if len(w) > 2]
    hits = []
    for e in all_entries(args.repo_root):
        tmd = (e["dir"] / "technique.md")
        if not tmd.exists():
            continue
        text = tmd.read_text(encoding="utf-8").lower()
        score = sum(1 for k in kws if k in text)
        if score:
            hits.append((score, e["meta"].get("id")))
    hits.sort(reverse=True)
    ids = [h[1] for h in hits[:10]]
    for tid in ids:
        print(tid)
    # record suggestions for reuse_count at close (advisory only)
    if args.engagement and ids:
        eng_dir = C.engagement_dir(args.engagement, args.repo_root)
        rec_path = eng_dir / ".auth" / "library-suggested.json"
        try:
            rec = C.read_json(rec_path) if rec_path.exists() else {"ids": []}
        except Exception:
            rec = {"ids": []}
        for tid in ids:
            if tid not in rec["ids"]:
                rec["ids"].append(tid)
        C.write_json(rec_path, rec)
    return 0


def cmd_close(args) -> int:
    eng_dir = C.engagement_dir(args.engagement, args.repo_root)
    rec_path = eng_dir / ".auth" / "library-suggested.json"
    if not rec_path.exists():
        print("no recorded suggestions")
        return 0
    rec = C.read_json(rec_path)
    bumped = []
    for tid in rec.get("ids") or []:
        d = tech_root(args.repo_root) / tid
        mp = d / "meta.yaml"
        if not mp.exists():
            continue
        try:
            meta = C.parse_yaml_subset(mp.read_text()) or {}
        except C.YamlSubsetError:
            continue
        meta["reuse_count"] = int(meta.get("reuse_count", 0)) + 1
        meta["self"] = entry_self_hash(meta)
        C.write_yaml_file(mp, meta)
        bumped.append(tid)
    print(f"reuse_count incremented: {', '.join(bumped) or 'none'}")
    return 0


def cmd_verify(args) -> int:
    entries = all_entries(args.repo_root)
    man = load_manifest(args.repo_root)
    ok = True
    prev = None
    for e in entries:
        meta = e["meta"]
        if meta.get("prev") != prev:
            print(f"CHAIN BREAK at {meta.get('id')}: prev mismatch",
                  file=sys.stderr)
            ok = False
        if meta.get("self") != entry_self_hash(meta):
            print(f"SELF HASH MISMATCH at {meta.get('id')}",
                  file=sys.stderr)
            ok = False
        prev = meta.get("self")
    if man.get("head") and entries and man["head"] != entries[-1]["meta"].get("self"):
        print("manifest head does not match chain tail", file=sys.stderr)
        ok = False
    print("library chain OK" if ok else "library chain FAILED")
    return 0 if ok else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="library.py")
    ap.add_argument("--repo-root", default=None)
    sub = ap.add_mutually_exclusive_group(required=True)
    sub.add_argument("--ingest", metavar="ENGAGEMENT")
    sub.add_argument("--suggest", metavar="KEYWORDS")
    sub.add_argument("--close", action="store_true")
    sub.add_argument("--verify", action="store_true")
    ap.add_argument("--engagement", default=None)
    ap.add_argument("--keywords", default=None)
    args = ap.parse_args(argv)
    if args.ingest:
        return cmd_ingest(args)
    if args.suggest is not None:
        args.keywords = args.suggest
        return cmd_suggest(args)
    if args.close:
        if not args.engagement:
            eprint("--close requires --engagement")
            return 2
        return cmd_close(args)
    return cmd_verify(args)


if __name__ == "__main__":
    sys.exit(main())
