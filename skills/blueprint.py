#!/usr/bin/env python3
"""blueprint.py — engagement blueprints: distilled, sanitized learning.

  blueprint.py --distill --engagement <name> --repo-root <repo>
      [--slug <slug>] [--archetype <text>]
  blueprint.py --seal B-NNN
  blueprint.py --suggest <keywords>
  blueprint.py --verify | --list

A blueprint is the toolkit-level reflection of an engagement PATTERN —
approach, what worked, dead ends, detection notes — generalized far
enough that it holds no target-repo specifics (no hostnames, IPs,
client names, repo identifiers). Distill drafts from a
sources/<repo>/pentest/<name>/ engagement; the agent writes the
narrative sections; --seal sanitization-checks and hash-chains the
entry into blueprints/BLUEPRINTS.manifest.

Blueprints are advisory knowledge only — they never authorize anything.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _common as C  # noqa: E402
import library as L  # noqa: E402
import findings as F  # noqa: E402

# IPv4 literals, >=4-group IPv6 (so timestamps like 16:36:37 don't
# match), and '::'-compressed forms containing a-f (so '::1' relies on
# the literal token list and prose like std::cout can't match).
IP_RE = re.compile(
    r"\b(?:\d{1,3}\.){3}\d{1,3}\b"
    r"|(?<![0-9A-Za-z])(?:[0-9a-fA-F]{1,4}:){3,}[0-9a-fA-F]{1,4}"
    r"(?![0-9A-Za-z])"
    r"|(?<![0-9A-Za-z])(?=[0-9a-fA-F:]*[a-fA-F])"
    r"[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4})*::"
    r"(?:[0-9a-fA-F]{0,4}:)*[0-9a-fA-F]{0,4}(?![0-9A-Za-z])")

SECTIONS = ["Archetype", "Surface", "Approach", "What worked",
            "Dead ends", "Detection notes", "Reusable angles",
            "Provenance"]


# ---------------------------------------------------------------- store

def blueprints_root() -> Path:
    return C.code_root() / "blueprints"


def manifest_path() -> Path:
    return blueprints_root() / "BLUEPRINTS.manifest"


def load_manifest() -> dict:
    p = manifest_path()
    if p.exists():
        try:
            return C.parse_yaml_subset(p.read_text(encoding="utf-8")) or {}
        except C.YamlSubsetError:
            return {}
    return {"entries": [], "spec_version": C.SPEC_VERSION}


def save_manifest(man: dict) -> None:
    C.write_yaml_file(manifest_path(), man)


def all_entries() -> list[dict]:
    root = blueprints_root()
    man = load_manifest()
    order = man.get("entries") or []
    out, seen = [], set()
    for bid in order:
        d = find_entry(bid)
        if d is None or d.name in seen:
            continue
        mp = d / "meta.yaml"
        if not mp.exists():
            continue
        try:
            meta = C.parse_yaml_subset(mp.read_text()) or {}
        except C.YamlSubsetError:
            continue
        out.append({"dir": d, "meta": meta})
        seen.add(d.name)
    for d in sorted(root.iterdir()) if root.is_dir() else []:
        if d.is_dir() and d.name.startswith("B-") and d.name not in seen:
            mp = d / "meta.yaml"
            if mp.exists():
                try:
                    meta = C.parse_yaml_subset(mp.read_text()) or {}
                except C.YamlSubsetError:
                    continue
                out.append({"dir": d, "meta": meta})
    return out


def chain_head() -> str | None:
    """Self-hash of the last SEALED entry (drafts have no self)."""
    for e in reversed(all_entries()):
        s = e["meta"].get("self")
        if s:
            return s
    return None


def next_id() -> str:
    n = 1
    root = blueprints_root()
    if root.is_dir():
        for d in root.iterdir():
            m = re.match(r"^B-(\d{3})", d.name)
            if d.is_dir() and m:
                n = max(n, int(m.group(1)) + 1)
    return f"B-{n:03d}"


def find_entry(bid: str) -> Path | None:
    """Accept 'B-001' or the full 'B-001-slug' dir name."""
    root = blueprints_root()
    cands = [root / bid]
    if root.is_dir():
        cands += sorted(root.glob(f"{bid}-*"))
    for cand in cands:
        if (cand / "blueprint.md").exists():
            return cand
    return None


# ---------------------------------------------------------------- distill

def gather_engagement(eng_dir: Path) -> dict:
    data = {"findings": [], "scenarios": {"done": 0, "total": 0},
            "classes": {}, "egress": {}, "mode": "", "window": ""}
    try:
        val = C.read_json(eng_dir / "validated.json")
        data["mode"] = str(val.get("mode", ""))
        w = val.get("window") or {}
        data["window"] = f"{w.get('start','?')} → {w.get('end','?')}"
    except Exception:
        pass
    sp = eng_dir / "SCENARIOS.md"
    if sp.exists():
        items = [l for l in sp.read_text(encoding="utf-8").splitlines()
                 if re.match(r"^- \[[ xX]\]", l)]
        data["scenarios"]["total"] = len(items)
        data["scenarios"]["done"] = sum(
            1 for l in items if l.startswith("- [x]") or
            l.startswith("- [X]"))
    log = eng_dir / ".auth" / "decisions.log"
    if log.exists():
        for line in log.read_text(encoding="utf-8").splitlines():
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if rec.get("action") == "authorize" and \
                    rec.get("result") == "allowed":
                cls = str(rec.get("action_class", "?"))
                data["classes"][cls] = data["classes"].get(cls, 0) + 1
                eg = str(rec.get("egress") or "direct")
                data["egress"][eg] = data["egress"].get(eg, 0) + 1
    froot = eng_dir / "findings"
    if froot.is_dir():
        for fdir in sorted(froot.iterdir()):
            if not fdir.is_dir() or fdir.name == "_quarantine":
                continue
            state = F.read_state(fdir)
            if state == "draft":
                continue
            meta = F.load_meta(fdir)
            fmd = ""
            fp = fdir / "finding.md"
            if fp.exists():
                fmd = fp.read_text(encoding="utf-8")
            title = fdir.name
            m = re.search(r"^#\s+\S+\s+\[[^\]]+\]\s*(.+)$", fmd,
                          re.MULTILINE)
            if m:
                title = m.group(1).strip()
            mitre = L.mitre_of(fmd) or ""
            sev = str(meta.get("severity", ""))
            data["findings"].append({
                "id": fdir.name, "state": state, "severity": sev,
                "title": title, "mitre": mitre,
                "summary": C.extract_section(fmd, "Summary"),
            })
    return data


def forbidden_tokens(eng_dir: Path, repo_root: Path | None) -> list[str]:
    """Strings that must not appear in a sealed blueprint."""
    toks = set()
    try:
        scope_obj = C.read_json(eng_dir / "scope.json")
        for t in (scope_obj.get("allow") or []):
            h = C.host_of_target(str(t))
            if h:
                toks.add(h.lower())
    except Exception:
        pass
    if repo_root:
        toks.add(Path(repo_root).name.lower())
        toks.add(str(Path(repo_root).resolve()).lower())
    toks.add(eng_dir.name.lower())
    toks.add("localhost")
    toks.add("127.0.0.1")
    toks.add("::1")
    return sorted(t for t in toks if len(t) > 2)


def cmd_distill(args) -> int:
    eng_dir = C.engagement_dir(args.engagement, args.repo_root)
    if not eng_dir.is_dir():
        eprint(f"no such engagement {args.engagement} ({eng_dir})")
        return 2
    data = gather_engagement(eng_dir)
    repo_hash = C.sha256_text(
        str(Path(args.repo_root).resolve()) if args.repo_root
        else str(C.code_root()))
    hosts = []
    try:
        scope_obj = C.read_json(eng_dir / "scope.json")
        hosts = [C.host_of_target(str(t))
                 for t in (scope_obj.get("allow") or [])]
    except Exception:
        pass
    san = lambda s: L.sanitize_technique_text(s or "", hosts)  # noqa: E731

    bid = next_id()
    slug = args.slug or re.sub(r"[^a-z0-9]+", "-",
                               (args.archetype or data["mode"] or
                                "engagement").lower()).strip("-")[:40] \
        or "engagement"
    bdir = blueprints_root() / f"{bid}-{slug}"
    bdir.mkdir(parents=True, exist_ok=True)

    findings_md = ""
    if data["findings"]:
        findings_md = "\n".join(
            f"- {f['id']} [{f['severity'] or '?'}/{f['state']}] "
            f"{san(f['title'])} — {f['mitre']}"
            for f in data["findings"])
    else:
        findings_md = "- (no verified findings)"
    classes = ", ".join(f"{k}×{v}" for k, v in
                        sorted(data["classes"].items())) or "none"
    egress = ", ".join(f"{k}×{v}" for k, v in
                       sorted(data["egress"].items())) or "direct"
    sc = data["scenarios"]

    md = f"""# {bid}: {args.archetype or 'engagement pattern'}

## Archetype

{san(args.archetype or 'General security assessment')} — mode
`{data['mode'] or 'unknown'}`.

## Surface

<!-- TODO: genericized description of what the target looked like
     (tech stack, exposure shape) — no hostnames/IPs/client names. -->

## Approach

- Decisions by class: {classes}
- Egress used: {egress}
- Scenarios completed: {sc['done']}/{sc['total']}
- Window: {data['window']}

## What worked

<!-- TODO: techniques/decision patterns that produced findings. -->

{findings_md}

## Dead ends

<!-- TODO: refused paths, tool limits, wrong turns worth remembering. -->

## Detection notes

<!-- TODO: what telemetry/WAF/IDS would have caught each chain step. -->

## Reusable angles

<!-- TODO: unconventional steps worth repeating on similar targets. -->

## Provenance

- mode: {data['mode'] or 'unknown'}
- spec_version: {C.SPEC_VERSION}
- source_repo_hash: {repo_hash}
- distilled_at: {C.iso_now()}
"""
    (bdir / "blueprint.md").write_text(md, encoding="utf-8")
    meta = {
        "id": bid, "slug": slug,
        "archetype": args.archetype or slug,
        "mode": data["mode"],
        "mitre": sorted({f["mitre"] for f in data["findings"]
                         if f["mitre"]}),
        "created": C.iso_now(),
        "source_repo_hash": repo_hash,
        "reuse_count": 0,
    }
    C.write_yaml_file(bdir / "meta.yaml", meta)
    # Draft-only blocklist: deleted by --seal so repo-identifying
    # tokens never persist in the sealed store.
    (bdir / "draft-tokens.txt").write_text(
        "\n".join(forbidden_tokens(eng_dir, args.repo_root)) + "\n",
        encoding="utf-8")
    print(f"distilled {bid}-{slug} -> {bdir}")
    print("fill the TODO narrative sections, then: "
          f"blueprint.py --seal {bid}")
    return 0


# ---------------------------------------------------------------- seal

def residual_violations(text: str, tokens: list[str]) -> list[str]:
    hits = []
    for m in IP_RE.finditer(text):
        hits.append(f"ip-literal:{m.group(0)}")
    low = text.lower()
    for tok in tokens:
        if tok and tok in low:
            hits.append(f"token:{tok}")
    hits.extend(f"secret:{s}" for s in C.secret_residuals(text))
    return hits


def cmd_seal(args) -> int:
    d = find_entry(args.seal)
    if d is None:
        eprint(f"no blueprint {args.seal}")
        return 2
    bp = d / "blueprint.md"
    text = bp.read_text(encoding="utf-8")
    # all sections present and non-TODO
    for sec in SECTIONS:
        body = C.extract_section(text, sec)
        if not body or "TODO" in body:
            eprint(f"section '## {sec}' missing or still TODO — "
                   "complete the narrative first")
            return 5
    mp = d / "meta.yaml"
    meta = C.parse_yaml_subset(mp.read_text()) or {}
    tok_file = d / "draft-tokens.txt"
    tokens = ([t.strip() for t in tok_file.read_text().splitlines()
               if t.strip()] if tok_file.exists() else [])
    # always forbid obvious loopback literals regardless of tokens
    tokens += ["localhost", "127.0.0.1", "::1"]
    # Provenance is metadata: it legitimately carries the engagement
    # label, so target-token matching skips that section. IP literals
    # and secret residuals are still scanned over the whole document.
    body = text.split("## Provenance", 1)[0]
    viol = [v for v in residual_violations(text, [])
            if not v.startswith("token:")]
    viol += [v for v in residual_violations(body, tokens)
             if v.startswith("token:")]
    if viol:
        eprint("seal REFUSED — blueprint still contains target-specific "
               "or secret material:")
        for v in viol[:20]:
            eprint(f"  {v}")
        return 5
    meta.pop("self", None)
    meta["prev"] = chain_head()
    meta["sealed_at"] = C.iso_now()
    meta["self"] = L.entry_self_hash(meta)
    C.write_yaml_file(mp, meta)
    man = load_manifest()
    entries = man.get("entries") or []
    bid = meta["id"]
    if bid not in entries:
        entries.append(bid)
    man["entries"] = entries
    man["head"] = meta["self"]
    man["spec_version"] = C.SPEC_VERSION
    man["updated"] = C.iso_now()
    save_manifest(man)
    tok_file.unlink(missing_ok=True)
    print(f"sealed {bid} ({meta.get('slug','')})")
    return 0


# ---------------------------------------------------------------- query

def ranked(keywords, limit: int | None = None) -> list[dict]:
    """Score sealed+draft blueprints by keyword overlap (advisory).

    Returns [{id, slug, archetype, mode, mitre, reuse_count,
    sealed_at, source_repo_hash, score, dir}] sorted by score desc.
    """
    if isinstance(keywords, str):
        kws = [w.lower() for w in keywords.split() if len(w) > 2]
    else:
        kws = [str(w).lower() for w in keywords if len(str(w)) > 2]
    scored = []
    for e in all_entries():
        m = e["meta"]
        text = (e["dir"] / "blueprint.md").read_text(
            encoding="utf-8").lower() if (e["dir"] / "blueprint.md") \
            .exists() else ""
        score = sum(1 for k in kws if k in text) if kws else 0
        scored.append({
            "id": m.get("id", "?"), "slug": m.get("slug", ""),
            "archetype": m.get("archetype", ""), "mode": m.get("mode", ""),
            "mitre": m.get("mitre", []),
            "reuse_count": m.get("reuse_count", 0),
            "sealed_at": m.get("sealed_at", ""),
            "source_repo_hash": m.get("source_repo_hash", ""),
            "score": score,
        })
    scored.sort(key=lambda s: (-s["score"], str(s["id"])))
    return scored[:limit] if limit else scored


def cmd_suggest(args) -> int:
    kws = [w.lower() for w in args.keywords.split() if len(w) > 2]
    if not kws:
        eprint("--suggest needs keywords")
        return 2
    for s in ranked(kws):
        if s["score"] > 0:
            print(f"{s['id']}  ({s['score']})  {s['archetype']}")
    return 0


def cmd_list(_args) -> int:
    for e in all_entries():
        m = e["meta"]
        print(f"{m.get('id','?'):8} {m.get('slug','') or m.get('archetype','')}"
              f"  mode={m.get('mode','?')}  reuse={m.get('reuse_count',0)}")
    return 0


def cmd_verify(_args) -> int:
    entries = all_entries()
    man = load_manifest()
    ok = True
    prev = None
    for e in entries:
        meta = e["meta"]
        bid = meta.get("id", "?")
        if meta.get("self"):
            if meta.get("prev") != prev:
                print(f"CHAIN BREAK at {bid}: prev mismatch",
                      file=sys.stderr)
                ok = False
            if meta.get("self") != L.entry_self_hash(meta):
                print(f"SELF HASH MISMATCH at {bid}", file=sys.stderr)
                ok = False
            prev = meta.get("self")
    sealed = [e for e in entries if e["meta"].get("self")]
    if man.get("head") and sealed and \
            man["head"] != sealed[-1]["meta"].get("self"):
        print("manifest head does not match last entry", file=sys.stderr)
        ok = False
    print("blueprint chain OK" if ok else "blueprint chain FAILED")
    return 0 if ok else 1


def eprint(msg: str) -> None:
    print(msg, file=sys.stderr)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="blueprint.py")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--distill", action="store_true")
    g.add_argument("--seal", metavar="B-NNN")
    g.add_argument("--suggest", metavar="KEYWORDS")
    g.add_argument("--verify", action="store_true")
    g.add_argument("--list", action="store_true")
    ap.add_argument("--engagement", default=None)
    ap.add_argument("--repo-root", default=None)
    ap.add_argument("--slug", default=None)
    ap.add_argument("--archetype", default=None)
    ap.add_argument("--keywords", default=None)
    args = ap.parse_args(argv)

    if args.distill:
        if not args.engagement:
            eprint("--distill requires --engagement")
            return 2
        return cmd_distill(args)
    if args.seal:
        return cmd_seal(args)
    if args.suggest is not None:
        args.keywords = args.suggest
        return cmd_suggest(args)
    if args.verify:
        return cmd_verify(args)
    return cmd_list(args)


if __name__ == "__main__":
    sys.exit(main())
