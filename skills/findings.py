#!/usr/bin/env python3
"""findings.py — finding lifecycle + evidence (OPENHARNESS-SEC-SPEC §6).

  findings.py --engagement <name> --new --id F-001 --type vul \
      --severity high --slug "short-slug"
  findings.py --engagement <name> --add-evidence F-001 \
      --decision d-0007 --tool nmap --file <path> [--note "why"]
  findings.py --engagement <name> --verify F-001 [--tier reproduced|proven] \
      [--cvss-vector V] [--cvss-score N] [--cvss-reason "..."]
  findings.py --engagement <name> --retest F-001 \
      --result fixed|still-vulnerable [--decision d-NNNN] [--note "..."]
  findings.py --engagement <name> --supersede F-001 --by F-002
  findings.py --engagement <name> --audit
  findings.py --engagement <name> --list

States: draft -> verified -> reported (reported only via reportgen.py).
Validation tier (§6.4): reproduced (default) | proven. `proven` requires
the `## Impact` to cite a demonstration artifact and, for
objectives-driven modes, an objective anchor.
Retest (§6.7): verified/reported -> fixed | re-opened.
Hand-edits to the state file are detected via meta.yaml state_sha256.
"""

from __future__ import annotations

import argparse
import json
import re
import shlex
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _common as C  # noqa: E402

FINDING_RE = re.compile(r"^F-\d{3}-[a-z0-9-]+$")
SEVERITIES = ["informational", "low", "medium", "high", "critical"]


def eprint(m):
    print(m, file=sys.stderr)


def findings_root(eng_dir: Path) -> Path:
    return Path(eng_dir) / "findings"


def finding_dir(eng_dir: Path, fid: str) -> Path:
    return findings_root(eng_dir) / fid


def read_state(fdir: Path) -> str:
    p = fdir / "state"
    return p.read_text(encoding="utf-8").strip() if p.exists() else ""


def state_hash(fdir: Path) -> str:
    p = fdir / "state"
    return C.sha256_file(p) if p.exists() else ""


def load_meta(fdir: Path) -> dict:
    p = fdir / "meta.yaml"
    if not p.exists():
        return {}
    try:
        return C.parse_yaml_subset(p.read_text(encoding="utf-8")) or {}
    except C.YamlSubsetError:
        return {"_parse_error": True}


def save_meta(fdir: Path, meta: dict) -> None:
    C.write_yaml_file(fdir / "meta.yaml", meta)


def audit_event(eng_dir: Path, kind: str, detail: str) -> None:
    C.append_log(eng_dir, {"action": "finding-audit", "kind": kind,
                           "detail": detail})


def check_state_integrity(eng_dir: Path, fdir: Path, meta: dict) -> bool:
    recorded = str(meta.get("state_sha256", ""))
    actual = state_hash(fdir)
    if recorded and recorded != actual:
        audit_event(eng_dir, "state-hand-edit",
                    f"{fdir.name}: state file modified outside lifecycle")
        return False
    return True


def set_state(eng_dir: Path, fdir: Path, meta: dict, new_state: str) -> None:
    (fdir / "state").write_text(new_state + "\n", encoding="utf-8")
    meta["state_sha256"] = state_hash(fdir)
    meta["updated"] = C.iso_now()
    save_meta(fdir, meta)


def markdown_section(body: str, name: str) -> str:
    """Return the text of '## <name>' up to the next '##' heading."""
    m = re.search(rf"^##\s+{re.escape(name)}\s*$(.*?)(?=^##\s|\Z)",
                  body, re.M | re.S)
    return m.group(1) if m else ""


def evidence_entries(fdir: Path) -> list[dict]:
    ev = fdir / "evidence"
    if not ev.is_dir():
        return []
    out = []
    for meta_file in sorted(ev.glob("E-*.meta")):
        try:
            m = json.loads(meta_file.read_text(encoding="utf-8"))
            m["_id"] = meta_file.stem
            out.append(m)
        except Exception:
            out.append({"_id": meta_file.stem, "_unreadable": True})
    return out


def valid_decision(eng_dir: Path, decision_id: str) -> bool:
    rec = C.find_decision(eng_dir, decision_id)
    return bool(rec and rec.get("action") == "authorize"
                and rec.get("result") == "allowed")


def run_meta_for(eng_dir: Path, decision_id: str) -> dict:
    """Latest runtool meta.json for a decision (argv/exec_argv/exit)."""
    rdir = Path(eng_dir) / ".auth" / "runs" / decision_id
    if not rdir.is_dir():
        return {}
    metas = sorted(rdir.glob("*/meta.json"))
    if not metas:
        return {}
    try:
        return C.read_json(metas[-1]) or {}
    except Exception:
        return {}


def next_evidence_id(fdir: Path) -> str:
    ev = fdir / "evidence"
    n = 1
    if ev.is_dir():
        for p in ev.glob("E-*.meta"):
            try:
                n = max(n, int(p.stem.split("-")[1]) + 1)
            except Exception:
                pass
    return f"E-{n:03d}"


# ---------------------------------------------------- reproduction §6.11

RECIPE_SECTIONS = ("Preconditions", "Steps", "Expected")


def recipe_path(fdir: Path) -> Path:
    return fdir / "repro" / "recipe.md"


def validate_recipe(text: str) -> tuple[bool, str]:
    """A recipe is structured: Preconditions / Steps / Expected, and the
    Steps must cite at least one E-NNN."""
    for section in RECIPE_SECTIONS:
        if not re.search(rf"^##\s+{re.escape(section)}\s*$", text, re.M):
            return False, f"recipe missing '## {section}'"
    if not recipe_evidence_ids(text):
        return False, "recipe '## Steps' cite no E-NNN"
    return True, "ok"


def recipe_evidence_ids(text: str) -> list[str]:
    return re.findall(r"\bE-\d{3}\b", markdown_section(text, "Steps"))


def evidence_exists(fdir: Path, eid: str) -> bool:
    return (fdir / "evidence" / f"{eid}.meta").exists()


# ------------------------------------------------------------------ cmds

def cmd_new(args) -> int:
    eng_dir = C.engagement_dir(args.engagement, args.repo_root)
    fid = args.id
    if not FINDING_RE.match(fid):
        eprint(f"bad finding id {fid!r} (want F-NNN-<type>-<slug>)")
        return 2
    fdir = finding_dir(eng_dir, fid)
    if fdir.exists():
        eprint(f"{fid} already exists")
        return 2
    slug = re.sub(r"[^a-z0-9-]", "-", args.slug.lower()).strip("-")
    title = args.title or slug.replace("-", " ")
    sev = args.severity.lower()
    if sev not in SEVERITIES:
        eprint(f"severity must be one of {SEVERITIES}")
        return 2
    ftype = args.type.lower()
    (fdir / "evidence").mkdir(parents=True)
    body = (
        f"# {fid} [{ftype}/{sev}] {title}\n\n"
        "## Summary\n\nTODO\n\n"
        "## Evidence\n\nTODO\n\n"
        "## Reproduction\n\nTODO\n\n"
        "## Impact\n\nTODO\n\n"
        "## Remediation\n\nTODO\n\n"
        "## MITRE\n\n- T0000 (TODO)\n\n"
        "## Detection\n\nTODO\n"
    )
    (fdir / "finding.md").write_text(body, encoding="utf-8")
    (fdir / "state").write_text("draft\n", encoding="utf-8")
    (fdir / "chain.md").write_text("# attack-chain links\n", encoding="utf-8")
    meta = {
        "id": fid, "type": ftype, "severity": sev, "slug": slug,
        "created": C.iso_now(), "updated": C.iso_now(),
        "mode": args.mode or "",
        "author": [], "state_sha256": state_hash(fdir),
        "cvss": [],
    }
    if args.mode is None:
        try:
            meta["mode"] = str(C.read_json(eng_dir / "validated.json")
                               .get("mode", ""))
        except Exception:
            meta["mode"] = ""
    save_meta(fdir, meta)
    C.write_json(fdir / "cvss.json", {"snapshots": []})
    print(f"created {fid}")
    return 0


def cmd_add_evidence(args) -> int:
    eng_dir = C.engagement_dir(args.engagement, args.repo_root)
    fdir = finding_dir(eng_dir, args.finding)
    if not fdir.is_dir():
        eprint(f"no such finding {args.finding}")
        return 2
    meta = load_meta(fdir)
    if meta.get("_parse_error"):
        eprint("meta.yaml corrupt")
        return 2
    state = read_state(fdir)
    if not check_state_integrity(eng_dir, fdir, meta):
        return 5
    if state != "draft":
        eprint(f"evidence may only be added in draft state (now {state})")
        return 5
    if not valid_decision(eng_dir, args.decision):
        eprint(f"decision {args.decision} is not an allowed authorize "
              "record — evidence would be contamination")
        audit_event(eng_dir, "contamination-attempt",
                    f"{args.finding}: bad decision {args.decision}")
        return 5
    src = Path(args.file)
    if not src.is_file():
        eprint(f"no such file {src}")
        return 2
    eid = args.eid or next_evidence_id(fdir)
    edir = fdir / "evidence" / eid
    edir.mkdir(parents=True, exist_ok=True)
    dest = edir / src.name
    shutil.copy2(src, dest)
    rm = run_meta_for(eng_dir, args.decision)
    exec_argv = rm.get("exec_argv") or rm.get("argv") or []
    command = shlex.join([str(a) for a in exec_argv])
    emeta = {
        "evidence_id": eid,
        "decision_id": args.decision,
        "tool": args.tool or "",
        "ts": C.iso_now(),
        "sha256": C.sha256_file(dest),
        "source": str(src),
        "file": src.name,
        "command": command,
        "argv": [str(a) for a in exec_argv],
        "egress": str(rm.get("egress") or ""),
        "exit_code": rm.get("exit_code"),
        "elapsed_seconds": rm.get("elapsed_seconds"),
        "note": args.note or "",
    }
    # command.txt rides inside the evidence bundle so the executed CLI
    # (with explanation) is preserved alongside the artifact itself.
    note = args.note or ""
    cmd_txt = [
        f"# evidence {eid} — decision {args.decision}",
        f"tool: {args.tool or '?'}   egress: {emeta['egress'] or '?'}",
        f"exit_code: {emeta['exit_code']}   "
        f"elapsed: {emeta['elapsed_seconds']}s",
    ]
    if note:
        cmd_txt += ["", f"# {note}"]
    cmd_txt += ["", f"$ {command}"]
    (edir / "command.txt").write_text("\n".join(cmd_txt) + "\n",
                                     encoding="utf-8")
    C.write_json(fdir / "evidence" / f"{eid}.meta", emeta)
    meta.setdefault("author", [])
    if args.decision not in meta["author"]:
        meta["author"].append(args.decision)
    meta["updated"] = C.iso_now()
    save_meta(fdir, meta)
    print(f"attached {eid} ({src.name}) to {args.finding}")
    return 0


def cmd_verify(args) -> int:
    eng_dir = C.engagement_dir(args.engagement, args.repo_root)
    fdir = finding_dir(eng_dir, args.finding)
    if not fdir.is_dir():
        eprint(f"no such finding {args.finding}")
        return 2
    meta = load_meta(fdir)
    if meta.get("_parse_error"):
        eprint("meta.yaml corrupt")
        return 2
    state = read_state(fdir)
    if not check_state_integrity(eng_dir, fdir, meta):
        return 5
    if state != "draft":
        eprint(f"only draft findings can be verified (now {state})")
        return 5
    ev = evidence_entries(fdir)
    good = [e for e in ev
            if not e.get("_unreadable")
            and valid_decision(eng_dir, str(e.get("decision_id", "")))]
    if not good:
        eprint("cannot verify: no evidence artifact with a valid "
              "decision_id")
        return 5
    body = (fdir / "finding.md").read_text(encoding="utf-8") \
        if (fdir / "finding.md").exists() else ""
    for section in ("## Summary", "## Impact", "## Remediation"):
        if section not in body:
            eprint(f"finding.md missing required section {section}")
            return 5
    tier = args.tier or "reproduced"
    if tier == "proven":
        impact = markdown_section(body, "Impact")
        if not re.search(r"\b(E-\d{3}|d-\d{4})\b", impact):
            eprint("proven tier requires ## Impact to cite a demonstration "
                   "artifact (E-NNN or d-NNNN)")
            return 5
        try:
            loop = C.load_loop(eng_dir)
        except C.YamlSubsetError:
            loop = None
        if loop and (loop.get("objectives") or []):
            anchored = bool(re.search(r"\bO-\d+\b", body))
            if not anchored:
                anchored = any(
                    rec.get("action") == "objective"
                    and str(rec.get("finding") or "") == args.finding
                    for rec in C.log_records(eng_dir))
            if not anchored:
                eprint("proven tier requires an objective anchor (O-N) for "
                       "an objectives-driven mode")
                return 5
        # §6.11: a claim of impact that cannot be re-run is an assertion.
        rp = recipe_path(fdir)
        if not rp.exists():
            eprint("proven tier requires a reproduction recipe "
                   "(findings.py --recipe F-NNN --file <path>)")
            return 5
        ok_recipe, why_recipe = validate_recipe(
            rp.read_text(encoding="utf-8"))
        if not ok_recipe:
            eprint(f"proven tier recipe invalid: {why_recipe}")
            return 5
        if not any(evidence_exists(fdir, e)
                   for e in recipe_evidence_ids(rp.read_text("utf-8"))):
            eprint("proven tier recipe '## Steps' cite no resolvable "
                   "evidence artifact")
            return 5
        try:
            replays = C.load_replays(eng_dir, args.finding)
        except C.YamlSubsetError as e:
            eprint(f"replay log unreadable (fail closed): {e}")
            return 5
        if not any(valid_decision(eng_dir, str(r.get("decision", "")))
                   for r in replays):
            eprint("proven tier requires >=1 replay with a valid authorize "
                   "decision (findings.py --replay F-NNN --decision ...)")
            return 5
    meta["validation_tier"] = tier
    if args.cvss_vector:
        snap = {
            "vector": args.cvss_vector,
            "score": args.cvss_score,
            "ts": C.iso_now(),
            "reason": args.cvss_reason or "initial",
        }
        cvss = C.read_json(fdir / "cvss.json") \
            if (fdir / "cvss.json").exists() else {"snapshots": []}
        cvss.setdefault("snapshots", []).append(snap)
        C.write_json(fdir / "cvss.json", cvss)
        meta.setdefault("cvss", []).append(snap)
    set_state(eng_dir, fdir, meta, "verified")
    C.append_log(eng_dir, {"action": "finding", "result": "verified",
                           "finding": args.finding})
    print(f"{args.finding} verified")
    return 0


def cmd_supersede(args) -> int:
    eng_dir = C.engagement_dir(args.engagement, args.repo_root)
    fdir = finding_dir(eng_dir, args.finding)
    if not fdir.is_dir():
        eprint(f"no such finding {args.finding}")
        return 2
    meta = load_meta(fdir)
    if meta.get("_parse_error"):
        eprint("meta.yaml corrupt")
        return 2
    state = read_state(fdir)
    if not check_state_integrity(eng_dir, fdir, meta):
        return 5
    if state not in ("verified", "reported"):
        eprint(f"only verified/reported findings may be superseded "
              f"(now {state})")
        return 5
    new_state = f"superseded-by-{args.by}"
    set_state(eng_dir, fdir, meta, new_state)
    C.append_log(eng_dir, {"action": "finding", "result": "superseded",
                           "finding": args.finding, "by": args.by})
    print(f"{args.finding} superseded by {args.by}")
    return 0


def cmd_retest(args) -> int:
    """Retest lifecycle (§6.7): verified/reported -> fixed | re-opened."""
    eng_dir = C.engagement_dir(args.engagement, args.repo_root)
    fid = args.finding
    fdir = finding_dir(eng_dir, fid)
    if not fdir.is_dir():
        eprint(f"no such finding {fid}")
        return 2
    meta = load_meta(fdir)
    if meta.get("_parse_error"):
        eprint("meta.yaml corrupt")
        return 2
    state = read_state(fdir)
    if not check_state_integrity(eng_dir, fdir, meta):
        return 5
    if state not in ("verified", "reported"):
        eprint(f"retest is legal only for verified/reported findings "
              f"(now {state})")
        return 5
    result = str(args.result or "")
    if result not in ("fixed", "still-vulnerable"):
        eprint("--result must be fixed|still-vulnerable")
        return 2
    decision = args.decision
    if decision:
        if not valid_decision(eng_dir, decision):
            eprint(f"retest decision {decision} is not an allowed authorize "
                  "record")
            return 5
        rec = C.find_decision(eng_dir, decision) or {}
        if str(rec.get("action_class")) == "destructive":
            eprint("retest must be a non-destructive re-check")
            return 5
    new_state = "fixed" if result == "fixed" else "re-opened"
    meta.setdefault("retests", []).append({
        "ts": C.iso_now(), "result": result,
        "decision": decision or "", "note": args.note or "",
    })
    set_state(eng_dir, fdir, meta, new_state)
    C.append_log(eng_dir, {"action": "finding", "result": "retest",
                           "finding": fid, "verdict": result,
                           "decision": decision})
    # §6.12 retest linkage: keep the remediation register in sync.
    link_remediation(eng_dir, fid, result)
    print(f"{fid} retested: {new_state}")
    return 0


def link_remediation(eng_dir: Path, fid: str, result: str) -> dict | None:
    """Cross-reference the remediation register on retest (§6.12):
    fixed -> status fixed; still-vulnerable -> status open. A previously
    `fixed` remediation that retests still-vulnerable is a regression,
    flagged and escalated via decisions.log."""
    try:
        current = C.latest_remediation_for(eng_dir, fid)
    except C.YamlSubsetError:
        return None
    if current is None:
        return None
    regression = (str(current.get("status")) == "fixed"
                  and result == "still-vulnerable")
    rec = dict(current)
    rec["status"] = "fixed" if result == "fixed" else "open"
    rec["ts"] = C.iso_now()
    if regression:
        rec["regression"] = True
        audit_event(eng_dir, "remediation-regression",
                    f"{fid}: {current.get('id')} was fixed, retests "
                    "still-vulnerable")
    C.append_chained(C.remediation_manifest_path(eng_dir), rec)
    return rec


def cmd_recipe(args) -> int:
    """Attach a structured reproduction recipe (§6.11)."""
    eng_dir = C.engagement_dir(args.engagement, args.repo_root)
    fdir = finding_dir(eng_dir, args.finding)
    if not fdir.is_dir():
        eprint(f"no such finding {args.finding}")
        return 2
    meta = load_meta(fdir)
    if meta.get("_parse_error"):
        eprint("meta.yaml corrupt")
        return 2
    if not check_state_integrity(eng_dir, fdir, meta):
        return 5
    src = Path(args.file)
    if not src.is_file():
        eprint(f"no such file {src}")
        return 2
    text = src.read_text(encoding="utf-8")
    ok, why = validate_recipe(text)
    if not ok:
        eprint(f"recipe invalid: {why}")
        return 5
    ids = recipe_evidence_ids(text)
    missing = [e for e in ids if not evidence_exists(fdir, e)]
    if missing:
        eprint(f"recipe '## Steps' cite evidence not present: {missing}")
        return 5
    rdir = fdir / "repro"
    rdir.mkdir(parents=True, exist_ok=True)
    (rdir / "recipe.md").write_text(text, encoding="utf-8")
    meta["updated"] = C.iso_now()
    save_meta(fdir, meta)
    print(f"recipe attached to {args.finding} "
          f"({len(ids)} evidence citation(s))")
    return 0


def cmd_replay(args) -> int:
    """Record a replay of a finding's reproduction (§6.11). A re-run
    touches the target, so it needs a phase-legal authorize decision."""
    eng_dir = C.engagement_dir(args.engagement, args.repo_root)
    fid = args.finding
    fdir = finding_dir(eng_dir, fid)
    if not fdir.is_dir():
        eprint(f"no such finding {fid}")
        return 2
    meta = load_meta(fdir)
    if meta.get("_parse_error"):
        eprint("meta.yaml corrupt")
        return 2
    if not check_state_integrity(eng_dir, fdir, meta):
        return 5
    did = str(args.decision or "").strip()
    rec = C.find_decision(eng_dir, did) if did else None
    if rec is None or not (rec.get("action") == "authorize"
                           and rec.get("result") == "allowed"):
        eprint(f"replay decision {did or '(none)'} is not an allowed "
              "authorize record — a re-run touches the target (§4.6)")
        return 5
    try:
        loop = C.load_loop(eng_dir)
        state = C.load_loop_state(eng_dir) if loop is not None else None
    except C.YamlSubsetError as e:
        eprint(f"loop state unreadable (fail closed): {e}")
        return 5
    if loop is not None and state is not None:
        cur = C.effective_phase(eng_dir, loop)
        pcs = loop.get("phase_classes") or {}
        allowed = [str(x) for x in (pcs.get(cur) or [])]
        if pcs and str(rec.get("action_class")) not in allowed:
            eprint(f"replay class {rec.get('action_class')!r} is not legal "
                   f"in phase {cur!r} (allowed: {allowed})")
            return 5
    match = args.match
    if match is not None:
        match = str(match).lower() in ("yes", "true", "1")
    C.append_chained(C.replay_path(eng_dir, fid), {
        "ts": C.iso_now(),
        "decision": did,
        "observed": str(args.observed or ""),
        "match": match,
    })
    print(f"replay recorded for {fid} (decision {did})")
    return 0


def mark_reported(eng_dir: Path, fid: str) -> bool:
    """Called by reportgen.py only."""
    fdir = finding_dir(eng_dir, fid)
    meta = load_meta(fdir)
    if meta.get("_parse_error"):
        return False
    if not check_state_integrity(eng_dir, fdir, meta):
        return False
    if read_state(fdir) != "verified":
        return False
    set_state(eng_dir, fdir, meta, "reported")
    return True


def cmd_audit(args) -> int:
    """Scan evidence dirs for contamination: artifact files lacking a
    sibling .meta or whose meta lacks a valid decision_id."""
    eng_dir = C.engagement_dir(args.engagement, args.repo_root)
    froot = findings_root(eng_dir)
    quarantined = []
    if froot.is_dir():
        for fdir in sorted(froot.iterdir()):
            if not fdir.is_dir() or fdir.name == "_quarantine":
                continue
            ev = fdir / "evidence"
            if not ev.is_dir():
                continue
            for artifact in ev.rglob("*"):
                if not artifact.is_file() or artifact.suffix == ".meta":
                    continue
                # find its meta: <eid>.meta where eid = parent dir name
                eid = artifact.parent.name
                meta_file = ev / f"{eid}.meta"
                ok = False
                if meta_file.exists():
                    try:
                        m = json.loads(meta_file.read_text())
                        ok = valid_decision(eng_dir,
                                            str(m.get("decision_id", "")))
                    except Exception:
                        ok = False
                if not ok:
                    qdir = froot / "_quarantine" / fdir.name / eid
                    qdir.mkdir(parents=True, exist_ok=True)
                    shutil.move(str(artifact), str(qdir / artifact.name))
                    if meta_file.exists():
                        shutil.move(str(meta_file),
                                    str(qdir / meta_file.name))
                    quarantined.append(f"{fdir.name}/{eid}/{artifact.name}")
    if quarantined:
        audit_event(eng_dir, "quarantine",
                    f"{len(quarantined)} contaminated artifacts")
        for q in quarantined:
            eprint(f"quarantined: {q}")
    else:
        print("no contamination found")
    return 0


def cmd_list(args) -> int:
    eng_dir = C.engagement_dir(args.engagement, args.repo_root)
    froot = findings_root(eng_dir)
    if not froot.is_dir():
        print("(no findings)")
        return 0
    for fdir in sorted(froot.iterdir()):
        if not fdir.is_dir() or fdir.name == "_quarantine":
            continue
        meta = load_meta(fdir)
        sev = meta.get("severity", "?")
        print(f"{fdir.name}  [{read_state(fdir)}]  {sev}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="findings.py")
    ap.add_argument("--engagement", required=True)
    ap.add_argument("--repo-root", default=None)
    sub = ap.add_mutually_exclusive_group(required=True)
    sub.add_argument("--new", action="store_true")
    sub.add_argument("--add-evidence", action="store_true")
    sub.add_argument("--verify", action="store_true")
    sub.add_argument("--retest", metavar="F-NNN")
    sub.add_argument("--recipe", metavar="F-NNN")
    sub.add_argument("--replay", metavar="F-NNN")
    sub.add_argument("--supersede", action="store_true")
    sub.add_argument("--audit", action="store_true")
    sub.add_argument("--list", action="store_true")
    ap.add_argument("--id", default=None)
    ap.add_argument("--finding", default=None)
    ap.add_argument("--type", default="vul")
    ap.add_argument("--severity", default="medium")
    ap.add_argument("--slug", default="")
    ap.add_argument("--title", default=None)
    ap.add_argument("--mode", default=None)
    ap.add_argument("--decision", default=None)
    ap.add_argument("--tool", default=None)
    ap.add_argument("--file", default=None)
    ap.add_argument("--eid", default=None)
    ap.add_argument("--note", default=None,
                    help="explanation stored with the evidence "
                         "(rendered in command.txt and E-*.meta)")
    ap.add_argument("--by", default=None)
    ap.add_argument("--tier", default="reproduced",
                    choices=["reproduced", "proven"],
                    help="validation tier for --verify (§6.4)")
    ap.add_argument("--result", default=None,
                    choices=["fixed", "still-vulnerable"],
                    help="retest verdict (§6.7)")
    ap.add_argument("--observed", default=None,
                    help="observed outcome during a --replay (§6.11)")
    ap.add_argument("--match", default=None, choices=["yes", "no"],
                    help="whether the replay matched the recipe's Expected")
    ap.add_argument("--cvss-vector", default=None)
    ap.add_argument("--cvss-score", default=None)
    ap.add_argument("--cvss-reason", default=None)
    args = ap.parse_args(argv)

    if args.new:
        if not args.id:
            eprint("--new requires --id F-NNN-<type>-<slug>")
            return 2
        if not args.slug:
            args.slug = args.id.split("-", 2)[-1]
        return cmd_new(args)
    if args.finding is None and args.id:
        args.finding = args.id
    if args.add_evidence:
        if not (args.finding and args.decision and args.file):
            eprint("--add-evidence requires --finding --decision --file")
            return 2
        return cmd_add_evidence(args)
    if args.verify:
        if not args.finding:
            eprint("--verify requires --finding")
            return 2
        return cmd_verify(args)
    if args.retest:
        args.finding = args.retest
        if not args.result:
            eprint("--retest requires --result fixed|still-vulnerable")
            return 2
        return cmd_retest(args)
    if args.recipe:
        args.finding = args.recipe
        if not args.file:
            eprint("--recipe requires --file <path>")
            return 2
        return cmd_recipe(args)
    if args.replay:
        args.finding = args.replay
        if not (args.decision and args.observed):
            eprint("--replay requires --decision and --observed")
            return 2
        return cmd_replay(args)
    if args.supersede:
        if not (args.finding and args.by):
            eprint("--supersede requires --finding and --by")
            return 2
        return cmd_supersede(args)
    if args.audit:
        return cmd_audit(args)
    return cmd_list(args)


if __name__ == "__main__":
    sys.exit(main())
