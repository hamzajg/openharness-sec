#!/usr/bin/env python3
"""reportgen.py — compile reports from disk state (OPENHARNESS-SEC-SPEC §7).

  reportgen.py --engagement <name> [--mode MODE] [--platform PLATFORM] \
      [--narrative FILE] [--repo-root PATH]

Compilation, not authorship: every factual claim traces to a finding id
(F-NNN) or decision id (d-NNNN). Designated narrative sections
(Executive summary, Narrative) come from --narrative and are
citation-checked; untraceable claims are hard build failures.

Deterministic: no timestamps in the document body; rebuilding an
unchanged engagement produces a hash-identical file. Timestamps live
only in report/manifest.yaml.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _common as C  # noqa: E402
import findings as F  # noqa: E402
import scope as S  # noqa: E402

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3,
             "informational": 4}
CITE_RE = re.compile(r"\b(F-\d{3}|d-\d{4})\b")
MODES = ["assessment", "redteam", "blueteam", "bounty", "ctf"]


def eprint(m):
    print(m, file=sys.stderr)


def load_findings(eng_dir: Path):
    """Return list of (fdir, meta, state) for reportable findings."""
    out = []
    froot = F.findings_root(eng_dir)
    if not froot.is_dir():
        return out
    for fdir in sorted(froot.iterdir()):
        if not fdir.is_dir() or fdir.name == "_quarantine":
            continue
        state = F.read_state(fdir)
        meta = F.load_meta(fdir)
        if state in ("verified", "reported"):
            out.append((fdir, meta, state))
    out.sort(key=lambda x: (SEV_ORDER.get(str(x[1].get("severity")), 9),
                            x[0].name))
    return out


def finding_section(fdir: Path, meta: dict) -> str:
    body_path = fdir / "finding.md"
    body = body_path.read_text(encoding="utf-8") \
        if body_path.exists() else "_(no finding.md)_"
    sev = meta.get("severity", "?")
    lines = [f"### {fdir.name} [{meta.get('type','vul')}/{sev}]", ""]
    # redact before inclusion
    lines.append(C.redact_text(body.strip()))
    cvss = fdir / "cvss.json"
    if cvss.exists():
        try:
            snaps = C.read_json(cvss).get("snapshots") or []
            if snaps:
                s = snaps[-1]
                lines += ["", f"**CVSS:** `{s.get('vector','')}`"
                          + (f" (score {s.get('score')})"
                             if s.get("score") is not None else "")]
        except Exception:
            pass
    if meta.get("requested_rating"):
        lines += ["", f"**Requested rating:** `{meta['requested_rating']}` "
                  "(a request, not a verdict)"]
    ev = F.evidence_entries(fdir)
    if ev:
        lines += ["", "**Evidence:**"]
        for e in ev:
            lines.append(f"- {e.get('_id','?')} — decision "
                         f"`{e.get('decision_id','?')}`, tool "
                         f"`{e.get('tool','?')}`, sha256 "
                         f"`{str(e.get('sha256',''))[:16]}…`")
    lines.append("")
    return "\n".join(lines)


def exec_summary(findings, validated) -> str:
    counts = {}
    for _, meta, _ in findings:
        sev = str(meta.get("severity", "informational"))
        counts[sev] = counts.get(sev, 0) + 1
    lines = ["| Severity | Count |", "|---|---|"]
    for sev in SEV_ORDER:
        if counts.get(sev):
            lines.append(f"| {sev} | {counts[sev]} |")
    lines += ["",
              f"Engagement `{validated.get('principal','?')}` / "
              f"`{validated.get('mode','?')}` — "
              f"{len(findings)} reported finding(s)."]
    top = findings[0][0].name if findings else "none"
    lines.append(f"Highest-severity finding: `{top}`.")
    return "\n".join(lines)


def not_tested_section(roe: dict, mode: str) -> str:
    denied = roe.get("denied_classes") or []
    actions = roe.get("denied_actions") or []
    lines = [
        "The following was explicitly out of scope or denied by ROE and "
        "was NOT tested:",
        "",
    ]
    if denied:
        lines.append(f"- Denied action classes: {', '.join(denied)}")
    if actions:
        lines.append(f"- Denied actions: {', '.join(actions)}")
    if roe.get("quiet_hours"):
        lines.append(f"- Quiet hours enforced: {roe['quiet_hours']} "
                     "(active classes refused during window)")
    lines += [
        "",
        "Anything not evidenced by a reported finding should be treated "
        "as untested, not as clean.",
    ]
    return "\n".join(lines)


def drift_section(eng_dir: Path) -> str:
    """Scope-drift section (§7.5): the discovered-asset register, derived
    from disk — never hand-written."""
    try:
        assets = C.load_assets(eng_dir)
    except C.YamlSubsetError:
        assets = []
    if not assets:
        return "_(no discovered assets recorded)_"
    lines = ["| Asset | Target | Classification | Adjudication |",
             "|---|---|---|---|"]
    for a in assets:
        lines.append(f"| `{a.get('id')}` | `{a.get('target')}` | "
                     f"{a.get('classification')} | "
                     f"{a.get('adjudication') or 'pending'} |")
    return "\n".join(lines)


def changes_section(eng_dir: Path) -> str:
    """Target changes and cleanup section (§7.5): the change register
    with revert plan + state, derived from disk."""
    try:
        changes = C.load_changes(eng_dir)
    except C.YamlSubsetError:
        changes = []
    if not changes:
        return "_(no tester-introduced changes recorded)_"
    lines = ["| Change | Target | Kind | State | Revert plan |",
             "|---|---|---|---|---|"]
    for c in changes:
        plan = c.get("revert_plan") or (
            "non-revertable (attested)" if c.get("non_revertable")
            else "(none)")
        lines.append(f"| `{c.get('id')}` | `{c.get('target')}` | "
                     f"{c.get('kind')} | {c.get('state')} | {plan} |")
    residual = [c for c in changes if str(c.get("state")) == "attested"]
    if residual:
        lines += ["", "**Residual / known-risk (non-revertable, "
                  "attested):**"]
        for c in residual:
            lines.append(f"- `{c.get('id')}` {c.get('kind')} on "
                         f"`{c.get('target')}` — attested by "
                         f"`{c.get('attested_by') or '?'}`")
    return "\n".join(lines)


def reproduction_section(eng_dir: Path, findings) -> str:
    """Reproduction status (§6.11): per finding, its validation tier and
    — for `proven` findings — the recipe/replay evidence. Data-derived."""
    if not findings:
        return "_(no reported findings)_"
    lines = ["| Finding | Validation tier | Recipe | Replays |",
             "|---|---|---|---|"]
    for fdir, _meta, _state in findings:
        fid = fdir.name
        tier = C.finding_validation_tier(eng_dir, fid) or "suspected"
        recipe = "yes" if C.finding_has_recipe(eng_dir, fid) else "no"
        try:
            replays = str(len(C.load_replays(eng_dir, fid)))
        except C.YamlSubsetError:
            replays = "unreadable"
        lines.append(f"| `{fid}` | {tier} | {recipe} | {replays} |")
    return "\n".join(lines)


def remediation_roadmap_section(eng_dir: Path, findings) -> str:
    """Remediation roadmap (§7.2 item 6 / §6.12): one row per reported
    finding with owner, due, status, and regression flag; a finding with
    no register line is printed `not-retested`, never assumed fixed."""
    try:
        reg = C.load_remediation(eng_dir)
    except C.YamlSubsetError as e:
        return f"_(remediation register unreadable: {e})_"
    if not findings:
        return "_(no reported findings)_"
    by_finding = {str(r.get("finding")): r for r in reg}
    lines = ["| Finding | Owner | Due | Status | Regression |",
             "|---|---|---|---|---|"]
    for fdir, _meta, _state in findings:
        fid = fdir.name
        r = by_finding.get(fid)
        if not r:
            lines.append(f"| `{fid}` | — | — | not-retested | — |")
            continue
        lines.append(f"| `{fid}` | {r.get('owner') or '—'} | "
                     f"{r.get('due') or '—'} | {r.get('status')} | "
                     f"{'REGRESSION' if r.get('regression') else '—'} |")
    return "\n".join(lines)


def detection_section(eng_dir: Path) -> str:
    """Detection calibration (§6.13): one row per calibration, derived
    from the ledger — never hand-written."""
    try:
        dets = C.load_detections(eng_dir)
    except C.YamlSubsetError as e:
        return f"_(detection ledger unreadable: {e})_"
    if not dets:
        return "_(no detection calibrations recorded)_"
    lines = ["| ID | Finding | Technique | Target | Expected | "
             "Telemetry | Observed |",
             "|---|---|---|---|---|---|---|"]
    for d in dets:
        lines.append(f"| `{d.get('id')}` | `{d.get('finding')}` | "
                     f"{d.get('technique') or '—'} | "
                     f"`{d.get('target') or '—'}` | {d.get('expected')} | "
                     f"{d.get('telemetry')} | {d.get('observed')} |")
    return "\n".join(lines)


def creds_section(eng_dir: Path) -> str:
    """Credential custody register (§6.14): id, kind, binding, custody,
    state — ids and hashes only, never values."""
    try:
        creds = C.load_creds(eng_dir)
    except C.YamlSubsetError as e:
        return f"_(credential register unreadable: {e})_"
    if not creds:
        return "_(no registered credentials)_"
    lines = ["| ID | Kind | Binding | Custody | State | Value sha256 |",
             "|---|---|---|---|---|---|"]
    for c in creds:
        binding = ", ".join(str(b) for b in (c.get("binding") or []))
        lines.append(f"| `{c.get('id')}` | {c.get('kind')} | "
                     f"`{binding}` | {c.get('custody') or '—'} | "
                     f"{c.get('state')} | "
                     f"`{str(c.get('value_sha256') or '')[:16]}…` |")
    return "\n".join(lines)


def risk_section(eng_dir: Path) -> str:
    """Risk and priority (§6.15): the register, priority-ranked (P1↔P4),
    with derived severity, treatment, and status. Accepted risks are
    surfaced as residual/known-risk items with their acceptance reason.
    Derived from RISK.manifest — never hand-written."""
    try:
        risks = C.load_risk(eng_dir)
    except C.YamlSubsetError as e:
        return f"_(risk register unreadable: {e})_"
    if not risks:
        return "_(no risks recorded)_"
    order = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}
    risks = sorted(risks, key=lambda r: (order.get(str(r.get("priority")), 9),
                                         str(r.get("id"))))
    lines = ["| Risk | Priority | Severity | Anchor | Treatment | Status |",
             "|---|---|---|---|---|---|"]
    for r in risks:
        anchor = r.get("finding") or r.get("change") or "—"
        lines.append(f"| `{r.get('id')}` | {r.get('priority')} | "
                     f"{r.get('severity')} | `{anchor}` | "
                     f"{r.get('treatment') or '—'} | {r.get('status')} |")
    accepted = [r for r in risks if str(r.get("status")) == "accepted"]
    if accepted:
        lines += ["", "**Residual / accepted risk:**"]
        for r in accepted:
            lines.append(f"- `{r.get('id')}` ({r.get('severity')}) "
                         f"accepted by `{r.get('accepted_by') or '?'}` — "
                         f"{r.get('reason') or '(no reason)'}")
    return "\n".join(lines)


def impact_section(eng_dir: Path, roe: dict) -> str:
    """Impact governance (§4.9): the sensitivity/ceiling declaration
    (§5.7) and the derived blast tier per authorized decision — the
    record that no action exceeded its ceiling without a covering gate."""
    sens = (roe or {}).get("sensitivity")
    if not sens:
        return "_(no sensitivity declaration — governed impact not in force)_"
    ceiling = (roe or {}).get("blast_radius_ceiling")
    lines = ["**Declared sensitivity (§5.7):**", "",
             "| Level | Targets |", "|---|---|"]
    for lvl in C.SENSITIVITY_LEVELS:
        tgs = ", ".join(f"`{t}`" for t in (sens.get(lvl) or []))
        lines.append(f"| {lvl} | {tgs or '—'} |")
    lines += ["", f"- default: `{sens.get('default')}`",
              f"- blast_radius_ceiling: `{ceiling or '(none)'}`", "",
              "**Derived blast per authorized decision (§4.9):**", "",
              "| Decision | Class | Targets | Blast | Gate |",
              "|---|---|---|---|---|"]
    any_row = False
    for rec in C.log_records(eng_dir):
        if rec.get("action") != "authorize" \
                or rec.get("result") != "allowed":
            continue
        blast = rec.get("blast")
        if blast is None:
            continue
        any_row = True
        targets = ", ".join(f"`{t}`" for t in (rec.get("targets") or []))
        lines.append(f"| `{rec.get('id')}` | {rec.get('action_class')} | "
                     f"{targets} | {blast} | {rec.get('gate') or 'none'} |")
    if not any_row:
        lines.append("| — | — | — | — | — |")
    return "\n".join(lines)


def killchain_section(eng_dir: Path, mode: str) -> str:
    """ATT&CK kill-chain coverage (§2.9/§7.5): per profile tactic,
    covered/gap, derived from the finding/detection ledgers — never
    asserted. A mode that declares no `killchain:` profile reports the
    absence rather than claiming 100%.
    """
    cov = C.killchain_coverage(eng_dir, {"mode": mode})
    if not cov["has_profile"]:
        return ("_(mode declares no killchain profile — kill-chain "
                "coverage is not measured)_")
    lines = ["| Tactic | State |", "|---|---|"]
    for t in cov["profile"]:
        lines.append(f"| {t} | "
                     f"{'covered' if t in cov['covered'] else 'gap'} |")
    lines += ["",
              f"Kill-chain coverage: {len(cov['covered'])}/"
              f"{len(cov['profile'])} ({cov['pct']}%)."]
    if cov["gaps"]:
        lines.append("Gaps (no demonstrated technique): "
                     + ", ".join(cov["gaps"]) + ".")
    return "\n".join(lines)


def appendix(eng_dir: Path, decisions_digest: str) -> str:
    lines = ["## Appendix", "",
             f"- decisions.log sha256: `{decisions_digest}`",
             "- Evidence index:"]
    froot = F.findings_root(eng_dir)
    any_ev = False
    if froot.is_dir():
        for fdir in sorted(froot.iterdir()):
            if not fdir.is_dir() or fdir.name == "_quarantine":
                continue
            for e in F.evidence_entries(fdir):
                any_ev = True
                lines.append(f"  - {fdir.name}/{e.get('_id','?')} "
                             f"decision `{e.get('decision_id','?')}` "
                             f"sha256 `{str(e.get('sha256',''))[:16]}…`")
    if not any_ev:
        lines.append("  - (no machine-attached evidence)")
    return "\n".join(lines)


def check_narrative_citations(text: str, source: str) -> None:
    """Every non-empty, non-heading narrative line must cite F-NNN or
    d-NNNN. Raises ValueError on untraceable claims."""
    for i, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if not CITE_RE.search(s):
            raise ValueError(
                f"{source}:{i}: narrative claim lacks F-NNN/d-NNNN "
                f"citation: {s[:80]!r}")


def render_mode(mode: str, ctx: dict) -> str:
    f = ctx["findings_md"]
    es = ctx["exec_summary"]
    scope_r = ctx["scope_recap"]
    meth = ctx["methodology"]
    nt = ctx["not_tested"]
    road = ctx["roadmap"]
    app = ctx["appendix"]
    drift = ctx["drift"]
    chg = ctx["changes"]
    narrative = ctx.get("narrative", "")
    if mode == "assessment":
        return f"""# Security Assessment Report

## Executive summary

{es}

{narrative}

## Scope & authorization

{scope_r}

## Methodology

{meth}

## Findings

{f if f else "_(no reported findings)_"}

## What was NOT tested

{nt}

## Scope drift

{drift}

## Target changes and cleanup

{chg}

## Remediation roadmap

{road}

## Reproduction

{ctx['reproduction']}

## Risk and priority

{ctx['risk']}

## Impact governance

{ctx['impact']}

## Kill-chain coverage

{ctx['killchain']}

## Credential custody

{ctx['credentials']}

{app}
"""
    if mode == "redteam":
        return f"""# Red Team Report

## Executive summary

{es}

## Scope & authorization

{scope_r}

## Attack narrative

{narrative or "_(no narrative provided)_"}

## Objectives vs achieved

{ctx.get('objectives', '_(not provided)_')}

## Findings

{f if f else "_(no reported findings)_"}

## Detection opportunities

{ctx.get('detections', '_(see per-finding Detection sections)_')}

## What was NOT tested

{nt}

## Scope drift

{drift}

## Target changes and cleanup

{chg}

## Reproduction

{ctx['reproduction']}

## Risk and priority

{ctx['risk']}

## Impact governance

{ctx['impact']}

## Kill-chain coverage

{ctx['killchain']}

## Credential custody

{ctx['credentials']}

{app}
"""
    if mode == "blueteam":
        return f"""# Blue Team Validation Report

## Executive summary

{es}

## Scope & authorization

{scope_r}

## Controls tested

{ctx.get('controls', '_(see findings)_')}

## Gaps

{f if f else "_(no reported findings)_"}

## Detection-engineering recommendations

{ctx.get('detections', '_(see per-finding Detection sections)_')}

## Telemetry coverage map

{ctx.get('telemetry', '_(see blue/ inputs)_')}

## What was NOT tested

{nt}

## Scope drift

{drift}

## Target changes and cleanup

{chg}

## Reproduction

{ctx['reproduction']}

## Risk and priority

{ctx['risk']}

## Impact governance

{ctx['impact']}

## Kill-chain coverage

{ctx['killchain']}

## Credential custody

{ctx['credentials']}

{app}
"""
    if mode == "bounty":
        return f"""# Bug Bounty Submission

{f if f else "_(no reported findings)_"}

## What was NOT tested

{nt}

## Scope drift

{drift}

## Target changes and cleanup

{chg}

## Reproduction

{ctx['reproduction']}

## Risk and priority

{ctx['risk']}

## Impact governance

{ctx['impact']}

## Kill-chain coverage

{ctx['killchain']}

## Credential custody

{ctx['credentials']}
"""
    if mode == "ctf":
        return f"""# CTF Report

## Executive summary

{es}

{narrative}

## Flag / artifact chain

{ctx.get('flagchain', '_(see findings)_')}

## Findings

{f if f else "_(no reported findings)_"}

## Scope drift

{drift}

## Target changes and cleanup

{chg}

## Reproduction

{ctx['reproduction']}

## Risk and priority

{ctx['risk']}

## Impact governance

{ctx['impact']}

## Kill-chain coverage

{ctx['killchain']}

## Credential custody

{ctx['credentials']}

{app}
"""
    raise ValueError(f"unknown mode {mode}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="reportgen.py")
    ap.add_argument("--engagement", required=True)
    ap.add_argument("--repo-root", default=None)
    ap.add_argument("--mode", default=None)
    ap.add_argument("--platform", default=None)
    ap.add_argument("--narrative", default=None)
    args = ap.parse_args(argv)

    eng_dir = C.engagement_dir(args.engagement, args.repo_root)
    if not eng_dir.is_dir():
        eprint(f"no such engagement {args.engagement}")
        return 2
    # REPORT phase is permitted while halted — packaging is safe.
    try:
        val = C.read_json(eng_dir / "validated.json")
    except Exception:
        eprint("no validated.json — cannot compile scope recap")
        return 1
    mode = args.mode or str(val.get("mode", "assessment"))
    if mode not in MODES:
        eprint(f"unknown mode {mode}")
        return 2
    if mode == "bounty" and not args.platform:
        eprint("bounty mode requires --platform")
        return 2

    # decisions.log integrity — a tampered log blocks the build
    ok, detail = C.verify_log(eng_dir)
    if not ok:
        eprint(f"decisions.log integrity failure: {detail}")
        return 1
    decisions_digest = C.sha256_file(C.log_path(eng_dir)) \
        if C.log_path(eng_dir).exists() else C.sha256_text("")

    # scope-drift / cleanup preflight (§7.5): a report is the record that
    # nothing outside authorization was touched and left changed, so
    # reportgen refuses while any discovered asset is unadjudicated drift
    # or any tester-introduced change is still open.
    try:
        drift_open = C.drift_open(eng_dir)
        open_changes = C.open_changes(eng_dir)
    except C.YamlSubsetError as e:
        eprint(f"ledger unreadable (fail closed): {e}")
        return 1
    if drift_open:
        eprint("report refused — unadjudicated scope-drift asset(s): "
               + ", ".join(str(a.get("id")) for a in drift_open))
        return 5
    if open_changes:
        eprint("report refused — open tester-introduced change(s): "
               + ", ".join(str(c.get("id")) for c in open_changes))
        return 5

    # assurance preflight (§7.5): a `proven` finding must carry a recipe +
    # replay (§6.11); a redteam/blueteam report must calibrate every
    # reproduced+ finding (§6.13); no credential may be `live` (§6.14).
    try:
        replayless = []
        for fid in C.verified_finding_ids(eng_dir):
            if C.finding_validation_tier(eng_dir, fid) != "proven":
                continue
            if (not C.finding_has_recipe(eng_dir, fid)
                    or len(C.load_replays(eng_dir, fid)) < 1):
                replayless.append(fid)
        uncalibrated = C.uncalibrated_findings(eng_dir) \
            if mode in ("redteam", "blueteam") else []
        live = C.live_creds(eng_dir)
    except C.YamlSubsetError as e:
        eprint(f"assurance ledger unreadable (fail closed): {e}")
        return 1
    if replayless:
        eprint("report refused — proven finding(s) without a "
               "recipe/replay: " + ", ".join(replayless))
        return 5
    if uncalibrated:
        eprint(f"report refused — {mode} finding(s) without detection "
               "calibration: " + ", ".join(uncalibrated))
        return 5
    if live:
        eprint("report refused — live credential(s): "
               + ", ".join(str(c.get("id")) for c in live))
        return 5
    # risk preflight (§6.15/§7.5): a report is the record that no risk is
    # left open — reportgen refuses while any register line is unresolved.
    try:
        open_risk = C.open_risks(eng_dir)
    except C.YamlSubsetError as e:
        eprint(f"risk register unreadable (fail closed): {e}")
        return 1
    if open_risk:
        eprint("report refused — open risk(s): "
               + ", ".join(f"{r.get('id')}({r.get('status')})"
                           for r in open_risk))
        return 5

    scope_obj = C.read_json(eng_dir / "scope.json") \
        if (eng_dir / "scope.json").exists() else {}
    try:
        roe = C.effective_roe(eng_dir, mode, args.repo_root)
    except C.YamlSubsetError:
        roe = {}

    # promote verified -> reported, then collect
    findings = load_findings(eng_dir)
    promoted = []
    for fdir, meta, state in findings:
        if state == "verified":
            if F.mark_reported(eng_dir, fdir.name):
                promoted.append(fdir.name)
    findings = load_findings(eng_dir)

    # narrative citation check
    narrative = ""
    if args.narrative:
        npath = Path(args.narrative)
        if not npath.is_file():
            eprint(f"no narrative file {npath}")
            return 2
        ntext = npath.read_text(encoding="utf-8")
        try:
            check_narrative_citations(ntext, str(npath))
        except ValueError as e:
            eprint(f"untraceable claim: {e}")
            return 1
        narrative = ntext.strip()

    findings_md = "\n".join(finding_section(d, m) for d, m, _ in findings)
    scope_recap = (
        f"- Principal: `{val.get('principal','?')}` "
        f"({val.get('mode','?')} mode)\n"
        f"- Window: `{(val.get('window') or {}).get('start','?')}` → "
        f"`{(val.get('window') or {}).get('end','?')}`\n"
        f"- Allow: {', '.join(f'`{t}`' for t in (scope_obj.get('allow') or []))}\n"
        f"- Deny: {', '.join(f'`{t}`' for t in (scope_obj.get('deny') or [])) or '_(none)_'}\n"
        f"- spec_version: `{val.get('spec_version','?')}`"
    )
    methodology = (
        "Authorized testing per AUTH.md and GATES.md ROE. Every tool "
        "invocation passed the scope.py choke point and is recorded in "
        "decisions.log with a decision id."
    )
    ctx = {
        "findings_md": findings_md,
        "exec_summary": exec_summary(findings, val),
        "scope_recap": scope_recap,
        "methodology": methodology,
        "not_tested": not_tested_section(roe, mode),
        "roadmap": remediation_roadmap_section(eng_dir, findings),
        "reproduction": reproduction_section(eng_dir, findings),
        "detections": detection_section(eng_dir),
        "credentials": creds_section(eng_dir),
        "risk": risk_section(eng_dir),
        "impact": impact_section(eng_dir, roe),
        "killchain": killchain_section(eng_dir, mode),
        "appendix": appendix(eng_dir, decisions_digest),
        "drift": drift_section(eng_dir),
        "changes": changes_section(eng_dir),
        "narrative": narrative,
    }
    doc = render_mode(mode, ctx)

    # bounty: wrap per-finding in platform template if present
    if mode == "bounty":
        btpl = C.template_file("bounty", f"{args.platform}.md")
        if btpl.exists():
            wrap = btpl.read_text(encoding="utf-8")
            doc = wrap.replace("{{report}}", doc) \
                .replace("{{platform}}", args.platform)

    # redaction + preflight on the whole document
    redacted = C.redact_text(doc)
    residuals = C.secret_residuals(redacted)
    if residuals:
        eprint(f"redaction preflight FAILED — {len(residuals)} "
              "high-confidence secret pattern(s) remain; export refused")
        return 5

    report_dir = eng_dir / "report"
    report_dir.mkdir(exist_ok=True)
    out_name = f"report-{mode}" + (f"-{args.platform}" if args.platform else "") \
        + ".md"
    out_path = report_dir / out_name
    C.atomic_write(out_path, redacted)
    out_hash = C.sha256_file(out_path)

    manifest = {
        "build_ts": C.iso_now(),
        "engagement": args.engagement,
        "mode": mode,
        "spec_version": C.SPEC_VERSION,
        "findings": [{"id": d.name, "state": "reported",
                      "state_sha256": F.state_hash(d)}
                     for d, _, _ in findings],
        "promoted": promoted,
        "decisions_log_sha256": decisions_digest,
        "redaction_preflight": "pass",
        "output": out_name,
        "output_sha256": out_hash,
    }
    C.write_yaml_file(report_dir / "manifest.yaml", manifest)
    print(f"compiled {out_path} ({len(findings)} findings, "
          f"{len(promoted)} promoted)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
