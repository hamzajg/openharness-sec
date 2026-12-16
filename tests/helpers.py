"""Shared fixtures for openharness-sec offline tests. Stdlib only."""

from __future__ import annotations

import hashlib
import io
import sys
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "skills"))

import _common as C  # noqa: E402
import scope as S  # noqa: E402
import scaffold  # noqa: E402
import findings as F  # noqa: E402
import reportgen  # noqa: E402
import library  # noqa: E402
import oracle  # noqa: E402
import runtool  # noqa: E402

PRINCIPAL = "Test Principal"
WINDOW_START = "2020-01-01T00:00:00Z"
WINDOW_END = "2099-01-01T00:00:00Z"


def run(fn, argv):
    """Call a skill main() capturing output; returns (rc, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = fn(list(argv))
    return rc, out.getvalue(), err.getvalue()


def auth_text(name="eng-test", mode="assessment", principal=PRINCIPAL,
              allow=None, deny=None, window=None, egress=None, extra=""):
    allow = allow if allow is not None else ["10.0.0.0/8", "127.0.0.0/8",
                                             "app.test", "*.example.com"]
    deny = deny or []
    ws, we = window or (WINDOW_START, WINDOW_END)
    src_block = (f"source:\n  egress: [{', '.join(egress)}]\n"
                 if egress else "")
    head = f"""# AUTH.md — test authorization
principal: "{principal}"
organization: "Test Org"
engagement_name: "{name}"
mode: {mode}
window_start: "{ws}"
window_end: "{we}"
authorization_doc: "test-sow-inline"
{extra}
{src_block}scope:
  allow:
{chr(10).join('    - "' + t + '"' for t in allow)}
  deny:
{chr(10).join('    - "' + t + '"' for t in deny) if deny else '    - "192.0.2.255/32"  # TEST-NET-3, unreachable placeholder'}
"""
    # body hash covers everything before the signature: line
    body = head.rstrip() + "\n"
    body_hash = hashlib.sha256(body.encode()).hexdigest()
    return body + f"""signature:
  body_hash: "{body_hash}"
  acknowledged_by: "{principal}"
  acknowledged_at: "2025-01-01T00:00:00Z"
"""


def gates_text(roe=""):
    return f"""# GATES.md — test gates

## ROE
{roe}
"""


def make_engagement(tmp_path, name="eng-test", mode="assessment",
                    auth_kwargs=None, gates_roe="", repo_root=None):
    """Scaffold + write AUTH.md/GATES.md + validate. Returns eng_dir."""
    rr = str(repo_root or tmp_path)
    rc, out, err = run(scaffold.main,
                       ["--name", name, "--mode", mode,
                        "--repo-root", rr])
    assert rc == 0, f"scaffold failed: {err}"
    eng = Path(rr) / "pentest" / name
    ak = auth_kwargs or {}
    (eng / "AUTH.md").write_text(auth_text(name=name, mode=mode, **ak))
    if gates_roe:
        (eng / "GATES.md").write_text(gates_text(gates_roe))
    rc, out, err = run(S.main,
                       ["--engagement", name, "--repo-root", rr,
                        "--action", "validate"])
    assert rc == 0, f"validate failed: {err}"
    return eng


def authorize(name, repo_root, targets, cls, tool=None, now=None,
              egress=None):
    argv = ["--engagement", name, "--repo-root", str(repo_root),
            "--action", "authorize", "--targets", targets,
            "--action-class", cls]
    if tool:
        argv += ["--tool", tool]
    if egress:
        argv += ["--egress", egress]
    if now:
        argv += ["--now", now]
    return run(S.main, argv)


def phase(name, repo_root, to):
    return run(S.main, ["--engagement", name, "--repo-root", str(repo_root),
                        "--action", "phase", "--to", to])


def patch_resolver(ips):
    """Context manager replacing scope.resolve_host."""
    import unittest.mock as mock
    return mock.patch.object(S, "resolve_host", lambda h: list(ips))


def verified_finding(name, repo_root, fid="F-001-vul-test", sev="high",
                     cls="scan", target="10.10.1.1", tool="nmap"):
    """Create + verify a finding against `target`; returns the authorize
    decision id. Leaves the finding in the `verified` state."""
    eng = Path(repo_root) / "pentest" / name
    run(F.main, ["--engagement", name, "--repo-root", str(repo_root),
                 "--new", "--id", fid, "--type", "vul", "--severity", sev,
                 "--slug", fid.split("-", 2)[-1]])
    (eng / "findings" / fid / "finding.md").write_text(
        f"# {fid} [vul/{sev}] test\n\n## Summary\n\ns\n\n"
        "## Evidence\n\n- E-001\n\n## Reproduction\n\n1. x\n\n"
        "## Impact\n\ni\n\n## Remediation\n\nr\n\n"
        "## MITRE\n\n- T1190\n\n## Detection\n\nd\n")
    rc, out, err = authorize(name, repo_root, target, cls, tool=tool)
    assert rc == 0, err
    did = out.strip().splitlines()[-1]
    ev = Path(repo_root) / "ev.bin"
    ev.write_text("artifact")
    rc, _, err = run(F.main, ["--engagement", name, "--repo-root",
                              str(repo_root), "--add-evidence", "--finding",
                              fid, "--decision", did, "--tool", tool,
                              "--file", str(ev)])
    assert rc == 0, err
    rc, _, err = run(F.main, ["--engagement", name, "--repo-root",
                              str(repo_root), "--verify", "--finding", fid])
    assert rc == 0, err
    return did
