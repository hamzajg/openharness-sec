#!/usr/bin/env python3
"""runtool.py — authorized tool execution wrapper (OPENHARNESS-SEC-SPEC §4.7).

  runtool.py --engagement <name> --decision <d-NNNN> \
      [--run-budget SEC] [--engagement-budget SEC] -- <tool> [args...]

Re-checks validated.json immediately before spawn; enforces ROE rate
limits (token bucket per host), quiet hours, noise ceiling, and
wall-clock budgets itself; captures stdout/stderr/exit into
.auth/runs/<decision_id>/<ts>/ with sha256 hashes. One-shot decisions:
a decision is consumed by the first successful spawn.
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import signal
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _common as C  # noqa: E402
import scope as S  # noqa: E402

DEFAULT_RUN_BUDGET = 600.0
DEFAULT_ENGAGEMENT_BUDGET = 8 * 3600.0


def eprint(m):
    print(m, file=sys.stderr)


def budget_path(eng_dir: Path) -> Path:
    return eng_dir / ".auth" / "budget.json"


def spent_seconds(eng_dir: Path) -> float:
    p = budget_path(eng_dir)
    if p.exists():
        try:
            return float(C.read_json(p).get("spent_seconds", 0.0))
        except Exception:
            return 0.0
    return 0.0


def add_spent(eng_dir: Path, seconds: float) -> None:
    p = budget_path(eng_dir)
    cur = {"spent_seconds": 0.0}
    if p.exists():
        try:
            cur = C.read_json(p)
        except Exception:
            pass
    cur["spent_seconds"] = float(cur.get("spent_seconds", 0.0)) + seconds
    cur["updated_at"] = C.iso_now()
    C.write_json(p, cur)


def decision_consumed(eng_dir: Path, decision_id: str) -> bool:
    for rec in C.log_records(eng_dir):
        if rec.get("action") == "consume" and \
                rec.get("decision") == decision_id:
            return True
    return False


def hosts_in(argv_targets: list[str]) -> list[str]:
    hosts = []
    for t in argv_targets:
        t = t.strip()
        # hostnames cap at 253 chars — longer tokens are payloads
        # (JWTs, certs, JSON blobs), not rate-limit hosts
        if len(t) > 253:
            continue
        host = C.host_of_target(t)
        if host and (C.is_ip_literal(host) or "." in host):
            hosts.append(host.lower())
    return sorted(set(hosts))


def throttle(hosts: list[str], rate_per_sec: float | None,
             eng_dir: Path) -> None:
    """Per-host min-interval throttle persisted across runs."""
    if not rate_per_sec or rate_per_sec <= 0 or not hosts:
        return
    interval = 1.0 / rate_per_sec
    rdir = Path(eng_dir) / ".auth" / "rate"
    rdir.mkdir(parents=True, exist_ok=True)
    for h in hosts:
        safe = "".join(c if c.isalnum() or c in ".-" else "_" for c in h)
        if len(safe) > 100:
            import hashlib
            safe = safe[:80] + "-" + \
                hashlib.sha1(h.encode()).hexdigest()[:16]
        f = rdir / f"{safe}.ts"
        last = 0.0
        if f.exists():
            try:
                last = float(f.read_text().strip())
            except Exception:
                last = 0.0
        wait = interval - (time.time() - last)
        if wait > 0:
            time.sleep(wait)
        C.atomic_write(f, f"{time.time():.6f}\n")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="runtool.py")
    ap.add_argument("--engagement", required=True)
    ap.add_argument("--repo-root", default=None)
    ap.add_argument("--decision", required=True)
    ap.add_argument("--run-budget", type=float, default=DEFAULT_RUN_BUDGET)
    ap.add_argument("--engagement-budget", type=float,
                    default=DEFAULT_ENGAGEMENT_BUDGET)
    ap.add_argument("--now", default=None)
    ap.add_argument("tool_argv", nargs=argparse.REMAINDER)
    args = ap.parse_args(argv)

    tool_argv = args.tool_argv
    if tool_argv and tool_argv[0] == "--":
        tool_argv = tool_argv[1:]
    if not tool_argv:
        eprint("no tool given after --")
        return 2

    eng_dir = C.engagement_dir(args.engagement, args.repo_root)
    now = C.parse_iso(args.now) if args.now else C.utcnow()

    def refuse(reason: str, code: int) -> int:
        C.append_log(eng_dir, {"action": "run", "result": "refused",
                               "decision": args.decision,
                               "reason": reason, "exit": code})
        eprint(f"runtool refused ({code}): {reason}")
        return code

    # halted?
    if (eng_dir / ".auth" / "halted").exists():
        return refuse("halted", 1)
    # re-validate immediately before spawn
    val, why = S.load_validated(eng_dir)
    if val is None:
        return refuse(f"no valid authorization: {why}", 1)
    wrc = S.check_window(val, now)
    if wrc:
        return refuse("authorization window closed", wrc)
    # decision must exist, be allowed, unconsumed
    dec = C.find_decision(eng_dir, args.decision)
    if dec is None:
        return refuse(f"unknown decision_id {args.decision}", 2)
    if dec.get("action") != "authorize" or dec.get("result") != "allowed":
        return refuse(f"decision {args.decision} is not an allowed "
                      "authorize record", 2)
    if decision_consumed(eng_dir, args.decision):
        return refuse(f"decision {args.decision} already consumed", 2)
    action_class = str(dec.get("action_class", ""))
    # phase re-check at spawn (§4.8): a decision taken in a phase that has
    # since changed to one where its class is illegal is refused (exit 7)
    # rather than executed.
    try:
        loop = C.load_loop(eng_dir)
        if loop is not None:
            lstate = C.load_loop_state(eng_dir)
            if lstate is not None:
                pcs = loop.get("phase_classes") or {}
                cur = str(lstate.get("current_phase")
                          or C.effective_phase(eng_dir, loop))
                allowed = [str(x) for x in (pcs.get(cur) or [])]
                if pcs and action_class not in allowed:
                    return refuse(f"action class '{action_class}' is not "
                                  f"legal in phase '{cur}'", 7)
    except C.YamlSubsetError as e:
        return refuse(f"loop failure: {e}", 7)
    # egress: authorized at decision time; runtool injects the wrapper
    # itself — manual proxy wrappers in argv are always refused so the
    # executed path is exactly what was authorized.
    egress = C.parse_egress_value(str(dec.get("egress") or C.EGRESS_DIRECT))
    if egress is None:
        return refuse(f"decision has invalid egress "
                      f"'{dec.get('egress')}'", 5)
    if C.is_wrapper(tool_argv):
        return refuse("proxy wrappers are injected by runtool from the "
                      "authorized egress — do not wrap tools manually",
                      5)
    inner_argv = C.strip_wrappers(tool_argv)
    # class mismatch: tool mapping must equal decision class
    tool_name = Path(str(inner_argv[0])).name
    mapped = C.tool_action_class(tool_name)
    if mapped is None:
        return refuse(f"tool '{tool_name}' has no action-class mapping "
                      "(SELF/data/tool-classes.json)", 2)
    allowed_classes = mapped if isinstance(mapped, list) else [mapped]
    if action_class not in allowed_classes:
        return refuse(f"class mismatch: decision={action_class} "
                      f"tool={tool_name} allows {allowed_classes}", 5)
    # resolve egress wrapper conf before consuming the decision
    exec_argv = list(inner_argv)
    if egress != C.EGRESS_DIRECT:
        conf = C.egress_conf_path(egress, args.repo_root)
        if conf is None or not conf.exists():
            return refuse(f"no proxychains conf for egress '{egress}' "
                          f"({conf})", 5)
        exec_argv = ["proxychains4", "-f", str(conf)] + exec_argv
    # quiet hours re-check for active classes
    try:
        roe = C.effective_roe(eng_dir, val.get("mode"), args.repo_root)
    except C.YamlSubsetError:
        roe = {}
    if action_class != "passive" and \
            C.quiet_hours_active(roe.get("quiet_hours"), now):
        return refuse("quiet hours active", 4)
    # noise ceiling
    if S.noise_exceeded(eng_dir, action_class,
                        roe.get("noise_ceiling"), now):
        return refuse("noise ceiling exceeded", 5)
    # budgets
    if spent_seconds(eng_dir) >= args.engagement_budget:
        return refuse("engagement wall-clock budget exhausted", 5)
    run_budget = min(args.run_budget,
                     max(1.0, args.engagement_budget
                         - spent_seconds(eng_dir)))

    # rate-limit throttle: class rate_limit spec + hosts from targets/argv
    rate = None
    rl_spec = (roe.get("rate_limit") or {}).get(action_class)
    if rl_spec:
        rate = C.rate_limit_per_second(str(rl_spec))
    targets = list(dec.get("targets") or []) + inner_argv[1:]
    hosts = hosts_in(targets)

    # consume the decision BEFORE spawn (one-shot; a crashed run still
    # consumed it — re-authorize for a retry)
    C.append_log(eng_dir, {"action": "consume",
                           "decision": args.decision,
                           "tool": tool_name})

    run_ts = C.iso_now().replace(":", "").replace("-", "")
    run_dir = eng_dir / ".auth" / "runs" / args.decision / run_ts
    run_dir.mkdir(parents=True, exist_ok=True)

    throttle(hosts, rate, eng_dir)

    start = time.monotonic()
    timed_out = False
    try:
        proc = subprocess.run(
            exec_argv, capture_output=True, text=True,
            timeout=run_budget,
            start_new_session=True,
        )
        out, err, code = proc.stdout, proc.stderr, proc.returncode
    except subprocess.TimeoutExpired as e:
        timed_out = True
        out = (e.stdout or "") if isinstance(e.stdout, str) else ""
        err = (e.stderr or "") if isinstance(e.stderr, str) else ""
        code = -9
        # hard kill of the whole process group
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except Exception:
            pass
    elapsed = time.monotonic() - start
    add_spent(eng_dir, elapsed)

    (run_dir / "stdout.txt").write_text(out or "", encoding="utf-8")
    (run_dir / "stderr.txt").write_text(err or "", encoding="utf-8")
    meta = {
        "decision_id": args.decision,
        "tool": tool_name,
        "argv": tool_argv,
        "exec_argv": exec_argv,
        "egress": egress,
        "exit_code": code,
        "timed_out": timed_out,
        "elapsed_seconds": round(elapsed, 3),
        "hosts_throttled": hosts,
        "rate_per_second": rate,
        "ts": C.iso_now(),
        "stdout_sha256": C.sha256_text(out or ""),
        "stderr_sha256": C.sha256_text(err or ""),
    }
    C.write_json(run_dir / "meta.json", meta)
    C.append_log(eng_dir, {
        "action": "run", "result": "completed",
        "decision": args.decision, "tool": tool_name,
        "exit_code": code, "timed_out": timed_out,
        "run_dir": str(run_dir.relative_to(eng_dir)),
    })
    if timed_out:
        eprint(f"tool exceeded run budget ({run_budget}s); killed")
        return 5
    return code if 0 <= code < 256 else 1


if __name__ == "__main__":
    sys.exit(main())
