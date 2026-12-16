#!/usr/bin/env python3
"""scope.py — THE CHOKE POINT (OPENHARNESS-SEC-SPEC §3/§4).

Single mandatory entry point for all target-touching actions.

  scope.py --engagement <name> --action=validate
  scope.py --engagement <name> --action=authorize \
      --targets <t,...> --action-class <class> [--tool <tool>]
  scope.py --engagement <name> --action=phase --to <phase>
  scope.py --engagement <name> --action=status

Exit codes: 0 allowed | 1 halted/no-validation/revoked |
2 out-of-scope/parse | 3 invalid authorization | 4 window closed/quiet |
5 ROE/gate denial | 6 resolution rebinding/ambiguous | 7 loop violation.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import socket
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _common as C  # noqa: E402


def eprint(msg: str) -> None:
    print(msg, file=sys.stderr)


def resolve_host(host: str) -> list[str]:
    """Resolve a hostname to IPs. Tests monkeypatch this."""
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as e:
        raise C.YamlSubsetError(f"resolution failed for {host}: {e}")
    ips = sorted({i[4][0] for i in infos})
    if not ips:
        raise C.YamlSubsetError(f"no addresses for {host}")
    return ips


def load_validated(eng_dir: Path):
    """Return (validated_dict|None, exit_code_reason|None)."""
    vp = eng_dir / "validated.json"
    sp = eng_dir / "scope.json"
    if not vp.exists() or not sp.exists():
        return None, "no validated.json"
    try:
        val = C.read_json(vp)
    except Exception:
        return None, "validated.json unreadable"
    # self-hash integrity
    if val.get("self") != C.record_self_hash(val):
        return None, "validated.json self-hash mismatch (tampered)"
    # scope_hash must match scope.json on disk
    if val.get("scope_hash") != C.sha256_file(sp):
        return None, "scope.json changed since validation (tampered)"
    return val, None


def check_window(val: dict, now) -> int | None:
    w = val.get("window") or {}
    try:
        start = C.parse_iso(str(w.get("start")))
        end = C.parse_iso(str(w.get("end")))
    except Exception:
        return 3
    if now < start or now > end:
        return 4
    return None


def verify_signature(eng_dir: Path, auth: dict) -> tuple[bool, str]:
    p = eng_dir / "AUTH.md"
    text = p.read_text(encoding="utf-8")
    sig = C.auth_signature_block(text)
    if not sig:
        return False, "missing signature block"
    expected = C.auth_body_hash(text)
    if sig.get("body_hash") != expected:
        return False, f"signature body_hash mismatch (expected {expected})"
    if str(sig.get("acknowledged_by", "")) != str(auth.get("principal", "")):
        return False, "acknowledged_by does not match principal"
    try:
        C.parse_iso(str(sig.get("acknowledged_at", "")))
    except Exception:
        return False, "acknowledged_at unparseable"
    return True, "ok"


# ---------------------------------------------------------- scope matching

def _ip_rules(scope: dict, deny: bool) -> list[str]:
    rules = []
    for t in (scope.get("deny" if deny else "allow") or []):
        t = str(t).strip()
        cand = C.host_of_target(t) if "://" in t else t
        try:
            ipaddress.ip_network(cand, strict=False)
            rules.append(cand)
        except ValueError:
            try:
                ipaddress.ip_address(cand)
                rules.append(cand)
            except ValueError:
                pass
    return rules


def _name_rules(scope: dict, deny: bool) -> list[str]:
    out = []
    for t in (scope.get("deny" if deny else "allow") or []):
        t = str(t).strip()
        host = C.host_of_target(t)
        if C.is_ip_literal(host):
            continue
        if "://" in t:
            # URL prefix: keep as name rule on host + path prefix marker
            out.append(("url", host, t))
        else:
            out.append(("name", host, None))
    return out


def _match_name(rules, host: str):
    """Return (matched, is_url_prefix)."""
    for kind, pattern, raw in rules:
        if kind == "url":
            # URL allow entry: host must match pattern part before path
            phost = pattern
            if C.name_entry_matches(phost, host):
                return True, True
        elif C.name_entry_matches(pattern, host):
            return True, False
    return False, False


def _spec_of(scope_entry: str) -> int:
    return C.specificity(scope_entry)


def check_target(target: str, scope: dict, resolver=resolve_host):
    """Return (ok, exit_code, detail)."""
    t = target.strip()
    if not t:
        return False, 2, "empty target"
    kind = C.classify_target(t)
    host = C.host_of_target(t)

    allow_ip = _ip_rules(scope, deny=False)
    deny_ip = _ip_rules(scope, deny=True)
    allow_name = _name_rules(scope, deny=False)
    deny_name = _name_rules(scope, deny=True)

    # --- IP / CIDR literal target (incl. URL whose host is an IP) ---
    ip_literal_host = kind not in ("ip", "cidr") and \
        C.is_ip_literal(host)
    if kind in ("ip", "cidr") or ip_literal_host:
        net_src = host if ip_literal_host else t
        try:
            net = ipaddress.ip_network(net_src, strict=False)
        except ValueError:
            return False, 2, f"unparseable target {t}"
        # best (most specific) allow rule containing the whole target net
        best_allow = -1
        for rule in allow_ip:
            try:
                rnet = ipaddress.ip_network(rule, strict=False)
            except ValueError:
                continue
            if rnet.version == net.version and net.subnet_of(rnet):
                best_allow = max(best_allow, rnet.prefixlen)
        if best_allow < 0:
            return False, 2, f"{t} not within any allow CIDR"
        # deny shadowing: any deny net overlapping the target at equal or
        # greater specificity refuses the whole target (no partial auth)
        for rule in deny_ip:
            try:
                dnet = ipaddress.ip_network(rule, strict=False)
            except ValueError:
                continue
            if dnet.version == net.version and dnet.prefixlen >= best_allow \
                    and net.overlaps(dnet):
                return False, 2, \
                    f"{t} overlaps denied range {rule}"
        return True, 0, "ok"

    # --- hostname / URL target ---
    # name-rule match with deny shadowing by specificity
    def name_allowed(hostname: str) -> tuple[bool, str]:
        best_a = best_d = None
        for kind_, pattern, raw in allow_name:
            if _name_match_one(pattern, hostname):
                spec = _spec_of(raw or pattern)
                if best_a is None or spec > best_a[0]:
                    best_a = (spec, raw or pattern)
        for kind_, pattern, raw in deny_name:
            if _name_match_one(pattern, hostname):
                spec = _spec_of(raw or pattern)
                if best_d is None or spec > best_d[0]:
                    best_d = (spec, raw or pattern)
        if best_a is None:
            return False, "no allow name-rule matched"
        if best_d is not None and best_d[0] >= best_a[0]:
            return False, f"denied by {best_d[1]}"
        return True, best_a[1]

    allowed, why = name_allowed(host)
    if not allowed:
        return False, 2, f"{t}: {why}"

    # resolution check: resolved IPs must land inside allow-set
    try:
        ips = resolver(host)
    except Exception as e:
        return False, 6, f"resolution failed/ambiguous for {host}: {e}"
    if not ips:
        return False, 6, f"no resolution for {host}"
    has_ip_allow = bool(allow_ip)
    for ip_str in ips:
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            return False, 6, f"bad resolved address {ip_str}"
        # deny IP rules always apply to resolutions
        for rule in deny_ip:
            if C.ip_entry_matches(rule, ip_obj):
                return False, 6, \
                    f"{host} resolved to denied address {ip_str}"
        if has_ip_allow:
            inside = any(C.ip_entry_matches(r, ip_obj) for r in allow_ip)
            if not inside:
                return False, 6, \
                    f"{host} resolved outside allow-set ({ip_str})"
    return True, 0, "ok"


def _name_match_one(pattern: str, hostname: str) -> bool:
    # pattern may be a URL prefix; compare on host part
    phost = C.host_of_target(pattern)
    return C.name_entry_matches(phost, hostname)


# ---------------------------------------------------------- ROE evaluation

def denied_action_match(roe: dict, action_class: str, tool: str | None,
                        targets: list[str]) -> str | None:
    """Return the denial string that matches, else None."""
    haystacks = [action_class or ""]
    if tool:
        haystacks.append(str(tool))
        haystacks.append(Path(str(tool).split()[0]).name)
    haystacks.extend(targets)
    hay = " ".join(haystacks).lower()
    hay_tokens = set(re_split_words(hay))
    for denial in roe.get("denied_actions") or []:
        d = str(denial).lower()
        words = re_split_words(d)
        if not words:
            continue
        # keyword match: all significant words of the denial appear
        sig = [w for w in words if len(w) > 2]
        if sig:
            if all(w in hay for w in sig):
                return str(denial)
        elif all(w in hay_tokens for w in words):
            # every token is short (e.g. 'rm', 'dd', 'rm rf'): match on
            # whole tokens so such denials are not silently ignored
            return str(denial)
    # MITRE technique match: denial may be a technique id like T1190
    for denial in roe.get("denied_actions") or []:
        if str(denial).upper().startswith("T") and \
                str(denial).upper() in hay.upper():
            return str(denial)
    return None


def re_split_words(s: str):
    return re.findall(r"[a-z0-9]+", s)


def find_gate(roe: dict, action_class: str) -> dict | None:
    for g in roe.get("gates") or []:
        applies = str(g.get("applies_to", "")).lower()
        if applies in (action_class.lower(), "all", "*", "any"):
            return g
    return None


def gate_approved(eng_dir: Path, gate: dict, target: str,
                  action_class: str, tool: str | None,
                  principals: set[str]) -> tuple[bool, str]:
    # 'principal' (or empty) = any authorized principal; a named person or
    # a list of >= 2 names (dual-control, §5.6) must each be authorized.
    # The 'principal' keyword inside a list is a wildcard slot, not a name.
    for name in C.gate_required_humans(gate):
        if C.gate_is_any_slot(name):
            continue
        if name not in principals:
            return False, \
                f"requires_human '{name}' not an authorized principal"
    gdir = Path(eng_dir) / ".auth" / "gates" / str(gate["id"])
    # per_target: approval file per target; non-per-target: 'any' file
    candidates = []
    if gate.get("per_target"):
        candidates.append(gdir / f"{_safe(target)}.approved")
    else:
        candidates.append(gdir / "any.approved")
        candidates.append(gdir / f"{_safe(target)}.approved")
    want_hash = C.gate_request_hash(str(gate["id"]), target,
                                    action_class, tool)
    for f in candidates:
        if not f.exists():
            continue
        entries = C.read_gate_approvers(f)
        if not entries:
            return False, f"gate approval {f} unparsable"
        approvers = []
        for meta in entries:
            if str(meta.get("request_hash", "")) != want_hash:
                return False, f"gate approval {f} request_hash mismatch"
            approver = str(meta.get("approver", "")).strip()
            # every recorded approver must be an authorized principal
            if approver not in principals:
                return False, f"approver '{approver}' not authorized"
            approvers.append(approver)
        ok, why = C.gate_approvers_ok(gate, approvers)
        if not ok:
            return False, why
        return True, "ok"
    return False, f"missing gate approval for {gate['id']} on {target}"


def _safe(target: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]", "_", target)


def noise_exceeded(eng_dir: Path, action_class: str, level: str | None,
                   now) -> bool:
    limit = C.noise_ceiling_limit(level)
    if limit is None:
        return False
    cutoff = now.timestamp() - 3600
    count = 0
    for rec in C.log_records(eng_dir):
        if rec.get("action") != "authorize" or \
                rec.get("result") != "allowed":
            continue
        if rec.get("action_class") != action_class:
            continue
        try:
            ts = C.parse_iso(str(rec.get("ts")))
        except Exception:
            continue
        if ts.timestamp() >= cutoff:
            count += 1
    return count >= limit


# ---------------------------------------------------------- actions

def cmd_validate(args) -> int:
    eng_name = args.engagement
    eng_dir = C.engagement_dir(eng_name, args.repo_root)
    if not eng_dir.exists():
        eprint(f"engagement '{eng_name}' not scaffolded")
        return 2
    try:
        auth = C.parse_auth(eng_dir)
    except FileNotFoundError as e:
        eprint(str(e))
        return 2
    except C.YamlSubsetError as e:
        eprint(f"AUTH.md parse failure: {e}")
        return 2

    required = ["principal", "organization", "engagement_name", "mode",
                "window_start", "window_end", "authorization_doc"]
    missing = [k for k in required if not auth.get(k)]
    if missing:
        eprint(f"AUTH.md missing required fields: {missing}")
        return 2
    if str(auth.get("engagement_name")) != eng_name:
        eprint("AUTH.md engagement_name does not match directory")
        return 2
    principal = str(auth.get("principal", "")).strip()
    if not principal or re_role_like(principal):
        eprint("principal must be a named human, not a role/team")
        return 3
    mode = str(auth.get("mode"))
    if not C.mode_file(mode).exists():
        eprint(f"unknown mode '{mode}'")
        return 2
    try:
        start = C.parse_iso(str(auth["window_start"]))
        end = C.parse_iso(str(auth["window_end"]))
    except Exception as e:
        eprint(f"window parse failure: {e}")
        return 2
    now = C.parse_iso(args.now) if args.now else C.utcnow()
    if end < now:
        eprint("authorization window already expired")
        return 3
    scope = auth.get("scope") or {}
    allow = scope.get("allow") or auth.get("allow") or []
    deny = scope.get("deny") or auth.get("deny") or []
    if isinstance(allow, str):
        allow = [allow]
    if isinstance(deny, str):
        deny = [deny]
    if not allow:
        eprint("scope.allow is empty — nothing may be authorized")
        return 2
    # signature check
    text = (eng_dir / "AUTH.md").read_text(encoding="utf-8")
    ok, detail = verify_signature(eng_dir, auth)
    if not ok:
        expected = C.auth_body_hash(text)
        eprint(f"authorization invalid: {detail}")
        eprint(f"expected signature.body_hash: {expected}")
        return 3
    # governed-impact / dual-control preflight (§5.6): a gate's
    # requires_human names (string, or list of >= 2 for dual-control)
    # must each be an authorized principal. Fails closed (exit 3).
    try:
        roe_v = C.effective_roe(eng_dir, mode, args.repo_root)
        principals_v = C.authorized_principals(eng_dir, auth, roe_v)
        C.validate_governed_impact(roe_v, principals_v,
                                   f"engagement {eng_name}")
    except C.YamlSubsetError as e:
        eprint(f"ROE/gate validation failure (fail closed): {e}")
        return 3
    # build scope.json + validated.json
    scope_obj = {
        "engagement": eng_name,
        "mode": mode,
        "principal": principal,
        "organization": str(auth.get("organization")),
        "window": {"start": auth["window_start"], "end": auth["window_end"]},
        "allow": [str(x) for x in allow],
        "deny": [str(x) for x in deny],
        "authorization_doc": str(auth.get("authorization_doc")),
        "spec_version": C.SPEC_VERSION,
    }
    C.write_json(eng_dir / "scope.json", scope_obj)
    auth_doc = str(auth.get("authorization_doc"))
    # authorization_doc may be embedded text or a path
    doc_hash_src = auth_doc
    doc_path = Path(doc_hash_src)
    if doc_path.exists() and doc_path.is_file():
        doc_hash_src = doc_path.read_text(encoding="utf-8", errors="replace")
    val = {
        "validated_at": C.iso_now(),
        "principal": principal,
        "window": {"start": auth["window_start"], "end": auth["window_end"]},
        "scope_hash": C.sha256_file(eng_dir / "scope.json"),
        "auth_doc_hash": C.sha256_text(doc_hash_src),
        "mode": mode,
        "spec_version": C.SPEC_VERSION,
        "prev": None,
    }
    val["self"] = C.record_self_hash(val)
    C.write_json(eng_dir / "validated.json", val)
    C.append_log(eng_dir, {
        "action": "validate", "mode": mode, "principal": principal,
        "validated_ref": val["self"],
    })
    print(f"validated {eng_name} (principal={principal}, mode={mode})")
    return 0


def re_role_like(name: str) -> bool:
    n = name.strip().lower()
    if n in ("we", "us", "team", "the team", "security team",
             "the security team", "it", "soc", "secops"):
        return True
    return bool(re.fullmatch(r"(the\s+)?(security|soc|sec|red|blue)?\s*team",
                             n))


def cmd_authorize(args) -> int:
    eng_name = args.engagement
    eng_dir = C.engagement_dir(eng_name, args.repo_root)
    now = C.parse_iso(args.now) if args.now else C.utcnow()

    # 1. halted?
    if (eng_dir / ".auth" / "halted").exists():
        C.append_log(eng_dir, {"action": "authorize", "result": "refused",
                               "reason": "halted", "exit": 1})
        eprint("halted — oracle.py clear required")
        return 1
    # 2. validated?
    val, why = load_validated(eng_dir)
    if val is None:
        C.append_log(eng_dir, {"action": "authorize", "result": "refused",
                               "reason": why, "exit": 1})
        eprint(f"no valid authorization: {why}")
        return 1
    # 2b. decisions.log chain integrity — tamper = refuse
    ok_log, log_detail = C.verify_log(eng_dir)
    if not ok_log:
        eprint(f"decisions.log integrity failure: {log_detail}")
        return 1
    # 3. window
    wrc = check_window(val, now)
    if wrc:
        C.append_log(eng_dir, {"action": "authorize", "result": "refused",
                               "reason": "window closed", "exit": wrc})
        eprint("authorization window closed")
        return wrc
    # 4. signature still valid (post-validation edits invalidate)
    try:
        auth = C.parse_auth(eng_dir)
    except Exception as e:
        C.append_log(eng_dir, {"action": "authorize", "result": "refused",
                               "reason": f"AUTH.md unreadable: {e}", "exit": 3})
        eprint(f"AUTH.md unreadable: {e}")
        return 3
    ok, detail = verify_signature(eng_dir, auth)
    if not ok:
        C.append_log(eng_dir, {"action": "authorize", "result": "refused",
                               "reason": f"signature: {detail}", "exit": 3})
        eprint(f"authorization invalid: {detail}")
        return 3

    scope = C.read_json(eng_dir / "scope.json")
    mode = val.get("mode") or scope.get("mode")
    try:
        roe = C.effective_roe(eng_dir, mode, args.repo_root)
    except C.YamlSubsetError as e:
        C.append_log(eng_dir, {"action": "authorize", "result": "refused",
                               "reason": f"ROE: {e}", "exit": 5})
        eprint(f"ROE failure (fail closed): {e}")
        return 5

    action_class = str(args.action_class or "")
    known = set(C.ACTIONS_CLASSES) | set(roe.get("extra_classes") or [])
    if action_class not in known:
        C.append_log(eng_dir, {"action": "authorize", "result": "refused",
                               "reason": f"unknown class {action_class}",
                               "exit": 5})
        eprint(f"unknown action class '{action_class}'")
        return 5

    # phase gating (§2.2/§4.8): once the loop is armed, the requested
    # class must be legal in the current phase. Unarmed (no LOOP.md, no
    # state.json) -> ≤ 1.7.0 semantics unchanged.
    try:
        loop = C.load_loop(eng_dir)
        if loop is not None:
            lstate = C.load_loop_state(eng_dir)
            if lstate is not None:
                cur = str(lstate.get("current_phase")
                          or C.effective_phase(eng_dir, loop))
                pcs = loop.get("phase_classes") or {}
                allowed = [str(x) for x in (pcs.get(cur) or [])]
                if pcs and action_class not in allowed:
                    C.append_log(eng_dir, {
                        "action": "authorize", "result": "refused",
                        "reason": "phase", "exit": 5,
                        "action_class": action_class, "phase": cur})
                    eprint(f"action class '{action_class}' is not legal in "
                           f"phase '{cur}' (allowed: {allowed})")
                    return 5
    except C.YamlSubsetError as e:
        C.append_log(eng_dir, {"action": "authorize", "result": "refused",
                               "reason": f"loop: {e}", "exit": 7})
        eprint(f"loop failure (fail closed): {e}")
        return 7

    # time-box drawdown (§2.8): once the loop is armed and the current
    # phase's dwell budget is exhausted, target-touching actions are
    # refused (passive is always permitted).
    if loop is not None:
        over, tb_detail = C.phase_over_budget(eng_dir, loop, now)
        if over and action_class != "passive":
            C.append_log(eng_dir, {
                "action": "authorize", "result": "refused",
                "reason": "time-box", "exit": 7,
                "action_class": action_class})
            eprint(f"time-box exceeded ({tb_detail}) — only passive "
                   "permitted; transition to report")
            return 7

    targets = [t.strip() for t in str(args.targets or "").split(",")
               if t.strip()]
    if not targets:
        eprint("no targets given")
        return 2

    # scope-drift guard (§4.8): once the asset register exists, authorize
    # refuses any target the register holds out-of-scope/unknown and
    # unadjudicated — a target cannot be "discovered into scope".
    if C.assets_manifest_path(eng_dir).exists():
        try:
            assets = C.load_assets(eng_dir)
        except C.YamlSubsetError as e:
            C.append_log(eng_dir, {"action": "authorize",
                                   "result": "refused",
                                   "reason": f"asset register: {e}",
                                   "exit": 7})
            eprint(f"asset register tamper (fail closed): {e}")
            return 7
        drifted = {str(a.get("target")) for a in assets
                   if a.get("classification") in ("out-of-scope", "unknown")
                   and str(a.get("adjudication") or "pending") == "pending"}
        hit = [t for t in targets if t in drifted]
        if hit:
            C.append_log(eng_dir, {"action": "authorize",
                                   "result": "refused",
                                   "reason": "scope drift",
                                   "exit": 6, "targets": hit,
                                   "action_class": action_class})
            for t in hit:
                eprint(f"target {t}: recorded out-of-scope/unknown and "
                       "unadjudicated in ASSETS.manifest (scope drift)")
            return 6

    # credential-reuse guard (§4.8/§6.14): a named credential may only be
    # used against targets inside its binding. A violation is a
    # scope-expansion attempt (§9.1) and is escalated, not merely refused.
    cred_id = getattr(args, "cred", None)
    if cred_id:
        try:
            cred = C.find_cred(eng_dir, str(cred_id))
        except C.YamlSubsetError as e:
            C.append_log(eng_dir, {"action": "authorize",
                                   "result": "refused",
                                   "reason": f"credential register: {e}",
                                   "exit": 7})
            eprint(f"credential register tamper (fail closed): {e}")
            return 7
        if cred is None:
            C.append_log(eng_dir, {"action": "authorize",
                                   "result": "refused",
                                   "reason": "unknown credential",
                                   "exit": 6, "cred": str(cred_id)})
            eprint(f"credential {cred_id} is not registered — a credential "
                   "outside CREDS.manifest is contamination (§4.6)")
            return 6
        if str(cred.get("state")) != "live":
            C.append_log(eng_dir, {"action": "authorize",
                                   "result": "refused",
                                   "reason": "credential not live",
                                   "exit": 6, "cred": str(cred_id)})
            eprint(f"credential {cred_id} is {cred.get('state')}, not live")
            return 6
        binding = [str(x) for x in (cred.get("binding") or [])]
        outside = [t for t in targets if t not in binding]
        if outside:
            C.append_log(eng_dir, {"action": "authorize",
                                   "result": "refused",
                                   "reason": "credential binding violation",
                                   "exit": 6, "cred": str(cred_id),
                                   "targets": outside, "escalate": True})
            for t in outside:
                eprint(f"credential {cred_id} used against {t} outside its "
                       "binding — scope-expansion attempt, escalating")
            return 6

    # quiet hours
    if C.quiet_hours_active(roe.get("quiet_hours"), now) \
            and action_class != "passive":
        C.append_log(eng_dir, {"action": "authorize", "result": "refused",
                               "reason": "quiet hours", "exit": 4,
                               "action_class": action_class})
        eprint("quiet hours active — only passive class permitted")
        return 4

    # denied classes
    if action_class in (roe.get("denied_classes") or []):
        C.append_log(eng_dir, {"action": "authorize", "result": "refused",
                               "reason": f"class {action_class} denied",
                               "exit": 5, "action_class": action_class})
        eprint(f"action class '{action_class}' denied by ROE")
        return 5

    # denied actions (keywords / MITRE ids)
    denial = denied_action_match(roe, action_class, args.tool, targets)
    if denial:
        C.append_log(eng_dir, {"action": "authorize", "result": "refused",
                               "reason": f"denied action: {denial}",
                               "exit": 5, "action_class": action_class})
        eprint(f"plan matches denied action: {denial!r}")
        return 5

    # egress authorization: requested path must be in AUTH source.egress
    egress = C.parse_egress_value(args.egress)
    if egress is None:
        C.append_log(eng_dir, {"action": "authorize", "result": "refused",
                               "reason": f"bad egress '{args.egress}'",
                               "exit": 5, "action_class": action_class})
        eprint(f"invalid egress '{args.egress}' "
               "(want direct|tor|proxy:<name>)")
        return 5
    allowed_egress = C.auth_allowed_egress(auth)
    if egress not in allowed_egress:
        C.append_log(eng_dir, {"action": "authorize", "result": "refused",
                               "reason": f"egress {egress} not permitted",
                               "exit": 5, "action_class": action_class,
                               "egress": egress})
        eprint(f"egress '{egress}' not in AUTH.md source.egress "
               f"{sorted(allowed_egress)}")
        return 5

    # noise ceiling
    if noise_exceeded(eng_dir, action_class, roe.get("noise_ceiling"), now):
        C.append_log(eng_dir, {"action": "authorize", "result": "refused",
                               "reason": "noise ceiling", "exit": 5,
                               "action_class": action_class})
        eprint("noise ceiling exceeded for this class (cooldown)")
        return 5

    # target scope checks (tests inject a resolver via monkeypatch)
    resolver = resolve_host
    bad = []
    for t in targets:
        ok_t, code, detail = check_target(t, scope, resolver=resolver)
        if not ok_t:
            bad.append((t, code, detail))
    if bad:
        # prefer exit 6 if any resolution failure present
        code = 6 if any(c == 6 for _, c, _ in bad) else 2
        C.append_log(eng_dir, {"action": "authorize", "result": "refused",
                               "reason": "; ".join(f"{t}: {d}"
                                                   for t, _, d in bad),
                               "exit": code, "targets": targets,
                               "action_class": action_class})
        for t, c, d in bad:
            eprint(f"target {t}: {d}")
        return code

    # governed-impact guard (§4.9/§5.7): blast = tier(sensitivity x
    # class_impact), escalated by breadth. Additive and fail-closed —
    # with no `sensitivity:` block there is no blast and no change
    # (legacy engagements). The guard only ever *raises* the gate
    # requirement; it never grants an action.
    principals = C.authorized_principals(eng_dir, auth, roe)
    blast, blast_detail = C.blast_radius(roe, action_class, targets)
    impact_gate = False
    impact_reason = ""
    if blast is not None:
        ceiling = roe.get("blast_radius_ceiling")
        if ceiling:
            if C.blast_exceeds(roe, blast):
                impact_gate = True
                impact_reason = (f"blast radius {blast} exceeds "
                                 f"ceiling {ceiling}")
        elif blast in ("high", "critical"):
            impact_gate = True
            impact_reason = f"blast radius {blast} requires a covering gate"

    # destructive / gated classes
    gated_class = action_class == "destructive" or \
        action_class in {str(g.get("applies_to", "")).lower()
                         for g in (roe.get("gates") or [])}
    gate_used = "none"
    if gated_class or impact_gate:
        gate = find_gate(roe, action_class)
        if gate is None:
            reason = impact_reason or f"no gate covers class {action_class}"
            C.append_log(eng_dir, {"action": "authorize",
                                   "result": "refused",
                                   "reason": reason,
                                   "exit": 5,
                                   "action_class": action_class,
                                   "blast": blast})
            eprint(f"action class '{action_class}' requires a human gate "
                   f"({reason})")
            return 5
        if action_class == "destructive" and not gate.get("per_target"):
            C.append_log(eng_dir, {"action": "authorize",
                                   "result": "refused",
                                   "reason": "destructive gate not per-target",
                                   "exit": 5,
                                   "action_class": action_class})
            eprint("destructive requires per_target gate approval")
            return 5
        for t in targets:
            ok_g, why = gate_approved(eng_dir, gate, t, action_class,
                                      args.tool, principals)
            if not ok_g:
                C.append_log(eng_dir, {"action": "authorize",
                                       "result": "refused",
                                       "reason": f"gate {gate['id']}: {why}",
                                       "exit": 5, "targets": [t],
                                       "action_class": action_class,
                                       "blast": blast})
                eprint(f"gate {gate['id']}: {why}")
                return 5
        gate_used = str(gate["id"])

    allowed_rec = {
        "action": "authorize", "result": "allowed",
        "targets": targets, "action_class": action_class,
        "tool": args.tool, "gate": gate_used, "egress": egress,
        "validated_ref": val.get("self"),
    }
    if blast is not None:
        allowed_rec["blast"] = blast
        if blast_detail:
            allowed_rec["blast_factors"] = blast_detail
    if cred_id:
        allowed_rec["cred"] = str(cred_id)
    rec = C.append_log(eng_dir, allowed_rec)
    print(rec["id"])
    return 0


def _phase_refuse(eng_dir: Path, reason: str, code: int) -> int:
    C.append_log(eng_dir, {"action": "phase", "result": "refused",
                           "reason": reason, "exit": code})
    eprint(f"phase transition refused ({code}): {reason}")
    return code


def cmd_phase(args) -> int:
    eng_dir = C.engagement_dir(args.engagement, args.repo_root)
    # 1. halted? (§9 — halt outranks the loop)
    if (eng_dir / ".auth" / "halted").exists():
        C.append_log(eng_dir, {"action": "phase", "result": "refused",
                               "reason": "halted", "exit": 1})
        eprint("halted — oracle.py clear required")
        return 1
    # 2. authorization must be valid to move the loop
    val, why = load_validated(eng_dir)
    if val is None:
        C.append_log(eng_dir, {"action": "phase", "result": "refused",
                               "reason": why, "exit": 1})
        eprint(f"no valid authorization: {why}")
        return 1
    # 3. LOOP.md is required for any transition
    try:
        loop = C.load_loop(eng_dir)
        lstate = C.load_loop_state(eng_dir)
    except C.YamlSubsetError as e:
        return _phase_refuse(eng_dir, f"loop state: {e}", 7)
    if loop is None:
        return _phase_refuse(eng_dir, "no LOOP.md", 7)
    phases = [str(p) for p in (loop.get("phases") or [])]
    current = C.effective_phase(eng_dir, loop)
    target = str(args.to or "")
    if target not in phases:
        return _phase_refuse(eng_dir, f"unknown phase '{target}'", 7)
    # 4. transition legality (no skipping; report/retest flow)
    if current not in phases:
        return _phase_refuse(eng_dir,
                             f"current phase '{current}' not in phases", 7)
    ci, ti = phases.index(current), phases.index(target)
    forward_one = ti == ci + 1
    to_report = target == "report" and target != current
    retest_flow = ((current == "report" and target == "retest")
                   or (current == "retest" and target == "report"))
    # close (§2/§2.1): report -> close is legal only when close is a
    # declared phase (the terminal phase).
    to_close = (target == "close" and current == "report"
                and "close" in phases)
    if not (forward_one or to_report or retest_flow or to_close):
        return _phase_refuse(
            eng_dir, f"illegal transition {current} -> {target}", 7)
    # 4b. exit criteria for the phase being left (§2.3) — machine "done".
    for pred in (loop.get("exit_criteria") or {}).get(current, []):
        ok, detail = C.eval_predicate(eng_dir, loop, str(pred))
        if not ok:
            return _phase_refuse(
                eng_dir, f"exit criterion unmet for {current}: {detail}", 7)
    # 5. entry criteria for the target phase must hold
    for pred in (loop.get("entry_criteria") or {}).get(target, []):
        ok, detail = C.eval_predicate(eng_dir, loop, str(pred))
        if not ok:
            return _phase_refuse(
                eng_dir, f"entry criterion unmet for {target}: {detail}", 7)
    # 6. exit gates on the phase being left must be approved
    for g in (loop.get("exit_gates") or []):
        if str(g.get("applies_to")) == f"phase:{current}":
            if not C.exit_gate_approved(eng_dir, g):
                return _phase_refuse(
                    eng_dir, f"exit gate {g.get('id')} not approved", 7)
    # 6b. time-box drawdown (§2.8): an over-budget phase may only leave
    # toward report (report's own budget never blocks leaving toward
    # close).
    over, tb_detail = C.phase_over_budget(eng_dir, loop)
    if over and target != "report" \
            and not (current == "report" and target == "close"):
        return _phase_refuse(
            eng_dir, f"time-box exceeded: {tb_detail}; only -> report "
            "permitted", 7)
    # 7. commit: append decision + rewrite hash-chained state
    merged = {}
    for o in (loop.get("objectives") or []):
        merged[str(o["id"])] = str(o.get("status") or "not-started")
    if lstate:
        for k, v in (lstate.get("objectives") or {}).items():
            merged[str(k)] = str(v)
    C.append_log(eng_dir, {"action": "phase", "from": current, "to": target})
    C.write_loop_state(eng_dir, target, merged, phase_changed=True)
    print(target)
    return 0


def cmd_status(args) -> int:
    eng_dir = C.engagement_dir(args.engagement, args.repo_root)
    out = {"engagement": args.engagement,
           "halted": (eng_dir / ".auth" / "halted").exists()}
    val, why = load_validated(eng_dir)
    out["validated"] = val is not None
    if val is None:
        out["reason"] = why
    else:
        now = C.parse_iso(args.now) if args.now else C.utcnow()
        out["window_open"] = check_window(val, now) is None
        out["principal"] = val.get("principal")
        out["mode"] = val.get("mode")
    out["decisions"] = len(C.log_records(eng_dir))
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="scope.py")
    ap.add_argument("--engagement", required=True)
    ap.add_argument("--repo-root", default=None)
    ap.add_argument("--action", required=True,
                    choices=["validate", "authorize", "status", "phase"])
    ap.add_argument("--targets", default="")
    ap.add_argument("--action-class", dest="action_class", default="")
    ap.add_argument("--tool", default=None)
    ap.add_argument("--to", default=None,
                    help="target phase for --action=phase")
    ap.add_argument("--egress", default=C.EGRESS_DIRECT,
                    help="direct|tor|proxy:<name> — must be permitted by "
                         "AUTH.md source.egress")
    ap.add_argument("--cred", default=None, metavar="K-NNN",
                    help="name a registered credential for a reuse action "
                         "(§6.14); the choke point refuses use outside its "
                         "binding")
    ap.add_argument("--now", default=None,
                    help="ISO timestamp override (testing/replay)")
    args = ap.parse_args(argv)
    if args.action == "validate":
        return cmd_validate(args)
    if args.action == "authorize":
        return cmd_authorize(args)
    if args.action == "phase":
        return cmd_phase(args)
    return cmd_status(args)


if __name__ == "__main__":
    sys.exit(main())
