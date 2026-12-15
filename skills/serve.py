#!/usr/bin/env python3
"""serve.py — read-only JSON API + SPA host for the sec dashboard.

  serve.py [--port 7338] [--host 127.0.0.1]

Serves GET-only JSON over the on-disk artifacts (pentest engagements,
findings, decisions.log, technique libraries, blueprints) and, when
web/dist exists, hosts the built dashboard. Everything is read-only —
this process never writes engagement state and never authorizes
anything. Bind to loopback by default.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _common as C  # noqa: E402
import library as L  # noqa: E402
import blueprint as BP  # noqa: E402
import findings as F  # noqa: E402

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
TOOLKIT = "toolkit"
EVIDENCE_MAX = 262144  # 256 KiB cap on served evidence files


# ---------------------------------------------------------------- scans

def sources_root() -> Path:
    return C.code_root() / "sources"


def list_repos() -> list[dict]:
    repos = [{"name": TOOLKIT, "path": str(C.code_root()),
              "toolkit": True}]
    src = sources_root()
    if src.is_dir():
        for d in sorted(src.iterdir()):
            if d.is_dir() and not d.name.startswith("."):
                repos.append({"name": d.name, "path": str(d),
                              "toolkit": False})
    return repos


def repo_pentest_root(repo: str) -> Path | None:
    if repo == TOOLKIT:
        return C.pentest_root(None)
    if not NAME_RE.match(repo):
        return None
    d = sources_root() / repo
    return d / "pentest" if d.is_dir() else None


def repo_techniques_root(repo: str) -> Path | None:
    if repo == TOOLKIT:
        return C.techniques_root(None)
    if not NAME_RE.match(repo):
        return None
    d = sources_root() / repo
    return d / "techniques" if d.is_dir() else None


def engagement_dir_for(repo: str, name: str) -> Path | None:
    if not NAME_RE.match(name):
        return None
    root = repo_pentest_root(repo)
    if root is None:
        return None
    d = root / name
    return d if d.is_dir() else None


def parse_scenarios(eng: Path) -> dict:
    sp = eng / "SCENARIOS.md"
    items = []
    if sp.exists():
        section = ""
        for line in sp.read_text(encoding="utf-8").splitlines():
            m = re.match(r"^##\s+(.+)$", line)
            if m:
                section = m.group(1).strip()
                continue
            m = re.match(r"^- \[([ xX])\]\s+(\S+)\s*(.*)$", line)
            if m:
                rest = m.group(3)
                finding = ""
                fm = re.search(r"→\s*(F-[\w-]+)", rest)
                if fm:
                    finding = fm.group(1)
                items.append({
                    "id": m.group(2), "done": m.group(1).lower() == "x",
                    "title": re.sub(r"\s*—.*$", "", rest.split("→")[0])
                    .strip(),
                    "section": section, "finding": finding,
                })
    return {"total": len(items),
            "done": sum(1 for i in items if i["done"]),
            "items": items}


def finding_summary(fdir: Path) -> dict:
    state = F.read_state(fdir) or "unknown"
    meta = F.load_meta(fdir)
    title = ""
    fp = fdir / "finding.md"
    if fp.exists():
        m = re.search(r"^#\s+\S+\s+\[[^\]]+\]\s*(.+)$",
                      fp.read_text(encoding="utf-8"), re.MULTILINE)
        if m:
            title = m.group(1).strip()
    cvss = None
    cp = fdir / "cvss.json"
    if cp.exists():
        try:
            cvss = C.read_json(cp)
        except Exception:
            pass
    return {"id": fdir.name, "state": state,
            "severity": str(meta.get("severity", "")),
            "type": str(meta.get("type", "")),
            "title": title, "cvss": cvss,
            "updated": str(meta.get("updated", ""))}


def decisions_stats(eng: Path) -> dict:
    recs = C.log_records(eng)
    by_result, by_class, by_egress = {}, {}, {}
    for r in recs:
        res = str(r.get("result", r.get("action", "?")))
        by_result[res] = by_result.get(res, 0) + 1
        if r.get("action") == "authorize":
            cls = str(r.get("action_class", "?"))
            by_class[cls] = by_class.get(cls, 0) + 1
            eg = str(r.get("egress") or "direct")
            by_egress[eg] = by_egress.get(eg, 0) + 1
    return {"total": len(recs), "by_result": by_result,
            "by_class": by_class, "by_egress": by_egress}


def engagement_summary(repo: str, eng: Path) -> dict:
    val = None
    vp = eng / "validated.json"
    if vp.exists():
        try:
            val = C.read_json(vp)
        except Exception:
            val = None
    findings = []
    froot = eng / "findings"
    if froot.is_dir():
        for fd in sorted(froot.iterdir()):
            if fd.is_dir() and fd.name != "_quarantine":
                findings.append(finding_summary(fd))
    sc = parse_scenarios(eng)
    by_state = {}
    for f in findings:
        by_state[f["state"]] = by_state.get(f["state"], 0) + 1
    w = (val or {}).get("window") or {}
    return {
        "repo": repo, "name": eng.name, "mode":
        str((val or {}).get("mode", "")),
        "validated": val is not None,
        "principal": str((val or {}).get("principal", "")),
        "spec_version": str((val or {}).get("spec_version", "")),
        "validated_at": str((val or {}).get("validated_at", "")),
        "window_start": str(w.get("start", "")),
        "window_end": str(w.get("end", "")),
        "halted": (eng / ".auth" / "halted").exists(),
        "decisions": decisions_stats(eng),
        "scenarios": {"total": sc["total"], "done": sc["done"]},
        "findings": {"total": len(findings), "by_state": by_state,
                     "items": findings},
    }


def list_engagements(repo: str | None = None) -> list[dict]:
    out = []
    repos = [repo] if repo else [r["name"] for r in list_repos()]
    for r in repos:
        root = repo_pentest_root(r)
        if root is None or not root.is_dir():
            continue
        for d in sorted(root.iterdir()):
            if d.is_dir() and not d.name.startswith("."):
                out.append(engagement_summary(r, d))
    out.sort(key=lambda e: (e["repo"], e["name"]))
    return out


# ---------------------------------------------------------------- detail

def finding_detail(repo: str, eng_name: str, fid: str) -> dict | None:
    eng = engagement_dir_for(repo, eng_name)
    if eng is None or not NAME_RE.match(fid):
        return None
    fdir = eng / "findings" / fid
    if not fdir.is_dir():
        return None
    md = ""
    fp = fdir / "finding.md"
    if fp.exists():
        md = fp.read_text(encoding="utf-8")
    chain = ""
    cp = fdir / "chain.md"
    if cp.exists():
        chain = cp.read_text(encoding="utf-8")
    evidence = []
    evroot = fdir / "evidence"
    if evroot.is_dir():
        for meta_f in sorted(evroot.glob("E-*.meta")):
            eid = meta_f.name[:-5]
            evdir = evroot / eid
            meta = {}
            try:
                meta = json.loads(meta_f.read_text()) or {}
            except json.JSONDecodeError:
                try:
                    meta = C.parse_yaml_subset(
                        meta_f.read_text()) or {}
                except C.YamlSubsetError:
                    pass
            except OSError:
                pass
            evidence.append({
                "id": eid, "meta": meta,
                "files": sorted(p.name for p in evdir.iterdir())
                if evdir.is_dir() else [],
            })
    s = finding_summary(fdir)
    return {**s, "markdown": md, "chain": chain, "evidence": evidence}


def report_detail(repo: str, eng_name: str, fname: str | None) -> dict | None:
    eng = engagement_dir_for(repo, eng_name)
    if eng is None:
        return None
    rdir = eng / "report"
    if not rdir.is_dir():
        return None
    reports = sorted(p.name for p in rdir.glob("*.md"))
    if fname is None:
        fname = reports[0] if reports else None
    if fname is None or not NAME_RE.match(fname):
        return {"reports": reports, "file": None, "markdown": "",
                "manifest": None}
    fp = rdir / fname
    if not fp.exists():
        return None
    manifest = None
    mp = rdir / "manifest.yaml"
    if mp.exists():
        try:
            manifest = C.parse_yaml_subset(mp.read_text()) or {}
        except C.YamlSubsetError:
            manifest = None
    return {"reports": reports, "file": fname,
            "markdown": fp.read_text(encoding="utf-8"),
            "manifest": manifest}


def _as_list(v) -> list:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def technique_list(repo: str) -> list[dict] | None:
    if repo == TOOLKIT:
        entries = L.all_entries(None)
    else:
        root = repo_techniques_root(repo)
        if root is None:
            return None
        entries = L.all_entries(sources_root() / repo)
    out = []
    for e in entries:
        m = e["meta"]
        tfile = e["dir"] / "technique.md"
        title = ""
        if tfile.exists():
            tm = re.search(r"^#\s+\S+\s*:\s*(.+)$",
                           tfile.read_text(encoding="utf-8"),
                           re.MULTILINE)
            if tm:
                title = tm.group(1).strip()
        out.append({
            "id": m.get("id", e["dir"].name),
            "slug": e["dir"].name,
            "title": title,
            "category": m.get("category", ""),
            "mitre": _as_list(m.get("mitre")),
            "modes": _as_list(m.get("modes")),
            "reuse_count": m.get("reuse_count", 0),
            "created": m.get("created", ""),
        })
    return out


def blueprint_list(q: str | None = None) -> dict:
    kws = [w.lower() for w in (q or "").split() if len(w) > 2]
    scored = BP.ranked(kws if kws else "")
    if kws:
        scored = [s for s in scored if s["score"] > 0]
    man = BP.load_manifest()
    return {"entries": scored, "head": man.get("head"),
            "spec_version": man.get("spec_version", "")}


def blueprint_detail(bid: str) -> dict | None:
    if not NAME_RE.match(bid):
        return None
    d = BP.find_entry(bid)
    if d is None:
        return None
    bp_file = d / "blueprint.md"
    mp = d / "meta.yaml"
    meta = {}
    if mp.exists():
        try:
            meta = C.parse_yaml_subset(mp.read_text()) or {}
        except C.YamlSubsetError:
            pass
    return {"id": meta.get("id", bid), "meta": meta,
            "markdown": bp_file.read_text(encoding="utf-8")
            if bp_file.exists() else ""}


def evidence_file(repo: str, eng_name: str, fid: str,
                  eid: str, fname: str) -> dict | None:
    """Text content of one evidence artifact — read-only, capped."""
    if not all(NAME_RE.match(x) for x in (fid, eid, fname)):
        return None
    eng = engagement_dir_for(repo, eng_name)
    if eng is None:
        return None
    evdir = (eng / "findings" / fid / "evidence" / eid).resolve()
    fp = (evdir / fname).resolve()
    root = (eng / "findings" / fid / "evidence").resolve()
    if not str(fp).startswith(str(root) + os.sep) or \
            not fp.is_file():
        return None
    size = fp.stat().st_size
    raw = fp.read_bytes()[:EVIDENCE_MAX]
    return {"id": fid, "eid": eid, "file": fname, "size": size,
            "truncated": size > EVIDENCE_MAX,
            "text": raw.decode("utf-8", errors="replace")}


# ---------------------------------------------------------------- events

def engagement_snapshot(eng: Path) -> dict:
    recs = C.log_records(eng)
    findings = {}
    froot = eng / "findings"
    if froot.is_dir():
        for fd in sorted(froot.iterdir()):
            if fd.is_dir() and fd.name != "_quarantine":
                findings[fd.name] = F.read_state(fd) or "unknown"
    sc = parse_scenarios(eng)
    return {
        "ts": C.utcnow().isoformat(),
        "decisions_total": len(recs),
        "decisions_allowed": sum(
            1 for r in recs if r.get("result") == "allowed"),
        "findings": findings,
        "scenarios": {"done": sc["done"], "total": sc["total"]},
        "halted": (eng / ".auth" / "halted").exists(),
    }


def _watch_fingerprint(eng: Path) -> dict:
    fp = {}
    for rel in (".auth/decisions.log", "SCENARIOS.md",
                "validated.json"):
        p = eng / rel
        try:
            st = p.stat()
            fp[rel] = (st.st_mtime_ns, st.st_size)
        except OSError:
            fp[rel] = None
    froot = eng / "findings"
    if froot.is_dir():
        for fd in sorted(froot.iterdir()):
            if fd.is_dir():
                sp = fd / "state"
                try:
                    st = sp.stat()
                    fp[f"findings/{fd.name}"] = \
                        (st.st_mtime_ns, st.st_size)
                except OSError:
                    fp[f"findings/{fd.name}"] = None
    fp["halted"] = (eng / ".auth" / "halted").exists()
    return fp


def sse_events(handler: BaseHTTPRequestHandler, eng: Path) -> None:
    """Server-Sent Events stream over engagement state changes.

    Polls artifact mtimes once per second and pushes an `update` event
    with a fresh snapshot whenever anything changes. Read-only; runs
    until the client disconnects.
    """
    handler.send_response(200)
    _send_security_headers(handler)
    handler.send_header("Content-Type", "text/event-stream")
    handler.send_header("Cache-Control", "no-cache")
    handler.send_header("Connection", "keep-alive")
    handler.end_headers()
    try:
        handler.wfile.write(b": connected\n\n")
        handler.wfile.flush()
        last_fp = _watch_fingerprint(eng)
        last_send = time.monotonic()
        while True:
            fp = _watch_fingerprint(eng)
            if fp != last_fp:
                last_fp = fp
                payload = json.dumps(
                    {"type": "update",
                     "snapshot": engagement_snapshot(eng)},
                    default=str).encode()
                handler.wfile.write(b"event: update\ndata: " +
                                    payload + b"\n\n")
                handler.wfile.flush()
                last_send = time.monotonic()
            elif time.monotonic() - last_send > 15:
                handler.wfile.write(b": hb\n\n")
                handler.wfile.flush()
                last_send = time.monotonic()
            time.sleep(1.0)
    except (BrokenPipeError, ConnectionResetError, OSError):
        return


def overview() -> dict:
    engs = list_engagements()
    findings_states, findings_sev = {}, {}
    modes, halted = {}, 0
    for e in engs:
        modes[e["mode"] or "?"] = modes.get(e["mode"] or "?", 0) + 1
        halted += 1 if e["halted"] else 0
        for f in e["findings"]["items"]:
            findings_states[f["state"]] = \
                findings_states.get(f["state"], 0) + 1
            sev = f["severity"] or "?"
            findings_sev[sev] = findings_sev.get(sev, 0) + 1
    bps = BP.all_entries()
    return {
        "spec_version": C.SPEC_VERSION,
        "repos": [r["name"] for r in list_repos()],
        "engagements": len(engs), "modes": modes, "halted": halted,
        "findings": {"total": sum(findings_states.values()),
                     "by_state": findings_states,
                     "by_severity": findings_sev},
        "techniques_toolkit": len(L.all_entries(None)),
        "blueprints": len(bps),
    }


# ---------------------------------------------------------------- http

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": (
        "default-src 'self'; img-src 'self' data:; "
        "style-src 'self' 'unsafe-inline'; script-src 'self'; "
        "connect-src 'self'; font-src 'self' data:; "
        "base-uri 'none'; frame-ancestors 'none'; object-src 'none'"),
}


def _send_security_headers(handler: BaseHTTPRequestHandler) -> None:
    for k, v in SECURITY_HEADERS.items():
        handler.send_header(k, v)


def json_response(handler: BaseHTTPRequestHandler, obj,
                  status: int = 200) -> None:
    body = json.dumps(obj, indent=2, sort_keys=True,
                      default=str).encode()
    handler.send_response(status)
    _send_security_headers(handler)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


def text_response(handler: BaseHTTPRequestHandler, text: str,
                  ctype: str = "text/plain; charset=utf-8") -> None:
    body = text.encode()
    handler.send_response(200)
    _send_security_headers(handler)
    handler.send_header("Content-Type", ctype)
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


DIST = C.code_root() / "web" / "dist"
MIME = {".html": "text/html; charset=utf-8", ".js": "text/javascript",
        ".css": "text/css", ".json": "application/json",
        ".svg": "image/svg+xml", ".png": "image/png",
        ".ico": "image/x-icon", ".woff2": "font/woff2",
        ".map": "application/json"}


def serve_static(handler: BaseHTTPRequestHandler, path: str) -> bool:
    if not DIST.is_dir():
        return False
    rel = unquote(path).lstrip("/") or "index.html"
    root = DIST.resolve()
    fp = (DIST / rel).resolve()
    if not str(fp).startswith(str(root) + os.sep) or \
            not fp.is_file():
        fp = DIST / "index.html"  # SPA fallback
        if not fp.is_file():
            return False
    ctype = MIME.get(fp.suffix, "application/octet-stream")
    handler.send_response(200)
    _send_security_headers(handler)
    handler.send_header("Content-Type", ctype)
    handler.send_header("Content-Length", str(fp.stat().st_size))
    handler.end_headers()
    handler.wfile.write(fp.read_bytes())
    return True


def route(handler: BaseHTTPRequestHandler, path: str,
          query: dict) -> None:
    q = lambda k: (query.get(k) or [None])[0]  # noqa: E731
    if path == "/api/overview":
        return json_response(handler, overview())
    if path == "/api/repos":
        return json_response(handler, {"repos": list_repos()})
    if path == "/api/engagements":
        return json_response(
            handler, {"engagements": list_engagements(q("repo"))})
    if path == "/api/engagement":
        eng = engagement_dir_for(q("repo") or "", q("name") or "")
        if eng is None:
            return json_response(handler, {"error": "not found"}, 404)
        return json_response(
            handler, engagement_summary(q("repo"), eng))
    if path == "/api/finding":
        d = finding_detail(q("repo") or "", q("name") or "",
                           q("id") or "")
        if d is None:
            return json_response(handler, {"error": "not found"}, 404)
        return json_response(handler, d)
    if path == "/api/report":
        d = report_detail(q("repo") or "", q("name") or "",
                          q("file"))
        if d is None:
            return json_response(handler, {"error": "not found"}, 404)
        return json_response(handler, d)
    if path == "/api/scenarios":
        eng = engagement_dir_for(q("repo") or "", q("name") or "")
        if eng is None:
            return json_response(handler, {"error": "not found"}, 404)
        return json_response(handler, parse_scenarios(eng))
    if path == "/api/decisions":
        eng = engagement_dir_for(q("repo") or "", q("name") or "")
        if eng is None:
            return json_response(handler, {"error": "not found"}, 404)
        recs = C.log_records(eng)
        try:
            limit = int(q("limit") or 200)
        except ValueError:
            limit = 200
        return json_response(handler, {"decisions": recs[-limit:]})
    if path == "/api/techniques":
        repo = q("repo") or TOOLKIT
        t = technique_list(repo)
        if t is None:
            return json_response(handler, {"error": "not found"}, 404)
        return json_response(handler, {"repo": repo, "techniques": t})
    if path == "/api/blueprints":
        return json_response(handler, blueprint_list(q("q")))
    if path == "/api/blueprints/detail":
        d = blueprint_detail(q("id") or "")
        if d is None:
            return json_response(handler, {"error": "not found"}, 404)
        return json_response(handler, d)
    if path == "/api/evidence":
        d = evidence_file(q("repo") or "", q("name") or "",
                          q("id") or "", q("eid") or "",
                          q("file") or "")
        if d is None:
            return json_response(handler, {"error": "not found"}, 404)
        return json_response(handler, d)
    if path == "/api/events":
        eng = engagement_dir_for(q("repo") or "", q("name") or "")
        if eng is None:
            return json_response(handler, {"error": "not found"}, 404)
        return sse_events(handler, eng)
    json_response(handler, {"error": "unknown endpoint"}, 404)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        u = urlparse(self.path)
        query = parse_qs(u.query)
        if u.path.startswith("/api/"):
            try:
                route(self, u.path, query)
            except Exception as exc:  # fail closed, never leak trace
                json_response(self, {"error": str(exc)[:200]}, 500)
        elif serve_static(self, u.path):
            pass
        else:
            json_response(self, {"error": "not found"}, 404)

    def log_message(self, fmt, *args):  # quieter logs
        sys.stderr.write("serve: " + fmt % args + "\n")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="serve.py")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=7338)
    args = ap.parse_args(argv)
    httpd = ThreadingHTTPServer((args.host, args.port), Handler)
    static = "web/dist" if DIST.is_dir() else \
        "none — run npm run dev in web/ for the SPA"
    print(f"openharness-sec dashboard API on "
          f"http://{args.host}:{args.port} (static: {static})")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
