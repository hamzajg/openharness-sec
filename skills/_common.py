"""Shared internals for openharness-sec skills. Stdlib only.

Provides:
- canonical JSON + sha256 helpers
- append-only hash-chained log (decisions.log) read/append/verify
- a deliberately tiny YAML-subset parser/emitter used by every
  machine-parsed artifact (AUTH.md fields, GATES.md ## ROE,
  modes/*.yaml, meta.yaml, cvss.json-adjacent files, manifest.yaml)
- atomic file writes, UTC timestamps, repo-root resolution

YAML subset grammar (the ONLY yaml this toolkit accepts):
  key: scalar            # str | int | float | true/false | null | [a, b]
  key:                   # followed by either:
    - item               #   block list of scalars, or
    subkey: value        #   nested map (one level; may recurse)
  # comments and blank lines allowed; quoting with "..." supported.
Anything outside this subset is a parse failure — fail closed.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path

SPEC_VERSION = "2.1.0"
SPEC_NAME = "OPENHARNESS-SEC-SPEC"

ACTIONS_CLASSES = [
    "passive", "scan", "enum", "exploit", "postex", "exfil-report",
    "destructive",
]
DEFAULT_DENIED_CLASSES = ["destructive"]  # never implied-allowed

# -------------------------------------- governed impact (§4.9/§5.7) & risk (§6.15)
SENSITIVITY_LEVELS = ("low", "moderate", "high", "critical")
SENSITIVITY_WEIGHTS = {"low": 1, "moderate": 2, "high": 3, "critical": 5}
CLASS_IMPACT = {
    "passive": 1, "scan": 1, "enum": 2, "exploit": 3,
    "postex": 4, "exfil-report": 3, "destructive": 5,
}
BLAST_TIERS = ("low", "moderate", "high", "critical")
RISK_LIKELIHOODS = ("low", "moderate", "high")
RISK_IMPACTS = ("low", "moderate", "high", "critical")
RISK_STATUSES = ("open", "treating", "accepted", "mitigated", "closed")
RISK_RESOLVED = ("accepted", "mitigated", "closed")
RISK_TREATMENTS = ("remediate", "mitigate", "accept", "transfer", "avoid")
# severity -> rank used for the risk:max-accepted ceiling (§6.15)
RISK_SEVERITY = ("low", "moderate", "high", "critical")
# ATT&CK kill-chain tactics (§2.9); the vendored list is the source of truth
KILLCHAIN_TACTICS = (
    "reconnaissance", "initial-access", "execution", "persistence",
    "privilege-escalation", "defense-evasion", "credential-access",
    "discovery", "lateral-movement", "command-and-control", "exfiltration",
    "impact",
)

# ---------------------------------------------------------------- paths

def code_root() -> Path:
    """Root of the toolkit checkout (parent of skills/)."""
    return Path(__file__).resolve().parent.parent


def data_file(*parts: str) -> Path:
    return code_root().joinpath("SELF", "data", *parts)


def template_file(*parts: str) -> Path:
    return code_root().joinpath("templates", *parts)


def mode_file(mode: str) -> Path:
    return code_root().joinpath("modes", f"{mode}.yaml")


def pentest_root(repo_root: Path | None = None) -> Path:
    """Pentest workspace root inside a target repo (sources/<repo>/pentest).

    repo_root=None -> the toolkit checkout itself (pentest/ at toolkit
    root, used for self-tests and toolkit-local engagements).
    """
    root = Path(repo_root) if repo_root else code_root()
    return root / "pentest"


def techniques_root(repo_root: Path | None = None) -> Path:
    """Per-target-repo technique library (<repo_root>/techniques)."""
    root = Path(repo_root) if repo_root else code_root()
    return root / "techniques"


def engagement_dir(name: str, repo_root: Path | None = None) -> Path:
    return pentest_root(repo_root) / name


# ---------------------------------------------------------------- hashes

def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def sha256_file(path: Path) -> str:
    return sha256_bytes(Path(path).read_bytes())


def canonical_json(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True)


def record_self_hash(record: dict) -> str:
    """sha256 of canonical record with 'self' removed."""
    body = {k: v for k, v in record.items() if k != "self"}
    return sha256_text(canonical_json(body))


def chain_entry_hash(raw_line: str) -> str:
    return sha256_text(raw_line)


# ---------------------------------------------------------------- time

def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso_now() -> str:
    return utcnow().isoformat(timespec="seconds").replace("+00:00", "Z")


def parse_iso(value: str) -> datetime:
    v = value.strip()
    if v.endswith("Z"):
        v = v[:-1] + "+00:00"
    dt = datetime.fromisoformat(v)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def parse_duration(text) -> int | None:
    """Parse a duration like '2h' or '90m' into seconds; else None."""
    if text is None:
        return None
    m = re.fullmatch(r"\s*(\d+)\s*([hm])\s*", str(text))
    if not m:
        return None
    n = int(m.group(1))
    return n * 3600 if m.group(2) == "h" else n * 60


# ---------------------------------------------------------------- yaml subset

class YamlSubsetError(ValueError):
    pass


_SCALAR_RE = re.compile(r"""
    ^\s*(?P<key>[A-Za-z0-9_.\-]+):(?:\s+(?P<rest>.*))?\s*$
""", re.VERBOSE)


def _parse_scalar(text: str):
    text = text.strip()
    if text == "":
        return None
    if text.startswith('"') and text.endswith('"') and len(text) >= 2:
        return text[1:-1]
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(p) for p in _split_flow(inner)]
    low = text.lower()
    if low in ("true", "yes"):
        return True
    if low in ("false", "no"):
        return False
    if low in ("null", "~"):
        return None
    try:
        return int(text)
    except ValueError:
        pass
    try:
        return float(text)
    except ValueError:
        pass
    if text.startswith("{") or text.endswith("}"):
        raise YamlSubsetError(f"flow maps are not supported: {text!r}")
    # strip a trailing unquoted comment
    if " #" in text:
        text = text.split(" #", 1)[0].rstrip()
    return text


def _split_flow(inner: str) -> list[str]:
    """Split a flow list on commas, respecting double quotes."""
    parts, cur, inq = [], [], False
    for ch in inner:
        if ch == '"':
            inq = not inq
        if ch == "," and not inq:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    return [p.strip() for p in parts if p.strip()]


def _strip_comment(line: str) -> str:
    # remove comments not inside quotes
    out, inq = [], False
    i = 0
    while i < len(line):
        c = line[i]
        if c == '"':
            inq = not inq
        if c == "#" and not inq and (i == 0 or line[i - 1] in " \t"):
            break
        out.append(c)
        i += 1
    return "".join(out).rstrip()


def parse_yaml_subset(text: str):
    """Parse the restricted YAML subset. Top level must be a map.

    Grammar:
      key: scalar            # str | int | float | bool | null | [a, b]
      key:                   # nested block (deeper indent): map or list
        sub: v
      key:
        - scalar
        - key: value         # map item; sibling keys align after "- "
          other: v
    """
    lines = []
    for raw in text.splitlines():
        stripped = _strip_comment(raw)
        if not stripped.strip():
            continue
        indent = len(stripped) - len(stripped.lstrip(" "))
        if "\t" in stripped[:indent + 1]:
            raise YamlSubsetError("tabs are not allowed for indentation")
        lines.append((indent, stripped.strip()))
    if not lines:
        return {}
    pos = 0

    def is_dash(s: str) -> bool:
        return s == "-" or s.startswith("- ")

    def is_map_entry(s: str) -> bool:
        # "key:" or "key: value" — colon must be followed by space/EOL so
        # scalars like "http://x" or "10.0.0.1:80"... (latter has no space
        # after colon) are not mistaken for entries.
        return _SCALAR_RE.match(s) is not None

    def parse_block(indent: int):
        nonlocal pos
        if pos >= len(lines):
            raise YamlSubsetError("unexpected end of input")
        if is_dash(lines[pos][1]):
            return parse_list(indent)
        return parse_map(indent)

    def parse_map(indent: int) -> dict:
        nonlocal pos
        result = {}
        while pos < len(lines) and lines[pos][0] == indent \
                and not is_dash(lines[pos][1]):
            s = lines[pos][1]
            m = _SCALAR_RE.match(s)
            if not m:
                raise YamlSubsetError(f"cannot parse line: {s!r}")
            key, rest = m.group("key"), (m.group("rest") or "").strip()
            pos += 1
            if rest == "":
                if pos < len(lines) and lines[pos][0] > indent:
                    result[key] = parse_block(lines[pos][0])
                else:
                    result[key] = None
            else:
                result[key] = _parse_scalar(rest)
        return result

    def parse_list(indent: int) -> list:
        nonlocal pos
        items = []
        while pos < len(lines) and lines[pos][0] == indent \
                and is_dash(lines[pos][1]):
            s = lines[pos][1]
            content = s[1:].strip()
            if content == "":
                pos += 1
                if pos < len(lines) and lines[pos][0] > indent:
                    items.append(parse_block(lines[pos][0]))
                else:
                    items.append(None)
            elif is_map_entry(content):
                # "- key: value" — sibling keys of this item are indented
                # to align with "key" (i.e. indent + 2). Rewrite the line
                # as a synthetic map line and let parse_map consume it.
                lines[pos] = (indent + 2, content)
                items.append(parse_map(indent + 2))
            else:
                pos += 1
                items.append(_parse_scalar(content))
        return items

    value = parse_block(lines[0][0])
    if pos != len(lines):
        raise YamlSubsetError("trailing content after top-level block")
    if not isinstance(value, dict):
        raise YamlSubsetError("top level must be a map")
    return value


def emit_yaml_subset(obj, indent: int = 0) -> str:
    """Emit the restricted YAML subset. Dicts and lists of scalars only."""
    pad = " " * indent
    out = []

    def emit_key(key, value, ind):
        p = " " * ind
        if isinstance(value, dict):
            out.append(f"{p}{key}:")
            for k, v in value.items():
                emit_key(k, v, ind + 2)
        elif isinstance(value, list):
            if all(not isinstance(i, (dict, list)) for i in value):
                out.append(f"{p}{key}: [{', '.join(_fmt(i) for i in value)}]")
            else:
                out.append(f"{p}{key}:")
                for item in value:
                    if isinstance(item, dict):
                        # emit "- key: value" for first pair then rest nested
                        items = list(item.items())
                        first_k, first_v = items[0]
                        if isinstance(first_v, (dict, list)):
                            out.append(f"{p}  - {first_k}:")
                            emit_value(first_v, ind + 4)
                        else:
                            out.append(f"{p}  - {first_k}: {_fmt(first_v)}")
                        for k, v in items[1:]:
                            emit_key(k, v, ind + 4)
                    else:
                        out.append(f"{p}  - {_fmt(item)}")
        else:
            out.append(f"{p}{key}: {_fmt(value)}")

    def emit_value(value, ind):
        # value under a "- key:" with no scalar
        if isinstance(value, dict):
            for k, v in value.items():
                emit_key(k, v, ind)
        elif isinstance(value, list):
            for item in value:
                out.append(f"{' ' * ind}- {_fmt(item)}")
        else:
            out[-1] += f" {_fmt(value)}"

    for k, v in obj.items():
        emit_key(k, v, indent)
    return "\n".join(out) + "\n"


def _fmt(v) -> str:
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, str):
        if re.search(r"[:#\[\]{},&*!|>'\"%@`]", v) or v != v.strip() \
                or v.lower() in ("true", "false", "null", "yes", "no") \
                or _looks_number(v):
            return '"' + v.replace('"', '\\"') + '"'
        return v
    return str(v)


def _looks_number(v: str) -> bool:
    try:
        float(v)
        return True
    except ValueError:
        return False


# ---------------------------------------------------------------- files

def atomic_write(path: Path, text: str) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def write_json(path: Path, obj) -> None:
    atomic_write(path, json.dumps(obj, indent=2, sort_keys=True) + "\n")


def read_json(path: Path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write_yaml_file(path: Path, obj) -> None:
    atomic_write(path, emit_yaml_subset(obj))


def read_yaml_file(path: Path):
    return parse_yaml_subset(Path(path).read_text(encoding="utf-8"))


def append_text(path: Path, text: str) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(text)


# ---------------------------------------------------------------- log chain

def log_path(eng_dir: Path) -> Path:
    return Path(eng_dir) / ".auth" / "decisions.log"


def read_log(eng_dir: Path) -> list[dict]:
    """Return list of {raw, record} for each JSONL line. Missing file -> []."""
    p = log_path(eng_dir)
    if not p.exists():
        return []
    entries = []
    for line in p.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            entries.append({"raw": line, "record": {"_unparseable": True}})
            continue
        entries.append({"raw": line, "record": rec})
    return entries


def verify_log(eng_dir: Path) -> tuple[bool, str]:
    """Verify hash chain. Returns (ok, detail)."""
    entries = read_log(eng_dir)
    prev = None
    for i, e in enumerate(entries):
        rec = e["record"]
        if rec.get("_unparseable"):
            return False, f"entry {i}: unparseable line (tampered?)"
        if rec.get("prev") != prev:
            return False, f"entry {i} ({rec.get('id')}): prev mismatch"
        expect = record_self_hash(rec)
        if rec.get("self") != expect:
            return False, f"entry {i} ({rec.get('id')}): self hash mismatch"
        prev = chain_entry_hash(e["raw"])
    return True, "ok"


def append_log(eng_dir: Path, record: dict) -> dict:
    """Append a hash-chained JSONL record; fills prev/self/id as needed."""
    eng_dir = Path(eng_dir)
    p = log_path(eng_dir)
    entries = read_log(eng_dir)
    prev = chain_entry_hash(entries[-1]["raw"]) if entries else None
    # find next d-NNNN id if record has none
    if "id" not in record or record["id"] is None:
        n = sum(1 for e in entries
                if str(e["record"].get("id", "")).startswith("d-")) + 1
        record["id"] = f"d-{n:04d}"
    record.setdefault("ts", iso_now())
    record["prev"] = prev
    record["self"] = record_self_hash(record)
    raw = canonical_json(record)
    append_text(p, raw + "\n")
    return record


def log_records(eng_dir: Path) -> list[dict]:
    return [e["record"] for e in read_log(eng_dir)]


def find_decision(eng_dir: Path, decision_id: str) -> dict | None:
    for rec in log_records(eng_dir):
        if rec.get("id") == decision_id:
            return rec
    return None


# ------------------------------------------------- generic chained manifest
# Parameterized mirrors of append_log/verify_log used by the discovered
# asset register (§6.9) and the change register (§6.10).

def read_chained(path: Path) -> list[dict]:
    """Return list of {raw, record} for each JSONL line. Missing -> []."""
    p = Path(path)
    if not p.exists():
        return []
    entries = []
    for line in p.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            entries.append({"raw": line, "record": {"_unparseable": True}})
            continue
        entries.append({"raw": line, "record": rec})
    return entries


def verify_chained(path: Path) -> tuple[bool, str]:
    """Verify a generic hash chain. Returns (ok, detail)."""
    entries = read_chained(path)
    prev = None
    for i, e in enumerate(entries):
        rec = e["record"]
        if rec.get("_unparseable"):
            return False, f"entry {i}: unparseable line (tampered?)"
        if rec.get("prev") != prev:
            return False, f"entry {i} ({rec.get('id')}): prev mismatch"
        expect = record_self_hash(rec)
        if rec.get("self") != expect:
            return False, f"entry {i} ({rec.get('id')}): self hash mismatch"
        prev = chain_entry_hash(e["raw"])
    return True, "ok"


def append_chained(path: Path, record: dict) -> dict:
    """Append a hash-chained JSONL record; fills prev/self (no id)."""
    p = Path(path)
    entries = read_chained(p)
    prev = chain_entry_hash(entries[-1]["raw"]) if entries else None
    record = dict(record)
    record["prev"] = prev
    record["self"] = record_self_hash(record)
    append_text(p, canonical_json(record) + "\n")
    return record


def latest_per_id(records: list[dict]) -> list[dict]:
    """Collapse an append-only register to the latest line per id.

    Adjudication/revert/attest/withdraw append a new full line for the
    same id; the logical current state is the last line seen. Order
    follows first appearance so stable ids stay stable.
    """
    by_id: dict[str, dict] = {}
    order: list[str] = []
    for r in records:
        rid = str(r.get("id"))
        if rid not in by_id:
            order.append(rid)
        by_id[rid] = r
    return [by_id[i] for i in order]


# ---------------------------------------------------------------- scope matching

def is_ip_literal(target: str) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(target)
        return True
    except ValueError:
        return False


def specificity(entry: str) -> int:
    """Higher = more specific. CIDR -> prefixlen; name -> label count."""
    import ipaddress
    e = entry.strip().lstrip("-").strip()
    try:
        if "/" in e:
            return ipaddress.ip_network(e, strict=False).prefixlen
        return 32
    except ValueError:
        pass
    # hostname/glob specificity = number of labels
    return len([p for p in e.split(".") if p]) * 10


def ip_entry_matches(entry: str, ip) -> bool:
    import ipaddress
    try:
        net = ipaddress.ip_network(entry, strict=False)
        return ip in net
    except ValueError:
        return False


def name_entry_matches(pattern: str, hostname: str) -> bool:
    """Glob matching. '*.x.com' = exactly one label; '**.x.com' = 1+ labels;
    plain 'x.com' = exact only."""
    hostname = hostname.lower().rstrip(".")
    pattern = pattern.lower()
    if pattern.startswith("**."):
        # one or more labels before the suffix
        suffix = pattern[3:]
        if hostname == suffix or not hostname.endswith("." + suffix):
            return False
        return hostname[: -(len(suffix) + 1)] != ""
    if pattern.startswith("*."):
        suffix = pattern[2:]
        if hostname == suffix or not hostname.endswith("." + suffix):
            return False
        left = hostname[: -(len(suffix) + 1)]
        return "." not in left
    return hostname == pattern


def classify_target(target: str) -> str:
    """'ip' | 'cidr' | 'name' | 'url'"""
    t = target.strip()
    if "://" in t:
        return "url"
    import ipaddress
    try:
        ipaddress.ip_address(t)
        return "ip"
    except ValueError:
        pass
    try:
        ipaddress.ip_network(t, strict=False)
        if "/" in t:
            return "cidr"
    except ValueError:
        pass
    if "/" in t and is_ip_literal(t.split("/")[0]):
        return "cidr"
    return "name"


def host_of_target(target: str) -> str:
    t = target.strip()
    if "://" in t:
        from urllib.parse import urlparse
        return urlparse(t).hostname or ""
    return t


# ---------------------------------------------------------------- tool classes

def tool_classes_path() -> Path:
    return data_file("tool-classes.json")


def load_tool_classes() -> dict:
    p = tool_classes_path()
    if p.exists():
        return read_json(p)
    return {}


def tool_action_class(tool: str, mapping: dict | None = None) -> str | None:
    m = mapping if mapping is not None else load_tool_classes()
    base = Path(str(tool).split()[0]).name
    if base in m:
        return m[base]
    # try stripping common prefixes (e.g. /usr/bin/nmap -> nmap handled above)
    return None


# ---------------------------------------------------------------- ROE / AUTH

ROE_KNOWN_KEYS = {
    "denied_classes", "denied_targets", "denied_actions", "gates",
    "rate_limit", "noise_ceiling", "quiet_hours", "data_handling",
    "approvers", "sensitivity", "blast_radius_ceiling",
}
GATE_KNOWN_KEYS = {"id", "requires_human", "applies_to", "per_target"}
MODE_KNOWN_KEYS = {
    "mode", "phases", "phase_classes", "objectives_required",
    "report_profile", "additional_roe", "library_defaults", "classes",
    "timebox", "killchain",
}
LOOP_KNOWN_KEYS = {
    "mode", "phases", "current_phase", "phase_classes", "entry_criteria",
    "exit_criteria", "exit_gates", "timebox", "objectives",
}
NOISE_LIMITS = {"low": 20, "medium": 60, "high": 200}


def extract_section(md_text: str, heading: str) -> str:
    """Return text of '## <heading>' section up to the next '##'/'#' heading."""
    lines = md_text.splitlines()
    start = None
    for i, ln in enumerate(lines):
        if ln.strip() == f"## {heading}":
            start = i + 1
            break
    if start is None:
        return ""
    out = []
    for ln in lines[start:]:
        # '##' headings delimit sections; single-'#' lines are yaml
        # comments inside the section, not boundaries.
        if re.match(r"^##\s", ln):
            break
        out.append(ln)
    return "\n".join(out)


def validate_roe_dict(roe: dict, where: str) -> dict:
    """Fail closed on unknown keys; normalize lists."""
    if not isinstance(roe, dict):
        raise YamlSubsetError(f"{where}: ROE section must be a map")
    unknown = set(roe.keys()) - ROE_KNOWN_KEYS
    if unknown:
        raise YamlSubsetError(
            f"{where}: unknown ROE keys {sorted(unknown)} — "
            "typo = denial, not silence")
    out = {}
    for k in ("denied_classes", "denied_targets", "denied_actions",
              "approvers"):
        v = roe.get(k)
        if v is None:
            out[k] = []
        elif isinstance(v, list):
            out[k] = [str(x) for x in v]
        else:
            out[k] = [str(v)]
    gates = roe.get("gates") or []
    if not isinstance(gates, list):
        raise YamlSubsetError(f"{where}: gates must be a list")
    norm_gates = []
    for g in gates:
        if not isinstance(g, dict):
            raise YamlSubsetError(f"{where}: gate entries must be maps")
        bad = set(g.keys()) - GATE_KNOWN_KEYS
        if bad:
            raise YamlSubsetError(
                f"{where}: gate {g.get('id')}: unknown keys {sorted(bad)}")
        gid = g.get("id")
        if not gid:
            raise YamlSubsetError(f"{where}: gate missing id")
        rh = g.get("requires_human", "")
        if isinstance(rh, list):
            # dual-control (§5.6): >= 2 distinct named principals.
            names = [str(x).strip() for x in rh]
            if len(names) < 2:
                raise YamlSubsetError(
                    f"{where}: gate {gid}: dual-control requires_human "
                    "needs >= 2 names")
            if len(set(names)) != len(names):
                raise YamlSubsetError(
                    f"{where}: gate {gid}: requires_human names must be "
                    "distinct (dual-control)")
            req_human = names
        else:
            req_human = str(rh)
        norm_gates.append({
            "id": str(gid),
            "requires_human": req_human,
            "applies_to": str(g.get("applies_to", "")),
            "per_target": bool(g.get("per_target", False)),
        })
    out["gates"] = norm_gates
    rl = roe.get("rate_limit") or {}
    if not isinstance(rl, dict):
        raise YamlSubsetError(f"{where}: rate_limit must be a map")
    out["rate_limit"] = {str(k): str(v) for k, v in rl.items()}
    nc = roe.get("noise_ceiling")
    out["noise_ceiling"] = str(nc).lower() if nc else None
    if out["noise_ceiling"] and out["noise_ceiling"] not in NOISE_LIMITS:
        raise YamlSubsetError(
            f"{where}: noise_ceiling must be low|medium|high")
    qh = roe.get("quiet_hours")
    out["quiet_hours"] = str(qh) if qh else None
    if out["quiet_hours"] and not re.match(
            r"^\d{1,2}:\d{2}-\d{1,2}:\d{2}$", out["quiet_hours"]):
        raise YamlSubsetError(
            f"{where}: quiet_hours must be HH:MM-HH:MM")
    dh = roe.get("data_handling") or {}
    if not isinstance(dh, dict):
        raise YamlSubsetError(f"{where}: data_handling must be a map")
    out["data_handling"] = {str(k): str(v) for k, v in dh.items()}
    # target sensitivity + blast radius (§5.7) — optional, additive
    sens_raw = roe.get("sensitivity")
    if sens_raw is not None:
        if not isinstance(sens_raw, dict):
            raise YamlSubsetError(f"{where}: sensitivity must be a map")
        bad = set(sens_raw.keys()) - ({"default"} | set(SENSITIVITY_LEVELS))
        if bad:
            raise YamlSubsetError(
                f"{where}: sensitivity: unknown keys {sorted(bad)}")
        if "default" not in sens_raw:
            raise YamlSubsetError(
                f"{where}: sensitivity requires a 'default' level "
                "(fail closed: you may not run blind)")
        default = str(sens_raw.get("default")).strip()
        if default not in SENSITIVITY_LEVELS:
            raise YamlSubsetError(
                f"{where}: sensitivity default '{default}' must be one of "
                f"{list(SENSITIVITY_LEVELS)}")
        norm_sens = {"default": default}
        for lvl in SENSITIVITY_LEVELS:
            v = sens_raw.get(lvl)
            if v is None:
                norm_sens[lvl] = []
            elif isinstance(v, list):
                norm_sens[lvl] = [str(x) for x in v]
            else:
                norm_sens[lvl] = [str(v)]
        out["sensitivity"] = norm_sens
    else:
        out["sensitivity"] = None
    ceil = roe.get("blast_radius_ceiling")
    if ceil is not None:
        ceil = str(ceil).strip().lower()
        if ceil not in SENSITIVITY_LEVELS:
            raise YamlSubsetError(
                f"{where}: blast_radius_ceiling '{ceil}' must be one of "
                f"{list(SENSITIVITY_LEVELS)}")
        out["blast_radius_ceiling"] = ceil
    else:
        out["blast_radius_ceiling"] = None
    return out


def load_gates_roe(eng_dir: Path) -> dict:
    """Parse GATES.md ## ROE. Missing section -> everything but passive denied."""
    p = Path(eng_dir) / "GATES.md"
    roe = {
        "denied_classes": [], "denied_targets": [], "denied_actions": [],
        "approvers": [], "gates": [], "rate_limit": {},
        "noise_ceiling": None, "quiet_hours": None, "data_handling": {},
        "sensitivity": None, "blast_radius_ceiling": None,
        "roe_present": False,
    }
    if not p.exists():
        return roe
    section = extract_section(p.read_text(encoding="utf-8"), "ROE")
    if not section.strip():
        return roe
    try:
        parsed = parse_yaml_subset(section)
    except YamlSubsetError as e:
        raise YamlSubsetError(f"GATES.md ROE parse failure: {e}")
    roe.update(validate_roe_dict(parsed, "GATES.md ROE"))
    roe["roe_present"] = True
    return roe


def load_mode_pack(mode: str) -> dict:
    p = mode_file(mode)
    if not p.exists():
        raise YamlSubsetError(f"unknown mode pack: {mode}")
    try:
        pack = parse_yaml_subset(p.read_text(encoding="utf-8"))
    except YamlSubsetError as e:
        raise YamlSubsetError(f"mode pack {mode}: {e}")
    unknown = set(pack.keys()) - MODE_KNOWN_KEYS
    if unknown:
        raise YamlSubsetError(
            f"mode pack {mode}: unknown keys {sorted(unknown)}")
    if pack.get("mode") != mode:
        raise YamlSubsetError(
            f"mode pack {mode}: 'mode' field is {pack.get('mode')!r}")
    extra = pack.get("additional_roe") or {}
    pack["_roe"] = validate_roe_dict(extra, f"mode {mode} additional_roe") \
        if extra else None
    classes = pack.get("classes") or []
    if isinstance(classes, str):
        classes = [classes]
    pack["_classes"] = [str(c) for c in classes]
    # phases + phase_classes + objectives_required (§2/§10)
    phases = pack.get("phases")
    if phases is None:
        phases = []
    if isinstance(phases, str):
        phases = [phases]
    if not isinstance(phases, list) or not phases:
        raise YamlSubsetError(
            f"mode pack {mode}: 'phases' must be a non-empty list")
    phases = [str(p) for p in phases]
    pack["_phases"] = phases
    known_classes = set(ACTIONS_CLASSES) | set(pack["_classes"])
    pc_raw = pack.get("phase_classes")
    phase_classes = {}
    if pc_raw is not None:
        if not isinstance(pc_raw, dict):
            raise YamlSubsetError(
                f"mode pack {mode}: phase_classes must be a map")
        for ph, clss in pc_raw.items():
            ph = str(ph)
            if ph not in phases:
                raise YamlSubsetError(
                    f"mode pack {mode}: phase_classes key {ph!r} is not a "
                    "declared phase")
            if clss is None:
                clss = []
            elif isinstance(clss, str):
                clss = [clss]
            if not isinstance(clss, list):
                raise YamlSubsetError(
                    f"mode pack {mode}: phase_classes[{ph}] must be a list")
            norm = []
            for c in clss:
                c = str(c)
                if c not in known_classes:
                    raise YamlSubsetError(
                        f"mode pack {mode}: phase_classes[{ph}] names "
                        f"unknown class {c!r}")
                norm.append(c)
            phase_classes[ph] = norm
    pack["_phase_classes"] = phase_classes
    tb_raw = pack.get("timebox")
    phase_timebox = {}
    if tb_raw is not None:
        if not isinstance(tb_raw, dict):
            raise YamlSubsetError(f"mode pack {mode}: timebox must be a map")
        for ph, dur in tb_raw.items():
            ph = str(ph)
            if ph not in phases:
                raise YamlSubsetError(
                    f"mode pack {mode}: timebox key {ph!r} is not a "
                    "declared phase")
            secs = parse_duration(dur)
            if secs is None:
                raise YamlSubsetError(
                    f"mode pack {mode}: timebox[{ph}] is not a duration "
                    "(<n>h/<n>m)")
            phase_timebox[ph] = secs
    pack["_timebox"] = phase_timebox
    pack["_objectives_required"] = bool(pack.get("objectives_required", False))
    # ATT&CK kill-chain profile (§2.9): an ordered list of expected tactics
    kc_raw = pack.get("killchain")
    profile = []
    if kc_raw is not None:
        if isinstance(kc_raw, str):
            kc_raw = [kc_raw]
        if not isinstance(kc_raw, list):
            raise YamlSubsetError(
                f"mode pack {mode}: killchain must be a list of tactics")
        for t in kc_raw:
            t = str(t)
            if t not in KILLCHAIN_TACTICS:
                raise YamlSubsetError(
                    f"mode pack {mode}: killchain names unknown tactic {t!r}")
            if t not in profile:
                profile.append(t)
    pack["_killchain"] = profile
    return pack


def merge_roe(gates_roe: dict, pack: dict | None) -> dict:
    """Merge GATES.md ROE with mode-pack additional_roe. Packs may only
    add denials/gates/classes — never remove or loosen."""
    eff = {k: (list(v) if isinstance(v, list) else v)
           for k, v in gates_roe.items()}
    eff["rate_limit"] = dict(gates_roe.get("rate_limit") or {})
    eff["data_handling"] = dict(gates_roe.get("data_handling") or {})
    eff["gates"] = list(gates_roe.get("gates") or [])
    extra_classes = []
    if pack and pack.get("_roe"):
        pr = pack["_roe"]
        for k in ("denied_classes", "denied_targets", "denied_actions",
                  "approvers"):
            for item in pr.get(k) or []:
                if item not in eff[k]:
                    eff[k].append(item)
        eff["gates"].extend(pr.get("gates") or [])
        for k, v in (pr.get("rate_limit") or {}).items():
            eff["rate_limit"].setdefault(k, v)
        for k, v in (pr.get("data_handling") or {}).items():
            eff["data_handling"].setdefault(k, v)
        # stricter wins for scalars
        if pr.get("noise_ceiling"):
            cur = eff.get("noise_ceiling")
            order = ["low", "medium", "high"]
            if cur is None or order.index(pr["noise_ceiling"]) < \
                    order.index(cur):
                eff["noise_ceiling"] = pr["noise_ceiling"]
        if pr.get("quiet_hours") and not eff.get("quiet_hours"):
            eff["quiet_hours"] = pr["quiet_hours"]
        # governed impact (§5.7): a pack may add a sensitivity block; a
        # tighter ceiling wins (never loosened).
        if pr.get("sensitivity") and not eff.get("sensitivity"):
            eff["sensitivity"] = pr["sensitivity"]
        if pr.get("blast_radius_ceiling"):
            cur = eff.get("blast_radius_ceiling")
            if cur is None or \
                    SENSITIVITY_LEVELS.index(pr["blast_radius_ceiling"]) < \
                    SENSITIVITY_LEVELS.index(cur):
                eff["blast_radius_ceiling"] = pr["blast_radius_ceiling"]
    extra_classes = list((pack or {}).get("_classes") or [])
    eff["extra_classes"] = extra_classes
    # GATES.md without a ## ROE section: everything except passive denied
    if not gates_roe.get("roe_present"):
        eff["denied_classes"] = sorted(
            set(C_ACTIONS_CLASSES_FALLBACK()) - {"passive"})
    return eff


def C_ACTIONS_CLASSES_FALLBACK():
    return ACTIONS_CLASSES


def effective_roe(eng_dir: Path, mode: str | None,
                  repo_root: Path | None = None) -> dict:
    gates_roe = load_gates_roe(eng_dir)
    pack = None
    if mode:
        try:
            pack = load_mode_pack(mode)
        except YamlSubsetError:
            pack = None
    return merge_roe(gates_roe, pack)


def quiet_hours_active(quiet_hours: str | None, now: datetime) -> bool:
    if not quiet_hours:
        return False
    m = re.match(r"^(\d{1,2}):(\d{2})-(\d{1,2}):(\d{2})$", quiet_hours)
    if not m:
        return False
    h1, m1, h2, m2 = map(int, m.groups())
    start, end = h1 * 60 + m1, h2 * 60 + m2
    cur = now.hour * 60 + now.minute
    if start == end:
        return False
    if start < end:
        return start <= cur < end
    return cur >= start or cur < end


_RATE_RE = re.compile(
    r"max\s+(\d+)\s+(requests|connections)/(minute|second)", re.I)


def rate_limit_per_second(spec: str) -> float | None:
    """'max 100 requests/minute per host' -> 100/60 per second."""
    m = _RATE_RE.search(spec or "")
    if not m:
        return None
    n = int(m.group(1))
    per = 60.0 if m.group(3).lower() == "minute" else 1.0
    return n / per


def noise_ceiling_limit(level: str | None) -> int | None:
    return NOISE_LIMITS.get((level or "").lower())


def gate_request_hash(gate_id: str, target: str, action_class: str,
                      tool: str | None) -> str:
    return sha256_text(canonical_json({
        "gate": gate_id, "target": target,
        "action_class": action_class, "tool": tool or "",
    }))


def parse_auth(eng_dir: Path) -> dict:
    """Parse AUTH.md as a YAML-subset document. Raises on bad syntax."""
    p = Path(eng_dir) / "AUTH.md"
    if not p.exists():
        raise FileNotFoundError("AUTH.md missing")
    return parse_yaml_subset(p.read_text(encoding="utf-8"))


def auth_body_hash(text: str) -> str:
    """sha256 of AUTH.md body: everything before the 'signature:' line."""
    if text.startswith("signature:"):
        idx = 0
    else:
        idx = text.find("\nsignature:")
        if idx == -1:
            idx = len(text)
    body = text[:idx].rstrip() + "\n"
    return sha256_text(body)


def auth_signature_block(text: str) -> dict | None:
    """Extract the signature: block as a dict, or None."""
    lines = text.splitlines()
    for i, ln in enumerate(lines):
        if ln.strip() == "signature:" or ln.strip().startswith("signature:"):
            block = []
            for sub in lines[i + 1:]:
                if sub.strip() and not sub.startswith((" ", "\t")):
                    break
                block.append(sub)
            try:
                return parse_yaml_subset("\n".join(block)) or {}
            except YamlSubsetError:
                return None
    return None


def authorized_principals(eng_dir: Path, auth: dict | None = None,
                          roe: dict | None = None) -> set[str]:
    names = set()
    if auth is None:
        try:
            auth = parse_auth(eng_dir)
        except Exception:
            auth = {}
    principal = (auth or {}).get("principal")
    if principal:
        names.add(str(principal))
    for k in ("additional_principals", "principals"):
        v = (auth or {}).get(k)
        if isinstance(v, list):
            names.update(str(x) for x in v)
        elif v:
            names.add(str(v))
    if roe is None:
        try:
            roe = load_gates_roe(eng_dir)
        except Exception:
            roe = {}
    names.update(str(x) for x in (roe or {}).get("approvers") or [])
    return names


# -------------------------------------------- governed impact (§4.9/§5.7)

def _entry_matches_target(entry: str, target: str) -> bool:
    """True if a sensitivity entry (CIDR/glob/FQDN) matches a target."""
    e = str(entry).strip()
    t = str(target).strip()
    if not e or not t:
        return False
    ehost = host_of_target(e) if "://" in e else e
    thost = host_of_target(t) if "://" in t else t
    import ipaddress
    try:
        net = ipaddress.ip_network(ehost, strict=False)
    except ValueError:
        net = None
    if net is not None:
        try:
            tnet = ipaddress.ip_network(thost, strict=False)
        except ValueError:
            return False
        return tnet.version == net.version and tnet.subnet_of(net)
    if is_ip_literal(thost):
        return False
    return name_entry_matches(ehost, thost)


def target_sensitivity(roe: dict, target: str) -> str | None:
    """Most-specific sensitivity declaration for a target; else default.

    None when the ROE declares no `sensitivity:` block (legacy).
    """
    sens = (roe or {}).get("sensitivity")
    if not sens:
        return None
    best = None  # (specificity, level)
    for level in SENSITIVITY_LEVELS:
        for entry in sens.get(level) or []:
            if _entry_matches_target(entry, target):
                sp = specificity(str(entry))
                if best is None or sp > best[0]:
                    best = (sp, level)
    if best is not None:
        return best[1]
    return str(sens.get("default"))


def blast_tier(product: int) -> str:
    """Map sensitivity_weight x class_impact to a blast tier (§5.7)."""
    if product <= 1:
        return "low"
    if product <= 4:
        return "moderate"
    if product <= 12:
        return "high"
    return "critical"


def blast_rank(tier: str) -> int:
    return BLAST_TIERS.index(tier) if tier in BLAST_TIERS else -1


def _escalate(tier: str) -> str:
    i = BLAST_TIERS.index(tier) if tier in BLAST_TIERS else 0
    return BLAST_TIERS[min(i + 1, len(BLAST_TIERS) - 1)]


def _is_breadth(target: str) -> bool:
    """A CIDR/`**` range that spans more than one host (§4.9)."""
    t = str(target).strip()
    import ipaddress
    if "**" in t:
        return True
    try:
        return ipaddress.ip_network(t, strict=False).num_addresses > 1
    except ValueError:
        return False


def blast_radius(roe: dict, action_class: str, targets: list[str]
                 ) -> tuple[str | None, dict | None]:
    """Derive the blast tier for an action (§4.9/§5.7).

    Returns (None, None) when the ROE declares no `sensitivity:` block —
    legacy engagements carry no blast enforcement and are unchanged.
    """
    sens = (roe or {}).get("sensitivity")
    if not sens:
        return None, None
    ci = CLASS_IMPACT.get(action_class, 1)
    worst = 1
    for t in targets:
        lvl = target_sensitivity(roe, t)
        worst = max(worst, SENSITIVITY_WEIGHTS.get(lvl or "low", 1))
    tier = blast_tier(worst * ci)
    breadth = len(targets) > 1 or any(_is_breadth(t) for t in targets)
    if breadth:
        tier = _escalate(tier)
    return tier, {"sensitivity_weight": worst, "class_impact": ci,
                  "breadth": breadth}


def blast_exceeds(roe: dict, tier: str | None) -> bool:
    """True when a blast tier exceeds the ROE ceiling (§4.9)."""
    ceil = (roe or {}).get("blast_radius_ceiling")
    if not ceil or tier is None:
        return False
    return blast_rank(tier) > blast_rank(ceil)


# ---------------------------------------------- dual-control gates (§5.6)

def gate_required_humans(gate: dict) -> list[str]:
    """Named principals a gate requires; [] == single 'principal'/any."""
    rh = gate.get("requires_human", "")
    if isinstance(rh, list):
        return [str(x).strip() for x in rh if str(x).strip()]
    s = str(rh).strip()
    if not s or s.lower() == "principal":
        return []
    return [s]


def gate_is_dual(gate: dict) -> bool:
    return len(gate_required_humans(gate)) >= 2


def read_gate_approvers(path: Path) -> list[dict]:
    """Parse a `.approved` file into a list of approver entries.

    Accepts a legacy single-approver map or an `approvers:` list of maps
    (dual-control, §5.6). Malformed/unreadable -> [] (fail closed).
    """
    try:
        meta = parse_yaml_subset(path.read_text(encoding="utf-8")) or {}
    except Exception:
        return []
    entries = meta.get("approvers")
    if isinstance(entries, list):
        return [e for e in entries if isinstance(e, dict)]
    return [meta]


def gate_is_any_slot(name: str) -> bool:
    """True for the 'principal' keyword — a wildcard slot, not a name."""
    return str(name).strip().lower() == "principal"


def gate_approvers_ok(gate: dict, approvers: list[str]
                      ) -> tuple[bool, str]:
    """Distinct-approver check against a gate's requirement (§5.4/§5.6).

    A single-control gate (a name or 'principal') needs one authorized
    approver; a dual-control gate (a list of >= 2) needs *every* named
    principal as a distinct signature plus enough distinct approvers to
    fill the wildcard ('principal') slots — a partial approval is treated
    as unapproved.
    """
    req = gate_required_humans(gate)
    distinct = {a for a in approvers if a}
    if not req:
        if distinct:
            return True, "ok"
        return False, "no authorized approver on disk"
    named = [r for r in req if not gate_is_any_slot(r)]
    missing = [r for r in named if r not in distinct]
    if missing:
        return False, (f"requires {req}; approved by {sorted(distinct)} "
                       f"(missing {missing})")
    if len(req) >= 2:
        if len(distinct) >= len(req):
            return True, "ok"
        return False, (f"dual-control requires {len(req)} distinct "
                       f"approvers; got {sorted(distinct)}")
    return True, "ok"


def validate_governed_impact(roe: dict, principals: set[str],
                             where: str) -> None:
    """Fail-closed preflight for dual-control gate names (§5.6).

    Structural checks (>= 2 names, distinct) live in validate_roe_dict;
    this validates the named principals, which needs the principal set.
    The 'principal' keyword is a wildcard slot and is not a name. Raises
    YamlSubsetError.
    """
    for g in roe.get("gates") or []:
        for name in gate_required_humans(g):
            if gate_is_any_slot(name):
                continue
            if name not in principals:
                raise YamlSubsetError(
                    f"{where}: gate {g.get('id')}: requires_human "
                    f"'{name}' is not an authorized principal")


# ---------------------------------------------- ATT&CK kill-chain (§2.9)

_TECH_RE = re.compile(r"T\d{4}(?:\.\d{3})?")


def mitre_tactics() -> dict[str, str]:
    """{technique_id: tactic} from the vendored MITRE list."""
    out = {}
    try:
        data = read_json(data_file("mitre-techniques.json"))
    except Exception:
        return out
    for t in data.get("techniques", []):
        if t.get("id"):
            out[str(t["id"])] = str(t.get("tactic", ""))
    return out


def demonstrated_techniques(eng_dir: Path) -> set[str]:
    """Techniques cited by a reproduced+ finding or a calibration (§2.9)."""
    out = set()
    froot = Path(eng_dir) / "findings"
    if froot.is_dir():
        for d in sorted(froot.iterdir()):
            if not d.is_dir() or d.name == "_quarantine":
                continue
            if finding_validation_tier(eng_dir, d.name) \
                    not in ("reproduced", "proven"):
                continue
            fmd = d / "finding.md"
            if fmd.exists():
                out.update(_TECH_RE.findall(fmd.read_text(encoding="utf-8")))
    try:
        dets = load_detections(eng_dir)
    except YamlSubsetError:
        dets = []
    for det in dets:
        tech = str(det.get("technique") or "").strip()
        if _TECH_RE.fullmatch(tech):
            out.add(tech)
    return out


def killchain_coverage(eng_dir: Path, loop: dict | None) -> dict:
    """Derive ATT&CK kill-chain coverage for a run (§2.9)."""
    mode = str((loop or {}).get("mode") or "")
    try:
        pack = load_mode_pack(mode) if mode else None
    except YamlSubsetError:
        pack = None
    profile = list((pack or {}).get("_killchain") or [])
    tactic_map = mitre_tactics()
    demonstrated = demonstrated_techniques(eng_dir)
    seen = {tactic_map[t] for t in demonstrated if t in tactic_map}
    covered = [t for t in profile if t in seen]
    gaps = [t for t in profile if t not in seen]
    pct = (100 * len(covered) // len(profile)) if profile else 0
    return {"profile": profile, "has_profile": bool(profile),
            "demonstrated": sorted(demonstrated),
            "tactics": sorted(seen), "covered": covered, "gaps": gaps,
            "pct": pct}


# ---------------------------------------------------------------- redaction

def redaction_patterns() -> list[re.Pattern]:
    p = data_file("redaction-list.txt")
    pats = []
    if p.exists():
        for line in p.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                pats.append(re.compile(line))
            except re.error:
                continue
    return pats


def redact_text(text: str) -> str:
    for pat in redaction_patterns():
        text = pat.sub("<redacted>", text)
    return text


_HIGH_CONFIDENCE = re.compile(
    r"(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,}"
    r"|glpat-[A-Za-z0-9\-_]{20}|xox[baprs]-[A-Za-z0-9\-]{10,}"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----|eyJ[A-Za-z0-9_-]{10,}\."
    r"[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})")


def secret_residuals(text: str) -> list[str]:
    """High-confidence secret patterns still present after redaction."""
    return [m.group(0)[:12] + "…" for m in _HIGH_CONFIDENCE.finditer(text)]


# ---------------------------------------------------------------- egress

# Proxy-wrapper prefixes stripped before tool->class mapping and checked
# for egress consistency. The agent never wraps manually — runtool.py
# injects the wrapper itself from the authorized decision's egress.
WRAPPER_PREFIXES = ("proxychains", "proxychains4", "proxychains-ng",
                    "torsocks", "torify")

EGRESS_DIRECT = "direct"
_EGRESS_RE = re.compile(r"^(direct|tor|proxy:[A-Za-z0-9_.-]+)$")


def parse_egress_value(value: str) -> str | None:
    """Validate an egress specifier; returns normalized or None."""
    v = str(value or "").strip()
    return v if _EGRESS_RE.match(v) else None


def auth_allowed_egress(auth: dict) -> set[str]:
    """Egress paths AUTH.md source.egress permits. Default: direct only."""
    src = (auth or {}).get("source") or {}
    egress = src.get("egress") if isinstance(src, dict) else None
    if egress is None:
        egress = (auth or {}).get("egress")
    if isinstance(egress, str):
        egress = [egress]
    if not egress:
        return {EGRESS_DIRECT}
    out = set()
    for e in egress:
        v = parse_egress_value(e)
        if v:
            out.add(v)
    return out or {EGRESS_DIRECT}


def egress_conf_path(egress: str, repo_root: Path | None = None) -> Path | None:
    """Resolve the proxychains conf for an egress value.

    Confs are toolkit building blocks — always under code_root()/
    tradecraft/, never inside the target repo.

    tor -> tradecraft/proxychains-tor.conf
    proxy:<name> -> tradecraft/proxychains-<name>.conf
    direct -> None
    """
    if egress == EGRESS_DIRECT:
        return None
    root = code_root()
    if egress == "tor":
        return root / "tradecraft" / "proxychains-tor.conf"
    if egress.startswith("proxy:"):
        name = egress.split(":", 1)[1]
        return root / "tradecraft" / f"proxychains-{name}.conf"
    return None


def is_wrapper(tool_argv: list[str]) -> bool:
    """True if argv[0] is a known proxy wrapper binary."""
    if not tool_argv:
        return False
    base = Path(str(tool_argv[0])).name
    return base in WRAPPER_PREFIXES or \
        any(base.startswith(w) for w in WRAPPER_PREFIXES)


def strip_wrappers(tool_argv: list[str]) -> list[str]:
    """Remove leading proxy-wrapper tokens (and their -f <conf> args)
    so the real tool name is argv[0]."""
    argv = list(tool_argv)
    while argv:
        base = Path(str(argv[0])).name
        if base not in WRAPPER_PREFIXES and not any(
                base.startswith(w) for w in WRAPPER_PREFIXES):
            break
        argv.pop(0)
        # consume wrapper options like '-f conf' or '--conf conf'
        while argv and str(argv[0]).startswith("-"):
            opt = argv.pop(0)
            if opt in ("-f", "--conf", "-c") and argv:
                argv.pop(0)
    return argv


# ---------------------------------------------------------------- loop (§2)

LOOP_STATE_VALID_STATES = ("not-started", "in-progress", "achieved",
                           "failed", "abandoned")
# findings in any of these states count as "verified" for the loop
VERIFIED_FINDING_STATES = ("verified", "reported", "fixed", "re-opened",
                           "closed")

_SCEN_ITEM_RE = re.compile(r"^- \[(?P<mark>[ xX])\]\s+(?P<sid>S-\d+)?\s*"
                           r"(?P<title>.*)$")


def load_loop(eng_dir: Path) -> dict | None:
    """Parse LOOP.md ## LOOP. Absent file -> None; bad parse raises."""
    p = Path(eng_dir) / "LOOP.md"
    if not p.exists():
        return None
    section = extract_section(p.read_text(encoding="utf-8"), "LOOP")
    if not section.strip():
        raise YamlSubsetError("LOOP.md: missing ## LOOP section")
    try:
        parsed = parse_yaml_subset(section)
    except YamlSubsetError as e:
        raise YamlSubsetError(f"LOOP.md parse failure: {e}")
    if not isinstance(parsed, dict):
        raise YamlSubsetError("LOOP.md: ## LOOP section must be a map")
    unknown = set(parsed.keys()) - LOOP_KNOWN_KEYS
    if unknown:
        raise YamlSubsetError(
            f"LOOP.md: unknown keys {sorted(unknown)} — "
            "typo = refusal, not silence")
    phases = parsed.get("phases") or []
    if isinstance(phases, str):
        phases = [phases]
    if not isinstance(phases, list):
        raise YamlSubsetError("LOOP.md: phases must be a list")
    phases = [str(x) for x in phases]
    current_phase = parsed.get("current_phase")
    current_phase = str(current_phase) if current_phase \
        else (phases[0] if phases else "")
    pc_raw = parsed.get("phase_classes") or {}
    if not isinstance(pc_raw, dict):
        raise YamlSubsetError("LOOP.md: phase_classes must be a map")
    phase_classes = {}
    for k, v in pc_raw.items():
        if v is None:
            phase_classes[str(k)] = []
        elif isinstance(v, list):
            phase_classes[str(k)] = [str(x) for x in v]
        else:
            phase_classes[str(k)] = [str(v)]
    ec_raw = parsed.get("entry_criteria") or {}
    if not isinstance(ec_raw, dict):
        raise YamlSubsetError("LOOP.md: entry_criteria must be a map")
    entry_criteria = {}
    for k, v in ec_raw.items():
        if v is None:
            entry_criteria[str(k)] = []
        elif isinstance(v, list):
            entry_criteria[str(k)] = [str(x) for x in v]
        else:
            entry_criteria[str(k)] = [str(v)]
    xc_raw = parsed.get("exit_criteria") or {}
    if not isinstance(xc_raw, dict):
        raise YamlSubsetError("LOOP.md: exit_criteria must be a map")
    exit_criteria = {}
    for k, v in xc_raw.items():
        if v is None:
            exit_criteria[str(k)] = []
        elif isinstance(v, list):
            exit_criteria[str(k)] = [str(x) for x in v]
        else:
            exit_criteria[str(k)] = [str(v)]
    timebox = {}
    tb_raw = parsed.get("timebox")
    if tb_raw is not None:
        if not isinstance(tb_raw, dict):
            raise YamlSubsetError("LOOP.md: timebox must be a map")
        for k, v in tb_raw.items():
            k = str(k)
            if k not in phases:
                raise YamlSubsetError(
                    f"LOOP.md: timebox key {k!r} is not a declared phase")
            secs = parse_duration(v)
            if secs is None:
                raise YamlSubsetError(
                    f"LOOP.md: timebox[{k}] is not a duration (<n>h/<n>m)")
            timebox[k] = secs
    exit_gates = []
    for g in (parsed.get("exit_gates") or []):
        if not isinstance(g, dict):
            raise YamlSubsetError("LOOP.md: exit_gates entries must be maps")
        exit_gates.append({
            "id": str(g.get("id", "")),
            "requires_human": str(g.get("requires_human", "")),
            "applies_to": str(g.get("applies_to", "")),
            "per_target": bool(g.get("per_target", False)),
        })
    objectives = []
    for o in (parsed.get("objectives") or []):
        if not isinstance(o, dict):
            raise YamlSubsetError("LOOP.md: objectives entries must be maps")
        objectives.append({
            "id": str(o.get("id", "")),
            "statement": str(o.get("statement", "")),
            "criterion": str(o.get("criterion", "")),
            "status": str(o.get("status") or "not-started"),
        })
    return {
        "mode": str(parsed.get("mode") or ""),
        "phases": phases,
        "current_phase": current_phase,
        "phase_classes": phase_classes,
        "entry_criteria": entry_criteria,
        "exit_criteria": exit_criteria,
        "timebox": timebox,
        "exit_gates": exit_gates,
        "objectives": objectives,
    }


def loop_state_path(eng_dir: Path) -> Path:
    return Path(eng_dir) / ".auth" / "state.json"


def load_loop_state(eng_dir: Path) -> dict | None:
    """Read+verify .auth/state.json. Absent -> None; tamper raises."""
    p = loop_state_path(eng_dir)
    if not p.exists():
        return None
    try:
        state = read_json(p)
    except Exception as e:
        raise YamlSubsetError(f"state.json unreadable: {e}")
    if state.get("self") != record_self_hash(state):
        raise YamlSubsetError("state.json tampered")
    return state


def write_loop_state(eng_dir: Path, current_phase: str, objectives: dict,
                     phase_changed: bool = False) -> dict:
    """Rewrite the hash-chained loop state (only loop writers call this).

    `armed_at` is stamped once (on the first write) and preserved after;
    `phase_entered_at` is re-stamped only when `phase_changed` is True, so
    an objective write does not reset the phase dwell (§2.8).
    """
    eng_dir = Path(eng_dir)
    prev = None
    existing = load_loop_state(eng_dir)
    now = iso_now()
    armed_at = now
    phase_entered_at = now
    if existing:
        prev = existing.get("self")
        armed_at = existing.get("armed_at") or now
        if phase_changed:
            phase_entered_at = now
        else:
            phase_entered_at = existing.get("phase_entered_at") or now
    record = {
        "engagement": eng_dir.name,
        "current_phase": str(current_phase),
        "phase_entered_at": phase_entered_at,
        "armed_at": armed_at,
        "objectives": objectives or {},
        "updated_at": now,
        "prev": prev,
    }
    record["self"] = record_self_hash(record)
    write_json(loop_state_path(eng_dir), record)
    return record


def effective_phase(eng_dir: Path, loop: dict) -> str:
    """state.json current_phase if armed, else LOOP.md current_phase."""
    state = load_loop_state(eng_dir)
    if state and state.get("current_phase"):
        return str(state["current_phase"])
    return str(loop.get("current_phase") or "")


def parse_scenario_items(text: str) -> list[dict]:
    """Parse SCENARIOS.md checklist lines into structured items."""
    items = []
    for line in text.splitlines():
        m = _SCEN_ITEM_RE.match(line)
        if not m:
            continue
        rest = m.group("title")
        title = re.split(r"\s+—", rest, maxsplit=1)[0].strip()
        cm = re.search(r"class:(\w+)", rest)
        pm = re.search(r"phase:([\w-]+)", rest)
        sm = re.search(r"standard:([A-Za-z0-9:_-]+)", rest)
        fm = re.search(r"→\s*(F-\d{3}-[a-z0-9-]+)", rest)
        items.append({
            "id": m.group("sid"),
            "done": m.group("mark").lower() == "x",
            "title": title,
            "action_class": cm.group(1) if cm else None,
            "phase": pm.group(1) if pm else None,
            "standard": sm.group(1) if sm else None,
            "finding": fm.group(1) if fm else None,
            "raw": line,
        })
    return items


def verified_finding_ids(eng_dir: Path) -> list[str]:
    """Finding dirs whose state file is a verified+ state."""
    root = Path(eng_dir) / "findings"
    out = []
    if not root.is_dir():
        return out
    for d in sorted(root.iterdir()):
        if not d.is_dir() or d.name == "_quarantine":
            continue
        sp = d / "state"
        if not sp.exists():
            continue
        if sp.read_text(encoding="utf-8").strip() in VERIFIED_FINDING_STATES:
            out.append(d.name)
    return out


def _loop_objective_status(eng_dir: Path, loop: dict,
                           oid: str) -> str | None:
    default = None
    for o in loop.get("objectives") or []:
        if str(o.get("id")) == oid:
            default = str(o.get("status") or "not-started")
    state = load_loop_state(eng_dir)
    if state:
        objs = state.get("objectives") or {}
        if oid in objs:
            return str(objs[oid])
    return default


VALIDATION_TIERS = ("suspected", "reproduced", "proven")
_TIER_ORDER = {t: i for i, t in enumerate(VALIDATION_TIERS)}


def finding_validation_tier(eng_dir: Path, fid: str) -> str | None:
    """Read a finding's meta.yaml validation_tier; missing/bad -> None."""
    meta_path = Path(eng_dir) / "findings" / fid / "meta.yaml"
    if not meta_path.exists():
        return None
    try:
        meta = parse_yaml_subset(meta_path.read_text(encoding="utf-8")) or {}
    except YamlSubsetError:
        return None
    tier = meta.get("validation_tier")
    if tier is None:
        return None
    tier = str(tier)
    return tier if tier in _TIER_ORDER else None


def eval_predicate(eng_dir: Path, loop: dict, pred: str,
                   standard_counts: dict | None = None) -> tuple[bool, str]:
    """Evaluate an entry-criterion predicate. Unknown -> (False, reason)."""
    pred = str(pred)
    if pred.startswith("scenarios:") and pred.endswith("-present"):
        cls = pred[len("scenarios:"):-len("-present")]
        p = Path(eng_dir) / "SCENARIOS.md"
        if not p.exists():
            return False, "no SCENARIOS.md"
        items = parse_scenario_items(p.read_text(encoding="utf-8"))
        n = sum(1 for i in items if i.get("action_class") == cls)
        return n >= 1, f"{n} scenario(s) with class:{cls} (need >=1)"
    m = re.match(r"^min-findings:(\d+)$", pred)
    if m:
        need = int(m.group(1))
        have = len(verified_finding_ids(eng_dir))
        return have >= need, f"{have} verified finding(s) (need {need})"
    m = re.match(r"^objective:(O-\d+)=([\w-]+)$", pred)
    if m:
        oid, want = m.group(1), m.group(2)
        status = _loop_objective_status(eng_dir, loop, oid)
        if status is None:
            return False, f"objective {oid} not declared"
        return status == want, f"objective {oid}={status} (need {want})"
    m = re.match(r"^coverage:(.+?)>=(\d+)$", pred)
    if m:
        std, pct = m.group(1), int(m.group(2))
        counts = standard_counts
        if counts is None:
            counts = coverage_summary(eng_dir, loop)["standards"]
        entry = counts.get(std) or {}
        total = entry.get("total", 0)
        got = entry.get("pct", 0)
        return (total > 0 and got >= pct), \
            f"coverage {std} {got}% (need {pct}%, total {total})"
    m = re.match(r"^findings:min-tier=([\w-]+)$", pred)
    if m:
        tier = m.group(1)
        if tier not in _TIER_ORDER:
            return False, f"unknown validation tier {tier!r}"
        need = _TIER_ORDER[tier]
        meets = []
        for fid in verified_finding_ids(eng_dir):
            t = finding_validation_tier(eng_dir, fid)
            if t is not None and _TIER_ORDER[t] >= need:
                meets.append(fid)
        return len(meets) >= 1, \
            f"{len(meets)} finding(s) at >= {tier} (need >=1)"
    m = re.match(r"^min-proven:(\d+)$", pred)
    if m:
        need = int(m.group(1))
        have = sum(1 for fid in verified_finding_ids(eng_dir)
                   if finding_validation_tier(eng_dir, fid) == "proven")
        return have >= need, f"{have} proven-tier finding(s) (need {need})"
    if pred == "objectives:all-resolved":
        unresolved = []
        for o in (loop.get("objectives") or []):
            oid = str(o.get("id"))
            status = _loop_objective_status(eng_dir, loop, oid)
            if status not in ("achieved", "failed", "abandoned"):
                unresolved.append(f"{oid}={status}")
        if not unresolved:
            return True, "all objectives resolved"
        return False, "unresolved objectives: " + ", ".join(unresolved)
    if pred == "changes:none-unreverted":
        try:
            opens = open_changes(eng_dir)
        except YamlSubsetError as e:
            return False, f"change register unreadable: {e}"
        if not opens:
            return True, "no open changes"
        return False, "open change(s): " + ", ".join(
            str(c.get("id")) for c in opens)
    if pred == "assets:resolved":
        try:
            drift = drift_open(eng_dir)
        except YamlSubsetError as e:
            return False, f"asset register unreadable: {e}"
        if not drift:
            return True, "no unadjudicated drift"
        return False, "unadjudicated drift asset(s): " + ", ".join(
            str(a.get("id")) for a in drift)
    if pred == "findings:proven-replayable":
        bad = []
        for fid in verified_finding_ids(eng_dir):
            if finding_validation_tier(eng_dir, fid) != "proven":
                continue
            try:
                n = len(load_replays(eng_dir, fid))
            except YamlSubsetError as e:
                return False, f"{fid} replay unreadable: {e}"
            if not finding_has_recipe(eng_dir, fid) or n < 1:
                bad.append(fid)
        if not bad:
            return True, "every proven finding has a recipe + replay"
        return False, "proven finding(s) without a recipe/replay: " + \
            ", ".join(bad)
    if pred == "remediation:none-open":
        try:
            opens = open_remediations(eng_dir)
        except YamlSubsetError as e:
            return False, f"remediation register unreadable: {e}"
        if not opens:
            return True, "no open remediation"
        return False, "open remediation(s): " + ", ".join(
            f"{r.get('finding')}({r.get('status')})" for r in opens)
    if pred == "detections:all-calibrated":
        try:
            need = uncalibrated_findings(eng_dir)
        except YamlSubsetError as e:
            return False, f"detection ledger unreadable: {e}"
        if not need:
            return True, "every reproduced+ finding is calibrated"
        return False, "uncalibrated finding(s): " + ", ".join(need)
    if pred == "credentials:none-live":
        try:
            live = live_creds(eng_dir)
        except YamlSubsetError as e:
            return False, f"credential register unreadable: {e}"
        if not live:
            return True, "no live credentials"
        return False, "live credential(s): " + ", ".join(
            str(c.get("id")) for c in live)
    if pred == "risk:none-open":
        try:
            opens = open_risks(eng_dir)
        except YamlSubsetError as e:
            return False, f"risk register unreadable: {e}"
        if not opens:
            return True, "no open risk"
        return False, "open risk(s): " + ", ".join(
            f"{r.get('id')}({r.get('status')})" for r in opens)
    m = re.match(r"^risk:max-accepted=([\w-]+)$", pred)
    if m:
        tier = m.group(1)
        if tier not in RISK_SEVERITY:
            return False, f"unknown risk severity tier {tier!r}"
        try:
            over = accepted_above(eng_dir, tier)
        except YamlSubsetError as e:
            return False, f"risk register unreadable: {e}"
        if not over:
            return True, f"no accepted risk above {tier}"
        return False, f"accepted risk above {tier}: " + ", ".join(
            f"{r.get('id')}({r.get('severity')})" for r in over)
    m = re.match(r"^killchain:>=(\d+)$", pred)
    if m:
        pct = int(m.group(1))
        cov = killchain_coverage(eng_dir, loop)
        ok = cov["has_profile"] and cov["pct"] >= pct
        return ok, (f"kill-chain coverage {cov['pct']}% (need {pct}%, "
                    f"profile {len(cov['profile'])})")
    return False, f"unknown predicate {pred!r}"


def coverage_summary(eng_dir: Path, loop: dict) -> dict:
    """Derive the coverage ledger from SCENARIOS.md + decisions.log."""
    p = Path(eng_dir) / "SCENARIOS.md"
    items = parse_scenario_items(p.read_text(encoding="utf-8")) \
        if p.exists() else []
    allowed_classes = {str(rec.get("action_class"))
                       for rec in log_records(eng_dir)
                       if rec.get("action") == "authorize"
                       and rec.get("result") == "allowed"}
    out_items, standards, untested = [], {}, []
    for it in items:
        raw = it.get("raw") or ""
        cls = it.get("action_class")
        if it["done"] and it.get("finding"):
            state = "tested-fail"
        elif it["done"] and (" na" in raw.lower()
                             or "not-applicable" in raw.lower()
                             or "n/a" in raw.lower()):
            state = "tested-na"
        elif it["done"]:
            state = "tested-pass"
        elif cls and cls in allowed_classes:
            state = "tested-pass"
        else:
            state = "untested"
        entry = {
            "id": it.get("id"), "class": cls, "phase": it.get("phase"),
            "standard": it.get("standard"), "state": state,
            "title": it.get("title"), "finding": it.get("finding"),
        }
        out_items.append(entry)
        if state == "untested":
            untested.append(entry)
        std = it.get("standard")
        if std:
            s = standards.setdefault(std, {"tested": 0, "total": 0, "pct": 0})
            s["total"] += 1
            if state != "untested":
                s["tested"] += 1
    for s in standards.values():
        s["pct"] = (100 * s["tested"] // s["total"]) if s["total"] else 0
    return {"items": out_items, "standards": standards, "untested": untested}


def exit_gate_approved(eng_dir: Path, gate: dict) -> bool:
    """True if .auth/gates/<id>/ has the approval the gate demands.

    Mechanics mirror §5.4: a single-control gate needs one authorized
    approver; a dual-control gate (§5.6) needs every named principal as a
    distinct signature — partial approval counts as unapproved.
    """
    gid = str(gate.get("id") or "")
    if not gid:
        return False
    gdir = Path(eng_dir) / ".auth" / "gates" / gid
    if not gdir.is_dir():
        return False
    principals = authorized_principals(Path(eng_dir))
    approvers = []
    for f in sorted(gdir.glob("*.approved")):
        for meta in read_gate_approvers(f):
            approver = str(meta.get("approver", "")).strip()
            if approver and approver in principals:
                approvers.append(approver)
    ok, _ = gate_approvers_ok(gate, approvers)
    return ok


# --------------------------------------------------------------- time-box §2.8

def timebox_extension_path(eng_dir: Path, phase: str) -> Path:
    return Path(eng_dir) / ".auth" / "timebox" / f"{phase}.extended"


def timebox_extension(eng_dir: Path, phase: str) -> int:
    """Additional dwell seconds granted by a principal-written extension.

    Only honored when the file parses, names an authorized principal as
    `approver`, and carries an `allowance` the duration grammar accepts.
    """
    p = timebox_extension_path(eng_dir, phase)
    if not p.exists():
        return 0
    try:
        data = parse_yaml_subset(p.read_text(encoding="utf-8")) or {}
    except YamlSubsetError:
        return 0
    if not isinstance(data, dict):
        return 0
    approver = str(data.get("approver", "")).strip()
    if not approver or approver not in authorized_principals(Path(eng_dir)):
        return 0
    secs = parse_duration(data.get("allowance"))
    return secs if secs else 0


def phase_over_budget(eng_dir: Path, loop: dict,
                      now: datetime | None = None) -> tuple[bool, str]:
    """(over, detail) for the current phase's dwell budget (§2.8).

    Only meaningful when `loop['timebox']` declares the effective phase;
    an unarmed loop or a phase without a budget is never over budget.
    """
    eng_dir = Path(eng_dir)
    phase = effective_phase(eng_dir, loop)
    budgets = loop.get("timebox") or {}
    if phase not in budgets:
        return False, f"no time-box for phase {phase!r}"
    state = load_loop_state(eng_dir)
    if not state or not state.get("phase_entered_at"):
        return False, "loop not armed"
    try:
        entered = parse_iso(str(state["phase_entered_at"]))
    except Exception:
        return False, "phase_entered_at unparseable"
    if now is None:
        now = utcnow()
    elif isinstance(now, str):
        now = parse_iso(now)
    elapsed = (now - entered).total_seconds()
    budget = int(budgets[phase]) + timebox_extension(eng_dir, phase)
    if elapsed > budget:
        return True, (f"phase {phase}: elapsed {int(elapsed)}s > "
                      f"budget {budget}s")
    return False, f"phase {phase}: {int(elapsed)}s/{budget}s"


# ------------------------------------------------- discovered-asset register §6.9

def assets_manifest_path(eng_dir: Path) -> Path:
    return Path(eng_dir) / "assets" / "ASSETS.manifest"


def load_assets(eng_dir: Path) -> list[dict]:
    """Read the discovered-asset register. Missing -> []; tamper raises."""
    p = assets_manifest_path(eng_dir)
    if not p.exists():
        return []
    ok, detail = verify_chained(p)
    if not ok:
        raise YamlSubsetError(f"ASSETS.manifest tamper: {detail}")
    return latest_per_id([e["record"] for e in read_chained(p)])


def next_asset_id(eng_dir: Path) -> str:
    mx = 0
    for r in load_assets(eng_dir):
        rid = str(r.get("id", ""))
        if rid.startswith("A-"):
            try:
                mx = max(mx, int(rid[2:]))
            except ValueError:
                pass
    return f"A-{mx + 1:03d}"


def _scope_obj(eng_dir: Path) -> dict | None:
    try:
        scope = read_json(Path(eng_dir) / "scope.json")
    except Exception:
        return None
    return scope if isinstance(scope, dict) else None


def classify_asset(eng_dir: Path, target: str) -> str:
    """Derive an asset's classification against scope.json (no DNS).

    Returns 'in-scope' | 'out-of-scope' | 'unknown' using the same
    allow/deny shadowing + wildcard-depth rules as §3.4, matching the
    literal target. Unknown when scope.json is missing/unreadable or the
    target is empty/unevaluable.
    """
    import ipaddress
    t = str(target or "").strip()
    if not t:
        return "unknown"
    scope = _scope_obj(eng_dir)
    if scope is None:
        return "unknown"
    allow = scope.get("allow") or []
    deny = scope.get("deny") or []
    if isinstance(allow, str):
        allow = [allow]
    if isinstance(deny, str):
        deny = [deny]

    def as_ip_rule(entry):
        e = str(entry).strip()
        cand = host_of_target(e) if "://" in e else e
        try:
            return ipaddress.ip_network(cand, strict=False)
        except ValueError:
            return None

    kind = classify_target(t)
    host = host_of_target(t)
    ip_literal_host = kind not in ("ip", "cidr") and is_ip_literal(host)
    if kind in ("ip", "cidr") or ip_literal_host:
        net_src = host if ip_literal_host else t
        try:
            net = ipaddress.ip_network(net_src, strict=False)
        except ValueError:
            return "unknown"
        best_allow = -1
        for rule in allow:
            rnet = as_ip_rule(rule)
            if rnet and rnet.version == net.version and net.subnet_of(rnet):
                best_allow = max(best_allow, rnet.prefixlen)
        if best_allow < 0:
            return "out-of-scope"
        for rule in deny:
            dnet = as_ip_rule(rule)
            if dnet and dnet.version == net.version \
                    and dnet.prefixlen >= best_allow and net.overlaps(dnet):
                return "out-of-scope"
        return "in-scope"

    def best_name_match(entries):
        best = None
        for e in entries:
            e = str(e)
            ehost = host_of_target(e) if "://" in e else e
            if is_ip_literal(ehost):
                continue
            if name_entry_matches(ehost, host):
                spec = specificity(e)
                if best is None or spec > best[0]:
                    best = (spec, e)
        return best

    best_a = best_name_match(allow)
    if best_a is None:
        return "out-of-scope"
    best_d = best_name_match(deny)
    if best_d is not None and best_d[0] >= best_a[0]:
        return "out-of-scope"
    return "in-scope"


def drift_open(eng_dir: Path) -> list[dict]:
    """Discovered assets held out-of-scope/unknown and still pending."""
    out = []
    for a in load_assets(eng_dir):
        if a.get("classification") in ("out-of-scope", "unknown") \
                and str(a.get("adjudication") or "pending") == "pending":
            out.append(a)
    return out


# -------------------------------------------- tester-introduced change register §6.10

def changes_manifest_path(eng_dir: Path) -> Path:
    return Path(eng_dir) / "changes" / "CHANGES.manifest"


def load_changes(eng_dir: Path) -> list[dict]:
    """Read the change register. Missing -> []; tamper raises."""
    p = changes_manifest_path(eng_dir)
    if not p.exists():
        return []
    ok, detail = verify_chained(p)
    if not ok:
        raise YamlSubsetError(f"CHANGES.manifest tamper: {detail}")
    return latest_per_id([e["record"] for e in read_chained(p)])


def next_change_id(eng_dir: Path) -> str:
    mx = 0
    for r in load_changes(eng_dir):
        rid = str(r.get("id", ""))
        if rid.startswith("C-"):
            try:
                mx = max(mx, int(rid[2:]))
            except ValueError:
                pass
    return f"C-{mx + 1:03d}"


def open_changes(eng_dir: Path) -> list[dict]:
    """Changes still in the 'open' state; [] when no manifest exists."""
    return [c for c in load_changes(eng_dir)
            if str(c.get("state")) == "open"]


# ------------------------------- reproduction recipes + replays §6.11

def repro_dir(eng_dir: Path, fid: str) -> Path:
    return Path(eng_dir) / "findings" / fid / "repro"


def replay_path(eng_dir: Path, fid: str) -> Path:
    return repro_dir(eng_dir, fid) / "replay.jsonl"


def load_replays(eng_dir: Path, fid: str) -> list[dict]:
    """Read a finding's replay log. Missing -> []; tamper raises."""
    p = replay_path(eng_dir, fid)
    if not p.exists():
        return []
    ok, detail = verify_chained(p)
    if not ok:
        raise YamlSubsetError(f"{fid} replay.jsonl tamper: {detail}")
    return [e["record"] for e in read_chained(p)]


def finding_has_recipe(eng_dir: Path, fid: str) -> bool:
    return (repro_dir(eng_dir, fid) / "recipe.md").exists()


# ----------------------------------------- remediation register §6.12

REMEDIATION_RESOLVED = ("fixed", "mitigated", "wontfix")


def remediation_manifest_path(eng_dir: Path) -> Path:
    return Path(eng_dir) / "remediation" / "REMEDIATION.manifest"


def load_remediation(eng_dir: Path) -> list[dict]:
    """Read the remediation register. Missing -> []; tamper raises."""
    p = remediation_manifest_path(eng_dir)
    if not p.exists():
        return []
    ok, detail = verify_chained(p)
    if not ok:
        raise YamlSubsetError(f"REMEDIATION.manifest tamper: {detail}")
    return latest_per_id([e["record"] for e in read_chained(p)])


def next_remediation_id(eng_dir: Path) -> str:
    mx = 0
    for r in load_remediation(eng_dir):
        rid = str(r.get("id", ""))
        if rid.startswith("R-"):
            try:
                mx = max(mx, int(rid[2:]))
            except ValueError:
                pass
    return f"R-{mx + 1:03d}"


def latest_remediation_for(eng_dir: Path, fid: str) -> dict | None:
    """Most recent register line for a finding, or None."""
    found = None
    for r in load_remediation(eng_dir):
        if str(r.get("finding")) == fid:
            found = r
    return found


def open_remediations(eng_dir: Path) -> list[dict]:
    """Remediation lines not yet resolved (open/in-progress)."""
    return [r for r in load_remediation(eng_dir)
            if str(r.get("status")) not in REMEDIATION_RESOLVED]


# --------------------------------- detection calibration ledger §6.13

def detections_manifest_path(eng_dir: Path) -> Path:
    return Path(eng_dir) / "detections" / "DETECTIONS.manifest"


def load_detections(eng_dir: Path) -> list[dict]:
    """Read the detection ledger. Missing -> []; tamper raises."""
    p = detections_manifest_path(eng_dir)
    if not p.exists():
        return []
    ok, detail = verify_chained(p)
    if not ok:
        raise YamlSubsetError(f"DETECTIONS.manifest tamper: {detail}")
    return latest_per_id([e["record"] for e in read_chained(p)])


def next_detection_id(eng_dir: Path) -> str:
    mx = 0
    for d in load_detections(eng_dir):
        rid = str(d.get("id", ""))
        if rid.startswith("D-"):
            try:
                mx = max(mx, int(rid[2:]))
            except ValueError:
                pass
    return f"D-{mx + 1:03d}"


def calibrated_findings(eng_dir: Path) -> set[str]:
    return {str(d.get("finding")) for d in load_detections(eng_dir)
            if d.get("finding")}


def uncalibrated_findings(eng_dir: Path) -> list[str]:
    """Reproduced+ findings with no detection calibration (§6.13)."""
    have = calibrated_findings(eng_dir)
    out = []
    for fid in verified_finding_ids(eng_dir):
        t = finding_validation_tier(eng_dir, fid)
        if t in ("reproduced", "proven") and fid not in have:
            out.append(fid)
    return out


# --------------------------------------------- credential register §6.14

def creds_manifest_path(eng_dir: Path) -> Path:
    return Path(eng_dir) / "creds" / "CREDS.manifest"


def load_creds(eng_dir: Path) -> list[dict]:
    """Read the credential register. Missing -> []; tamper raises."""
    p = creds_manifest_path(eng_dir)
    if not p.exists():
        return []
    ok, detail = verify_chained(p)
    if not ok:
        raise YamlSubsetError(f"CREDS.manifest tamper: {detail}")
    return latest_per_id([e["record"] for e in read_chained(p)])


def find_cred(eng_dir: Path, kid: str) -> dict | None:
    for c in load_creds(eng_dir):
        if str(c.get("id")) == kid:
            return c
    return None


def next_cred_id(eng_dir: Path) -> str:
    mx = 0
    for c in load_creds(eng_dir):
        rid = str(c.get("id", ""))
        if rid.startswith("K-"):
            try:
                mx = max(mx, int(rid[2:]))
            except ValueError:
                pass
    return f"K-{mx + 1:03d}"


def live_creds(eng_dir: Path) -> list[dict]:
    """Credentials still in the 'live' state; [] when no register."""
    return [c for c in load_creds(eng_dir)
            if str(c.get("state")) == "live"]


# --------------------------------------------------- risk register §6.15

def risk_manifest_path(eng_dir: Path) -> Path:
    return Path(eng_dir) / "risk" / "RISK.manifest"


def load_risk(eng_dir: Path) -> list[dict]:
    """Read the risk register. Missing -> []; tamper raises."""
    p = risk_manifest_path(eng_dir)
    if not p.exists():
        return []
    ok, detail = verify_chained(p)
    if not ok:
        raise YamlSubsetError(f"RISK.manifest tamper: {detail}")
    return latest_per_id([e["record"] for e in read_chained(p)])


def find_risk(eng_dir: Path, rid: str) -> dict | None:
    for r in load_risk(eng_dir):
        if str(r.get("id")) == rid:
            return r
    return None


def next_risk_id(eng_dir: Path) -> str:
    mx = 0
    for r in load_risk(eng_dir):
        rid = str(r.get("id", ""))
        if rid.startswith("X-"):
            try:
                mx = max(mx, int(rid[2:]))
            except ValueError:
                pass
    return f"X-{mx + 1:03d}"


def derived_severity(likelihood: str, impact: str) -> str:
    """severity = tier(likelihood_weight x impact_weight) (§5.7/§6.15)."""
    lw = SENSITIVITY_WEIGHTS.get(str(likelihood), 0)
    iw = SENSITIVITY_WEIGHTS.get(str(impact), 0)
    return blast_tier(lw * iw)


def derived_priority(severity: str) -> str:
    return {"critical": "P1", "high": "P2", "moderate": "P3"}.get(
        str(severity), "P4")


def risk_severity_rank(severity: str) -> int:
    s = str(severity)
    return RISK_SEVERITY.index(s) if s in RISK_SEVERITY else -1


def open_risks(eng_dir: Path) -> list[dict]:
    """Risk lines not yet resolved (not accepted|mitigated|closed)."""
    return [r for r in load_risk(eng_dir)
            if str(r.get("status")) not in RISK_RESOLVED]


def accepted_above(eng_dir: Path, tier: str) -> list[dict]:
    """Accepted risks whose severity exceeds `tier` (§6.15 ceiling)."""
    rank = risk_severity_rank(tier)
    if rank < 0:
        return list(load_risk(eng_dir))  # unknown tier -> fail closed
    return [r for r in load_risk(eng_dir)
            if str(r.get("status")) == "accepted"
            and risk_severity_rank(r.get("severity")) > rank]
