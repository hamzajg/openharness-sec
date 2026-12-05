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

SPEC_VERSION = "1.5.0"
SPEC_NAME = "OPENHARNESS-SEC-SPEC"

ACTIONS_CLASSES = [
    "passive", "scan", "enum", "exploit", "postex", "exfil-report",
    "destructive",
]
DEFAULT_DENIED_CLASSES = ["destructive"]  # never implied-allowed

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
    "approvers",
}
GATE_KNOWN_KEYS = {"id", "requires_human", "applies_to", "per_target"}
MODE_KNOWN_KEYS = {
    "mode", "phases", "report_profile", "additional_roe",
    "library_defaults", "classes",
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
        norm_gates.append({
            "id": str(gid),
            "requires_human": str(g.get("requires_human", "")),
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
    return out


def load_gates_roe(eng_dir: Path) -> dict:
    """Parse GATES.md ## ROE. Missing section -> everything but passive denied."""
    p = Path(eng_dir) / "GATES.md"
    roe = {
        "denied_classes": [], "denied_targets": [], "denied_actions": [],
        "approvers": [], "gates": [], "rate_limit": {},
        "noise_ceiling": None, "quiet_hours": None, "data_handling": {},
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
