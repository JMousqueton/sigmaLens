"""Rule catalogue: a searchable index of the rules in a registered ruleset.

Only the YAML metadata is read (no SQL conversion), so building the index for ~3,800 SigmaHQ rules takes a few
seconds. The index is cached in memory and on disk, keyed by the ruleset's content hash, so it is rebuilt only
when the ruleset changes. Rule text is hostile input: it is parsed with a safe loader, size-capped, and every
value is returned as plain text for the browser to render as text."""
import hashlib
import json
import os
import re
import threading

import yaml

from .engine.rules import RULESET_MAX_BYTES, TECH_RE

_Loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
LEVELS = ["critical", "high", "medium", "low", "informational"]
_lock = threading.Lock()
_mem: dict[str, dict] = {}
RULE_ID = re.compile(r"^[A-Za-z0-9._-]{1,80}$")


def _s(v, n=400) -> str:
    return v.strip()[:n] if isinstance(v, str) else ""


def _list(v, n=30, m=300) -> list[str]:
    return [_s(x, m) for x in v[:n] if isinstance(x, str)] if isinstance(v, list) else ([_s(v, m)] if isinstance(v, str) else [])


def _entry(fn: str, doc: dict) -> dict:
    tags = [t.lower() for t in _list(doc.get("tags"), 60, 80)]
    raw_ls = doc.get("logsource")
    ls: dict = raw_ls if isinstance(raw_ls, dict) else {}
    level = _s(doc.get("level"), 20).lower()
    rid = _s(doc.get("id"), 80)
    if not RULE_ID.match(rid):
        rid = "f-" + hashlib.sha256(fn.encode()).hexdigest()[:16]   # rules without a usable id are addressed by file name
    return {
        "id": rid, "title": _s(doc.get("title"), 200) or fn, "level": level if level in LEVELS else "informational",
        "status": _s(doc.get("status"), 20).lower() or "unknown",
        "tactics": sorted({t[7:] for t in tags if t.startswith("attack.") and not TECH_RE.match(t)}),
        "techniques": sorted({m.group(1).upper() for t in tags if (m := TECH_RE.match(t))}),
        "tags": [t for t in tags if not t.startswith("attack.")][:12],
        "product": _s(ls.get("product"), 40).lower(), "category": _s(ls.get("category"), 60).lower(),
        "service": _s(ls.get("service"), 60).lower(),
        "description": _s(doc.get("description"), 600), "author": _s(doc.get("author"), 200),
        "date": _s(str(doc.get("date") or ""), 12), "modified": _s(str(doc.get("modified") or ""), 12),
        "file": fn, "kind": "correlation" if "correlation" in doc else "detection",
    }


def build(path: str) -> dict:
    entries, bad, seen = [], 0, set()
    for fn in sorted(os.listdir(path)):
        if not fn.endswith((".yml", ".yaml")) or fn.startswith("."):
            continue
        full = os.path.join(path, fn)
        try:
            if os.path.getsize(full) > RULESET_MAX_BYTES:
                raise ValueError("too large")
            with open(full, encoding="utf-8") as f:
                doc = next((d for d in yaml.load_all(f, Loader=_Loader) if isinstance(d, dict) and d.get("title")), None)
            if doc is None:
                raise ValueError("no rule")
            e = _entry(fn, doc)
        except (OSError, ValueError, yaml.YAMLError, UnicodeDecodeError):
            bad += 1
            continue
        if e["id"] in seen:
            e["id"] = "f-" + hashlib.sha256(fn.encode()).hexdigest()[:16]
        seen.add(e["id"])
        entries.append(e)
    return {"rules": entries, "facets": facets_for(entries), "unreadable": bad}


def facets_for(entries: list[dict]) -> dict:
    def count(key):
        return {k: n for k, n in sorted(_count(entries, key).items(), key=lambda kv: -kv[1])}
    return {"level": {lv: n for lv in LEVELS if (n := _count(entries, "level").get(lv))}, "status": count("status"),
            "product": count("product"), "tactic": count("tactics"), "category": count("category")}


def entry_from_text(fn: str, text: str) -> dict | None:
    """Catalogue entry for one rule given as text (a user's own rule). None when it is not a readable rule."""
    try:
        docs = [d for d in yaml.load_all(text, Loader=_Loader) if isinstance(d, dict) and d.get("title")]
    except yaml.YAMLError:
        return None
    doc = next((d for d in docs if "correlation" in d), docs[0] if docs else None)   # a correlation file is listed as its correlation rule
    return _entry(fn, doc) if doc else None


def _count(entries, key) -> dict:
    out: dict[str, int] = {}
    for e in entries:
        v = e[key]
        for x in (v if isinstance(v, list) else [v]):
            if x:
                out[x] = out.get(x, 0) + 1
    return out


def index(data_dir: str, rs) -> dict:
    """Cached index for one ruleset row (needs id, hash, path)."""
    key = rs["hash"]
    with _lock:
        if key in _mem:
            return _mem[key]
        cache = os.path.join(data_dir, "rulesets", f".catalogue-v2-{key[:32]}.json")
        try:
            with open(cache, encoding="utf-8") as f:
                idx = json.load(f)
        except (OSError, ValueError):
            idx = build(rs["path"])
            try:
                tmp = cache + ".tmp"
                with open(tmp, "w", encoding="utf-8") as f:
                    json.dump(idx, f)
                os.replace(tmp, cache)
            except OSError:
                pass   # cache is an optimisation only
        _mem[key] = idx
        return idx


def search(idx: dict, q: str = "", level: str = "", tactic: str = "", product: str = "", status: str = "",
           technique: str = "", category: str = "") -> list[dict]:
    terms = [t for t in re.split(r"\s+", q.lower().strip()) if t]
    out = []
    for e in idx["rules"]:
        if level and e["level"] != level or status and e["status"] != status or product and e["product"] != product:
            continue
        if category and e["category"] != category or tactic and tactic not in e["tactics"]:
            continue
        if technique and not any(t == technique or t.startswith(technique + ".") for t in e["techniques"]):
            continue
        if terms:
            hay = " ".join((e["title"], e["description"], e["id"], e["author"], e["product"], e["category"], e["service"],
                            " ".join(e["techniques"]), " ".join(e["tactics"]), " ".join(e["tags"]))).lower()
            if not all(t in hay for t in terms):
                continue
        out.append(e)
    rank = {lv: i for i, lv in enumerate(LEVELS)}
    out.sort(key=lambda e: (rank[e["level"]], e["title"].lower()))
    return out


def raw_yaml(ruleset_path: str, entry: dict) -> str:
    base = os.path.realpath(ruleset_path)
    full = os.path.realpath(os.path.join(base, entry["file"]))
    if not full.startswith(base + os.sep):
        raise ValueError("outside ruleset")
    with open(full, encoding="utf-8") as f:
        return f.read(RULESET_MAX_BYTES)


def detail(ruleset_path: str, entry: dict) -> dict:
    """Full rule for the detail page: the YAML text plus the lists the page shows as links and bullets."""
    return detail_from_text(raw_yaml(ruleset_path, entry))


def detail_from_text(text: str) -> dict:
    docs = [d for d in yaml.load_all(text, Loader=_Loader) if isinstance(d, dict) and d.get("title")]
    doc = next((d for d in docs if "correlation" in d), docs[0] if docs else {})
    refs = [r for r in _list(doc.get("references"), 20, 500) if r.lower().startswith(("http://", "https://"))]
    return {"yaml": text, "references": refs, "falsepositives": _list(doc.get("falsepositives"), 20, 300),
            "description": _s(doc.get("description"), 3000)}
