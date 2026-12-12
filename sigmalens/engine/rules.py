"""Sigma rule loading and conversion to SQL. Rules are hostile input."""
import os
import re
from dataclasses import dataclass, field

import yaml
from sigma.backends.sqlite import sqlite
from sigma.collection import SigmaCollection
from sigma.pipelines.sysmon import sysmon_pipeline
from sigma.pipelines.windows import windows_audit_pipeline, windows_logsource_pipeline

MAX_RULE_BYTES = 256 * 1024            # rules uploaded by a user
RULESET_MAX_BYTES = 2 * 1024 * 1024    # rules from a fetched ruleset (some vulnerable-driver lists are ~300 KB)
FULLTEXT = "_sl_fulltext"              # per-event text column used by keyword (unfielded) rules
LEVELS = ["informational", "low", "medium", "high", "critical"]
TACTICS = {"reconnaissance", "resource_development", "initial_access", "execution", "persistence",
           "privilege_escalation", "defense_evasion", "stealth", "defense_impairment", "credential_access", "discovery",
           "lateral_movement", "collection", "command_and_control", "exfiltration", "impact"}
TECH_RE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.I)
PIPELINES = {"sysmon": sysmon_pipeline, "windows-logsources": windows_logsource_pipeline}
DEFAULT_PIPELINES = ("sysmon", "windows-logsources")


@dataclass
class Rule:
    id: str
    title: str
    level: str
    status: str
    tags: list[str]
    techniques: list[str]
    tactics: list[str]
    sql: list[str]
    yaml: str
    references: list[str] = field(default_factory=list)
    falsepositives: list[str] = field(default_factory=list)
    description: str = ""
    logsource: dict[str, str] = field(default_factory=dict)   # product, service, category (lower case)
    fields: list[str] = field(default_factory=list)   # fields the detection refers to (empty: keyword-only rule)
    kind: str = "detection"                            # or "correlation": counts or sequences of other rules' matches
    docs: list = field(default_factory=list)           # correlation only: the rule documents it needs, converted once the data's time column is known


@dataclass
class Skipped:
    source: str
    reason: str


def _combine(ps):
    from sigma.processing.pipeline import ProcessingPipeline
    out = ProcessingPipeline()
    for p in ps:
        out = out + p
    return out


def make_backend(pipelines=DEFAULT_PIPELINES, fulltext_field: str | None = FULLTEXT, timestamp_field: str | None = None):
    for p in pipelines:
        if p != "none" and p not in PIPELINES:
            raise ValueError(f"unknown pipeline {p}")
    opts = {"fulltext_field": fulltext_field} if fulltext_field else {}
    if timestamp_field:   # correlation rules window events by time; this is the data's own time column
        opts["timestamp_field"] = timestamp_field
    be = sqlite.sqliteBackend(_combine([PIPELINES[p]() for p in pipelines if p != "none"]), **opts)
    if "sysmon" in pipelines:
        # Process-creation rules are written for Sysmon (event 1). The same rule also runs against Windows Security
        # event 4688 (NewProcessName, ParentProcessName, CommandLine), so logs without Sysmon are not blind to them.
        be.audit = sqlite.sqliteBackend(_combine([windows_audit_pipeline(), windows_logsource_pipeline()]), **opts)  # type: ignore[attr-defined]
    return be


def _detection_fields(rule_obj) -> list[str]:
    out: set[str] = set()
    stack = list(rule_obj.detection.detections.values())
    while stack:
        node = stack.pop()
        for item in getattr(node, "detection_items", []):
            if getattr(item, "field", None):
                out.add(item.field)
            if hasattr(item, "detection_items"):
                stack.append(item)
    return sorted(out)


_AGG = re.compile(r"^(?P<base>.+?)\s*\|\s*count\((?P<field>[\w.]*)\)\s*(?:by\s+(?P<by>[\w.]+)\s*)?(?P<op>>=|>|=)\s*(?P<n>\d+)\s*$", re.S)
_AGG_OPS = {">": "gt", ">=": "gte", "=": "eq"}


def _legacy_aggregation(d: dict) -> list[dict] | None:
    """Old Sigma `condition: sel | count(field) by group > N` (no longer valid) becomes the detection plus a correlation rule
    (event_count or value_count) over the same selection. The window is the rule's `timeframe`, else one hour.
    Returns None when the rule has no such condition (or one that cannot be mapped, e.g. `count() < 5`)."""
    det = d.get("detection")
    cond = det.get("condition") if isinstance(det, dict) else None
    if not isinstance(det, dict) or not isinstance(cond, str) or "|" not in cond:
        return None
    m = _AGG.match(cond.strip())
    if not m:
        return None
    base = m["base"].strip()
    name = "sl_agg_" + str(d.get("id") or d.get("title") or "rule").replace(" ", "_")
    det2 = {k: v for k, v in det.items() if k not in ("condition", "timeframe")} | {"condition": base}
    first = {k: v for k, v in d.items() if k != "detection"} | {"name": name, "detection": det2}
    for k in ("level", "tags"):
        first.pop(k, None)
    cond_map: dict = {_AGG_OPS[m["op"]]: int(m["n"])}
    corr: dict = {"type": "value_count" if m["field"] else "event_count", "rules": [name],
                  "timespan": str(det.get("timeframe") or "1h"), "condition": cond_map}
    if m["field"]:
        cond_map["field"] = m["field"]
    if m["by"]:
        corr["group-by"] = [m["by"]]
    out = {k: d[k] for k in ("title", "id", "status", "description", "references", "author", "date", "falsepositives", "level", "tags") if k in d}
    out["correlation"] = corr
    return [first, out]


def load_rule_text(text: str, backend, source: str, max_bytes: int = MAX_RULE_BYTES, resolver=None) -> tuple[list[Rule], list[Skipped]]:
    if len(text.encode()) > max_bytes:
        return [], [Skipped(source, "rule file too large")]
    try:
        docs = list(yaml.safe_load_all(text))  # safe_load only: no object construction
    except yaml.YAMLError:
        return [], [Skipped(source, "invalid YAML")]
    rules, skipped = [], []
    docs = [d for d in docs if d is not None]
    docs = [x for d in docs for x in (_legacy_aggregation(d) if isinstance(d, dict) else None) or [d]]
    corr_docs = [d for d in docs if isinstance(d, dict) and "correlation" in d]
    used = set()   # names and ids of rules a correlation refers to: they are parts of it, not detections of their own
    for d in corr_docs:
        refs = d["correlation"].get("rules") if isinstance(d.get("correlation"), dict) else None
        used |= {str(x) for x in (refs if isinstance(refs, list) else [refs]) if x}
    for d in corr_docs:
        r, s = _load_correlation(d, [x for x in docs if isinstance(x, dict)], source, resolver)
        rules += r
        skipped += s
    for d in docs:
        if not isinstance(d, dict):
            skipped.append(Skipped(source, "not a mapping"))
            continue
        if "correlation" in d or (corr_docs and ({str(d.get("name")), str(d.get("id"))} & used)):
            continue
        try:
            coll = SigmaCollection.from_dicts([d])
            sql = list(backend.convert(coll))
            fields = _detection_fields(coll.rules[0])
            audit = getattr(backend, "audit", None)
            ls = d.get("logsource") or {}
            if audit and str(ls.get("category", "")).lower() == "process_creation" and str(ls.get("product", "")).lower() == "windows":
                try:
                    sql += [q for q in audit.convert(SigmaCollection.from_dicts([d])) if q not in sql]   # the 4688 variant
                except Exception:   # noqa: S110  a field with no 4688 counterpart: the Sysmon query still runs
                    pass
        except Exception as e:  # pySigma raises many types; message only, never content
            # rule-derived message only (never log content); first line, bounded, so skips are actionable
            skipped.append(Skipped(source, f"conversion failed: {type(e).__name__}: {str(e).splitlines()[0][:120] if str(e) else ''}"))
            continue
        tags = [str(t) for t in (d.get("tags") or [])]
        rules.append(Rule(
            id=str(d.get("id") or source), title=str(d.get("title", "")),
            level=str(d.get("level", "medium")).lower(), status=str(d.get("status", "experimental")).lower(),
            tags=tags,
            techniques=sorted({m.group(1).upper() for t in tags if (m := TECH_RE.match(t))}),
            tactics=sorted({t.split(".", 1)[1] for t in tags
                            if t.lower().startswith("attack.") and t.split(".", 1)[1].lower() in TACTICS}),
            sql=[q for q in sql if isinstance(q, str)],
            yaml=yaml.safe_dump(d, sort_keys=False, allow_unicode=True),
            references=[str(r) for r in (d.get("references") or [])],
            falsepositives=[str(r) for r in (d.get("falsepositives") or [])],
            description=str(d.get("description", "")), fields=fields,
            logsource={k: str(v).lower() for k, v in (d.get("logsource") or {}).items() if k in ("product", "service", "category") and v}))
    return rules, skipped


def _ref_names(corr: dict) -> list[str]:
    refs = corr.get("rules")
    return [str(x) for x in (refs if isinstance(refs, list) else [refs]) if x]


def _load_correlation(d: dict, siblings: list[dict], source: str, resolver) -> tuple[list[Rule], list[Skipped]]:
    """A correlation rule plus every rule document it needs (siblings in the same text, then `resolver(name_or_id)`,
    which looks them up in a ruleset). Conversion to SQL waits for finish_correlation: it needs the data's time column."""
    corr = d.get("correlation")
    if not isinstance(corr, dict) or not _ref_names(corr):
        return [], [Skipped(source, "correlation rule needs a correlation section with rules")]
    pool, missing = [], []
    by_key = {str(k): x for x in siblings if "correlation" not in x for k in (x.get("name"), x.get("id")) if k}
    for ref in _ref_names(corr):
        base = by_key.get(ref) or (resolver(ref) if resolver else None)
        if base is None:
            missing.append(ref)
        elif base not in pool:
            pool.append(base)
    if missing:
        return [], [Skipped(source, "correlation refers to unknown rule: " + ", ".join(missing[:3]))]
    docs = pool + [x for x in siblings if "correlation" in x and x is not d] + [d]
    try:
        coll = SigmaCollection.from_dicts(docs)
        fields = sorted({f for r in coll.rules if hasattr(r, "detection") for f in _detection_fields(r)}
                        | {str(g) for g in (corr.get("group-by") or [])})
    except Exception as e:   # message only, never content
        return [], [Skipped(source, f"conversion failed: {type(e).__name__}: {str(e).splitlines()[0][:120] if str(e) else ''}")]
    tags = [str(t) for t in (d.get("tags") or [])]
    return [Rule(
        id=str(d.get("id") or source), title=str(d.get("title", d.get("name", "Correlation rule"))),
        level=str(d.get("level", "medium")).lower(), status=str(d.get("status", "experimental")).lower(), tags=tags,
        techniques=sorted({m.group(1).upper() for t in tags if (m := TECH_RE.match(t))}),
        tactics=sorted({t.split(".", 1)[1] for t in tags if t.lower().startswith("attack.") and t.split(".", 1)[1].lower() in TACTICS}),
        sql=[], yaml=yaml.safe_dump_all(docs, sort_keys=False, allow_unicode=True), references=[str(r) for r in (d.get("references") or [])],
        falsepositives=[str(r) for r in (d.get("falsepositives") or [])], description=str(d.get("description", "")), fields=fields,
        logsource={}, kind="correlation", docs=docs)], []


def finish_correlation(rule: Rule, pipelines, timestamp_field: str) -> str | None:
    """Convert a correlation rule once the data's time column is known. Returns an error message, or None."""
    try:
        backend = make_backend(pipelines, timestamp_field=timestamp_field)
        sql = backend.convert(SigmaCollection.from_dicts(rule.docs))
    except Exception as e:
        return f"conversion failed: {type(e).__name__}: {str(e).splitlines()[0][:120] if str(e) else ''}"
    rule.sql = [q for q in sql if isinstance(q, str)]
    return None if rule.sql else "conversion produced no query"


def ruleset_resolver(path: str):
    """name_or_id -> rule document, looked up lazily in a ruleset directory (an index is built on first use)."""
    index: dict[str, dict] = {}
    built = [False]

    def resolve(ref: str):
        if not built[0]:
            built[0] = True
            for root, _, files in os.walk(path):
                for fn in files:
                    if fn.endswith((".yml", ".yaml")):
                        try:
                            with open(os.path.join(root, fn), encoding="utf-8", errors="replace") as f:
                                for doc in yaml.safe_load_all(f.read()):
                                    if isinstance(doc, dict) and "correlation" not in doc:
                                        for k in (doc.get("name"), doc.get("id")):
                                            if k:
                                                index.setdefault(str(k), doc)
                        except (OSError, yaml.YAMLError):
                            continue
        return index.get(ref)
    return resolve


def load_dir(path: str, backend, resolver=None) -> tuple[list[Rule], list[Skipped]]:
    rules, skipped = [], []
    for root, _, files in os.walk(path):
        for fn in sorted(files):
            if fn.endswith((".yml", ".yaml")):
                with open(os.path.join(root, fn), encoding="utf-8", errors="replace") as f:
                    r, s = load_rule_text(f.read(), backend, fn, RULESET_MAX_BYTES, resolver)
                rules += r
                skipped += s
    return rules, skipped


# Platform implied by a parsed format. Formats not listed (json, csv, xml...) say nothing about the platform.
FORMAT_PLATFORM = {"evtx": "windows", "evtx_json": "windows", "evtx_xml": "windows", "auditd": "linux", "sysmon_linux": "linux"}


def platforms_for(formats) -> set[str]:
    """Platforms present in the data, or an empty set when any input has an unknown platform (then nothing is filtered)."""
    fm = list(formats)
    if not fm or any(f not in FORMAT_PLATFORM for f in fm):
        return set()
    return {FORMAT_PLATFORM[f] for f in fm}


def for_platforms(rules: list[Rule], platforms: set[str]) -> tuple[list[Rule], int]:
    """Drop rules whose logsource.product is a different product (a macOS or Zeek rule on Windows events).
    Rules without a product (category only) always stay. Returns (kept, number dropped)."""
    if not platforms:
        return rules, 0
    kept = [r for r in rules if not r.logsource.get("product") or r.logsource["product"] in platforms]
    return kept, len(rules) - len(kept)


def select(rules: list[Rule], min_level="informational", statuses=None, include_ids=None,
           exclude_ids=None, include_tags=None, exclude_tags=None) -> list[Rule]:
    lv = LEVELS.index(min_level)
    out = []
    for r in rules:
        if r.level not in LEVELS or LEVELS.index(r.level) < lv:
            continue
        if statuses and r.status not in statuses:
            continue
        if include_ids and r.id not in include_ids:
            continue
        if exclude_ids and r.id in exclude_ids:
            continue
        if include_tags and not set(include_tags) & set(r.tags):
            continue
        if exclude_tags and set(exclude_tags) & set(r.tags):
            continue
        out.append(r)
    return out
