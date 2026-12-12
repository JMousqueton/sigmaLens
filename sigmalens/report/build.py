"""Assemble the report document (schema_version 1.0). Contains no data beyond what the
configured events mode allows."""
import json
import os
from collections import defaultdict

from .. import __version__
from ..engine.rules import LEVELS

SCHEMA_VERSION = "1.0"
_HERE = os.path.dirname(__file__)
ATTACK = json.load(open(os.path.join(_HERE, "attack_snapshot.json"), encoding="utf-8"))
_TECH = {t["id"]: t for t in ATTACK["techniques"]}
SEVERITIES = list(reversed(LEVELS))  # critical .. informational


def _tactic(t: str) -> str:
    return t.replace("_", "-")


def build_report(*, report_id, session_id, created_at, expires_at, status, duration_seconds,
                 ruleset, pipelines, events_mode, inputs, events_total, time_range, rules_total,
                 rules_skipped, stats, detections, skipped_reasons=None, error_reasons=None,
                 rules_skipped_logsource=0, data_platforms=(), overview=None) -> dict:
    dets: list[dict] = []
    techs: dict[str, dict] = {}
    by_sev = {s: 0 for s in SEVERITIES}
    hosts: set[str] = set()
    top: dict[str, dict[str, int]] = {k: defaultdict(int) for k in ("rules", "hosts", "users", "processes", "ips")}
    for d in detections:
        r = d.rule
        level = r.level if r.level in LEVELS else "informational"
        by_sev[level] += d.count
        tactics = sorted({_tactic(t) for t in r.tactics} |
                         {x for t in r.techniques for x in _TECH.get(t, {}).get("tactics", [])})
        dets.append({
            "rule_id": r.id, "title": r.title, "level": level, "status": r.status,
            "description": r.description, "tags": r.tags, "techniques": r.techniques,
            "tactics": tactics, "count": d.count, "first_seen": d.first_seen, "last_seen": d.last_seen,
            "references": r.references, "falsepositives": r.falsepositives, "rule_yaml": r.yaml,
            "events": d.events if events_mode != "none" else None,
            "events_truncated": events_mode != "none" and len(d.events) < d.count,
            "facets": {k: [[v, c] for v, c in sorted(m.items(), key=lambda x: -x[1])[:10]]
                       for k, m in d.facets.items()},
        })
        top["rules"][r.title] += d.count
        for k, m in d.facets.items():
            for v, c in m.items():
                top[k][v] += c
        for h, _ in (d.facets.get("hosts") or {}).items():
            hosts.add(h)
        for t in r.techniques:
            e = techs.setdefault(t, {"id": t, "name": _TECH.get(t, {}).get("name", "Unknown technique"),
                                     "tactics": sorted(_TECH.get(t, {}).get("tactics", tactics)),
                                     "count": 0, "max_level": "informational", "rules": []})
            e["count"] += d.count
            if LEVELS.index(level) > LEVELS.index(e["max_level"]):
                e["max_level"] = level
            e["rules"].append({"id": r.id, "title": r.title})
    tl: dict[tuple[str, str, str], int] = defaultdict(int)
    for d in detections:
        lv = d.rule.level if d.rule.level in LEVELS else "informational"
        for b, c in d.timeline.items():
            tl[(b, lv, d.rule.id)] += c
    dets.sort(key=lambda x: (-LEVELS.index(x["level"]), -x["count"], x["title"]))
    return {
        "schema_version": SCHEMA_VERSION,
        "metadata": {
            "report_id": report_id, "session_id": session_id, "created_at": created_at,
            "expires_at": expires_at, "tool": "sigmalens", "tool_version": __version__,
            "status": status, "duration_seconds": round(duration_seconds, 2),
            "ruleset": ruleset, "pipelines": list(pipelines),
            "attack_version": ATTACK["attack_version"], "matched_events_mode": events_mode,
            "inputs": inputs,
            "retention_notice": "Raw logs and the event database were deleted after analysis. "
                                "Only this report is kept until the expiry date.",
        },
        "summary": {
            "events_analyzed": events_total, "rules_total": rules_total,
            "rules_evaluated": stats.rules_evaluated, "rules_not_applicable": stats.rules_not_applicable,
            "rules_errored": stats.rules_errored, "rules_skipped": rules_skipped,
            "rules_skipped_logsource": rules_skipped_logsource, "data_platforms": list(data_platforms),
            "rules_skipped_reasons": skipped_reasons or {},
            "rules_error_reasons": error_reasons or {},
            "rules_triggered": len(dets), "detections_total": sum(by_sev.values()),
            "by_severity": by_sev, "time_start": time_range[0], "time_end": time_range[1],
            "hosts_affected": len(hosts),
        },
        "detections": dets,
        "attack_techniques": sorted(techs.values(), key=lambda t: t["id"]),
        "timeline": [{"bucket": b, "level": lv, "rule_id": rid, "count": c}
                     for (b, lv, rid), c in sorted(tl.items())],
        "top": {k: [{"value": v, "count": c} for v, c in sorted(m.items(), key=lambda x: -x[1])[:10]]
                for k, m in top.items()},
        "overview": overview or {},
    }


def strip_events(report: dict) -> dict:
    out = json.loads(json.dumps(report))
    for d in out["detections"]:
        d["events"] = None
        d["events_truncated"] = False
    out["metadata"]["matched_events_mode"] = "none"
    return out


def fit_report(report: dict, cap_bytes: int) -> dict:
    """Enforce the global report size cap by halving matched events per detection until it fits.
    Detections, counts and ATT&CK data are never dropped. Sets metadata.events_trimmed_for_size."""
    size = lambda: len(json.dumps(report, separators=(",", ":"), ensure_ascii=False).encode())
    limit = max((len(d["events"] or []) for d in report["detections"]), default=0)
    trimmed = False
    while size() > cap_bytes and limit > 0:
        limit //= 2
        trimmed = True
        for d in report["detections"]:
            if d["events"] is not None and len(d["events"]) > limit:
                d["events"] = d["events"][:limit]
                d["events_truncated"] = True
    report["metadata"]["events_trimmed_for_size"] = trimmed
    return report
