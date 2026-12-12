"""Check a user-written Sigma rule before it is saved: is it valid, what SQL does it become, and does it match the
events the author pasted? Rule text and sample events are hostile input: safe YAML only, size caps, and the generated
SQL only ever runs in the same read-only, SELECT-only, time-limited sandbox the analysis uses."""
import json
import os
import tempfile

import yaml

from .engine import rules as R
from .engine.run import NO_COL, TIME_COLUMNS, ensure_columns
from .engine.sandbox import ReadOnlyDB, SandboxError
from .ingest.loader import Loader

MAX_SAMPLE_BYTES = 64 * 1024
MAX_SAMPLE_EVENTS = 50
MAX_DOCS = 20
LEVELS = R.LEVELS
SQL_PREVIEW = 6000


def _first_line(e: Exception) -> str:
    return (str(e).splitlines() or [""])[0][:200]


def parse_sample(text: str) -> list[dict]:
    """A JSON object, a JSON array of objects, or one JSON object per line."""
    if len(text.encode()) > MAX_SAMPLE_BYTES:
        raise ValueError(f"Sample events are larger than {MAX_SAMPLE_BYTES // 1024} KB")
    text = text.strip()
    try:
        data = json.loads(text)
        events = data if isinstance(data, list) else [data]
    except ValueError:
        try:
            events = [json.loads(ln) for ln in text.splitlines() if ln.strip()]
        except ValueError:
            raise ValueError("Sample events must be JSON: one object, an array, or one object per line") from None
    if not events or not all(isinstance(e, dict) for e in events):
        raise ValueError("Sample events must be JSON objects, for example {\"EventID\": 1, \"Image\": \"C:\\\\x.exe\"}")
    return events[:MAX_SAMPLE_EVENTS]


def check(text: str, sample: str | None = None, ruleset_path: str | None = None) -> dict:
    """Never raises for bad input: problems are returned in `errors`. `ok` means the rule converts and can be saved.
    A file holds one rule, or a correlation rule together with the rules it counts (as separate YAML documents)."""
    out: dict = {"ok": False, "errors": [], "warnings": []}
    err = out["errors"]
    if len(text.encode()) > R.MAX_RULE_BYTES:
        err.append(f"The rule is larger than {R.MAX_RULE_BYTES // 1024} KB")
        return out
    try:
        docs = [d for d in yaml.safe_load_all(text) if d is not None]
    except yaml.YAMLError as e:
        err.append("YAML syntax error: " + _first_line(e))
        return out
    if not docs or len(docs) > MAX_DOCS or not all(isinstance(d, dict) for d in docs):
        err.append("Provide one rule (one YAML mapping), or a correlation rule with the rules it refers to")
        return out
    corr = [d for d in docs if "correlation" in d]
    if len(docs) > 1 and not corr:
        err.append("Provide one rule at a time. Several documents are only allowed for a correlation rule and the rules it counts")
        return out
    if len(corr) > 1:
        err.append("Provide one correlation rule per file")
        return out
    for d in docs:
        if not isinstance(d.get("title"), str) or not d["title"].strip():
            err.append("Every rule needs a title")
        if "correlation" in d:
            c = d["correlation"]
            if not isinstance(c, dict) or not c.get("rules") or not c.get("type") or not isinstance(c.get("condition"), dict):
                err.append("A correlation needs type, rules, timespan and a condition, for example condition: {gte: 5}")
        else:
            if not isinstance(d.get("logsource"), dict) or not d["logsource"]:
                err.append("A logsource is required, for example product: windows and category: process_creation")
            if not isinstance(d.get("detection"), dict) or "condition" not in d.get("detection", {}):
                err.append("A detection with a condition is required")
    if err:
        return out
    main = corr[0] if corr else docs[0]
    if str(main.get("level", "")).lower() not in LEVELS:
        out["warnings"].append("No valid level (informational, low, medium, high, critical). It will be treated as medium.")
    if not main.get("description"):
        out["warnings"].append("A description helps whoever reads the report")
    resolver = R.ruleset_resolver(ruleset_path) if ruleset_path and os.path.isdir(ruleset_path) else None
    rules, skipped = R.load_rule_text(text, R.make_backend(R.DEFAULT_PIPELINES), "your-rule.yml", resolver=resolver)
    if skipped or not rules:
        err.append(skipped[0].reason if skipped else "The rule could not be converted")
        return out
    r = rules[0] if not corr else next(x for x in rules if x.kind == "correlation")
    if not r.techniques:
        out["warnings"].append("No ATT&CK technique tag (for example attack.t1059.001), so it will not appear on the ATT&CK map")
    if r.kind == "correlation":
        ts = _sample_time_field(sample) or "SystemTime"
        corr_err = R.finish_correlation(r, R.DEFAULT_PIPELINES, ts)
        if corr_err:
            err.append(corr_err)
            return out
        out["warnings"].append(f"Correlation rules group events by time. This one will use the data's time column ({ts} here); logs without one are skipped.")
    out.update(ok=True, kind=r.kind, title=r.title, level=r.level if r.level in LEVELS else "medium", techniques=r.techniques, tactics=r.tactics,
               fields=r.fields, logsource=r.logsource, sql="\n\n".join(r.sql)[:SQL_PREVIEW])
    if sample and sample.strip():
        try:
            out["test"] = run_sample(r, sample)
            t = out["test"]
            missing = [f for f in r.fields if f.lower() not in t["sample_fields"]]
            if missing:
                out["warnings"].append(
                    "Your sample events lack these fields, so they cannot match: " + ", ".join(missing[:8])
                    + ". Rules for a log source such as process_creation also need the fields that identify it (for example Channel and EventID).")
        except ValueError as e:
            out["test"] = {"error": str(e)}
        except SandboxError as e:
            out["test"] = {"error": "The rule could not run on the sample: " + _first_line(e)}
    return out


def _sample_time_field(sample: str | None) -> str | None:
    if not sample or not sample.strip():
        return None
    try:
        keys = {k.lower(): k for e in parse_sample(sample) for k in e}
    except ValueError:
        return None
    return next((keys[c.lower()] for c in TIME_COLUMNS if c.lower() in keys), None)


def run_sample(rule: R.Rule, sample: str) -> dict:
    """Load the sample events into a throwaway SQLite file and run the rule's SQL against them, as an analysis would."""
    events = parse_sample(sample)
    with tempfile.TemporaryDirectory() as d:
        src, db = os.path.join(d, "s.jsonl"), os.path.join(d, "s.sqlite")
        with open(src, "w", encoding="utf-8") as f:
            f.write("\n".join(json.dumps(e) for e in events))
        ld = Loader(db, MAX_SAMPLE_EVENTS + 1)
        ld.load_file(src, "jsonl", label="sample")
        present = {c.lower() for c in ld.cols}
        ld.close()
        ensure_columns(db, rule.fields)   # fields absent from the sample become NULL columns, as in an analysis
        ro = ReadOnlyDB(db)
        try:
            if rule.kind == "correlation":
                body = rule.sql[0].rstrip().rstrip(";")
                rows = ro.query(f"SELECT group_keys, window_start, window_end, metric_value, event_count FROM ({body})", 5.0)   # noqa: S608
                return {"events": len(events), "kind": "correlation", "matched": [], "sample_fields": sorted(present),
                        "alerts": [{"group": json.loads(r[0] or "{}"), "events": r[4], "metric": r[3]} for r in rows[:20]], "alert_count": len(rows)}
            hit: set[int] = set()
            for sql in rule.sql:
                for _ in range(20):   # a variant (e.g. Security 4688) may name columns the sample lacks: add them as NULL and retry
                    try:
                        hit |= {row[0] for row in ro.query(f"SELECT row_id FROM ({sql.rstrip().rstrip(';')})", 5.0)}  # noqa: S608
                        break
                    except SandboxError as e:
                        m = NO_COL.search(str(e))
                        if not m:
                            raise
                        ro.close()
                        ensure_columns(db, [m.group(1)])
                        ro = ReadOnlyDB(db)
        finally:
            ro.close()
    return {"events": len(events), "matched": sorted(hit), "sample_fields": sorted(present)}
