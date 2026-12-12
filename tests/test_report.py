import json
import os
import re
from datetime import UTC, datetime

import jsonschema
import pytest

from sigmalens.analyze import Options, make_analysis
from sigmalens.clock import FakeClock
from sigmalens.config import Settings
from sigmalens.engine.rulesets import hash_dir
from sigmalens.lifecycle import Lifecycle
from sigmalens.report import palette
from sigmalens.report.render import embed_json
from sigmalens.store import Store

HERE = os.path.dirname(__file__)
ROOT = os.path.dirname(HERE)
RULES = os.path.join(HERE, "rules")
SCHEMA = json.load(open(os.path.join(ROOT, "docs", "report.schema.json")))
T0 = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)


def run_analysis(tmp_path, uploads, mode="full", options=None, **kw):
    os.makedirs(tmp_path, exist_ok=True)
    s = Settings(data_dir=str(tmp_path))
    lc = Lifecycle(s, Store(s.meta_db), FakeClock(T0), sleep=lambda _: None)
    sid = lc.create_session()
    placed = []
    for name, data in uploads:
        p = os.path.join(lc.session_dir(sid), "up_" + name)
        open(p, "wb").write(data)
        placed.append((p, name))
    h, n = hash_dir(RULES)
    rs = {"name": "test", "version": "t1", "hash": h, "rule_count": n}
    rid = lc.run(sid, make_analysis(s, placed, rs, RULES, options or Options(events_mode=mode, workers=2), **kw))
    row = lc.store.one("select * from reports where id=?", (rid,))
    assert not os.path.exists(lc.session_dir(sid))  # purged
    return s, row, {f: open(os.path.join(row["storage_path"], f), "rb").read() for f in os.listdir(row["storage_path"])}


@pytest.fixture(scope="module")
def evtx_bytes():
    return open(os.path.join(HERE, "samples", "sysmon_mshta_sharpshooter.evtx"), "rb").read()


def test_pipeline_report_matches_schema_and_files(tmp_path, evtx_bytes):
    s, row, files = run_analysis(tmp_path, [("sample.evtx", evtx_bytes)])
    assert row["status"] == "completed"
    rep = json.loads(files["report.json"])
    jsonschema.validate(rep, SCHEMA)
    jsonschema.validate(json.loads(files["report-no-events.json"]), SCHEMA)
    assert rep["summary"]["rules_triggered"] == 1 and rep["attack_techniques"][0]["id"] == "T1218.005"
    assert rep["attack_techniques"][0]["name"] == "System Binary Proxy Execution: Mshta" or "Mshta" in rep["attack_techniques"][0]["name"]
    assert rep["metadata"]["inputs"][0]["events"] == 3
    assert all(e is None for e in [d["events"] for d in json.loads(files["report-no-events.json"])["detections"]])
    assert set(files) >= {"report.html", "report.json", "detections.csv", "timeline.csv", "report.sarif",
                          "attack-navigator-layer.json"}
    assert json.loads(files["report.sarif"])["version"] == "2.1.0"
    assert json.loads(files["attack-navigator-layer.json"])["techniques"][0]["techniqueID"] == "T1218.005"


def test_none_mode_has_no_events_anywhere(tmp_path, evtx_bytes):
    _, _, files = run_analysis(tmp_path, [("sample.evtx", evtx_bytes)], mode="none")
    rep = json.loads(files["report.json"])
    jsonschema.validate(rep, SCHEMA)
    assert all(d["events"] is None for d in rep["detections"])
    assert b"mshta.exe\" \\\"" not in files["report.html"] and b"update.hta" not in files["report.html"]


def test_html_is_self_contained(tmp_path, evtx_bytes):
    _, _, files = run_analysis(tmp_path, [("sample.evtx", evtx_bytes)])
    html = files["report.html"].decode()
    assert not re.search(r'(src|href)\s*=\s*["\'](https?:)?//', html.replace("https://attack.mitre.org", ""))
    assert "<link" not in html and "@import" not in html and "url(http" not in html
    assert "default-src 'none'" in html and "connect-src" not in html  # network blocked by default-src
    assert html.count("</script>") == 3 and "<!--" not in html.split('id="sl-data"')[1]


def test_embed_json_blocks_script_breakout():
    payload = {"x": "</script><script>alert(1)</script><!--   & <img src=x onerror=alert(1)>"}
    out = embed_json(payload)
    assert "<" not in out and ">" not in out and "&" not in out and " " not in out
    assert json.loads(out) == payload


def lum(h):
    c = [int(h[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    c = [x / 12.92 if x <= 0.03928 else ((x + 0.055) / 1.055) ** 2.4 for x in c]
    return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]


def ratio(a, b):
    la, lb = sorted((lum(a), lum(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


def mix(a, b, pct):
    A = [int(a[i:i + 2], 16) for i in (1, 3, 5)]
    B = [int(b[i:i + 2], 16) for i in (1, 3, 5)]
    return "#" + "".join(f"{round(x * pct / 100 + y * (100 - pct) / 100):02x}" for x, y in zip(A, B, strict=True))


@pytest.mark.parametrize("name,sev", [("light", palette.LIGHT), ("dark", palette.DARK)])
def test_severity_palette_wcag_aa(name, sev):
    for s, (fg, bg) in sev.items():
        assert ratio(fg, bg) >= 4.5, (name, s, ratio(fg, bg))
    t = palette.THEME[name]
    for fg, bg in ((t["text"], t["bg"]), (t["text"], t["panel"]), (t["muted"], t["panel"]), (t["muted"], t["bg"]),
                   (t["on_accent"], t["accent"]), (t["cell_text"], t["cell"]), (t["accent"], t["panel"])):
        assert ratio(fg, bg) >= 4.5, (name, fg, bg, ratio(fg, bg))


@pytest.mark.parametrize("name", ["light", "dark"])
def test_heatmap_cell_text_contrast(name):
    t = palette.THEME[name]
    lo = mix(t["accent"], t["cell"], palette.HEAT_TEXT_FLIP)       # darkest bg still using normal text
    hi = mix(t["accent"], t["cell"], 85)                           # extreme: uses on-accent text
    assert ratio(t["text"], lo) >= 4.5, ratio(t["text"], lo)
    assert ratio(t["on_accent"], hi) >= 4.5, ratio(t["on_accent"], hi)


def test_size_cap_trims_events_but_keeps_detections():
    from sigmalens.engine.rules import Rule
    from sigmalens.engine.run import Detection, RunStats
    from sigmalens.report.build import build_report, fit_report
    rule = Rule("r1", "T", "high", "stable", [], ["T1059"], [], ["select 1"], "title: T", [], [], "")
    ev = [{"CommandLine": "x" * 500, "n": str(i)} for i in range(100)]
    d = Detection(rule, 100, "2026-01-01", "2026-01-02", ev, {}, {})
    rep = build_report(report_id="r", session_id="s", created_at="2026-01-01T00:00:00+00:00", expires_at="2026-04-01T00:00:00+00:00",
                       status="completed", duration_seconds=1, ruleset={"name": "n", "version": "1", "hash": "h", "rule_count": 1},
                       pipelines=[], events_mode="full", inputs=[], events_total=100, time_range=(None, None), rules_total=1,
                       rules_skipped=0, stats=RunStats(1, 0, 0), detections=[d])
    big = len(json.dumps(rep))
    out = fit_report(rep, big // 4)
    assert out["metadata"]["events_trimmed_for_size"] is True
    assert 0 < len(out["detections"][0]["events"]) < 100 and out["detections"][0]["events_truncated"] is True
    assert out["detections"][0]["count"] == 100 and len(json.dumps(out)) <= big // 4
    jsonschema.validate(out, SCHEMA)
    rep2 = fit_report(json.loads(json.dumps(rep)), big * 2)
    assert rep2["metadata"]["events_trimmed_for_size"] is False


def test_csv_exports_neutralise_formulas():
    import csv
    import io

    from sigmalens.report.exports import csv_export, timeline_export
    rep = {"detections": [{"rule_id": "=1+1", "title": "@SUM(A1)", "level": "high", "count": 1, "first_seen": "+x",
                           "last_seen": "-y", "techniques": ["T1"], "tactics": ["execution"]}],
           "timeline": [{"bucket": "=cmd|' /C calc'!A0", "level": "high", "rule_id": "\tx", "count": 1}]}
    rows = list(csv.reader(io.StringIO(csv_export(rep).decode())))[1]
    assert rows[0] == "'=1+1" and rows[1] == "'@SUM(A1)" and rows[4] == "'+x" and rows[5] == "'-y"
    t = list(csv.reader(io.StringIO(timeline_export(rep).decode())))[1]
    assert t[0].startswith("'=") and t[2].startswith("'\t")


MAC_RULE = """title: macOS Rule On Mshta
id: aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa
level: low
logsource: {product: macos, category: process_creation}
detection:
  s: {CommandLine|contains: mshta}
  condition: s
"""
ANY_RULE = MAC_RULE.replace("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb").replace(
    "macOS Rule On Mshta", "Category Only Rule On Mshta").replace("{product: macos, category: process_creation}", "{category: process_creation}")


def _titles(files):
    return {d["title"] for d in json.loads(files["report.json"])["detections"]}


def test_logsource_filter_skips_other_platform_rules_and_can_be_disabled(tmp_path, evtx_bytes):
    _, _, files = run_analysis(tmp_path / "a", [("s.evtx", evtx_bytes)], extra_rule_yaml=[MAC_RULE, ANY_RULE])
    rep = json.loads(files["report.json"])
    assert "macOS Rule On Mshta" not in _titles(files)            # product macos, data is Windows EVTX
    assert "Category Only Rule On Mshta" in _titles(files)        # no product: always runs
    assert rep["summary"]["rules_skipped_logsource"] >= 1 and rep["summary"]["data_platforms"] == ["windows"]
    _, _, off = run_analysis(tmp_path / "b", [("s.evtx", evtx_bytes)], extra_rule_yaml=[MAC_RULE, ANY_RULE],
                             options=Options(workers=2, logsource_filter=False))
    assert "macOS Rule On Mshta" in _titles(off) and json.loads(off["report.json"])["summary"]["data_platforms"] == []


def test_unknown_format_disables_the_filter(tmp_path):
    jl = b'{"CommandLine": "mshta x", "EventID": 1}\n'
    _, _, files = run_analysis(tmp_path, [("e.jsonl", jl)], extra_rule_yaml=[MAC_RULE])
    assert "macOS Rule On Mshta" in _titles(files)                # platform unknown: nothing is hidden
    assert json.loads(files["report.json"])["summary"]["data_platforms"] == []
    from sigmalens.engine import rules as R
    assert R.platforms_for(["evtx", "auditd"]) == {"windows", "linux"} and R.platforms_for(["evtx", "json"]) == set()
