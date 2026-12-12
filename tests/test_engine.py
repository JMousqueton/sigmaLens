import os
import sqlite3
import time
from datetime import UTC

import pytest
from sample_evtx_helper import sample_evtx_path

from sigmalens.engine import rules as R
from sigmalens.engine.run import run_rules
from sigmalens.engine.sandbox import ReadOnlyDB, SandboxError
from sigmalens.ingest.loader import Loader

HERE = os.path.dirname(__file__)


@pytest.fixture(scope="module")
def evtx_db(tmp_path_factory):
    p = str(tmp_path_factory.mktemp("db") / "e.sqlite")
    ld = Loader(p, 10**6)
    ld.load_file(sample_evtx_path())
    ld.close()
    return p


def load():
    b = R.make_backend()
    return R.load_dir(os.path.join(HERE, "rules"), b)


def test_rules_convert():
    rules, skipped = load()
    assert len(rules) == 3 and not skipped
    r = next(x for x in rules if "JavaScript" in x.title)
    assert r.sql and "T1218.005" in r.techniques and "stealth" in r.tactics


def test_end_to_end_detection(evtx_db):
    rules, _ = load()
    dets, stats = run_rules(evtx_db, rules, workers=2)
    assert stats.rules_evaluated == 3 and stats.rules_errored == 0
    # The two SigmaHQ rules must NOT fire here (benign .hta launch): checks for false positives.
    assert [d.rule.title for d in dets] == ["Mshta Executing HTA From Browser Cache (SigmaLens test rule)"]
    assert stats.rules_not_applicable >= 1  # OriginalFileName absent in this 2019 sample
    d = dets[0]
    assert d.count == 1 and d.first_seen and d.last_seen >= d.first_seen
    assert d.first_seen.startswith("2019-06-15")
    assert d.events and "CommandLine" in d.events[0]


def test_event_modes(evtx_db):
    rules, _ = load()
    none, _ = run_rules(evtx_db, rules, events_mode="none")
    red, _ = run_rules(evtx_db, rules, events_mode="redacted")
    full, _ = run_rules(evtx_db, rules, events_mode="full", max_events=1)
    assert none and none[0].events == []
    assert red[0].events[0]["CommandLine"] == "[redacted]" and red[0].events[0]["EventID"] == "1"
    assert len(full[0].events) == 1


def test_case_insensitive_equality(evtx_db):
    db = ReadOnlyDB(evtx_db)
    assert db.query("SELECT count(*) FROM logs WHERE Computer='iewin7'", 5)[0][0] > 0


@pytest.mark.parametrize("sql", [
    "DROP TABLE logs", "DELETE FROM logs", "INSERT INTO logs(row_id) VALUES (1)",
    "ATTACH DATABASE '/tmp/x' AS x", "PRAGMA table_info(logs)", "SELECT load_extension('x')",
    "SELECT * FROM sqlite_master", "SELECT readfile('/etc/passwd')", "SELECT 1; DROP TABLE logs",
    "UPDATE logs SET Image='x'", "CREATE TABLE t(a)", "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c) SELECT count(*) FROM c",
])
def test_sandbox_blocks(evtx_db, sql):
    db = ReadOnlyDB(evtx_db)
    with pytest.raises((SandboxError, Exception)) as e:
        db.query(sql, 2)
    assert isinstance(e.value, (SandboxError, sqlite3.Error, ValueError))
    n = sqlite3.connect(evtx_db).execute("select count(*) from logs").fetchone()[0]
    assert n > 0


def test_query_timeout(tmp_path):
    p = str(tmp_path / "big.sqlite")
    c = sqlite3.connect(p)
    c.execute("create table logs(row_id integer primary key, Image text)")
    c.executemany("insert into logs(Image) values (?)", [("a",)] * 300)
    c.commit()
    c.close()
    db = ReadOnlyDB(p)
    t = time.monotonic()
    with pytest.raises(SandboxError):
        db.query("SELECT count(*) FROM logs a, logs b, logs c, logs d, logs e, logs f, logs g, logs h WHERE a.row_id+b.row_id+c.row_id+d.row_id+e.row_id+f.row_id+g.row_id+h.row_id < 0", 0.5)
    assert time.monotonic() - t < 5


def test_redos_regex_bounded(evtx_db):
    db = ReadOnlyDB(evtx_db)
    t = time.monotonic()
    db.query("SELECT count(*) FROM logs WHERE CommandLine REGEXP '(a+)+$'", 30)
    db.query("SELECT count(*) FROM logs WHERE 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!' REGEXP '(a+)+$'", 30)
    assert time.monotonic() - t < 20


def test_malicious_yaml_rules():
    b = R.make_backend()
    bad = [
        "title: x\nid: !!python/object/apply:os.system ['id']\n",
        "a: &a [*a]\n",
        "title: " + "x" * 300_000,
        "{{{{",
        "title: t\nlogsource: {category: process_creation, product: windows}\ndetection: {selection: {Image|re: '(a'}, condition: selection}\n",
    ]
    for t in bad:
        rules, skipped = R.load_rule_text(t, b, "bad.yml")
        assert not rules and skipped


def test_missing_column_is_not_applicable(evtx_db, tmp_path):
    rules, _ = R.load_rule_text(
        "title: t\nid: 11111111-1111-1111-1111-111111111111\nlevel: low\n"
        "logsource: {category: x}\ndetection: {s: {NoSuchField: a}, condition: s}\n", R.make_backend(("none",)), "m.yml")
    dets, stats = run_rules(evtx_db, rules)
    assert not dets and stats.rules_not_applicable == 1


def test_select_filters():
    rules, _ = load()
    assert R.select(rules, min_level="critical") == []
    assert len(R.select(rules, min_level="low")) == len(rules)
    assert R.select(rules, exclude_ids={rules[0].id})[0].id != rules[0].id


def test_ruleset_hash_and_register(tmp_path):
    from datetime import datetime

    from sigmalens.clock import FakeClock
    from sigmalens.engine.rulesets import hash_dir, register
    from sigmalens.store import Store
    d = os.path.join(HERE, "rules")
    h1, n = hash_dir(d)
    assert n == 3 and h1 == hash_dir(d)[0]
    st = Store(str(tmp_path / "m.sqlite"))
    rid = register(st, FakeClock(datetime(2026, 1, 1, tzinfo=UTC)), "test", "local", "v1", d)
    assert st.one("select hash, rule_count from rulesets where id=?", (rid,))["rule_count"] == 3


def test_facets_survive_rules_with_multiple_queries(evtx_db):
    """Regression: a variable reuse made facets vanish from the second SQL query of a rule onward."""
    rules, _ = load()
    base = next(r for r in rules if "HTA" in r.title)
    from dataclasses import replace
    doubled = replace(base, sql=[base.sql[0], base.sql[0]])
    one, _ = run_rules(evtx_db, [base])
    two, _ = run_rules(evtx_db, [doubled])
    assert one[0].facets["hosts"] and two[0].count == 2 * one[0].count
    assert two[0].facets["hosts"] == {k: 2 * v for k, v in one[0].facets["hosts"].items()}
    assert two[0].timeline == {k: 2 * v for k, v in one[0].timeline.items()}


KEYWORD_RULE = """title: Keyword Rule
id: 44444444-4444-4444-8444-444444444444
level: high
logsource: {category: process_creation, product: windows}
detection:
  keywords:
    - 'EvilStringXyz'
  condition: keywords
"""


def test_keyword_rules_need_and_use_fulltext(tmp_path):
    import json as _json
    b = R.make_backend(("none",))
    rules, skipped = R.load_rule_text(KEYWORD_RULE, b, "k.yml")
    assert rules and not skipped and R.FULLTEXT in rules[0].sql[0]
    # without the fulltext field the backend still refuses, with an actionable reason
    _, sk = R.load_rule_text(KEYWORD_RULE, R.make_backend(("none",), fulltext_field=None), "k.yml")
    assert sk and "fulltext_field" in sk[0].reason
    ev = tmp_path / "e.jsonl"
    ev.write_text("\n".join(_json.dumps(e) for e in (
        {"Image": "C:\\a\\b.exe", "CommandLine": "run evilstringxyz now", "Computer": "H1"},     # case-insensitive hit
        {"Image": "C:\\a\\c.exe", "CommandLine": "benign", "Computer": "H2"},
        {"_sl_fulltext": "EvilStringXyz", "Image": "spoof", "CommandLine": "benign"},           # hostile field name
    )) + "\n")
    db = str(tmp_path / "e.sqlite")
    ld = Loader(db, 100, fulltext=True)
    ld.load_file(str(ev))
    ld.close()
    dets, stats = run_rules(db, rules)
    assert len(dets) == 1 and dets[0].count == 1 and stats.rules_errored == 0
    assert dets[0].facets["hosts"] == {"H1": 1}
    assert all(not k.startswith("_sl_") for k in dets[0].events[0])        # internal column never leaks into reports
    assert dets[0].events[0]["CommandLine"] == "run evilstringxyz now"


def test_rule_size_limits_differ_for_uploads_and_rulesets(tmp_path):
    big = "title: Big\nid: 55555555-5555-4555-8555-555555555555\nlevel: low\nlogsource: {category: x}\ndetection:\n  s:\n    A|contains:\n" \
          + "".join(f"      - 'value{i:06d}'\n" for i in range(20000)) + "  condition: s\n"
    assert 256 * 1024 < len(big) < 2 * 1024 * 1024
    b = R.make_backend(("none",))
    assert R.load_rule_text(big, b, "big.yml")[1][0].reason == "rule file too large"          # upload limit
    (tmp_path / "big.yml").write_text(big)
    rules, skipped = R.load_dir(str(tmp_path), b)
    assert len(rules) == 1 and not skipped                                                      # ruleset limit


def test_same_absent_field_with_different_case_does_not_crash(evtx_db, tmp_path):
    """Regression (found with the real SigmaHQ ruleset): rules spell an absent field 'Path' and 'path'."""
    import shutil
    db = str(tmp_path / "copy.sqlite")
    shutil.copy(evtx_db, db)
    def rule(i, field):
        return (f"title: R{i}\nid: 6666666{i}-6666-4666-8666-666666666666\nlevel: low\nlogsource: {{category: x}}\n"
                f"detection: {{s: {{{field}: a}}, condition: s}}\n")
    rules = []
    for i, f in enumerate(("Path", "path", "PATH", "NoSuch")):
        r, _ = R.load_rule_text(rule(i, f), R.make_backend(("none",)), f"r{i}.yml")
        rules += r
    dets, stats = run_rules(db, rules)
    assert not dets and stats.rules_errored == 0 and stats.rules_not_applicable == 4


ZEEK_NOT_RULE = """title: Zeek Style Negation
id: 77777777-7777-4777-8777-777777777777
level: high
logsource: {product: zeek, service: rdp}
detection:
  selection:
    id.orig_h|cidr: ['10.0.0.0/8', '192.168.0.0/16']
  condition: not selection
"""
MIXED_RULE = """title: Present Or Absent Field
id: 88888888-8888-4888-8888-888888888888
level: medium
logsource: {category: x}
detection:
  a: {Computer: IEWIN7}
  b: {SomeFieldFromOtherVersion: x}
  condition: a or b
"""


def test_rule_for_another_log_source_never_matches_everything(evtx_db):
    """Regression (found with the real ruleset): 'not selection' on an absent field matched every event."""
    b = R.make_backend(("none",))
    zeek, _ = R.load_rule_text(ZEEK_NOT_RULE, b, "z.yml")
    assert zeek[0].fields == ["id.orig_h"]
    dets, stats = run_rules(evtx_db, zeek)
    assert dets == [] and stats.rules_skipped_other_source == 1 and stats.rules_not_applicable == 1
    assert stats.rules_evaluated == 0


def test_rule_with_some_present_fields_still_evaluates_with_null_padding(evtx_db):
    mixed, _ = R.load_rule_text(MIXED_RULE, R.make_backend(("none",)), "m.yml")
    assert mixed[0].fields == ["Computer", "SomeFieldFromOtherVersion"]
    dets, stats = run_rules(evtx_db, mixed)
    assert len(dets) == 1 and dets[0].count == 3 and stats.rules_skipped_other_source == 0
    assert stats.rules_not_applicable == 1          # it needed a padded column, and says so


def test_keyword_only_rules_are_always_applicable(tmp_path):
    rules, _ = R.load_rule_text(KEYWORD_RULE, R.make_backend(("none",)), "k.yml")
    assert rules[0].fields == []


def test_large_hash_list_rule_runs(evtx_db):
    """Regression: a real SigmaHQ rule produces a ~360 KB query; the sandbox must accept it."""
    hashes = "\n".join(f"      - 'SHA256={i:064x}'" for i in range(5000))
    text = ("title: Big Hash List\nid: 99999999-9999-4999-8999-999999999999\nlevel: low\n"
            "logsource: {category: x}\ndetection:\n  s:\n    Hashes|contains:\n" + hashes + "\n  condition: s\n")
    rules, _ = R.load_rule_text(text, R.make_backend(("none",)), "big.yml", max_bytes=2_000_000)
    assert len(rules[0].sql[0]) > 200_000
    dets, stats = run_rules(evtx_db, rules)
    assert stats.rules_errored == 0


def test_merged_rulesets_keep_each_rule_id_once(tmp_path):
    from datetime import datetime

    from sigmalens.clock import FakeClock
    from sigmalens.engine.rulesets import merged, register
    from sigmalens.store import Store
    rule = "title: {t}\nid: {i}\nlogsource:\n  product: windows\ndetection:\n  s:\n    A: 1\n  condition: s\n"
    ids = ["11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222", "33333333-3333-4333-8333-333333333333"]
    for name, picked in (("sigmahq", ids[:2]), ("hayabusa", ids[1:])):
        d = tmp_path / name
        d.mkdir()
        for i in picked:
            (d / f"{i[:4]}.yml").write_text(rule.format(t=i[:4], i=i))
    st, clk = Store(str(tmp_path / "m.sqlite")), FakeClock(datetime(2026, 1, 1, tzinfo=UTC))
    for name in ("sigmahq", "hayabusa"):
        register(st, clk, name, "x", "v1", str(tmp_path / name))
    rs = merged(st, str(tmp_path / "out"))
    assert rs and rs["rule_count"] == 3 and len(os.listdir(rs["path"])) == 3   # 4 files, one shared id
    assert "sigmahq" in rs["version"] and "hayabusa" in rs["version"]


def test_process_creation_rules_also_match_security_4688_and_provider_name_exists(tmp_path):
    import sqlite3

    from sigmalens.engine.run import run_rules
    from sigmalens.ingest.flatten import flatten
    ev = {"Event": {"System": {"Provider": {"#attributes": {"Name": "Microsoft-Windows-Eventlog"}}, "EventID": 1102, "Channel": "Security"}}}
    assert flatten(ev)["Provider_Name"] == "Microsoft-Windows-Eventlog"
    rule = ("title: whoami\nid: 44444444-4444-4444-8444-444444444444\nlevel: high\nlogsource:\n  category: process_creation\n  product: windows\n"
            "detection:\n  s:\n    Image|endswith: '\\\\whoami.exe'\n    CommandLine|contains: ' /all'\n  condition: s\n")
    be = R.make_backend()
    rules, _ = R.load_rule_text(rule, be, "w.yml")
    assert len(rules[0].sql) == 2 and "4688" in rules[0].sql[1] and "NewProcessName" in rules[0].sql[1]
    db = str(tmp_path / "e.sqlite")
    con = sqlite3.connect(db)
    con.execute('CREATE TABLE logs (EventID TEXT COLLATE NOCASE, Channel TEXT COLLATE NOCASE, NewProcessName TEXT COLLATE NOCASE, CommandLine TEXT COLLATE NOCASE, _sl_fulltext TEXT)')
    con.execute("INSERT INTO logs VALUES ('4688','Security','C:\\Windows\\System32\\whoami.exe','whoami /all','')")
    con.commit()
    con.close()
    dets, _ = run_rules(db, rules)
    assert [d.count for d in dets] == [1]


def test_legacy_count_condition_becomes_a_correlation_and_same_title_rules_merge_once(tmp_path):
    from datetime import datetime

    from sigmalens.clock import FakeClock
    from sigmalens.engine.rulesets import merged, register
    from sigmalens.store import Store
    old = ("title: Failed logons from one host\nid: 55555555-5555-4555-8555-555555555555\nlevel: medium\nlogsource:\n  product: windows\n  service: security\n"
           "detection:\n  sel:\n    EventID: 4625\n  timeframe: 5m\n  condition: sel | count(TargetUserName) by IpAddress > 3\n")
    rules, skipped = R.load_rule_text(old, R.make_backend(), "old.yml")
    assert not skipped and [r.kind for r in rules] == ["correlation"] and rules[0].title == "Failed logons from one host"
    assert R.finish_correlation(rules[0], R.DEFAULT_PIPELINES, "SystemTime") is None and "5" in rules[0].sql[0] or "300" in rules[0].sql[0]
    _, skipped = R.load_rule_text(old.replace("> 3", "< 3"), R.make_backend(), "lt.yml")
    assert skipped   # "fewer than N" cannot be expressed as a correlation: still skipped, with a reason
    one = "title: Same thing\nid: {i}\nlogsource:\n  product: windows\n  category: process_creation\ndetection:\n  s:\n    A: 1\n  condition: s\n"
    for name, i in (("sigmahq", "11111111-1111-4111-8111-111111111111"), ("hayabusa", "22222222-2222-4222-8222-222222222222")):
        d = tmp_path / name
        d.mkdir()
        (d / "r.yml").write_text(one.format(i=i))
    st, clk = Store(str(tmp_path / "m.sqlite")), FakeClock(datetime(2026, 1, 1, tzinfo=UTC))
    for name in ("sigmahq", "hayabusa"):
        register(st, clk, name, "x", "v1", str(tmp_path / name))
    assert merged(st, str(tmp_path / "out"))["rule_count"] == 1   # different ids, same title and log source
