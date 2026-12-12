import json
import os

import jsonschema
import pytest

from sigmalens import demo
from tests.test_report import SCHEMA, T0, run_analysis

pw = pytest.importorskip("playwright.sync_api")
SHOTS = os.environ.get("SL_SHOTS", "")  # set to a directory to keep screenshots


@pytest.fixture(scope="module")
def demo_report(tmp_path_factory):
    d = tmp_path_factory.mktemp("demo")
    rules = d / "rules"
    demo.write_rules(str(rules))
    from sigmalens.analyze import Options, make_analysis
    from sigmalens.clock import FakeClock
    from sigmalens.config import Settings
    from sigmalens.engine.rulesets import hash_dir
    from sigmalens.lifecycle import Lifecycle
    from sigmalens.store import Store
    s = Settings(data_dir=str(d / "data"))
    lc = Lifecycle(s, Store(os.path.join(str(d), "m.sqlite")), FakeClock(T0), sleep=lambda _: None)
    os.makedirs(s.data_dir, exist_ok=True)
    sid = lc.create_session()
    up = os.path.join(lc.session_dir(sid), "demo.jsonl")
    open(up, "wb").write(demo.events_jsonl())
    h, n = hash_dir(str(rules))
    rid = lc.run(sid, make_analysis(s, [(up, "demo-events.jsonl")], {"name": "demo", "version": "1", "hash": h, "rule_count": n},
                                    str(rules), Options(workers=2)))
    row = lc.store.one("select storage_path from reports where id=?", (rid,))
    return os.path.join(row["storage_path"], "report.html"), os.path.join(row["storage_path"], "report.json")


@pytest.fixture(scope="module")
def browser():
    with pw.sync_playwright() as p:
        b = p.chromium.launch()
        yield b
        b.close()


def open_page(browser, path, **ctx):
    c = browser.new_context(accept_downloads=True, **ctx)
    reqs, errs = [], []
    page = c.new_page()
    page.on("request", lambda r: reqs.append(r.url))
    page.on("pageerror", lambda e: errs.append(str(e)))
    page.on("console", lambda m: errs.append(m.text) if m.type == "error" else None)
    page.goto("file://" + path)
    page.wait_for_selector("html[data-ready='1']")
    return c, page, reqs, errs


def test_report_renders_offline_no_errors_and_screenshots(browser, demo_report):
    html, _ = demo_report
    for scheme in ("light", "dark"):
        for name, vp in (("desktop", {"width": 1440, "height": 900}), ("mobile", {"width": 390, "height": 844})):
            c, page, reqs, errs = open_page(browser, html, color_scheme=scheme, viewport=vp)
            assert errs == [], errs
            assert all(u.startswith("file://") or u.startswith("blob:") or u.startswith("data:") for u in reqs), reqs
            assert page.locator(".cell.hit").count() > 10
            assert page.locator("#dtable tbody tr.row").count() == 24
            if SHOTS:
                os.makedirs(SHOTS, exist_ok=True)
                page.screenshot(path=os.path.join(SHOTS, f"{name}-{scheme}.png"), full_page=True)
            c.close()


def test_network_blocked_context_still_works(browser, demo_report):
    html, _ = demo_report
    c = browser.new_context()
    c.route("http://**", lambda r: r.abort())
    c.route("https://**", lambda r: r.abort())
    page = c.new_page()
    page.goto("file://" + html)
    page.wait_for_selector("html[data-ready='1']")
    assert page.locator(".cell.hit").count() > 10
    c.close()


def test_json_download_matches_schema_and_embedded_data(browser, demo_report):
    html, js = demo_report
    c, page, _, _ = open_page(browser, html)
    with page.expect_download() as d:
        page.click("#dl-json")
    got = json.load(open(d.value.path()))
    jsonschema.validate(got, SCHEMA)
    assert d.value.suggested_filename == f"sigmalens-report-{got['metadata']['report_id']}.json"
    assert got == json.load(open(js))
    page.click("summary:has-text('More downloads')")
    with page.expect_download() as d2:
        page.click("#dl-json-lite")
    lite = json.load(open(d2.value.path()))
    jsonschema.validate(lite, SCHEMA)
    assert all(x["events"] is None for x in lite["detections"])
    c.close()


def test_map_interactions(browser, demo_report):
    html, _ = demo_report
    c, page, _, _ = open_page(browser, html, viewport={"width": 1440, "height": 900})
    # click a technique cell filters the table
    page.click("button.cell[aria-label^='T1003.001']")
    assert page.locator("#dtable tbody tr.row").count() == 2
    page.click("button.cell[aria-label^='T1003.001']")
    assert page.locator("#dtable tbody tr.row").count() == 24
    # tooltip on hover
    page.hover("button.cell.hit >> nth=0")
    assert page.locator("#tip").is_visible()
    # search dims non-matches
    page.fill("#mapq", "T1003")
    assert page.locator(".cell.dim").count() > 100
    page.fill("#mapq", "")
    # only triggered hides muted cells
    total = page.locator(".cell").count()
    page.check("#only")
    assert page.locator(".cell").count() < total
    assert page.locator(".cell:not(.hit)").count() == 0 or page.locator(".cell.sub:not(.hit)").count() == 0
    # severity filter
    page.uncheck("#only")
    page.click("#sevchips button:has-text('critical')")
    assert page.locator("#dtable tbody tr.row").count() == 21
    # keyboard: cells are buttons
    assert page.locator("button.cell").first.evaluate("e => e.tagName") == "BUTTON"
    # exports run without error
    with page.expect_download() as d:
        page.click("summary:has-text('More downloads')")
        page.click("#dl-svg")
    assert d.value.suggested_filename.endswith(".svg") and "<svg" in open(d.value.path()).read()
    with page.expect_download() as d:
        page.click("summary:has-text('More downloads')") if not page.locator("#dl-png").is_visible() else None
        page.click("#dl-png")
    assert open(d.value.path(), "rb").read(4) == b"\x89PNG"
    c.close()


def test_timeline_brush_filters_table(browser, demo_report):
    html, _ = demo_report
    c, page, _, _ = open_page(browser, html, viewport={"width": 1440, "height": 900})
    page.locator("#tl").scroll_into_view_if_needed()
    box = page.locator("#tl").bounding_box()
    page.mouse.move(box["x"] + box["width"] * 0.3, box["y"] + box["height"] * 0.5)
    page.mouse.down()
    page.mouse.move(box["x"] + box["width"] * 0.5, box["y"] + box["height"] * 0.5, steps=5)
    page.mouse.up()
    n = page.locator("#dtable tbody tr.row").count()
    assert 0 < n < 24
    assert not page.locator("#tl-reset").is_hidden()
    page.click("#tl-reset")
    assert page.locator("#dtable tbody tr.row").count() == 24
    c.close()


def test_xss_payloads_render_inert(tmp_path, browser):
    payload = '<img src=x onerror="window.__pwned=1"></script><script>window.__pwned=1</script>'
    evil = {"Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": 1, "Computer": payload,
            "SystemTime": "2026-12-01T10:00:00.000Z", "User": payload, "Image": "C:\\x\\" + payload + ".exe",
            "CommandLine": "llxss " + payload, "ParentImage": payload}
    rule = ("title: " + payload.replace('"', "'").replace(":", "") + "\nid: 22222222-2222-4222-8222-222222222222\n"
            "level: critical\nlogsource: {category: process_creation, product: windows}\n"
            "detection: {s: {CommandLine|contains: llxss}, condition: s}\ntags: [attack.t1059]\n")
    # rule titles are untrusted too; YAML needs the title quoted
    rule = rule.replace(rule.split("\n")[0], "title: " + json.dumps(payload))
    s, row, files = run_analysis(tmp_path, [("x.jsonl", (json.dumps(evil) + "\n").encode())], extra_rule_yaml=[rule])
    rep = json.loads(files["report.json"])
    assert any(e["User"] == payload for d in rep["detections"] for e in d["events"])
    path = os.path.join(row["storage_path"], "report.html")
    c, page, reqs, errs = open_page(browser, path)
    dialogs = []
    page.on("dialog", lambda d: dialogs.append(d))
    page.click("#dtable tbody tr.row >> nth=0")  # expand the detail with hostile fields
    page.wait_for_selector("tr.detail")
    assert page.evaluate("window.__pwned") is None
    assert page.locator("tr.detail img, tr.detail script, #dtable img, #dtable script").count() == 0
    assert page.locator("img[src='x']").count() == 0 and not dialogs
    assert "onerror" in page.locator("tr.detail").inner_text()          # visible as text
    assert page.locator("script").count() == 3                          # only the three we ship
    c.close()
