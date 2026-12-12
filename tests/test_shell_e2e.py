"""Drives the real app shell in Chromium against a live server and worker."""
import os
import socket
import threading
import time

import pytest

from sigmalens import demo
from sigmalens.api import create_app
from sigmalens.config import Settings
from sigmalens.crypto import generate_master_key
from sigmalens.engine.rulesets import register as register_ruleset
from sigmalens.worker import run_one

pw = pytest.importorskip("playwright.sync_api")
LIVE_DIR = [""]
SHOTS = os.environ.get("SL_SHOTS", "")
ADMIN = "admin@example.org"


def email_login(page, url, email=ADMIN):
    """Email-code sign-in through the real form; the dev mail backend writes only the code."""
    page.goto(url)
    page.fill("input[name=email]", email); page.click("button:has-text('Email me a sign-in code')")
    page.wait_for_selector("input[name=code]:visible")
    import json
    code = json.loads(open(os.path.join(LIVE_DIR[0], "dev-outbox.jsonl")).read().splitlines()[-1])["code"]
    page.fill("input[name=code]", code)   # 8 digits submit by themselves


@pytest.fixture(scope="module")
def live(tmp_path_factory):
    import uvicorn
    d = tmp_path_factory.mktemp("live")
    LIVE_DIR[0] = str(d)
    sock = socket.socket(); sock.bind(("127.0.0.1", 0)); port = sock.getsockname()[1]; sock.close()
    s = Settings(background=False, data_dir=str(d), secure_cookies=False, master_key=generate_master_key(), identity_key="e2e-identity-key", email_salt="e2e-email-salt-0123456789",
                 admin_emails=(ADMIN,), mail_backend="dev", code_limit=100, public_url=f"http://localhost:{port}",
                 max_chunk_bytes=200_000)
    app = create_app(s)
    rules = os.path.join(str(d), "rulesets", "demo")
    demo.write_rules(rules)
    register_ruleset(app.state.ctx.store, app.state.ctx.clock, "demo", "bundled-demo", "1", rules)
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    t = threading.Thread(target=server.run, daemon=True); t.start()
    stop = threading.Event()
    ctx = app.state.ctx

    def loop():
        while not stop.is_set():
            if not run_one(ctx.s, ctx.store, ctx.clock, ctx.lc, ctx.jobs):
                time.sleep(0.2)
    w = threading.Thread(target=loop, daemon=True); w.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.1)
    events = d / "events.jsonl"
    events.write_bytes(demo.events_jsonl())
    yield {"url": f"http://localhost:{port}", "dir": str(d), "s": s, "ctx": ctx, "events": str(events)}
    stop.set(); server.should_exit = True; t.join(5)


@pytest.fixture(scope="module")
def browser():
    with pw.sync_playwright() as p:
        b = p.chromium.launch()
        yield b
        b.close()


def test_login_upload_analyse_view_delete(live, browser):
    ctx_b = browser.new_context(viewport={"width": 1280, "height": 900})
    page = ctx_b.new_page()
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.goto(live["url"])
    # a wrong code gives one generic error, then the right code signs in
    page.fill("input[name=email]", ADMIN); page.click("button:has-text('Email me a sign-in code')")
    page.wait_for_selector("input[name=code]:visible")
    page.fill("input[name=code]", "00000000")   # 8 digits submit by themselves
    page.wait_for_selector("p.err:has-text('Invalid or expired code')")
    import json
    code = json.loads(open(os.path.join(live["dir"], "dev-outbox.jsonl")).read().splitlines()[-1])["code"]
    page.fill("input[name=code]", code)   # 8 digits submit by themselves
    page.wait_for_selector("h1:has-text('Analyse logs')")
    assert "erased when the analysis ends" in page.inner_text("main")
    # chunked upload through the drop zone's file input
    page.set_input_files(".drop input[type=file]", live["events"])
    page.wait_for_selector(".file:has-text('jsonl')", timeout=20000)
    assert "events" in page.inner_text(".files") or "~" in page.inner_text("main")
    if SHOTS:
        os.makedirs(SHOTS, exist_ok=True)
        page.screenshot(path=os.path.join(SHOTS, "shell-analyse.png"), full_page=True)
    page.click("button:has-text('Start analysis')")
    page.wait_for_selector("a:has-text('Open the report')", timeout=60000)
    assert "erased from the server" in page.inner_text("main")
    # nothing left on disk for that session
    assert os.listdir(live["s"].sessions_dir) == []
    page.click("a:has-text('Open the report')")
    page.wait_for_selector("iframe.rep")
    assert "Deleted on" in page.locator(".chip", has_text="Deleted on").inner_text()
    assert page.get_attribute("iframe.rep", "sandbox") == "allow-scripts allow-downloads"
    frame = page.frame_locator("iframe.rep")
    frame.locator("html[data-ready='1']").wait_for(timeout=15000)
    assert frame.locator("#dtable tbody tr.row").count() == 24
    assert frame.locator(".cell.hit").count() > 10
    if SHOTS:
        page.screenshot(path=os.path.join(SHOTS, "shell-report.png"))
    # reports list shows the expiry and the delete action
    page.click("nav.main a:has-text('Reports')")
    page.wait_for_selector("table")
    assert "days left" in page.inner_text("table") and "Ready" in page.inner_text("table")
    if SHOTS:
        page.screenshot(path=os.path.join(SHOTS, "shell-reports.png"))
    page.once("dialog", lambda d: d.accept())
    page.click("button:has-text('Delete')")
    page.wait_for_selector(".empty:has-text('No reports yet')")
    # the single expected console error is the 401 from the deliberate wrong code above
    assert [e for e in errors if "favicon" not in e] == ["Failed to load resource: the server responded with a status of 401 (Unauthorized)"], errors
    ctx_b.close()


def test_cancel_button_purges(live, browser):
    c = browser.new_context(); page = c.new_page()
    email_login(page, live["url"])
    page.wait_for_selector("h1:has-text('Analyse logs')")
    page.set_input_files(".drop input[type=file]", live["events"])
    page.wait_for_selector(".file:has-text('jsonl')", timeout=20000)
    assert len(os.listdir(live["s"].sessions_dir)) == 1          # data is on disk before analysis
    page.click("button:has-text('Start analysis')")
    page.click("button:has-text('Cancel and erase')")
    deadline = time.time() + 30
    while time.time() < deadline and os.listdir(live["s"].sessions_dir):
        time.sleep(0.2)
    assert os.listdir(live["s"].sessions_dir) == []
    c.close()


def test_unauthenticated_user_sees_only_login(live, browser):
    c = browser.new_context(); page = c.new_page()
    page.goto(live["url"] + "/#/reports")
    page.wait_for_selector("h2:has-text('Sign in')")
    assert page.locator("nav.main a").count() == 0
    c.close()


def test_passkey_enrol_and_sign_in_without_typing_anything(live, browser):
    """Chromium's virtual authenticator stands in for a platform passkey (resident key, user verification)."""
    c = browser.new_context(); page = c.new_page()
    cdp = c.new_cdp_session(page)
    cdp.send("WebAuthn.enable")
    cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {"protocol": "ctap2", "transport": "internal", "hasResidentKey": True,
             "hasUserVerification": True, "isUserVerified": True, "automaticPresenceSimulation": True}})
    page.goto(live["url"])
    page.wait_for_selector("h2:has-text('Sign in')")
    assert page.locator("#pk-login").count() == 0                      # a new visitor sees no passkey option
    email_login(page, live["url"])
    page.wait_for_selector("h1:has-text('Analyse logs')")
    page.wait_for_selector(".tip:has-text('add a passkey')")           # nudged because none exists yet
    page.click("nav.main a:has-text('Account')")
    page.wait_for_selector("button:has-text('Add a passkey')")
    page.fill(".card:has-text('Passkeys') form input", "Test laptop"); page.click("button:has-text('Add a passkey')")
    page.wait_for_selector(".nm:has-text('Test laptop')")
    page.click("button:has-text('Sign out')")
    page.wait_for_selector("h2:has-text('Sign in')")
    page.click("#pk-login")                                            # no email, no code
    page.wait_for_selector("h1:has-text('Analyse logs')")              # signed in with no typing
    page.click("nav.main a:has-text('Account')")
    page.wait_for_selector(".nm:has-text('Test laptop')")
    page.click("nav.main a:has-text('Analyse')")
    page.wait_for_selector("h1:has-text('Analyse logs')")
    assert page.locator(".tip").count() == 0                           # banner gone: a passkey exists
    # removing it works, and a second sign-in with the same credential then fails
    page.click("nav.main a:has-text('Account')")
    page.once("dialog", lambda d: d.accept())
    page.click("button:has-text('Remove')")
    page.wait_for_selector("button:has-text('Add a passkey')")
    page.click("button:has-text('Sign out')")
    page.wait_for_selector("h2:has-text('Sign in')")
    assert page.locator("#pk-login").count() == 0                      # last passkey removed: option disappears
    c.close()


def test_write_own_rule_check_save_switch_dataset_and_run_it(live, browser):
    c = browser.new_context(viewport={"width": 1280, "height": 900}); page = c.new_page()
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    email_login(page, live["url"])
    page.wait_for_selector("h1:has-text('Analyse logs')")
    page.click("nav.main a:has-text('Rules')")
    page.click(".seg button:has-text('My rules')")
    page.wait_for_selector(".empty:has-text('not written any rule')")
    page.click("a:has-text('Write your first rule')")
    page.fill("input[placeholder='Suspicious mshta launch']", "E2E mshta rule")
    page.fill("label:has-text('Category') input", "")                        # product only: no sysmon channel conditions
    page.fill("textarea[aria-label=Values]", "\\mshta.exe")
    page.click("button:has-text('Check rule')")
    page.wait_for_selector(".notice.ok:has-text('The rule is valid')")
    sample = page.locator("textarea[placeholder^='Optional: paste']")
    assert '"Image"' in sample.input_value()                                    # template built from the rule's fields
    sample.fill('[{"Image": "C:\\\\Windows\\\\System32\\\\mshta.exe"}, {"Image": "C:\\\\Windows\\\\notepad.exe"}]')
    page.click("button:has-text('Check rule')")
    page.wait_for_selector(".notice:has-text('Matched 1 of 2 sample events')")
    page.click("button:has-text('Save rule')")
    page.wait_for_selector("tbody tr:has-text('E2E mshta rule')")               # back in the catalogue, on My rules
    assert "Mine" in page.inner_text("tbody tr:has-text('E2E mshta rule')")
    page.click(".seg button:has-text('Latest SigmaHQ')")
    page.wait_for_selector("tbody tr:has-text('E2E mshta rule')", state="detached")
    page.wait_for_selector("tbody tr >> nth=11")
    assert "E2E mshta rule" not in page.inner_text("main")                      # the dataset switch separates them
    page.click(".seg button:has-text('All')")
    page.fill("input[type=search]", "E2E mshta")
    page.wait_for_selector("tbody tr:has-text('E2E mshta rule')")
    # run an analysis with only my rules
    page.click("nav.main a:has-text('Analyse')")
    page.wait_for_selector("h1:has-text('Analyse logs')")
    page.click("details.opts summary")
    page.select_option("details.opts select >> nth=0", label="My rules only (1)")
    page.set_input_files(".drop input[type=file]", live["events"])
    page.wait_for_selector(".file:has-text('jsonl')", timeout=20000)
    page.click("button:has-text('Start analysis')")
    page.wait_for_selector("a:has-text('Open the report')", timeout=60000)
    row = live["ctx"].store.one("SELECT summary FROM reports ORDER BY created_at DESC LIMIT 1")
    import json as _json
    assert _json.loads(row["summary"])["detections"] >= 1                       # the personal rule found the mshta events
    assert os.listdir(live["s"].sessions_dir) == []
    assert errors == []
    c.close()


def test_pages_with_optional_blocks_never_show_the_word_null(live, browser):
    c = browser.new_context(viewport={"width": 1280, "height": 900}); page = c.new_page()
    email_login(page, live["url"])
    page.wait_for_selector("h1:has-text('Analyse logs')")
    for route, marker in (("#/account", "h2:has-text('Email notifications')"), ("#/", "h1:has-text('Analyse logs')"), ("#/reports", "h1:has-text('Reports')"),
                          ("#/rules", "h1:has-text('Rule catalogue')")):
        page.goto(live["url"] + "/" + route)
        page.wait_for_selector(marker)
        assert "null" not in page.inner_text("main").lower().split(), route
    page.goto(live["url"] + "/#/account")
    page.wait_for_selector("h2:has-text('Email notifications')")
    assert page.locator("h2:has-text('API tokens')").count() == 0                  # tokens are off by default, so no such card
    c.close()
