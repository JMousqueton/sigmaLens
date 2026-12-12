import io
import json
import os
import shutil
import tarfile

import pytest
from fastapi.testclient import TestClient
from sample_evtx_helper import sample_evtx

from sigmalens.api import create_app
from sigmalens.config import Settings
from sigmalens.worker import run_one

HERE = os.path.dirname(__file__)
ADMIN = "admin@example.org"
IDKEY = "test-identity-key-pinned"
SALT = "test-email-salt-0123456789"


def outbox_code(s) -> str:
    """The dev mail backend writes only the code, never the address."""
    lines = open(os.path.join(s.data_dir, "dev-outbox.jsonl")).read().splitlines()
    return json.loads(lines[-1])["code"]


def make(tmp_path, **kw):
    from sigmalens import identity
    from sigmalens.crypto import generate_master_key
    base = dict(background=False, api_tokens="on", data_dir=str(tmp_path), secure_cookies=False, master_key=generate_master_key(), identity_key=IDKEY, email_salt=SALT,
                mail_backend="dev", max_chunk_bytes=30000, max_duration_seconds=60)
    base.update(kw)
    base.setdefault("admin_email_hashes", (identity.email_hash(Settings(**base), ADMIN),))
    s = Settings(**base)
    app = create_app(s)
    rs_dir = tmp_path / "rulesets" / "t"
    rs_dir.mkdir(parents=True, exist_ok=True)
    for f in ("proc_creation_win_mshta_javascript.yml", "proc_creation_win_mshta_susp_pattern.yml",
              "local_mshta_hta_inet_cache.yml"):
        shutil.copy(os.path.join(HERE, "rules", f), rs_dir / f)
    return s, app, TestClient(app)


def login(client, email=ADMIN, code=None):
    """Request a code, read it from the dev outbox, verify it. The client keeps the binding cookie."""
    s = client.app.state.ctx.s
    assert client.post("/api/v1/auth/code/request", json={"email": email}).status_code == 202
    r = client.post("/api/v1/auth/code/verify", json={"code": code or outbox_code(s)})
    if r.status_code == 200:
        client.headers["X-CSRF-Token"] = r.json()["csrf"]
    return r


def add_user(admin, email, role):
    r = admin.post("/api/v1/admin/users", json={"email": email, "role": role})
    assert r.status_code == 200, r.text


def user_client(app, email):
    c = TestClient(app)
    assert login(c, email).status_code == 200
    return c


@pytest.fixture
def env(tmp_path):
    s, app, c = make(tmp_path)
    assert login(c).status_code == 200
    rid = c.post("/api/v1/admin/rulesets/register", json={"name": "t", "version": "1", "subdir": "t"}).json()["id"]
    return s, app, c, rid


def work(app):
    ctx = app.state.ctx
    assert run_one(ctx.s, ctx.store, ctx.clock, ctx.lc, ctx.jobs)


def upload(c, sid, data, name="sample.evtx", chunk=30000):
    u = c.post(f"/api/v1/sessions/{sid}/uploads", json={"name": name, "size": len(data)})
    assert u.status_code == 200, u.text
    u = u.json()
    for i in range(u["chunks"]):
        r = c.put(f"/api/v1/sessions/{sid}/uploads/{u['upload_id']}/chunks/{i}", content=data[i * chunk:(i + 1) * chunk])
        assert r.status_code == 200, r.text
    return u, c.post(f"/api/v1/sessions/{sid}/uploads/{u['upload_id']}/complete")


def full_run(c, app, rid, data=None, name="sample.evtx", **opts):
    data = sample_evtx() if data is None else data
    sid = c.post("/api/v1/sessions").json()["session_id"]
    _, done = upload(c, sid, data, name)
    assert done.status_code == 200, done.text
    assert c.post(f"/api/v1/sessions/{sid}/start", json={"ruleset_id": rid, **opts}).status_code == 200
    work(app)
    return sid


# ---------------- auth ----------------
def test_auth_and_csrf(tmp_path):
    s, app, c = make(tmp_path)
    assert c.get("/api/v1/reports").status_code == 401
    c.post("/api/v1/auth/code/request", json={"email": ADMIN})
    r = c.post("/api/v1/auth/code/verify", json={"code": outbox_code(s)})
    assert r.status_code == 200
    sc = r.headers.get_list("set-cookie")
    assert any("sl_session" in x and "HttpOnly" in x and "SameSite=strict" in x.replace("Strict", "strict") for x in sc)
    assert c.get("/api/v1/reports").status_code == 200                     # GET needs no CSRF header
    assert c.post("/api/v1/sessions").status_code == 403                    # cookie POST without CSRF header
    c.headers["X-CSRF-Token"] = r.json()["csrf"]
    assert c.post("/api/v1/sessions").status_code == 200
    c.headers["X-CSRF-Token"] = "wrong"
    assert c.post("/api/v1/sessions").status_code == 403


def test_code_request_is_uniform_and_rate_limited(tmp_path):
    _, app, c = make(tmp_path)
    known = c.post("/api/v1/auth/code/request", json={"email": ADMIN})
    unknown = TestClient(app).post("/api/v1/auth/code/request", json={"email": "ghost@nowhere.test"})
    assert known.status_code == unknown.status_code == 202 and known.json() == unknown.json()
    codes = [c.post("/api/v1/auth/code/request", json={"email": ADMIN}).status_code for _ in range(5)]
    assert 429 in codes                                     # 3 per address per 10 minutes


def test_unlisted_address_gets_no_mail_and_cannot_sign_in(tmp_path):
    s, app, c = make(tmp_path)
    assert c.post("/api/v1/auth/code/request", json={"email": "ghost@nowhere.test"}).status_code == 202
    assert not os.path.exists(os.path.join(s.data_dir, "dev-outbox.jsonl"))      # nothing was sent
    r = c.post("/api/v1/auth/code/verify", json={"code": "12345678"})
    assert r.status_code == 401 and r.json()["detail"] == "Invalid or expired code"


def test_code_is_single_use_bound_to_the_requesting_browser_and_limited_to_five_tries(tmp_path):
    s, app, c = make(tmp_path)
    c.post("/api/v1/auth/code/request", json={"email": ADMIN})
    code = outbox_code(s)
    other = TestClient(app)                                                         # a mail scanner or another browser
    assert other.post("/api/v1/auth/code/verify", json={"code": code}).status_code == 401
    assert c.post("/api/v1/auth/code/verify", json={"code": "00000000"}).status_code == 401
    assert c.post("/api/v1/auth/code/verify", json={"code": code[:4] + " " + code[4:]}).status_code == 200   # spaces allowed
    assert TestClient(app).post("/api/v1/auth/code/verify", json={"code": code}).status_code == 401
    c2 = TestClient(app)
    c2.post("/api/v1/auth/code/request", json={"email": ADMIN})
    good = outbox_code(s)
    wrong = "00000000" if good != "00000000" else "11111111"
    assert [c2.post("/api/v1/auth/code/verify", json={"code": wrong}).status_code for _ in range(5)] == [401] * 5
    assert c2.post("/api/v1/auth/code/verify", json={"code": good}).status_code == 401   # locked even with the right code


def test_code_expires(tmp_path):
    s, app, c = make(tmp_path)
    c.post("/api/v1/auth/code/request", json={"email": ADMIN})
    app.state.ctx.store.execute("UPDATE login_codes SET expires_at='2000-01-01T00:00:00+00:00'")
    assert c.post("/api/v1/auth/code/verify", json={"code": outbox_code(s)}).status_code == 401


def test_domain_allowlist_creates_default_role_account(tmp_path):
    s, app, c = make(tmp_path, allowed_email_domains=("corp.test",), default_role="viewer")
    r = login(c, "New.Person@Corp.test")
    assert r.status_code == 200 and r.json()["user"]["role"] == "viewer"
    c2 = TestClient(app)
    assert login(c2, "New.Person@Corp.test").json()["user"]["id"] == r.json()["user"]["id"]   # same account, case-insensitive
    assert login(TestClient(app), "x@other.test", code="00000000").status_code == 401


def test_no_email_address_is_stored_anywhere(tmp_path):
    s, app, c = make(tmp_path, allowed_email_domains=("corp.test",))
    assert login(c).status_code == 200
    add_user(c, "invited@corp.test", "analyst")
    login(TestClient(app), "walkin@corp.test")
    app.state.ctx.store.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    for root, _, files in os.walk(tmp_path):
        for f in files:
            blob = open(os.path.join(root, f), "rb").read()
            for needle in (b"admin@example.org", b"invited@corp.test", b"walkin@corp.test", b"corp.test"):
                assert needle not in blob, (f, needle)
    cols = {r[1] for r in app.state.ctx.store.db.execute("PRAGMA table_info(users)")}
    assert cols == {"id", "email_hash", "role", "disabled", "created_at", "last_login_at", "email_verified_at", "email_enc", "notify_done", "notify_expiry"}


def test_identity_hash_is_keyed(tmp_path):
    from sigmalens import identity
    a = identity.email_hash(Settings(identity_key="k1"), "a@b.test")
    assert a == identity.email_hash(Settings(identity_key="k1"), " A@B.test ")
    assert a != identity.email_hash(Settings(identity_key="k2"), "a@b.test") and len(a) == 64


def test_disabling_a_user_ends_their_sessions(env):
    s, app, admin, rid = env
    add_user(admin, "dana@example.org", "analyst")
    dana = user_client(app, "dana@example.org")
    uid = dana.get("/api/v1/auth/me").json()["user"]["id"]
    assert admin.patch(f"/api/v1/admin/users/{uid}", json={"disabled": True}).status_code == 200
    assert dana.get("/api/v1/reports").status_code == 401
    assert admin.patch(f"/api/v1/admin/users/{admin.get('/api/v1/auth/me').json()['user']['id']}", json={"role": "viewer"}).status_code == 409


def test_passkey_endpoints_need_auth_and_reject_forged_credentials(env):
    s, app, c, rid = env
    anon = TestClient(app)
    assert anon.post("/api/v1/auth/passkeys/register/options").status_code == 401
    o = anon.post("/api/v1/auth/passkey/options").json()
    opts = o["options"]
    assert opts["rpId"] == "localhost" and opts["userVerification"] == "required" and not opts.get("allowCredentials")
    forged = {"id": "AAAA", "rawId": "AAAA", "type": "public-key", "response": {}}
    assert anon.post("/api/v1/auth/passkey/verify", json={"state": o["state"], "credential": forged}).status_code == 401
    assert anon.post("/api/v1/auth/passkey/verify", json={"state": o["state"], "credential": forged}).status_code == 400   # challenge is single use
    ro = c.post("/api/v1/auth/passkeys/register/options").json()
    assert ro["options"]["authenticatorSelection"]["residentKey"] == "required"
    assert ro["options"]["user"]["displayName"] == "SigmaLens account" and "@" not in json.dumps(ro["options"]["user"])


def test_api_token_bearer_skips_csrf(env):
    s, app, c, rid = env
    t = c.post("/api/v1/auth/tokens", json={"name": "ci"}).json()["token"]
    fresh = TestClient(app)
    r = fresh.post("/api/v1/sessions", headers={"Authorization": f"Bearer {t}"})
    assert r.status_code == 200
    assert fresh.post("/api/v1/sessions", headers={"Authorization": "Bearer sl_bogus"}).status_code == 401
    stored = app.state.ctx.store.all("select token_hash from api_tokens")
    assert t not in stored[0]["token_hash"] and len(stored[0]["token_hash"]) == 64


# ---------------- RBAC ----------------
def test_roles_and_isolation(env):
    s, app, admin, rid = env
    for n, r in (("alice", "analyst"), ("bob", "analyst"), ("vic", "viewer")):
        add_user(admin, f"{n}@example.org", r)
    alice, bob, vic = (user_client(app, f"{n}@example.org") for n in ("alice", "bob", "vic"))
    assert vic.post("/api/v1/sessions").status_code == 403
    assert alice.post("/api/v1/admin/users", json={"email": "x@example.org", "role": "admin"}).status_code == 403
    sid = full_run(alice, app, rid)
    reports = alice.get("/api/v1/reports").json()
    assert len(reports) == 1 and reports[0]["status"] == "completed"
    r_id = reports[0]["id"]
    assert bob.get(f"/api/v1/reports/{r_id}").status_code == 404           # other analyst sees nothing
    assert bob.get(f"/api/v1/sessions/{sid}").status_code == 404
    assert vic.get(f"/api/v1/reports/{r_id}/view").status_code == 404
    assert alice.patch(f"/api/v1/reports/{r_id}/visibility", json={"visibility": "org"}).status_code == 200
    assert vic.get(f"/api/v1/reports/{r_id}/view").status_code == 200       # org visibility reaches the viewer
    assert vic.delete(f"/api/v1/reports/{r_id}").status_code == 403
    assert bob.delete(f"/api/v1/reports/{r_id}").status_code == 404
    assert admin.get(f"/api/v1/reports/{r_id}").status_code == 200          # admin sees all


# ---------------- the main flow ----------------
def test_full_flow_purge_report_share_delete(env):
    s, app, c, rid = env
    sid = c.post("/api/v1/sessions").json()["session_id"]
    u, done = upload(c, sid, sample_evtx())
    assert u["chunks"] == 3 and done.json()["format"] == "evtx"
    assert os.path.exists(os.path.join(s.sessions_dir, sid))                # data present before analysis
    assert c.post(f"/api/v1/sessions/{sid}/start", json={"ruleset_id": rid}).status_code == 200
    assert c.get(f"/api/v1/sessions/{sid}").json()["status"] == "queued"
    work(app)
    assert not os.path.exists(os.path.join(s.sessions_dir, sid))            # purged
    with c.stream("GET", f"/api/v1/sessions/{sid}/events") as r:
        events = [json.loads(l[6:]) for l in r.iter_lines() if l.startswith("data: ")]
    assert events[-1]["status"] == "done" and events[-1]["pct"] == 100
    rep = c.get("/api/v1/reports").json()[0]
    assert rep["summary"]["detections"] == 1
    view = c.get(f"/api/v1/reports/{rep['id']}/view")
    csp = view.headers["content-security-policy"]
    assert "sandbox allow-scripts allow-downloads" in csp and "default-src 'none'" in csp and "sha256-" in csp
    assert view.headers["cache-control"] == "private, no-store" and b"SigmaLens" in view.content
    f = c.get(f"/api/v1/reports/{rep['id']}/files/report.json")
    assert f.status_code == 200 and "attachment" in f.headers["content-disposition"]
    assert json.loads(f.content)["schema_version"] == "1.0"
    assert c.get(f"/api/v1/reports/{rep['id']}/files/../../meta.sqlite").status_code == 404
    assert c.get(f"/api/v1/reports/{rep['id']}/files/meta.sqlite").status_code == 404
    # share link with password
    sh = c.post(f"/api/v1/reports/{rep['id']}/share", json={"password": "hunter2hunter2"}).json()
    pub = TestClient(app)
    assert b"password" in pub.get(sh["path"]).content.lower()
    assert pub.post(sh["path"], data={"password": "wrong-wrong"}).status_code == 401
    ok = pub.post(sh["path"], data={"password": "hunter2hunter2"})
    assert ok.status_code == 200 and b"SigmaLens" in ok.content and ok.headers["referrer-policy"] == "no-referrer"
    assert pub.get("/s/ls_nonexistent").status_code == 404
    assert c.get(f"/api/v1/reports/{rep['id']}/files/report.json", headers={}).status_code == 200
    c.delete(f"/api/v1/reports/{rep['id']}/share")
    assert pub.get(sh["path"]).status_code == 404                           # revoked
    # delete now, audited without content
    assert c.delete(f"/api/v1/reports/{rep['id']}").status_code == 200
    assert c.get("/api/v1/reports").json() == []
    actions = [r["action"] for r in app.state.ctx.store.all("select action from audit_log")]
    assert "report_deleted:user_deleted" in actions and "report_shared" in actions


def test_report_not_served_until_purge_confirmed(env):
    s, app, c, rid = env
    full_run(c, app, rid)
    ctx = app.state.ctx
    r = ctx.store.one("select id from reports")
    ctx.store.execute("update reports set status='analysis_done_purging' where id=?", (r["id"],))
    assert c.get(f"/api/v1/reports/{r['id']}/view").status_code == 409


def test_cancel_queued_purges_immediately(env):
    s, app, c, rid = env
    sid = c.post("/api/v1/sessions").json()["session_id"]
    upload(c, sid, sample_evtx())
    c.post(f"/api/v1/sessions/{sid}/start", json={"ruleset_id": rid})
    assert c.post(f"/api/v1/sessions/{sid}/cancel").json()["status"] == "cancelled"
    assert not os.path.exists(os.path.join(s.sessions_dir, sid))
    assert app.state.ctx.store.one("select purge_status from sessions where id=?", (sid,))[0] == "purged"


def test_cancel_before_start_purges(env):
    s, app, c, rid = env
    sid = c.post("/api/v1/sessions").json()["session_id"]
    upload(c, sid, sample_evtx())
    c.post(f"/api/v1/sessions/{sid}/cancel")
    assert not os.path.exists(os.path.join(s.sessions_dir, sid))


def test_custom_rule_and_malicious_rules(env):
    s, app, c, rid = env
    sid = c.post("/api/v1/sessions").json()["session_id"]
    upload(c, sid, sample_evtx())
    evil = c.post(f"/api/v1/sessions/{sid}/rules", content=b"title: x\nid: !!python/object/apply:os.system ['id']\n")
    assert evil.status_code == 422
    assert c.post(f"/api/v1/sessions/{sid}/rules", content=b"x" * 300_000).status_code == 413
    rule = (
        "title: Custom Mshta Rule\nid: 33333333-3333-4333-8333-333333333333\nlevel: medium\n"
        "logsource: {category: process_creation, product: windows}\n"
        "detection:\n  s:\n    Image|endswith: '\\mshta.exe'\n  condition: s\ntags: [attack.t1218.005]\n")
    assert c.post(f"/api/v1/sessions/{sid}/rules", content=rule.encode()).json()["accepted"] == ["Custom Mshta Rule"]
    c.post(f"/api/v1/sessions/{sid}/start", json={"ruleset_id": rid})
    work(app)
    r = c.get("/api/v1/reports").json()[0]
    titles = [d["title"] for d in json.loads(c.get(f"/api/v1/reports/{r['id']}/files/report.json").content)["detections"]]
    assert "Custom Mshta Rule" in titles


# ---------------- upload hardening ----------------
def test_upload_validation(env):
    s, app, c, rid = env
    sid = c.post("/api/v1/sessions").json()["session_id"]
    u = c.post(f"/api/v1/sessions/{sid}/uploads", json={"name": "../../etc/<img src=x onerror=1>.evtx", "size": 60000}).json()
    row = app.state.ctx.store.one("select name from uploads where id=?", (u["upload_id"],))
    assert row["name"] == "_img src_x onerror_1_.evtx"
    base = f"/api/v1/sessions/{sid}/uploads/{u['upload_id']}"
    assert c.put(f"{base}/chunks/0", content=b"x" * 100).status_code == 400          # wrong size
    assert c.put(f"{base}/chunks/0", content=b"x" * 40000).status_code == 413        # too large
    assert c.put(f"{base}/chunks/9", content=b"x").status_code == 400                 # out of range
    assert c.post(f"{base}/complete").status_code == 409                              # chunks missing
    assert c.put(f"{base}/chunks/0", content=b"x" * 30000).status_code == 200
    assert c.get(base).json()["received"] == [0]                                      # resumable
    assert c.post(f"/api/v1/sessions/{sid}/uploads", json={"name": "big", "size": 10**13}).status_code == 413
    assert c.get("/api/v1/sessions/..%2f..%2fetc/uploads/x").status_code in (404, 405)
    assert c.get("/api/v1/sessions/not-a-uuid").status_code == 404


def test_archive_zip_bomb_fails_safely_and_purges(env):
    import zipfile
    s, app, c, rid = env
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("b.txt", b"\0" * (60 * 1024 * 1024))
    sid = full_run(c, app, rid, data=buf.getvalue(), name="bomb.zip")
    assert not os.path.exists(os.path.join(s.sessions_dir, sid))
    assert c.get(f"/api/v1/sessions/{sid}").json()["status"] == "failed"
    assert c.get("/api/v1/reports").json() == []


# ---------------- quotas ----------------
def test_session_quota(tmp_path):
    s, app, c = make(tmp_path, quota_sessions_per_day=2)
    login(c)
    assert [c.post("/api/v1/sessions").status_code for _ in range(3)] == [200, 200, 429]


def test_storage_quota(tmp_path):
    s, app, c = make(tmp_path, quota_storage_bytes=1000)
    login(c)
    rid = c.post("/api/v1/admin/rulesets/register", json={"name": "t", "version": "1", "subdir": "t"}).json()["id"]
    full_run(c, app, rid)
    assert c.post("/api/v1/sessions").status_code == 429


def test_ruleset_register_confined_to_data_dir(env):
    s, app, c, rid = env
    for sub in ("../../etc", "/etc", "../"):
        assert c.post("/api/v1/admin/rulesets/register", json={"name": "x", "version": "1", "subdir": sub}).status_code == 422


# ---------------- anonymous mode ----------------
def test_anonymous_mode_off_by_default(env):
    s, app, c, rid = env
    assert TestClient(app).post("/api/v1/sessions").status_code == 401


def test_anonymous_flow_secret_link_only(tmp_path):
    s, app, admin = make(tmp_path, anon_mode=True)
    login(admin)
    rid = admin.post("/api/v1/admin/rulesets/register", json={"name": "t", "version": "1", "subdir": "t"}).json()["id"]
    anon = TestClient(app)
    first = anon.post("/api/v1/sessions").json()
    sid, link = first["session_id"], first["report_link_token"]
    _, done = upload(anon, sid, sample_evtx())
    assert done.status_code == 200
    assert anon.post(f"/api/v1/sessions/{sid}/start", json={"ruleset_id": rid}).status_code == 200
    work(app)
    assert not os.path.exists(os.path.join(s.sessions_dir, sid))
    assert anon.get(f"/s/{link}").status_code == 200
    assert anon.get("/api/v1/reports").status_code == 401                       # no listing for anonymous users
    rows = app.state.ctx.store.all("select visibility from reports")
    assert rows[0]["visibility"] == "link"
    codes = [TestClient(app).post("/api/v1/sessions").status_code for _ in range(6)]
    assert 429 in codes                                                            # strict anonymous rate limit


# ---------------- static shell + headers ----------------
def test_shell_headers_and_no_inline_script(tmp_path):
    s, app, c = make(tmp_path, secure_cookies=True, mail_backend="smtp")
    r = c.get("/")
    assert "script-src 'self'" in r.headers["content-security-policy"] and "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert r.headers["x-content-type-options"] == "nosniff" and "max-age" in r.headers["strict-transport-security"]
    import re
    assert not re.search(r"<script(?![^>]*\bsrc=)", r.text) and " onclick=" not in r.text and " style=" not in r.text
    assert c.get("/static/app.js").status_code == 200 and c.get("/static/../config.py").status_code == 404
    assert c.get("/healthz").json() == {"ok": True}


# ---------------- ruleset fetch ----------------
def _tgz(members, links=()):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for name, data in members.items():
            i = tarfile.TarInfo(name)
            i.size = len(data)
            t.addfile(i, io.BytesIO(data))
        for name, target in links:
            i = tarfile.TarInfo(name)
            i.type, i.linkname = tarfile.SYMTYPE, target
            t.addfile(i)
    return buf.getvalue()


def _hayabusa_blob(rule: bytes) -> bytes:
    tagged = rule.replace(b"tags:\n", b"tags:\n    - sysmon\n", 1) if b"tags:\n" in rule else rule + b"tags:\n    - sysmon\n    - attack.t1218.005\n"
    return _tgz({"hayabusa-rules-abc/sigma/builtin/a.yml": tagged, "hayabusa-rules-abc/hayabusa/b.yml": rule, "hayabusa-rules-abc/README.md": b"x"})


def test_fetch_hayabusa_keeps_sigma_folder_flat_and_drops_bare_tags(tmp_path):
    from sigmalens.rulesets_fetch import fetch_ruleset
    s, app, c = make(tmp_path)
    ctx = app.state.ctx
    rule = open(os.path.join(HERE, "rules", "local_mshta_hta_inet_cache.yml"), "rb").read()
    blob = _hayabusa_blob(rule)
    rid = fetch_ruleset(s, ctx.store, ctx.clock, "hayabusa", "abc", downloader=lambda ref, dest: open(dest, "wb").write(blob))
    row = ctx.store.one("SELECT * FROM rulesets WHERE id=?", (rid,))
    assert row["name"] == "hayabusa" and row["rule_count"] == 1 and "Yamato-Security/hayabusa-rules" in row["source"]   # hayabusa/ folder is not Sigma
    assert os.path.isabs(row["path"]) and os.path.basename(row["path"]).startswith("hayabusa-")
    files = os.listdir(row["path"])
    assert len(files) == 1 and files[0].startswith("hayabusa-rules-abc__sigma__builtin__")             # flat, like SigmaHQ
    text = open(os.path.join(row["path"], files[0])).read()
    assert "- sysmon" not in text and "attack.t1218.005" in text                                       # only the bare tag is removed
    assert not ctx.store.one("SELECT v FROM kv WHERE k='sigmahq_current'")                             # SigmaHQ stays the followed ruleset
    login(c)
    r = c.get("/api/v1/catalogue", params={"dataset": "hayabusa"}).json()
    assert r["total"] == 1 and r["items"][0]["src"] == "hayabusa" and r["hayabusa"]["rule_count"] == 1
    item = c.get("/api/v1/catalogue/item", params={"src": "hayabusa", "id": r["items"][0]["id"], "rs": r["items"][0]["rs"]})
    assert item.status_code == 200 and item.json()["src"] == "hayabusa" and item.json()["ruleset"] == "hayabusa"
    assert c.get("/api/v1/catalogue", params={"dataset": "all"}).json()["all"] >= 1


def test_hayabusa_update_follows_the_same_schedule(tmp_path, monkeypatch):
    import json as _json
    from datetime import timedelta

    import sigmalens.rulesets_fetch as rf
    s, app, c = make(tmp_path, ruleset_update_days=7)
    ctx, bg = app.state.ctx, app.state.bg
    rule = open(os.path.join(HERE, "rules", "local_mshta_hta_inet_cache.yml"), "rb").read()
    blob = _hayabusa_blob(rule)
    bg.downloader = lambda ref, dest: open(dest, "wb").write(blob)
    seen = []
    monkeypatch.setattr(rf, "latest_commit_ref", lambda repo=rf.REPO_SIGMAHQ: seen.append(repo) or "b" * 40)
    assert bg.update_source("hayabusa") == "updated" and seen == ["Yamato-Security/hayabusa-rules"]
    assert ctx.store.one("SELECT version FROM rulesets WHERE name='hayabusa'")["version"] == "b" * 40
    assert bg.update_source("hayabusa") == "not due"
    ctx.store.execute("UPDATE kv SET v=? WHERE k='ruleset_update:hayabusa'", (_json.dumps({"at": (ctx.clock.now() - timedelta(days=8)).isoformat(), "ok": True, "result": "updated"}),))
    assert bg.update_source("hayabusa") == "up to date"                                                # same commit: no download
    assert not ctx.store.one("SELECT 1 FROM kv WHERE k='ruleset_update'")                              # SigmaHQ keeps its own schedule state
    s2, app2, _ = make(tmp_path / "off", ruleset_update_days=0)
    assert app2.state.bg.update_source("hayabusa") == "off"
    s3, app3, _ = make(tmp_path / "noh", hayabusa_rules=False)
    calls = []
    monkeypatch.setattr(rf, "resolve_latest_ref", lambda channel="main": calls.append("sigmahq") or (_ for _ in ()).throw(OSError("offline")))
    monkeypatch.setattr(rf, "latest_commit_ref", lambda repo=rf.REPO_SIGMAHQ: calls.append(repo) or (_ for _ in ()).throw(OSError("offline")))
    assert app3.state.bg.maintenance()["hayabusa"] == "off" and calls == ["sigmahq"]                   # switched off: Hayabusa is never contacted


def test_fetch_sigmahq_pinned_and_filtered(env):
    from sigmalens.rulesets_fetch import fetch_sigmahq
    s, app, c, rid = env
    rule = open(os.path.join(HERE, "rules", "local_mshta_hta_inet_cache.yml"), "rb").read()
    blob = _tgz({"sigma-abc/rules/windows/a.yml": rule, "sigma-abc/tests/b.yml": rule,
                 "sigma-abc/README.md": b"x", "sigma-abc/rules-emerging-threats/2024/c.yml": rule})
    ctx = app.state.ctx
    new = fetch_sigmahq(s, ctx.store, ctx.clock, "abc123", downloader=lambda ref, dest: open(dest, "wb").write(blob))
    row = ctx.store.one("select * from rulesets where id=?", (new,))
    assert row["rule_count"] == 2 and row["version"] == "abc123" and len(row["hash"]) == 64
    assert not [d for d in os.listdir(os.path.join(s.data_dir, "rulesets")) if d.startswith(".fetch-")]
    evil = _tgz({"sigma-abc/rules/a.yml": rule}, links=[("sigma-abc/rules/l.yml", "/etc/passwd")])
    from sigmalens.ingest.limits import UnsafeArchive
    with pytest.raises(UnsafeArchive):
        fetch_sigmahq(s, ctx.store, ctx.clock, "evil", downloader=lambda ref, dest: open(dest, "wb").write(evil))
    assert not [d for d in os.listdir(os.path.join(s.data_dir, "rulesets")) if d.startswith(".fetch-")]


def test_cancel_running_job_sets_flag(env):
    s, app, c, rid = env
    sid = c.post("/api/v1/sessions").json()["session_id"]
    upload(c, sid, sample_evtx())
    c.post(f"/api/v1/sessions/{sid}/start", json={"ruleset_id": rid})
    ctx = app.state.ctx
    assert ctx.jobs.claim()["id"] == sid                 # worker picked it up
    assert c.post(f"/api/v1/sessions/{sid}/cancel").json()["status"] == "cancelling"
    assert ctx.jobs.cancel_flag(sid)() is True


def test_fetch_refuses_non_archive_and_empty(env):
    from sigmalens.rulesets_fetch import fetch_sigmahq
    s, app, c, rid = env
    ctx = app.state.ctx
    before = ctx.store.one("select count(*) n from rulesets")["n"]
    html = b"<html>blocked by policy</html>"
    with pytest.raises(ValueError):
        fetch_sigmahq(s, ctx.store, ctx.clock, "x", downloader=lambda ref, dest: open(dest, "wb").write(html))
    with pytest.raises(ValueError):
        fetch_sigmahq(s, ctx.store, ctx.clock, "x", downloader=lambda ref, dest: open(dest, "wb").write(_tgz({"r/README.md": b"x"})))
    assert ctx.store.one("select count(*) n from rulesets")["n"] == before
    assert c.post("/api/v1/admin/rulesets/fetch", json={"ref": "bad ref;rm"}).status_code == 422


# ---------------- encryption at rest ----------------
def _first_report(app):
    return app.state.ctx.store.one("select * from reports")


def test_reports_encrypted_on_disk_and_still_served(env):
    s, app, c, rid = env
    full_run(c, app, rid)
    r = _first_report(app)
    names = sorted(os.listdir(r["storage_path"]))
    assert "key.json" in names and all(n.endswith(".enc") for n in names if n != "key.json")
    blob = b"".join(open(os.path.join(r["storage_path"], n), "rb").read() for n in names)
    for needle in (b"SigmaLens", b"mshta", b"schema_version", b"sample.evtx", b"Mshta Executing HTA"):
        assert needle not in blob, needle
    assert s.master_key.encode() not in blob and b"key" not in open(os.path.join(r["storage_path"], "key.json"), "rb").read().replace(b'"k"', b"").replace(b'"kid"', b"")
    assert c.get(f"/api/v1/reports/{r['id']}/view").status_code == 200
    assert json.loads(c.get(f"/api/v1/reports/{r['id']}/files/report.json").content)["schema_version"] == "1.0"


def test_tampered_or_swapped_files_are_rejected(env):
    s, app, c, rid = env
    full_run(c, app, rid)
    r = _first_report(app)
    d = r["storage_path"]
    good = open(os.path.join(d, "report.json.enc"), "rb").read()
    b = bytearray(good)
    b[40] ^= 1
    open(os.path.join(d, "report.json.enc"), "wb").write(bytes(b))
    assert c.get(f"/api/v1/reports/{r['id']}/files/report.json").status_code == 500
    open(os.path.join(d, "report.json.enc"), "wb").write(open(os.path.join(d, "report-no-events.json.enc"), "rb").read())
    assert c.get(f"/api/v1/reports/{r['id']}/files/report.json").status_code == 500   # AAD binds the file name
    open(os.path.join(d, "report.json.enc"), "wb").write(good)
    assert c.get(f"/api/v1/reports/{r['id']}/files/report.json").status_code == 200


def test_wrong_key_fails_closed_and_rotation_works(tmp_path):
    from sigmalens.crypto import generate_master_key
    k1, k2 = generate_master_key(), generate_master_key()
    s, app, c = make(tmp_path, master_key=k1)
    login(c)
    rid = c.post("/api/v1/admin/rulesets/register", json={"name": "t", "version": "1", "subdir": "t"}).json()["id"]
    full_run(c, app, rid)
    report = _first_report(app)["id"]
    _, app2, c2 = make(tmp_path, master_key=k2, identity_key=IDKEY)
    login(c2)
    assert c2.get(f"/api/v1/reports/{report}/view").status_code == 500            # wrong key: error, no plaintext
    _, app3, c3 = make(tmp_path, master_key=k2, master_key_previous=(k1,), identity_key=IDKEY)
    login(c3)
    assert c3.get(f"/api/v1/reports/{report}/view").status_code == 200            # rotation: old key still unwraps


def test_refuses_to_start_without_key(tmp_path):
    with pytest.raises(RuntimeError, match="SL_MASTER_KEY"):
        create_app(Settings(data_dir=str(tmp_path), master_key=""))
    create_app(Settings(data_dir=str(tmp_path), master_key="", allow_unencrypted=True, identity_key=IDKEY, email_salt=SALT))   # explicit dev opt-out
    from sigmalens.crypto import CryptoError, KeyRing
    with pytest.raises(CryptoError):
        KeyRing("not-base64!!")
    with pytest.raises(CryptoError):
        KeyRing("c2hvcnQ=")                                                           # wrong length


def test_delete_report_destroys_key_material(env):
    s, app, c, rid = env
    full_run(c, app, rid)
    r = _first_report(app)
    c.delete(f"/api/v1/reports/{r['id']}")
    assert not os.path.exists(r["storage_path"])


def test_fetch_ignores_hidden_and_appledouble_files(env):
    from sigmalens.rulesets_fetch import fetch_sigmahq
    s, app, c, rid = env
    rule = open(os.path.join(HERE, "rules", "local_mshta_hta_inet_cache.yml"), "rb").read()
    blob = _tgz({"sigma-x/rules/windows/a.yml": rule, "sigma-x/rules/windows/._a.yml": b"\x00\x05\x16\x07junk",
                 "sigma-x/rules/.hidden.yml": rule})
    ctx = app.state.ctx
    new = fetch_sigmahq(s, ctx.store, ctx.clock, "x1", downloader=lambda ref, dest: open(dest, "wb").write(blob))
    assert ctx.store.one("select rule_count from rulesets where id=?", (new,))["rule_count"] == 1


def test_admins_come_from_env_emails_and_tokens_cannot_enrol_passkeys(tmp_path):
    s, app, c = make(tmp_path, admin_emails=("Boss@Corp.test",), admin_email_hashes=())
    r = login(c, "boss@corp.test")
    assert r.status_code == 200 and r.json()["user"]["role"] == "admin"
    assert login(TestClient(app), ADMIN, code="00000000").status_code == 401           # not an admin here
    tok = c.post("/api/v1/auth/tokens", json={"name": "ci"}).json()["token"]
    bearer = TestClient(app)
    h = {"Authorization": f"Bearer {tok}"}
    assert bearer.post("/api/v1/auth/passkeys/register/options", headers=h).status_code == 403
    assert c.post("/api/v1/auth/passkeys/register/options").status_code == 200        # code-validated browser session


def outbox_link(s) -> str:
    return json.loads(open(os.path.join(s.data_dir, "dev-outbox.jsonl")).read().splitlines()[-1])["link"]


def test_magic_link_is_scanner_safe_and_signs_in_only_on_confirm(tmp_path):
    s, app, c = make(tmp_path)
    c.post("/api/v1/auth/code/request", json={"email": ADMIN})
    link = outbox_link(s)
    path = link.split("localhost:8000", 1)[1]
    scanner = TestClient(app)
    for _ in range(3):                                                   # a scanner may fetch the link repeatedly
        r = scanner.get(path)
        assert r.status_code == 200 and "Confirm" in r.text and "sl_session" not in r.headers.get("set-cookie", "")
    assert scanner.get("/api/v1/auth/me").json()["user"] is None          # nothing was consumed or signed in
    person = TestClient(app, follow_redirects=False)                     # the human, on their own device
    r = person.post(path)
    assert r.status_code == 303 and any("sl_session" in x for x in r.headers.get_list("set-cookie"))
    assert person.get("/api/v1/auth/me").json()["user"]["role"] == "admin"
    assert TestClient(app).post(path).status_code == 410 and TestClient(app).get(path).status_code == 410   # single use
    assert c.post("/api/v1/auth/code/verify", json={"code": outbox_code(s)}).status_code == 401            # the code died with it


def test_link_for_unlisted_address_and_expired_link_are_refused(tmp_path):
    s, app, c = make(tmp_path)
    c.post("/api/v1/auth/code/request", json={"email": ADMIN})
    path = outbox_link(s).split("localhost:8000", 1)[1]
    app.state.ctx.store.execute("UPDATE login_codes SET expires_at='2000-01-01T00:00:00+00:00'")
    assert TestClient(app).post(path).status_code == 410
    assert TestClient(app).get("/api/v1/auth/link/not-a-token").status_code == 410


def test_passkey_needs_a_validated_address(tmp_path):
    s, app, c = make(tmp_path)
    assert login(c).status_code == 200
    uid = c.get("/api/v1/auth/me").json()["user"]["id"]
    st = app.state.ctx.store
    assert st.one("SELECT email_verified_at FROM users WHERE id=?", (uid,))["email_verified_at"]      # code proved it
    assert c.post("/api/v1/auth/passkeys/register/options").status_code == 200
    st.execute("UPDATE users SET email_verified_at=NULL WHERE id=?", (uid,))                           # never validated
    assert c.post("/api/v1/auth/passkeys/register/options").status_code == 403


# ---------------- admin page + overview ----------------
def test_admin_route_and_overview(tmp_path):
    s, app, admin = make(tmp_path)
    assert admin.get("/admin", follow_redirects=False).status_code == 302          # signed out: back to sign-in
    assert login(admin).status_code == 200
    assert admin.get("/admin").status_code == 200
    o = admin.get("/api/v1/admin/overview").json()
    assert o["app"]["admin_accounts"] == 1 and o["database"]["tables"]["users"] == 1
    assert o["worker"]["alive"] is False and any("worker" in w.lower() for w in o["warnings"])
    assert "password" not in json.dumps(o).lower() and ADMIN not in json.dumps(o)
    assert admin.get("/api/v1/admin/audit?limit=5").status_code == 200
    add_user(admin, "bob@example.org", "analyst")
    bob = user_client(app, "bob@example.org")
    assert bob.get("/admin").status_code == 404
    assert bob.get("/api/v1/admin/overview").status_code == 403
    assert admin.get("/static/vendor/fa/css/fontawesome.min.css").status_code == 200
    assert admin.get("/static/vendor/fa/../../app.py").status_code == 404


def test_email_is_stored_encrypted_and_admin_can_read_it(tmp_path):
    from sigmalens import identity
    s, app, admin = make(tmp_path)
    assert login(admin).status_code == 200
    add_user(admin, "Carol@Example.org", "analyst")
    raw = open(s.meta_db, "rb").read() + open(s.meta_db + "-wal", "rb").read() if os.path.exists(s.meta_db + "-wal") else open(s.meta_db, "rb").read()
    assert b"example.org" not in raw and b"carol" not in raw                       # not readable on disk
    users = {u["email"]: u for u in admin.get("/api/v1/admin/users").json()}
    assert "carol@example.org" in users and users["carol@example.org"]["role"] == "analyst"
    assert "email_enc" not in users["carol@example.org"] and "email_hash" not in users["carol@example.org"]
    # the invited account's first sign-in works through the hash, and the address survives it
    assert user_client(app, "carol@example.org")
    # a different salt cannot read it, a different nonce each time, tampering is rejected
    row = app.state.ctx.store.one("SELECT email_hash,email_enc FROM users WHERE email_enc IS NOT NULL")
    other = Settings(identity_key=IDKEY, email_salt="another-salt-0123456789")
    assert identity.decrypt_email(other, row["email_enc"], row["email_hash"]) is None
    assert identity.encrypt_email(s, "x@y.test") != identity.encrypt_email(s, "x@y.test")
    assert identity.decrypt_email(s, row["email_enc"], "0" * 64) is None


def test_missing_salt_fails_at_startup(tmp_path):
    with pytest.raises(RuntimeError, match="SL_EMAIL_SALT"):
        create_app(Settings(data_dir=str(tmp_path), allow_unencrypted=True, identity_key=IDKEY))


def test_ruleset_fetch_is_logged_ok_unchanged_and_failed(tmp_path):
    import io as _io
    import tarfile as _tar

    from sigmalens.rulesets_fetch import fetch_sigmahq
    s, app, admin = make(tmp_path)
    ctx = app.state.ctx
    buf = _io.BytesIO()
    with _tar.open(fileobj=buf, mode="w:gz") as t:
        data = b"title: T\nid: 00000000-0000-0000-0000-000000000001\nlogsource: {product: windows}\ndetection: {s: {A: b}, condition: s}\nlevel: low\n"
        ti = _tar.TarInfo("sigma-x/rules/windows/r.yml")
        ti.size = len(data)
        t.addfile(ti, _io.BytesIO(data))
    dl = lambda ref, dest: open(dest, "wb").write(buf.getvalue())   # noqa: E731
    r1 = fetch_sigmahq(s, ctx.store, ctx.clock, "v1", downloader=dl, via="admin", actor="u1")
    r2 = fetch_sigmahq(s, ctx.store, ctx.clock, "v2", downloader=dl)           # same content: not registered twice
    assert r1 == r2 and ctx.store.one("SELECT COUNT(*) n FROM rulesets WHERE name='sigmahq'")["n"] == 1
    with pytest.raises(Exception):  # noqa: B017
        fetch_sigmahq(s, ctx.store, ctx.clock, "bad", downloader=lambda ref, dest: (_ for _ in ()).throw(OSError("blocked by proxy")))
    assert login(admin).status_code == 200
    log = admin.get("/api/v1/admin/rulesets/log").json()
    assert [r["status"] for r in log][:3] == ["failed", "unchanged", "ok"]
    assert log[0]["error"].startswith("OSError: blocked by proxy") and log[2]["rule_count"] == 1 and log[2]["via"] == "admin"
    o = admin.get("/api/v1/admin/overview").json()
    assert any("last ruleset update failed" in w for w in o["warnings"])
    add_user(admin, "dan@example.org", "analyst")
    assert user_client(app, "dan@example.org").get("/api/v1/admin/rulesets/log").status_code == 403


# ---------------- rule catalogue ----------------
def test_rule_catalogue_search_filter_detail_and_safety(tmp_path):
    s, app, admin = make(tmp_path)
    assert login(admin).status_code == 200
    rs_dir = tmp_path / "rulesets" / "t"
    (rs_dir / "no_id.yml").write_text("title: Rule without id\nstatus: stable\nlevel: critical\ntags: [attack.execution, attack.t1059.001]\n"
                                      "logsource: {product: linux, category: process_creation}\ndetection: {s: {A: b}, condition: s}\n"
                                      "references: ['https://example.org/x', 'javascript:alert(1)']\nfalsepositives: [Admins]\n")
    (rs_dir / "broken.yml").write_text("title: [unclosed\n")
    admin.post("/api/v1/admin/rulesets/register", json={"name": "t", "version": "1", "subdir": "t"})
    rid = admin.get("/api/v1/rulesets").json()[0]["id"]
    r = admin.get(f"/api/v1/rulesets/{rid}/rules").json()
    assert r["all"] >= 4 and r["unreadable"] == 1 and r["facets"]["level"]["critical"] >= 1
    assert r["items"][0]["level"] == "critical"                                   # most severe first
    hit = admin.get(f"/api/v1/rulesets/{rid}/rules", params={"q": "t1059 without", "tactic": "execution", "product": "linux"}).json()
    assert hit["total"] == 1 and hit["items"][0]["title"] == "Rule without id" and hit["items"][0]["techniques"] == ["T1059.001"]
    assert admin.get(f"/api/v1/rulesets/{rid}/rules", params={"technique": "t1059"}).json()["total"] == 1
    assert admin.get(f"/api/v1/rulesets/{rid}/rules", params={"q": "zzzz-nothing"}).json()["total"] == 0
    d = admin.get(f"/api/v1/rulesets/{rid}/rules/{hit['items'][0]['id']}").json()
    assert "title: Rule without id" in d["yaml"] and d["references"] == ["https://example.org/x"] and d["falsepositives"] == ["Admins"]
    assert "file" not in d
    # ids and paths cannot reach anything outside the ruleset
    assert admin.get(f"/api/v1/rulesets/{rid}/rules/..%2F..%2Fmeta.sqlite").status_code in (404, 422)
    assert admin.get(f"/api/v1/rulesets/{rid}/rules/does-not-exist").status_code == 404
    assert admin.get("/api/v1/rulesets/not-a-uuid/rules").status_code == 404
    # every signed-in role may browse, signed-out may not
    add_user(admin, "viewer@example.org", "viewer")
    assert user_client(app, "viewer@example.org").get(f"/api/v1/rulesets/{rid}/rules").status_code == 200
    assert TestClient(app).get(f"/api/v1/rulesets/{rid}/rules").status_code == 401


# ---------------- personal rules ----------------
MY_RULE = """title: My mshta rule
description: Mine
status: test
level: high
tags: [attack.defense-evasion, attack.t1218.005]
logsource: {category: process_creation, product: windows}
detection:
  selection:
    Image|endswith: '\\\\mshta.exe'
  condition: selection
"""


def test_rule_check_validates_previews_sql_and_tests_against_samples(env):
    _, app, c, _ = env
    chk = lambda y, sample=None: c.post("/api/v1/my-rules/check", json={"yaml": y, "sample": sample}).json()   # noqa: E731
    ok = chk(MY_RULE)
    assert ok["ok"] and ok["techniques"] == ["T1218.005"] and "mshta.exe" in ok["sql"].lower() and "Image" in ok["fields"]
    ev = lambda img: {"Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": "1", "Image": img}   # noqa: E731
    hit = chk(MY_RULE, json.dumps([ev("C:\\Windows\\System32\\mshta.exe"), ev("C:\\Windows\\notepad.exe"), ev("D:\\MSHTA.EXE")]))
    assert hit["test"]["events"] == 3 and hit["test"]["matched"] == [1, 3]          # case-insensitive, like a real analysis
    assert chk(MY_RULE, json.dumps(ev("C:\\notepad.exe")))["test"]["matched"] == []
    bare = chk(MY_RULE, json.dumps({"Image": "C:\\x\\mshta.exe"}))               # Channel and EventID missing: no match, and we say why
    assert bare["test"]["matched"] == [] and any("Channel" in w for w in bare["warnings"])
    assert "must be JSON" in chk(MY_RULE, "not json at all")["test"]["error"]
    assert chk(MY_RULE.replace("{category: process_creation, product: windows}", "{}"))["errors"]       # no logsource
    assert "YAML syntax" in chk("title: [unclosed")["errors"][0]
    assert not chk("title: x\nlogsource: {product: windows}\ndetection: {s: {A: b}}")["ok"]              # no condition
    assert not chk("---\n" + MY_RULE + "---\n" + MY_RULE)["ok"]                      # one rule at a time
    assert "ok" in chk("title: x\nlogsource: {product: windows}\ndetection: {s: {A: b}, condition: s}") and not chk("a: 1")["ok"]
    big = chk("x" * 300_000)
    assert big["errors"] and not big["ok"]
    assert TestClient(app).post("/api/v1/my-rules/check", json={"yaml": MY_RULE}).status_code == 401


def test_personal_rules_are_private_limited_and_editable(tmp_path):
    s, app, a = make(tmp_path, quota_user_rules=2)
    assert login(a).status_code == 200
    add_user(a, "bob@example.org", "analyst")
    add_user(a, "vic@example.org", "viewer")
    bob = user_client(app, "bob@example.org")
    r1 = a.post("/api/v1/my-rules", json={"yaml": MY_RULE}).json()["id"]
    assert a.post("/api/v1/my-rules", json={"yaml": "title: nope"}).status_code == 422              # invalid rules are never stored
    assert [x["title"] for x in a.get("/api/v1/my-rules").json()] == ["My mshta rule"]
    assert bob.get("/api/v1/my-rules").json() == []                                                   # private to the owner
    assert bob.get(f"/api/v1/my-rules/{r1}").status_code == 404
    assert bob.delete(f"/api/v1/my-rules/{r1}").status_code == 404
    assert bob.put(f"/api/v1/my-rules/{r1}", json={"yaml": MY_RULE}).status_code == 404
    assert user_client(app, "vic@example.org").post("/api/v1/my-rules", json={"yaml": MY_RULE}).status_code == 403   # viewers cannot add
    a.put(f"/api/v1/my-rules/{r1}", json={"yaml": MY_RULE.replace("My mshta rule", "Renamed").replace("level: high", "level: low")})
    got = a.get("/api/v1/my-rules").json()[0]
    assert got["title"] == "Renamed" and got["level"] == "low"
    assert a.patch(f"/api/v1/my-rules/{r1}", json={"enabled": False}).status_code == 200 and a.get("/api/v1/my-rules").json()[0]["enabled"] == 0
    a.post("/api/v1/my-rules", json={"yaml": MY_RULE})
    assert a.post("/api/v1/my-rules", json={"yaml": MY_RULE}).status_code == 429                      # quota of 2
    assert a.delete(f"/api/v1/my-rules/{r1}").status_code == 200 and len(a.get("/api/v1/my-rules").json()) == 1


def test_rules_catalogue_dataset_switch(env):
    s, app, c, rid = env
    mine = c.post("/api/v1/my-rules", json={"yaml": MY_RULE}).json()["id"]
    sig = c.get("/api/v1/catalogue", params={"dataset": "sigmahq"}).json()
    own = c.get("/api/v1/catalogue", params={"dataset": "mine"}).json()
    both = c.get("/api/v1/catalogue", params={"dataset": "all"}).json()
    assert sig["all"] >= 3 and {i["src"] for i in sig["items"]} == {"sigmahq"} and sig["sigmahq"]["id"] == rid
    assert own["total"] == 1 and own["items"][0]["src"] == "mine" and own["items"][0]["id"] == mine and own["mine"] == 1
    assert both["all"] == sig["all"] + 1 and {i["src"] for i in both["items"]} == {"sigmahq", "mine"}
    assert c.get("/api/v1/catalogue", params={"dataset": "all", "q": "my mshta"}).json()["total"] == 1
    assert c.get("/api/v1/catalogue", params={"dataset": "bogus"}).status_code == 422
    d = c.get("/api/v1/catalogue/item", params={"src": "mine", "id": mine}).json()
    assert d["src"] == "mine" and "mshta.exe" in d["yaml"] and d["ruleset"] == "Your rules"
    first = sig["items"][0]
    assert c.get("/api/v1/catalogue/item", params={"src": "sigmahq", "rs": rid, "id": first["id"]}).json()["yaml"]
    add_user(c, "eve@example.org", "analyst")
    eve = user_client(app, "eve@example.org")
    assert eve.get("/api/v1/catalogue", params={"dataset": "mine"}).json()["total"] == 0               # other users do not see it
    assert eve.get("/api/v1/catalogue", params={"dataset": "all"}).json()["all"] == sig["all"]
    assert eve.get("/api/v1/catalogue/item", params={"src": "mine", "id": mine}).status_code == 404


def test_personal_rules_run_in_an_analysis_alone_or_with_a_ruleset(env):
    s, app, c, rid = env
    titles = lambda: json.loads(c.get(f"/api/v1/reports/{c.get('/api/v1/reports'.replace('//', '/')).json()[0]['id']}/files/report.json").content)  # noqa: E731
    # no personal rules yet: both options are refused
    sid = c.post("/api/v1/sessions").json()["session_id"]
    upload(c, sid, sample_evtx())
    assert c.post(f"/api/v1/sessions/{sid}/start", json={"ruleset_id": "mine"}).status_code == 422
    assert c.post(f"/api/v1/sessions/{sid}/start", json={"ruleset_id": rid, "my_rules": True}).status_code == 422
    c.post(f"/api/v1/sessions/{sid}/cancel")
    c.post("/api/v1/my-rules", json={"yaml": MY_RULE})
    c.post("/api/v1/my-rules", json={"yaml": MY_RULE.replace("My mshta rule", "Disabled one")})
    off = next(r["id"] for r in c.get("/api/v1/my-rules").json() if r["title"] == "Disabled one")
    c.patch(f"/api/v1/my-rules/{off}", json={"enabled": False})
    full_run(c, app, "mine")                                                                           # my rules only
    rep = titles()
    assert rep["metadata"]["ruleset"]["name"] == "your-rules" and rep["metadata"]["ruleset"]["rule_count"] == 1
    assert [d["title"] for d in rep["detections"]] == ["My mshta rule"] and rep["detections"][0]["count"] >= 1
    assert os.listdir(s.sessions_dir) == []                                                            # still purged
    full_run(c, app, rid, my_rules=True)                                                               # SigmaHQ-style set plus mine
    assert "My mshta rule" in [d["title"] for d in titles()["detections"]]
    full_run(c, app, rid)                                                                              # without the option: not run
    assert "My mshta rule" not in [d["title"] for d in titles()["detections"]]


# ---------------- notifications, reminders, retention, scheduled updates ----------------
def notices(s) -> list[dict]:
    path = os.path.join(s.data_dir, "dev-outbox.jsonl")
    return [r for r in (json.loads(ln) for ln in open(path).read().splitlines()) if r.get("kind") == "notice"] if os.path.exists(path) else []


def test_me_reports_limits_and_preferences(env):
    s, app, c, _ = env
    me = c.get("/api/v1/auth/me").json()
    assert me["limits"]["max_upload_bytes"] == s.max_upload_bytes and me["limits"]["max_files"] == s.max_files
    assert me["user"]["has_email"] is True and me["user"]["notify_done"] is False and me["user"]["notify_expiry"] is True
    assert c.patch("/api/v1/auth/prefs", json={"notify_done": True, "notify_expiry": False}).status_code == 200
    u = c.get("/api/v1/auth/me").json()["user"]
    assert u["notify_done"] is True and u["notify_expiry"] is False


def test_finished_analysis_email_only_when_asked_and_only_once(env):
    s, app, c, rid = env
    bg = app.state.bg
    full_run(c, app, rid)                                              # not asked, preference off
    assert bg.notify_done() == 0 and notices(s) == []
    full_run(c, app, rid, notify=True)                                 # asked for this analysis
    assert bg.notify_done() == 1
    n = notices(s)
    assert len(n) == 1 and "ready" in n[0]["subject"] and "#/report/" in n[0]["link"] and n[0]["link"].startswith(s.public_url)
    assert bg.notify_done() == 0                                       # never twice
    c.patch("/api/v1/auth/prefs", json={"notify_done": True})
    full_run(c, app, rid)                                              # follows the account setting
    assert bg.notify_done() == 1
    full_run(c, app, rid, notify=False)                                # a per-analysis "no" wins
    assert bg.notify_done() == 0 and len(notices(s)) == 2


def test_expiry_reminder_is_grouped_sent_once_and_can_be_turned_off(env):
    from datetime import timedelta
    s, app, c, rid = env
    bg, ctx = app.state.bg, app.state.ctx
    full_run(c, app, rid)
    full_run(c, app, rid)
    soon = (ctx.clock.now() + timedelta(days=3)).isoformat()
    ctx.store.execute("UPDATE reports SET expires_at=?", (soon,))
    c.patch("/api/v1/auth/prefs", json={"notify_expiry": False})
    assert bg.remind_expiry() == 0                                     # switched off
    c.patch("/api/v1/auth/prefs", json={"notify_expiry": True})
    assert bg.remind_expiry() == 1                                     # one message for both reports
    n = notices(s)
    assert len(n) == 1 and "2 SigmaLens reports" in n[0]["subject"] and n[0]["link"].endswith("#/reports")
    assert bg.remind_expiry() == 0                                     # once per report
    ctx.store.execute("UPDATE reports SET reminded_at=NULL, expires_at=?", ((ctx.clock.now() + timedelta(days=30)).isoformat(),))
    assert bg.remind_expiry() == 0                                     # not close to expiry yet


def test_audit_retention_prunes_old_rows_only(tmp_path):
    from datetime import timedelta
    s, app, c = make(tmp_path, audit_retention_days=30)
    ctx = app.state.ctx
    old = (ctx.clock.now() - timedelta(days=40)).isoformat()
    ctx.store.audit(old, "x", "old_event", "o", "ok")
    ctx.store.audit(ctx.clock.now().isoformat(), "x", "new_event", "n", "ok")
    assert app.state.bg.prune_audit() == 1
    acts = [r["action"] for r in ctx.store.all("SELECT action FROM audit_log")]
    assert "old_event" not in acts and "new_event" in acts and "audit_pruned" in acts
    s2, app2, _ = make(tmp_path / "b", audit_retention_days=0)
    app2.state.ctx.store.audit("2000-01-01T00:00:00+00:00", "x", "ancient", "o", "ok")
    assert app2.state.bg.prune_audit() == 0                            # 0 keeps everything


def test_inactive_users_are_deleted_but_not_admins_or_recent_ones(tmp_path):
    from datetime import timedelta
    s, app, c = make(tmp_path, inactive_user_days=100)
    ctx = app.state.ctx
    now = ctx.clock.now()
    old, recent = (now - timedelta(days=150)).isoformat(), (now - timedelta(days=10)).isoformat()
    for uid, role, created, last in (("old-user", "analyst", old, old), ("never", "analyst", old, None),
                                     ("recent", "analyst", old, recent), ("old-admin", "admin", old, old)):
        ctx.store.execute("INSERT INTO users(id,role,disabled,created_at,last_login_at) VALUES (?,?,0,?,?)", (uid, role, created, last))
    ctx.store.execute("INSERT INTO api_tokens(id,user_id,name,token_hash,created_at) VALUES ('t1','old-user','x','h',?)", (old,))
    assert app.state.bg.prune_inactive_users() == 2
    left = {r["id"] for r in ctx.store.all("SELECT id FROM users")}
    assert "old-user" not in left and "never" not in left and {"recent", "old-admin"} <= left
    assert not ctx.store.one("SELECT 1 FROM api_tokens WHERE user_id='old-user'")
    s2, app2, _ = make(tmp_path / "b", inactive_user_days=0)
    app2.state.ctx.store.execute("INSERT INTO users(id,role,disabled,created_at) VALUES ('x','analyst',0,'2000-01-01T00:00:00+00:00')")
    assert app2.state.bg.prune_inactive_users() == 0                    # 0 keeps everyone


def test_scheduled_ruleset_update_runs_when_due_logs_and_retries_failures(tmp_path, monkeypatch):
    import io as _io
    import tarfile as _tar
    from datetime import timedelta
    s, app, admin = make(tmp_path, ruleset_update_days=7)
    ctx, bg = app.state.ctx, app.state.bg
    buf = _io.BytesIO()
    with _tar.open(fileobj=buf, mode="w:gz") as t:
        data = b"title: T\nid: 00000000-0000-0000-0000-000000000009\nlogsource: {product: windows}\ndetection: {s: {A: b}, condition: s}\nlevel: low\n"
        ti = _tar.TarInfo("sigma-x/rules/windows/r.yml")
        ti.size = len(data)
        t.addfile(ti, _io.BytesIO(data))
    bg.downloader = lambda ref, dest: open(dest, "wb").write(buf.getvalue())
    import sigmalens.rulesets_fetch as rf
    monkeypatch.setattr(rf, "resolve_latest_ref", lambda channel="main": "r2026-12-01")
    assert bg.update_rulesets() == "updated"
    assert ctx.store.one("SELECT version FROM rulesets WHERE name='sigmahq'")["version"] == "r2026-12-01"
    assert bg.update_rulesets() == "not due"                           # a week has not passed
    ctx.store.execute("UPDATE kv SET v=? WHERE k='ruleset_update'", (json.dumps({"at": (ctx.clock.now() - timedelta(days=8)).isoformat(), "ok": True, "result": "updated"}),))
    assert bg.update_rulesets() == "up to date"                        # same release: no download
    monkeypatch.setattr(rf, "resolve_latest_ref", lambda channel="main": (_ for _ in ()).throw(OSError("proxy blocked")))
    ctx.store.execute("UPDATE kv SET v=? WHERE k='ruleset_update'", (json.dumps({"at": (ctx.clock.now() - timedelta(days=8)).isoformat(), "ok": True, "result": "x"}),))
    assert bg.update_rulesets() == "failed" and bg.update_rulesets() == "not due"       # a failure is retried after a day, not every tick
    log = ctx.store.all("SELECT via,status,error FROM ruleset_log ORDER BY id")
    assert [(r["via"], r["status"]) for r in log] == [("scheduler", "ok"), ("scheduler", "unchanged"), ("scheduler", "failed")]
    assert "proxy blocked" in log[-1]["error"]
    s2, app2, _ = make(tmp_path / "off", ruleset_update_days=0)
    assert app2.state.bg.update_rulesets() == "off"


def test_only_one_web_process_runs_the_background_loop(tmp_path):
    from sigmalens.background import Background
    s, app, c = make(tmp_path)
    first = app.state.bg
    other = Background(app.state.ctx)
    assert first.lease() is True and other.lease() is False            # the lease is held
    assert first.lease() is True                                       # and renewed by its holder


# ---------------- correlation rules and the "what we saw" overview ----------------
CORR_RULE = """title: Many mshta launches
name: many_mshta
description: Three or more mshta launches on one host within ten minutes.
level: high
tags: [attack.defense-evasion, attack.t1218.005]
correlation:
  type: event_count
  rules: [mshta_launch]
  group-by: [Computer]
  timespan: 10m
  condition: {gte: 3}
---
title: mshta launch
name: mshta_launch
logsource: {product: windows}
detection:
  selection:
    Image|endswith: '\\\\mshta.exe'
  condition: selection
"""


def corr_events() -> bytes:
    ev = lambda host, minute, img="C:\\Windows\\System32\\mshta.exe": {"Computer": host, "Image": img, "SystemTime": f"2026-03-01T10:{minute:02d}:00Z"}   # noqa: E731
    rows = [ev("A", 0), ev("A", 2), ev("A", 4), ev("B", 1), ev("B", 50), ev("A", 30, "C:\\Windows\\notepad.exe")]
    return "\n".join(json.dumps(r) for r in rows).encode()


def test_correlation_rule_is_checked_and_saved_like_any_rule(env):
    _, app, c, _ = env
    chk = c.post("/api/v1/my-rules/check", json={"yaml": CORR_RULE, "sample": corr_events().decode()}).json()
    assert chk["ok"] and chk["kind"] == "correlation" and chk["techniques"] == ["T1218.005"]
    assert chk["test"]["kind"] == "correlation" and chk["test"]["alert_count"] == 1 and chk["test"]["alerts"][0]["group"] == {"Computer": "a"}                # groups compare case-insensitively
    assert chk["test"]["alerts"][0]["events"] == 3
    assert any("time column" in w for w in chk["warnings"])
    assert c.post("/api/v1/my-rules/check", json={"yaml": CORR_RULE.replace("rules: [mshta_launch]", "rules: [nope]")}).json()["errors"][0].startswith("correlation refers to unknown rule")
    assert not c.post("/api/v1/my-rules/check", json={"yaml": CORR_RULE.replace("condition: {gte: 3}", "condition: 3")}).json()["ok"]
    rid = c.post("/api/v1/my-rules", json={"yaml": CORR_RULE}).json()["id"]
    item = c.get("/api/v1/catalogue", params={"dataset": "mine"}).json()["items"][0]
    assert item["kind"] == "correlation" and item["title"] == "Many mshta launches" and item["id"] == rid     # listed as the correlation, not its helper


def test_correlation_rule_fires_in_a_real_analysis_and_the_report_says_what_it_saw(env):
    s, app, c, rid = env
    c.post("/api/v1/my-rules", json={"yaml": CORR_RULE})
    full_run(c, app, "mine", data=corr_events(), name="events.jsonl")
    rep = c.get("/api/v1/reports").json()[0]
    doc = json.loads(c.get(f"/api/v1/reports/{rep['id']}/files/report.json").content)
    d = doc["detections"]
    assert [x["title"] for x in d] == ["Many mshta launches"] and d[0]["count"] == 1                    # host A only: B was spread over 50 minutes
    assert d[0]["events"][0]["group_keys"] == '{"Computer":"a"}' and d[0]["events"][0]["event_count"] == 3     # the alert row says who and how many
    assert d[0]["first_seen"].startswith("2026-03-01T10:04") and d[0]["techniques"] == ["T1218.005"]
    assert doc["summary"]["rules_skipped"] == 0
    assert doc["overview"]["events"] == 6 and doc["overview"]["sources"][0][0] == "events.jsonl"
    # a correlation needs the data's own time column: logs without one are skipped with a reason, not guessed
    full_run(c, app, "mine", data=b'{"Computer": "A", "Image": "C:\\\\mshta.exe"}\n', name="notime.jsonl")
    doc2 = json.loads(c.get(f"/api/v1/reports/{c.get('/api/v1/reports').json()[0]['id']}/files/report.json").content)
    assert doc2["detections"] == [] and doc2["summary"]["rules_skipped"] == 1


def test_report_overview_lists_channels_and_event_ids(env):
    s, app, c, rid = env
    full_run(c, app, rid)
    rep = c.get("/api/v1/reports").json()[0]
    ov = json.loads(c.get(f"/api/v1/reports/{rep['id']}/files/report.json").content)["overview"]
    assert ov["events"] == 3 and ov["channels"][0][0].endswith("Sysmon/Operational") and ov["channels"][0][1] == 3
    assert dict(ov["event_ids"]) and ov["fields"] > 5


def test_update_follows_the_configured_channel_and_the_admin_can_force_it(tmp_path, monkeypatch):
    import io as _io
    import tarfile as _tar

    import sigmalens.rulesets_fetch as rf
    seen = []
    monkeypatch.setattr(rf, "latest_commit_ref", lambda: seen.append("main") or "a" * 40)
    monkeypatch.setattr(rf, "latest_release_ref", lambda: seen.append("release") or "r2026-07-01")
    buf = _io.BytesIO()
    with _tar.open(fileobj=buf, mode="w:gz") as t:
        data = b"title: T\nid: 00000000-0000-0000-0000-000000000011\nlogsource: {product: windows}\ndetection: {s: {A: b}, condition: s}\nlevel: low\n"
        ti = _tar.TarInfo("sigma-x/rules/windows/r.yml")
        ti.size = len(data)
        t.addfile(ti, _io.BytesIO(data))
    s, app, admin = make(tmp_path, ruleset_update_days=7)                       # default channel: main
    app.state.bg.downloader = lambda ref, dest: open(dest, "wb").write(buf.getvalue())
    assert admin.post("/api/v1/admin/rulesets/update").status_code == 401        # not signed in
    assert login(admin).status_code == 200
    r = admin.post("/api/v1/admin/rulesets/update").json()                       # forced: no waiting for the schedule
    assert r["result"] == "updated" and r["channel"] == "main" and seen == ["main"]
    assert app.state.ctx.store.one("SELECT version FROM rulesets WHERE name='sigmahq'")["version"] == "a" * 40
    assert admin.post("/api/v1/admin/rulesets/update").json()["result"] == "up to date"     # same commit: nothing downloaded again
    s2, app2, a2 = make(tmp_path / "rel", ruleset_channel="release", ruleset_update_days=7)
    app2.state.bg.downloader = app.state.bg.downloader
    assert login(a2).status_code == 200 and a2.post("/api/v1/admin/rulesets/update").json()["channel"] == "release" and seen[-1] == "release"
    with pytest.raises(ValueError):
        Settings(ruleset_channel="nightly")
    add_user(admin, "zed@example.org", "analyst")
    assert user_client(app, "zed@example.org").post("/api/v1/admin/rulesets/update").status_code == 403


def test_current_ruleset_is_the_one_followed_not_the_one_installed_last(tmp_path, monkeypatch):
    import io as _io
    import tarfile as _tar

    import sigmalens.rulesets_fetch as rf
    from sigmalens.engine.rulesets import current

    def archive(title):
        buf = _io.BytesIO()
        with _tar.open(fileobj=buf, mode="w:gz") as t:
            data = f"title: {title}\nid: 00000000-0000-0000-0000-0000000000{abs(hash(title)) % 90 + 10}\nlogsource: {{product: windows}}\ndetection: {{s: {{A: b}}, condition: s}}\nlevel: low\n".encode()
            ti = _tar.TarInfo("sigma-x/rules/windows/r.yml")
            ti.size = len(data)
            t.addfile(ti, _io.BytesIO(data))
        return buf.getvalue()
    s, app, admin = make(tmp_path, ruleset_update_days=7)
    ctx, bg = app.state.ctx, app.state.bg
    blobs = {"c" * 40: archive("Newest commit rule"), "r2026-07-01": archive("Older release rule")}
    bg.downloader = lambda ref, dest: open(dest, "wb").write(blobs[ref])
    ref = ["c" * 40]
    monkeypatch.setattr(rf, "resolve_latest_ref", lambda channel="main": ref[0])
    assert bg.update_rulesets(force=True) == "updated" and current(ctx.store)["version"] == "c" * 40
    rf.fetch_sigmahq(s, ctx.store, ctx.clock, "r2026-07-01", downloader=bg.downloader)         # an admin fetches an older tag by hand: it is now what we follow
    assert current(ctx.store)["version"] == "r2026-07-01"
    ref[0] = "c" * 40
    assert bg.update_rulesets(force=True) == "up to date"                                       # the schedule returns to the newest, no download
    assert current(ctx.store)["version"] == "c" * 40
    assert login(admin).status_code == 200
    lst = admin.get("/api/v1/rulesets").json()
    assert lst[0]["version"] == "c" * 40 and lst[0]["current"] is True and sum(r["current"] for r in lst) == 1     # listed first, so analyses default to it
    cat = admin.get("/api/v1/catalogue", params={"dataset": "sigmahq"}).json()
    assert cat["sigmahq"]["id"] == lst[0]["id"] and cat["items"][0]["title"] == "Newest commit rule"


def test_api_tokens_are_off_by_default_and_the_setting_applies_to_existing_tokens_too(tmp_path):
    from sigmalens.config import Settings as S
    assert S().api_tokens == "off"
    with pytest.raises(ValueError):
        S(api_tokens="maybe")
    s, app, a = make(tmp_path, api_tokens="on")
    assert login(a).status_code == 200
    add_user(a, "tim@example.org", "analyst")
    tim = user_client(app, "tim@example.org")
    assert a.get("/api/v1/auth/me").json()["user"]["api_tokens"] is True
    tok_a = a.post("/api/v1/auth/tokens", json={"name": "ci"}).json()["token"]
    tok_t = tim.post("/api/v1/auth/tokens", json={"name": "ci"}).json()["token"]
    bearer = lambda t: TestClient(app, headers={"Authorization": f"Bearer {t}"})   # noqa: E731
    assert bearer(tok_a).get("/api/v1/reports").status_code == 200 and bearer(tok_t).get("/api/v1/reports").status_code == 200
    for mode, admin_ok, user_ok in (("admin", True, False), ("off", False, False)):
        object.__setattr__(app.state.ctx.s, "api_tokens", mode)                    # the same setting, as a restart would apply it
        assert (bearer(tok_a).get("/api/v1/reports").status_code == 200) is admin_ok
        assert (bearer(tok_t).get("/api/v1/reports").status_code == 200) is user_ok
        assert a.get("/api/v1/auth/me").json()["user"]["api_tokens"] is admin_ok and tim.get("/api/v1/auth/me").json()["user"]["api_tokens"] is False
        assert a.post("/api/v1/auth/tokens", json={"name": "x"}).status_code == (200 if admin_ok else 403)
        assert tim.post("/api/v1/auth/tokens", json={"name": "x"}).status_code == 403
        assert tim.get("/api/v1/auth/tokens").status_code == 200                    # people can still see and delete their tokens
        assert a.get("/api/v1/admin/overview").json()["app"]["api_tokens"] == mode
    tid = tim.get("/api/v1/auth/tokens").json()[0]["id"]
    assert tim.delete(f"/api/v1/auth/tokens/{tid}").status_code == 200
    object.__setattr__(app.state.ctx.s, "api_tokens", "on")
    assert bearer(tok_a).get("/api/v1/reports").status_code == 200                  # switching back on restores existing tokens
    assert bearer(tok_t).get("/api/v1/reports").status_code == 401                  # except the one that was deleted


def test_mail_message_id_uses_the_configured_domain(tmp_path, monkeypatch):
    import smtplib

    from sigmalens import mail
    from sigmalens.config import Settings
    sent = []

    class FakeSMTP:
        def __init__(self, *a, **k): pass
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def starttls(self): pass
        def login(self, *a): pass
        def send_message(self, m): sent.append(m)
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    for dom, want in (("", "@corp.example>"), ("mail.example.net", "@mail.example.net>")):
        monkeypatch.setenv("SL_MAIL_DOMAIN", dom)
        monkeypatch.setenv("SL_SMTP_FROM", "SigmaLens <noreply@corp.example>")
        monkeypatch.setenv("SL_SMTP_HOST", "localhost")
        monkeypatch.setenv("SL_MAIL_BACKEND", "smtp")
        s = Settings()
        assert mail.send(s, "a@b.test", "Hi", "text")
        assert sent[-1]["Message-ID"].endswith(want) and sent[-1]["Date"]
