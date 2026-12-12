import os
import time
from datetime import UTC, datetime, timedelta

import pytest

from sigmalens.clock import FakeClock
from sigmalens.config import Settings
from sigmalens.lifecycle import Lifecycle, ReportResult
from sigmalens.store import Store

T0 = datetime(2026, 1, 1, tzinfo=UTC)


@pytest.fixture
def env(tmp_path):
    s = Settings(data_dir=str(tmp_path), max_duration_seconds=1)
    clock = FakeClock(T0)
    lc = Lifecycle(s, Store(s.meta_db), clock, sleep=lambda _: None)
    return s, clock, lc


def dirty(ctx):
    """Leave every kind of artifact a real analysis would."""
    for n in ("events.sqlite", "events.sqlite-wal", "events.sqlite-shm", "upload.evtx"):
        open(os.path.join(ctx.workdir, n), "wb").write(b"x")
    os.makedirs(os.path.join(ctx.workdir, "extracted", "a"))
    open(os.path.join(ctx.workdir, "extracted", "a", "t.tmp"), "w").write("x")


def ok(ctx):
    dirty(ctx)
    return ReportResult({"report.html": b"<html></html>", "report.json": b"{}"}, {"events": 1})


def check_clean(s, sid):
    assert not os.path.lexists(os.path.join(s.sessions_dir, sid))


def test_success(env):
    s, clock, lc = env
    sid = lc.create_session()
    rid = lc.run(sid, ok)
    check_clean(s, sid)
    r = lc.store.one("SELECT * FROM reports WHERE id=?", (rid,))
    assert r["status"] == "completed"
    assert datetime.fromisoformat(r["expires_at"]) == T0 + timedelta(days=90)
    assert sorted(os.listdir(r["storage_path"])) == ["report.html", "report.json"]
    assert lc.store.one("SELECT purge_status FROM sessions WHERE id=?", (sid,))[0] == "purged"


@pytest.mark.parametrize("kind", ["failed", "cancelled", "timed_out"])
def test_purge_on_abnormal_end(env, kind):
    s, clock, lc = env

    def boom(ctx):
        dirty(ctx)
        if kind == "failed":
            raise RuntimeError("x")
        if kind == "cancelled":
            ctx.cancel_flag = lambda: True
        else:
            time.sleep(1.1)
        ctx.check()

    sid = lc.create_session()
    assert lc.run(sid, boom) is None
    check_clean(s, sid)
    assert lc.store.one("SELECT status FROM sessions WHERE id=?", (sid,))[0] == kind
    assert lc.store.one("SELECT count(*) FROM reports")[0] == 0


def test_purge_failure_blocks_completed_and_janitor_recovers(env, monkeypatch):
    s, clock, lc = env
    import shutil
    real = shutil.rmtree
    monkeypatch.setattr(shutil, "rmtree", lambda p: (_ for _ in ()).throw(OSError("busy")))
    sid = lc.create_session()
    rid = lc.run(sid, ok)
    assert lc.store.one("SELECT status FROM reports WHERE id=?", (rid,))[0] == "analysis_done_purging"
    assert lc.store.one("SELECT purge_status FROM sessions WHERE id=?", (sid,))[0] == "purge_failed"
    monkeypatch.setattr(shutil, "rmtree", real)
    stats = lc.janitor()
    assert stats["purge_retried"] == 1
    check_clean(s, sid)
    assert lc.store.one("SELECT status FROM reports WHERE id=?", (rid,))[0] == "completed"


def test_janitor_cleans_crashed_orphans_after_grace(env):
    s, clock, lc = env
    sid = lc.create_session()           # crashed worker: row says created, files remain
    open(os.path.join(lc.session_dir(sid), "events.sqlite"), "w").write("x")
    stray = os.path.join(s.sessions_dir, "7b0e2a5e-0000-4000-8000-000000000000")
    os.makedirs(stray)                  # no metadata row at all
    clock.set(T0 + timedelta(minutes=30))
    assert lc.janitor()["orphans"] == 0  # within grace, untouched
    clock.set(T0 + timedelta(hours=3))
    os.utime(stray, (0, 0))
    assert lc.janitor()["orphans"] == 2
    assert os.listdir(s.sessions_dir) == []
    assert lc.store.one("SELECT status FROM sessions WHERE id=?", (sid,))[0] == "failed"


def test_retention_day_89_and_90(env):
    s, clock, lc = env
    rid = lc.run(lc.create_session(), ok)
    clock.set(T0 + timedelta(days=89, hours=23))
    assert lc.janitor()["expired"] == 0
    assert lc.store.one("SELECT count(*) FROM reports")[0] == 1
    clock.set(T0 + timedelta(days=90, seconds=1))
    assert lc.janitor()["expired"] == 1
    assert not os.path.exists(os.path.join(s.reports_dir, rid))
    a = lc.store.one("SELECT * FROM audit_log")
    assert a["action"] == "report_deleted:expired" and a["object_id"] == rid


def test_user_delete_is_audited(env):
    s, clock, lc = env
    rid = lc.run(lc.create_session(), ok)
    assert lc.delete_report(rid, "user_deleted", actor="u1")
    assert lc.store.one("SELECT action,actor FROM audit_log")["action"] == "report_deleted:user_deleted"


def test_session_id_path_traversal_rejected(env):
    _, _, lc = env
    with pytest.raises(ValueError):
        lc.session_dir("../../etc")


def test_symlink_in_session_not_followed(env, tmp_path):
    s, clock, lc = env
    victim = tmp_path / "victim"
    victim.mkdir()
    (victim / "keep").write_text("k")

    def evil(ctx):
        os.symlink(str(victim), os.path.join(ctx.workdir, "link"))
        return ok(ctx)

    sid = lc.create_session()
    lc.run(sid, evil)
    check_clean(s, sid)
    assert (victim / "keep").exists()
