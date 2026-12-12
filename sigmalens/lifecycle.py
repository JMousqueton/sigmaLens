"""Session lifecycle: isolated workdir, analysis, mandatory purge, report retention, janitor.

Logging policy: IDs, sizes, timings and statuses only. Never event or file content.
"""
import logging
import os
import shutil
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from . import crypto
from .clock import Clock
from .config import Settings
from .store import Store

log = logging.getLogger("sigmalens")


class Cancelled(Exception):
    pass


class AnalysisTimeout(Exception):
    pass


@dataclass
class Context:
    session_id: str
    workdir: str
    deadline: float
    cancel_flag: Callable[[], bool] = lambda: False
    report_id: str = ""
    created_at: datetime | None = None
    expires_at: datetime | None = None

    def check(self) -> None:
        """Analysis code calls this regularly."""
        if self.cancel_flag():
            raise Cancelled()
        if time.monotonic() > self.deadline:
            raise AnalysisTimeout()

    @property
    def db_path(self) -> str:
        return os.path.join(self.workdir, "events.sqlite")


@dataclass
class ReportResult:
    """What an analysis hands back. Files are rendered at analysis time (html, json, csv...)."""
    files: dict[str, bytes]
    summary: dict = field(default_factory=dict)


def iso(t: datetime) -> str:
    return t.isoformat()


class Lifecycle:
    def __init__(self, settings: Settings, store: Store, clock: Clock, sleep=time.sleep):
        self.s, self.store, self.clock, self.sleep = settings, store, clock, sleep
        self.keys = crypto.KeyRing(settings.master_key, settings.master_key_previous) if settings.master_key else None
        os.makedirs(settings.sessions_dir, mode=0o700, exist_ok=True)
        os.makedirs(settings.reports_dir, mode=0o700, exist_ok=True)

    # ---- sessions -------------------------------------------------------
    def session_dir(self, sid: str) -> str:
        uuid.UUID(sid)  # reject anything that is not a UUID (path safety)
        return os.path.join(self.s.sessions_dir, sid)

    def create_session(self, user_id: str | None = None, options: dict | None = None) -> str:
        sid = str(uuid.uuid4())
        os.makedirs(self.session_dir(sid), mode=0o700)
        self.store.execute(
            "INSERT INTO sessions(id,user_id,status,created_at,options) VALUES (?,?,?,?,?)",
            (sid, user_id, "created", iso(self.clock.now()), Store.dumps(options or {})))
        return sid

    def run(self, sid: str, analyze: Callable[[Context], ReportResult],
            cancel_flag: Callable[[], bool] = lambda: False) -> str | None:
        """Run an analysis. Purge always runs. Returns report id if one was produced."""
        now = self.clock.now()
        ctx = Context(sid, self.session_dir(sid), time.monotonic() + self.s.max_duration_seconds,
                      cancel_flag, str(uuid.uuid4()), now,
                      now + timedelta(days=self.s.report_retention_days))
        self._set_status(sid, "running")
        report_id, outcome = None, "failed"
        try:
            result = analyze(ctx)
            report_id = self._store_report(sid, result, ctx)
            outcome = "done"
        except Cancelled:
            outcome = "cancelled"
        except AnalysisTimeout:
            outcome = "timed_out"
        except Exception:
            log.exception("analysis failed session=%s", sid)  # type only, no content
            outcome = "failed"
        finally:
            purged = self.purge(sid)
            self._finish(sid, outcome, report_id, purged)
        return report_id

    def _set_status(self, sid: str, status: str) -> None:
        self.store.execute("UPDATE sessions SET status=? WHERE id=?", (status, sid))

    def _finish(self, sid: str, outcome: str, report_id: str | None, purged: bool) -> None:
        now = iso(self.clock.now())
        if purged:
            self.store.execute(
                "UPDATE sessions SET status=?, finished_at=?, purged_at=?, purge_status='purged' WHERE id=?",
                (outcome, now, now, sid))
            if report_id:  # only now may the report show as completed
                self.store.execute("UPDATE reports SET status='completed' WHERE id=?", (report_id,))
        else:
            self.store.execute(
                "UPDATE sessions SET status=?, finished_at=?, purge_status='purge_failed' WHERE id=?",
                (outcome, now, sid))
            log.error("ALERT purge_failed session=%s", sid)

    # ---- purge ----------------------------------------------------------
    def purge(self, sid: str) -> bool:
        """Delete the whole session dir with retries and verify it is gone."""
        path = self.session_dir(sid)
        for attempt in range(self.s.purge_retries):
            self.store.execute("UPDATE sessions SET purge_attempts=purge_attempts+1 WHERE id=?", (sid,))
            try:
                if os.path.lexists(path):
                    shutil.rmtree(path)
            except OSError:
                log.warning("purge attempt failed session=%s attempt=%d", sid, attempt + 1)
            if not os.path.lexists(path):
                return True
            self.sleep(2 ** attempt)
        return False

    # ---- reports --------------------------------------------------------
    def _store_report(self, sid: str, result: ReportResult, ctx: Context) -> str:
        rid, now, expires = ctx.report_id, ctx.created_at, ctx.expires_at
        assert now is not None and expires is not None
        final = os.path.join(self.s.reports_dir, rid)
        tmp = final + ".tmp"
        os.makedirs(tmp, mode=0o700)
        size = 0
        dek = os.urandom(32) if self.keys else None
        if dek:
            assert self.keys is not None
            with open(os.path.join(tmp, "key.json"), "wb") as f:
                f.write(self.keys.wrap(rid, dek))
        for name, data in result.files.items():
            if os.path.basename(name) != name or name == "key.json":
                raise ValueError("invalid report file name")
            blob = crypto.encrypt(dek, rid, name, data) if dek else data
            with open(os.path.join(tmp, name + (".enc" if dek else "")), "wb") as f:
                f.write(blob)
            size += len(blob)
        os.rename(tmp, final)
        owner = self.store.one("SELECT user_id FROM sessions WHERE id=?", (sid,))
        self.store.execute(
            "INSERT INTO reports(id,session_id,user_id,created_at,expires_at,status,storage_path,size_bytes,summary)"
            " VALUES (?,?,?,?,?,?,?,?,?)",
            (rid, sid, owner["user_id"] if owner else None, iso(now), iso(expires),
             "analysis_done_purging", final, size, Store.dumps(result.summary)))
        return rid

    def read_report_file(self, row, name: str) -> bytes:
        """Read (and decrypt, if encrypted) one file of a stored report."""
        d = row["storage_path"]
        enc = os.path.join(d, name + ".enc")
        if os.path.exists(enc):
            if not self.keys:
                raise crypto.CryptoError("report is encrypted but no master key is configured")
            with open(os.path.join(d, "key.json"), "rb") as f:
                dek = self.keys.unwrap(row["id"], f.read())
            with open(enc, "rb") as f:
                return crypto.decrypt(dek, row["id"], name, f.read())
        with open(os.path.join(d, name), "rb") as f:
            return f.read()

    def delete_report(self, rid: str, reason: str, actor: str = "system") -> bool:
        row = self.store.one("SELECT storage_path FROM reports WHERE id=?", (rid,))
        if not row:
            return False
        shutil.rmtree(row["storage_path"], ignore_errors=True)
        self.store.execute("DELETE FROM reports WHERE id=?", (rid,))
        self.store.audit(iso(self.clock.now()), actor, f"report_deleted:{reason}", rid, "ok")
        return True

    # ---- janitor --------------------------------------------------------
    def janitor(self) -> dict:
        now = self.clock.now()
        stats = {"expired": 0, "orphans": 0, "purge_retried": 0}
        for r in self.store.all("SELECT id FROM reports WHERE expires_at<=?", (iso(now),)):
            if self.delete_report(r["id"], "expired"):
                stats["expired"] += 1
        grace = timedelta(seconds=self.s.orphan_grace_seconds)
        known = {r["id"]: r for r in self.store.all("SELECT id,created_at,purge_status FROM sessions")}
        for name in os.listdir(self.s.sessions_dir):
            try:
                self.session_dir(name)
            except ValueError:
                continue  # not ours, leave alone
            row = known.get(name)
            if row:
                age = now - datetime.fromisoformat(row["created_at"])
            else:
                age = now - datetime.fromtimestamp(
                    os.lstat(os.path.join(self.s.sessions_dir, name)).st_mtime, tz=now.tzinfo)
            retry = row is not None and row["purge_status"] == "purge_failed"
            if age < grace and not retry:
                continue
            if self.purge(name):
                stats["orphans"] += 1
                if row:
                    t = iso(now)
                    self.store.execute(
                        "UPDATE sessions SET purge_status='purged', purged_at=?,"
                        " status=CASE WHEN status IN ('created','running') THEN 'failed' ELSE status END"
                        " WHERE id=?", (t, name))
                    self.store.execute(
                        "UPDATE reports SET status='completed' WHERE session_id=? AND status='analysis_done_purging'",
                        (name,))
                if retry:
                    stats["purge_retried"] += 1
        return stats
