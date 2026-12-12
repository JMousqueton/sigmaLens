"""Database-backed job queue. The API enqueues; the worker claims atomically."""
import time

from .clock import Clock
from .store import Store


class Jobs:
    def __init__(self, store: Store, clock: Clock):
        self.store, self.clock = store, clock

    def enqueue(self, sid: str, user_id: str | None, options: dict) -> None:
        self.store.execute("INSERT INTO jobs(id,user_id,status,options,created_at) VALUES (?,?,?,?,?)",
                           (sid, user_id, "queued", Store.dumps(options), self.clock.now().isoformat()))

    def claim(self):
        with self.store.lock:
            row = self.store.db.execute(
                "UPDATE jobs SET status='running', stage='starting', started_at=? WHERE id=("
                "SELECT id FROM jobs WHERE status='queued' ORDER BY created_at LIMIT 1) AND status='queued' "
                "RETURNING id,user_id,options", (self.clock.now().isoformat(),)).fetchone()
            self.store.db.commit()
        return row

    def progress(self, sid: str, stage: str, pct: int, info: dict) -> None:
        self.store.execute("UPDATE jobs SET stage=?, pct=?, info=? WHERE id=? AND status='running'",
                           (stage, pct, Store.dumps(info), sid))

    def finish(self, sid: str, status: str, report_id: str | None, error: str | None = None) -> None:
        self.store.execute("UPDATE jobs SET status=?, finished_at=?, report_id=?, error=?, "
                           "stage=CASE WHEN ?='done' THEN 'done' ELSE stage END, "
                           "pct=CASE WHEN ?='done' THEN 100 ELSE pct END WHERE id=?",
                           (status, self.clock.now().isoformat(), report_id, error, status, status, sid))

    def request_cancel(self, sid: str) -> str:
        """Queued jobs are cancelled outright; running ones stop at their next checkpoint."""
        with self.store.lock:
            cur = self.store.db.execute("UPDATE jobs SET status='cancelled', finished_at=? "
                                        "WHERE id=? AND status='queued'", (self.clock.now().isoformat(), sid))
            if cur.rowcount:
                self.store.db.commit()
                return "cancelled"
            self.store.db.execute("UPDATE jobs SET cancel=1 WHERE id=? AND status='running'", (sid,))
            self.store.db.commit()
        return "cancelling"

    def cancel_flag(self, sid: str):
        state = {"at": 0.0, "cancel": False}

        def flag() -> bool:
            if time.monotonic() - state["at"] > 0.3:
                r = self.store.one("SELECT cancel FROM jobs WHERE id=?", (sid,))
                state["at"], state["cancel"] = time.monotonic(), bool(r and r["cancel"])
            return bool(state["cancel"])
        return flag

    def get(self, sid: str):
        return self.store.one("SELECT * FROM jobs WHERE id=?", (sid,))
