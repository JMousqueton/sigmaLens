"""Work that needs the network or the mail server, so it runs in the web process (the worker has neither):
analysis-finished emails, expiry reminders, scheduled SigmaHQ updates and audit-log retention.

One loop, started with the app. If several web processes run, a lease in the metadata database makes only one of
them do the work. Emails carry links and counts only, never log content, and go only to people who left them on."""
import asyncio
import json
import logging
import os
import time
from datetime import datetime, timedelta

from . import identity as ident
from . import mail
from .engine.rulesets import log_event, set_current
from .routes.common import Ctx

log = logging.getLogger("sigmalens.background")
TICK_SECONDS, LEASE_SECONDS, MAINTENANCE_SECONDS, MAIL_BACKOFF_SECONDS = 30, 90, 3600, 300


class Background:
    def __init__(self, c: Ctx):
        self.c, self.s = c, c.s
        self.holder = f"{os.getpid()}-{os.urandom(4).hex()}"
        self._mail_pause = 0.0
        self._last_maintenance = 0.0
        self.downloader = None   # tests replace it; None means the real download

    # ---- scheduling -------------------------------------------------
    async def loop(self) -> None:
        while True:
            try:
                await asyncio.to_thread(self.tick)
            except Exception:   # a bad tick must never stop the loop
                log.exception("background tick failed")
            await asyncio.sleep(TICK_SECONDS)

    def lease(self) -> bool:
        now = time.time()
        cur = self.c.store.execute(
            "INSERT INTO kv(k,v) VALUES('bg_lease',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v "
            "WHERE substr(kv.v,1,instr(kv.v,'|')-1)=? OR CAST(substr(kv.v,instr(kv.v,'|')+1) AS REAL)<?",
            (f"{self.holder}|{now}", self.holder, now - LEASE_SECONDS))
        return cur.rowcount > 0

    def tick(self, maintenance: bool | None = None) -> None:
        if not self.lease():
            return
        self.notify_done()
        self.remind_expiry()
        due = time.time() - self._last_maintenance > MAINTENANCE_SECONDS
        if maintenance or (maintenance is None and due):
            self._last_maintenance = time.time()
            self.maintenance()

    # ---- helpers ----------------------------------------------------
    def _link(self, path: str = "") -> str:
        return self.s.public_url.rstrip("/") + "/" + path

    def _address(self, row) -> str | None:
        return ident.decrypt_email(self.s, row["email_enc"], row["email_hash"]) if row["email_enc"] else None

    def _paused(self) -> bool:
        return time.time() < self._mail_pause

    def _sent(self, ok: bool) -> bool:
        if not ok:
            self._mail_pause = time.time() + MAIL_BACKOFF_SECONDS   # do not hammer a mail server that just refused us
        return ok

    # ---- analysis finished ------------------------------------------
    def notify_done(self) -> int:
        c, sent = self.c, 0
        hour_ago = (c.clock.now() - timedelta(hours=1)).isoformat()
        rows = c.store.all(
            "SELECT j.id, j.status, j.report_id, j.options, u.email_enc, u.email_hash, u.notify_done FROM jobs j JOIN users u ON u.id=j.user_id "
            "WHERE j.notified=0 AND j.status IN ('done','failed','timed_out') AND j.finished_at>? AND u.disabled=0", (hour_ago,))
        for r in rows:
            asked = json.loads(r["options"]).get("notify")
            if not (r["notify_done"] if asked is None else asked) or not r["email_enc"]:
                c.store.execute("UPDATE jobs SET notified=1 WHERE id=?", (r["id"],))   # nobody to tell: do not look at it again
                continue
            if self._paused():
                break
            to = self._address(r)
            if not to:
                c.store.execute("UPDATE jobs SET notified=1 WHERE id=?", (r["id"],))
                continue
            ok = r["status"] == "done" and r["report_id"]
            n = None
            if ok:
                rep = c.store.one("SELECT summary FROM reports WHERE id=?", (r["report_id"],))
                n = json.loads(rep["summary"]).get("detections") if rep else None
            if self._sent(mail.analysis_done(self.s, to, self._link(f"#/report/{r['report_id']}" if ok else ""), bool(ok), n)):
                c.store.execute("UPDATE jobs SET notified=1 WHERE id=?", (r["id"],))
                sent += 1
        return sent

    # ---- report expiry reminders ------------------------------------
    def remind_expiry(self) -> int:
        c, days = self.c, self.s.expiry_reminder_days
        if days <= 0:
            return 0
        now = c.clock.now()
        rows = c.store.all(
            "SELECT r.id, r.user_id, r.created_at, r.summary, u.email_enc, u.email_hash FROM reports r JOIN users u ON u.id=r.user_id "
            "WHERE r.status='completed' AND r.reminded_at IS NULL AND r.expires_at>? AND r.expires_at<=? AND u.notify_expiry=1 AND u.disabled=0 "
            "AND u.email_enc IS NOT NULL ORDER BY r.created_at", (now.isoformat(), (now + timedelta(days=days)).isoformat()))
        by_user: dict[str, list] = {}
        for r in rows:
            by_user.setdefault(r["user_id"], []).append(r)
        sent = 0
        for items in by_user.values():
            if self._paused():
                break
            to = self._address(items[0])
            if not to:
                continue
            body = [(i["created_at"][:10], json.loads(i["summary"]).get("detections"), self._link(f"#/report/{i['id']}")) for i in items]
            if self._sent(mail.reports_expiring(self.s, to, body, days, self._link("#/reports"))):
                c.store.execute(f"UPDATE reports SET reminded_at=? WHERE id IN ({','.join('?' * len(items))})",   # noqa: S608
                                (now.isoformat(), *[i["id"] for i in items]))
                sent += 1
        return sent

    # ---- slow jobs ---------------------------------------------------
    def maintenance(self) -> dict:
        return {"audit_pruned": self.prune_audit(), "users_pruned": self.prune_inactive_users(), "ruleset": self.update_rulesets(),
                "hayabusa": self.update_source("hayabusa") if self.s.hayabusa_rules else "off"}

    def prune_inactive_users(self) -> int:
        """Non-admin accounts with no sign-in and no API token use for SL_INACTIVE_USER_DAYS are deleted with their reports,
        rules, passkeys, tokens, sessions and jobs (0 keeps them forever). Admins are never removed this way."""
        c, days = self.c, self.s.inactive_user_days
        if days <= 0:
            return 0
        cutoff = (c.clock.now() - timedelta(days=days)).isoformat()
        rows = c.store.all(
            "SELECT u.id FROM users u WHERE u.role<>'admin' "
            "AND MAX(COALESCE(u.last_login_at,''), u.created_at, COALESCE((SELECT MAX(t.last_used) FROM api_tokens t WHERE t.user_id=u.id),'')) < ? "
            "AND NOT EXISTS (SELECT 1 FROM jobs j WHERE j.user_id=u.id AND j.status IN ('queued','running'))", (cutoff,))
        for r in rows:
            uid = r["id"]
            for rep in c.store.all("SELECT id FROM reports WHERE user_id=?", (uid,)):
                c.lc.delete_report(rep["id"], "user_inactive")
            for table in ("passkeys", "api_tokens", "auth_sessions", "user_rules", "jobs"):
                c.store.execute(f"DELETE FROM {table} WHERE user_id=?", (uid,))   # noqa: S608
            c.store.execute("DELETE FROM users WHERE id=?", (uid,))
            c.audit("system", "user_deleted_inactive", uid)
        return len(rows)

    def prune_audit(self) -> int:
        """Audit and ruleset-log rows older than SL_AUDIT_RETENTION_DAYS are deleted (0 keeps them forever)."""
        c, days = self.c, self.s.audit_retention_days
        if days <= 0:
            return 0
        cutoff = (c.clock.now() - timedelta(days=days)).isoformat()
        n = c.store.execute("DELETE FROM audit_log WHERE ts<?", (cutoff,)).rowcount
        n += c.store.execute("DELETE FROM ruleset_log WHERE ts<?", (cutoff,)).rowcount
        if n:
            c.audit("system", "audit_pruned", f"{n} rows older than {days} days")
        return n

    def update_rulesets(self, force: bool = False) -> str:
        """Fetch the newest SigmaHQ rules (SL_RULESET_CHANNEL: the main branch or the latest release) when due, or now with
        force=True (the admin button). Failures are retried after a day and are visible in the admin Rulesets tab."""
        return self.update_source("sigmahq", force)

    def update_source(self, name: str, force: bool = False) -> str:
        """The same schedule for any of rulesets_fetch.SOURCES. SigmaHQ follows SL_RULESET_CHANNEL; the others follow their newest commit."""
        from . import rulesets_fetch as rf
        c, days = self.c, self.s.ruleset_update_days
        if days <= 0 and not force:
            return "off"
        key = "ruleset_update" if name == "sigmahq" else f"ruleset_update:{name}"
        channel = self.s.ruleset_channel if name == "sigmahq" else "main"
        now = c.clock.now()
        row = c.store.one("SELECT v FROM kv WHERE k=?", (key,))
        last = json.loads(row["v"]) if row else None
        wait = timedelta(days=max(days, 1)) if last and last["ok"] else timedelta(days=1)
        if last and not force and now - datetime.fromisoformat(last["at"]) < wait:
            return "not due"
        ok, result = True, "updated"
        try:
            ref = rf.resolve_latest_ref(channel) if name == "sigmahq" else rf.latest_commit_ref(rf.SOURCES[name].repo)
            have = c.store.one("SELECT id FROM rulesets WHERE name=? AND version=?", (name, ref))
            if have:
                if name == "sigmahq":
                    set_current(c.store, have["id"])   # already installed (maybe before a different one): make it the one we follow
                log_event(c.store, c.clock, "fetch", "scheduler", "system", "unchanged", ref=ref, ruleset_id=have["id"])
                result = "up to date"
            else:
                rf.fetch_ruleset(self.s, c.store, c.clock, name, ref, via="scheduler", actor="system", **({"downloader": self.downloader} if self.downloader else {}))
        except Exception as e:
            ok, result = False, "failed"
            log_event(c.store, c.clock, "fetch", "scheduler", "system", "failed", error=f"{type(e).__name__}: {e}")
        c.store.execute("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                        (key, json.dumps({"at": now.isoformat(), "ok": ok, "result": result, "channel": channel})))
        return result
