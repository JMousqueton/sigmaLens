"""admin routes."""
import json
import os
import platform
import shutil
import sqlite3
import time
import uuid
from datetime import datetime, timedelta

from fastapi import HTTPException, Query, Request
from pydantic import BaseModel, Field

from .. import identity as ident
from ..engine.rulesets import log_event
from ..engine.rulesets import register as register_ruleset
from .common import ROLES, STARTED, VERSION


def register(app, api, d) -> None:
    s, c, need = d.s, d.c, d.need

    class RegisterIn(BaseModel):
        name: str = Field(max_length=80)
        version: str = Field(max_length=80)
        subdir: str = Field(max_length=200)

    @api.post("/admin/rulesets/register")
    def rulesets_register(body: RegisterIn, req: Request):
        p = need(req, "admin")
        base = os.path.realpath(os.path.join(s.data_dir, "rulesets"))
        path = os.path.realpath(os.path.join(base, body.subdir))
        if not path.startswith(base + os.sep) or not os.path.isdir(path):
            raise HTTPException(422, "Ruleset directory must exist under <data>/rulesets")
        rid = register_ruleset(c.store, c.clock, body.name, "local", body.version, path)
        c.audit(p.id, "ruleset_registered", rid)
        log_event(c.store, c.clock, "register", "admin", p.id, "ok", ref=body.version, ruleset_id=rid,
                  rule_count=c.store.one("SELECT rule_count FROM rulesets WHERE id=?", (rid,))["rule_count"])
        return {"id": rid}

    class FetchIn(BaseModel):
        ref: str = Field(pattern=r"^[A-Za-z0-9._\-/]{1,100}$")

    @api.post("/admin/rulesets/fetch")
    def rulesets_fetch(body: FetchIn, req: Request):
        p = need(req, "admin")
        from ..rulesets_fetch import fetch_sigmahq
        try:
            rid = fetch_sigmahq(s, c.store, c.clock, body.ref, via="admin", actor=p.id)   # logs success and failure itself
        except Exception as e:
            c.audit(p.id, "ruleset_fetch", body.ref, "failed")
            raise HTTPException(502, f"Fetch failed: {type(e).__name__}") from None
        c.audit(p.id, "ruleset_fetched", rid)
        return {"id": rid}

    @api.post("/admin/rulesets/update")
    def rulesets_update_now(req: Request, source: str = Query("sigmahq", pattern="^(sigmahq|hayabusa)$")):
        """Fetch the newest rules of a source now (SigmaHQ by the configured channel), without waiting for the schedule."""
        p = need(req, "admin")
        result = app.state.bg.update_source(source, force=True)
        c.audit(p.id, "ruleset_update_now", f"{source}: {result}")
        last = c.store.one("SELECT v FROM kv WHERE k=?", ("ruleset_update" if source == "sigmahq" else f"ruleset_update:{source}",))
        if result == "failed":
            row = c.store.one("SELECT error FROM ruleset_log ORDER BY id DESC LIMIT 1")
            raise HTTPException(502, "Update failed: " + ((row["error"] if row else "") or "see the update log")[:200])
        return {"result": result, "channel": s.ruleset_channel, "state": json.loads(last["v"]) if last else None}

    @api.get("/admin/rulesets/log")
    def rulesets_log(req: Request, limit_: int = Query(100, alias="limit")):
        need(req, "admin")
        return [dict(r) for r in c.store.all("SELECT * FROM ruleset_log ORDER BY id DESC LIMIT ?", (max(1, min(limit_, 500)),))]

    class UserIn(BaseModel):
        email: str = Field(max_length=254)
        role: str

    @api.post("/admin/users")
    def user_create(body: UserIn, req: Request):
        """Invite: only the keyed hash of the address is stored. The person signs in with an emailed code."""
        p = need(req, "admin")
        email = ident.normalize(body.email)
        if not email:
            raise HTTPException(422, "Enter a valid email address")
        if body.role not in ROLES:
            raise HTTPException(422, "Invalid role")
        eh = ident.email_hash(s, email)
        if c.store.one("SELECT 1 FROM users WHERE email_hash=?", (eh,)):
            raise HTTPException(409, "Account already exists")
        uid = str(uuid.uuid4())
        c.store.execute("INSERT INTO users(id,email_hash,role,created_at,email_enc) VALUES (?,?,?,?,?)",
                        (uid, eh, body.role, c.clock.now().isoformat(), ident.encrypt_email(s, email)))
        c.audit(p.id, "user_created", uid)
        return {"id": uid}

    class UserPatch(BaseModel):
        role: str | None = None
        disabled: bool | None = None

    @api.patch("/admin/users/{uid}")
    def user_patch(uid: str, body: UserPatch, req: Request):
        p = need(req, "admin")
        if uid == p.id:
            raise HTTPException(409, "You cannot change your own role or disable yourself")
        if body.role is not None:
            if body.role not in ROLES:
                raise HTTPException(422, "Invalid role")
            c.store.execute("UPDATE users SET role=? WHERE id=?", (body.role, uid))
        if body.disabled is not None:
            c.store.execute("UPDATE users SET disabled=? WHERE id=?", (int(body.disabled), uid))
            if body.disabled:
                c.store.execute("DELETE FROM auth_sessions WHERE user_id=?", (uid,))
        c.audit(p.id, "user_updated", uid)
        return {"ok": True}

    @api.get("/admin/users")
    def users_list(req: Request):
        p = need(req, "admin")
        c.audit(p.id, "users_listed", "-")   # decrypted addresses leave the database here
        rows = [dict(r) for r in c.store.all(
            "SELECT u.id,u.email_hash,u.email_enc,u.role,u.disabled,u.created_at,u.last_login_at,"
            "(SELECT COUNT(*) FROM passkeys k WHERE k.user_id=u.id) AS passkeys FROM users u ORDER BY u.created_at")]
        for r in rows:
            r["email"] = ident.decrypt_email(s, r.pop("email_enc"), r.pop("email_hash") or "")
        return rows

    # ---------------- admin: operational overview (no event content, no addresses) ----------------
    TABLES = ("users", "passkeys", "auth_sessions", "api_tokens", "sessions", "uploads", "jobs", "reports",
              "rulesets", "login_codes", "challenges", "audit_log")

    def dir_size(path: str) -> tuple[int, int]:
        total = files = 0
        for root, _d, names in os.walk(path):
            for n in names:
                try:
                    total += os.lstat(os.path.join(root, n)).st_size
                    files += 1
                except OSError:
                    pass
        return total, files

    def ago(iso_ts: str | None) -> float | None:
        if not iso_ts:
            return None
        return max(0.0, (c.clock.now() - datetime.fromisoformat(iso_ts)).total_seconds())

    auto_sources = ["sigmahq"] + (["hayabusa"] if s.hayabusa_rules else [])

    @api.get("/admin/overview")
    def admin_overview(req: Request):
        need(req, "admin")
        q = c.store
        now = c.clock.now()

        def by(sql: str, args: tuple = ()) -> dict:
            return {r[0]: r[1] for r in q.all(sql, args)}
        db_size = os.path.getsize(s.meta_db) if os.path.exists(s.meta_db) else 0
        wal = s.meta_db + "-wal"
        usage = shutil.disk_usage(s.data_dir)
        rep_bytes, rep_files = dir_size(s.reports_dir) if os.path.isdir(s.reports_dir) else (0, 0)
        sess_dirs = [d for d in os.listdir(s.sessions_dir)] if os.path.isdir(s.sessions_dir) else []
        sess_bytes = sum(dir_size(os.path.join(s.sessions_dir, d))[0] for d in sess_dirs[:200])
        hb = q.one("SELECT v FROM kv WHERE k='worker_heartbeat'")
        jan = q.one("SELECT v FROM kv WHERE k='janitor_last'")
        hb_age = ago(hb["v"]) if hb else None
        jobs_by = by("SELECT status, COUNT(*) FROM jobs GROUP BY status")
        oldest = q.one("SELECT MIN(created_at) AS t FROM jobs WHERE status='queued'")["t"]
        week = (now + timedelta(days=7)).isoformat()
        per_day = by("SELECT substr(created_at,1,10), COUNT(*) FROM reports WHERE created_at>=? GROUP BY 1",
                     ((now - timedelta(days=13)).date().isoformat(),))
        days = [((now - timedelta(days=i)).date().isoformat()) for i in range(13, -1, -1)]
        jobs_recent = [{"id": r["id"][:8], "status": r["status"], "stage": r["stage"], "pct": r["pct"], "created_at": r["created_at"],
                        "finished_at": r["finished_at"], "error": r["error"]}
                       for r in q.all("SELECT * FROM jobs ORDER BY created_at DESC LIMIT 15")]
        smtp_ok = bool(s.smtp_host and s.smtp_from)
        warnings = []
        if hb_age is None or hb_age > 60:
            warnings.append("No worker heartbeat in the last minute: uploaded analyses will wait in the queue.")
        if s.mail_backend == "dev":
            warnings.append("Mail backend is 'dev': codes are written to disk, nobody receives an email.")
        elif not smtp_ok:
            warnings.append("SMTP is not fully configured (SL_SMTP_HOST and SL_SMTP_FROM): nobody can sign in.")
        if not s.secure_cookies:
            warnings.append("Cookies are not marked Secure (SL_INSECURE_COOKIES=1). Use only for local development.")
        if s.default_role == "viewer" and not s.allowed_email_domains:
            warnings.append("Only invited accounts can sign in (no SL_ALLOWED_EMAIL_DOMAINS), and the default role cannot analyse.")
        elif s.default_role == "viewer":
            warnings.append("Self-created accounts get the 'viewer' role, which cannot upload logs. Set SL_DEFAULT_ROLE=analyst.")
        newest = q.one("SELECT MAX(created_at) AS t FROM rulesets")["t"]
        if newest and (ago(newest) or 0) > 30 * 86400:
            warnings.append("The newest ruleset is more than 30 days old. Fetch a newer SigmaHQ release in the Rulesets tab.")
        if q.one("SELECT 1 FROM ruleset_log WHERE id=(SELECT MAX(id) FROM ruleset_log) AND status='failed'"):
            warnings.append("The last ruleset update failed. See the Rulesets tab.")
        if q.one("SELECT 1 FROM sessions WHERE purge_status='purge_failed'"):
            warnings.append("Some sessions failed to purge. Raw logs may still be on disk; the janitor retries hourly.")
        if usage.free < 0.1 * usage.total:
            warnings.append("Less than 10% free disk space.")
        return {
            "generated_at": now.isoformat(), "warnings": warnings,
            "app": {"version": VERSION, "python": platform.python_version(), "platform": platform.platform(terse=True),
                    "sqlite": sqlite3.sqlite_version, "started_at": datetime.fromtimestamp(STARTED, now.tzinfo).isoformat(),
                    "uptime_seconds": int(time.time() - STARTED), "public_url": s.public_url,
                    "encryption": bool(s.master_key), "anon_mode": s.anon_mode, "api_tokens": s.api_tokens,
                    "api_tokens_existing": q.one("SELECT COUNT(*) AS n FROM api_tokens")["n"], "retention_days": s.report_retention_days,
                    "matched_events": s.report_include_matched_events, "default_role": s.default_role,
                    "allowed_domains": list(s.allowed_email_domains), "admin_accounts": len(d.admin_hashes),
                    "secure_cookies": s.secure_cookies, "trust_proxy": s.trust_proxy,
                    "limits": {"upload_bytes": s.max_upload_bytes, "files": s.max_files, "events": s.max_events,
                               "duration_seconds": s.max_duration_seconds, "sessions_per_day": s.quota_sessions_per_day,
                               "storage_bytes_per_user": s.quota_storage_bytes}},
            "mail": {"backend": s.mail_backend, "host": s.smtp_host or None, "port": s.smtp_port, "from": s.smtp_from or None,
                     "starttls": s.smtp_starttls, "auth": bool(s.smtp_user), "configured": smtp_ok or s.mail_backend == "dev"},
            "database": {"path": s.meta_db, "size_bytes": db_size, "wal_bytes": os.path.getsize(wal) if os.path.exists(wal) else 0,
                         "tables": {t_: q.one(f"SELECT COUNT(*) AS n FROM {t_}")["n"] for t_ in TABLES}},  # noqa: S608
            "storage": {"disk_total": usage.total, "disk_free": usage.free, "reports_bytes": rep_bytes, "reports_files": rep_files,
                        "sessions_dirs": len(sess_dirs), "sessions_bytes": sess_bytes},
            "worker": {"alive": hb_age is not None and hb_age < 60, "heartbeat_age_seconds": hb_age,
                       "janitor": json.loads(jan["v"]) if jan else None},
            "scheduler": {"background": s.background, "ruleset_update_days": s.ruleset_update_days, "ruleset_channel": s.ruleset_channel,
                          "ruleset_update": json.loads((q.one("SELECT v FROM kv WHERE k='ruleset_update'") or {"v": "null"})["v"]),
                          "ruleset_updates": {n: json.loads((q.one("SELECT v FROM kv WHERE k=?", ("ruleset_update" if n == "sigmahq" else f"ruleset_update:{n}",)) or {"v": "null"})["v"])
                                              for n in auto_sources},
                          "auto_sources": auto_sources,
                          "expiry_reminder_days": s.expiry_reminder_days, "audit_retention_days": s.audit_retention_days,
                          "notify_enabled": {"done": q.one("SELECT COUNT(*) AS n FROM users WHERE notify_done=1")["n"],
                                             "expiry": q.one("SELECT COUNT(*) AS n FROM users WHERE notify_expiry=1")["n"]}},
            "jobs": {"by_status": jobs_by, "queue_depth": jobs_by.get("queued", 0),
                     "oldest_queued_seconds": ago(oldest), "recent": jobs_recent,
                     "purge_failed": q.one("SELECT COUNT(*) AS n FROM sessions WHERE purge_status='purge_failed'")["n"]},
            "users": {"by_role": by("SELECT role, COUNT(*) FROM users GROUP BY role"),
                      "disabled": q.one("SELECT COUNT(*) AS n FROM users WHERE disabled=1")["n"],
                      "active_logins": q.one("SELECT COUNT(*) AS n FROM auth_sessions WHERE expires_at>?", (now.isoformat(),))["n"]},
            "reports": {"by_status": by("SELECT status, COUNT(*) FROM reports GROUP BY status"),
                        "bytes": q.one("SELECT COALESCE(SUM(size_bytes),0) AS n FROM reports")["n"],
                        "shared": q.one("SELECT COUNT(*) AS n FROM reports WHERE visibility='link'")["n"],
                        "expiring_7d": q.one("SELECT COUNT(*) AS n FROM reports WHERE expires_at<=?", (week,))["n"],
                        "per_day": [{"day": d, "count": per_day.get(d, 0)} for d in days]},
            "rulesets": [{k: r[k] for k in ("id", "name", "source", "version", "rule_count", "created_at")} | {"hash": r["hash"][:12]}
                         for r in q.all("SELECT * FROM rulesets ORDER BY created_at DESC")],
        }

    @api.get("/admin/audit")
    def admin_audit(req: Request, limit_: int = Query(100, alias="limit"), action: str = ""):
        need(req, "admin")
        n = max(1, min(limit_, 500))
        if action:
            rows = c.store.all("SELECT * FROM audit_log WHERE action LIKE ? ORDER BY ts DESC LIMIT ?", (action + "%", n))
        else:
            rows = c.store.all("SELECT * FROM audit_log ORDER BY ts DESC LIMIT ?", (n,))
        return [dict(r) for r in rows]

    @api.delete("/admin/reports/{rid}")
    def admin_report_delete(rid: str, req: Request):
        p = need(req, "admin")
        r = d.report_row(rid)
        c.lc.delete_report(r["id"], "admin_deleted", actor=p.id)
        return {"ok": True}
