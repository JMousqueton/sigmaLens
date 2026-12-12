"""sessions routes."""
import asyncio
import json
import math
import os
import re
import shutil
import uuid
from datetime import timedelta

from fastapi import HTTPException, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from .. import security as sec
from ..engine import rules as R
from ..ingest import archive
from ..ingest.formats import detect
from ..store import Store
from .common import TERMINAL


def register(app, api, d) -> None:
    s, c, limit, principal, need = d.s, d.c, d.limit, d.principal, d.need
    # ---------------- sessions ----------------
    def owned_session(sid: str, req: Request, write: bool = True):
        try:
            c.lc.session_dir(sid)
        except ValueError:
            raise HTTPException(404, "Not found") from None
        row = c.store.one("SELECT * FROM sessions WHERE id=?", (sid,))
        if not row:
            raise HTTPException(404, "Not found")
        if row["user_id"] is None:  # anonymous session: the unguessable id is the capability
            if not s.anon_mode:
                raise HTTPException(404, "Not found")
            limit(req, "anon-use", 120, 60)
            return None, row
        p = need(req, "admin", "analyst") if write else need(req)
        if row["user_id"] != p.id and not p.is_admin:
            raise HTTPException(404, "Not found")
        return p, row

    @api.post("/sessions")
    def session_create(req: Request):
        p = principal(req, required=False)
        share = None
        if p is None:
            if not s.anon_mode:
                raise HTTPException(401, "Authentication required")
            limit(req, "anon-create", 5, 3600)
        elif p.user["role"] == "viewer":
            raise HTTPException(403, "Viewers cannot analyse logs")
        since = (c.clock.now() - timedelta(days=1)).isoformat()
        if p and c.store.one("SELECT count(*) n FROM sessions WHERE user_id=? AND created_at>?", (p.id, since))["n"] >= s.quota_sessions_per_day:
            raise HTTPException(429, "Daily session quota reached")
        if p and (c.store.one("SELECT coalesce(sum(size_bytes),0) n FROM reports WHERE user_id=?", (p.id,))["n"] >= s.quota_storage_bytes):
            raise HTTPException(429, "Report storage quota reached. Delete old reports first.")
        opts = {}
        if p is None:
            share = sec.new_token("ls_")
            opts["share_hash"] = sec.hash_token(share)
        sid = c.lc.create_session(p.id if p else None, opts)
        c.audit(p.id if p else None, "session_created", sid)
        out = {"session_id": sid, "limits": {"max_upload_bytes": s.max_upload_bytes, "max_files": s.max_files,
               "max_uncompressed_bytes": s.max_uncompressed_bytes, "max_events": s.max_events,
               "max_duration_seconds": s.max_duration_seconds, "chunk_bytes": s.max_chunk_bytes},
               "notice": "Raw logs and the event database are deleted right after analysis. Only the report is kept for "
                         f"{s.report_retention_days} days."}
        if share:
            out["report_link_token"] = share
        return out

    class UploadIn(BaseModel):
        name: str = Field(min_length=1, max_length=255)
        size: int = Field(gt=0)

    @api.post("/sessions/{sid}/uploads")
    def upload_create(sid: str, body: UploadIn, req: Request):
        _, row = owned_session(sid, req)
        if row["status"] != "created":
            raise HTTPException(409, "Session already started")
        have = c.store.one("SELECT count(*) n, coalesce(sum(size),0) t FROM uploads WHERE session_id=?", (sid,))
        if have["n"] >= s.max_files or have["t"] + body.size > s.max_upload_bytes:
            raise HTTPException(413, "Upload limit exceeded")
        uid = str(uuid.uuid4())
        os.makedirs(os.path.join(c.lc.session_dir(sid), "chunks", uid), mode=0o700)
        name = re.sub(r"[^\w.\- ]", "_", os.path.basename(body.name))[:200] or "file"
        c.store.execute("INSERT INTO uploads VALUES (?,?,?,?,?,?,?)", (uid, sid, name, body.size, s.max_chunk_bytes, "open", c.clock.now().isoformat()))
        return {"upload_id": uid, "chunk_size": s.max_chunk_bytes, "chunks": math.ceil(body.size / s.max_chunk_bytes)}

    def get_upload(sid, uid, req):
        _, row = owned_session(sid, req)
        up = c.store.one("SELECT * FROM uploads WHERE id=? AND session_id=?", (uid, sid))
        if not up:
            raise HTTPException(404, "Not found")
        return row, up

    @api.get("/sessions/{sid}/uploads/{uid}")
    def upload_status(sid: str, uid: str, req: Request):
        _, up = get_upload(sid, uid, req)
        d = os.path.join(c.lc.session_dir(sid), "chunks", uid)
        got = sorted(int(f[:-5]) for f in os.listdir(d) if f.endswith(".part")) if os.path.isdir(d) else []
        return {"status": up["status"], "received": got, "size": up["size"], "chunk_size": up["chunk_size"]}

    @api.put("/sessions/{sid}/uploads/{uid}/chunks/{n}")
    async def upload_chunk(sid: str, uid: str, n: int, req: Request):
        _, up = get_upload(sid, uid, req)
        count = math.ceil(up["size"] / up["chunk_size"])
        if up["status"] != "open" or not 0 <= n < count:
            raise HTTPException(400, "Bad chunk")
        want = up["chunk_size"] if n < count - 1 else up["size"] - (count - 1) * up["chunk_size"]
        d = os.path.join(c.lc.session_dir(sid), "chunks", uid)
        tmp = os.path.join(d, f"{n}.tmp")
        got = 0
        with open(tmp, "wb") as f:
            async for part in req.stream():
                got += len(part)
                if got > want:
                    f.close()
                    os.remove(tmp)
                    raise HTTPException(413, "Chunk too large")
                f.write(part)
        if got != want:
            os.remove(tmp)
            raise HTTPException(400, f"Chunk must be exactly {want} bytes")
        os.replace(tmp, os.path.join(d, f"{n}.part"))
        return {"ok": True}

    @api.post("/sessions/{sid}/uploads/{uid}/complete")
    def upload_complete(sid: str, uid: str, req: Request):
        _, up = get_upload(sid, uid, req)
        if up["status"] != "open":
            raise HTTPException(409, "Already complete")
        wd = c.lc.session_dir(sid)
        d = os.path.join(wd, "chunks", uid)
        count = math.ceil(up["size"] / up["chunk_size"])
        if any(not os.path.exists(os.path.join(d, f"{i}.part")) for i in range(count)):
            raise HTTPException(409, "Chunks missing")
        os.makedirs(os.path.join(wd, "uploads"), exist_ok=True)
        dest = os.path.join(wd, "uploads", uid + ".bin")
        with open(dest, "wb") as out:
            for i in range(count):
                with open(os.path.join(d, f"{i}.part"), "rb") as f:
                    while b := f.read(1 << 20):
                        out.write(b)
        shutil.rmtree(d, ignore_errors=True)
        kind = archive.kind(dest)
        fmt = None if kind else detect(dest)
        est = None
        if fmt in ("jsonl", "csv", "auditd", "evtx_json"):
            with open(dest, "rb") as f:
                est = sum(chunk.count(b"\n") for chunk in iter(lambda: f.read(1 << 20), b""))
        c.store.execute("UPDATE uploads SET status='complete' WHERE id=?", (uid,))
        return {"name": up["name"], "archive": kind, "format": fmt, "estimated_events": est}

    @api.post("/sessions/{sid}/rules")
    async def custom_rule(sid: str, req: Request):
        _, row = owned_session(sid, req)
        if row["status"] != "created":
            raise HTTPException(409, "Session already started")
        raw = await req.body()
        if len(raw) > R.MAX_RULE_BYTES:
            raise HTTPException(413, "Rule too large")
        text = raw.decode("utf-8", "replace")
        rules, skipped = R.load_rule_text(text, R.make_backend(), "custom.yml")
        if not rules:
            raise HTTPException(422, "Rejected: " + (skipped[0].reason if skipped else "no valid rule"))
        d = os.path.join(c.lc.session_dir(sid), "custom_rules")
        os.makedirs(d, exist_ok=True)
        if len(os.listdir(d)) >= 50:
            raise HTTPException(413, "Too many custom rules")
        with open(os.path.join(d, f"{uuid.uuid4()}.yml"), "w", encoding="utf-8") as f:
            f.write(text)
        return {"accepted": [r.title for r in rules]}

    class StartIn(BaseModel):
        ruleset_id: str
        min_level: str = "informational"
        statuses: list[str] | None = None
        pipelines: list[str] = list(R.DEFAULT_PIPELINES)
        include_ids: list[str] | None = None
        exclude_ids: list[str] | None = None
        include_tags: list[str] | None = None
        exclude_tags: list[str] | None = None
        no_parallel: bool = False
        logsource_filter: bool = True
        my_rules: bool = False          # also run the caller's enabled personal rules
        notify: bool | None = None      # email when done; None follows the account setting

    @api.post("/sessions/{sid}/start")
    def start(sid: str, body: StartIn, req: Request):
        p, row = owned_session(sid, req)
        if row["status"] != "created":
            raise HTTPException(409, "Session already started")
        if body.min_level not in R.LEVELS or any(x not in R.PIPELINES and x != "none" for x in body.pipelines):
            raise HTTPException(422, "Invalid option")
        mine = c.store.one("SELECT COUNT(*) AS n FROM user_rules WHERE user_id=? AND enabled=1", (p.id,))["n"] if p else 0
        if body.ruleset_id == "mine":
            if not mine:
                raise HTTPException(422, "You have no enabled personal rules")
        elif body.ruleset_id == "all":
            if not c.store.one("SELECT 1 FROM rulesets"):
                raise HTTPException(422, "Unknown ruleset")
        elif not c.store.one("SELECT 1 FROM rulesets WHERE id=?", (body.ruleset_id,)):
            raise HTTPException(422, "Unknown ruleset")
        if body.my_rules and not mine:
            raise HTTPException(422, "You have no enabled personal rules")
        if not c.store.one("SELECT 1 FROM uploads WHERE session_id=? AND status='complete'", (sid,)):
            raise HTTPException(422, "Upload at least one file first")
        opts = body.model_dump()
        opts["workers"] = 1 if body.no_parallel else 4
        opts["share_hash"] = json.loads(row["options"]).get("share_hash")
        c.store.execute("UPDATE sessions SET status='queued', options=? WHERE id=?", (Store.dumps(opts), sid))
        c.jobs.enqueue(sid, row["user_id"], opts)
        return {"status": "queued"}

    def job_view(sid):
        j = c.jobs.get(sid)
        if not j:
            return {"status": "created", "stage": "upload", "pct": 0, "info": {}}
        out = {"status": j["status"], "stage": j["stage"], "pct": j["pct"], "info": json.loads(j["info"]),
               "report_id": j["report_id"], "error": j["error"]}
        sess = c.store.one("SELECT purge_status FROM sessions WHERE id=?", (sid,))
        if j["status"] == "done" and sess["purge_status"] != "purged":
            out["status"], out["stage"] = "running", "purge"
        return out

    @api.get("/sessions/{sid}")
    def session_get(sid: str, req: Request):
        owned_session(sid, req, write=False)
        return job_view(sid)

    @api.get("/sessions/{sid}/events")
    async def session_events(sid: str, req: Request):
        owned_session(sid, req, write=False)

        async def gen():
            last = None
            for _ in range(60 * 60 * 2):
                v = job_view(sid)
                if v != last:
                    yield f"data: {json.dumps(v)}\n\n"
                    last = v
                if v["status"] in TERMINAL:
                    return
                if await req.is_disconnected():
                    return
                await asyncio.sleep(0.5)
        return StreamingResponse(gen(), media_type="text/event-stream", headers={"Cache-Control": "no-store"})

    @api.post("/sessions/{sid}/cancel")
    def cancel(sid: str, req: Request):
        p, _ = owned_session(sid, req)
        if not c.jobs.get(sid):  # never started: purge right away
            c.lc.purge(sid)
            c.store.execute("UPDATE sessions SET status='cancelled', purge_status='purged' WHERE id=?", (sid,))
            return {"status": "cancelled"}
        c.audit(p.id if p else None, "session_cancel", sid)
        st = c.jobs.request_cancel(sid)
        if st == "cancelled":  # was still queued: no worker will touch it, so purge now
            purged = c.lc.purge(sid)
            c.store.execute("UPDATE sessions SET status='cancelled', purge_status=? WHERE id=?",
                            ("purged" if purged else "purge_failed", sid))
        return {"status": st}
