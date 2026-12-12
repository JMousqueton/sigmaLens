"""reports routes."""
import json
import re
import uuid

from fastapi import HTTPException, Request, Response
from pydantic import BaseModel, Field

from .. import crypto
from .. import security as sec
from .common import FILES, Principal


def register(app, api, d) -> None:
    c, need = d.c, d.need

    # ---------------- reports ----------------
    def report_row(rid: str):
        try:
            uuid.UUID(rid)
        except ValueError:
            raise HTTPException(404, "Not found") from None
        r = c.store.one("SELECT * FROM reports WHERE id=?", (rid,))
        if not r:
            raise HTTPException(404, "Not found")
        return r

    def can_view(r, p: Principal) -> bool:
        if p.is_admin or r["user_id"] == p.id:
            return True
        return r["visibility"] == "org"

    def viewable(rid: str, req: Request):
        p = need(req)
        r = report_row(rid)
        if not can_view(r, p):
            raise HTTPException(404, "Not found")
        return p, r

    def manageable(rid: str, req: Request):
        p = need(req, "admin", "analyst")
        r = report_row(rid)
        if r["user_id"] != p.id and not p.is_admin:
            raise HTTPException(404, "Not found")
        return p, r

    def meta(r):
        return {"id": r["id"], "created_at": r["created_at"], "expires_at": r["expires_at"], "status": r["status"],
                "size_bytes": r["size_bytes"], "visibility": r["visibility"], "summary": json.loads(r["summary"])}

    @api.get("/reports")
    def reports_list(req: Request):
        p = need(req)
        if p.is_admin:
            rows = c.store.all("SELECT * FROM reports ORDER BY created_at DESC LIMIT 500")
        else:
            rows = c.store.all("SELECT * FROM reports WHERE user_id=? OR visibility='org' ORDER BY created_at DESC LIMIT 500", (p.id,))
        return [meta(r) for r in rows]

    @api.get("/reports/{rid}")
    def report_get(rid: str, req: Request):
        return meta(viewable(rid, req)[1])

    def serve_html(r) -> Response:
        if r["status"] != "completed":
            raise HTTPException(409, "Analysis done, purge in progress")
        try:
            html = c.lc.read_report_file(r, "report.html")
        except (OSError, crypto.CryptoError):
            raise HTTPException(500, "Report unavailable") from None
        m = re.search(rb'http-equiv="Content-Security-Policy" content="([^"]+)"', html)
        csp = (m.group(1).decode() if m else "default-src 'none'") + "; sandbox allow-scripts allow-downloads; frame-ancestors 'self'"
        return Response(html, media_type="text/html; charset=utf-8", headers={
            "Content-Security-Policy": csp, "Cache-Control": "private, no-store", "Referrer-Policy": "no-referrer",
            "X-Content-Type-Options": "nosniff"})

    @api.get("/reports/{rid}/view")
    def report_view(rid: str, req: Request):
        return serve_html(viewable(rid, req)[1])

    @api.get("/reports/{rid}/files/{name}")
    def report_file(rid: str, name: str, req: Request):
        r = viewable(rid, req)[1]
        if name not in FILES:
            raise HTTPException(404, "Not found")
        if r["status"] != "completed":
            raise HTTPException(409, "Analysis done, purge in progress")
        try:
            data = c.lc.read_report_file(r, name)
        except (OSError, crypto.CryptoError):
            raise HTTPException(500, "Report unavailable") from None
        return Response(data, media_type=FILES[name], headers={
            "Content-Disposition": f'attachment; filename="sigmalens-{rid}-{name}"', "X-Content-Type-Options": "nosniff",
            "Cache-Control": "private, no-store"})

    @api.delete("/reports/{rid}")
    def report_delete(rid: str, req: Request):
        p, r = manageable(rid, req)
        c.lc.delete_report(r["id"], "user_deleted", actor=p.id)
        return {"ok": True}

    class ShareIn(BaseModel):
        password: str | None = Field(None, min_length=8, max_length=200)

    @api.post("/reports/{rid}/share")
    def report_share(rid: str, body: ShareIn, req: Request):
        p, r = manageable(rid, req)
        t = sec.new_token("ls_")
        c.store.execute("UPDATE reports SET visibility='link', share_token_hash=?, share_pw_hash=? WHERE id=?",
                        (sec.hash_token(t), sec.hash_password(body.password) if body.password else None, rid))
        c.audit(p.id, "report_shared", rid)
        return {"token": t, "path": f"/s/{t}", "password_protected": bool(body.password)}

    @api.delete("/reports/{rid}/share")
    def report_unshare(rid: str, req: Request):
        p, _ = manageable(rid, req)
        c.store.execute("UPDATE reports SET visibility='owner', share_token_hash=NULL, share_pw_hash=NULL WHERE id=?", (rid,))
        c.audit(p.id, "report_unshared", rid)
        return {"ok": True}

    class VisIn(BaseModel):
        visibility: str

    @api.patch("/reports/{rid}/visibility")
    def report_visibility(rid: str, body: VisIn, req: Request):
        p, r = manageable(rid, req)
        if body.visibility not in ("owner", "org"):
            raise HTTPException(422, "Use the share endpoint for link visibility")
        c.store.execute("UPDATE reports SET visibility=?, share_token_hash=NULL, share_pw_hash=NULL WHERE id=?", (body.visibility, rid))
        return {"ok": True}
    d.report_row, d.serve_html = report_row, serve_html
