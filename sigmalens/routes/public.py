"""public routes."""
import os

from fastapi import HTTPException, Request, Response
from fastapi.responses import FileResponse, HTMLResponse

from .. import security as sec
from .common import APP_CSP, WEB


def register(app, api, d) -> None:
    s, c, limit, principal = d.s, d.c, d.limit, d.principal
    # ---------------- public share links ----------------
    PW_PAGE = ("<!DOCTYPE html><html lang=en><meta charset=utf-8><title>Protected report</title>"
               "<meta name=viewport content='width=device-width,initial-scale=1'><script src=/static/theme.js></script>"
               "<link rel=stylesheet href=/static/vendor/fa/css/fontawesome.min.css><link rel=stylesheet href=/static/vendor/fa/css/solid.min.css>"
               "<link rel=stylesheet href=/static/app.css><body class=plain><main class=center><div class=card>"
               "<div class=icon-badge><i class='fa-solid fa-lock'></i></div><h1>Protected report</h1>"
               "<p class=muted>The owner of this report set a password.</p>"
               "<form method=post><label class=field><span>Password</span><input type=password name=password autofocus required></label>"
               "<button class='btn primary lg block'><i class='fa-solid fa-unlock'></i> Open report</button></form>%s</div></main></body></html>")

    def shared(token: str, req: Request):
        limit(req, "share", 60, 60)
        r = c.store.one("SELECT * FROM reports WHERE share_token_hash=? AND visibility='link'", (sec.hash_token(token),))
        if not r:
            raise HTTPException(404, "Not found")
        return r

    def page(html, status=200):
        return HTMLResponse(html, status_code=status, headers={"Content-Security-Policy": APP_CSP, "Referrer-Policy": "no-referrer", "Cache-Control": "no-store"})

    @app.get("/s/{token}")
    def share_get(token: str, req: Request):
        r = shared(token, req)
        return page(PW_PAGE % "") if r["share_pw_hash"] else d.serve_html(r)

    @app.post("/s/{token}")
    async def share_post(token: str, req: Request):
        r = shared(token, req)
        limit(req, "share-pw", 5, 60, token[:8])
        if not r["share_pw_hash"]:
            return d.serve_html(r)
        form = await req.form()
        if not sec.verify_password(r["share_pw_hash"], str(form.get("password", ""))[:200]):
            c.audit(None, "share_password", r["id"], "denied")
            return page(PW_PAGE % "<p class=err role=alert>Wrong password.</p>", 401)
        return d.serve_html(r)

    # ---------------- app shell ----------------
    @app.middleware("http")
    async def headers(req: Request, call_next):
        resp = await call_next(req)
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("Referrer-Policy", "no-referrer")
        if "content-security-policy" not in resp.headers and not req.url.path.startswith("/api/v1/docs"):
            resp.headers["Content-Security-Policy"] = APP_CSP
        if s.secure_cookies:
            resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        return resp

    INDEX = os.path.join(WEB, "index.html")
    STATIC_TYPES = {".js": "text/javascript", ".css": "text/css", ".woff2": "font/woff2", ".svg": "image/svg+xml",
                    ".txt": "text/plain"}

    def shell(cache: str) -> Response:
        """The app shell with each of our own files addressed by its modification time, so a new release is
        fetched by a plain reload even if an older copy is still fresh in the browser cache."""
        html = open(INDEX, encoding="utf-8").read()
        for name in ("theme.js", "app.js", "app.css"):
            v = int(os.path.getmtime(os.path.join(WEB, name)))
            html = html.replace(f"/static/{name}", f"/static/{name}?v={v}")
        return HTMLResponse(html, headers={"Cache-Control": cache})

    @app.get("/")
    def index():
        return shell("no-cache")

    @app.get("/admin")
    def admin_page(req: Request):
        """Same app shell, served only to admins. Everyone else gets the same 404 as any unknown path."""
        p = principal(req, required=False)
        if not p:
            return Response(status_code=302, headers={"Location": "/"})   # sign in first, then come back
        if not p.is_admin:
            raise HTTPException(404, "Not found")
        return shell("no-store")

    @app.get("/static/{path:path}")
    def static(path: str):
        full = os.path.realpath(os.path.join(WEB, path))
        ctype = STATIC_TYPES.get(os.path.splitext(full)[1])
        if not ctype or not full.startswith(os.path.realpath(WEB) + os.sep) or not os.path.isfile(full):
            raise HTTPException(404, "Not found")
        # The app's own files are revalidated on every load (ETag), so a release shows up at once; vendored fonts and icons never change
        cache = "public, max-age=604800" if path.startswith("vendor/") else "no-cache"
        return FileResponse(full, media_type=ctype, headers={"Cache-Control": cache})

    @app.get("/healthz")
    def health():
        return {"ok": True}
