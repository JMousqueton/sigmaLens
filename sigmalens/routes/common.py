"""Shared by every route module: constants, the request context, and the auth helpers."""
import os
import time
from dataclasses import dataclass
from typing import Any

from fastapi import HTTPException, Request

from .. import security as sec
from ..clock import Clock
from ..config import Settings
from ..jobs import Jobs
from ..lifecycle import Lifecycle
from ..store import Store

ROLES = ("admin", "analyst", "viewer")
STARTED = time.time()
VERSION = "0.2.0"
FILES = {"report.html": "text/html", "report.json": "application/json",
         "report-no-events.json": "application/json", "detections.csv": "text/csv",
         "timeline.csv": "text/csv", "report.sarif": "application/json",
         "attack-navigator-layer.json": "application/json"}
TERMINAL = {"done", "cancelled", "failed", "timed_out", "purge_failed"}
WEB = os.path.join(os.path.dirname(os.path.dirname(__file__)), "web")
APP_CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; frame-src 'self'; "
           "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")


@dataclass
class Principal:
    user: Any
    via: str  # cookie | token | anon
    csrf: str = ""

    @property
    def id(self):
        return self.user["id"] if self.user else None

    @property
    def is_admin(self):
        return bool(self.user and self.user["role"] == "admin")


class Ctx:
    def __init__(self, settings: Settings, store: Store, clock: Clock):
        self.s, self.store, self.clock = settings, store, clock
        self.lc, self.jobs, self.rl = Lifecycle(settings, store, clock), Jobs(store, clock), sec.RateLimiter()

    def audit(self, actor, action, obj, result="ok"):
        self.store.audit(self.clock.now().isoformat(), actor or "anonymous", action, obj, result)


class Deps:
    """What the route modules share: settings, context, request helpers, and a few helpers one module exports to another
    (report_row, serve_html, admin_hashes) by assigning them here when it registers."""

    def __init__(self, c: Ctx):
        self.c, self.s = c, c.s

    def ip(self, req: Request) -> str:
        if self.s.trust_proxy and req.headers.get("x-forwarded-for"):
            return req.headers["x-forwarded-for"].split(",")[0].strip()
        return req.client.host if req.client else "?"

    def limit(self, req: Request, bucket: str, n: int, window: float, extra: str = ""):
        if not self.c.rl.allow(f"{bucket}:{self.ip(req)}:{extra}", n, window):
            raise HTTPException(429, "Too many requests", headers={"Retry-After": str(int(window))})

    def tokens_allowed(self, user) -> bool:
        """SL_API_TOKENS: `on` for everyone, `admin` for admins only, `off` (the default) for nobody."""
        mode = self.s.api_tokens
        return mode == "on" or (mode == "admin" and bool(user) and user["role"] == "admin")

    def principal(self, req: Request, required: bool = True) -> Principal | None:
        c = self.c
        self.limit(req, "global", 600, 60)
        auth = req.headers.get("authorization", "")
        if auth.lower().startswith("bearer "):
            row = c.store.one("SELECT u.* , t.id AS tid FROM api_tokens t JOIN users u ON u.id=t.user_id "
                              "WHERE t.token_hash=? AND u.disabled=0", (sec.hash_token(auth[7:].strip()),))
            if row and not self.tokens_allowed(row):
                raise HTTPException(401, "API tokens are not enabled for this account")   # switching the setting off also stops existing tokens
            if row:
                c.store.execute("UPDATE api_tokens SET last_used=? WHERE id=?", (c.clock.now().isoformat(), row["tid"]))
                return Principal(row, "token")
            raise HTTPException(401, "Invalid token")
        tok = req.cookies.get("sl_session") or req.cookies.get("ll_session")   # ll_ : sessions from before the rename
        if tok:
            row = c.store.one("SELECT u.*, a.csrf AS csrf, a.expires_at AS aexp FROM auth_sessions a JOIN users u "
                              "ON u.id=a.user_id WHERE a.token_hash=? AND u.disabled=0", (sec.hash_token(tok),))
            if row and row["aexp"] > c.clock.now().isoformat():
                if req.method not in ("GET", "HEAD", "OPTIONS"):
                    hdr = req.headers.get("x-csrf-token", "")
                    if not hdr or not sec.safe_eq(hdr, row["csrf"]):
                        raise HTTPException(403, "CSRF token missing or invalid")
                return Principal(row, "cookie", row["csrf"])
        if required:
            raise HTTPException(401, "Authentication required")
        return None

    def need(self, req: Request, *roles: str) -> Principal:
        p = self.principal(req)
        assert p is not None   # required=True raises instead of returning None
        if roles and p.user["role"] not in roles:
            raise HTTPException(403, "Insufficient role")
        return p
