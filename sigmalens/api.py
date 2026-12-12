"""HTTP API (/api/v1) and the app shell. Cookie auth needs a CSRF header; bearer tokens do not.
The routes live in sigmalens/routes, one module per area."""
import asyncio
import contextlib
import os
from contextlib import asynccontextmanager

from fastapi import APIRouter, FastAPI

from .background import Background
from .clock import Clock
from .config import Settings
from .engine.rulesets import log_event
from .engine.rulesets import register as register_ruleset
from .routes import admin, auth, public, reports, rules, sessions
from .routes.common import VERSION, Ctx, Deps
from .store import Store


def create_app(settings: Settings | None = None, clock: Clock | None = None) -> FastAPI:
    s = settings or Settings()
    s.require_encryption()
    os.makedirs(s.data_dir, exist_ok=True)
    c = Ctx(s, Store(s.meta_db), clock or Clock())
    bg = Background(c)

    @asynccontextmanager
    async def lifespan(_app):
        task = asyncio.create_task(bg.loop()) if s.background else None
        yield
        if task:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task

    app = FastAPI(title="SigmaLens", version=VERSION, docs_url="/api/v1/docs", openapi_url="/api/v1/openapi.json", lifespan=lifespan)
    app.state.ctx, app.state.bg = c, bg
    bootstrap(c)
    d, api = Deps(c), APIRouter(prefix="/api/v1")
    # order matters only where one module hands a helper to another: auth -> admin, reports -> admin and public
    for module in (auth, sessions, reports, rules, admin):
        module.register(app, api, d)
    app.include_router(api)
    public.register(app, api, d)
    return app


def bootstrap(c: Ctx) -> None:
    s = c.s
    if s.seed_demo and not c.store.one("SELECT 1 FROM rulesets LIMIT 1"):
        from . import demo
        d = os.path.join(s.data_dir, "rulesets", "demo")
        demo.write_rules(d)
        rid = register_ruleset(c.store, c.clock, "demo", "bundled-demo", "1", d)
        log_event(c.store, c.clock, "register", "startup", "system", "ok", ref="1", ruleset_id=rid, rule_count=c.store.one("SELECT rule_count FROM rulesets WHERE id=?", (rid,))["rule_count"])
    if s.bundled_rules_dir and os.path.isdir(s.bundled_rules_dir) and not c.store.one("SELECT 1 FROM rulesets LIMIT 1"):
        rid = register_ruleset(c.store, c.clock, "bundled", "bundled", "1", s.bundled_rules_dir)
        log_event(c.store, c.clock, "register", "startup", "system", "ok", ref="1", ruleset_id=rid, rule_count=c.store.one("SELECT rule_count FROM rulesets WHERE id=?", (rid,))["rule_count"])
