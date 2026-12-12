"""Analysis worker. Run as its own process/container: python -m sigmalens.worker"""
import hashlib
import json
import logging
import os
import time
from datetime import timedelta

from .analyze import Options, make_analysis
from .clock import Clock
from .config import Settings
from .engine.rulesets import merged
from .jobs import Jobs
from .lifecycle import Lifecycle
from .store import Store

log = logging.getLogger("sigmalens.worker")


def options_from(d: dict) -> Options:
    o = Options()
    for k in ("min_level", "workers"):
        if k in d:
            setattr(o, k, d[k])
    for k in ("statuses", "include_ids", "exclude_ids", "include_tags", "exclude_tags"):
        if d.get(k):
            setattr(o, k, set(d[k]))
    if d.get("pipelines"):
        o.pipelines = tuple(d["pipelines"])
    o.format_override = d.get("format_override", {})
    o.logsource_filter = bool(d.get("logsource_filter", True))
    return o


def run_one(settings: Settings, store: Store, clock: Clock, lc: Lifecycle, jobs: Jobs) -> bool:
    row = jobs.claim()
    if not row:
        return False
    sid, opts = row["id"], json.loads(row["options"])
    try:
        wd = lc.session_dir(sid)
        mine = []   # the owner's enabled personal rules, run as extra rules (or alone with ruleset_id "mine")
        if row["user_id"] and (opts.get("my_rules") or opts["ruleset_id"] == "mine"):
            mine = [r["yaml"] for r in store.all("SELECT yaml FROM user_rules WHERE user_id=? AND enabled=1 ORDER BY created_at",
                                                 (row["user_id"],))]
        if opts["ruleset_id"] == "mine":
            if not mine:
                raise RuntimeError("no personal rules")
            empty = os.path.join(wd, "no_ruleset")
            os.makedirs(empty, exist_ok=True)
            rs = {"name": "your-rules", "version": clock.now().date().isoformat(), "rule_count": len(mine), "path": empty,
                  "hash": hashlib.sha256("\0".join(mine).encode()).hexdigest()}
        elif opts["ruleset_id"] == "all":
            m = merged(store, os.path.join(wd, "all_rulesets"))
            if not m:
                raise RuntimeError("ruleset not found")
            rs = m
        else:
            rs = store.one("SELECT * FROM rulesets WHERE id=?", (opts["ruleset_id"],))
            if not rs:
                raise RuntimeError("ruleset not found")
        uploads = [(os.path.join(wd, "uploads", r["id"] + ".bin"), r["name"]) for r in
                   store.all("SELECT id,name FROM uploads WHERE session_id=? AND status='complete'", (sid,))]
        custom = []
        cdir = os.path.join(wd, "custom_rules")
        if os.path.isdir(cdir):
            for fn in sorted(os.listdir(cdir)):
                with open(os.path.join(cdir, fn), encoding="utf-8") as f:
                    custom.append(f.read())
        custom += mine
        analysis_opts = options_from(opts)
        analysis_opts.events_mode = settings.report_include_matched_events
        analysis = make_analysis(
            settings, uploads,
            {"name": rs["name"], "version": rs["version"], "hash": rs["hash"], "rule_count": rs["rule_count"]},
            str(rs["path"]), analysis_opts, custom,
            progress=lambda stage, pct, info: jobs.progress(sid, stage, pct, info))
        report_id = lc.run(sid, analysis, cancel_flag=jobs.cancel_flag(sid))
        if report_id and opts.get("share_hash"):  # anonymous mode: report reachable only via its secret link
            store.execute("UPDATE reports SET visibility='link', share_token_hash=? WHERE id=?", (opts["share_hash"], report_id))
        s = store.one("SELECT status, purge_status FROM sessions WHERE id=?", (sid,))
        status = "done" if report_id else s["status"]
        if s["purge_status"] != "purged":
            status = "purge_failed"
        jobs.finish(sid, status, report_id)
    except Exception as e:
        log.exception("job failed id=%s", sid)
        lc.purge(sid)
        store.execute("UPDATE sessions SET status='failed', purge_status=CASE WHEN ? THEN 'purged' ELSE purge_status END WHERE id=?",
                      (not os.path.exists(lc.session_dir(sid)), sid))
        jobs.finish(sid, "failed", None, type(e).__name__)
    return True


def janitor(settings: Settings, store: Store, clock: Clock, lc: Lifecycle) -> dict:
    stats = lc.janitor()
    cutoff = (clock.now() - timedelta(seconds=settings.max_duration_seconds + settings.orphan_grace_seconds)).isoformat()
    store.execute("UPDATE jobs SET status='failed', error='worker_lost' WHERE status='running' AND started_at<?", (cutoff,))
    return stats


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    s = Settings()
    s.require_encryption()
    store, clock = Store(s.meta_db), Clock()
    lc, jobs = Lifecycle(s, store, clock), Jobs(store, clock)
    last_janitor = last_beat = 0.0
    while True:
        if time.monotonic() - last_beat > 10:   # lets /admin show whether a worker is alive
            store.execute("INSERT INTO kv(k,v) VALUES('worker_heartbeat',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                          (clock.now().isoformat(),))
            last_beat = time.monotonic()
        if time.monotonic() - last_janitor > 3600:
            stats = janitor(s, store, clock, lc)
            log.info("janitor %s", stats)
            store.execute("INSERT INTO kv(k,v) VALUES('janitor_last',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                          (Store.dumps({"at": clock.now().isoformat(), **stats}),))
            last_janitor = time.monotonic()
        if not run_one(s, store, clock, lc, jobs):
            time.sleep(1)


if __name__ == "__main__":
    main()
