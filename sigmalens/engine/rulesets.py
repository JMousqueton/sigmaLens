import hashlib
import os
import uuid

from ..clock import Clock
from ..store import Store


def hash_dir(path: str) -> tuple[str, int]:
    """Deterministic SHA-256 over relative paths and contents of all rule files."""
    h, n = hashlib.sha256(), 0
    for root, dirs, files in os.walk(path):
        dirs.sort()
        for fn in sorted(files):
            if fn.endswith((".yml", ".yaml")):
                full = os.path.join(root, fn)
                h.update(os.path.relpath(full, path).encode() + b"\0")
                with open(full, "rb") as f:
                    h.update(f.read())
                h.update(b"\0")
                n += 1
    return h.hexdigest(), n


def log_event(store: Store, clock: Clock, action: str, via: str, actor: str, status: str, ref: str | None = None,
              ruleset_id: str | None = None, rule_count: int | None = None, rule_delta: int | None = None,
              duration_ms: int | None = None, error: str | None = None) -> None:
    """One row per ruleset fetch or registration, successful or not. Shown in the admin Rulesets tab."""
    store.execute("INSERT INTO ruleset_log(ts,action,via,actor,ref,status,ruleset_id,rule_count,rule_delta,duration_ms,error) "
                  "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                  (clock.now().isoformat(), action, via, actor, ref, status, ruleset_id, rule_count, rule_delta, duration_ms,
                   (error or "")[:300] or None))


def set_current(store: Store, ruleset_id: str) -> None:
    """The SigmaHQ ruleset the app follows: what "Latest SigmaHQ" shows and what analyses pick first. Set by every fetch, so
    re-fetching rules you already have makes them current again, whatever order they were installed in."""
    store.execute("INSERT INTO kv(k,v) VALUES('sigmahq_current',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (ruleset_id,))


def current(store: Store):
    """The current SigmaHQ ruleset row, else the newest SigmaHQ one, else the newest ruleset of any name, else None."""
    row = store.one("SELECT r.* FROM rulesets r JOIN kv ON kv.k='sigmahq_current' AND kv.v=r.id")
    return (row or store.one("SELECT * FROM rulesets WHERE name='sigmahq' ORDER BY created_at DESC LIMIT 1")
            or store.one("SELECT * FROM rulesets ORDER BY created_at DESC LIMIT 1"))


def register(store: Store, clock: Clock, name: str, source: str, version: str, path: str) -> str:
    digest, n = hash_dir(path)
    rid = str(uuid.uuid4())
    store.execute("INSERT INTO rulesets VALUES (?,?,?,?,?,?,?,?)",
                  (rid, name, source, version, digest, n, clock.now().isoformat(), path))
    return rid
