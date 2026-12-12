import hashlib
import os
import re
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


_ID = re.compile(r"^id:\s*['\"]?([0-9a-fA-F-]{36})", re.M)


_TITLE = re.compile(r"^title:\s*['\"]?(.+?)['\"]?\s*$", re.M)
_LOGSRC = re.compile(r"^logsource:[ \t]*\n((?:[ \t]+\S.*\n?)+)", re.M)
_LS_KEY = re.compile(r"^[ \t]+(product|service|category):[ \t]*['\"]?([^'\"#\n]+)", re.M)


def _same_rule_key(text: str):
    """(title, log source) of a rule, read cheaply. The same detection often exists in two rulesets under different ids."""
    t, ls = _TITLE.search(text), _LOGSRC.search(text)
    if not t:
        return None
    return t.group(1).strip().lower(), tuple(sorted((k, v.strip().lower()) for k, v in _LS_KEY.findall(ls.group(1)))) if ls else ()


def merged(store: Store, dest: str) -> dict | None:
    """Copy the newest version of every installed ruleset into dest (a rule id found twice is kept once, first ruleset wins).
    Returns the {name, version, hash, rule_count, path} an analysis needs, or None when nothing is installed."""
    cur = current(store)
    rows = {r["name"]: r for r in store.all("SELECT * FROM rulesets ORDER BY created_at DESC")[::-1]}   # newest per name
    if cur:
        rows[cur["name"]] = cur
    order = ([cur["name"]] if cur else []) + sorted(n for n in rows if not cur or n != cur["name"])
    if not order:
        return None
    os.makedirs(dest, exist_ok=True)
    seen: set[str] = set()      # rule ids
    seen_keys: set = set()      # (title, log source) of rules from the rulesets copied before
    n = 0
    for name in order:
        src = str(rows[name]["path"])
        mine: set = set()
        for fn in sorted(os.listdir(src)):
            if not fn.endswith((".yml", ".yaml")):
                continue
            with open(os.path.join(src, fn), "rb") as f:
                data = f.read()
            text = data.decode("utf-8", "ignore")
            m = _ID.search(text)
            if m:
                if m.group(1).lower() in seen:
                    continue
                seen.add(m.group(1).lower())
            key = _same_rule_key(text)
            if key:
                if key in seen_keys:   # the same detection from an earlier ruleset (different id): keep that one
                    continue
                mine.add(key)
            with open(os.path.join(dest, f"{name}__{fn}"), "wb") as f:
                f.write(data)
            n += 1
        seen_keys |= mine
    return {"name": "all rulesets", "version": " + ".join(f"{k} {str(rows[k]['version'])[:10]}" for k in order),
            "hash": hashlib.sha256("\0".join(rows[k]["hash"] for k in order).encode()).hexdigest(), "rule_count": n, "path": dest}


def register(store: Store, clock: Clock, name: str, source: str, version: str, path: str) -> str:
    digest, n = hash_dir(path)
    rid = str(uuid.uuid4())
    store.execute("INSERT INTO rulesets VALUES (?,?,?,?,?,?,?,?)",
                  (rid, name, source, version, digest, n, clock.now().isoformat(), path))
    return rid
