"""CLI.
Client:  python -m sigmalens.cli upload --events ./logs --ruleset default --wait --out report.json
Server:  python -m sigmalens.cli rulesets-fetch --ref <commit|tag> | janitor
Client auth: --token or SL_TOKEN (API token from the app). URL: --url or SL_URL."""
import argparse
import json
import os
import sys
import time
import uuid

import httpx


def _client(a) -> httpx.Client:
    tok = a.token or os.environ.get("SL_TOKEN", "")
    if not tok:
        sys.exit("error: set --token or SL_TOKEN (create an API token in the web app)")
    return httpx.Client(base_url=(a.url or os.environ.get("SL_URL", "http://localhost:8000")).rstrip("/") + "/api/v1",
                        headers={"Authorization": f"Bearer {tok}"}, timeout=120)


def _files(path: str) -> list[str]:
    if os.path.isfile(path):
        return [path]
    return sorted(os.path.join(r, f) for r, _, fs in os.walk(path) for f in fs if not os.path.islink(os.path.join(r, f)))


def cmd_upload(a) -> int:
    c = _client(a)
    rs = c.get("/rulesets").json()
    if not rs:
        sys.exit("error: server has no rulesets")
    pick = next((r for r in rs if r["name"] == a.ruleset or r["id"] == a.ruleset), None) if a.ruleset != "default" else rs[0]
    if not pick:
        sys.exit(f"error: ruleset {a.ruleset!r} not found; available: {', '.join(r['name'] for r in rs)}")
    files = _files(a.events)
    if not files:
        sys.exit("error: no files to upload")
    s = c.post("/sessions")
    s.raise_for_status()
    sid = s.json()["session_id"]
    print(s.json()["notice"], file=sys.stderr)
    for f in files:
        size = os.path.getsize(f)
        u = c.post(f"/sessions/{sid}/uploads", json={"name": os.path.basename(f), "size": size})
        u.raise_for_status()
        u = u.json()
        with open(f, "rb") as fh:
            for i in range(u["chunks"]):
                c.put(f"/sessions/{sid}/uploads/{u['upload_id']}/chunks/{i}", content=fh.read(u["chunk_size"])).raise_for_status()
        info = c.post(f"/sessions/{sid}/uploads/{u['upload_id']}/complete")
        info.raise_for_status()
        print(f"uploaded {os.path.basename(f)}: {info.json()['format'] or info.json()['archive'] or 'unrecognised'}", file=sys.stderr)
    body = {"ruleset_id": pick["id"], "min_level": a.min_level, "no_parallel": a.no_parallel,
            "logsource_filter": not a.no_logsource_filter}
    c.post(f"/sessions/{sid}/start", json=body).raise_for_status()
    print(f"session {sid} queued", file=sys.stderr)
    if not a.wait:
        print(sid)
        return 0
    last = None
    while True:
        v = c.get(f"/sessions/{sid}").json()
        if (v["stage"], v["status"]) != last:
            print(f"  {v['stage']} {v['pct']}% ({v['status']})", file=sys.stderr)
            last = (v["stage"], v["status"])
        if v["status"] in ("done", "cancelled", "failed", "timed_out", "purge_failed"):
            break
        time.sleep(1)
    if v["status"] != "done":
        print(f"error: analysis ended as {v['status']}", file=sys.stderr)
        return 2
    rid = v["report_id"]
    out = a.out or f"sigmalens-report-{rid}.json"
    r = c.get(f"/reports/{rid}/files/report.json")
    r.raise_for_status()
    with open(out, "wb") as fh:
        fh.write(r.content)
    d = json.loads(r.content)
    print(f"report {rid}: {d['summary']['rules_triggered']} rules triggered, expires {d['metadata']['expires_at'][:10]} -> {out}", file=sys.stderr)
    return 0


def cmd_fetch(a) -> int:
    from .clock import Clock
    from .config import Settings
    from .rulesets_fetch import fetch_ruleset
    from .store import Store
    s = Settings()
    kw = {}
    if a.file:  # offline / air-gapped: import an archive you downloaded and checked yourself
        import shutil
        kw["downloader"] = lambda ref, dest: shutil.copy(a.file, dest)
    print(fetch_ruleset(s, Store(s.meta_db), Clock(), a.source, a.ref, via="import" if a.file else "cli", actor="cli", **kw))
    return 0


def cmd_migrate_env(a) -> int:
    """Rename LL_ settings to SL_ in .env files. Keeps a backup next to each file; prints names only, never values."""
    import datetime
    import shutil

    from .envmigrate import migrate_text
    status = 0
    for path in a.files or [".env"]:
        try:
            text = open(path, encoding="utf-8").read()
        except OSError as e:
            print(f"{path}: cannot read ({type(e).__name__})")
            status = 1
            continue
        new, renamed, superseded = migrate_text(text)
        if new == text:
            print(f"{path}: nothing to change")
            continue
        print(f"{path}: {len(renamed)} renamed" + (f", {len(superseded)} old line(s) commented out because SL_ was already set" if superseded else ""))
        for n in renamed + superseded:
            print(f"  {n} -> SL_{n[3:]}")
        if a.dry_run:
            continue
        backup = f"{path}.bak-{datetime.date.today():%Y%m%d}"
        shutil.copy2(path, backup)   # same permissions as the original
        with open(path, "w", encoding="utf-8") as f:
            f.write(new)
        print(f"  backup: {backup} (contains your secrets, delete it once you have checked the result)")
    return status


def cmd_genkey(a) -> int:
    from .crypto import generate_master_key
    print(generate_master_key())
    return 0


def cmd_janitor(a) -> int:
    from .clock import Clock
    from .config import Settings
    from .lifecycle import Lifecycle
    from .store import Store
    from .worker import janitor
    s, st, ck = Settings(), None, Clock()
    st = Store(s.meta_db)
    print(json.dumps(janitor(s, st, ck, Lifecycle(s, st, ck))))
    return 0


def cmd_hash_email(a) -> int:
    """(server) Print the account hash for an address, for SL_ADMIN_EMAIL_HASHES. Nothing is stored."""
    from . import identity
    from .config import Settings
    if not identity.normalize(a.email):
        print("not a valid email address", file=sys.stderr)
        return 2
    print(identity.email_hash(Settings(), a.email))
    return 0


def cmd_token(a) -> int:
    """(server) Create an API token for an existing account id, for CI and scripts. Printed once."""
    from . import security as sec
    from .clock import Clock
    from .config import Settings
    from .store import Store
    st, now = Store(Settings().meta_db), Clock().now().isoformat()
    if not st.one("SELECT 1 FROM users WHERE id=? AND disabled=0", (a.user_id,)):
        print("no such active account", file=sys.stderr)
        return 2
    t = sec.new_token("sl_")
    st.execute("INSERT INTO api_tokens(id,user_id,name,token_hash,created_at) VALUES (?,?,?,?,?)",
               (str(uuid.uuid4()), a.user_id, a.name, sec.hash_token(t), now))
    print(t)
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="sigmalens-cli")
    sub = p.add_subparsers(dest="cmd", required=True)
    u = sub.add_parser("upload", help="upload logs, run the analysis, fetch the JSON report")
    u.add_argument("--events", required=True)
    u.add_argument("--ruleset", default="default")
    u.add_argument("--min-level", default="informational", choices=["informational", "low", "medium", "high", "critical"])
    u.add_argument("--no-parallel", action="store_true")
    u.add_argument("--no-logsource-filter", action="store_true", help="run rules for every platform, not just the detected one")
    u.add_argument("--wait", action="store_true")
    u.add_argument("--out")
    u.add_argument("--url")
    u.add_argument("--token")
    u.set_defaults(fn=cmd_upload)
    f = sub.add_parser("rulesets-fetch", help="(server) fetch a pinned SigmaHQ or Hayabusa ref")
    f.add_argument("--source", choices=("sigmahq", "hayabusa"), default="sigmahq", help="which rule repository (default sigmahq)")
    f.add_argument("--ref", required=True, help="commit, tag or branch; recorded as the ruleset version")
    f.add_argument("--file", help="import this local .tar.gz of the chosen source instead of downloading")
    f.set_defaults(fn=cmd_fetch)
    me_ = sub.add_parser("migrate-env", help="rename old LL_ settings to SL_ in .env files (keeps a backup, prints names only)")
    me_.add_argument("files", nargs="*", help="files to rewrite (default: .env)")
    me_.add_argument("--dry-run", action="store_true", help="show what would change, write nothing")
    me_.set_defaults(fn=cmd_migrate_env)
    g = sub.add_parser("genkey", help="print a new random master key for SL_MASTER_KEY")
    g.set_defaults(fn=cmd_genkey)
    he = sub.add_parser("hash-email", help="(server) print the account hash of an address (for SL_ADMIN_EMAIL_HASHES)")
    he.add_argument("email")
    he.set_defaults(fn=cmd_hash_email)
    tk = sub.add_parser("token", help="(server) create an API token for an account id")
    tk.add_argument("user_id")
    tk.add_argument("--name", default="cli")
    tk.set_defaults(fn=cmd_token)
    j = sub.add_parser("janitor", help="(server) run the retention janitor once")
    j.set_defaults(fn=cmd_janitor)
    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
