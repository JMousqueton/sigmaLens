"""Metadata store. Holds IDs, timestamps and statuses only, never event content."""
import json
import sqlite3
import threading

SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions(
  id TEXT PRIMARY KEY, user_id TEXT, status TEXT NOT NULL, created_at TEXT NOT NULL,
  finished_at TEXT, purged_at TEXT, purge_status TEXT NOT NULL DEFAULT 'pending',
  purge_attempts INTEGER NOT NULL DEFAULT 0, options TEXT NOT NULL DEFAULT '{}');
CREATE TABLE IF NOT EXISTS reports(
  id TEXT PRIMARY KEY, session_id TEXT NOT NULL, user_id TEXT, created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL, status TEXT NOT NULL, storage_path TEXT NOT NULL,
  size_bytes INTEGER NOT NULL DEFAULT 0, summary TEXT NOT NULL DEFAULT '{}',
  visibility TEXT NOT NULL DEFAULT 'owner', share_token_hash TEXT, share_pw_hash TEXT, reminded_at TEXT);
CREATE INDEX IF NOT EXISTS reports_share ON reports(share_token_hash);
CREATE TABLE IF NOT EXISTS users(
  id TEXT PRIMARY KEY, email_hash TEXT UNIQUE, role TEXT NOT NULL, disabled INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL, last_login_at TEXT, email_verified_at TEXT, email_enc TEXT,
  notify_done INTEGER NOT NULL DEFAULT 0, notify_expiry INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS passkeys(
  id TEXT PRIMARY KEY, user_id TEXT NOT NULL, public_key TEXT NOT NULL, sign_count INTEGER NOT NULL DEFAULT 0,
  name TEXT NOT NULL, created_at TEXT NOT NULL, last_used_at TEXT);
CREATE INDEX IF NOT EXISTS passkeys_user ON passkeys(user_id);
CREATE TABLE IF NOT EXISTS challenges(
  id TEXT PRIMARY KEY, challenge TEXT NOT NULL, kind TEXT NOT NULL, user_id TEXT, expires_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS login_codes(
  id TEXT PRIMARY KEY, bind_hash TEXT NOT NULL, link_hash TEXT, email_hash TEXT NOT NULL, code_mac TEXT NOT NULL,
  role TEXT NOT NULL, allowed INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, used INTEGER NOT NULL DEFAULT 0,
  expires_at TEXT NOT NULL, email_enc TEXT);
CREATE TABLE IF NOT EXISTS auth_sessions(
  token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, csrf TEXT NOT NULL, created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS api_tokens(
  id TEXT PRIMARY KEY, user_id TEXT NOT NULL, name TEXT NOT NULL, token_hash TEXT UNIQUE NOT NULL,
  created_at TEXT NOT NULL, last_used TEXT);
CREATE TABLE IF NOT EXISTS jobs(
  id TEXT PRIMARY KEY, user_id TEXT, status TEXT NOT NULL, stage TEXT NOT NULL DEFAULT 'queued',
  pct INTEGER NOT NULL DEFAULT 0, info TEXT NOT NULL DEFAULT '{}', options TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL, started_at TEXT, finished_at TEXT, cancel INTEGER NOT NULL DEFAULT 0,
  report_id TEXT, error TEXT, notified INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS uploads(
  id TEXT PRIMARY KEY, session_id TEXT NOT NULL, name TEXT NOT NULL, size INTEGER NOT NULL,
  chunk_size INTEGER NOT NULL, status TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS rulesets(
  id TEXT PRIMARY KEY, name TEXT NOT NULL, source TEXT NOT NULL, version TEXT NOT NULL,
  hash TEXT NOT NULL, rule_count INTEGER NOT NULL, created_at TEXT NOT NULL, path TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS user_rules(
  id TEXT PRIMARY KEY, user_id TEXT NOT NULL, title TEXT NOT NULL, level TEXT NOT NULL, yaml TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS user_rules_user ON user_rules(user_id);
CREATE TABLE IF NOT EXISTS ruleset_log(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, action TEXT NOT NULL, via TEXT NOT NULL, actor TEXT NOT NULL,
  ref TEXT, status TEXT NOT NULL, ruleset_id TEXT, rule_count INTEGER, rule_delta INTEGER, duration_ms INTEGER, error TEXT);
CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit_log(
  ts TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, object_id TEXT NOT NULL, result TEXT NOT NULL);
"""


class Store:
    def __init__(self, path: str):
        # Shared by request threads; the worker process opens its own Store on the same file.
        self.db = sqlite3.connect(path, check_same_thread=False, timeout=15)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        with self.lock:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA busy_timeout=15000")
            self._migrate_users()
            self.db.executescript(SCHEMA)
            for table, col, ddl in (("users", "notify_done", "INTEGER NOT NULL DEFAULT 0"), ("users", "notify_expiry", "INTEGER NOT NULL DEFAULT 1"),
                                    ("jobs", "notified", "INTEGER NOT NULL DEFAULT 0"), ("reports", "reminded_at", "TEXT")):
                if col not in {r[1] for r in self.db.execute(f"PRAGMA table_info({table})")}:   # older databases
                    self.db.execute(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}")   # noqa: S608 (fixed names)
            # Rulesets installed before the log existed: one row each, so the history is not empty.
            self.db.execute("INSERT INTO ruleset_log(ts,action,via,actor,ref,status,ruleset_id,rule_count) "
                            "SELECT created_at,'register','earlier','unknown',version,'ok',id,rule_count FROM rulesets "
                            "WHERE NOT EXISTS (SELECT 1 FROM ruleset_log)")
            self.db.commit()

    def _migrate_users(self) -> None:
        """Older databases held usernames, password hashes and TOTP secrets. Drop them. Old accounts keep their id
        and role but have no email hash, so nobody can sign in as them; sign in again and the admin re-invites."""
        cols = {r[1] for r in self.db.execute("PRAGMA table_info(users)")}
        if cols and "email_verified_at" not in cols and "pw_hash" not in cols:
            self.db.execute("ALTER TABLE users ADD COLUMN email_verified_at TEXT")
            self.db.execute("UPDATE users SET email_verified_at=COALESCE(last_login_at,created_at) WHERE email_hash IS NOT NULL AND last_login_at IS NOT NULL")
        lc = {r[1] for r in self.db.execute("PRAGMA table_info(login_codes)")}
        if lc and "link_hash" not in lc:
            self.db.execute("DROP TABLE login_codes")
        if cols and "email_enc" not in cols and "pw_hash" not in cols:
            self.db.execute("ALTER TABLE users ADD COLUMN email_enc TEXT")
        lc = {r[1] for r in self.db.execute("PRAGMA table_info(login_codes)")}
        if lc and "email_enc" not in lc:
            self.db.execute("ALTER TABLE login_codes ADD COLUMN email_enc TEXT")
        if cols and "pw_hash" in cols:
            self.db.executescript("""
              ALTER TABLE users RENAME TO users_legacy;
              CREATE TABLE users(id TEXT PRIMARY KEY, email_hash TEXT UNIQUE, role TEXT NOT NULL,
                disabled INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL, last_login_at TEXT, email_verified_at TEXT, email_enc TEXT);
              INSERT INTO users(id,role,disabled,created_at) SELECT id,role,1,created_at FROM users_legacy;
              DROP TABLE users_legacy;""")

    def execute(self, sql: str, args: tuple = ()):
        with self.lock:
            cur = self.db.execute(sql, args)
            self.db.commit()
            return cur

    def one(self, sql: str, args: tuple = ()):
        with self.lock:
            return self.db.execute(sql, args).fetchone()

    def all(self, sql: str, args: tuple = ()):
        with self.lock:
            return self.db.execute(sql, args).fetchall()

    def audit(self, ts: str, actor: str, action: str, object_id: str, result: str) -> None:
        self.execute("INSERT INTO audit_log VALUES (?,?,?,?,?)", (ts, actor, action, object_id, result))

    @staticmethod
    def dumps(o) -> str:
        return json.dumps(o, separators=(",", ":"))
