"""Read-only, SELECT-only, time-bounded SQLite access for rule-generated SQL."""
import sqlite3
import threading
import time

import regex

MAX_SQL_LEN = 900_000  # SQLite refuses > 1,000,000; real SigmaHQ hash-list rules reach ~360 KB
REGEX_TIMEOUT = 0.5  # seconds per match: ReDoS guard (progress handler cannot interrupt Python callbacks)

ALLOWED_FUNCS = {
    "lower", "upper", "like", "glob", "coalesce", "ifnull", "nullif", "length", "substr", "substring",
    "instr", "replace", "trim", "ltrim", "rtrim", "typeof", "abs", "cast", "count", "min", "max",
    "sum", "avg", "total", "group_concat", "hex", "quote", "regexp", "date", "time", "datetime",
    "strftime", "julianday", "unixepoch", "printf", "iif", "round", "unicode", "char",
    # correlation rules: JSON helpers and window functions over the matched events
    "json", "json_array", "json_array_length", "json_extract", "json_group_array", "json_object", "json_quote",
    "json_each", "row_number", "rank", "dense_rank", "lag", "lead",
}
ALLOWED_TABLE_FUNCS = {"json_each"}


class SandboxError(Exception):
    pass


def _authorizer(action, arg1, arg2, dbname, source):
    if action == sqlite3.SQLITE_SELECT:
        return sqlite3.SQLITE_OK
    if action == sqlite3.SQLITE_READ:
        return sqlite3.SQLITE_OK if arg1 == "logs" or arg1 in ALLOWED_TABLE_FUNCS else sqlite3.SQLITE_DENY
    if action == sqlite3.SQLITE_FUNCTION:
        return sqlite3.SQLITE_OK if (arg2 or "").lower() in ALLOWED_FUNCS else sqlite3.SQLITE_DENY
    return sqlite3.SQLITE_DENY  # everything else: writes, DDL, ATTACH, PRAGMA, transactions, recursion


def _regexp(pattern, value):
    if pattern is None or value is None:
        return None
    try:
        return 1 if regex.search(pattern, str(value), flags=regex.IGNORECASE, timeout=REGEX_TIMEOUT) else 0
    except (regex.error, TimeoutError):
        return 0


class ReadOnlyDB:
    def __init__(self, path: str, stop: threading.Event | None = None):
        self.conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, check_same_thread=False)
        self.conn.create_function("regexp", 2, _regexp, deterministic=True)
        self.conn.set_authorizer(_authorizer)
        self.stop = stop or threading.Event()
        self._deadline = 0.0
        self._colcache: set[str] | None = None
        self.conn.set_progress_handler(self._progress, 5000)

    def _progress(self):
        return 1 if (self.stop.is_set() or time.monotonic() > self._deadline) else 0

    def columns(self) -> set[str]:
        if self._colcache is None:
            cur = self.conn.execute("SELECT * FROM logs LIMIT 0")
            self._colcache = {d[0].lower() for d in cur.description}
        return self._colcache

    def query(self, sql: str, timeout: float, limit: int | None = None) -> list[sqlite3.Row] | list[tuple]:
        if len(sql) > MAX_SQL_LEN or not sql.lstrip().upper().startswith("SELECT"):
            raise SandboxError("not a SELECT")
        self._deadline = time.monotonic() + timeout
        try:
            cur = self.conn.execute(sql)
            rows = cur.fetchmany(limit) if limit else cur.fetchall()
            self.last_columns = [d[0] for d in cur.description]
            return rows
        except sqlite3.DatabaseError as e:  # authorizer denial, interrupt, no such column ...
            raise SandboxError(str(e)) from e

    def close(self):
        self.conn.close()
