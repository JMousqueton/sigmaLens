"""Execute converted rules against a session DB and collect detections."""
import re
import sqlite3
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import UTC, datetime

from .rules import Rule
from .sandbox import ReadOnlyDB, SandboxError

TIME_COLUMNS = ("SystemTime", "UtcTime", "@timestamp", "timestamp", "TimeCreated", "time")
FACET_FIELDS = {
    "hosts": ("Computer", "host", "hostname", "ComputerName"),
    "users": ("User", "TargetUserName", "SubjectUserName", "AccountName", "uid"),
    "processes": ("Image", "exe", "NewProcessName"),
    "ips": ("SourceIp", "DestinationIp", "IpAddress", "src", "dest"),
}
SAFE_FIELDS = {"eventid", "channel", "computer", "systemtime", "utctime", "timestamp", "type",
               "audit_id", "level", "source_file", "row_id"}


@dataclass
class Detection:
    rule: Rule
    count: int
    first_seen: str | None
    last_seen: str | None
    events: list[dict] = field(default_factory=list)
    timeline: dict[str, int] = field(default_factory=dict)       # hour bucket -> count
    facets: dict[str, dict[str, int]] = field(default_factory=dict)  # hosts/users/processes/ips


@dataclass
class RunStats:
    rules_evaluated: int = 0
    rules_not_applicable: int = 0   # referenced fields absent from the data
    rules_errored: int = 0
    rules_skipped_other_source: int = 0
    error_reasons: dict[str, int] = field(default_factory=dict)   # sqlite/sandbox messages only, never row data


NO_COL = re.compile(r"no such column: (.+)$")
COL_OK = re.compile(r'[^\x00-\x1f"\x7f]{1,128}')


def ensure_columns(db_path: str, names) -> None:
    db = sqlite3.connect(db_path)
    try:
        have = {r[1].lower() for r in db.execute("PRAGMA table_info(logs)")}
        for n in names:
            if COL_OK.fullmatch(n) and n.lower() not in have:
                db.execute(f'ALTER TABLE logs ADD COLUMN "{n}" TEXT COLLATE NOCASE')
                have.add(n.lower())  # SQLite names are case-insensitive: "Path" and "path" are the same column
        db.commit()
    finally:
        db.close()


def _present_event(row: dict, mode: str) -> dict | None:
    if mode == "none":
        return None
    row = {k: v for k, v in row.items() if v is not None and not k.startswith("_sl_")}
    if mode == "redacted":
        return {k: (v if k.lower() in SAFE_FIELDS else "[redacted]") for k, v in row.items()}
    return row


def run_rules(db_path: str, rules: list[Rule], *, workers: int = 4, query_timeout: float = 60.0,
              events_mode: str = "full", max_events: int = 100,
              check: Callable[[], None] = lambda: None,
              on_progress: Callable[[int, int, int], None] = lambda done, total, found: None
              ) -> tuple[list[Detection], RunStats]:
    # A rule none of whose fields exist in the data belongs to some other log source. Padding it with NULL
    # columns would make "not selection" rules match every event, so such rules are never evaluated.
    probe = ReadOnlyDB(db_path)
    present = probe.columns()
    probe.close()
    stats = RunStats()
    applicable = []
    for r in rules:
        if r.fields and not any(f.lower() in present for f in r.fields):
            stats.rules_not_applicable += 1
            stats.rules_skipped_other_source += 1
        else:
            applicable.append(r)
    rules = applicable
    stop = threading.Event()
    local = threading.local()
    conns: list[ReadOnlyDB] = []
    lock = threading.Lock()

    gen = [0]

    def conn() -> ReadOnlyDB:
        if getattr(local, "gen", -1) != gen[0]:
            local.gen = gen[0]
            local.db = ReadOnlyDB(db_path, stop)
            with lock:
                conns.append(local.db)
        return local.db

    def one_correlation(rule: Rule):
        """A correlation rule is one query that returns one row per alert (a group of events inside a time window)."""
        db = conn()
        body = rule.sql[0].rstrip().rstrip(";")
        n = db.query(f"SELECT count(*) FROM ({body})", query_timeout)[0][0]  # noqa: S608
        if not n:
            return None
        lo, hi = db.query(f"SELECT min(occurrence_time), max(occurrence_time) FROM ({body})", query_timeout)[0]  # noqa: S608
        iso = lambda t: datetime.fromtimestamp(t, UTC).strftime("%Y-%m-%dT%H:%M:%SZ") if isinstance(t, (int, float)) else None   # noqa: E731
        events: list[dict] = []
        if events_mode != "none":
            rows = db.query(f"SELECT * FROM ({body})", query_timeout, max_events)  # noqa: S608
            colnames = db.last_columns
            events = [e for r in rows if (e := _present_event(dict(zip(colnames, r, strict=True)), events_mode))]
        timeline: dict[str, int] = {}
        for b, cnt in db.query(f"SELECT substr(datetime(occurrence_time,'unixepoch'),1,13), count(*) FROM ({body}) GROUP BY 1 LIMIT 5000", query_timeout):  # noqa: S608
            if b:
                timeline[b.replace(" ", "T")] = cnt
        return Detection(rule, n, iso(lo), iso(hi), events, timeline, {})

    def one(rule: Rule):
        if rule.kind == "correlation":
            return one_correlation(rule)
        db = conn()
        count, first, last = 0, None, None
        events: list[dict] = []
        timeline: dict[str, int] = {}
        facets: dict[str, dict[str, int]] = {}
        cols = db.columns()
        tcol = next((c for c in TIME_COLUMNS if c.lower() in cols), None)
        for sql in rule.sql:
            body = sql.rstrip().rstrip(";")
            # `body` is rule-generated SQL on purpose: it only ever runs in the read-only SELECT-only sandbox
            n = db.query(f"SELECT count(*) FROM ({body})", query_timeout)[0][0]  # noqa: S608
            if not n:
                continue
            count += n
            if tcol:
                lo, hi = db.query(f'SELECT min("{tcol}"), max("{tcol}") FROM ({body})', query_timeout)[0]  # noqa: S608
                first = lo if first is None or (lo and lo < first) else first
                last = hi if last is None or (hi and hi > last) else last
            if tcol:
                for b, c in db.query(
                        f"SELECT substr(replace(\"{tcol}\",' ','T'),1,13), count(*) FROM ({body}) "  # noqa: S608
                        f"WHERE \"{tcol}\" IS NOT NULL GROUP BY 1 LIMIT 5000", query_timeout):
                    timeline[b] = timeline.get(b, 0) + c
            for facet, names in FACET_FIELDS.items():
                for name in names:
                    if name.lower() in cols:
                        for v, c in db.query(
                                f'SELECT "{name}", count(*) FROM ({body}) WHERE "{name}" IS NOT NULL '  # noqa: S608
                                f"GROUP BY 1 ORDER BY 2 DESC LIMIT 20", query_timeout):
                            f = facets.setdefault(facet, {})
                            f[str(v)] = f.get(str(v), 0) + c
            if events_mode != "none" and len(events) < max_events:
                rows = db.query(body, query_timeout, max_events - len(events))
                colnames = db.last_columns   # not `cols`: that name holds the lower-cased column set used for facets
                events += [e for r in rows if (e := _present_event(dict(zip(colnames, r, strict=True)), events_mode))]
        return Detection(rule, count, first, last, events, timeline, facets) if count else None

    dets: list[Detection] = []
    pending: list[Rule] = list(rules)
    missing_seen: set[str] = set()
    needed_absent: set[str] = set()   # rule ids that referenced absent fields
    ex = ThreadPoolExecutor(max_workers=max(1, workers))
    try:
        done_count = 0
        for _pass in range(25):  # each pass reveals the next absent column of a rule
            futs = {ex.submit(one, r): r for r in pending}
            retry, new_cols = [], set()
            for f in as_completed(futs):
                check()
                r = futs[f]
                try:
                    d = f.result()
                    stats.rules_evaluated += 1
                    if d:
                        dets.append(d)
                except SandboxError as e:
                    m = NO_COL.search(str(e))
                    if m and m.group(1).lower() not in missing_seen and len(missing_seen) < 500:
                        new_cols.add(m.group(1))
                        retry.append(r)
                        needed_absent.add(r.id)
                        continue
                    stats.rules_errored += 1
                    key = re.sub(r"[0-9]+", "N", str(e))[:100]
                    stats.error_reasons[key] = stats.error_reasons.get(key, 0) + 1
                done_count += 1
                on_progress(done_count, len(rules), len(dets))
            if not retry:
                break
            # Absent fields become all-NULL columns so rules with OR branches still evaluate.
            # Done on the engine's own connection, never on the sandbox one.
            ensure_columns(db_path, new_cols)
            missing_seen |= {c.lower() for c in new_cols}
            for c in conns:
                c.close()
            conns.clear()
            gen[0] += 1  # worker threads reconnect lazily and see the new columns
            pending = retry
        else:
            stats.rules_errored += len(pending)
        stats.rules_not_applicable += len(needed_absent)
    finally:
        stop.set()  # interrupts any in-flight query on cancel/timeout
        ex.shutdown(wait=True, cancel_futures=True)
        for c in conns:
            c.close()
    dets.sort(key=lambda d: (-d.count, d.rule.title))
    return dets, stats
