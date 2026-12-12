import sqlite3
from collections.abc import Callable

from .flatten import flatten
from .formats import detect, iter_events
from .limits import LimitExceeded

MAX_COLUMNS = 1500
FULLTEXT = "_sl_fulltext"  # keep in sync with engine.rules.FULLTEXT
DOTTED_FORMATS = ("json", "jsonl")  # also store full dotted paths for these
TABLE = "logs"


class Loader:
    """Loads flattened events into the per-session SQLite file."""

    def __init__(self, db_path: str, max_events: int, check: Callable[[], None] = lambda: None, fulltext: bool = False):
        self.db = sqlite3.connect(db_path)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=OFF")
        self.fulltext = fulltext
        extra = f", {FULLTEXT} TEXT COLLATE NOCASE" if fulltext else ""
        self.db.execute(f'CREATE TABLE {TABLE}(row_id INTEGER PRIMARY KEY, source_file TEXT{extra})')
        self.cols = {"row_id", "source_file"} | ({FULLTEXT} if fulltext else set())  # lowercase: SQLite columns are case-insensitive
        self.max_events, self.check, self.count = max_events, check, 0

    def load_file(self, path: str, fmt: str | None = None, label: str | None = None) -> tuple[str, int]:
        fmt = fmt or detect(path)
        if fmt is None:
            raise ValueError("unrecognized format")
        n = 0
        batch: list[dict] = []
        for ev in iter_events(path, fmt):
            flat = flatten(ev, dotted=fmt in DOTTED_FORMATS)
            flat.pop(FULLTEXT, None)  # never let log data collide with our internal column
            if self.fulltext:
                flat[FULLTEXT] = "\n".join(v for k, v in flat.items() if k != "source_file")
            flat["source_file"] = label or path
            batch.append(flat)
            n += 1
            self.count += 1
            if self.count > self.max_events:
                raise LimitExceeded("event limit")
            if len(batch) >= 2000:
                self._flush(batch)
                self.check()
        self._flush(batch)
        return fmt, n

    def _flush(self, batch: list[dict]):
        if not batch:
            return
        for flat in batch:
            for k in flat:
                if k.lower() not in self.cols:
                    if len(self.cols) >= MAX_COLUMNS:
                        raise LimitExceeded("too many distinct fields")
                    self.db.execute(f'ALTER TABLE {TABLE} ADD COLUMN "{k}" TEXT COLLATE NOCASE')
                    self.cols.add(k.lower())
        for flat in batch:
            ks = list(flat)
            # names are double-quoted (flatten.col() removes the quote character and control characters);
            # values are bound parameters
            self.db.execute(
                f'INSERT INTO {TABLE}({",".join(chr(34) + k + chr(34) for k in ks)}) '  # noqa: S608
                f'VALUES ({",".join("?" * len(ks))})', [flat[k] for k in ks])
        self.db.commit()
        batch.clear()

    def close(self):
        self.db.commit()
        self.db.close()
