"""A short description of what the analysed logs contained, for the report's "What we saw" panel.

It answers "was anything there to match?" when a report has few or no detections: which channels, event ids and
providers the events came from. Only counts of low-cardinality, non-personal fields are kept (never command lines,
users or hosts, which the detections already summarise)."""
import sqlite3

# (key in the report, candidate column names in order of preference)
FACETS = (("channels", ("Channel", "ChannelName")), ("event_ids", ("EventID",)),
          ("providers", ("Provider_Name", "ProviderName", "Name", "Provider")), ("sources", ("source_file",)))
LIMIT = 8


def collect(db_path: str) -> dict:
    db = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        cols = {r[1].lower(): r[1] for r in db.execute("PRAGMA table_info(logs)")}
        out: dict = {"events": db.execute("SELECT count(*) FROM logs").fetchone()[0], "fields": max(0, len(cols) - 2)}
        for key, names in FACETS:
            col = next((cols[n.lower()] for n in names if n.lower() in cols), None)
            if col:
                rows = db.execute(f'SELECT "{col}", count(*) FROM logs WHERE "{col}" IS NOT NULL '   # noqa: S608 (column from our own table)
                                  f"GROUP BY 1 ORDER BY 2 DESC LIMIT {LIMIT}").fetchall()
                out[key] = [[str(v)[:120], n] for v, n in rows]
        return out
    finally:
        db.close()
