"""One analysis = extract -> flatten/load -> match -> report. Runs inside Lifecycle.run()."""
import hashlib
import os
import re
import sqlite3
import time
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field

from . import overview as _overview
from .config import Settings
from .engine import rules as R
from .engine.run import TIME_COLUMNS, run_rules
from .ingest.archive import extract_all
from .ingest.limits import Limits
from .ingest.loader import Loader
from .lifecycle import Context, ReportResult
from .report.build import build_report, fit_report
from .report.exports import all_exports
from .report.render import render_html


@dataclass
class Options:
    min_level: str = "informational"
    statuses: set[str] | None = None
    include_ids: set[str] | None = None
    exclude_ids: set[str] | None = None
    include_tags: set[str] | None = None
    exclude_tags: set[str] | None = None
    pipelines: tuple[str, ...] = R.DEFAULT_PIPELINES
    events_mode: str = "full"
    workers: int = 4
    format_override: dict[str, str] = field(default_factory=dict)  # upload name -> format
    logsource_filter: bool = True   # skip rules for a different logsource.product than the data (auto-detected)


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while c := f.read(1 << 20):
            h.update(c)
    return h.hexdigest()


def _safe_name(n: str) -> str:
    return re.sub(r"[^\w.\- ]", "_", os.path.basename(n))[:200] or "file"


def make_analysis(settings: Settings, uploads: list[tuple[str, str]], ruleset: dict, rules_dir: str,
                  opts: Options, extra_rule_yaml: list[str] | tuple[str, ...] = (),
                  progress: Callable[[str, int, dict], None] = lambda stage, pct, info: None):
    """uploads: [(path inside the session dir, display name)]. ruleset: {name, version, hash, rule_count}."""

    def analyze(ctx: Context) -> ReportResult:
        t0 = time.monotonic()
        assert ctx.created_at and ctx.expires_at   # always set by Lifecycle.run
        backend = R.make_backend(opts.pipelines)
        resolver = R.ruleset_resolver(rules_dir)   # lets a correlation rule refer to rules of the ruleset by name or id
        rules, skipped = R.load_dir(rules_dir, backend, resolver)
        for i, y in enumerate(extra_rule_yaml):  # session-only custom rules
            r, s = R.load_rule_text(y, backend, f"custom-{i}.yml", resolver=resolver)
            rules += r
            skipped += s
        total = len(rules)
        rules = R.select(rules, opts.min_level, opts.statuses, opts.include_ids, opts.exclude_ids,
                         opts.include_tags, opts.exclude_tags)
        needs_fulltext = any(R.FULLTEXT in q for r in rules for q in r.sql)
        limits = Limits.from_settings(settings)
        loader = Loader(ctx.db_path, settings.max_events, ctx.check, fulltext=needs_fulltext)
        inputs, used_formats = [], []
        try:
            progress("extract", 5, {})
            for n, (path, name) in enumerate(uploads):
                ctx.check()
                sha, size = _sha256(path), os.path.getsize(path)
                files = extract_all(path, os.path.join(ctx.workdir, "extracted", str(n)), limits)
                fmts, events = [], 0
                progress("flatten", 15 + 40 * n // max(1, len(uploads)), {"file": _safe_name(name)})
                for f in files:
                    fmt = opts.format_override.get(name) or None
                    try:
                        used, cnt = loader.load_file(f, fmt, label=_safe_name(name))
                    except ValueError:
                        continue  # unrecognized member: skipped, not fatal
                    fmts.append(used)
                    used_formats.append(used)
                    events += cnt
                inputs.append({"name": _safe_name(name), "sha256": sha, "size_bytes": size,
                               "format": ",".join(sorted(set(fmts))) or "unrecognized", "events": events})
            events_total = loader.count
        finally:
            loader.close()

        overview = _overview.collect(ctx.db_path)
        platforms = R.platforms_for(used_formats) if opts.logsource_filter else set()
        rules, skipped_logsource = R.for_platforms(rules, platforms)
        progress("load", 55, {"events": events_total})
        db = sqlite3.connect(ctx.db_path)
        cols = {r[1].lower(): r[1] for r in db.execute("PRAGMA table_info(logs)")}
        tcol = next((cols[c.lower()] for c in TIME_COLUMNS if c.lower() in cols), None)
        # tcol is a column of our own table, chosen from a fixed list and sanitized when it was created
        trange = db.execute(f'SELECT min("{tcol}"), max("{tcol}") FROM logs').fetchone() if tcol else (None, None)  # noqa: S608
        db.close()

        for corr_rule in [x for x in rules if x.kind == "correlation"]:   # converted now: they need the data's own time column
            corr_err = R.finish_correlation(corr_rule, opts.pipelines, tcol) if tcol else "the data has no timestamp field to window events by"
            if corr_err:
                skipped.append(R.Skipped(corr_rule.id, corr_err))
                rules.remove(corr_rule)
        progress("match", 60, {"rules": len(rules)})
        dets, stats = run_rules(
            ctx.db_path, rules, workers=opts.workers, events_mode=opts.events_mode,
            max_events=settings.max_events_per_detection, check=ctx.check,
            on_progress=lambda d, t, f: progress("match", 60 + 30 * d // max(1, t), {"detections": f}))
        progress("report", 92, {})
        report = build_report(
            report_id=ctx.report_id, session_id=ctx.session_id, created_at=ctx.created_at.isoformat(),
            expires_at=ctx.expires_at.isoformat(), status="analysis_done_purging",
            duration_seconds=time.monotonic() - t0, ruleset=ruleset, pipelines=opts.pipelines,
            events_mode=opts.events_mode, inputs=inputs, events_total=events_total, time_range=trange,
            rules_total=total, rules_skipped=len(skipped), stats=stats,
            rules_skipped_logsource=skipped_logsource, data_platforms=sorted(platforms), detections=dets, overview=overview,
            skipped_reasons=dict(Counter(s.reason for s in skipped).most_common(10)),
            error_reasons=dict(sorted(stats.error_reasons.items(), key=lambda kv: -kv[1])[:10]))
        report = fit_report(report, settings.max_report_bytes)
        exports = all_exports(report)
        exports["report.html"] = render_html(report)
        progress("purge", 97, {})
        return ReportResult(exports, {"events": events_total, "detections": len(dets)})

    return analyze
