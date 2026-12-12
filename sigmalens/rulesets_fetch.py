"""Fetch a pinned ref (commit, tag or branch) of a rule repository and register it as a ruleset.
Sources: SigmaHQ and Yamato Security's hayabusa-rules (its `sigma/` folder). Both are DRL 1.1 licensed
(https://github.com/SigmaHQ/Software-License)."""
import os
import re
import shutil
import tempfile
import time
from dataclasses import dataclass

from .config import Settings
from .engine.rulesets import hash_dir, log_event, register, set_current
from .ingest.archive import extract_all
from .ingest.limits import Limits

REPO_SIGMAHQ = "SigmaHQ/sigma"
URL = "https://codeload.github.com/{repo}/tar.gz/{ref}"
MAX_DOWNLOAD = 200 * 1024 * 1024


@dataclass(frozen=True)
class Source:
    name: str
    repo: str                  # GitHub owner/name
    keep: tuple[str, ...]      # top-level folders of the repository that hold Sigma rules
    drop_bare_tags: bool = False   # pySigma rejects tags without a namespace; some repositories add them


SOURCES = {
    "sigmahq": Source("sigmahq", REPO_SIGMAHQ, ("rules", "rules-emerging-threats", "rules-threat-hunting")),
    # Hayabusa also ships rules in its own format (hayabusa/): only the Sigma folder is used.
    "hayabusa": Source("hayabusa", "Yamato-Security/hayabusa-rules", ("sigma",), drop_bare_tags=True),
}


ZSCALER_ROOT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "certs", "zscaler-root-ca.pem")


def _ssl_context():
    """Chain and hostname verification are always on. Production needs nothing here.

    Behind Zscaler TLS inspection set SL_ZSCALER=1: the normal, current trust store (certifi) is used and the Zscaler
    root (certs/zscaler-root-ca.pem, or the file named by SL_ZSCALER_CA) is added to it, and Python's strict X.509 flag
    is cleared because that root's basicConstraints is not marked critical. Adding to the current store, instead of
    shipping a frozen bundle, keeps sites that Zscaler does not inspect (GitHub's API) verifiable as roots change.
    For another inspecting proxy set SSL_CERT_FILE to a bundle containing its root, and SL_RELAX_X509_STRICT=1 if it
    has the same flaw."""
    import ssl
    cafile = os.environ.get("SSL_CERT_FILE") or None
    relax = os.environ.get("SL_RELAX_X509_STRICT") == "1"
    extra: list[str] = []
    if os.environ.get("SL_ZSCALER") == "1":
        zroot = os.environ.get("SL_ZSCALER_CA") or ZSCALER_ROOT
        if not os.path.isfile(zroot):
            raise FileNotFoundError(f"SL_ZSCALER=1 but the Zscaler root {zroot} does not exist (see certs/README.md)")
        import certifi
        # Start from the full current store. A machine-wide SSL_CERT_FILE often holds only the Zscaler root (set up for
        # other tools); used as the whole store it would make uninspected sites fail, so here it only adds roots.
        extra = [zroot] + ([cafile] if cafile and os.path.isfile(cafile) else [])
        cafile = certifi.where()
        relax = True
    ctx = ssl.create_default_context(cafile=cafile)
    for path in extra:
        ctx.load_verify_locations(cafile=path)
    if relax:
        ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
    return ctx


def latest_release_ref() -> str:
    """The tag of SigmaHQ's newest release, from GitHub's public API (no account, nothing about us is sent)."""
    import re

    import httpx
    r = httpx.get("https://api.github.com/repos/SigmaHQ/sigma/releases/latest", timeout=30, verify=_ssl_context(),
                  headers={"Accept": "application/vnd.github+json", "User-Agent": "sigmalens"})
    r.raise_for_status()
    tag = str(r.json().get("tag_name", ""))
    if not re.fullmatch(r"[A-Za-z0-9._\-/]{1,100}", tag):
        raise ValueError("unexpected release tag")
    return tag


def latest_commit_ref(repo: str = REPO_SIGMAHQ) -> str:
    """The newest commit of a repository's default branch. For SigmaHQ, rules land here weeks before a release tag is cut."""
    import httpx
    r = httpx.get(f"https://api.github.com/repos/{repo}/commits/HEAD", timeout=30, verify=_ssl_context(),
                  headers={"Accept": "application/vnd.github+json", "User-Agent": "sigmalens"})
    r.raise_for_status()
    sha = str(r.json().get("sha", ""))
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise ValueError("unexpected commit id")
    return sha


def resolve_latest_ref(channel: str = "main") -> str:
    """`main` follows the newest commit (newest rules); `release` follows the newest tagged release (tested snapshots)."""
    return latest_release_ref() if channel == "release" else latest_commit_ref()


def download(ref: str, dest: str, repo: str = REPO_SIGMAHQ) -> None:
    import httpx
    with httpx.stream("GET", URL.format(repo=repo, ref=ref), timeout=60, follow_redirects=True, verify=_ssl_context()) as r:
        r.raise_for_status()
        n = 0
        with open(dest, "wb") as f:
            for b in r.iter_bytes(1 << 20):
                n += len(b)
                if n > MAX_DOWNLOAD:
                    raise ValueError("download too large")
                f.write(b)


def fetch_sigmahq(s: Settings, store, clock, ref: str, downloader=download, via: str = "cli", actor: str = "system") -> str:
    return fetch_ruleset(s, store, clock, "sigmahq", ref, downloader, via, actor)


def fetch_ruleset(s: Settings, store, clock, source: str, ref: str, downloader=None, via: str = "cli", actor: str = "system") -> str:
    """Download, validate and register a ref of one of SOURCES. Every attempt is written to ruleset_log, failures included.
    Identical content to the newest registered copy is not registered twice."""
    src = SOURCES[source]
    downloader = downloader or (lambda r, d: download(r, d, src.repo))
    t0 = time.monotonic()
    ms = lambda: int((time.monotonic() - t0) * 1000)   # noqa: E731
    try:
        rid, n, delta, unchanged = _fetch(s, store, clock, src, ref, downloader)
    except Exception as e:
        log_event(store, clock, "fetch", via, actor, "failed", ref=ref, duration_ms=ms(), error=f"{type(e).__name__}: {e}")
        raise
    if source == "sigmahq":
        set_current(store, rid)   # the SigmaHQ ruleset the app follows; other sources are simply their newest copy
    log_event(store, clock, "fetch", via, actor, "unchanged" if unchanged else "ok", ref=ref, ruleset_id=rid, rule_count=n,
              rule_delta=delta, duration_ms=ms())
    return rid


def _fetch(s: Settings, store, clock, src: Source, ref: str, downloader) -> tuple[str, int, int | None, bool]:
    base = os.path.abspath(os.path.join(s.data_dir, "rulesets"))   # absolute: the web process and the worker may start elsewhere
    os.makedirs(base, exist_ok=True)
    work = tempfile.mkdtemp(dir=base, prefix=".fetch-")
    try:
        tgz = os.path.join(work, "src.tgz")
        downloader(ref, tgz)
        files = extract_all(tgz, os.path.join(work, "x"), Limits(2 * 1024**3, 100_000, 0, max_depth=2, max_ratio=500))
        rules_root = os.path.join(work, "rules")
        os.makedirs(rules_root)
        for f in files:  # flattened names look like <repo>__rules__windows__...__x.yml
            name = os.path.basename(f)
            parts = name.split("__")
            if parts[-1].startswith("."):  # hidden files, e.g. macOS AppleDouble "._rule.yml" from tar on a Mac
                continue
            if name.endswith((".yml", ".yaml")) and len(parts) > 2 and parts[1] in src.keep:
                dest = os.path.join(rules_root, name)
                shutil.move(f, dest)
                if src.drop_bare_tags:
                    _drop_bare_tags(dest)
        digest, n = hash_dir(rules_root)
        if n == 0:  # e.g. a proxy block page instead of the archive: never register an empty ruleset
            raise ValueError("download contained no Sigma rules")
        prev = store.one("SELECT id,hash,rule_count FROM rulesets WHERE name=? ORDER BY created_at DESC LIMIT 1", (src.name,))
        if prev and prev["hash"] == digest:
            return prev["id"], n, 0, True
        final = os.path.join(base, f"{src.name}-{digest[:12]}")
        if not os.path.exists(final):
            shutil.move(rules_root, final)
        rid = register(store, clock, src.name, f"https://github.com/{src.repo}", ref, final)
        return rid, n, (n - prev["rule_count"]) if prev else None, False
    finally:
        shutil.rmtree(work, ignore_errors=True)


_BARE_TAG = re.compile(r"""^\s+-\s+['"]?([^'"#\s]+)['"]?\s*$""")


def _drop_bare_tags(path: str) -> None:
    """Remove tags without a namespace (no dot, such as a lone `sysmon`) from the `tags:` list: pySigma rejects the whole
    rule over one. Nothing else in the rule is touched."""
    with open(path, encoding="utf-8") as f:
        lines = f.read().split("\n")
    out, in_tags, changed = [], False, False
    for ln in lines:
        if re.match(r"^tags:\s*$", ln):
            in_tags = True
        elif in_tags:
            m = _BARE_TAG.match(ln)
            if m and "." not in m.group(1):
                changed = True
                continue
            if not re.match(r"^\s+-", ln):
                in_tags = False
        out.append(ln)
    if changed:
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(out))
