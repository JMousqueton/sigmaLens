"""Render the single-file report. Report data is embedded in non-executable JSON script tags."""
import base64
import hashlib
import json
import os
import re

from .build import ATTACK
from .palette import css_vars

_A = os.path.join(os.path.dirname(__file__), "assets")


def _read(n: str) -> str:
    with open(os.path.join(_A, n), encoding="utf-8") as f:
        return f.read()


def embed_json(obj) -> str:
    """JSON safe inside <script type=application/json>: no '<' '>' '&' or line separators survive,
    so neither '</script>' nor '<!--' can appear. Valid JSON escapes, so JSON.parse restores the text."""
    s = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    return (s.replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")
             .replace("\u2028", "\\u2028").replace("\u2029", "\\u2029"))


def _hash(s: str) -> str:
    return "'sha256-" + base64.b64encode(hashlib.sha256(s.encode("utf-8")).digest()).decode() + "'"


def render_html(report: dict) -> bytes:
    css = css_vars() + "\n" + _read("report.css")
    js = _read("report.js")
    csp = (f"default-src 'none'; script-src {_hash(js)}; style-src {_hash(css)}; img-src data: blob:; "
           "base-uri 'none'; form-action 'none'")
    page = _read("template.html")
    out = page
    out = out.replace("__CSP__", csp, 1).replace("__RID__", report["metadata"]["report_id"][:8], 1)
    # Substitute data blocks via split so marker-like text inside data can never be re-substituted.
    parts = {"__CSS__": css, "__JS__": js, "__DATA__": embed_json(report), "__ATTACK__": embed_json(ATTACK)}
    return re.sub("__CSS__|__JS__|__DATA__|__ATTACK__", lambda m: parts[m.group(0)], out).encode("utf-8")
