import re

# Real field names matter: rules say "cs-method" and "gcp.audit.method_name". Identifiers are always emitted
# double-quoted, so the only characters that cannot be kept are the quote itself and control characters.
_BAD = re.compile(r'[\x00-\x1f\x7f"]')
MAX_NAME = 128
_SKIP = {"xmlns"}


def col(name: str) -> str:
    return _BAD.sub("_", name)[:MAX_NAME] or "_"


def flatten(ev: dict, dotted: bool = False) -> dict[str, str]:
    """Flatten to leaf names (EventData.Image -> Image). On collision, keep the first value
    and store later ones under their dotted path, so nothing is silently dropped."""
    out: dict[str, str] = {}

    def put(path: list[str], v):
        if v is None:
            return
        name = col(path[-1])
        if name in out:
            name = col("_".join(path))
            if name in out:
                return
        sv = v if isinstance(v, str) else str(v)
        out[name] = sv
        if len(path) > 1 and path[-2] == "Provider" and path[-1] in ("Name", "Guid"):
            out.setdefault("Provider_" + path[-1], sv)   # the name Sigma rules use (Provider_Name: Microsoft-Windows-Eventlog)
        if dotted and len(path) > 1:  # JSON sources: also keep the full path, e.g. gcp.audit.method_name
            full = col(".".join(path))
            if full != name:
                out.setdefault(full, sv)

    def walk(o, path):
        if isinstance(o, dict):
            for k, v in o.items():
                if k == "#attributes" and isinstance(v, dict):
                    walk(v, path)  # attributes become leaves of the parent element
                    continue
                if k in _SKIP:
                    continue
                if k == "#text" and path:
                    put(path, v)
                    continue
                walk(v, path + [str(k)])
        elif isinstance(o, list):
            if all(not isinstance(x, (dict, list)) for x in o):
                put(path, ",".join(map(str, o)))
            else:
                for x in o:
                    walk(x, path)
        elif path:
            put(path, o)

    walk(ev, [])
    return out
