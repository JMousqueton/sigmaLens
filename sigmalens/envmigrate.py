"""Rewrite an old .env (settings named LL_...) to the current names (SL_...). Only names change, never values,
and nothing about the values is printed: the file holds secrets."""
import re

_KEY = re.compile(r"^(\s*(?:#\s*)?(?:export\s+)?)LL_([A-Z0-9_]+)(\s*=)")
_ACTIVE_SL = re.compile(r"^\s*(?:export\s+)?SL_([A-Z0-9_]+)\s*=")
_WORD = re.compile(r"\bLL_([A-Z0-9_]+)")


def migrate_text(text: str) -> tuple[str, list[str], list[str]]:
    """Returns (new text, renamed LL_ names, names whose old line was commented out because SL_ was already set)."""
    lines = text.splitlines(keepends=True)
    defined = {m.group(1) for ln in lines if (m := _ACTIVE_SL.match(ln))}
    out, renamed, superseded = [], [], []
    for ln in lines:
        m = _KEY.match(ln)
        if m:
            name, commented = m.group(2), m.group(1).lstrip().startswith("#")
            if name in defined and not commented:
                out.append(f"# [migrated: SL_{name} is already set] {ln}")
                superseded.append("LL_" + name)
                continue
            out.append(_KEY.sub(r"\1SL_\2\3", ln, count=1))
            renamed.append("LL_" + name)
            if not commented:
                defined.add(name)
        elif ln.lstrip().startswith("#"):
            out.append(_WORD.sub(r"SL_\1", ln))   # keep comments that mention a setting in step
        else:
            out.append(ln)
    return "".join(out), renamed, superseded
