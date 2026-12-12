"""Single source for report colors. tests/test_report.py checks WCAG AA (4.5:1) for every pair."""
SEV = ["critical", "high", "medium", "low", "informational"]
# (foreground, background) per theme; badges and heatmap cells use these pairs
LIGHT = {"critical": ("#7a1010", "#fbdcd9"), "high": ("#8a3200", "#fde3cf"), "medium": ("#6b4a00", "#fbeab8"),
         "low": ("#0f4f8a", "#d8e9fa"), "informational": ("#454c57", "#e6e9ee")}
DARK = {"critical": ("#ffc9c4", "#6b1a17"), "high": ("#ffd6b8", "#6d2d08"), "medium": ("#ffe6a3", "#5a4207"),
        "low": ("#bcdcff", "#163f6b"), "informational": ("#d3d8e0", "#3a414c")}
SEV_STRONG_LIGHT = {"critical": "#c0261b", "high": "#d4570c", "medium": "#c9900a", "low": "#2c78c4", "informational": "#7b8494"}
SEV_STRONG_DARK = {"critical": "#ff6a5e", "high": "#ff9a4d", "medium": "#f2c13a", "low": "#5aa6f0", "informational": "#9aa4b5"}
THEME = {
    "light": {"bg": "#f6f7f9", "panel": "#ffffff", "text": "#16191f", "muted": "#505968", "line": "#d9dde4",
              "accent": "#1d4ed8", "on_accent": "#ffffff", "cell": "#eef0f4", "cell_text": "#56606f"},
    "dark": {"bg": "#0e1116", "panel": "#161b22", "text": "#e8ebf0", "muted": "#a2abb9", "line": "#2a313c",
             "accent": "#6c95f5", "on_accent": "#0b1020", "cell": "#1c222b", "cell_text": "#9aa4b3"},
}
HEAT_TEXT_FLIP = 55  # percent of accent in the mix above which text switches to on_accent


def css_vars() -> str:
    def block(sel, t, sev, strong):
        v = [f"--{k.replace('_', '-')}:{c}" for k, c in THEME[t].items()]
        for s in SEV:
            v += [f"--sev-{s}-fg:{sev[s][0]}", f"--sev-{s}-bg:{sev[s][1]}", f"--sev-{s}:{strong[s]}"]
        return f"{sel}{{{';'.join(v)}}}"
    return (block(":root", "light", LIGHT, SEV_STRONG_LIGHT) + "\n" +
            "@media (prefers-color-scheme:dark){" + block(":root:not([data-theme=light])", "dark", DARK, SEV_STRONG_DARK) + "}\n" +
            block(":root[data-theme=dark]", "dark", DARK, SEV_STRONG_DARK) + "\n" +
            block(":root[data-theme=light]", "light", LIGHT, SEV_STRONG_LIGHT))
