"""The design system. Every colour used by the UI and the reports lives here.

Red, amber and green are reserved for severity. Cyan is the only accent.
"""

from __future__ import annotations

import base64
from functools import cache
from pathlib import Path

DARK = {
    "bg": "#0B1220",
    "surface": "#111A2B",
    "raised": "#18243A",
    "border": "#26344E",
    "text": "#E6EDF7",
    "muted": "#9AABC4",
    "accent": "#38BDF8",
    "malicious": "#F26D75",
    "suspicious": "#F5B13D",
    "clean": "#3FCF8E",
}

# The printed report uses the same tokens on white so it stays readable on paper.
PRINT = {
    "bg": "#FFFFFF",
    "surface": "#FFFFFF",
    "raised": "#F1F5FA",
    "border": "#CFD8E5",
    "text": "#0F1B2D",
    "muted": "#4C5D78",
    "accent": "#0369A1",
    "malicious": "#B4232C",
    "suspicious": "#8F5B00",
    "clean": "#17754A",
}

FONT_STACK = "'Inter', 'Segoe UI', system-ui, sans-serif"
MONO_STACK = "'Cascadia Mono', Consolas, 'DejaVu Sans Mono', monospace"

_FONT_FILE = Path(__file__).parent / "report" / "Inter.woff2"


def css_variables(tokens: dict[str, str]) -> str:
    """Render tokens as CSS custom property declarations."""
    return "".join(f"--{name}:{value};" for name, value in tokens.items())


@cache
def font_face() -> str:
    """Inter as an inline font, so a saved report never calls out to the network."""
    encoded = base64.b64encode(_FONT_FILE.read_bytes()).decode("ascii")
    return (
        "@font-face{font-family:'Inter';font-weight:100 900;font-style:normal;"
        f"src:url(data:font/woff2;base64,{encoded}) format('woff2');}}"
    )
