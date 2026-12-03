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


# An envelope whose flap is a check mark.
LOGO_SVG = (
    '<svg viewBox="0 0 32 32" width="{size}" height="{size}" fill="none" aria-hidden="true">'
    '<rect x="2.5" y="6" width="27" height="20" rx="4" stroke="currentColor" stroke-width="2.4"/>'
    '<path d="M8 13.5l6 6L24.5 10" stroke="currentColor" stroke-width="2.8" '
    'stroke-linecap="round" stroke-linejoin="round"/></svg>'
)


def logo(size: int) -> str:
    return LOGO_SVG.format(size=size)


def standalone_logo(size: int = 32) -> str:
    """The logo as an SVG document in the accent colour."""
    svg = logo(size).replace("currentColor", DARK["accent"])
    return svg.replace("<svg ", '<svg xmlns="http://www.w3.org/2000/svg" ')


def logo_image(size: int) -> str:
    """The logo as an <img>, because Streamlit strips inline SVG."""
    encoded = base64.b64encode(standalone_logo(size).encode()).decode("ascii")
    return f'<img src="data:image/svg+xml;base64,{encoded}" width="{size}" height="{size}" alt="">'
