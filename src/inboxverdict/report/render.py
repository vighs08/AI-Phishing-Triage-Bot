"""HTML, Markdown and JSON renderers."""

from __future__ import annotations

import re
from datetime import datetime

from jinja2 import Environment, PackageLoader, StrictUndefined
from markupsafe import Markup

from inboxverdict import PRODUCT_NAME, TAGLINE, theme
from inboxverdict.attack import ATTACK_VERSION
from inboxverdict.models import AIVerdict, TriageReport, format_duration

# Limits that keep a typical report on one page. The JSON always has everything.
MAX_IOCS = 9
MAX_HITS = 8

_MARKDOWN_SPECIAL = re.compile(r"([\\`*_<>\[\]|#])")


def _format_time(value: datetime | None) -> str:
    return value.strftime("%Y-%m-%d %H:%M:%S") if value else "Unknown"


def _markdown_text(value: object) -> str:
    """Escape text the sender controls, so it cannot inject links or table cells."""
    return _MARKDOWN_SPECIAL.sub(r"\\\1", " ".join(str(value).split()))


def _markdown_code(value: object) -> str:
    cleaned = " ".join(str(value).split()).replace("`", "'").replace("|", "%7C")
    return f"`{cleaned}`"


def _shorten(value: str, length: int) -> str:
    return value if len(value) <= length else f"{value[: length - 1]}…"


def _ai_usage(ai: AIVerdict | None) -> str:
    if ai is None:
        return ""
    usage = ai.usage
    cost = f"${usage.cost_usd:.5f}" if usage.cost_usd is not None else "price not configured"
    tokens = f"{usage.input_tokens:,} in / {usage.output_tokens:,} out tokens"
    return f"{usage.model}, {tokens}, {cost}"


def _environment(*, autoescape: bool) -> Environment:
    environment = Environment(
        loader=PackageLoader("inboxverdict.report"),
        autoescape=autoescape,  # noqa: S701 - off only for Markdown, see below
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    environment.filters.update(
        time=_format_time,
        duration=format_duration,
        md=_markdown_text,
        code=_markdown_code,
        shorten=_shorten,
    )
    environment.globals.update(
        product=PRODUCT_NAME,
        tagline=TAGLINE,
        attack_version=ATTACK_VERSION,
        ai_usage=_ai_usage,
        max_iocs=MAX_IOCS,
        max_hits=MAX_HITS,
    )
    return environment


_HTML = _environment(autoescape=True)
# Markdown is not HTML: the md and code filters do the escaping there.
_MARKDOWN = _environment(autoescape=False)


def render_html(report: TriageReport) -> str:
    """A self-contained page: no scripts, no external requests, light when printed."""
    return _HTML.get_template("report.html.j2").render(
        r=report,
        dark=Markup(theme.css_variables(theme.DARK)),  # noqa: S704 - our own constants
        light=Markup(theme.css_variables(theme.PRINT)),  # noqa: S704
        font_face=Markup(theme.font_face()),  # noqa: S704
        font=Markup(theme.FONT_STACK),  # noqa: S704
        mono=Markup(theme.MONO_STACK),  # noqa: S704
        logo=Markup(theme.logo(26)),  # noqa: S704
    )


def render_markdown(report: TriageReport) -> str:
    return _MARKDOWN.get_template("report.md.j2").render(r=report)


def render_json(report: TriageReport) -> str:
    return report.model_dump_json(indent=2)
