"""Render a TriageReport as HTML, Markdown, JSON or PDF."""

from inboxverdict.report.pdf import render_pdf
from inboxverdict.report.render import render_html, render_json, render_markdown
from inboxverdict.report.writer import FORMATS, write_reports

__all__ = [
    "FORMATS",
    "render_html",
    "render_json",
    "render_markdown",
    "render_pdf",
    "write_reports",
]
