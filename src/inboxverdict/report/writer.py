"""Write a report to disk in the requested formats."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from inboxverdict.models import TriageReport
from inboxverdict.report.pdf import render_pdf
from inboxverdict.report.render import render_html, render_json, render_markdown

FORMATS = ("html", "md", "json", "pdf")


def write_reports(
    report: TriageReport,
    folder: Path,
    formats: Sequence[str] = FORMATS,
    browser_path: str = "",
) -> list[Path]:
    """Write one file per format, named after the email. The PDF goes last, as it can fail."""
    folder.mkdir(parents=True, exist_ok=True)
    stem = Path(report.email.source_name).stem or report.report_id
    html = render_html(report)
    text = {"html": html, "md": render_markdown(report), "json": render_json(report)}
    written = []
    for extension in sorted(formats, key=FORMATS.index):
        path = folder / f"{stem}.{extension}"
        if extension == "pdf":
            path.write_bytes(render_pdf(html, browser_path))
        else:
            path.write_text(text[extension], encoding="utf-8", newline="\n")
        written.append(path)
    return written
