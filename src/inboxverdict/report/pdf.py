"""Print the HTML report to PDF with the Chrome, Chromium or Edge already installed."""

from __future__ import annotations

import logging
import os
import shlex
import shutil
import subprocess
import tempfile
from pathlib import Path

from inboxverdict.errors import PDFExportError

logger = logging.getLogger(__name__)

_COMMANDS = ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "msedge")
_WINDOWS_PATHS = (r"Google\Chrome\Application\chrome.exe", r"Microsoft\Edge\Application\msedge.exe")
_MAC_PATHS = (
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
)
_TIMEOUT_SECONDS = 60


def find_browser(configured: str = "") -> str | None:
    """Locate a Chromium-based browser, preferring the configured path."""
    if configured:
        return configured if Path(configured).is_file() else None
    for command in _COMMANDS:
        if found := shutil.which(command):
            return found
    roots = [os.environ.get(v) for v in ("PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA")]
    candidates = [Path(root) / sub for root in roots if root for sub in _WINDOWS_PATHS]
    candidates += [Path(path) for path in _MAC_PATHS]
    return next((str(path) for path in candidates if path.is_file()), None)


def render_pdf(html: str, browser_path: str = "") -> bytes:
    """Convert a report page to PDF bytes, or raise PDFExportError."""
    browser = find_browser(browser_path)
    if browser is None:
        raise PDFExportError(
            "PDF export needs Chrome, Chromium or Edge. Install one, or set report.browser_path."
        )
    # Chrome may still hold its profile for a moment after exiting on Windows.
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        source, target = Path(folder) / "report.html", Path(folder) / "report.pdf"
        source.write_text(html, encoding="utf-8")
        command = [
            browser,
            "--headless=new",
            "--disable-gpu",
            "--disable-extensions",
            "--no-first-run",
            "--no-pdf-header-footer",
            f"--user-data-dir={Path(folder) / 'profile'}",
            # Containers need --no-sandbox; the Dockerfile sets this variable.
            *shlex.split(os.environ.get("INBOXVERDICT_BROWSER_ARGS", "")),
            f"--print-to-pdf={target}",
            source.as_uri(),
        ]
        try:
            subprocess.run(  # noqa: S603 - fixed arguments, no shell
                command, check=True, capture_output=True, timeout=_TIMEOUT_SECONDS
            )
            return target.read_bytes()
        except (OSError, subprocess.SubprocessError) as exc:
            logger.warning("pdf_export_failed", extra={"error": type(exc).__name__})
            raise PDFExportError("The browser could not print the PDF report.") from exc
