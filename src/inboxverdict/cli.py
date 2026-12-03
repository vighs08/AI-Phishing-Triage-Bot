"""Command-line interface."""

from __future__ import annotations

import argparse
import io
import sys
from collections.abc import Sequence
from pathlib import Path

from rich import box
from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from inboxverdict import PRODUCT_NAME, TAGLINE, __version__, theme
from inboxverdict.config import AppConfig, load_config
from inboxverdict.errors import InboxVerdictError, PDFExportError
from inboxverdict.log import configure_logging
from inboxverdict.models import Reputation, TriageReport, Verdict, format_duration
from inboxverdict.parser.eml import MAX_EMAIL_BYTES
from inboxverdict.pipeline import TriagePipeline
from inboxverdict.report import FORMATS, render_json, write_reports
from inboxverdict.store import History

FIXTURES = Path("samples/intel_fixtures.json")

VERDICT_STYLE = {
    Verdict.MALICIOUS: f"bold {theme.DARK['malicious']}",
    Verdict.SUSPICIOUS: f"bold {theme.DARK['suspicious']}",
    Verdict.CLEAN: f"bold {theme.DARK['clean']}",
}
_REPUTATION_STYLE = {
    Reputation.MALICIOUS: theme.DARK["malicious"],
    Reputation.SUSPICIOUS: theme.DARK["suspicious"],
    Reputation.CLEAN: theme.DARK["clean"],
}
_ACCENT, _MUTED = theme.DARK["accent"], theme.DARK["muted"]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="triage.py",
        description=f"{PRODUCT_NAME}: {TAGLINE}",
        epilog="Exit codes: 0 = finished, 1 = at least one email failed, 2 = bad usage or config.",
    )
    parser.add_argument("paths", nargs="+", type=Path, help=".eml files, or folders of them")
    parser.add_argument("--report", type=Path, metavar="DIR", help="write report files to DIR")
    parser.add_argument(
        "--format",
        default=",".join(FORMATS),
        help="comma-separated report formats (default: %(default)s)",
    )
    parser.add_argument("--json", action="store_true", help="print JSON to stdout, for pipelines")
    parser.add_argument("--no-ai", action="store_true", help="use the rule-based score only")
    parser.add_argument(
        "--demo-intel",
        action="store_true",
        help="use the simulated reputation data that ships with the samples",
    )
    parser.add_argument("--no-history", action="store_true", help="do not save to the dashboard")
    parser.add_argument("--config", type=Path, help="path to config.yaml")
    parser.add_argument("-v", "--verbose", action="store_true", help="log progress to stderr")
    parser.add_argument("--version", action="version", version=f"{PRODUCT_NAME} {__version__}")
    return parser


def find_emails(paths: Sequence[Path]) -> list[Path]:
    files: list[Path] = []
    for path in paths:
        files.extend(sorted(path.glob("*.eml")) if path.is_dir() else [path])
    return list(dict.fromkeys(files))


def read_email(path: Path) -> bytes:
    """Read an input file, refusing oversized ones before loading them."""
    try:
        if path.stat().st_size > MAX_EMAIL_BYTES:
            raise InboxVerdictError(f"{path.name} is larger than the 25 MB limit.")
        return path.read_bytes()
    except OSError as exc:
        raise InboxVerdictError(f"Cannot read {path}: {exc.strerror}") from exc


def _table(*headers: str) -> Table:
    table = Table(box=box.SIMPLE_HEAD, padding=(0, 1), header_style=_MUTED, expand=True)
    for header in headers:
        table.add_column(header, justify="right" if header == "Points" else "left")
    return table


def _facts(report: TriageReport) -> Table:
    ai = report.ai
    rows = [
        ("Subject", report.email.subject),
        ("From", report.email.sender),
        ("Auth", f"SPF {report.auth.spf}, DKIM {report.auth.dkim}, DMARC {report.auth.dmarc}"),
        ("Rule score", f"{report.rule.score}/100 ({report.rule.verdict})"),
        ("AI verdict", f"{ai.verdict}, {ai.confidence}% confidence" if ai else report.ai_status),
        ("Basis", report.verdict_basis),
    ]
    if ai:
        usage = ai.usage
        cost = "n/a" if usage.cost_usd is None else f"${usage.cost_usd:.5f}"
        tokens = f"{usage.input_tokens} in, {usage.output_tokens} out"
        rows.append(("AI cost", f"{cost} ({tokens}, {usage.model})"))
    facts = Table.grid(padding=(0, 2))
    facts.add_column(style=_MUTED, no_wrap=True)
    facts.add_column(overflow="fold")
    for name, value in rows:
        facts.add_row(name, Text(value))
    return facts


def render_console(report: TriageReport) -> Panel:
    """A compact terminal summary. Text objects keep sender text from being styled."""
    style = VERDICT_STYLE[report.verdict]
    head = Text.assemble(
        (report.verdict.upper(), style),
        (f"   {report.category}", "bold"),
        (f"   severity {report.severity.lower()}", _MUTED),
        ("   analyst review advised" if report.needs_review else "", _MUTED),
    )
    parts: list[Text | Table] = [head, Text(), _facts(report)]
    if report.heuristics:
        table = _table("Points", "Rule", "Finding", "Evidence")
        for hit in report.heuristics:
            table.add_row(str(hit.points), hit.rule_id, hit.title, Text(hit.evidence))
        parts += [Text(), table]
    if report.iocs:
        table = _table("Type", "Indicator (defanged)", "Reputation", "Block?")
        for ioc in report.iocs:
            table.add_row(
                ioc.type,
                Text(ioc.value, overflow="fold"),
                Text(ioc.reputation, _REPUTATION_STYLE.get(ioc.reputation, _MUTED)),
                "recommended" if ioc.recommend_block else "no",
            )
        parts.append(table)
    if report.techniques:
        ids = ", ".join(f"{t.id} {t.name.rpartition(': ')[2]}" for t in report.techniques)
        parts.append(Text.assemble(("ATT&CK  ", _MUTED), ids))

    subtitle = f"{report.report_id}  {format_duration(report.triage_seconds)}"
    if report.simulated_intel:
        subtitle += "  simulated intel"
    return Panel(
        Group(*parts),
        title=Text(report.email.source_name, "bold"),
        subtitle=Text(subtitle, _MUTED),
        border_style=style,
        padding=(1, 2),
    )


def render_summary(reports: Sequence[TriageReport]) -> Table:
    table = _table("Email", "Verdict", "Rule score", "AI", "Category", "Time")
    for report in reports:
        table.add_row(
            Text(report.email.source_name),
            Text(report.verdict, VERDICT_STYLE[report.verdict]),
            f"{report.rule.score}/100",
            f"{report.ai.verdict} {report.ai.confidence}%" if report.ai else "n/a",
            report.category,
            format_duration(report.triage_seconds),
        )
    return table


def _parse_formats(value: str) -> list[str]:
    formats = [item.strip().lower() for item in value.split(",") if item.strip()]
    if unknown := set(formats) - set(FORMATS):
        raise InboxVerdictError(
            f"Unknown format: {', '.join(sorted(unknown))}. Choose from {', '.join(FORMATS)}."
        )
    return formats


def _write_files(
    report: TriageReport, folder: Path, formats: list[str], config: AppConfig, err: Console
) -> None:
    try:
        written = write_reports(report, folder, formats, config.report.browser_path)
    except PDFExportError as exc:
        err.print(Text(f"Warning: {exc} The other formats were written.", "yellow"))
    except OSError as exc:
        raise InboxVerdictError(f"Cannot write to {folder}: {exc.strerror}") from exc
    else:
        err.print(Text(f"Reports: {', '.join(path.name for path in written)} in {folder}", _MUTED))


def run(args: argparse.Namespace, config: AppConfig, out: Console, err: Console) -> int:
    formats = _parse_formats(args.format)
    files = find_emails(args.paths)
    if not files:
        raise InboxVerdictError("No .eml files found in the given folder.")
    pipeline = TriagePipeline(
        config, use_ai=not args.no_ai, intel_fixtures=FIXTURES if args.demo_intel else None
    )
    history = None if args.no_history else History(config.storage.history_path)
    reports: list[TriageReport] = []
    failures = 0
    for path in files:
        try:
            with err.status(f"Triaging {path.name}"):
                report = pipeline.triage(read_email(path), path.name)
            reports.append(report)
            if history:
                history.save(report)
            if not args.json:
                out.print(render_console(report))
            if args.report:
                _write_files(report, args.report, formats, config, err)
        except InboxVerdictError as exc:
            err.print(Text(f"Error: {exc}", theme.DARK["malicious"]))
            failures += 1

    if args.json:
        bodies = [render_json(report) for report in reports]
        # One email prints an object, several print an array.
        single = len(files) == 1 and bodies
        sys.stdout.write((bodies[0] if single else f"[{','.join(bodies)}]") + "\n")
    elif len(reports) > 1:
        out.print(render_summary(reports))
    return 1 if failures else 0


def main(argv: Sequence[str] | None = None) -> int:
    # Legacy Windows code pages cannot print every character found in email.
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(encoding="utf-8", errors="replace")
    args = build_parser().parse_args(argv)
    out, err = Console(), Console(stderr=True)
    try:
        config = load_config(args.config)
        configure_logging(
            "INFO" if args.verbose else config.logging.level, config.logging.json_format
        )
        if not args.json:
            out.print(Text.assemble((PRODUCT_NAME, f"bold {_ACCENT}"), ("  " + TAGLINE, _MUTED)))
        return run(args, config, out, err)
    except InboxVerdictError as exc:
        err.print(Text(f"Error: {exc}", theme.DARK["malicious"]))
        return 2
    except KeyboardInterrupt:
        err.print("Cancelled.")
        return 130


if __name__ == "__main__":
    sys.exit(main())
