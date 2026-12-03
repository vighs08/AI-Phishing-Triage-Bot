"""Triage history in SQLite, which feeds the dashboard."""

from __future__ import annotations

import sqlite3
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path

from pydantic import ValidationError

from inboxverdict.models import TriageReport, Verdict


@dataclass(frozen=True)
class Metrics:
    processed: int
    malicious: int
    suspicious: int
    clean: int
    iocs_to_block: int
    mean_triage_seconds: float | None
    ai_cost_usd: float


class History:
    """One row per report ID. Re-triaging the same email on one day replaces its row."""

    def __init__(self, path: Path) -> None:
        self._path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as db, db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS reports "
                "(report_id TEXT PRIMARY KEY, generated_at TEXT, body TEXT)"
            )

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self._path, timeout=5)

    def save(self, report: TriageReport) -> None:
        with closing(self._connect()) as db, db:
            db.execute(
                "INSERT OR REPLACE INTO reports VALUES (?, ?, ?)",
                (report.report_id, report.generated_at.isoformat(), report.model_dump_json()),
            )

    def recent(self, limit: int = 500) -> list[TriageReport]:
        """Newest first. Rows written by an incompatible version are skipped."""
        with closing(self._connect()) as db:
            rows = db.execute(
                "SELECT body FROM reports ORDER BY generated_at DESC LIMIT ?", (limit,)
            ).fetchall()
        reports = []
        for (body,) in rows:
            try:
                reports.append(TriageReport.model_validate_json(body))
            except ValidationError:
                continue
        return reports

    def clear(self) -> None:
        with closing(self._connect()) as db, db:
            db.execute("DELETE FROM reports")


def compute_metrics(reports: list[TriageReport]) -> Metrics:
    counts = {verdict: sum(r.verdict is verdict for r in reports) for verdict in Verdict}
    return Metrics(
        processed=len(reports),
        malicious=counts[Verdict.MALICIOUS],
        suspicious=counts[Verdict.SUSPICIOUS],
        clean=counts[Verdict.CLEAN],
        iocs_to_block=len({ioc.value for r in reports for ioc in r.blocked_candidates}),
        mean_triage_seconds=(
            sum(r.triage_seconds for r in reports) / len(reports) if reports else None
        ),
        ai_cost_usd=sum(r.ai.usage.cost_usd or 0 for r in reports if r.ai),
    )
