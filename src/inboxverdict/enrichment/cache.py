"""A small SQLite cache, so repeat campaigns do not burn API quota."""

from __future__ import annotations

import sqlite3
import time
from contextlib import closing
from pathlib import Path

from inboxverdict.models import IntelResult, IOCType


class IntelCache:
    def __init__(self, path: Path, ttl_hours: float) -> None:
        self._path = path
        self._ttl_seconds = ttl_hours * 3600
        path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as db, db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS intel (source TEXT, type TEXT, indicator TEXT, "
                "result TEXT, stored_at REAL, PRIMARY KEY (source, type, indicator))"
            )

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self._path, timeout=5)

    def get(self, source: str, kind: IOCType, indicator: str) -> IntelResult | None:
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT result FROM intel WHERE source=? AND type=? AND indicator=? "
                "AND stored_at > ?",
                (source, kind.value, indicator, time.time() - self._ttl_seconds),
            ).fetchone()
        if row is None:
            return None
        return IntelResult.model_validate_json(row[0]).model_copy(update={"cached": True})

    def put(self, result: IntelResult) -> None:
        with closing(self._connect()) as db, db:
            db.execute(
                "INSERT OR REPLACE INTO intel VALUES (?, ?, ?, ?, ?)",
                (
                    result.source,
                    result.indicator_type.value,
                    result.indicator,
                    result.model_dump_json(),
                    time.time(),
                ),
            )
