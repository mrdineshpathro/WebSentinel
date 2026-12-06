"""SQLite scan-history store.

Default database: ``~/.websentinel/history.db`` (override with the
``WEBSENTINEL_DB`` environment variable or the ``--db`` CLI option).
Schema lives in ``schema.sql`` next to this module; an identical embedded
copy is used when the package is installed without the .sql file.
"""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

_EMBEDDED_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    url TEXT NOT NULL, host TEXT NOT NULL, scanned_at TEXT NOT NULL,
    score REAL NOT NULL, grade TEXT NOT NULL, status_code INTEGER,
    final_url TEXT, report_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scans_host ON scans (host);
CREATE INDEX IF NOT EXISTS idx_scans_scanned_at ON scans (scanned_at);
"""


def default_db_path() -> Path:
    """Resolve the history DB path (env override, else ~/.websentinel)."""
    env = os.environ.get("WEBSENTINEL_DB")
    if env:
        return Path(env).expanduser()
    return Path.home() / ".websentinel" / "history.db"


def host_of(url: str) -> str:
    """Extract the hostname from a URL (or bare host string)."""
    parsed = urlparse(url if "://" in url else f"https://{url}")
    return (parsed.hostname or url).lower()


class ScanStore:
    """Thin SQLite wrapper for scan history."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        self.db_path = Path(db_path).expanduser() if db_path else default_db_path()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path))
        self._conn.row_factory = sqlite3.Row
        self.init_db()

    def _schema(self) -> str:
        sql_file = Path(__file__).with_name("schema.sql")
        if sql_file.is_file():
            return sql_file.read_text(encoding="utf-8")
        return _EMBEDDED_SCHEMA

    def init_db(self) -> None:
        """Create tables/indexes if they do not exist yet."""
        self._conn.executescript(self._schema())
        self._conn.commit()

    def close(self) -> None:
        """Close the database connection."""
        self._conn.close()

    def save_scan(self, report: dict[str, Any]) -> int:
        """Insert one scan report; returns the new row id."""
        cursor = self._conn.execute(
            "INSERT INTO scans (url, host, scanned_at, score, grade,"
            " status_code, final_url, report_json)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                report.get("url", ""),
                host_of(report.get("url", "")),
                report.get("scanned_at", ""),
                float(report.get("score", 0) or 0),
                report.get("grade", "F"),
                report.get("status_code"),
                report.get("final_url", ""),
                json.dumps(report),
            ),
        )
        self._conn.commit()
        return int(cursor.lastrowid)

    def list_history(
        self, host: str | None = None, limit: int = 20
    ) -> list[dict[str, Any]]:
        """Newest-first scan summaries, optionally filtered by host."""
        if host:
            rows = self._conn.execute(
                "SELECT id, url, host, scanned_at, score, grade, status_code,"
                " final_url FROM scans WHERE host = ?"
                " ORDER BY id DESC LIMIT ?",
                (host_of(host), limit),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT id, url, host, scanned_at, score, grade, status_code,"
                " final_url FROM scans ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_report(self, scan_id: int) -> dict[str, Any] | None:
        """Return the full JSON report for one scan id, or None."""
        row = self._conn.execute(
            "SELECT report_json FROM scans WHERE id = ?", (scan_id,)
        ).fetchone()
        return json.loads(row["report_json"]) if row else None

    def latest_report(self, host: str) -> dict[str, Any] | None:
        """Return the most recent full report for a host, or None."""
        row = self._conn.execute(
            "SELECT report_json FROM scans WHERE host = ?"
            " ORDER BY id DESC LIMIT 1",
            (host_of(host),),
        ).fetchone()
        return json.loads(row["report_json"]) if row else None

    def count(self) -> int:
        """Total number of stored scans."""
        row = self._conn.execute("SELECT COUNT(*) AS n FROM scans").fetchone()
        return int(row["n"]) if row else 0
