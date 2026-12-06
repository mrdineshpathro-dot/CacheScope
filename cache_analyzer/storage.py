"""
Scan history storage (SQLite).

Every scan can be persisted so that trends, drift and audit questions
("when did this endpoint start sending `public`?") can be answered later.
The store keeps a compact per-target index plus the full report JSON.
"""
from __future__ import annotations

import json
import os
import sqlite3
import time
from typing import Any, Dict, List, Optional

from cache_analyzer import __version__
from cache_analyzer.models import Report

DEFAULT_DB_PATH = os.getenv("CCA_HISTORY_DB", os.path.join("output", "history.db"))

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at REAL NOT NULL,
    label TEXT,
    tool_version TEXT,
    targets INTEGER NOT NULL,
    findings INTEGER NOT NULL,
    high INTEGER NOT NULL,
    medium INTEGER NOT NULL,
    low INTEGER NOT NULL,
    info INTEGER NOT NULL,
    overall_risk TEXT NOT NULL,
    max_score INTEGER NOT NULL,
    report_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS scan_targets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    target TEXT NOT NULL,
    risk_level TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    findings INTEGER NOT NULL,
    cache_control TEXT,
    vendor TEXT,
    sensitivity TEXT
);
CREATE INDEX IF NOT EXISTS idx_scan_targets_target ON scan_targets(target);
CREATE INDEX IF NOT EXISTS idx_scans_created ON scans(created_at);
"""


class ScanStore:
    """Thin SQLite wrapper for scan history."""

    def __init__(self, path: str = DEFAULT_DB_PATH):
        self.path = path
        directory = os.path.dirname(os.path.abspath(path))
        if directory:
            os.makedirs(directory, exist_ok=True)
        self._conn = sqlite3.connect(path)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    # --- writes ---------------------------------------------------------
    def save_report(self, report: Report, label: str = "") -> int:
        counts = report.counts_by_severity()
        cursor = self._conn.execute(
            """
            INSERT INTO scans (created_at, label, tool_version, targets, findings, high, medium, low, info,
                               overall_risk, max_score, report_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                report.generated_at or time.time(),
                label,
                __version__,
                len(report.results),
                report.total_findings(),
                counts["HIGH"],
                counts["MEDIUM"],
                counts["LOW"],
                counts["INFORMATIONAL"],
                report.overall_risk.value,
                report.overall_score,
                report.model_dump_json(),
            ),
        )
        scan_id = int(cursor.lastrowid)
        for result in report.results:
            self._conn.execute(
                """
                INSERT INTO scan_targets (scan_id, target, risk_level, risk_score, findings, cache_control, vendor, sensitivity)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    result.target,
                    result.risk_level.value,
                    result.risk_score.score,
                    len(result.findings),
                    result.cache_policy.raw_cache_control,
                    result.vendor.name,
                    result.sensitivity.level.value,
                ),
            )
        self._conn.commit()
        return scan_id

    def prune(self, keep: int = 100) -> int:
        """Delete all but the newest ``keep`` scans. Returns the number deleted."""
        cursor = self._conn.execute(
            "DELETE FROM scans WHERE id NOT IN (SELECT id FROM scans ORDER BY created_at DESC LIMIT ?)",
            (max(1, keep),),
        )
        self._conn.commit()
        return cursor.rowcount

    # --- reads ----------------------------------------------------------
    def list_scans(self, limit: int = 20) -> List[Dict[str, Any]]:
        rows = self._conn.execute(
            """
            SELECT id, created_at, label, tool_version, targets, findings, high, medium, low, info, overall_risk, max_score
            FROM scans ORDER BY created_at DESC LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [dict(row) for row in rows]

    def get_report(self, scan_id: int) -> Optional[Report]:
        row = self._conn.execute("SELECT report_json FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if row is None:
            return None
        return Report.model_validate_json(row["report_json"])

    def latest_report(self) -> Optional[Report]:
        row = self._conn.execute("SELECT id FROM scans ORDER BY created_at DESC LIMIT 1").fetchone()
        return self.get_report(int(row["id"])) if row else None

    def target_trend(self, target: str, limit: int = 30) -> List[Dict[str, Any]]:
        rows = self._conn.execute(
            """
            SELECT s.created_at, t.risk_level, t.risk_score, t.findings, t.cache_control
            FROM scan_targets t JOIN scans s ON s.id = t.scan_id
            WHERE t.target = ? ORDER BY s.created_at DESC LIMIT ?
            """,
            (target, limit),
        ).fetchall()
        return [dict(row) for row in rows]

    def stats(self) -> Dict[str, Any]:
        row = self._conn.execute(
            """
            SELECT COUNT(*) AS scans, COALESCE(SUM(targets), 0) AS targets, COALESCE(SUM(findings), 0) AS findings,
                   COALESCE(SUM(high), 0) AS high, COALESCE(MAX(max_score), 0) AS max_score,
                   MIN(created_at) AS first_scan, MAX(created_at) AS last_scan
            FROM scans
            """
        ).fetchone()
        top = self._conn.execute(
            """
            SELECT target, COUNT(*) AS runs, MAX(risk_score) AS worst_score
            FROM scan_targets GROUP BY target ORDER BY worst_score DESC, runs DESC LIMIT 10
            """
        ).fetchall()
        return {
            "database": self.path,
            "scans": row["scans"],
            "targets": row["targets"],
            "findings": row["findings"],
            "high": row["high"],
            "max_score": row["max_score"],
            "first_scan": row["first_scan"],
            "last_scan": row["last_scan"],
            "top_targets": [dict(item) for item in top],
        }

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> ScanStore:
        return self

    def __exit__(self, *exc_info) -> None:
        self.close()


def render_history(rows: List[Dict[str, Any]], fmt: str = "table") -> str:
    """Render scan history rows."""
    if fmt == "json":
        return json.dumps(rows, indent=2, default=str)
    if not rows:
        return "No scans recorded."
    lines = [f"{'ID':>5}  {'When (UTC)':<20} {'Targets':>7} {'Findings':>8} {'HIGH':>5} {'Risk':<14} {'Score':>5}  Label"]
    for row in rows:
        when = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(row["created_at"]))
        lines.append(
            f"{row['id']:>5}  {when:<20} {row['targets']:>7} {row['findings']:>8} {row['high']:>5} "
            f"{row['overall_risk']:<14} {row['max_score']:>5}  {row.get('label') or ''}"
        )
    return "\n".join(lines)
