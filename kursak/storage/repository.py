"""Repository pattern for SQLite analysis history."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from kursak.models.schemas import AnalysisReport
from kursak.storage.database import get_db_connection, run_migrations


@dataclass
class HistorySummary:
    run_id: str
    sha256: str
    file_name: str
    analyzed_at: str
    risk_score: int
    verdict: str


class HistoryRepository:
    def __init__(self, db_path: Path | str | None = None) -> None:
        self.db_path = db_path
        run_migrations(db_path)

    def save_report(self, report: AnalysisReport) -> None:
        with get_db_connection(self.db_path) as conn:
            conn.execute(
                "INSERT OR REPLACE INTO samples (sha256, md5, sha1, file_name, file_size_bytes, magic_type) VALUES (?, ?, ?, ?, ?, ?)",
                (
                    report.hashes.sha256,
                    report.hashes.md5,
                    report.hashes.sha1,
                    report.file_metadata.file_name,
                    report.file_metadata.file_size_bytes,
                    report.file_metadata.magic_type,
                ),
            )
            risk = report.risk_score
            conn.execute(
                "INSERT OR REPLACE INTO analysis_runs (run_id, sha256, analyzed_at, risk_score, verdict, report_json) VALUES (?, ?, ?, ?, ?, ?)",
                (
                    report.report_id,
                    report.hashes.sha256,
                    report.analyzed_at.isoformat(),
                    risk.score if risk else 0,
                    risk.verdict.value if risk else "Low",
                    report.model_dump_json(),
                ),
            )

    def get_latest_report(self, sha256: str) -> AnalysisReport | None:
        with get_db_connection(self.db_path) as conn:
            row = conn.execute(
                "SELECT report_json FROM analysis_runs WHERE sha256 = ? ORDER BY analyzed_at DESC LIMIT 1",
                (sha256,),
            ).fetchone()
            return AnalysisReport.model_validate_json(row["report_json"]) if row else None

    def list_history(self, limit: int = 50) -> list[HistorySummary]:
        with get_db_connection(self.db_path) as conn:
            rows = conn.execute(
                """
                SELECT a.run_id, a.sha256, a.analyzed_at, a.risk_score, a.verdict, s.file_name
                FROM analysis_runs a JOIN samples s ON a.sha256 = s.sha256
                ORDER BY a.analyzed_at DESC LIMIT ?
            """,
                (limit,),
            ).fetchall()
            return [
                HistorySummary(
                    row["run_id"],
                    row["sha256"],
                    row["file_name"],
                    row["analyzed_at"],
                    row["risk_score"],
                    row["verdict"],
                )
                for row in rows
            ]

    def delete_history(self, sha256: str) -> bool:
        with get_db_connection(self.db_path) as conn:
            cur = conn.execute("DELETE FROM samples WHERE sha256 = ?", (sha256,))
            return cur.rowcount > 0
