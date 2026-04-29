"""Integration tests — SQLite storage round-trip."""

from pathlib import Path

import pytest

from tests.conftest import _make_analysis_report
from kursak.storage.database import get_db_connection, run_migrations
from kursak.storage.repository import HistoryRepository


@pytest.fixture()
def db_path(tmp_path: Path) -> Path:
    return tmp_path / "test_history.db"


@pytest.fixture()
def repo(db_path: Path) -> HistoryRepository:
    return HistoryRepository(db_path)


class TestDatabaseSetup:
    def test_migrations_create_tables(self, db_path: Path):
        run_migrations(db_path)
        conn = get_db_connection(db_path)
        tables = conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        names = {r["name"] for r in tables}
        assert "samples" in names
        assert "analysis_runs" in names
        conn.close()

    def test_migrations_idempotent(self, db_path: Path):
        run_migrations(db_path)
        run_migrations(db_path)  # should not raise


class TestHistoryRepository:
    def test_save_and_retrieve(self, repo: HistoryRepository):
        report = _make_analysis_report()
        repo.save_report(report)
        retrieved = repo.get_latest_report(report.hashes.sha256)
        assert retrieved is not None
        assert retrieved.report_id == report.report_id

    def test_list_history(self, repo: HistoryRepository):
        report = _make_analysis_report()
        repo.save_report(report)
        entries = repo.list_history(limit=10)
        assert len(entries) >= 1
        assert entries[0].sha256 == report.hashes.sha256

    def test_delete_history(self, repo: HistoryRepository):
        report = _make_analysis_report()
        repo.save_report(report)
        assert repo.delete_history(report.hashes.sha256) is True
        assert repo.get_latest_report(report.hashes.sha256) is None

    def test_delete_nonexistent(self, repo: HistoryRepository):
        assert repo.delete_history("nonexistent_sha256") is False

    def test_get_nonexistent(self, repo: HistoryRepository):
        assert repo.get_latest_report("nonexistent") is None

    def test_overwrite_same_sha256(self, repo: HistoryRepository):
        r1 = _make_analysis_report(report_id="run-1")
        r2 = _make_analysis_report(report_id="run-2")
        repo.save_report(r1)
        repo.save_report(r2)
        latest = repo.get_latest_report(r1.hashes.sha256)
        assert latest is not None
