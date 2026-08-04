"""SQLite storage setup."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from kursak.config import load_settings

SCHEMA = """
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS samples (
    sha256 TEXT PRIMARY KEY,
    md5 TEXT,
    sha1 TEXT,
    file_name TEXT NOT NULL,
    file_size_bytes INTEGER,
    magic_type TEXT
);
CREATE TABLE IF NOT EXISTS analysis_runs (
    run_id TEXT PRIMARY KEY,
    sha256 TEXT NOT NULL,
    analyzed_at TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    verdict TEXT NOT NULL,
    report_json TEXT NOT NULL,
    FOREIGN KEY (sha256) REFERENCES samples(sha256) ON DELETE CASCADE
);
"""


def get_db_connection(db_path: Path | str | None = None) -> sqlite3.Connection:
    path = Path(db_path) if db_path else load_settings().db_path
    path = path.expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def run_migrations(db_path: Path | str | None = None) -> None:
    with get_db_connection(db_path) as conn:
        conn.executescript(SCHEMA)
