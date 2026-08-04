"""Tests for kursak.models.schemas — Pydantic data contract validation."""

import json
from datetime import datetime, timezone

from kursak.models.schemas import (
    AnalysisReport,
    FileMetadata,
    HashResult,
    IOCEntry,
    IOCType,
    RiskScoreResult,
    Severity,
    StringExtractionResult,
    Verdict,
)


class TestSchemaValidation:
    def test_file_metadata_required_fields(self):
        meta = FileMetadata(
            file_name="test.bin",
            file_path="/tmp/test.bin",
            file_size_bytes=1024,
            file_size_human="1.0 KB",
        )
        assert meta.is_elf is False

    def test_hash_result_serialization(self):
        h = HashResult(md5="a" * 32, sha1="b" * 40, sha256="c" * 64)
        data = json.loads(h.model_dump_json())
        assert data["md5"] == "a" * 32

    def test_ioc_entry_defaults(self):
        entry = IOCEntry(ioc_type=IOCType.DOMAIN, raw_value="evil.com")
        assert entry.severity == Severity.INFO
        assert entry.is_private is False

    def test_risk_score_result_defaults(self):
        r = RiskScoreResult()
        assert r.score == 0
        assert r.verdict == Verdict.LOW

    def test_analysis_report_roundtrip(self):
        """Serialize → deserialize should be lossless."""
        report = AnalysisReport(
            report_id="test-001",
            tool_version="0.2.0",
            analyzed_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
            file_metadata=FileMetadata(
                file_name="test.bin",
                file_path="/tmp/test.bin",
                file_size_bytes=100,
                file_size_human="100 B",
            ),
            hashes=HashResult(md5="a" * 32, sha1="b" * 40, sha256="c" * 64),
            risk_score=RiskScoreResult(score=42, verdict=Verdict.MEDIUM),
        )
        json_str = report.model_dump_json()
        restored = AnalysisReport.model_validate_json(json_str)
        assert restored.report_id == "test-001"
        assert restored.risk_score.score == 42

    def test_severity_enum_values(self):
        assert Severity.INFO.value == "info"
        assert Severity.CRITICAL.value == "critical"

    def test_verdict_enum_values(self):
        assert Verdict.LOW.value == "Low"
        assert Verdict.CRITICAL.value == "Critical"

    def test_string_extraction_defaults(self):
        s = StringExtractionResult(total_strings=0)
        assert s.strings == []
        assert s.urls == []
        assert s.persistence_paths == []
