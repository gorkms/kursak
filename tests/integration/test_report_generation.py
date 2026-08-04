"""Integration tests — report generation across all formats."""

from pathlib import Path

import pytest
from kursak.models.schemas import RiskScoreResult, Verdict
from kursak.reporting.html_report import HtmlReportGenerator
from kursak.reporting.json_report import JsonReportGenerator, safe_report_name
from kursak.reporting.markdown_report import MarkdownReportGenerator

from tests.conftest import _make_analysis_report


@pytest.fixture()
def report():
    return _make_analysis_report(
        risk_score=RiskScoreResult(score=42, verdict=Verdict.MEDIUM),
    )


class TestJsonReport:
    def test_generates_valid_json_file(self, tmp_path: Path, report):
        gen = JsonReportGenerator(tmp_path)
        path = gen.generate(report)
        assert path.exists()
        assert path.suffix == ".json"
        import json

        data = json.loads(path.read_text())
        assert "report_id" in data

    def test_filename_contains_sha_prefix(self, report):
        name = safe_report_name(report, "json")
        assert name.startswith("kursak_")
        assert name.endswith(".json")

    def test_roundtrip(self, tmp_path: Path, report):
        from kursak.models.schemas import AnalysisReport

        gen = JsonReportGenerator(tmp_path)
        path = gen.generate(report)
        restored = AnalysisReport.model_validate_json(path.read_text())
        assert restored.report_id == report.report_id


class TestMarkdownReport:
    def test_generates_md_file(self, tmp_path: Path, report):
        gen = MarkdownReportGenerator(tmp_path)
        path = gen.generate(report)
        assert path.exists()
        assert path.suffix == ".md"

    def test_has_executive_summary(self, report):
        gen = MarkdownReportGenerator()
        md = gen.render(report)
        assert "Executive Summary" in md

    def test_has_risk_section(self, report):
        md = MarkdownReportGenerator().render(report)
        assert "Risk" in md

    def test_has_soc_actions(self, report):
        md = MarkdownReportGenerator().render(report)
        assert "SOC/DFIR" in md

    def test_has_limitations(self, report):
        md = MarkdownReportGenerator().render(report)
        assert "Limitations" in md

    def test_contains_sha256(self, report):
        md = MarkdownReportGenerator().render(report)
        assert report.hashes.sha256 in md


class TestHtmlReport:
    def test_generates_html_file(self, tmp_path: Path, report):
        gen = HtmlReportGenerator(tmp_path)
        path = gen.generate(report)
        assert path.exists()
        assert path.suffix == ".html"

    def test_has_doctype(self, tmp_path: Path, report):
        gen = HtmlReportGenerator(tmp_path)
        path = gen.generate(report)
        content = path.read_text()
        assert content.startswith("<!doctype html>")

    def test_has_title(self, tmp_path: Path, report):
        gen = HtmlReportGenerator(tmp_path)
        path = gen.generate(report)
        content = path.read_text()
        assert "<title>" in content
