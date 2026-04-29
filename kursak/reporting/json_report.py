"""JSON report generator."""

from __future__ import annotations

import json
from pathlib import Path

from kursak.models.schemas import AnalysisReport

def safe_report_name(report: AnalysisReport, ext: str) -> str:
    sha = report.hashes.sha256[:12]
    return f"kursak_{sha}.{ext}"

class JsonReportGenerator:
    def __init__(self, output_dir: Path | str = "reports") -> None:
        self.output_dir = Path(output_dir)

    def generate(self, report: AnalysisReport, **_: object) -> Path:
        self.output_dir.mkdir(parents=True, exist_ok=True)
        path = self.output_dir / safe_report_name(report, "json")
        path.write_text(report.model_dump_json(indent=2), encoding="utf-8")
        return path
