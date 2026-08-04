"""HTML report generator."""

from __future__ import annotations

import html
from pathlib import Path

from kursak.models.schemas import AnalysisReport
from kursak.reporting.json_report import safe_report_name
from kursak.reporting.markdown_report import MarkdownReportGenerator


class HtmlReportGenerator:
    def __init__(self, output_dir: Path | str = "reports") -> None:
        self.output_dir = Path(output_dir)

    def generate(self, report: AnalysisReport, **_: object) -> Path:
        self.output_dir.mkdir(parents=True, exist_ok=True)
        md = MarkdownReportGenerator(self.output_dir).render(report)
        body = "<br>\n".join(html.escape(line) for line in md.splitlines())
        page = f"<!doctype html><html><head><meta charset='utf-8'><title>Kursak Report</title><style>body{{font-family:Arial,sans-serif;max-width:1100px;margin:40px auto;line-height:1.5}}code{{background:#eee;padding:2px 4px}}</style></head><body>{body}</body></html>"
        path = self.output_dir / safe_report_name(report, "html")
        path.write_text(page, encoding="utf-8")
        return path
