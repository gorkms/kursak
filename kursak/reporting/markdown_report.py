"""Markdown report generator."""

from __future__ import annotations

from pathlib import Path

from kursak.models.schemas import AnalysisReport
from kursak.reporting.json_report import safe_report_name


class MarkdownReportGenerator:
    def __init__(self, output_dir: Path | str = "reports") -> None:
        self.output_dir = Path(output_dir)

    def render(self, report: AnalysisReport) -> str:
        risk = report.risk_score
        lines = [
            "# Kursak Linux Malware Triage Report",
            "",
            "> Defensive static analysis report. The submitted sample was not executed.",
            "",
            "## Executive Summary",
            f"- File: `{report.file_metadata.file_name}`",
            f"- SHA256: `{report.hashes.sha256}`",
            f"- Risk: **{risk.score if risk else 0}/100** ({risk.verdict.value if risk else 'Low'})",
            f"- Analyzed at: {report.analyzed_at.isoformat()}",
            "",
            "## File Metadata",
            f"- Size: {report.file_metadata.file_size_human}",
            f"- Magic: {report.file_metadata.magic_type}",
            f"- ELF: {report.file_metadata.is_elf}",
            "",
        ]
        if report.archive_metadata:
            arch = report.archive_metadata
            lines += [
                "## Archive Information",
                f"- Format: {arch.format}",
                f"- Encrypted: {'Yes' if arch.is_encrypted else 'No'}",
                f"- Password: {arch.password_used or 'None'}",
                f"- Extracted Files: {arch.extracted_files_count}",
                f"- Nested Archives: {arch.nested_archive_count}",
                f"- Selected Payload: `{arch.selected_payload_name}`",
                f"- Payload SHA256: `{arch.selected_payload_sha256}`",
                f"- Archive SHA256: `{arch.archive_sha256}`",
                "",
            ]
        if report.elf_analysis:
            elf = report.elf_analysis
            lines += [
                "## ELF Static Analysis",
                f"- Class: {elf.elf_class}",
                f"- Endianness: {elf.endianness}",
                f"- Architecture: {elf.architecture}",
                f"- Type: {elf.elf_type}",
                f"- Entry point: `{hex(elf.entry_point) if elf.entry_point is not None else 'unknown'}`",
                f"- PIE: {elf.is_pie}",
                f"- Static: {elf.is_static}",
                f"- Stripped: {elf.is_stripped}",
                f"- Dynamic libraries: {', '.join(elf.dynamic_libraries) if elf.dynamic_libraries else 'None observed'}",
                "",
                "### Suspicious Linux Symbols",
            ]
            if elf.suspicious_symbols:
                for s in elf.suspicious_symbols:
                    lines.append(f"- `{s.symbol}` — {s.category} — {s.description or ''}")
            else:
                lines.append("- None observed")
            lines += ["", "### Sections"]
            if elf.sections:
                lines += ["| Name | Type | Size | Entropy | Flags |", "|---|---:|---:|---:|---|"]
                for sec in elf.sections[:50]:
                    lines.append(
                        f"| `{sec.name}` | {sec.section_type or ''} | {sec.size} | {sec.entropy:.3f} | {sec.flags or ''} |"
                    )
            else:
                lines.append("- No sections parsed.")
            lines.append("")
        if report.extracted_iocs:
            lines += ["## Extracted IOCs and Linux Artifacts"]
            if report.extracted_iocs.indicators:
                lines += ["| Type | Value | Severity | Private |", "|---|---|---|---|"]
                for ioc in report.extracted_iocs.indicators[:200]:
                    val = ioc.defanged_value or ioc.raw_value
                    lines.append(
                        f"| {ioc.ioc_type.value} | `{val}` | {ioc.severity.value} | {ioc.is_private} |"
                    )
            else:
                lines.append("- No IOCs extracted.")
            lines.append("")
        if report.mitre_attack:
            lines += ["## MITRE ATT&CK Linux Mapping"]
            if report.mitre_attack.techniques:
                for t in report.mitre_attack.techniques:
                    lines.append(
                        f"- **{t.technique_id} {t.technique_name}** ({t.tactic}) — {t.evidence}"
                    )
            else:
                lines.append("- No mappings generated.")
            lines.append("")
        if risk:
            lines += ["## Risk Score Evidence"]
            if risk.factors:
                lines += ["| Category | Points | Evidence | Source |", "|---|---:|---|---|"]
                for f in risk.factors:
                    lines.append(
                        f"| {f.category} | {f.points} | {f.evidence} | {f.source_module} |"
                    )
            else:
                lines.append("- No significant risk factors observed.")
            lines.append("")
        lines += [
            "## Recommended SOC/DFIR Actions",
            "- Search the SHA256 hash across EDR/SIEM telemetry.",
            "- Hunt extracted IPs/domains/URLs in DNS, proxy, firewall and NetFlow logs.",
            "- Check systemd services, cron jobs, `/etc/ld.so.preload`, `/tmp`, `/var/tmp`, and `/dev/shm` on impacted Linux hosts.",
            "- Review SSH `authorized_keys`, recent process trees, listening sockets and suspicious parent-child process chains.",
            "",
            "## Limitations",
            "- This is static triage, not a final malware family attribution.",
            "- MITRE mappings and risk score are heuristic and require analyst review.",
            "- External enrichment is off by default and no sample file is uploaded by this tool.",
        ]
        return "\n".join(lines)

    def generate(self, report: AnalysisReport, **_: object) -> Path:
        self.output_dir.mkdir(parents=True, exist_ok=True)
        path = self.output_dir / safe_report_name(report, "md")
        path.write_text(self.render(report), encoding="utf-8")
        return path
