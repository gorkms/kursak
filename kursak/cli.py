"""Typer CLI for Linux malware triage."""

from __future__ import annotations

import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated

import click
import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from typer.core import TyperGroup

from kursak import __version__
from kursak.analyzers.elf_analyzer import analyze_elf
from kursak.banner import render_banner, should_show_banner
from kursak.config import load_settings
from kursak.core.archive import ArchiveProcessor
from kursak.core.exceptions import KursakError
from kursak.core.file_identifier import identify_file
from kursak.core.hashing import compute_hashes
from kursak.core.risk_score import compute_risk_score
from kursak.core.strings import extract_strings
from kursak.cti.cti_enrichment import CTIEnricher
from kursak.cti.mitre_mapper import MitreMapper
from kursak.detection.capa_runner import CapaMissingError, CapaRunner
from kursak.detection.yara_scanner import YaraMissingError, YaraScanner
from kursak.ioc.extractor import IOCExtractor
from kursak.models.schemas import AnalysisReport, ModuleStatus
from kursak.reporting.html_report import HtmlReportGenerator
from kursak.reporting.json_report import JsonReportGenerator
from kursak.reporting.markdown_report import MarkdownReportGenerator
from kursak.storage.repository import HistoryRepository
from kursak.utils.logger import setup_logging

console = Console()
err_console = Console(stderr=True)


class KursakTyperGroup(TyperGroup):
    """Custom TyperGroup that renders the Kursak banner before root help text."""

    def format_help(self, ctx: click.Context, formatter: click.HelpFormatter) -> None:  # type: ignore[override]
        if ctx.parent is None and should_show_banner():
            render_banner(err_console)
        super().format_help(ctx, formatter)


app = typer.Typer(
    cls=KursakTyperGroup,
    name="kursak",
    help="Defensive Linux malware triage, CTI and DFIR CLI.",
    no_args_is_help=True,
)
config_app = typer.Typer(help="Configuration commands")
history_app = typer.Typer(help="Analysis history commands")
app.add_typer(config_app, name="config")
app.add_typer(history_app, name="history")


def _setup(verbose: bool, json_log: bool) -> None:
    setup_logging("DEBUG" if verbose else "INFO", json_mode=json_log)


def _die(exc: Exception, verbose: bool = False) -> None:
    title = "Controlled Error" if isinstance(exc, KursakError) else "Unexpected Error"
    err_console.print(Panel(str(exc), title=title, border_style="red"))
    if verbose:
        err_console.print_exception()
    raise typer.Exit(1)


def _generator(fmt: str, out_dir: Path):
    fmt = fmt.lower()
    if fmt == "json":
        return JsonReportGenerator(out_dir)
    if fmt in ("markdown", "md"):
        return MarkdownReportGenerator(out_dir)
    if fmt == "html":
        return HtmlReportGenerator(out_dir)
    raise typer.BadParameter("format must be json, markdown or html")


@app.command()
def analyze(
    file_path: Annotated[Path, typer.Argument(help="File to analyze")],
    report: Annotated[str, typer.Option("--report", help="json|markdown|html")] = "markdown",
    output: Annotated[Path, typer.Option("--output", "-o", help="Output directory")] = Path(
        "reports"
    ),
    password: Annotated[
        str | None, typer.Option("--password", "-p", help="Optional archive password")
    ] = None,
    enable_enrich: Annotated[
        bool, typer.Option("--enable-enrich", help="Enable external CTI enrichment")
    ] = False,
    yara_rules: Annotated[
        Path | None, typer.Option("--yara-rules", help="Optional YARA rules directory")
    ] = None,
    enable_capa: Annotated[
        bool, typer.Option("--enable-capa", help="Enable optional capa integration")
    ] = False,
    max_file_size_mb: Annotated[int, typer.Option("--max-file-size-mb")] = 100,
    defang_iocs: Annotated[bool, typer.Option("--defang-iocs/--no-defang-iocs")] = True,
    verbose: Annotated[bool, typer.Option("--verbose", "-v")] = False,
    json_log: Annotated[bool, typer.Option("--json-log")] = False,
    debug: Annotated[
        bool,
        typer.Option(
            "--debug", help="Enable debug mode for archive extraction and diagnostic logging"
        ),
    ] = False,
) -> None:
    """Run full static Linux malware triage pipeline."""
    _setup(verbose or debug, json_log)
    settings = load_settings(
        max_file_size_mb=max_file_size_mb, enable_external_enrichment=enable_enrich
    )
    start = time.time()
    modules: list[ModuleStatus] = []
    try:
        with ArchiveProcessor(
            file_path,
            password=password,
            max_archive_size_mb=settings.max_archive_size_mb,
            max_extracted_size_mb=settings.max_extracted_size_mb,
            max_files=settings.max_archive_file_count,
            max_depth=settings.max_archive_nesting_depth,
            default_passwords=settings.archive_default_passwords,
            debug=debug,
        ) as archive_engine:
            if archive_engine.is_archive:
                if not archive_engine.primary_payload:
                    raise KursakError(f"No valid payload files found inside archive: {file_path}")
                target_file = Path(archive_engine.primary_payload.file_path)
                archive_meta = archive_engine.archive_metadata
                modules.append(
                    ModuleStatus(
                        module_name="archive_processor",
                        status="success",
                        error_message=f"Format: {archive_engine.format}",
                    )
                )
            else:
                target_file = file_path
                archive_meta = None
                modules.append(
                    ModuleStatus(
                        module_name="archive_processor",
                        status="skipped",
                        error_message="not an archive",
                    )
                )

            meta = identify_file(target_file, max_size_mb=settings.max_file_size_mb)
            modules.append(ModuleStatus(module_name="file_identifier", status="success"))
            hashes = compute_hashes(target_file)
            modules.append(ModuleStatus(module_name="hashing", status="success"))
            elf_res = None
            if meta.is_elf:
                elf_res = analyze_elf(target_file)
                modules.append(ModuleStatus(module_name="elf_analyzer", status="success"))
            else:
                modules.append(
                    ModuleStatus(
                        module_name="elf_analyzer", status="skipped", error_message="not ELF"
                    )
                )
            strings_res = extract_strings(target_file)
            modules.append(ModuleStatus(module_name="strings", status="success"))
            ioc_res = IOCExtractor(defang_default=defang_iocs).extract(strings_res)
            modules.append(ModuleStatus(module_name="ioc_extractor", status="success"))

            yara_result = None
            if yara_rules:
                try:
                    yara_result = YaraScanner(yara_rules).scan(target_file)
                    modules.append(ModuleStatus(module_name="yara_scanner", status="success"))
                except YaraMissingError as exc:
                    modules.append(
                        ModuleStatus(
                            module_name="yara_scanner", status="skipped", error_message=str(exc)
                        )
                    )

            capa_results = None
            if enable_capa:
                try:
                    capa_results = CapaRunner(timeout=settings.analysis_timeout_seconds).scan(
                        target_file
                    )
                    modules.append(ModuleStatus(module_name="capa_runner", status="success"))
                except CapaMissingError as exc:
                    modules.append(
                        ModuleStatus(
                            module_name="capa_runner", status="skipped", error_message=str(exc)
                        )
                    )

            mitre = MitreMapper().map_artifacts(
                elf_res=elf_res, strings_res=strings_res, capa_results=capa_results
            )
            modules.append(ModuleStatus(module_name="mitre_mapper", status="success"))

            cti = CTIEnricher().enrich(hashes, ioc_res) if enable_enrich else []
            if enable_enrich:
                modules.append(
                    ModuleStatus(
                        module_name="cti_enrichment",
                        status="success" if cti else "skipped",
                        error_message=None if cti else "no configured provider",
                    )
                )

            risk = compute_risk_score(
                metadata=meta,
                hash_res=hashes,
                elf_res=elf_res,
                strings_res=strings_res,
                ioc_res=ioc_res,
                yara_results=yara_result,
                capa_results=capa_results,
                mitre_results=mitre,
                cti_results=cti,
            )
            report_obj = AnalysisReport(
                report_id=str(uuid.uuid4()),
                tool_version=__version__,
                analyzed_at=datetime.now(timezone.utc),
                analysis_duration_ms=(time.time() - start) * 1000,
                archive_metadata=archive_meta,
                file_metadata=meta,
                hashes=hashes,
                elf_analysis=elf_res,
                string_extraction=strings_res,
                extracted_iocs=ioc_res,
                yara_matches=yara_result,
                capa_results=capa_results,
                mitre_attack=mitre,
                cti_enrichment=cti,
                risk_score=risk,
                modules_executed=modules,
            )
            try:
                HistoryRepository().save_report(report_obj)
            except Exception as exc:
                console.print(f"[yellow]history save skipped:[/yellow] {exc}")
            out_path = _generator(report, output).generate(report_obj)
            console.print(
                Panel(
                    f"Score: {risk.score}/100 ({risk.verdict.value})\nReport: {out_path}",
                    title="Analysis complete",
                    border_style="green",
                )
            )
    except Exception as exc:
        _die(exc, verbose)


@app.command()
def hash(file_path: Path) -> None:
    """Compute hashes."""
    try:
        h = compute_hashes(file_path)
        table = Table(title=f"Hashes: {file_path.name}")
        table.add_column("Algorithm")
        table.add_column("Value")
        table.add_row("MD5", h.md5)
        table.add_row("SHA1", h.sha1)
        table.add_row("SHA256", h.sha256)
        console.print(table)
    except Exception as exc:
        _die(exc)


@app.command()
def strings(file_path: Path) -> None:
    """Extract strings and Linux artifacts."""
    try:
        res = extract_strings(file_path)
        console.print(f"Extracted {res.total_strings} strings")
        for item in res.suspicious_commands[:20]:
            console.print(f"[yellow]{item}[/yellow]")
    except Exception as exc:
        _die(exc)


@app.command()
def ioc(
    file_path: Path, defang_iocs: Annotated[bool, typer.Option("--defang/--raw")] = True
) -> None:
    """Extract IOCs."""
    try:
        res = IOCExtractor(defang_default=defang_iocs).extract(extract_strings(file_path))
        table = Table(title=f"IOCs: {file_path.name}")
        table.add_column("Type")
        table.add_column("Value")
        table.add_column("Severity")
        for item in res.indicators:
            table.add_row(
                item.ioc_type.value, item.defanged_value or item.raw_value, item.severity.value
            )
        console.print(table)
    except Exception as exc:
        _die(exc)


@app.command()
def elf(file_path: Path) -> None:
    """Analyze ELF structure."""
    try:
        res = analyze_elf(file_path)
        table = Table(title=f"ELF: {file_path.name}")
        table.add_column("Property")
        table.add_column("Value")
        for key, val in [
            ("Class", res.elf_class),
            ("Arch", res.architecture),
            ("Type", res.elf_type),
            ("Entry", hex(res.entry_point or 0)),
            ("PIE", str(res.is_pie)),
            ("Static", str(res.is_static)),
            ("Stripped", str(res.is_stripped)),
            ("Sections", str(len(res.sections))),
        ]:
            table.add_row(key, val)
        console.print(table)
    except Exception as exc:
        _die(exc)


@app.command()
def report(
    analysis_json: Path,
    fmt: Annotated[str, typer.Option("--format", "-f")] = "markdown",
    output: Annotated[Path, typer.Option("--output", "-o")] = Path("reports"),
) -> None:
    """Regenerate report from saved AnalysisReport JSON."""
    try:
        obj = AnalysisReport.model_validate_json(analysis_json.read_text(encoding="utf-8"))
        path = _generator(fmt, output).generate(obj)
        console.print(f"Report written: {path}")
    except Exception as exc:
        _die(exc)


@config_app.command("show")
def config_show() -> None:
    settings = load_settings()
    table = Table(title="kursak configuration")
    table.add_column("Key")
    table.add_column("Value")
    for k, v in settings.safe_dump().items():
        table.add_row(k, str(v))
    console.print(table)


@history_app.command("list")
def history_list(limit: int = 20) -> None:
    repo = HistoryRepository()
    table = Table(title="Analysis history")
    table.add_column("Date")
    table.add_column("File")
    table.add_column("SHA256")
    table.add_column("Risk")
    for row in repo.list_history(limit):
        table.add_row(
            row.analyzed_at[:19],
            row.file_name,
            row.sha256[:16] + "...",
            f"{row.risk_score} {row.verdict}",
        )
    console.print(table)


@history_app.command("show")
def history_show(sha256: Annotated[str, typer.Option("--hash")]) -> None:
    rep = HistoryRepository().get_latest_report(sha256)
    if not rep:
        console.print("[yellow]No report found[/yellow]")
        return
    console.print(MarkdownReportGenerator().render(rep))


@app.command()
def version() -> None:
    console.print(f"kursak {__version__}")


if __name__ == "__main__":
    app()
