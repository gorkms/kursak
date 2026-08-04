"""CLI smoke tests using Typer's CliRunner."""

from pathlib import Path

from kursak.cli import app
from typer.testing import CliRunner

runner = CliRunner()


class TestVersionCommand:
    def test_version_exit_0(self):
        result = runner.invoke(app, ["version"])
        assert result.exit_code == 0
        assert "kursak" in result.stdout.lower()


class TestHashCommand:
    def test_hash_valid_file(self, sample_text: Path):
        result = runner.invoke(app, ["hash", str(sample_text)])
        assert result.exit_code == 0
        assert "SHA256" in result.stdout or "sha256" in result.stdout.lower()

    def test_hash_nonexistent(self, tmp_path: Path):
        result = runner.invoke(app, ["hash", str(tmp_path / "ghost.bin")])
        assert result.exit_code == 1


class TestStringsCommand:
    def test_strings_valid_file(self, sample_text: Path):
        result = runner.invoke(app, ["strings", str(sample_text)])
        assert result.exit_code == 0
        assert "Extracted" in result.stdout or "string" in result.stdout.lower()

    def test_strings_nonexistent(self, tmp_path: Path):
        result = runner.invoke(app, ["strings", str(tmp_path / "ghost")])
        assert result.exit_code == 1


class TestIOCCommand:
    def test_ioc_valid_file(self, sample_text: Path):
        result = runner.invoke(app, ["ioc", str(sample_text)])
        assert result.exit_code == 0

    def test_ioc_nonexistent(self, tmp_path: Path):
        result = runner.invoke(app, ["ioc", str(tmp_path / "ghost")])
        assert result.exit_code == 1


class TestAnalyzeCommand:
    def test_analyze_text_file(self, sample_text: Path, tmp_path: Path):
        result = runner.invoke(
            app,
            [
                "analyze",
                str(sample_text),
                "--report",
                "json",
                "--output",
                str(tmp_path / "reports"),
            ],
        )
        assert result.exit_code == 0
        assert "Analysis complete" in result.stdout or "Score" in result.stdout

    def test_analyze_nonexistent(self, tmp_path: Path):
        result = runner.invoke(app, ["analyze", str(tmp_path / "ghost.bin")])
        assert result.exit_code == 1

    def test_analyze_empty_file(self, empty_file: Path):
        result = runner.invoke(app, ["analyze", str(empty_file)])
        assert result.exit_code == 1

    def test_analyze_markdown_format(self, sample_text: Path, tmp_path: Path):
        result = runner.invoke(
            app,
            [
                "analyze",
                str(sample_text),
                "--report",
                "markdown",
                "--output",
                str(tmp_path / "reports"),
            ],
        )
        assert result.exit_code == 0

    def test_analyze_html_format(self, sample_text: Path, tmp_path: Path):
        result = runner.invoke(
            app,
            [
                "analyze",
                str(sample_text),
                "--report",
                "html",
                "--output",
                str(tmp_path / "reports"),
            ],
        )
        assert result.exit_code == 0

    def test_analyze_invalid_format(self, sample_text: Path):
        result = runner.invoke(
            app,
            [
                "analyze",
                str(sample_text),
                "--report",
                "pdf",
            ],
        )
        assert result.exit_code == 1


class TestConfigCommand:
    def test_config_show(self):
        result = runner.invoke(app, ["config", "show"])
        assert result.exit_code == 0


class TestHistoryCommand:
    def test_history_list(self):
        result = runner.invoke(app, ["history", "list"])
        assert result.exit_code == 0


class TestNoArgs:
    def test_no_args_shows_help(self):
        result = runner.invoke(app, [])
        assert result.exit_code in (0, 2)
        # no_args_is_help=True shows help text
        assert (
            "Usage" in result.stdout
            or "help" in result.stdout.lower()
            or "kursak" in result.stdout.lower()
        )
