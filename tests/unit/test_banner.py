"""Unit tests for kursak.banner module."""

from __future__ import annotations

import io
from unittest import mock

from kursak.banner import render_banner, should_show_banner
from rich.console import Console


class TestShouldShowBanner:
    """Visibility logic for the startup banner."""

    def test_shows_on_interactive_tty(self):
        with mock.patch("sys.stdout") as mock_stdout, mock.patch.dict("os.environ", {}, clear=True):
            mock_stdout.isatty.return_value = True
            assert should_show_banner([]) is True

    def test_hidden_when_not_tty(self):
        with mock.patch("sys.stdout") as mock_stdout, mock.patch.dict("os.environ", {}, clear=True):
            mock_stdout.isatty.return_value = False
            assert should_show_banner([]) is False

    def test_hidden_in_ci_github_actions(self):
        with (
            mock.patch("sys.stdout") as mock_stdout,
            mock.patch.dict("os.environ", {"GITHUB_ACTIONS": "true"}, clear=True),
        ):
            mock_stdout.isatty.return_value = True
            assert should_show_banner([]) is False

    def test_hidden_in_ci_generic(self):
        with (
            mock.patch("sys.stdout") as mock_stdout,
            mock.patch.dict("os.environ", {"CI": "1"}, clear=True),
        ):
            mock_stdout.isatty.return_value = True
            assert should_show_banner([]) is False

    def test_hidden_in_ci_gitlab(self):
        with (
            mock.patch("sys.stdout") as mock_stdout,
            mock.patch.dict("os.environ", {"GITLAB_CI": "true"}, clear=True),
        ):
            mock_stdout.isatty.return_value = True
            assert should_show_banner([]) is False

    def test_hidden_for_version_flag(self):
        with mock.patch("sys.stdout") as mock_stdout, mock.patch.dict("os.environ", {}, clear=True):
            mock_stdout.isatty.return_value = True
            assert should_show_banner(["--version"]) is False

    def test_hidden_for_version_subcommand(self):
        with mock.patch("sys.stdout") as mock_stdout, mock.patch.dict("os.environ", {}, clear=True):
            mock_stdout.isatty.return_value = True
            assert should_show_banner(["version"]) is False

    def test_hidden_for_json_report(self):
        with mock.patch("sys.stdout") as mock_stdout, mock.patch.dict("os.environ", {}, clear=True):
            mock_stdout.isatty.return_value = True
            assert should_show_banner(["analyze", "f.bin", "--report", "json"]) is False

    def test_hidden_for_html_report(self):
        with mock.patch("sys.stdout") as mock_stdout, mock.patch.dict("os.environ", {}, clear=True):
            mock_stdout.isatty.return_value = True
            assert should_show_banner(["analyze", "f.bin", "--report", "html"]) is False

    def test_shows_for_markdown_report(self):
        with mock.patch("sys.stdout") as mock_stdout, mock.patch.dict("os.environ", {}, clear=True):
            mock_stdout.isatty.return_value = True
            assert should_show_banner(["analyze", "f.bin", "--report", "markdown"]) is True

    def test_hidden_when_no_banner_env(self):
        with (
            mock.patch("sys.stdout") as mock_stdout,
            mock.patch.dict("os.environ", {"NO_BANNER": "1"}, clear=True),
        ):
            mock_stdout.isatty.return_value = True
            assert should_show_banner([]) is False

    def test_shows_for_help_flag(self):
        with mock.patch("sys.stdout") as mock_stdout, mock.patch.dict("os.environ", {}, clear=True):
            mock_stdout.isatty.return_value = True
            assert should_show_banner(["--help"]) is True

    def test_shows_for_analyze_command(self):
        with mock.patch("sys.stdout") as mock_stdout, mock.patch.dict("os.environ", {}, clear=True):
            mock_stdout.isatty.return_value = True
            assert should_show_banner(["analyze", "sample.elf"]) is True


class TestRenderBanner:
    """Content and structure of the rendered banner."""

    def _capture(self) -> str:
        buf = io.StringIO()
        test_console = Console(file=buf, force_terminal=True, width=80)
        render_banner(test_console)
        return buf.getvalue()

    def test_contains_tool_name(self):
        output = self._capture()
        assert "Kursak" in output

    def test_contains_tagline(self):
        output = self._capture()
        assert "Linux Malware Triage" in output

    def test_contains_version(self):
        from kursak import __version__

        output = self._capture()
        assert __version__ in output

    def test_contains_github_url(self):
        output = self._capture()
        assert "github.com/gorkms/kursak" in output

    def test_contains_license(self):
        output = self._capture()
        assert "MIT" in output

    def test_contains_separator(self):
        output = self._capture()
        assert "─" in output

    def test_contains_logo_characters(self):
        output = self._capture()
        # The box-drawing characters from the ASCII logo
        assert "╦" in output or "╩" in output

    def test_fits_within_80_columns(self):
        output = self._capture()
        for line in output.splitlines():
            # Rich may add trailing whitespace on forced-terminal, so strip
            assert len(line.rstrip()) <= 80, f"Line exceeds 80 cols: {line!r}"

    def test_renders_without_error_on_default_console(self):
        """Calling with None should not raise."""
        buf = io.StringIO()
        with mock.patch("sys.stderr", buf):
            render_banner(None)
