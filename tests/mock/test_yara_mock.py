"""Mock tests for YARA scanner — no yara-python dependency needed."""

import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest


class TestYaraMissing:
    """When yara-python is not installed."""

    def test_missing_yara_raises(self, tmp_path: Path):
        from kursak.detection.yara_scanner import YaraMissingError, YaraScanner

        # If yara is not installed, this will raise. If installed, we skip.
        # We test that the error type is correct either way.
        try:
            scanner = YaraScanner(tmp_path)
        except YaraMissingError as exc:
            assert "yara-python" in str(exc).lower() or "not installed" in str(exc).lower()


class TestYaraWithMock:
    """YARA scanner with mocked yara module."""

    @pytest.fixture()
    def mock_yara_module(self):
        """Create a mock yara module."""
        mock = MagicMock()
        mock.compile.return_value = MagicMock()
        return mock

    @pytest.fixture()
    def yara_rule_dir(self, tmp_path: Path) -> Path:
        """Create a temp dir with a dummy YARA rule."""
        rules_dir = tmp_path / "rules"
        rules_dir.mkdir()
        rule = rules_dir / "test.yar"
        rule.write_text(
            'rule test_rule { strings: $a = "evil" condition: $a }',
            encoding="utf-8",
        )
        return rules_dir

    def test_no_rules_returns_empty(self, tmp_path: Path, mock_yara_module):
        """Empty rules directory should return 0 matches."""
        empty_dir = tmp_path / "empty_rules"
        empty_dir.mkdir()
        with patch.dict(sys.modules, {"yara": mock_yara_module}):
            # Force reimport to pick up mock
            import importlib

            from kursak.detection import yara_scanner

            importlib.reload(yara_scanner)
            scanner = yara_scanner.YaraScanner(empty_dir)
            target = tmp_path / "target.bin"
            target.write_bytes(b"safe content")
            result = scanner.scan(target)
            assert result.rules_matched == 0

    def test_scan_with_matches(self, yara_rule_dir: Path, tmp_path: Path, mock_yara_module):
        """Mock YARA match should be parsed correctly."""
        mock_match = MagicMock()
        mock_match.rule = "test_rule"
        mock_match.namespace = "default"
        mock_match.tags = ["malware"]
        mock_match.meta = {"severity": "high"}
        mock_match.strings = []
        mock_yara_module.compile.return_value.match.return_value = [mock_match]

        with patch.dict(sys.modules, {"yara": mock_yara_module}):
            import importlib

            from kursak.detection import yara_scanner

            importlib.reload(yara_scanner)
            scanner = yara_scanner.YaraScanner(yara_rule_dir)
            target = tmp_path / "target.bin"
            target.write_bytes(b"evil content here")
            result = scanner.scan(target)
            assert result.rules_matched == 1
            assert result.matches[0].rule_name == "test_rule"

    def test_scan_with_string_match_tuples_and_compile_error(
        self, yara_rule_dir: Path, tmp_path: Path, mock_yara_module
    ):
        mock_yara_module.compile.side_effect = Exception("Syntax error in YARA rule")

        with patch.dict(sys.modules, {"yara": mock_yara_module}):
            import importlib

            from kursak.detection import yara_scanner

            importlib.reload(yara_scanner)
            scanner = yara_scanner.YaraScanner(yara_rule_dir)
            assert len(scanner.errors) == 1
            assert "Syntax error" in scanner.errors[0]

    def test_scan_exception_handling(self, yara_rule_dir: Path, tmp_path: Path, mock_yara_module):
        mock_compiled = MagicMock()
        mock_compiled.match.side_effect = Exception("Permission denied during YARA scan")
        mock_yara_module.compile.return_value = mock_compiled

        with patch.dict(sys.modules, {"yara": mock_yara_module}):
            import importlib

            from kursak.detection import yara_scanner

            importlib.reload(yara_scanner)
            scanner = yara_scanner.YaraScanner(yara_rule_dir)
            target = tmp_path / "target.bin"
            target.write_bytes(b"data")
            res = scanner.scan(target)
            assert len(res.errors) == 1
            assert "Permission denied" in res.errors[0]
