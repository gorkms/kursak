"""Mock tests for capa runner — no capa binary needed."""

import json
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from kursak.detection.capa_runner import CapaMissingError, CapaRunner


class TestCapaMissing:
    def test_missing_capa_raises(self):
        with patch("shutil.which", return_value=None):
            with pytest.raises(CapaMissingError, match="not installed"):
                CapaRunner()


class TestCapaWithMock:
    @pytest.fixture()
    def mock_capa_runner(self):
        with patch("shutil.which", return_value="/usr/bin/capa"):
            runner = CapaRunner(timeout=10)
        return runner

    def test_valid_json_parsed(self, mock_capa_runner, tmp_path: Path):
        target = tmp_path / "target.bin"
        target.write_bytes(b"\x7fELF" + b"\x00" * 100)
        capa_output = json.dumps(
            {
                "rules": {
                    "create process": {
                        "meta": {
                            "namespace": "host-interaction/process",
                            "description": "Creates a new process",
                            "attack": [{"id": "T1106"}],
                        }
                    }
                }
            }
        )
        mock_result = MagicMock()
        mock_result.stdout = capa_output
        mock_result.stderr = ""
        with patch("subprocess.run", return_value=mock_result):
            results = mock_capa_runner.scan(target)
            assert len(results) == 1
            assert len(results[0].capabilities) == 1
            assert results[0].capabilities[0].name == "create process"

    def test_timeout_returns_error(self, mock_capa_runner, tmp_path: Path):
        target = tmp_path / "target.bin"
        target.write_bytes(b"\x7fELF")
        with patch("subprocess.run", side_effect=subprocess.TimeoutExpired(cmd="capa", timeout=10)):
            results = mock_capa_runner.scan(target)
            assert len(results) == 1
            assert results[0].errors
            assert "timeout" in results[0].errors[0].lower()

    def test_invalid_json_returns_error(self, mock_capa_runner, tmp_path: Path):
        target = tmp_path / "target.bin"
        target.write_bytes(b"\x7fELF")
        mock_result = MagicMock()
        mock_result.stdout = "{invalid json"
        mock_result.stderr = ""
        with patch("subprocess.run", return_value=mock_result):
            results = mock_capa_runner.scan(target)
            assert len(results) == 1
            assert results[0].errors

    def test_no_json_output(self, mock_capa_runner, tmp_path: Path):
        target = tmp_path / "target.bin"
        target.write_bytes(b"\x7fELF")
        mock_result = MagicMock()
        mock_result.stdout = "Error: not an ELF"
        mock_result.stderr = "some error"
        with patch("subprocess.run", return_value=mock_result):
            results = mock_capa_runner.scan(target)
            assert len(results) == 1
            assert results[0].errors
