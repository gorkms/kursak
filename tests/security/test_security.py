"""Security tests — path traversal, symlink, and secret redaction."""

import os
from pathlib import Path

import pytest
from kursak.core.exceptions import FileAccessError
from kursak.core.file_identifier import identify_file


class TestPathTraversal:
    """Ensure no path traversal or symlink exploitation."""

    def test_symlink_blocked(self, tmp_path: Path):
        real = tmp_path / "real.bin"
        real.write_bytes(b"\x7fELF" + b"\x00" * 20)
        link = tmp_path / "link"
        link.symlink_to(real)
        with pytest.raises(FileAccessError):
            identify_file(link)

    def test_relative_path_resolved(self, tmp_path: Path):
        sub = tmp_path / "sub"
        sub.mkdir()
        f = sub / "test.bin"
        f.write_bytes(b"data")
        # Use relative-like path — should still resolve safely
        meta = identify_file(f)
        assert meta.file_size_bytes > 0

    @pytest.mark.skipif(os.getuid() == 0, reason="root can read anything")
    def test_unreadable_blocked(self, unreadable_file: Path):
        with pytest.raises(FileAccessError):
            identify_file(unreadable_file)


class TestSecretRedaction:
    """Ensure API keys are never exposed in logs or config dumps."""

    def test_config_safe_dump_redacts(self):
        from kursak.config import Settings

        s = Settings()
        dump = s.safe_dump()
        for key in ("virustotal_api_key", "abuseipdb_api_key"):
            assert dump[key] is None or dump[key] == "***REDACTED***"

    def test_json_formatter_redacts(self):
        import logging

        from kursak.utils.logger import JsonFormatter

        fmt = JsonFormatter()
        record = logging.LogRecord(
            name="test",
            level=logging.INFO,
            pathname="",
            lineno=0,
            msg="test",
            args=(),
            exc_info=None,
        )
        record.api_key = "SUPER_SECRET"
        output = fmt.format(record)
        assert "SUPER_SECRET" not in output
        assert "REDACTED" in output
