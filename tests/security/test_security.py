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


class TestExtractionSecurity:
    """Verify isolation, cleanup, path traversal defense, and execution limits during archive extraction."""

    def test_extracted_files_cannot_escape_temp_dir(self, tmp_path: Path):
        import zipfile

        from kursak.core.archive import ArchiveProcessor
        from kursak.core.exceptions import ArchiveSecurityError

        zpath = tmp_path / "escape_attempt.zip"
        with zipfile.ZipFile(zpath, "w") as zf:
            zf.writestr("../../escaped_file.txt", b"malicious content")

        with pytest.raises(ArchiveSecurityError, match="Zip Slip"):
            with ArchiveProcessor(zpath):
                pass

        assert not (tmp_path.parent / "escaped_file.txt").exists()

    def test_extracted_files_cannot_overwrite_arbitrary_files(self, tmp_path: Path):
        import zipfile

        from kursak.core.archive import ArchiveProcessor
        from kursak.core.exceptions import ArchiveSecurityError

        target_file = tmp_path / "protected.txt"
        target_file.write_text("original content")

        zpath = tmp_path / "overwrite_attempt.zip"
        with zipfile.ZipFile(zpath, "w") as zf:
            zf.writestr(str(target_file), b"overwritten content")

        with pytest.raises(ArchiveSecurityError):
            with ArchiveProcessor(zpath):
                pass

        assert target_file.read_text() == "original content"

    def test_extracted_files_are_cleaned_up_on_exit(self, tmp_path: Path):
        import zipfile

        from kursak.core.archive import ArchiveProcessor

        zpath = tmp_path / "clean_me.zip"
        with zipfile.ZipFile(zpath, "w") as zf:
            zf.writestr("test_payload.elf", b"\x7fELF_temp_payload")

        temp_dir_path = None
        with ArchiveProcessor(zpath) as engine:
            temp_dir_path = engine.extract_path
            assert temp_dir_path is not None
            assert temp_dir_path.exists()
            assert (temp_dir_path / "test_payload.elf").exists()

        assert temp_dir_path is not None
        assert not temp_dir_path.exists()

    def test_extracted_files_cannot_create_persistent_files(self, tmp_path: Path):
        import zipfile

        from kursak.core.archive import ArchiveProcessor

        zpath = tmp_path / "persistent_test.zip"
        with zipfile.ZipFile(zpath, "w") as zf:
            zf.writestr("temp_artifact.bin", b"temporary bytes")

        engine = ArchiveProcessor(zpath)
        engine.process()
        temp_dir = engine.extract_path
        assert temp_dir is not None and temp_dir.exists()
        engine.cleanup()
        assert not temp_dir.exists()
