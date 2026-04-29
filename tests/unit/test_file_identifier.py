"""Tests for kursak.core.file_identifier — safe file metadata extraction."""

import os
from pathlib import Path

import pytest

from kursak.core.file_identifier import identify_file
from kursak.core.exceptions import EmptyFileError, FileAccessError, FileTooLargeError


class TestIdentifyFile:
    """File identification and safety checks."""

    def test_text_file_size(self, sample_text: Path):
        meta = identify_file(sample_text)
        assert meta.file_size_bytes > 0

    def test_text_file_not_elf(self, sample_text: Path):
        meta = identify_file(sample_text)
        assert meta.is_elf is False

    def test_script_detection(self, non_elf_file: Path):
        meta = identify_file(non_elf_file)
        assert meta.is_script is True
        assert meta.is_elf is False

    def test_elf_detection(self, minimal_elf64: Path):
        meta = identify_file(minimal_elf64)
        assert meta.is_elf is True
        assert meta.magic_type == "ELF executable/shared object"

    def test_file_name_resolved(self, sample_text: Path):
        meta = identify_file(sample_text)
        assert meta.file_name == "sample.txt"

    def test_extension_extracted(self, sample_text: Path):
        meta = identify_file(sample_text)
        assert meta.extension == ".txt"

    def test_no_extension(self, tmp_path: Path):
        p = tmp_path / "noext"
        p.write_bytes(b"data")
        meta = identify_file(p)
        assert meta.extension is None

    def test_magic_bytes_hex(self, minimal_elf64: Path):
        meta = identify_file(minimal_elf64)
        assert meta.magic_bytes.startswith("7f454c46")

    def test_human_size_format(self, sample_text: Path):
        meta = identify_file(sample_text)
        assert "B" in meta.file_size_human or "KB" in meta.file_size_human


class TestIdentifyFileErrors:
    """Error handling and safety checks."""

    def test_empty_file_raises(self, empty_file: Path):
        with pytest.raises(EmptyFileError):
            identify_file(empty_file)

    def test_nonexistent_file_raises(self, tmp_path: Path):
        with pytest.raises(FileAccessError):
            identify_file(tmp_path / "ghost.bin")

    def test_directory_raises(self, tmp_path: Path):
        with pytest.raises(FileAccessError):
            identify_file(tmp_path)

    def test_symlink_blocked_by_default(self, symlink_file: Path):
        with pytest.raises(FileAccessError, match="[Ss]ymlink"):
            identify_file(symlink_file)

    def test_symlink_allowed_when_enabled(self, symlink_file: Path):
        meta = identify_file(symlink_file, follow_symlinks=True)
        assert meta.file_size_bytes > 0

    def test_too_large_file(self, tmp_path: Path):
        p = tmp_path / "big.bin"
        p.write_bytes(b"\x00" * 100)
        with pytest.raises(FileTooLargeError):
            identify_file(p, max_size_mb=0)  # 0 MB limit → always too large

    @pytest.mark.skipif(os.getuid() == 0, reason="root can read anything")
    def test_unreadable_file(self, unreadable_file: Path):
        with pytest.raises(FileAccessError, match="[Rr]eadable"):
            identify_file(unreadable_file)
