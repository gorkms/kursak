"""Tests for kursak.analyzers.elf_analyzer — pure-Python ELF static analysis."""

from pathlib import Path

import pytest

from kursak.analyzers.elf_analyzer import analyze_elf, _entropy
from kursak.core.exceptions import UnsupportedFormatError


class TestELFParsing:
    """Basic ELF header parsing."""

    def test_elf64_detected(self, minimal_elf64: Path):
        result = analyze_elf(minimal_elf64)
        assert result.is_elf is True
        assert result.elf_class == "64-bit"

    def test_elf32_detected(self, minimal_elf32: Path):
        result = analyze_elf(minimal_elf32)
        assert result.is_elf is True
        assert result.elf_class == "32-bit"

    def test_endianness_detected(self, minimal_elf64: Path):
        result = analyze_elf(minimal_elf64)
        assert result.endianness == "little"

    def test_architecture_detected(self, minimal_elf64: Path):
        result = analyze_elf(minimal_elf64)
        assert result.architecture == "x86_64"

    def test_sections_parsed(self, minimal_elf64: Path):
        result = analyze_elf(minimal_elf64)
        assert len(result.sections) > 0

    def test_entry_point_present(self, minimal_elf64: Path):
        result = analyze_elf(minimal_elf64)
        assert result.entry_point is not None


class TestELFRejection:
    """Non-ELF and malformed input handling."""

    def test_non_elf_raises(self, non_elf_file: Path):
        with pytest.raises(UnsupportedFormatError, match="not an ELF"):
            analyze_elf(non_elf_file)

    def test_empty_file_raises(self, empty_file: Path):
        with pytest.raises((UnsupportedFormatError, Exception)):
            analyze_elf(empty_file)

    def test_truncated_elf_returns_warning(self, tmp_path: Path):
        p = tmp_path / "truncated.elf"
        p.write_bytes(b"\x7fELF" + b"\x02\x01\x01" + b"\x00" * 9 + b"\x02\x00")
        result = analyze_elf(p)
        assert result.is_elf is True
        assert result.warnings  # should have parse warnings

    def test_text_file_raises(self, sample_text: Path):
        with pytest.raises(UnsupportedFormatError):
            analyze_elf(sample_text)


class TestELFFeatureDetection:
    """Binary feature detection: stripped, static, PIE, packing."""

    def test_stripped_detection(self, stripped_elf: Path):
        result = analyze_elf(stripped_elf)
        assert result.is_stripped is True

    def test_suspicious_symbols_detected(self, suspicious_elf: Path):
        result = analyze_elf(suspicious_elf)
        sym_names = {s.symbol for s in result.suspicious_symbols}
        # At least some of the embedded symbols should be detected
        assert sym_names & {"system", "execve", "socket", "connect", "ptrace", "setuid"}

    def test_upx_packing_detected(self, upx_elf: Path):
        result = analyze_elf(upx_elf)
        assert any("UPX" in p for p in result.packer_indicators)


class TestEntropy:
    """Entropy calculation edge cases."""

    def test_empty_data_zero(self):
        assert _entropy(b"") == 0.0

    def test_single_byte_repeat_zero(self):
        assert _entropy(b"\x00" * 1000) == 0.0

    def test_random_data_high(self):
        # All 256 byte values equally represented → ~8.0
        data = bytes(range(256)) * 4
        ent = _entropy(data)
        assert ent >= 7.9

    def test_known_entropy_value(self):
        # Two equally likely symbols → entropy = 1.0
        data = b"\x00\x01" * 500
        ent = _entropy(data)
        assert abs(ent - 1.0) < 0.01
