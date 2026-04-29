"""Tests for kursak.config — configuration management."""

import os

import pytest

from kursak.config import Settings, load_settings, reset_settings


class TestSettings:
    def setup_method(self):
        reset_settings()

    def test_defaults(self):
        s = Settings()
        assert s.max_file_size_mb == 100
        assert s.enable_external_enrichment is False
        assert s.default_report_format == "markdown"
        assert s.log_level == "INFO"

    def test_override_max_size(self):
        s = Settings(max_file_size_mb=50)
        assert s.max_file_size_mb == 50

    def test_invalid_report_format(self):
        with pytest.raises(ValueError, match="[Uu]nsupported"):
            Settings(default_report_format="pdf")

    def test_invalid_log_level(self):
        with pytest.raises(ValueError, match="[Uu]nsupported"):
            Settings(log_level="VERBOSE")

    def test_safe_dump_redacts_keys(self):
        s = Settings()
        dump = s.safe_dump()
        assert "virustotal_api_key" in dump
        # If no key set, value is None — not exposed
        assert dump["virustotal_api_key"] is None

    def test_valid_report_formats(self):
        for fmt in ["json", "markdown", "html"]:
            s = Settings(default_report_format=fmt)
            assert s.default_report_format == fmt


class TestLoadSettings:
    def setup_method(self):
        reset_settings()

    def test_load_returns_settings(self):
        s = load_settings()
        assert isinstance(s, Settings)

    def test_override_applied(self):
        s = load_settings(max_file_size_mb=42)
        assert s.max_file_size_mb == 42

    def test_cached_without_overrides(self):
        s1 = load_settings()
        s2 = load_settings()
        assert s1 is s2

    def test_reset_clears_cache(self):
        s1 = load_settings()
        reset_settings()
        s2 = load_settings()
        assert s1 is not s2
