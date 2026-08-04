"""Tests for kursak.ioc.normalizer — URL and domain normalization."""

from kursak.ioc.normalizer import normalize_domain, normalize_url


class TestNormalizeUrl:
    def test_lowercase_scheme(self):
        assert normalize_url("HTTP://Evil.COM/Path").startswith("http://")

    def test_lowercase_host(self):
        result = normalize_url("https://Evil.COM/path")
        assert "evil.com" in result

    def test_preserves_path(self):
        result = normalize_url("https://example.com/api/v1")
        assert "/api/v1" in result

    def test_preserves_query(self):
        result = normalize_url("https://example.com/page?id=123")
        assert "id=123" in result

    def test_adds_trailing_slash_for_root(self):
        result = normalize_url("https://example.com")
        assert result.endswith("/")

    def test_strips_whitespace(self):
        result = normalize_url("  https://example.com/path  ")
        assert not result.startswith(" ")


class TestNormalizeDomain:
    def test_lowercase(self):
        assert normalize_domain("Evil.COM") == "evil.com"

    def test_strip_dots(self):
        assert normalize_domain(".evil.com.") == "evil.com"

    def test_strip_whitespace(self):
        assert normalize_domain("  evil.com  ") == "evil.com"

    def test_empty_string(self):
        assert normalize_domain("") == ""
