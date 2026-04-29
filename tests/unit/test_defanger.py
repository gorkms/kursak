"""Tests for kursak.ioc.defanger — defang/refang helpers."""

import pytest

from kursak.ioc.defanger import defang, refang


class TestDefang:
    def test_http_replaced(self):
        assert "hxxp://" in defang("http://evil.com")

    def test_https_replaced(self):
        assert "hxxps://" in defang("https://evil.com")

    def test_dots_replaced(self):
        assert "[.]" in defang("evil.com")

    def test_at_replaced(self):
        assert "[@]" in defang("user@evil.com")

    def test_plain_text_unchanged(self):
        assert defang("hello world") == "hello world"


class TestRefang:
    def test_refang_reverses_defang(self):
        original = "http://evil.com/path"
        assert refang(defang(original)) == original

    def test_refang_email(self):
        original = "user@evil.com"
        assert refang(defang(original)) == original

    def test_roundtrip_url(self):
        url = "https://c2.malware.xyz/gate?id=123"
        assert refang(defang(url)) == url

    def test_roundtrip_domain(self):
        domain = "evil.example.com"
        assert refang(defang(domain)) == domain
