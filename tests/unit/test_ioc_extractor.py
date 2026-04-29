"""Tests for kursak.ioc.extractor — IOC extraction and classification."""

import pytest

from kursak.ioc.extractor import IOCExtractor
from kursak.models.schemas import (
    IOCType,
    Severity,
    StringExtractionResult,
)


class TestIOCExtraction:
    """Core IOC extraction from StringExtractionResult."""

    def test_basic_extraction(self, sample_text):
        from kursak.core.strings import extract_strings
        strings = extract_strings(sample_text)
        result = IOCExtractor().extract(strings)
        assert result.total_iocs > 0

    def test_url_extracted(self):
        sr = StringExtractionResult(
            strings=["http://evil.com/payload"],
            urls=["http://evil.com/payload"],
            total_strings=1,
        )
        result = IOCExtractor().extract(sr)
        urls = [i for i in result.indicators if i.ioc_type == IOCType.URL]
        assert len(urls) >= 1

    def test_domain_extracted(self):
        sr = StringExtractionResult(
            strings=["evil.com"],
            domains=["evil.com"],
            total_strings=1,
        )
        result = IOCExtractor().extract(sr)
        domains = [i for i in result.indicators if i.ioc_type == IOCType.DOMAIN]
        assert len(domains) >= 1

    def test_ipv4_extracted(self):
        sr = StringExtractionResult(
            strings=["8.8.8.8"],
            ip_addresses=["8.8.8.8"],
            total_strings=1,
        )
        result = IOCExtractor().extract(sr)
        ips = [i for i in result.indicators if i.ioc_type == IOCType.IPV4]
        assert len(ips) == 1
        assert ips[0].is_private is False

    def test_private_ip_marked(self):
        sr = StringExtractionResult(
            strings=["192.168.1.1"],
            ip_addresses=["192.168.1.1"],
            total_strings=1,
        )
        result = IOCExtractor().extract(sr)
        ips = [i for i in result.indicators if i.ioc_type == IOCType.IPV4]
        assert len(ips) == 1
        assert ips[0].is_private is True

    def test_multicast_ip_filtered(self):
        sr = StringExtractionResult(
            strings=["224.0.0.1"],
            ip_addresses=["224.0.0.1"],
            total_strings=1,
        )
        result = IOCExtractor().extract(sr)
        ips = [i for i in result.indicators if i.ioc_type == IOCType.IPV4]
        assert len(ips) == 0  # multicast filtered

    def test_email_extracted(self):
        sr = StringExtractionResult(
            strings=["admin@evil.com"],
            email_addresses=["admin@evil.com"],
            total_strings=1,
        )
        result = IOCExtractor().extract(sr)
        emails = [i for i in result.indicators if i.ioc_type == IOCType.EMAIL]
        assert len(emails) == 1

    def test_hash_md5_extracted(self):
        md5 = "d41d8cd98f00b204e9800998ecf8427e"
        sr = StringExtractionResult(strings=[md5], total_strings=1)
        result = IOCExtractor().extract(sr)
        hashes = [i for i in result.indicators if i.ioc_type == IOCType.MD5]
        assert len(hashes) == 1

    def test_hash_sha256_extracted(self):
        sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        sr = StringExtractionResult(strings=[sha], total_strings=1)
        result = IOCExtractor().extract(sr)
        hashes = [i for i in result.indicators if i.ioc_type == IOCType.SHA256]
        assert len(hashes) == 1


class TestIOCDeduplication:
    """Duplicate IOCs should be merged."""

    def test_duplicate_domains_deduped(self):
        sr = StringExtractionResult(
            strings=["evil.com", "evil.com"],
            domains=["evil.com", "evil.com"],
            total_strings=2,
        )
        result = IOCExtractor().extract(sr)
        domains = [i for i in result.indicators if i.ioc_type == IOCType.DOMAIN]
        assert len(domains) == 1

    def test_duplicate_urls_deduped(self):
        sr = StringExtractionResult(
            strings=["http://evil.com/x", "http://evil.com/x"],
            urls=["http://evil.com/x", "http://evil.com/x"],
            total_strings=2,
        )
        result = IOCExtractor().extract(sr)
        urls = [i for i in result.indicators if i.ioc_type == IOCType.URL]
        assert len(urls) == 1


class TestIOCSeverityClassification:
    """Severity assignment for different IOC types."""

    def test_benign_gnu_domain_is_info(self):
        sr = StringExtractionResult(
            strings=["gnu.org"],
            domains=["gnu.org", "www.gnu.org"],
            total_strings=1,
        )
        result = IOCExtractor().extract(sr)
        for item in result.indicators:
            if item.ioc_type == IOCType.DOMAIN:
                assert item.severity == Severity.INFO

    def test_benign_url_is_info(self):
        sr = StringExtractionResult(
            strings=["https://www.gnu.org/gethelp/"],
            urls=["https://www.gnu.org/gethelp/"],
            domains=["www.gnu.org"],
            total_strings=1,
        )
        result = IOCExtractor().extract(sr)
        urls = [i for i in result.indicators if i.ioc_type == IOCType.URL]
        assert all(u.severity == Severity.INFO for u in urls)

    def test_c2_like_url_is_high(self):
        sr = StringExtractionResult(
            strings=["http://evil.com/gate"],
            urls=["http://evil.com/gate"],
            domains=["evil.com"],
            total_strings=1,
        )
        result = IOCExtractor().extract(sr)
        urls = [i for i in result.indicators if i.ioc_type == IOCType.URL]
        assert any(u.severity == Severity.HIGH for u in urls)

    def test_preload_artifact_is_critical(self):
        sr = StringExtractionResult(
            strings=["LD_PRELOAD=/tmp/evil.so"],
            preload_artifacts=["LD_PRELOAD=/tmp/evil.so"],
            total_strings=1,
        )
        result = IOCExtractor().extract(sr)
        preloads = [i for i in result.indicators if i.ioc_type == IOCType.PRELOAD_ARTIFACT]
        assert len(preloads) >= 1
        assert all(p.severity == Severity.CRITICAL for p in preloads)

    def test_ssh_artifact_is_high(self):
        sr = StringExtractionResult(
            strings=["authorized_keys"],
            ssh_artifacts=["authorized_keys"],
            total_strings=1,
        )
        result = IOCExtractor().extract(sr)
        ssh = [i for i in result.indicators if i.ioc_type == IOCType.SSH_ARTIFACT]
        assert all(s.severity == Severity.HIGH for s in ssh)

    def test_local_domain_filtered(self):
        sr = StringExtractionResult(
            strings=["host.local"],
            domains=["host.local"],
            total_strings=1,
        )
        result = IOCExtractor().extract(sr)
        domains = [i for i in result.indicators if i.ioc_type == IOCType.DOMAIN]
        assert len(domains) == 0  # .local should be filtered

    def test_so_extension_not_domain(self):
        sr = StringExtractionResult(
            strings=["libcrypto.so"],
            domains=["libcrypto.so"],
            total_strings=1,
        )
        result = IOCExtractor().extract(sr)
        domains = [i for i in result.indicators if i.ioc_type == IOCType.DOMAIN]
        assert len(domains) == 0


class TestIOCDefanging:
    """IOC defanging behavior."""

    def test_defang_enabled_by_default(self):
        sr = StringExtractionResult(
            strings=["http://evil.com"],
            urls=["http://evil.com"],
            total_strings=1,
        )
        result = IOCExtractor(defang_default=True).extract(sr)
        urls = [i for i in result.indicators if i.ioc_type == IOCType.URL]
        assert urls[0].defanged_value is not None
        assert "hxxp" in urls[0].defanged_value

    def test_defang_disabled(self):
        sr = StringExtractionResult(
            strings=["http://evil.com"],
            urls=["http://evil.com"],
            total_strings=1,
        )
        result = IOCExtractor(defang_default=False).extract(sr)
        urls = [i for i in result.indicators if i.ioc_type == IOCType.URL]
        assert urls[0].defanged_value is None


class TestIOCFromList:
    """IOCExtractor can accept a raw list of strings."""

    def test_extract_from_list(self):
        result = IOCExtractor().extract(["http://evil.com/payload", "8.8.8.8"])
        assert result.total_iocs >= 1
