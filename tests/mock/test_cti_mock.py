"""Mock tests for CTI enrichment — no external API calls."""

from kursak.config import reset_settings
from kursak.cti.abuseipdb import disabled_result as abuse_disabled
from kursak.cti.cti_enrichment import CTIEnricher
from kursak.cti.malwarebazaar import disabled_result as bazaar_disabled
from kursak.cti.urlhaus import disabled_result as urlhaus_disabled
from kursak.cti.virustotal import disabled_result as vt_disabled
from kursak.models.schemas import HashResult, IOCResult


class TestCTIEnricher:
    def setup_method(self):
        reset_settings()

    def test_disabled_returns_empty(self):
        hashes = HashResult(md5="a" * 32, sha1="b" * 40, sha256="c" * 64)
        enricher = CTIEnricher()
        result = enricher.enrich(hashes)
        assert result == []

    def test_with_iocs_disabled(self):
        hashes = HashResult(md5="a" * 32, sha1="b" * 40, sha256="c" * 64)
        iocs = IOCResult(indicators=[], total_iocs=0, unique_iocs=0)
        enricher = CTIEnricher()
        result = enricher.enrich(hashes, iocs)
        assert result == []


class TestProviderPlaceholders:
    """Each placeholder provider returns a proper error result."""

    def test_virustotal_disabled(self):
        result = vt_disabled("abc123", "sha256")
        assert result.provider == "virustotal"
        assert result.error is not None

    def test_abuseipdb_disabled(self):
        result = abuse_disabled("8.8.8.8", "ipv4")
        assert result.provider == "abuseipdb"
        assert result.error is not None

    def test_urlhaus_disabled(self):
        result = urlhaus_disabled("http://evil.com", "url")
        assert result.provider == "urlhaus"
        assert result.error is not None

    def test_malwarebazaar_disabled(self):
        result = bazaar_disabled("abc123", "sha256")
        assert result.provider == "malwarebazaar"
        assert result.error is not None
