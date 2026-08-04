"""Enhanced false-positive detection tests."""

from kursak.core.risk_score import compute_risk_score
from kursak.core.strings import is_valid_linux_path
from kursak.ioc.extractor import IOCExtractor
from kursak.models.schemas import (
    ELFAnalysisResult,
    IOCResult,
    Severity,
    StringExtractionResult,
    SuspiciousSymbol,
)


class TestPathFalsePositives:
    """Short paths, format strings, and noise should be filtered."""

    def test_short_linux_paths_are_filtered(self):
        for path in ["/t", "/u", "/H", "/L", "/=", "/%s%s%s"]:
            assert not is_valid_linux_path(path)
        assert is_valid_linux_path("/usr/bin/ls")
        assert is_valid_linux_path("/etc/passwd")

    def test_format_string_paths_filtered(self):
        for path in ["/%s%s%s", "/%d/%y", "/usr/%s", "/tmp/%d"]:
            assert not is_valid_linux_path(path)

    def test_url_like_paths_rejected(self):
        assert not is_valid_linux_path("http://evil.com")
        assert not is_valid_linux_path("https://example.org/path")
        assert not is_valid_linux_path("hxxp://defanged.com")


class TestDomainFalsePositives:
    """Benign domains should not inflate severity."""

    def test_benign_gnu_domains_are_info(self):
        strings = StringExtractionResult(
            strings=["https://www.gnu.org/gethelp/", "gnu.org"],
            urls=["https://www.gnu.org/gethelp/"],
            domains=["gnu.org", "www.gnu.org"],
            total_strings=2,
        )
        result = IOCExtractor().extract(strings)
        assert result.indicators
        assert all(
            item.severity == Severity.INFO
            for item in result.indicators
            if item.ioc_type.value in {"domain", "url"}
        )

    def test_license_url_is_info(self):
        strings = StringExtractionResult(
            strings=["https://www.gnu.org/licenses/gpl-3.0.html"],
            urls=["https://www.gnu.org/licenses/gpl-3.0.html"],
            domains=["www.gnu.org"],
            total_strings=1,
        )
        result = IOCExtractor().extract(strings)
        urls = [i for i in result.indicators if i.ioc_type.value == "url"]
        assert all(u.severity == Severity.INFO for u in urls)


class TestRiskFalsePositives:
    """Known-benign binary profiles should score Low."""

    def test_clean_coreutils_like_risk_is_low(self):
        elf = ELFAnalysisResult(
            is_elf=True,
            is_stripped=True,
            suspicious_symbols=[
                SuspiciousSymbol(symbol="socket", category="network_client"),
                SuspiciousSymbol(symbol="system", category="command_execution"),
                SuspiciousSymbol(symbol="setuid", category="privilege_change"),
            ],
            high_entropy_sections=[],
            packer_indicators=[],
        )
        strings = StringExtractionResult(strings=[], total_strings=0)
        iocs = IOCResult(indicators=[], total_iocs=0, unique_iocs=0)
        risk = compute_risk_score(elf_res=elf, strings_res=strings, ioc_res=iocs)
        assert risk.score < 25
        assert risk.verdict.value == "Low"

    def test_stripped_binary_alone_is_low(self):
        elf = ELFAnalysisResult(
            is_elf=True,
            is_stripped=True,
            suspicious_symbols=[],
            high_entropy_sections=[],
            packer_indicators=[],
        )
        risk = compute_risk_score(elf_res=elf)
        assert risk.score < 10  # only stripped_binary = 3 pts

    def test_static_binary_alone_is_low(self):
        elf = ELFAnalysisResult(
            is_elf=True,
            is_static=True,
            suspicious_symbols=[],
            high_entropy_sections=[],
            packer_indicators=[],
        )
        risk = compute_risk_score(elf_res=elf)
        assert risk.score < 10  # only statically_linked = 4 pts
