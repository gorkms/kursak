"""IOC and Linux artifact extraction."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

from kursak.core.strings import _unique, is_valid_linux_path
from kursak.ioc.defanger import defang
from kursak.ioc.normalizer import normalize_domain, normalize_url
from kursak.models.schemas import IOCEntry, IOCResult, IOCType, Severity, StringExtractionResult

_RE_MD5 = re.compile(r"\b[a-fA-F0-9]{32}\b")
_RE_SHA1 = re.compile(r"\b[a-fA-F0-9]{40}\b")
_RE_SHA256 = re.compile(r"\b[a-fA-F0-9]{64}\b")

BENIGN_DOMAINS = {"gnu.org", "www.gnu.org", "translationproject.org", "wiki.xiph.org", "xiph.org"}
BENIGN_URL_KEYWORDS = (
    "/gethelp",
    "/software/",
    "/licenses/",
    "license",
    "doc",
    "documentation",
    "team/",
)
C2_LIKE_KEYWORDS = (
    "gate",
    "panel",
    "bot",
    "beacon",
    "payload",
    "callback",
    "cmd",
    "task",
    "update.php",
)


def _domain_severity(domain: str) -> Severity:
    return Severity.INFO if domain in BENIGN_DOMAINS else Severity.LOW


def _url_severity(url: str) -> Severity:
    low = url.lower()
    host = normalize_domain(urlparse(url).netloc)
    if host in BENIGN_DOMAINS or any(k in low for k in BENIGN_URL_KEYWORDS):
        return Severity.INFO
    if any(k in low for k in C2_LIKE_KEYWORDS):
        return Severity.HIGH
    return Severity.LOW


class IOCExtractor:
    def __init__(self, defang_default: bool = True) -> None:
        self.defang_default = defang_default
        self._items: dict[tuple[IOCType, str], IOCEntry] = {}

    def _add(
        self,
        ioc_type: IOCType,
        value: str,
        severity: Severity = Severity.INFO,
        is_private: bool = False,
        evidence: str | None = None,
    ) -> None:
        value = value.strip()
        if not value:
            return
        key = (ioc_type, value)
        if key in self._items:
            return
        self._items[key] = IOCEntry(
            ioc_type=ioc_type,
            raw_value=value,
            defanged_value=defang(value) if self.defang_default else None,
            severity=severity,
            is_private=is_private,
            evidence=evidence,
        )

    def extract(self, strings_res: StringExtractionResult | list[str]) -> IOCResult:
        if isinstance(strings_res, list):
            strings = _unique(strings_res, 50000)
            text = "\n".join(strings)
            sr = StringExtractionResult(
                strings=strings,
                total_strings=len(strings),
                urls=re.findall(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+", text),
                domains=re.findall(
                    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|ru|cn|xyz|top|info|biz|co|uk|de|fr|tr|onion)\b",
                    text,
                    re.I,
                ),
                ip_addresses=re.findall(
                    r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b",
                    text,
                ),
                ipv6_addresses=re.findall(r"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b", text),
                email_addresses=re.findall(
                    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", text
                ),
            )
        else:
            sr = strings_res
            strings = sr.strings

        for raw in sr.ip_addresses:
            try:
                ip = ipaddress.ip_address(raw)
                if ip.is_multicast or ip.is_unspecified:
                    continue
                self._add(
                    IOCType.IPV4,
                    str(ip),
                    Severity.MEDIUM if not ip.is_private else Severity.INFO,
                    ip.is_private or ip.is_loopback,
                )
            except ValueError:
                pass

        for raw in sr.ipv6_addresses:
            try:
                ip = ipaddress.ip_address(raw)
                self._add(
                    IOCType.IPV6,
                    str(ip),
                    Severity.MEDIUM if not ip.is_private else Severity.INFO,
                    ip.is_private or ip.is_loopback,
                )
            except ValueError:
                pass

        for domain in sr.domains:
            d = normalize_domain(domain)
            if d and not d.endswith((".local", ".so")):
                self._add(IOCType.DOMAIN, d, _domain_severity(d))

        for url in sr.urls:
            if url.lower().startswith(("http://", "https://")):
                norm = normalize_url(url)
                self._add(IOCType.URL, norm, _url_severity(norm))

        for email in sr.email_addresses:
            self._add(IOCType.EMAIL, email.lower(), Severity.LOW)

        for s in strings:
            for h in _RE_MD5.findall(s):
                self._add(IOCType.MD5, h.lower(), Severity.LOW)
            for h in _RE_SHA1.findall(s):
                self._add(IOCType.SHA1, h.lower(), Severity.LOW)
            for h in _RE_SHA256.findall(s):
                self._add(IOCType.SHA256, h.lower(), Severity.LOW)

        for p in sr.linux_paths:
            if is_valid_linux_path(p):
                self._add(IOCType.LINUX_PATH, p, Severity.INFO)
        for p in sr.ssh_artifacts:
            self._add(IOCType.SSH_ARTIFACT, p, Severity.HIGH)
        for p in sr.systemd_artifacts:
            self._add(IOCType.SYSTEMD_ARTIFACT, p, Severity.HIGH)
        for p in sr.cron_artifacts:
            self._add(IOCType.CRON_ARTIFACT, p, Severity.HIGH)
        for p in sr.preload_artifacts:
            self._add(IOCType.PRELOAD_ARTIFACT, p, Severity.CRITICAL)
        for p in sr.suspicious_commands:
            self._add(IOCType.COMMAND, p, Severity.MEDIUM)
        for p in sr.user_agents:
            self._add(IOCType.USER_AGENT, p, Severity.LOW)

        indicators = list(self._items.values())
        summary: dict[str, int] = {}
        for item in indicators:
            summary[item.ioc_type.value] = summary.get(item.ioc_type.value, 0) + 1
        return IOCResult(
            total_iocs=len(indicators),
            unique_iocs=len(indicators),
            indicators=indicators,
            summary_by_type=summary,
        )
