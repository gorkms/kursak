"""Memory-safe Linux-focused string extraction."""

from __future__ import annotations

import re
from collections import OrderedDict
from pathlib import Path

from kursak.core.exceptions import FileAccessError
from kursak.models.schemas import StringExtractionResult

_RE_ASCII = re.compile(rb"[\x20-\x7e]{4,}")
_RE_UTF16 = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")
_RE_URL = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+")
_RE_DOMAIN = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|ru|cn|xyz|top|info|biz|co|uk|de|fr|tr|onion)\b",
    re.I,
)
_RE_IPV4 = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
)
_RE_IPV6 = re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b")
_RE_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_RE_PATH = re.compile(r"(?:~)?(?:/[A-Za-z0-9._@%+=:,\\-]+){1,}")
_RE_B64 = re.compile(r"\b[A-Za-z0-9+/]{24,}={0,2}\b")
_RE_UA = re.compile(r"(?:Mozilla|curl|Wget|python-requests|Go-http-client|libcurl)/[\w.\-]+", re.I)

SUSPICIOUS_COMMANDS = (
    "chmod",
    "chown",
    "chattr",
    "kill",
    "pkill",
    "iptables",
    "nftables",
    "mount",
    "insmod",
    "modprobe",
    "crontab",
    "systemctl",
)
SHELL_PATTERNS = (
    "wget ",
    "curl ",
    "nc ",
    "ncat ",
    "netcat ",
    "busybox ",
    "socat ",
    "bash -c",
    "sh -c",
    "/bin/sh",
    "/bin/bash",
    "python -c",
    "python3 -c",
    "perl -e",
    "| sh",
    "| bash",
)
PERSISTENCE = (
    "/etc/cron",
    "/etc/crontab",
    "/var/spool/cron",
    "/etc/systemd/system",
    "/lib/systemd/system",
    "/etc/rc.local",
    "/etc/init.d",
    "/etc/ld.so.preload",
    "LD_PRELOAD",
    ".bashrc",
    ".profile",
    ".config/autostart",
)
SSH = ("authorized_keys", "known_hosts", "id_rsa", "id_ed25519", "/.ssh/", "/root/.ssh")
CRYPTO = ("xmrig", "stratum+tcp", "monero", "bitcoin", "wallet", "-----BEGIN", "PRIVATE KEY")
NETWORK = (
    "callback",
    "beacon",
    "c2",
    "reverse shell",
    "bind shell",
    "payload",
    "backdoor",
    "exfiltrat",
    "POST /",
    "GET /",
    "User-Agent:",
)
GENERIC = ("rootkit", "keylogger", "dropper", "loader", "botnet", "miner", "disable", "stealth")

VALID_PATH_PREFIXES = (
    "/etc",
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/var",
    # IOC detection: temp paths matched in analyzed malware binaries, not insecure file creation
    "/tmp",  # nosec B108
    "/dev/shm",  # nosec B108
    "/proc",
    "/sys",
    "/root/.ssh",
    "/home",
    "~/.ssh",
)
PATH_FALSE_POSITIVE_CHARS = ("%", "=", "+")
# IOC detection constants: temp/shm path prefixes used for malware artifact matching
_TEMP_PREFIXES = ("/tmp", "/var/tmp", "/dev/shm")  # nosec B108
_SHM_PREFIX = "/dev/shm"  # nosec B108


def is_valid_linux_path(path: str) -> bool:
    """Return True for meaningful Linux paths and filter short binary/string noise."""
    path = path.strip()
    if not path or path.startswith(("http://", "https://", "hxxp://", "hxxps://")):
        return False
    if any(ch in path for ch in PATH_FALSE_POSITIVE_CHARS):
        return False
    if len(path) < 4:
        return False
    # IOC path filter: matching known Linux artifact prefixes, not file creation
    if path.count("/") < 2 and not path.startswith(("/tmp", "/proc", "/sys")):  # nosec B108
        return False
    if any(path.endswith(suffix) for suffix in (".org", ".com", ".net", ".io")):
        return False
    return path.startswith(VALID_PATH_PREFIXES)


def _unique(items: list[str], limit: int) -> list[str]:
    od: OrderedDict[str, None] = OrderedDict()
    for item in items:
        item = item.strip()
        if item:
            od[item[:2048]] = None
        if len(od) >= limit:
            break
    return list(od)


def _grep(items: list[str], needles: tuple[str, ...], limit: int = 500) -> list[str]:
    out = []
    for s in items:
        low = s.lower()
        if any(n.lower() in low for n in needles):
            out.append(s)
    return _unique(out, limit)


def _grep_shell_commands(items: list[str], limit: int = 500) -> list[str]:
    """Return command-like shell snippets while avoiding documentation/library text false positives."""
    out: list[str] = []
    command_re = re.compile(
        r"(^|[;&|`$()\s])(?:wget|curl|nc|ncat|netcat|busybox|socat|bash|sh|python|python3|perl)\s+(?:-|/|https?://|[A-Za-z0-9_./])",
        re.I,
    )
    explicit_needles = (
        "bash -c",
        "sh -c",
        "/bin/sh",
        "/bin/bash",
        "python -c",
        "python3 -c",
        "perl -e",
        "| sh",
        "| bash",
    )
    for item in items:
        low = item.lower()
        if command_re.search(item) or any(n in low for n in explicit_needles):
            if "libcurl" in low and not low.strip().startswith(
                ("curl ", "/usr/bin/curl", "/bin/curl")
            ):
                continue
            out.append(item)
    return _unique(out, limit)


def extract_strings(
    file_path: Path | str,
    *,
    min_length: int = 4,
    max_strings: int = 50000,
    per_category_limit: int = 500,
) -> StringExtractionResult:
    path = Path(file_path)
    if not path.is_file():
        raise FileAccessError(f"Not a regular file: {file_path}")
    data = path.read_bytes()
    ascii_strings = [m.group(0).decode("utf-8", "ignore") for m in _RE_ASCII.finditer(data)]
    utf16_strings = [m.group(0).decode("utf-16le", "ignore") for m in _RE_UTF16.finditer(data)]
    strings = _unique(
        [s for s in ascii_strings + utf16_strings if len(s) >= min_length], max_strings
    )
    text = "\n".join(strings)
    paths = _unique(
        [p for p in _RE_PATH.findall(text) if is_valid_linux_path(p)], per_category_limit
    )
    return StringExtractionResult(
        total_strings=len(strings),
        strings=strings,
        urls=_unique(_RE_URL.findall(text), per_category_limit),
        domains=_unique(_RE_DOMAIN.findall(text), per_category_limit),
        ip_addresses=_unique(_RE_IPV4.findall(text), per_category_limit),
        ipv6_addresses=_unique(_RE_IPV6.findall(text), per_category_limit),
        email_addresses=_unique(_RE_EMAIL.findall(text), per_category_limit),
        linux_paths=paths,
        suspicious_commands=_grep(strings, SUSPICIOUS_COMMANDS, per_category_limit),
        shell_commands=_grep_shell_commands(strings, per_category_limit),
        persistence_paths=_grep(strings, PERSISTENCE, per_category_limit),
        ssh_artifacts=_grep(strings, SSH, per_category_limit),
        # Defensive IOC extraction: matching temp/shm paths found inside analyzed binaries
        temp_paths=[p for p in paths if p.startswith(_TEMP_PREFIXES)][:per_category_limit],
        proc_paths=[p for p in paths if p.startswith("/proc")][:per_category_limit],
        dev_shm_paths=[p for p in paths if p.startswith(_SHM_PREFIX)][:per_category_limit],
        systemd_artifacts=_grep(
            strings,
            ("/etc/systemd/system", "/lib/systemd/system", "systemctl", ".service"),
            per_category_limit,
        ),
        cron_artifacts=_grep(
            strings, ("/etc/cron", "/etc/crontab", "/var/spool/cron", "crontab"), per_category_limit
        ),
        preload_artifacts=_grep(strings, ("LD_PRELOAD", "/etc/ld.so.preload"), per_category_limit),
        base64_like=_unique(_RE_B64.findall(text), per_category_limit),
        user_agents=_unique(_RE_UA.findall(text), per_category_limit),
        crypto_keywords=_grep(strings, CRYPTO, per_category_limit),
        network_keywords=_grep(strings, NETWORK, per_category_limit),
        suspicious_keywords=_grep(strings, GENERIC, per_category_limit),
    )
