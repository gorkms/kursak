"""Linux suspicious symbol categorization database."""

from __future__ import annotations

from kursak.models.schemas import Severity, SuspiciousSymbol

SYMBOL_DATABASE: dict[str, tuple[str, Severity, str, str | None, float]] = {
    "system": ("command_execution", Severity.HIGH, "Executes shell command", "T1059.004", 0.85),
    "execve": ("command_execution", Severity.HIGH, "Executes a new program", "T1059.004", 0.85),
    "popen": (
        "command_execution",
        Severity.HIGH,
        "Executes shell command and captures output",
        "T1059.004",
        0.85,
    ),
    "fork": ("process_creation", Severity.MEDIUM, "Creates child process", "T1106", 0.65),
    "clone": (
        "process_creation",
        Severity.MEDIUM,
        "Creates process/thread with custom flags",
        "T1106",
        0.7,
    ),
    "ptrace": (
        "anti_debugging",
        Severity.HIGH,
        "Can inspect or manipulate another process",
        "T1622",
        0.85,
    ),
    "socket": ("network_client", Severity.MEDIUM, "Creates network socket", "T1071", 0.65),
    "connect": ("network_client", Severity.MEDIUM, "Connects to a remote endpoint", "T1071", 0.7),
    "bind": ("network_server", Severity.HIGH, "Binds local listener socket", "T1095", 0.75),
    "listen": ("network_server", Severity.HIGH, "Listens for incoming connections", "T1095", 0.75),
    "accept": (
        "network_server",
        Severity.HIGH,
        "Accepts inbound network connections",
        "T1095",
        0.75,
    ),
    "setuid": ("privilege_change", Severity.HIGH, "Changes process UID", "T1548", 0.8),
    "setgid": ("privilege_change", Severity.HIGH, "Changes process GID", "T1548", 0.8),
    "chmod": ("file_permission_change", Severity.MEDIUM, "Changes file permissions", "T1222", 0.7),
    "chown": ("file_permission_change", Severity.MEDIUM, "Changes file ownership", "T1222", 0.7),
    "dlopen": (
        "dynamic_loading",
        Severity.MEDIUM,
        "Loads shared object dynamically",
        "T1574.006",
        0.75,
    ),
    "dlsym": (
        "dynamic_loading",
        Severity.MEDIUM,
        "Resolves symbols dynamically",
        "T1574.006",
        0.75,
    ),
    "mprotect": (
        "memory_manipulation",
        Severity.HIGH,
        "Changes memory page permissions",
        "T1027",
        0.8,
    ),
    "mmap": ("memory_manipulation", Severity.MEDIUM, "Maps memory regions", "T1027", 0.6),
    "memfd_create": (
        "memory_manipulation",
        Severity.HIGH,
        "Creates anonymous in-memory file",
        "T1620",
        0.85,
    ),
    "unlink": ("file_deletion", Severity.MEDIUM, "Deletes filesystem path", "T1070.004", 0.7),
    "kill": ("defense_evasion", Severity.MEDIUM, "Can terminate processes", "T1562", 0.65),
}


def categorize_symbol(symbol: str) -> SuspiciousSymbol | None:
    key = symbol.split("@", 1)[0].strip()
    if key not in SYMBOL_DATABASE:
        return None
    category, severity, desc, mitre, conf = SYMBOL_DATABASE[key]
    return SuspiciousSymbol(
        symbol=key,
        category=category,
        severity=severity,
        description=desc,
        possible_mitre_technique=mitre,
        confidence=conf,
    )


def get_suspicious_symbols() -> list[str]:
    return sorted(SYMBOL_DATABASE)
