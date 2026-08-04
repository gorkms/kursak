"""Linux DFIR artifact patterns."""

ARTIFACT_PATTERNS = {
    "temp": ["/tmp/", "/var/tmp/", "/dev/shm/"],
    "proc": ["/proc/", "/proc/self", "/proc/net"],
    "ssh": ["/.ssh/", "authorized_keys", "known_hosts", "id_rsa", "id_ed25519"],
    "credential": ["/etc/passwd", "/etc/shadow", "/etc/sudoers"],
    "network_tool": ["wget ", "curl ", "nc ", "ncat ", "netcat ", "socat "],
    "defense": ["iptables", "nftables", "ufw", "auditd", "selinux"],
}


def match_linux_artifacts(strings: list[str]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {k: [] for k in ARTIFACT_PATTERNS}
    for s in strings:
        lower = s.lower()
        for category, patterns in ARTIFACT_PATTERNS.items():
            if any(p.lower() in lower for p in patterns):
                out[category].append(s)
    return {k: sorted(set(v)) for k, v in out.items() if v}
