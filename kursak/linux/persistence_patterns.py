"""Linux persistence patterns."""

PERSISTENCE_PATTERNS = {
    "cron": ["/etc/cron", "/etc/crontab", "/var/spool/cron", "crontab -"],
    "systemd": ["/etc/systemd/system", "/lib/systemd/system", "systemctl enable", ".service"],
    "shell_profile": ["~/.bashrc", ".bashrc", "~/.profile", ".profile", ".bash_profile", ".zshrc"],
    "init": ["/etc/rc.local", "/etc/init.d"],
    "preload": ["LD_PRELOAD", "/etc/ld.so.preload"],
    "autostart": [".config/autostart"],
}


def match_persistence_patterns(strings: list[str]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {k: [] for k in PERSISTENCE_PATTERNS}
    for s in strings:
        lower = s.lower()
        for category, patterns in PERSISTENCE_PATTERNS.items():
            if any(p.lower() in lower for p in patterns):
                out[category].append(s)
    return {k: sorted(set(v)) for k, v in out.items() if v}
