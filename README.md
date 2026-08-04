pip# Kursak

**Kursak** is a Linux-focused defensive malware triage, CTI and DFIR CLI tool. It performs static analysis of Linux ELF binaries and Linux-oriented artifacts, extracts IOCs, maps findings to MITRE ATT&CK for Linux, computes an explainable risk score, and generates JSON/Markdown/HTML reports.

> Safety: Kursak does **not** create malware, execute samples, exploit targets, or upload sample files. External enrichment is off by default.

## Features

- Safe file metadata and hash calculation
- Pure-Python ELF static analysis
- Linux suspicious symbol detection
- Linux persistence/artifact detection: cron, systemd, LD_PRELOAD, SSH, `/tmp`, `/var/tmp`, `/dev/shm`, `/proc`
- IOC extraction and defanging
- Heuristic MITRE ATT&CK Linux mapping
- Explainable risk scoring
- JSON, Markdown and HTML reports
- Optional YARA and capa integrations
- SQLite local analysis history
- GitHub Actions CI/security/release templates

## Install

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

Optional:

```bash
pip install -e ".[yara]"
```

## Quick start

```bash
kursak analyze /path/to/sample.elf --report markdown --output reports
kursak hash /path/to/sample.elf
kursak elf /path/to/sample.elf
kursak strings /path/to/sample.elf
kursak ioc /path/to/sample.elf
kursak history list
```

With optional YARA:

```bash
kursak analyze sample.elf --yara-rules rules/yara --report html
```

## Scope

Kursak is Linux-first. Windows PE analysis is intentionally outside the MVP and may be implemented later as an optional plugin.

## Security notes

- Do not analyze real malware on your daily-use machine.
- Use an isolated VM with no shared clipboard/folders for suspicious samples.
- Treat outputs as triage evidence, not final attribution.
- Never commit malware samples, private API keys, or customer evidence.
