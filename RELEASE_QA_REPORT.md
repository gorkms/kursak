# Kursak 0.2.1 Release QA Report

## Scope
This release candidate was reviewed as a Linux-first defensive malware triage, CTI and DFIR CLI tool. The MVP scope remains static ELF analysis, IOC extraction, Linux artifact detection, explainable risk scoring, report generation and optional integrations.

## Hardening changes
- Fixed raw-list IOC extraction so `IOCExtractor().extract([...])` detects URLs, domains, IPv4/IPv6 addresses and emails.
- Fixed capa timeout error text to use deterministic wording.
- Tuned false-positive handling for benign Linux tooling:
  - `known_hosts` documentation strings no longer add SSH artifact risk unless tied to sensitive SSH artifacts such as `authorized_keys`, private keys, or `.ssh` paths.
  - Shell-command extraction now avoids `libcurl` and documentation/help text false positives.
- Confirmed benign high-entropy ELF sections such as `.gnu_debugdata` are excluded from high-entropy packer risk.
- Added release helper scripts: `scripts/smoke_test.sh` and `scripts/release_check.sh`.
- Cleaned release ignore rules so helper scripts are not ignored while generated artifacts remain excluded.
- Bumped version to `0.2.1` across `pyproject.toml`, `kursak/__init__.py`, `CHANGELOG.md`, and `debian/changelog`.

## Test results
- `pytest`: 250 passed, 2 skipped.
- `python -m compileall -q kursak tests`: passed.
- CLI baseline checks:
  - `/bin/ls`: 23/100 Low.
  - `/bin/cat`: 10/100 Low.
  - `/bin/echo`: 10/100 Low.
  - `/usr/bin/curl`: 38/100 Medium.

## Environment limitations
The local container did not have Debian packaging build dependencies installed (`debhelper-compat`, `dh-python`, `python3-all`, `pybuild-plugin-pyproject`, `python3-hatchling`), so `.deb` build was not completed inside this environment. The Debian packaging files and build script are included and ready for a Debian/Ubuntu builder with those dependencies installed.

## Release recommendation
This tree is ready as a source release candidate. Before publishing binary `.deb` artifacts, run `./scripts/build_deb.sh --lintian` on an Ubuntu/Debian build host with required packaging dependencies installed.
