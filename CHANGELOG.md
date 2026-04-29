# Changelog

## 0.2.1
- Hardened release candidate after full QA pass.
- Fixed raw-list IOC extraction so direct list input detects URLs, domains, IPs and emails.
- Fixed capa timeout error wording for deterministic test matching.
- Reduced false-positive risk scoring for benign Linux tools such as curl by filtering documentation/library shell-command noise and benign SSH wording.
- Added release smoke and release-check helper scripts.
- Cleaned release packaging guidance and gitignore rules.

## 0.2.0
- Rebuilt project as Linux-first ELF malware triage CLI
- Removed Windows PE MVP assumptions
- Added CI/CD and release templates
- Added working IOC, risk, reporting, history and CLI flows
