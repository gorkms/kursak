# Security Policy

## Reporting Security Vulnerabilities

If you discover a security vulnerability in **Kursak**, please report it responsibly.

**Do NOT report security vulnerabilities through public GitHub issues.**

### Reporting Process

1. Email security issues to: **security@kursak.dev** (or open a GitHub Security Advisory).
2. Include a detailed description of the vulnerability, proof-of-concept if available, and potential impact.
3. We will acknowledge receipt within 48 hours and provide status updates on remediation.

## Defensive Security Architecture

Kursak is designed with strict defensive principles:
- **No execution**: Sample binaries are never executed.
- **Safe parsing**: ELF parsing is static and sandboxed.
- **No data leakage**: External CTI queries require explicit user enablement (`--enable-enrich`).
- **Defanged output**: Indicators of Compromise (IoCs) are defanged by default in reports.
