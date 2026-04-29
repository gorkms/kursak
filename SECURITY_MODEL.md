# Security Model

Kursak is safe-by-default.

1. Samples are never executed.
2. External enrichment is disabled by default.
3. Sample files are not uploaded by the tool.
4. Logs do not include API keys or raw sample bytes.
5. Symlinks are blocked by default in file identification.
6. Maximum file size limits reduce resource exhaustion risk.
7. Optional tools such as YARA and capa run with timeouts/fallbacks.

Recommended lab:
- Dedicated Linux VM
- No shared folders
- Snapshot before analysis
- No production credentials
