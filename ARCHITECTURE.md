# Architecture

Pipeline:

```text
file -> metadata -> hashes -> ELF analyzer -> strings -> IOC/artifacts
     -> YARA/capa optional -> MITRE Linux mapper -> risk score -> report/history
```

Layers:
- `core`: safe file IO, hashing, strings, risk
- `analyzers`: ELF static parsing
- `linux`: suspicious symbol and artifact databases
- `ioc`: extraction, normalization and defanging
- `detection`: optional YARA and capa adapters
- `cti`: offline-by-default enrichment interfaces
- `reporting`: JSON/Markdown/HTML output
- `storage`: SQLite history
- `cli`: orchestration only
