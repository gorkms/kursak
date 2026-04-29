# Release Strategy

## Versioning
Use semantic versioning: `MAJOR.MINOR.PATCH`.

## Checklist
- [ ] No `.venv`, `__pycache__`, `.env`, database files or malware samples in release
- [ ] `pytest` passes
- [ ] `ruff check .` passes
- [ ] `mypy kursak` reviewed
- [ ] `bandit -r kursak` reviewed
- [ ] `pip-audit` reviewed
- [ ] Wheel and sdist build successfully
- [ ] Changelog updated
- [ ] Git tag created

## Build

```bash
python -m build
```
