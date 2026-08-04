#!/usr/bin/env bash
set -euo pipefail

export PYTHONDONTWRITEBYTECODE=1
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

fail() { echo "[RELEASE-CHECK][ERROR] $*" >&2; exit 1; }
info() { echo "[RELEASE-CHECK] $*"; }

info "Checking project root"
[[ -f pyproject.toml && -d kursak && -d tests ]] || fail "Run from project root."

info "Checking forbidden release files"
for pattern in .venv __pycache__ .pytest_cache .mypy_cache .ruff_cache; do
  if find . -path "./.git" -prune -o -name "$pattern" -print | grep -q .; then
    fail "Forbidden artifact found: $pattern"
  fi
done
if find . -path "./.git" -prune -o -name '*.pyc' -print | grep -q .; then
  fail "Compiled .pyc files found."
fi
if [[ -f .env ]]; then
  fail ".env must not be committed or released."
fi

info "Running unit/integration tests"
python -m pytest

if command -v ruff >/dev/null 2>&1; then
  info "Running ruff"
  ruff format --check .
  ruff check .
else
  info "ruff not installed; skipping lint gate locally"
fi

if command -v mypy >/dev/null 2>&1; then
  info "Running mypy"
  mypy kursak
else
  info "mypy not installed; skipping type gate locally"
fi

if command -v bandit >/dev/null 2>&1; then
  info "Running bandit"
  bandit -r kursak -x kursak/core/strings.py,kursak/linux/artifact_patterns.py
  bandit -s B108 kursak/core/strings.py kursak/linux/artifact_patterns.py
else
  info "bandit not installed; skipping local security scan"
fi

info "Running CLI smoke test"
./scripts/smoke_test.sh

info "Release check passed"
