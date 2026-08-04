#!/usr/bin/env bash
set -euo pipefail

export PYTHONDONTWRITEBYTECODE=1
export KURSAK_DB_PATH="${KURSAK_DB_PATH:-/tmp/kursak-smoke-history.db}"

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

PYTHON_CMD="${PYTHON:-python3}"
if command -v python >/dev/null 2>&1; then
  PYTHON_CMD="python"
fi

if [[ -f "kursak/cli.py" ]]; then
  PYTHON_RUNNER=("$PYTHON_CMD" -m kursak.cli)
elif command -v kursak >/dev/null 2>&1; then
  PYTHON_RUNNER=(kursak)
else
  echo "[SMOKE][ERROR] kursak is not installed and source tree was not found." >&2
  exit 1
fi

run() {
  echo "[SMOKE] $*"
  timeout "${KURSAK_SMOKE_TIMEOUT:-45}" "${PYTHON_RUNNER[@]}" "$@" >/tmp/kursak-smoke.out
}

rm -rf reports
run version
run config show
run hash /bin/ls
run elf /bin/ls
run strings /bin/ls
run ioc /bin/ls
run analyze /bin/ls --report markdown
run analyze /bin/ls --report json
run analyze /bin/ls --report html

if ! ls reports/kursak_*.md reports/kursak_*.json reports/kursak_*.html >/dev/null 2>&1; then
  echo "[SMOKE][ERROR] Expected reports were not generated." >&2
  exit 1
fi

if grep -R '"verdict": "Critical"' reports/kursak_*.json >/dev/null 2>&1; then
  echo "[SMOKE][ERROR] /bin/ls baseline must not be Critical." >&2
  exit 1
fi

echo "[SMOKE] OK"
