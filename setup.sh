#!/usr/bin/env bash
# One-command setup + run for macOS / Linux:   ./setup.sh
# Creates a venv, installs requirements, creates + seeds the SQLite DB, starts http://localhost:8000
set -euo pipefail
cd "$(dirname "$0")"

PY="${PYTHON:-}"
if [ -z "$PY" ]; then
  for c in python3 python; do
    if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys; sys.exit(0 if sys.version_info >= (3,9) else 1)' 2>/dev/null; then PY="$c"; break; fi
  done
fi
[ -n "$PY" ] || { echo "Python 3.9+ is required (https://www.python.org/downloads/)"; exit 1; }

echo "==> Creating virtual environment (venv/)"
[ -d venv ] || "$PY" -m venv venv
echo "==> Installing dependencies"
venv/bin/python -m pip install --quiet --upgrade pip
venv/bin/python -m pip install --quiet -r requirements.txt
echo "==> Creating and seeding database (data/inventory.db)"
venv/bin/python -m app.seed --reset
if [ "${1:-}" = "--test" ]; then
  echo "==> Running tests"
  exec venv/bin/python -m pytest -q
fi
echo "==> Starting server at http://localhost:8000"
exec venv/bin/python run.py
