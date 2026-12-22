#!/usr/bin/env bash
# Quality gate — runs every enforceable standard. Exit non-zero on any failure.
set -euo pipefail
cd "$(dirname "$0")"
PY=.venv/bin

echo "[1/5] ruff format --check"
"$PY/ruff" format --check .

echo "[2/5] ruff check (lint)"
"$PY/ruff" check .

echo "[3/5] mypy (strict types)"
"$PY/mypy"

echo "[4/5] bandit (security)"
"$PY/bandit" -c bandit.yaml -r webprobe -q

echo "[5/5] pytest (tests)"
"$PY/pytest"

echo "ALL GATES PASSED"
