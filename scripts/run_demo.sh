#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

if [ ! -x "$REPO_ROOT/.venv/bin/python" ]; then
  echo "Error: .venv/bin/python not found. Run ./scripts/setup.sh first." >&2
  exit 1
fi

exec "$REPO_ROOT/.venv/bin/python" "$REPO_ROOT/scripts/run_demo.py" "$@"
