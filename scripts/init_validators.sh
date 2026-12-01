#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

if [ ! -x ".venv/bin/python" ]; then
  echo "Error: .venv/bin/python not found. Run from repo root with the configured .venv." >&2
  exit 1
fi

exec .venv/bin/python -m ledger.bootstrap "$@"
