#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

if [ ! -x ".venv/bin/uvicorn" ]; then
  echo "Error: .venv/bin/uvicorn not found. Run from repo root with the configured .venv." >&2
  exit 1
fi

exec .venv/bin/uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
