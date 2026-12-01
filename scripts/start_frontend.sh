#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT/frontend"

if [ ! -d "node_modules" ]; then
  echo "Error: frontend/node_modules not found. Run 'npm --prefix frontend install' first." >&2
  exit 1
fi

exec npm run dev
