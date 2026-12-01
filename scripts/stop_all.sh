#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

./scripts/stop_frontend.sh
./scripts/stop_backend.sh
./scripts/stop_validators.sh
