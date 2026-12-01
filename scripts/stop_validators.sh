#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$REPO_ROOT/scripts/_common.sh"

VALIDATORS_DIR="${VERITAS_VALIDATORS_DIR:-$REPO_ROOT/storage/validators}"

if [ "$#" -gt 0 ]; then
  for vid in "$@"; do
    veritas_stop_pid_file "$vid" "$VALIDATORS_DIR/$vid/validator.pid"
  done
else
  for vid in validator-1 validator-2 validator-3 validator-4; do
    veritas_stop_pid_file "$vid" "$VALIDATORS_DIR/$vid/validator.pid"
  done
fi
