#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"
VALIDATORS_DIR="${VERITAS_VALIDATORS_DIR:-$REPO_ROOT/storage/validators}"

declare -A PORTS=(
  ["validator-1"]=8101
  ["validator-2"]=8102
  ["validator-3"]=8103
  ["validator-4"]=8104
)

for vid in validator-1 validator-2 validator-3 validator-4; do
  port="${PORTS[$vid]}"
  pid_file="$VALIDATORS_DIR/$vid/validator.pid"
  pid_info="stopped"
  if [ -f "$pid_file" ]; then
    pid="$(cat "$pid_file")"
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
      pid_info="PID $pid"
    fi
  fi
  echo "=== $vid (127.0.0.1:$port, $pid_info) ==="
  if curl -fsS "http://127.0.0.1:$port/health"; then
    echo ""
  else
    echo "offline"
  fi
done
