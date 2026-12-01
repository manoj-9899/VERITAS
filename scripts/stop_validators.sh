#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VALIDATORS_DIR="${VERITAS_VALIDATORS_DIR:-$REPO_ROOT/storage/validators}"

stop_one() {
  local vid="$1"
  local pid_file="$VALIDATORS_DIR/$vid/validator.pid"
  if [ ! -f "$pid_file" ]; then
    echo "$vid not running (no PID file)."
    return 0
  fi
  local pid
  pid="$(cat "$pid_file")"
  if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
    kill "$pid"
    for _ in $(seq 1 25); do
      if ! kill -0 "$pid" 2>/dev/null; then
        break
      fi
      sleep 0.1
    done
    if kill -0 "$pid" 2>/dev/null; then
      kill -9 "$pid" || true
    fi
    echo "Stopped $vid (PID $pid)."
  else
    echo "$vid PID $pid not active; cleaning stale PID file."
  fi
  rm -f "$pid_file"
}

if [ "$#" -gt 0 ]; then
  for vid in "$@"; do
    stop_one "$vid"
  done
else
  for vid in validator-1 validator-2 validator-3 validator-4; do
    stop_one "$vid"
  done
fi
