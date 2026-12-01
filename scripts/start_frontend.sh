#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$REPO_ROOT/scripts/_common.sh"

PY_BIN="$REPO_ROOT/.venv/bin/python"
RUNTIME_DIR="$(veritas_runtime_dir)"
PID_FILE="$RUNTIME_DIR/frontend.pid"
LOG_FILE="$RUNTIME_DIR/frontend.log"

if [ ! -d "$REPO_ROOT/frontend/node_modules" ]; then
  echo "Error: frontend/node_modules not found. Run ./scripts/setup.sh first." >&2
  exit 1
fi

cd "$REPO_ROOT/frontend"
mkdir -p "$RUNTIME_DIR"

if veritas_pid_running "$PID_FILE"; then
  existing_pid="$(tr -d '[:space:]' <"$PID_FILE")"
  echo "Frontend: already running (PID $existing_pid on http://127.0.0.1:5173)."
  exit 0
fi
rm -f "$PID_FILE"

if [ -x "$PY_BIN" ] && veritas_port_in_use "127.0.0.1" "5173" "$PY_BIN"; then
  echo "Error: Port 127.0.0.1:5173 is already occupied by another process." >&2
  exit 1
fi

if [ "${1:-}" = "--daemon" ]; then
  nohup ./node_modules/.bin/vite --host 127.0.0.1 --port 5173 \
    >"$LOG_FILE" 2>&1 &
  pid=$!
  echo "$pid" >"$PID_FILE"
  if [ -x "$PY_BIN" ] && ! veritas_wait_for_http "http://127.0.0.1:5173" "$PY_BIN" 50; then
    echo "Error: Frontend dev server failed to respond on http://127.0.0.1:5173 (see $LOG_FILE)." >&2
    veritas_stop_pid_file "Frontend" "$PID_FILE" >/dev/null 2>&1 || true
    exit 1
  fi
  echo "Frontend: started on http://127.0.0.1:5173 (PID $pid, log: $LOG_FILE)"
else
  exec npm run dev
fi
