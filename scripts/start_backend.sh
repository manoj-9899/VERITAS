#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$REPO_ROOT/scripts/_common.sh"

PY_BIN="$REPO_ROOT/.venv/bin/python"
UVICORN_BIN="$REPO_ROOT/.venv/bin/uvicorn"
RUNTIME_DIR="$(veritas_runtime_dir)"
PID_FILE="$RUNTIME_DIR/backend.pid"
LOG_FILE="$RUNTIME_DIR/backend.log"
HOST="${VERITAS_BACKEND_HOST:-127.0.0.1}"
PORT="${VERITAS_BACKEND_PORT:-8000}"

if [ ! -x "$UVICORN_BIN" ] || [ ! -x "$PY_BIN" ]; then
  echo "Error: .venv/bin/uvicorn not found. Run ./scripts/setup.sh first." >&2
  exit 1
fi

cd "$REPO_ROOT"
mkdir -p "$RUNTIME_DIR"

if veritas_pid_running "$PID_FILE"; then
  existing_pid="$(tr -d '[:space:]' <"$PID_FILE")"
  echo "Backend: already running (PID $existing_pid on http://$HOST:$PORT)."
  exit 0
fi
rm -f "$PID_FILE"

if veritas_port_in_use "$HOST" "$PORT" "$PY_BIN"; then
  echo "Error: Port $HOST:$PORT is already occupied by another process." >&2
  exit 1
fi

if [ "${1:-}" = "--daemon" ]; then
  nohup "$UVICORN_BIN" backend.main:app --host "$HOST" --port "$PORT" \
    >"$LOG_FILE" 2>&1 &
  pid=$!
  echo "$pid" >"$PID_FILE"
  if ! veritas_wait_for_http "http://$HOST:$PORT/api/system/health" "$PY_BIN" 50; then
    echo "Error: Backend failed health check on http://$HOST:$PORT/api/system/health (see $LOG_FILE)." >&2
    veritas_stop_pid_file "Backend" "$PID_FILE" >/dev/null 2>&1 || true
    exit 1
  fi
  echo "Backend: started on http://$HOST:$PORT (PID $pid, log: $LOG_FILE)"
else
  exec "$UVICORN_BIN" backend.main:app --host "$HOST" --port "$PORT" --reload
fi
