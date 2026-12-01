#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"
source "$REPO_ROOT/scripts/_common.sh"

PY_BIN="$REPO_ROOT/.venv/bin/python"
if [ ! -x "$PY_BIN" ]; then
  echo "Error: .venv/bin/python not found. Run ./scripts/setup.sh first." >&2
  exit 1
fi

VALIDATORS_DIR="${VERITAS_VALIDATORS_DIR:-$REPO_ROOT/storage/validators}"
GENESIS_CONFIG="${VERITAS_GENESIS_CONFIG_PATH:-$VALIDATORS_DIR/genesis_config.json}"

if [ ! -f "$GENESIS_CONFIG" ]; then
  echo "Error: $GENESIS_CONFIG not found. Run ./scripts/init_validators.sh first." >&2
  exit 1
fi

declare -A PORTS=(
  ["validator-1"]=8101
  ["validator-2"]=8102
  ["validator-3"]=8103
  ["validator-4"]=8104
)

STARTED_HERE=()

cleanup_partial() {
  if [ "${#STARTED_HERE[@]}" -gt 0 ]; then
    echo "Cleaning up partially started validators: ${STARTED_HERE[*]}" >&2
    for vid in "${STARTED_HERE[@]}"; do
      veritas_stop_pid_file "$vid" "$VALIDATORS_DIR/$vid/validator.pid" >/dev/null 2>&1 || true
    done
  fi
}

trap cleanup_partial ERR

start_one() {
  local vid="$1"
  if [ -z "${PORTS[$vid]+x}" ]; then
    echo "Error: Unknown validator '$vid'. Expected validator-1..validator-4." >&2
    exit 1
  fi
  local port="${PORTS[$vid]}"
  local vdir="$VALIDATORS_DIR/$vid"
  local log_dir="$vdir/logs"
  local pid_file="$vdir/validator.pid"
  local log_file="$log_dir/validator.log"

  mkdir -p "$log_dir"
  if veritas_pid_running "$pid_file"; then
    local existing_pid
    existing_pid="$(tr -d '[:space:]' <"$pid_file")"
    echo "$vid: already running (PID $existing_pid on 127.0.0.1:$port)."
    return 0
  fi
  rm -f "$pid_file"

  if veritas_port_in_use "127.0.0.1" "$port" "$PY_BIN"; then
    echo "Error: Port 127.0.0.1:$port required for $vid is already occupied by another process." >&2
    exit 1
  fi

  nohup "$PY_BIN" -m ledger.node_server \
    --validator-id "$vid" \
    --validators-dir "$VALIDATORS_DIR" \
    --genesis-config "$GENESIS_CONFIG" \
    --host 127.0.0.1 \
    --port "$port" \
    >"$log_file" 2>&1 &
  local pid=$!
  echo "$pid" >"$pid_file"
  STARTED_HERE+=("$vid")

  if ! veritas_wait_for_http "http://127.0.0.1:$port/health" "$PY_BIN" 40; then
    echo "Error: $vid failed health check on 127.0.0.1:$port (see $log_file)." >&2
    tail -n 20 "$log_file" >&2 || true
    exit 1
  fi
  echo "$vid: started on 127.0.0.1:$port (PID $pid, log: $log_file)"
}

if [ "$#" -gt 0 ]; then
  for vid in "$@"; do
    start_one "$vid"
  done
else
  for vid in validator-1 validator-2 validator-3 validator-4; do
    start_one "$vid"
  done
fi

trap - ERR
