#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

if [ ! -x ".venv/bin/python" ]; then
  echo "Error: .venv/bin/python not found. Run from repo root with the configured .venv." >&2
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

start_one() {
  local vid="$1"
  local port="${PORTS[$vid]}"
  local vdir="$VALIDATORS_DIR/$vid"
  local log_dir="$vdir/logs"
  local pid_file="$vdir/validator.pid"
  local log_file="$log_dir/validator.log"

  mkdir -p "$log_dir"
  if [ -f "$pid_file" ]; then
    local existing_pid
    existing_pid="$(cat "$pid_file")"
    if [ -n "$existing_pid" ] && kill -0 "$existing_pid" 2>/dev/null; then
      echo "$vid already running (PID $existing_pid on 127.0.0.1:$port)."
      return 0
    fi
    rm -f "$pid_file"
  fi

  nohup .venv/bin/python -m ledger.node_server \
    --validator-id "$vid" \
    --validators-dir "$VALIDATORS_DIR" \
    --genesis-config "$GENESIS_CONFIG" \
    --host 127.0.0.1 \
    --port "$port" \
    >"$log_file" 2>&1 &
  local pid=$!
  echo "$pid" >"$pid_file"
  echo "Started $vid on 127.0.0.1:$port (PID $pid, log: $log_file)"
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
