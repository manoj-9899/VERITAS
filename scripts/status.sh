#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"
source "$REPO_ROOT/scripts/_common.sh"

PY_BIN="$REPO_ROOT/.venv/bin/python"
RUNTIME_DIR="$(veritas_runtime_dir)"
VALIDATORS_DIR="${VERITAS_VALIDATORS_DIR:-$REPO_ROOT/storage/validators}"

echo "================ VERITAS SERVICE STATUS ================"
for service_pair in \
  "Backend|127.0.0.1:8000|http://127.0.0.1:8000/api/system/health|$RUNTIME_DIR/backend.pid" \
  "Frontend|127.0.0.1:5173|http://127.0.0.1:5173|$RUNTIME_DIR/frontend.pid"; do
  IFS="|" read -r name addr url pid_file <<<"$service_pair"
  pid_state="untracked/stopped"
  if veritas_pid_running "$pid_file"; then
    pid_state="PID $(tr -d '[:space:]' <"$pid_file")"
  fi
  http_state="offline"
  if [ -x "$PY_BIN" ] && "$PY_BIN" -c "
import sys, urllib.request
with urllib.request.urlopen(sys.argv[1], timeout=1.0) as r:
    sys.exit(0 if 200 <= r.status < 400 else 1)
" "$url" 2>/dev/null; then
    http_state="healthy"
  fi
  printf "%-14s %-16s %-18s %s\n" "$name" "$addr" "[$pid_state]" "$http_state"
done

declare -A PORTS=(
  ["validator-1"]=8101
  ["validator-2"]=8102
  ["validator-3"]=8103
  ["validator-4"]=8104
)

for vid in validator-1 validator-2 validator-3 validator-4; do
  port="${PORTS[$vid]}"
  pid_file="$VALIDATORS_DIR/$vid/validator.pid"
  pid_state="stopped"
  if veritas_pid_running "$pid_file"; then
    pid_state="PID $(tr -d '[:space:]' <"$pid_file")"
  fi
  health_summary="offline"
  if [ -x "$PY_BIN" ]; then
    health_summary="$("$PY_BIN" -c "
import json, sys, urllib.request
try:
    with urllib.request.urlopen(sys.argv[1], timeout=1.0) as r:
        data = json.loads(r.read().decode('utf-8'))
        print(f\"healthy height={data.get('height')} fp={str(data.get('key_fingerprint',''))[:12]}...\")
except Exception:
    print('offline')
" "http://127.0.0.1:$port/health")"
  fi
  printf "%-14s %-16s %-18s %s\n" "$vid" "127.0.0.1:$port" "[$pid_state]" "$health_summary"
done
echo "========================================================"
