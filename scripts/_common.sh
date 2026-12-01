#!/usr/bin/env bash
# Shared port, PID, and HTTP health helpers for VERITAS operational scripts.

veritas_repo_root() {
  cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd
}

veritas_runtime_dir() {
  local root
  root="$(veritas_repo_root)"
  echo "${VERITAS_RUNTIME_DIR:-$root/storage/runtime}"
}

veritas_pid_running() {
  local pid_file="$1"
  if [ ! -f "$pid_file" ]; then
    return 1
  fi
  local pid
  pid="$(tr -d '[:space:]' <"$pid_file" 2>/dev/null || true)"
  if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
    return 0
  fi
  return 1
}

veritas_port_in_use() {
  local host="$1"
  local port="$2"
  local py_bin="$3"
  "$py_bin" -c "
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(0.3)
try:
    s.connect((sys.argv[1], int(sys.argv[2])))
    sys.exit(0)
except OSError:
    sys.exit(1)
finally:
    s.close()
" "$host" "$port"
}

veritas_wait_for_http() {
  local url="$1"
  local py_bin="$2"
  local max_tries="${3:-50}"
  "$py_bin" -c "
import sys, time, urllib.request
url, max_tries = sys.argv[1], int(sys.argv[2])
for _ in range(max_tries):
    try:
        with urllib.request.urlopen(url, timeout=1.0) as resp:
            if 200 <= resp.status < 400:
                sys.exit(0)
    except Exception:
        time.sleep(0.15)
sys.exit(1)
" "$url" "$max_tries"
}

veritas_stop_pid_file() {
  local name="$1"
  local pid_file="$2"
  if [ ! -f "$pid_file" ]; then
    echo "$name: not running (no managed PID file)."
    return 0
  fi
  local pid
  pid="$(tr -d '[:space:]' <"$pid_file" 2>/dev/null || true)"
  if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
    kill "$pid" 2>/dev/null || true
    for _ in $(seq 1 30); do
      if ! kill -0 "$pid" 2>/dev/null; then
        break
      fi
      sleep 0.1
    done
    if kill -0 "$pid" 2>/dev/null; then
      kill -9 "$pid" 2>/dev/null || true
    fi
    echo "$name: stopped (PID $pid)."
  else
    echo "$name: stale PID file cleaned (PID ${pid:-unknown} not active)."
  fi
  rm -f "$pid_file"
}
