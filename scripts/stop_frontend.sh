#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$REPO_ROOT/scripts/_common.sh"

RUNTIME_DIR="$(veritas_runtime_dir)"
veritas_stop_pid_file "Frontend" "$RUNTIME_DIR/frontend.pid"
