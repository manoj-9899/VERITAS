#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"
source "$REPO_ROOT/scripts/_common.sh"

VALIDATORS_DIR="${VERITAS_VALIDATORS_DIR:-$REPO_ROOT/storage/validators}"
GENESIS_CONFIG="${VERITAS_GENESIS_CONFIG_PATH:-$VALIDATORS_DIR/genesis_config.json}"

if [ ! -f "$GENESIS_CONFIG" ]; then
  echo "Initializing 4 validator identities and genesis configuration..."
  ./scripts/init_validators.sh
fi

rollback_on_error() {
  echo "Startup interrupted; rolling back partially started VERITAS services..." >&2
  ./scripts/stop_frontend.sh >/dev/null 2>&1 || true
  ./scripts/stop_backend.sh >/dev/null 2>&1 || true
  ./scripts/stop_validators.sh >/dev/null 2>&1 || true
}
trap rollback_on_error ERR

./scripts/start_validators.sh
./scripts/start_backend.sh --daemon
./scripts/start_frontend.sh --daemon

trap - ERR

echo ""
echo "VERITAS local stack is online (127.0.0.1 only):"
echo "  Frontend Console : http://127.0.0.1:5173"
echo "  Investigator UI  : http://127.0.0.1:5173/investigations"
echo "  Backend API/Docs : http://127.0.0.1:8000/docs"
echo "  Run ./scripts/status.sh for health telemetry, or ./scripts/stop_all.sh to stop."
