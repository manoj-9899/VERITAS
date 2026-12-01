#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

echo "[1/5] Checking Python virtual environment (.venv)..."
if [ ! -x ".venv/bin/python" ]; then
  if command -v uv >/dev/null 2>&1; then
    uv venv --python 3.12 .venv
    uv pip install --python .venv/bin/python -r requirements.txt
  elif command -v python3.12 >/dev/null 2>&1; then
    python3.12 -m venv .venv
    .venv/bin/pip install -r requirements.txt
  else
    echo "Error: Neither .venv nor python3.12/uv found." >&2
    exit 1
  fi
else
  echo "  .venv already present: $(.venv/bin/python --version)"
fi

echo "[2/5] Verifying Python cryptography, PySide6, watermarking & FastAPI stack..."
if ! .venv/bin/python -c "
import fastapi, uvicorn, sqlalchemy, pydantic, cryptography, argon2, pymupdf, cv2, numpy, PySide6, oqs
assert 'ML-KEM-768' in oqs.get_enabled_kem_mechanisms()
assert 'ML-DSA-65' in oqs.get_enabled_sig_mechanisms()
" 2>/dev/null; then
  echo "  Missing Python packages; installing from requirements.txt..."
  if command -v uv >/dev/null 2>&1; then
    uv pip install --python .venv/bin/python -r requirements.txt
  elif [ -x ".venv/bin/pip" ]; then
    .venv/bin/pip install -r requirements.txt
  else
    echo "Error: Unable to auto-install packages (neither uv nor .venv/bin/pip found)." >&2
    exit 1
  fi
fi
echo "  Python & liboqs (ML-KEM-768 + ML-DSA-65) verified."

echo "[3/5] Preparing frontend dependencies (frontend/node_modules)..."
if ! command -v npm >/dev/null 2>&1; then
  echo "Error: npm not found. Install Node.js 20+ before running frontend setup." >&2
  exit 1
fi
if [ ! -d "frontend/node_modules" ]; then
  npm --prefix frontend install
else
  echo "  frontend/node_modules already installed."
fi

echo "[4/5] Ensuring non-destructive .env defaults..."
if [ ! -f ".env" ] && [ -f ".env.example" ]; then
  cp .env.example .env
  echo "  Created .env from .env.example"
fi
if [ ! -f "frontend/.env" ] && [ -f "frontend/.env.example" ]; then
  cp frontend/.env.example frontend/.env
  echo "  Created frontend/.env from frontend/.env.example"
fi

echo "[5/5] Checking 4-validator cluster initialization..."
VALIDATORS_DIR="${VERITAS_VALIDATORS_DIR:-$REPO_ROOT/storage/validators}"
GENESIS_CONFIG="${VERITAS_GENESIS_CONFIG_PATH:-$VALIDATORS_DIR/genesis_config.json}"
if [ -f "$GENESIS_CONFIG" ]; then
  echo "  Existing genesis configuration preserved at $GENESIS_CONFIG"
else
  ./scripts/init_validators.sh
fi

echo "Setup complete. Run ./scripts/start_all.sh to launch all local services."
