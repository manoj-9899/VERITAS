"""Entry point for running a single standalone VERITAS validator HTTP process."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import sys
from urllib.parse import urlparse

import uvicorn

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ledger.keystore import load_genesis_config  # noqa: E402
from ledger.validator_app import create_validator_app  # noqa: E402


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run an independent VERITAS ML-DSA-65 ledger validator process."
    )
    parser.add_argument(
        "--validator-id",
        required=True,
        help="Configured validator ID (e.g., validator-1 .. validator-4).",
    )
    parser.add_argument(
        "--validators-dir",
        type=Path,
        default=Path(os.getenv("VERITAS_VALIDATORS_DIR", str(REPO_ROOT / "storage" / "validators"))),
        help="Root directory holding per-validator subdirectories and genesis_config.json.",
    )
    parser.add_argument(
        "--genesis-config",
        type=Path,
        default=None,
        help="Optional explicit path to genesis_config.json (defaults to <validators-dir>/genesis_config.json).",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Bind host (defaults strictly to 127.0.0.1).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=None,
        help="Optional listen port override (defaults to port configured in genesis_config.json).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    validators_dir = args.validators_dir.resolve()
    genesis_path = (args.genesis_config or (validators_dir / "genesis_config.json")).resolve()
    validator_dir = (validators_dir / args.validator_id).resolve()

    genesis = load_genesis_config(genesis_path)
    entry = genesis.get_validator(args.validator_id)
    if entry is None:
        raise SystemExit(
            f"Error: validator_id {args.validator_id!r} not found in {genesis_path}"
        )

    parsed_url = urlparse(entry.endpoint_url)
    listen_port = args.port if args.port is not None else (parsed_url.port or 8101)
    app = create_validator_app(
        validator_id=args.validator_id,
        validator_dir=validator_dir,
        genesis_config_path=genesis_path,
    )
    uvicorn.run(app, host=args.host, port=listen_port, log_level="info")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
