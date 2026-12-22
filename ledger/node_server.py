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
from ledger.tls import ValidatorMTLSConfig  # noqa: E402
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
    parser.add_argument(
        "--mtls-enabled",
        action="store_true",
        default=os.getenv("VERITAS_VALIDATOR_MTLS_ENABLED", "").strip().lower() in {"1", "true", "yes", "on"},
        help="Enforce mutual TLS (mTLS) client certificate verification for validator endpoints.",
    )
    parser.add_argument(
        "--tls-ca-cert",
        type=Path,
        default=Path(os.getenv("VERITAS_VALIDATOR_MTLS_CA_CERT")) if os.getenv("VERITAS_VALIDATOR_MTLS_CA_CERT") else None,
        help="CA certificate PEM path used to verify backend coordinator client certificates.",
    )
    parser.add_argument(
        "--tls-cert",
        type=Path,
        default=Path(os.getenv("VERITAS_VALIDATOR_MTLS_CERT")) if os.getenv("VERITAS_VALIDATOR_MTLS_CERT") else None,
        help="Validator server certificate PEM path.",
    )
    parser.add_argument(
        "--tls-key",
        type=Path,
        default=Path(os.getenv("VERITAS_VALIDATOR_MTLS_KEY")) if os.getenv("VERITAS_VALIDATOR_MTLS_KEY") else None,
        help="Validator server private key PEM path.",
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
    mtls_enabled = bool(args.mtls_enabled or parsed_url.scheme.lower() == "https")
    uvicorn_ssl_kwargs: dict[str, object] = {}
    if mtls_enabled:
        default_tls_dir = validators_dir / "tls"
        ca_path = args.tls_ca_cert or (default_tls_dir / "ca_cert.pem")
        cert_path = args.tls_cert or (default_tls_dir / args.validator_id / "validator_cert.pem")
        key_path = args.tls_key or (default_tls_dir / args.validator_id / "validator_key.pem")
        mtls_cfg = ValidatorMTLSConfig(
            enabled=True,
            ca_cert_path=ca_path,
            cert_path=cert_path,
            key_path=key_path,
        )
        uvicorn_ssl_kwargs = mtls_cfg.build_uvicorn_ssl_kwargs()

    app = create_validator_app(
        validator_id=args.validator_id,
        validator_dir=validator_dir,
        genesis_config_path=genesis_path,
    )
    uvicorn.run(app, host=args.host, port=listen_port, log_level="info", **uvicorn_ssl_kwargs)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
