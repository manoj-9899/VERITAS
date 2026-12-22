"""Trusted cluster initializer generating 4 independent validators, registry key, and genesis DBs."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ledger.exceptions import ValidatorIdentityError  # noqa: E402
from ledger.keystore import (  # noqa: E402
    generate_and_save_registry_authority,
    generate_and_save_validator_identity,
    save_genesis_config,
)
from ledger.storage import ValidatorLedgerStore  # noqa: E402
from ledger.tls import generate_cluster_mtls_pki  # noqa: E402
from shared.ledger import (  # noqa: E402
    GenesisConfig,
    GenesisValidatorEntry,
    create_genesis_config,
)

DEFAULT_VALIDATOR_IDS = ("validator-1", "validator-2", "validator-3", "validator-4")


def initialize_validator_cluster(
    *,
    validators_dir: Path,
    registry_authority_dir: Path,
    base_port: int = 8101,
    host: str = "127.0.0.1",
    overwrite: bool = False,
    enable_mtls: bool = False,
) -> GenesisConfig:
    """Initialize 4 independent validator identities, registry authority key, genesis JSON, and 4 DBs.

    Never overwrites existing validator identities or vote histories unless `overwrite=True`
    is explicitly passed as an administrative reset operation.
    """
    validators_dir = validators_dir.resolve()
    registry_authority_dir = registry_authority_dir.resolve()
    genesis_path = validators_dir / "genesis_config.json"

    if not overwrite:
        if genesis_path.exists():
            raise ValidatorIdentityError(
                f"Genesis config already exists at {genesis_path}; pass --force-reset to reinitialize."
            )
        for vid in DEFAULT_VALIDATOR_IDS:
            if (validators_dir / vid / "keys" / "validator_private.json").exists() or (
                validators_dir / vid / "ledger" / "validator.db"
            ).exists():
                raise ValidatorIdentityError(
                    f"Existing state found for {vid} in {validators_dir / vid}; refusing silent overwrite."
                )

    validators_dir.mkdir(parents=True, exist_ok=True)
    _, authority_public = generate_and_save_registry_authority(
        registry_authority_dir,
        overwrite=overwrite,
    )

    scheme = "https" if enable_mtls else "http"
    entries: list[GenesisValidatorEntry] = []
    for offset, vid in enumerate(DEFAULT_VALIDATOR_IDS):
        endpoint = f"{scheme}://{host}:{base_port + offset}"
        _, entry = generate_and_save_validator_identity(
            validators_dir / vid / "keys",
            validator_id=vid,
            endpoint_url=endpoint,
            overwrite=overwrite,
        )
        entries.append(entry)

    if enable_mtls:
        generate_cluster_mtls_pki(
            validators_dir / "tls",
            validator_ids=DEFAULT_VALIDATOR_IDS,
            host=host,
            overwrite=overwrite,
        )

    genesis = create_genesis_config(
        validators=entries,
        registry_authority=authority_public,
    )
    save_genesis_config(genesis_path, genesis, overwrite=overwrite)

    for entry in genesis.validators:
        store = ValidatorLedgerStore(
            validators_dir / entry.validator_id / "ledger" / "validator.db",
            genesis_config=genesis,
            validator_id=entry.validator_id,
        )
        store.initialize_fresh(overwrite=overwrite)
        store.verify_ready()

    return genesis


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Initialize VERITAS 4-validator independent ML-DSA-65 ledger nodes."
    )
    parser.add_argument(
        "--validators-dir",
        type=Path,
        default=Path(os.getenv("VERITAS_VALIDATORS_DIR", str(REPO_ROOT / "storage" / "validators"))),
    )
    parser.add_argument(
        "--registry-authority-dir",
        type=Path,
        default=Path(
            os.getenv(
                "VERITAS_REGISTRY_AUTHORITY_DIR",
                str(REPO_ROOT / "storage" / "registry_authority"),
            )
        ),
    )
    parser.add_argument("--base-port", type=int, default=8101)
    parser.add_argument("--force-reset", action="store_true")
    parser.add_argument("--enable-mtls", action="store_true")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    genesis = initialize_validator_cluster(
        validators_dir=args.validators_dir,
        registry_authority_dir=args.registry_authority_dir,
        base_port=args.base_port,
        overwrite=args.force_reset,
        enable_mtls=args.enable_mtls,
    )
    print(f"Initialized VERITAS genesis chain_id={genesis.chain_id} hash={genesis.genesis_block_hash}")
    print(f"Registry authority fingerprint: {genesis.registry_authority.dsa_key_fingerprint}")
    for entry in genesis.validators:
        print(
            f"  - {entry.validator_id}: endpoint={entry.endpoint_url} "
            f"fingerprint={entry.dsa_key_fingerprint}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
