"""Validator and registry-authority ML-DSA-65 key management with restrictive permissions."""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
from typing import Any
import uuid

from crypto_engine.exceptions import CryptoError
from crypto_engine.hashing import public_key_fingerprint
from crypto_engine.signatures import (
    PUBLIC_KEY_BYTES,
    SECRET_KEY_BYTES,
    SIGNATURE_ALGORITHM,
    SigningKeyPair,
    generate_signing_keypair,
    sign_bytes,
    verify_bytes,
)
from ledger.exceptions import ValidatorIdentityError
from shared.ledger import (
    GenesisConfig,
    GenesisValidatorEntry,
    LedgerValidationError,
    RegistryAuthorityPublic,
)
from shared.provenance import normalize_utc_timestamp

PRIVATE_KEY_FILENAME = "validator_private.json"
PUBLIC_KEY_FILENAME = "validator_public.json"
AUTHORITY_PRIVATE_FILENAME = "registry_authority_private.json"
AUTHORITY_PUBLIC_FILENAME = "registry_authority_public.json"
_KEYPAIR_SELFTEST_DOMAIN = "VERITAS-KEYPAIR-SELFTEST-v1"


@dataclass(frozen=True)
class ValidatorIdentity:
    """In-memory validator signing identity (secret_key excluded from repr)."""

    validator_id: str
    endpoint_url: str
    keypair: SigningKeyPair
    key_fingerprint: str

    def __repr__(self) -> str:
        return (
            f"ValidatorIdentity(validator_id={self.validator_id!r}, "
            f"key_fingerprint={self.key_fingerprint[:16]!r})"
        )


@dataclass(frozen=True)
class RegistryAuthorityIdentity:
    """In-memory registry authority signing identity kept separate from validators and backend DB."""

    authority_id: str
    keypair: SigningKeyPair
    key_fingerprint: str

    def __repr__(self) -> str:
        return (
            f"RegistryAuthorityIdentity(authority_id={self.authority_id!r}, "
            f"key_fingerprint={self.key_fingerprint[:16]!r})"
        )


def _atomic_write_json(path: Path, payload: dict[str, Any], *, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    tmp = path.parent / f".tmp-{uuid.uuid4().hex}.json"
    encoded = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        with os.fdopen(fd, "wb") as handle:
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        try:
            os.chmod(path, mode)
        except OSError:
            pass
    except Exception:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass
        raise


def _decode_key(b64_text: Any, expected_len: int, field_name: str) -> bytes:
    if not isinstance(b64_text, str) or not b64_text.strip():
        raise ValidatorIdentityError(f"Key field '{field_name}' must be non-empty base64.")
    try:
        raw = base64.b64decode(b64_text.encode("ascii"), validate=True)
    except Exception as exc:
        raise ValidatorIdentityError(f"Key field '{field_name}' is not valid base64.") from exc
    if len(raw) != expected_len:
        raise ValidatorIdentityError(
            f"Key field '{field_name}' expected {expected_len} bytes, got {len(raw)}."
        )
    return raw


def _verify_keypair_consistency(keypair: SigningKeyPair, label: str) -> None:
    probe = f"probe:{label}".encode("utf-8")
    try:
        sig = sign_bytes(keypair.secret_key, probe, domain=_KEYPAIR_SELFTEST_DOMAIN)
        if not verify_bytes(keypair.public_key, probe, sig, domain=_KEYPAIR_SELFTEST_DOMAIN):
            raise ValidatorIdentityError(
                f"Public and private keys for {label} do not form a valid ML-DSA-65 pair."
            )
    except CryptoError as exc:
        raise ValidatorIdentityError(f"Keypair verification failed for {label}: {exc}") from exc


def generate_and_save_validator_identity(
    key_dir: Path,
    *,
    validator_id: str,
    endpoint_url: str,
    overwrite: bool = False,
) -> tuple[ValidatorIdentity, GenesisValidatorEntry]:
    """Generate an independent ML-DSA-65 key pair for a validator node with 0700/0600 modes."""
    priv_path = key_dir / PRIVATE_KEY_FILENAME
    pub_path = key_dir / PUBLIC_KEY_FILENAME
    if not overwrite and (priv_path.exists() or pub_path.exists()):
        raise ValidatorIdentityError(
            f"Validator key files already exist in {key_dir}; refusing silent overwrite."
        )

    key_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(key_dir, 0o700)
    except OSError:
        pass

    kp = generate_signing_keypair()
    fp = public_key_fingerprint(kp.public_key)
    pub_b64 = base64.b64encode(kp.public_key).decode("ascii")
    sk_b64 = base64.b64encode(kp.secret_key).decode("ascii")
    created_at = normalize_utc_timestamp()

    public_entry = GenesisValidatorEntry(
        validator_id=validator_id,
        dsa_algorithm=SIGNATURE_ALGORITHM,
        dsa_public_key_b64=pub_b64,
        dsa_key_fingerprint=fp,
        endpoint_url=endpoint_url,
    )
    private_doc = {
        "validator_id": validator_id,
        "endpoint_url": public_entry.endpoint_url,
        "dsa_algorithm": SIGNATURE_ALGORITHM,
        "dsa_public_key_b64": pub_b64,
        "dsa_secret_key_b64": sk_b64,
        "dsa_key_fingerprint": fp,
        "created_at": created_at,
    }
    _atomic_write_json(priv_path, private_doc, mode=0o600)
    _atomic_write_json(pub_path, public_entry.to_dict(), mode=0o600)
    return ValidatorIdentity(
        validator_id=validator_id,
        endpoint_url=public_entry.endpoint_url,
        keypair=kp,
        key_fingerprint=fp,
    ), public_entry


def load_validator_identity(
    key_dir: Path,
    genesis_config: GenesisConfig,
    *,
    expected_validator_id: str | None = None,
) -> ValidatorIdentity:
    """Load and verify a validator private identity strictly against trusted genesis configuration."""
    priv_path = key_dir / PRIVATE_KEY_FILENAME
    if not priv_path.is_file():
        raise ValidatorIdentityError(
            f"Validator private key file missing at {priv_path}. Run scripts/init_validators.sh first; refusing silent regeneration."
        )
    try:
        raw = json.loads(priv_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValidatorIdentityError(f"Failed to read validator private key {priv_path}: {exc}") from exc

    required = {
        "validator_id",
        "endpoint_url",
        "dsa_algorithm",
        "dsa_public_key_b64",
        "dsa_secret_key_b64",
        "dsa_key_fingerprint",
        "created_at",
    }
    if not isinstance(raw, dict) or set(raw.keys()) != required:
        raise ValidatorIdentityError(f"Malformed validator key structure in {priv_path}.")

    vid = str(raw["validator_id"])
    if expected_validator_id is not None and vid != expected_validator_id:
        raise ValidatorIdentityError(
            f"Keystore belongs to validator {vid!r}, expected {expected_validator_id!r}."
        )
    if raw["dsa_algorithm"] != SIGNATURE_ALGORITHM:
        raise ValidatorIdentityError(
            f"Unsupported validator key algorithm {raw['dsa_algorithm']!r}."
        )

    pub_bytes = _decode_key(raw["dsa_public_key_b64"], PUBLIC_KEY_BYTES, "dsa_public_key_b64")
    sec_bytes = _decode_key(raw["dsa_secret_key_b64"], SECRET_KEY_BYTES, "dsa_secret_key_b64")
    actual_fp = public_key_fingerprint(pub_bytes)
    if raw["dsa_key_fingerprint"] != actual_fp:
        raise ValidatorIdentityError(
            f"Validator {vid} stored fingerprint does not match its public key."
        )

    genesis_entry = genesis_config.get_validator(vid)
    if genesis_entry is None:
        raise ValidatorIdentityError(
            f"Validator {vid!r} is not listed in trusted genesis configuration."
        )
    if genesis_entry.dsa_key_fingerprint != actual_fp or genesis_entry.dsa_public_key_bytes != pub_bytes:
        raise ValidatorIdentityError(
            f"Validator {vid} local keypair does not match trusted genesis public key/fingerprint."
        )

    kp = SigningKeyPair(public_key=pub_bytes, secret_key=sec_bytes, algorithm=SIGNATURE_ALGORITHM)
    _verify_keypair_consistency(kp, vid)

    return ValidatorIdentity(
        validator_id=vid,
        endpoint_url=genesis_entry.endpoint_url,
        keypair=kp,
        key_fingerprint=actual_fp,
    )


def generate_and_save_registry_authority(
    authority_dir: Path,
    *,
    authority_id: str = "veritas-registry-authority-v1",
    overwrite: bool = False,
) -> tuple[RegistryAuthorityIdentity, RegistryAuthorityPublic]:
    """Generate and persist the ML-DSA-65 registry authority signing identity (0700/0600)."""
    priv_path = authority_dir / AUTHORITY_PRIVATE_FILENAME
    pub_path = authority_dir / AUTHORITY_PUBLIC_FILENAME
    if not overwrite and (priv_path.exists() or pub_path.exists()):
        raise ValidatorIdentityError(
            f"Registry authority key already exists in {authority_dir}; refusing silent overwrite."
        )

    authority_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(authority_dir, 0o700)
    except OSError:
        pass

    kp = generate_signing_keypair()
    fp = public_key_fingerprint(kp.public_key)
    pub_b64 = base64.b64encode(kp.public_key).decode("ascii")
    sk_b64 = base64.b64encode(kp.secret_key).decode("ascii")

    public_entry = RegistryAuthorityPublic(
        authority_id=authority_id,
        dsa_algorithm=SIGNATURE_ALGORITHM,
        dsa_public_key_b64=pub_b64,
        dsa_key_fingerprint=fp,
    )
    private_doc = {
        "authority_id": authority_id,
        "dsa_algorithm": SIGNATURE_ALGORITHM,
        "dsa_public_key_b64": pub_b64,
        "dsa_secret_key_b64": sk_b64,
        "dsa_key_fingerprint": fp,
        "created_at": normalize_utc_timestamp(),
    }
    _atomic_write_json(priv_path, private_doc, mode=0o600)
    _atomic_write_json(pub_path, public_entry.to_dict(), mode=0o600)
    return RegistryAuthorityIdentity(
        authority_id=authority_id,
        keypair=kp,
        key_fingerprint=fp,
    ), public_entry


def load_registry_authority_identity(
    authority_dir: Path,
    genesis_config: GenesisConfig | None = None,
) -> RegistryAuthorityIdentity:
    """Load registry authority signing keypair and verify optional match against genesis config."""
    priv_path = authority_dir / AUTHORITY_PRIVATE_FILENAME
    if not priv_path.is_file():
        raise ValidatorIdentityError(
            f"Registry authority private key missing at {priv_path}. Run scripts/init_validators.sh first."
        )
    try:
        raw = json.loads(priv_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValidatorIdentityError(f"Failed to read registry authority key: {exc}") from exc

    required = {
        "authority_id",
        "dsa_algorithm",
        "dsa_public_key_b64",
        "dsa_secret_key_b64",
        "dsa_key_fingerprint",
        "created_at",
    }
    if not isinstance(raw, dict) or set(raw.keys()) != required:
        raise ValidatorIdentityError("Malformed registry authority private key JSON.")

    pub_bytes = _decode_key(raw["dsa_public_key_b64"], PUBLIC_KEY_BYTES, "dsa_public_key_b64")
    sec_bytes = _decode_key(raw["dsa_secret_key_b64"], SECRET_KEY_BYTES, "dsa_secret_key_b64")
    fp = public_key_fingerprint(pub_bytes)
    if raw["dsa_key_fingerprint"] != fp:
        raise ValidatorIdentityError("Registry authority fingerprint mismatch.")
    if genesis_config is not None:
        if (
            genesis_config.registry_authority.authority_id != raw["authority_id"]
            or genesis_config.registry_authority.dsa_key_fingerprint != fp
        ):
            raise ValidatorIdentityError(
                "Loaded registry authority key does not match trusted genesis configuration."
            )

    kp = SigningKeyPair(public_key=pub_bytes, secret_key=sec_bytes, algorithm=SIGNATURE_ALGORITHM)
    _verify_keypair_consistency(kp, str(raw["authority_id"]))
    return RegistryAuthorityIdentity(
        authority_id=str(raw["authority_id"]),
        keypair=kp,
        key_fingerprint=fp,
    )


def save_genesis_config(path: Path, genesis_config: GenesisConfig, *, overwrite: bool = False) -> Path:
    """Persist validated GenesisConfig atomically to disk."""
    if path.exists() and not overwrite:
        raise ValidatorIdentityError(
            f"Genesis config already exists at {path}; refusing silent overwrite."
        )
    _atomic_write_json(path, genesis_config.to_dict(), mode=0o644)
    return path


def load_genesis_config(path: Path) -> GenesisConfig:
    """Load and strictly verify trusted GenesisConfig from JSON file."""
    if not path.is_file():
        raise ValidatorIdentityError(
            f"Trusted genesis configuration missing at {path}. Run scripts/init_validators.sh first."
        )
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return GenesisConfig.from_dict(raw)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, LedgerValidationError) as exc:
        raise ValidatorIdentityError(f"Invalid genesis configuration at {path}: {exc}") from exc
