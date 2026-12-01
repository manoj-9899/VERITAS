"""Argon2id + AES-256-GCM encrypted local key vault for ML-KEM-768 and ML-DSA-65."""

from __future__ import annotations

import base64
import binascii
import gc
import json
import os
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import argon2.low_level

from crypto_engine.exceptions import CryptoError
from crypto_engine.hashing import public_key_fingerprint
from crypto_engine.kem import (
    KEM_ALGORITHM,
    PUBLIC_KEY_BYTES as KEM_PK_BYTES,
    SECRET_KEY_BYTES as KEM_SK_BYTES,
    KEMKeyPair,
    generate_kem_keypair,
)
from crypto_engine.key_derivation import hkdf_sha256
from crypto_engine.serialization import canonical_serialize
from crypto_engine.signatures import (
    PUBLIC_KEY_BYTES as DSA_PK_BYTES,
    SECRET_KEY_BYTES as DSA_SK_BYTES,
    SIGNATURE_ALGORITHM,
    SigningKeyPair,
    generate_signing_keypair,
    sign_payload,
    verify_payload,
)
from crypto_engine.symmetric import (
    SYMMETRIC_ALGORITHM,
    decrypt_aes_gcm,
    encrypt_aes_gcm,
)
from desktop.app.config import DesktopConfig
from desktop.app.exceptions import (
    InvalidPassphraseError,
    VaultAlreadyExistsError,
    VaultCorruptedError,
    VaultError,
    VaultLockedError,
    VaultNotFoundError,
)

VAULT_FORMAT_VERSION = "veritas-vault-v1"
PUBLIC_IDENTITY_VERSION = "veritas-identity-v1"
IDENTITY_BINDING_VERSION = "veritas-binding-v1"
IDENTITY_BINDING_DOMAIN = "VERITAS-RECIPIENT-BINDING-v1"
KDF_ALGORITHM = "Argon2id"
KDF_SALT_BYTES = 16
MIN_PASSPHRASE_LENGTH = 8
VAULT_HKDF_INFO = b"VERITAS-VAULT-MASTER-KEY-v1"

DEFAULT_ARGON2_TIME_COST = 3
DEFAULT_ARGON2_MEMORY_COST_KIB = 65536  # 64 MiB
DEFAULT_ARGON2_PARALLELISM = 2
DEFAULT_ARGON2_VERSION = 19


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _b64_encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64_decode(value: Any, field_name: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise VaultCorruptedError(f"Vault field '{field_name}' must be non-empty base64.")
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error) as exc:
        raise VaultCorruptedError(
            f"Vault field '{field_name}' contains invalid base64."
        ) from exc


@dataclass(frozen=True)
class Argon2idParams:
    """Versioned Argon2id parameters stored publicly in the vault header."""

    time_cost: int = DEFAULT_ARGON2_TIME_COST
    memory_cost: int = DEFAULT_ARGON2_MEMORY_COST_KIB
    parallelism: int = DEFAULT_ARGON2_PARALLELISM
    version: int = DEFAULT_ARGON2_VERSION
    hash_len: int = 32

    def to_dict(self, salt_b64: str) -> dict[str, Any]:
        return {
            "version": self.version,
            "time_cost": self.time_cost,
            "memory_cost": self.memory_cost,
            "parallelism": self.parallelism,
            "hash_len": self.hash_len,
            "salt_b64": salt_b64,
        }


@dataclass(frozen=True)
class PublicIdentityMetadata:
    """Non-secret identity and public-key metadata safe to display while locked."""

    vault_version: str
    identity_id: str
    created_at: str
    kem_algorithm: str
    kem_public_key: bytes
    kem_key_fingerprint: str
    dsa_algorithm: str
    dsa_public_key: bytes
    dsa_key_fingerprint: str
    kdf_algorithm: str
    kdf_params: dict[str, Any]


@dataclass(frozen=True)
class UnlockedIdentity:
    """In-memory unlocked identity holding private keys only while vault is unlocked."""

    metadata: PublicIdentityMetadata
    kem_keypair: KEMKeyPair
    dsa_keypair: SigningKeyPair

    def __repr__(self) -> str:
        return (
            f"UnlockedIdentity(identity_id={self.metadata.identity_id!r}, "
            f"kem_fp={self.metadata.kem_key_fingerprint[:16]!r})"
        )


def _derive_vault_aes_key(
    passphrase: str,
    *,
    salt: bytes,
    params: Argon2idParams,
) -> bytes:
    """Derive a 256-bit AES-GCM vault encryption key using Argon2id + HKDF-SHA256."""
    if not isinstance(passphrase, str) or len(passphrase) == 0:
        raise InvalidPassphraseError("Passphrase cannot be empty.")

    raw_secret = bytearray(passphrase.encode("utf-8"))
    try:
        argon_bytes = argon2.low_level.hash_secret_raw(
            secret=bytes(raw_secret),
            salt=salt,
            time_cost=params.time_cost,
            memory_cost=params.memory_cost,
            parallelism=params.parallelism,
            hash_len=params.hash_len,
            type=argon2.low_level.Type.ID,
            version=params.version,
        )
        return hkdf_sha256(
            argon_bytes,
            salt=salt,
            info=VAULT_HKDF_INFO,
            length=32,
        )
    finally:
        for idx in range(len(raw_secret)):
            raw_secret[idx] = 0


def _build_vault_aad(
    *,
    vault_version: str,
    identity_id: str,
    created_at: str,
    kdf_algorithm: str,
    kdf_params_dict: dict[str, Any],
    kem_algorithm: str,
    kem_public_key_b64: str,
    kem_key_fingerprint: str,
    dsa_algorithm: str,
    dsa_public_key_b64: str,
    dsa_key_fingerprint: str,
) -> dict[str, Any]:
    return {
        "version": vault_version,
        "identity_id": identity_id,
        "created_at": created_at,
        "kdf_algorithm": kdf_algorithm,
        "kdf_params": kdf_params_dict,
        "kem_algorithm": kem_algorithm,
        "kem_public_key_b64": kem_public_key_b64,
        "kem_key_fingerprint": kem_key_fingerprint,
        "dsa_algorithm": dsa_algorithm,
        "dsa_public_key_b64": dsa_public_key_b64,
        "dsa_key_fingerprint": dsa_key_fingerprint,
    }


def _atomic_write_restricted(target_path: Path, data: bytes) -> None:
    """Atomically write bytes with 0600 permissions so secrets are never world-readable."""
    parent = target_path.parent
    parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(parent, 0o700)
    except OSError:
        pass

    tmp_path = parent / f".tmp-{uuid.uuid4().hex}.vault"
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, target_path)
        try:
            os.chmod(target_path, 0o600)
        except OSError:
            pass
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


class KeyVaultManager:
    """Manages local PQC identity generation, encrypted vault persistence, and lock state."""

    def __init__(
        self,
        config: DesktopConfig | None = None,
        *,
        argon2_params: Argon2idParams | None = None,
    ) -> None:
        self.config = config or DesktopConfig()
        self.argon2_params = argon2_params or Argon2idParams()
        self._unlocked_identity: UnlockedIdentity | None = None

    @property
    def vault_path(self) -> Path:
        return self.config.vault_path

    def vault_exists(self) -> bool:
        return self.vault_path.is_file()

    def is_unlocked(self) -> bool:
        return self._unlocked_identity is not None

    def get_unlocked_identity(self) -> UnlockedIdentity:
        """Return active unlocked identity or raise VaultLockedError."""
        if self._unlocked_identity is None:
            raise VaultLockedError("Key vault is locked. Unlock it with your passphrase first.")
        return self._unlocked_identity

    def lock(self) -> None:
        """Lock the vault and release in-memory references to private key material.

        Note: Python's immutable `bytes` objects cannot be deterministically wiped
        in RAM; clearing references and triggering GC minimizes retention window.
        """
        self._unlocked_identity = None
        gc.collect()

    @staticmethod
    def _validate_new_passphrase(passphrase: str) -> None:
        if not isinstance(passphrase, str) or len(passphrase) < MIN_PASSPHRASE_LENGTH:
            raise InvalidPassphraseError(
                f"Passphrase must be at least {MIN_PASSPHRASE_LENGTH} characters long."
            )

    def _read_and_validate_vault_document(self) -> tuple[dict[str, Any], PublicIdentityMetadata]:
        if not self.vault_exists():
            raise VaultNotFoundError("No local identity vault exists yet.")

        try:
            raw_text = self.vault_path.read_text(encoding="utf-8")
            doc = json.loads(raw_text)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise VaultCorruptedError("Vault file is unreadable or not valid JSON.") from exc

        if not isinstance(doc, dict):
            raise VaultCorruptedError("Vault root must be a JSON object.")

        if doc.get("version") != VAULT_FORMAT_VERSION:
            raise VaultCorruptedError(
                f"Unsupported vault format version: {doc.get('version')!r}."
            )
        if doc.get("cipher_algorithm") != SYMMETRIC_ALGORITHM:
            raise VaultCorruptedError("Unsupported vault encryption algorithm.")
        if doc.get("kdf_algorithm") != KDF_ALGORITHM:
            raise VaultCorruptedError("Unsupported vault KDF algorithm.")

        kdf_params = doc.get("kdf_params")
        if not isinstance(kdf_params, dict):
            raise VaultCorruptedError("Vault missing kdf_params metadata.")

        for int_field in ("version", "time_cost", "memory_cost", "parallelism", "hash_len"):
            val = kdf_params.get(int_field)
            if not isinstance(val, int) or val <= 0:
                raise VaultCorruptedError(f"Invalid vault kdf_params.{int_field}.")

        _b64_decode(kdf_params.get("salt_b64"), "kdf_params.salt_b64")

        kem_alg = doc.get("kem_algorithm")
        dsa_alg = doc.get("dsa_algorithm")
        if kem_alg != KEM_ALGORITHM or dsa_alg != SIGNATURE_ALGORITHM:
            raise VaultCorruptedError("Vault contains unsupported PQC algorithm identifiers.")

        kem_pk = _b64_decode(doc.get("kem_public_key_b64"), "kem_public_key_b64")
        dsa_pk = _b64_decode(doc.get("dsa_public_key_b64"), "dsa_public_key_b64")
        if len(kem_pk) != KEM_PK_BYTES or len(dsa_pk) != DSA_PK_BYTES:
            raise VaultCorruptedError("Vault public-key lengths do not match PQC algorithms.")

        kem_fp = doc.get("kem_key_fingerprint")
        dsa_fp = doc.get("dsa_key_fingerprint")
        if kem_fp != public_key_fingerprint(kem_pk) or dsa_fp != public_key_fingerprint(dsa_pk):
            raise VaultCorruptedError("Vault public-key fingerprint mismatch.")

        identity_id = doc.get("identity_id")
        created_at = doc.get("created_at")
        if not isinstance(identity_id, str) or not identity_id:
            raise VaultCorruptedError("Vault missing valid identity_id.")
        if not isinstance(created_at, str) or not created_at:
            raise VaultCorruptedError("Vault missing valid created_at timestamp.")

        _b64_decode(doc.get("nonce_b64"), "nonce_b64")
        _b64_decode(doc.get("ciphertext_b64"), "ciphertext_b64")

        metadata = PublicIdentityMetadata(
            vault_version=VAULT_FORMAT_VERSION,
            identity_id=identity_id,
            created_at=created_at,
            kem_algorithm=KEM_ALGORITHM,
            kem_public_key=kem_pk,
            kem_key_fingerprint=kem_fp,
            dsa_algorithm=SIGNATURE_ALGORITHM,
            dsa_public_key=dsa_pk,
            dsa_key_fingerprint=dsa_fp,
            kdf_algorithm=KDF_ALGORITHM,
            kdf_params=dict(kdf_params),
        )
        return doc, metadata

    def get_public_metadata(self) -> PublicIdentityMetadata:
        """Read non-secret identity metadata and public keys from the vault file."""
        _, metadata = self._read_and_validate_vault_document()
        return metadata

    def create_identity(
        self,
        passphrase: str,
        *,
        overwrite: bool = False,
    ) -> UnlockedIdentity:
        """Generate fresh ML-KEM-768 and ML-DSA-65 keypairs and seal encrypted vault."""
        if self.vault_exists() and not overwrite:
            raise VaultAlreadyExistsError(
                "An identity vault already exists. Use protected reset to replace it."
            )

        self._validate_new_passphrase(passphrase)
        self.config.ensure_secure_data_dir()

        kem_kp = generate_kem_keypair()
        dsa_kp = generate_signing_keypair()

        kem_fp = public_key_fingerprint(kem_kp.public_key)
        dsa_fp = public_key_fingerprint(dsa_kp.public_key)
        identity_id = str(uuid.uuid4())
        created_at = _utc_now_iso()

        salt = os.urandom(KDF_SALT_BYTES)
        salt_b64 = _b64_encode(salt)
        kdf_params_dict = self.argon2_params.to_dict(salt_b64)
        kem_pk_b64 = _b64_encode(kem_kp.public_key)
        dsa_pk_b64 = _b64_encode(dsa_kp.public_key)

        aad_dict = _build_vault_aad(
            vault_version=VAULT_FORMAT_VERSION,
            identity_id=identity_id,
            created_at=created_at,
            kdf_algorithm=KDF_ALGORITHM,
            kdf_params_dict=kdf_params_dict,
            kem_algorithm=KEM_ALGORITHM,
            kem_public_key_b64=kem_pk_b64,
            kem_key_fingerprint=kem_fp,
            dsa_algorithm=SIGNATURE_ALGORITHM,
            dsa_public_key_b64=dsa_pk_b64,
            dsa_key_fingerprint=dsa_fp,
        )

        secret_payload = canonical_serialize(
            {
                "kem_algorithm": KEM_ALGORITHM,
                "kem_secret_key_b64": _b64_encode(kem_kp.secret_key),
                "dsa_algorithm": SIGNATURE_ALGORITHM,
                "dsa_secret_key_b64": _b64_encode(dsa_kp.secret_key),
            }
        )

        aes_key = _derive_vault_aes_key(
            passphrase,
            salt=salt,
            params=self.argon2_params,
        )
        nonce, ciphertext = encrypt_aes_gcm(
            aes_key,
            secret_payload,
            associated_data=canonical_serialize(aad_dict),
        )
        del aes_key
        del secret_payload

        vault_document = {
            **aad_dict,
            "cipher_algorithm": SYMMETRIC_ALGORITHM,
            "nonce_b64": _b64_encode(nonce),
            "ciphertext_b64": _b64_encode(ciphertext),
        }

        _atomic_write_restricted(
            self.vault_path,
            json.dumps(vault_document, indent=2, sort_keys=True).encode("utf-8"),
        )

        metadata = PublicIdentityMetadata(
            vault_version=VAULT_FORMAT_VERSION,
            identity_id=identity_id,
            created_at=created_at,
            kem_algorithm=KEM_ALGORITHM,
            kem_public_key=kem_kp.public_key,
            kem_key_fingerprint=kem_fp,
            dsa_algorithm=SIGNATURE_ALGORITHM,
            dsa_public_key=dsa_kp.public_key,
            dsa_key_fingerprint=dsa_fp,
            kdf_algorithm=KDF_ALGORITHM,
            kdf_params=kdf_params_dict,
        )
        unlocked = UnlockedIdentity(
            metadata=metadata,
            kem_keypair=kem_kp,
            dsa_keypair=dsa_kp,
        )
        self._unlocked_identity = unlocked
        return unlocked

    def reset_identity(
        self,
        new_passphrase: str,
        *,
        confirmation_text: str,
    ) -> UnlockedIdentity:
        """Protected reset requiring explicit confirmation before replacing keys."""
        if confirmation_text.strip() != "RESET":
            raise VaultError("Protected identity reset requires typing 'RESET'.")
        self.lock()
        if self.config.binding_path.exists():
            try:
                self.config.binding_path.unlink()
            except OSError:
                pass
        return self.create_identity(new_passphrase, overwrite=True)

    def unlock(self, passphrase: str) -> UnlockedIdentity:
        """Decrypt the local vault into memory after verifying passphrase and AAD."""
        if not isinstance(passphrase, str) or not passphrase:
            raise InvalidPassphraseError("Passphrase cannot be empty.")

        doc, metadata = self._read_and_validate_vault_document()
        kdf_dict = metadata.kdf_params
        salt = _b64_decode(kdf_dict["salt_b64"], "kdf_params.salt_b64")
        params = Argon2idParams(
            time_cost=kdf_dict["time_cost"],
            memory_cost=kdf_dict["memory_cost"],
            parallelism=kdf_dict["parallelism"],
            version=kdf_dict["version"],
            hash_len=kdf_dict["hash_len"],
        )

        aad_dict = _build_vault_aad(
            vault_version=metadata.vault_version,
            identity_id=metadata.identity_id,
            created_at=metadata.created_at,
            kdf_algorithm=metadata.kdf_algorithm,
            kdf_params_dict=kdf_dict,
            kem_algorithm=metadata.kem_algorithm,
            kem_public_key_b64=doc["kem_public_key_b64"],
            kem_key_fingerprint=metadata.kem_key_fingerprint,
            dsa_algorithm=metadata.dsa_algorithm,
            dsa_public_key_b64=doc["dsa_public_key_b64"],
            dsa_key_fingerprint=metadata.dsa_key_fingerprint,
        )

        nonce = _b64_decode(doc["nonce_b64"], "nonce_b64")
        ciphertext = _b64_decode(doc["ciphertext_b64"], "ciphertext_b64")

        aes_key = _derive_vault_aes_key(passphrase, salt=salt, params=params)
        try:
            plaintext = decrypt_aes_gcm(
                aes_key,
                nonce,
                ciphertext,
                associated_data=canonical_serialize(aad_dict),
            )
        except CryptoError as exc:
            raise InvalidPassphraseError(
                "Unable to unlock vault: incorrect passphrase or tampered vault file."
            ) from exc
        finally:
            del aes_key

        try:
            secrets_obj = json.loads(plaintext.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise VaultCorruptedError("Decrypted vault payload is corrupted.") from exc
        finally:
            del plaintext

        if not isinstance(secrets_obj, dict):
            raise VaultCorruptedError("Decrypted vault payload must be a JSON object.")

        kem_sk = _b64_decode(secrets_obj.get("kem_secret_key_b64"), "kem_secret_key_b64")
        dsa_sk = _b64_decode(secrets_obj.get("dsa_secret_key_b64"), "dsa_secret_key_b64")
        if len(kem_sk) != KEM_SK_BYTES or len(dsa_sk) != DSA_SK_BYTES:
            raise VaultCorruptedError("Decrypted secret key sizes are invalid.")

        unlocked = UnlockedIdentity(
            metadata=metadata,
            kem_keypair=KEMKeyPair(
                public_key=metadata.kem_public_key,
                secret_key=kem_sk,
            ),
            dsa_keypair=SigningKeyPair(
                public_key=metadata.dsa_public_key,
                secret_key=dsa_sk,
            ),
        )
        self._unlocked_identity = unlocked
        return unlocked

    def export_public_identity_dict(self) -> dict[str, Any]:
        """Build a JSON-serializable public identity document (never includes secrets)."""
        meta = self.get_public_metadata()
        kem_pk_b64 = _b64_encode(meta.kem_public_key)
        dsa_pk_b64 = _b64_encode(meta.dsa_public_key)
        return {
            "identity_version": PUBLIC_IDENTITY_VERSION,
            "vault_version": meta.vault_version,
            "identity_id": meta.identity_id,
            "key_generated_at": meta.created_at,
            "kem_algorithm": meta.kem_algorithm,
            "kem_public_key_b64": kem_pk_b64,
            "kem_key_fingerprint": meta.kem_key_fingerprint,
            "dsa_algorithm": meta.dsa_algorithm,
            "dsa_public_key_b64": dsa_pk_b64,
            "dsa_key_fingerprint": meta.dsa_key_fingerprint,
            "registration_payload": {
                "kem_algorithm": meta.kem_algorithm,
                "kem_public_key_b64": kem_pk_b64,
                "dsa_algorithm": meta.dsa_algorithm,
                "dsa_public_key_b64": dsa_pk_b64,
            },
        }

    def export_public_identity_file(self, destination: Path) -> Path:
        """Write only public identity metadata and keys to a JSON file."""
        payload = self.export_public_identity_dict()
        target = destination.resolve()
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            json.dumps(payload, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        return target

    def bind_registered_recipient_id(self, recipient_id: str) -> str:
        """Bind the backend-assigned Recipient UUID to this vault with an ML-DSA-65 signature.

        Requires the vault to be unlocked so untrusted code or external files cannot
        spoof the local recipient binding without possessing sk_dsa.
        """
        unlocked = self.get_unlocked_identity()
        try:
            normalized_uuid = str(uuid.UUID(recipient_id.strip()))
        except (AttributeError, ValueError) as exc:
            raise VaultError("Registered recipient ID must be a valid UUID.") from exc

        binding_payload = {
            "version": IDENTITY_BINDING_VERSION,
            "identity_id": unlocked.metadata.identity_id,
            "registered_recipient_id": normalized_uuid,
            "kem_key_fingerprint": unlocked.metadata.kem_key_fingerprint,
            "dsa_key_fingerprint": unlocked.metadata.dsa_key_fingerprint,
            "bound_at": _utc_now_iso(),
        }
        signature = sign_payload(
            unlocked.dsa_keypair.secret_key,
            binding_payload,
            domain=IDENTITY_BINDING_DOMAIN,
        )
        envelope_doc = {
            "payload": binding_payload,
            "signature_algorithm": SIGNATURE_ALGORITHM,
            "signature_b64": _b64_encode(signature),
        }
        _atomic_write_restricted(
            self.config.binding_path,
            json.dumps(envelope_doc, indent=2, sort_keys=True).encode("utf-8"),
        )
        return normalized_uuid

    def get_registered_recipient_id(self) -> str | None:
        """Return the cryptographically verified local recipient UUID binding, if set."""
        if not self.config.binding_path.is_file():
            return None

        meta = self.get_public_metadata()
        try:
            doc = json.loads(self.config.binding_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise VaultCorruptedError("Identity binding file is unreadable or invalid JSON.") from exc

        if not isinstance(doc, dict):
            raise VaultCorruptedError("Identity binding root must be a JSON object.")

        payload = doc.get("payload")
        if not isinstance(payload, dict):
            raise VaultCorruptedError("Identity binding missing payload.")

        sig_bytes = _b64_decode(doc.get("signature_b64"), "signature_b64")
        if doc.get("signature_algorithm") != SIGNATURE_ALGORITHM:
            raise VaultCorruptedError("Unsupported identity binding signature algorithm.")

        if not verify_payload(
            meta.dsa_public_key,
            payload,
            sig_bytes,
            domain=IDENTITY_BINDING_DOMAIN,
        ):
            raise VaultCorruptedError(
                "Identity binding signature verification failed (possible tampering)."
            )

        if (
            payload.get("version") != IDENTITY_BINDING_VERSION
            or payload.get("identity_id") != meta.identity_id
            or payload.get("kem_key_fingerprint") != meta.kem_key_fingerprint
            or payload.get("dsa_key_fingerprint") != meta.dsa_key_fingerprint
        ):
            raise VaultCorruptedError(
                "Identity binding does not match the active local vault identity."
            )

        rec_id = payload.get("registered_recipient_id")
        try:
            return str(uuid.UUID(str(rec_id)))
        except ValueError as exc:
            raise VaultCorruptedError("Identity binding contains an invalid UUID.") from exc
