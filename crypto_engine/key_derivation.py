"""HKDF-SHA-256 key derivation with explicit domain separation."""

from __future__ import annotations

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from crypto_engine.exceptions import KeyDerivationError
from crypto_engine.serialization import canonical_serialize, domain_separate

HKDF_ALGORITHM = "HKDF-SHA256"
DEFAULT_KEK_LENGTH = 32  # 256-bit AES-GCM Key Encryption Key
ENVELOPE_HKDF_DOMAIN = "VERITAS-v1-CEK-WRAP"
MAX_HKDF_SHA256_OUTPUT = 255 * 32  # RFC 5869 maximum output for SHA-256


def hkdf_sha256(
    ikm: bytes,
    *,
    salt: bytes,
    info: bytes,
    length: int = DEFAULT_KEK_LENGTH,
) -> bytes:
    """Derive key material using RFC 5869 HKDF-SHA-256.

    Args:
        ikm: Input keying material (for example, an ML-KEM shared secret).
        salt: Explicit non-empty salt binding the extraction step.
        info: Context and domain-separation bytes binding the derived key's purpose.
        length: Output key length in bytes (default 32 bytes / 256 bits).
    """
    if not isinstance(ikm, (bytes, bytearray)) or len(ikm) == 0:
        raise KeyDerivationError("HKDF input keying material must be non-empty bytes.")
    if not isinstance(salt, (bytes, bytearray)) or len(salt) == 0:
        raise KeyDerivationError("HKDF salt must be non-empty bytes.")
    if not isinstance(info, (bytes, bytearray)) or len(info) == 0:
        raise KeyDerivationError("HKDF info must be non-empty bytes.")
    if not isinstance(length, int) or length <= 0 or length > MAX_HKDF_SHA256_OUTPUT:
        raise KeyDerivationError(
            f"HKDF length must be between 1 and {MAX_HKDF_SHA256_OUTPUT} bytes."
        )

    kdf = HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=bytes(salt),
        info=bytes(info),
    )
    return kdf.derive(bytes(ikm))


def derive_kek(
    shared_secret: bytes,
    *,
    salt: bytes,
    document_id: str,
    recipient_id: str,
    domain: str = ENVELOPE_HKDF_DOMAIN,
    length: int = DEFAULT_KEK_LENGTH,
) -> bytes:
    """Derive a 256-bit Key Encryption Key (KEK) from an ML-KEM shared secret.

    Parameters bound into HKDF `info`:
    - `domain`: Prevents cross-protocol key reuse across VERITAS subsystems.
    - `document_id`: Binds the derived KEK to one specific document.
    - `recipient_id`: Binds the derived KEK to one specific recipient.
    """
    if not isinstance(document_id, str) or not document_id.strip():
        raise KeyDerivationError("document_id must be a non-empty string.")
    if not isinstance(recipient_id, str) or not recipient_id.strip():
        raise KeyDerivationError("recipient_id must be a non-empty string.")

    context_bytes = domain_separate(
        domain,
        canonical_serialize(
            {
                "document_id": document_id,
                "recipient_id": recipient_id,
            }
        ),
    )
    return hkdf_sha256(shared_secret, salt=salt, info=context_bytes, length=length)
