"""AES-256-GCM authenticated symmetric encryption and random DEK generation."""

from __future__ import annotations

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from crypto_engine.exceptions import InvalidKeyError, SymmetricCryptoError

SYMMETRIC_ALGORITHM = "AES-256-GCM"
AES_KEY_BYTES = 32  # 256 bits
GCM_NONCE_BYTES = 12  # 96-bit NIST recommended nonce size
GCM_TAG_BYTES = 16  # 128-bit GCM authentication tag


def generate_dek() -> bytes:
    """Generate a fresh cryptographically random 256-bit Data Encryption Key."""
    return os.urandom(AES_KEY_BYTES)


def generate_nonce() -> bytes:
    """Generate a fresh cryptographically random 96-bit AES-GCM nonce."""
    return os.urandom(GCM_NONCE_BYTES)


def _validate_aes_key(key: bytes) -> bytes:
    if not isinstance(key, (bytes, bytearray)) or len(key) != AES_KEY_BYTES:
        raise InvalidKeyError(
            f"AES-256-GCM key must be exactly {AES_KEY_BYTES} bytes."
        )
    return bytes(key)


def _validate_nonce(nonce: bytes) -> bytes:
    if not isinstance(nonce, (bytes, bytearray)) or len(nonce) != GCM_NONCE_BYTES:
        raise SymmetricCryptoError(
            f"AES-256-GCM nonce must be exactly {GCM_NONCE_BYTES} bytes."
        )
    return bytes(nonce)


def encrypt_aes_gcm(
    key: bytes,
    plaintext: bytes,
    *,
    associated_data: bytes = b"",
    nonce: bytes | None = None,
) -> tuple[bytes, bytes]:
    """Encrypt binary plaintext using AES-256-GCM.

    Returns:
        Tuple of `(nonce, ciphertext_with_tag)` where the 16-byte authentication
        tag is appended to the ciphertext by AESGCM.
    """
    raw_key = _validate_aes_key(key)
    if not isinstance(plaintext, (bytes, bytearray)):
        raise SymmetricCryptoError("Plaintext must be bytes or bytearray.")
    if not isinstance(associated_data, (bytes, bytearray)):
        raise SymmetricCryptoError("Associated authenticated data must be bytes.")

    effective_nonce = generate_nonce() if nonce is None else _validate_nonce(nonce)
    aesgcm = AESGCM(raw_key)
    ciphertext = aesgcm.encrypt(
        effective_nonce,
        bytes(plaintext),
        bytes(associated_data) if associated_data else None,
    )
    return effective_nonce, ciphertext


def decrypt_aes_gcm(
    key: bytes,
    nonce: bytes,
    ciphertext: bytes,
    *,
    associated_data: bytes = b"",
) -> bytes:
    """Decrypt and authenticate AES-256-GCM ciphertext.

    Raises SymmetricCryptoError if the key, nonce, ciphertext, authentication tag,
    or associated data is invalid or modified.
    """
    raw_key = _validate_aes_key(key)
    raw_nonce = _validate_nonce(nonce)
    if not isinstance(ciphertext, (bytes, bytearray)) or len(ciphertext) < GCM_TAG_BYTES:
        raise SymmetricCryptoError(
            f"Ciphertext must be bytes of at least {GCM_TAG_BYTES} bytes."
        )
    if not isinstance(associated_data, (bytes, bytearray)):
        raise SymmetricCryptoError("Associated authenticated data must be bytes.")

    aesgcm = AESGCM(raw_key)
    try:
        return aesgcm.decrypt(
            raw_nonce,
            bytes(ciphertext),
            bytes(associated_data) if associated_data else None,
        )
    except InvalidTag as exc:
        raise SymmetricCryptoError(
            "AES-256-GCM authentication failed: ciphertext, nonce, tag, or AAD is invalid."
        ) from exc
