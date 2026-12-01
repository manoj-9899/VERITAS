"""SHA-256 hashing utilities for documents, ciphertexts, payloads, and keys."""

from __future__ import annotations

import hashlib
from typing import Any

from crypto_engine.exceptions import CryptoError
from crypto_engine.serialization import canonical_serialize


def sha256_bytes(data: bytes) -> bytes:
    """Compute the raw 32-byte SHA-256 digest of binary data."""
    if not isinstance(data, (bytes, bytearray)):
        raise CryptoError("Input to sha256_bytes must be bytes or bytearray.")
    return hashlib.sha256(data).digest()


def sha256_hex(data: bytes) -> str:
    """Compute the lowercase hexadecimal SHA-256 digest of binary data."""
    if not isinstance(data, (bytes, bytearray)):
        raise CryptoError("Input to sha256_hex must be bytes or bytearray.")
    return hashlib.sha256(data).hexdigest()


def hash_document_bytes(document_bytes: bytes) -> str:
    """Compute the SHA-256 hex digest of original document bytes."""
    return sha256_hex(document_bytes)


def hash_encrypted_bytes(ciphertext_bytes: bytes) -> str:
    """Compute the SHA-256 hex digest of encrypted document bytes."""
    return sha256_hex(ciphertext_bytes)


def hash_canonical_payload(payload: Any) -> str:
    """Canonically serialize a payload and return its SHA-256 hex digest."""
    return sha256_hex(canonical_serialize(payload))


def public_key_fingerprint(public_key: bytes) -> str:
    """Return the lowercase SHA-256 hex fingerprint of a public key."""
    if not isinstance(public_key, (bytes, bytearray)) or len(public_key) == 0:
        raise CryptoError("Public key must be non-empty bytes.")
    return sha256_hex(public_key)
