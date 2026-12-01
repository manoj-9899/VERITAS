"""Post-quantum key encapsulation using ML-KEM-768 (NIST FIPS 203 via liboqs)."""

from __future__ import annotations

from dataclasses import dataclass, field

import oqs

from crypto_engine.exceptions import InvalidKeyError, KEMError
from crypto_engine.hashing import public_key_fingerprint

KEM_ALGORITHM = "ML-KEM-768"
PUBLIC_KEY_BYTES = 1184
SECRET_KEY_BYTES = 2400
CIPHERTEXT_BYTES = 1088
SHARED_SECRET_BYTES = 32


@dataclass(frozen=True)
class KEMKeyPair:
    """Container for an ML-KEM-768 key pair.

    `secret_key` is excluded from `repr` to prevent accidental secret leakage in logs.
    """

    public_key: bytes
    secret_key: bytes = field(repr=False)
    algorithm: str = KEM_ALGORITHM

    def __repr__(self) -> str:
        fp = public_key_fingerprint(self.public_key)[:16]
        return f"KEMKeyPair(algorithm={self.algorithm!r}, public_key_fp={fp!r})"


def _validate_public_key(public_key: bytes) -> bytes:
    if not isinstance(public_key, (bytes, bytearray)):
        raise InvalidKeyError("ML-KEM-768 public key must be bytes.")
    raw = bytes(public_key)
    if len(raw) != PUBLIC_KEY_BYTES:
        raise InvalidKeyError(
            f"ML-KEM-768 public key must be {PUBLIC_KEY_BYTES} bytes, got {len(raw)}."
        )
    return raw


def _validate_secret_key(secret_key: bytes) -> bytes:
    if not isinstance(secret_key, (bytes, bytearray)):
        raise InvalidKeyError("ML-KEM-768 secret key must be bytes.")
    raw = bytes(secret_key)
    if len(raw) != SECRET_KEY_BYTES:
        raise InvalidKeyError(
            f"ML-KEM-768 secret key must be {SECRET_KEY_BYTES} bytes, got {len(raw)}."
        )
    return raw


def _validate_ciphertext(ciphertext: bytes) -> bytes:
    if not isinstance(ciphertext, (bytes, bytearray)):
        raise KEMError("ML-KEM-768 ciphertext must be bytes.")
    raw = bytes(ciphertext)
    if len(raw) != CIPHERTEXT_BYTES:
        raise KEMError(
            f"ML-KEM-768 ciphertext must be {CIPHERTEXT_BYTES} bytes, got {len(raw)}."
        )
    return raw


def generate_kem_keypair() -> KEMKeyPair:
    """Generate a fresh ML-KEM-768 recipient key pair."""
    try:
        with oqs.KeyEncapsulation(KEM_ALGORITHM) as kem:
            public_key = kem.generate_keypair()
            secret_key = kem.export_secret_key()
    except Exception as exc:  # pragma: no cover - defensive wrapper around C library
        raise KEMError(f"ML-KEM-768 key generation failed: {exc}") from exc

    return KEMKeyPair(public_key=public_key, secret_key=secret_key)


def export_kem_public_key(keypair: KEMKeyPair) -> bytes:
    """Export only the public encapsulation key from a KEMKeyPair."""
    if not isinstance(keypair, KEMKeyPair):
        raise InvalidKeyError("Expected a KEMKeyPair instance.")
    return _validate_public_key(keypair.public_key)


def encapsulate(public_key: bytes) -> tuple[bytes, bytes]:
    """Encapsulate a fresh shared secret against a recipient's ML-KEM-768 public key.

    Returns:
        Tuple of `(kem_ciphertext, shared_secret)`.
    """
    raw_pk = _validate_public_key(public_key)
    try:
        with oqs.KeyEncapsulation(KEM_ALGORITHM) as kem:
            ciphertext, shared_secret = kem.encap_secret(raw_pk)
    except (ValueError, RuntimeError) as exc:
        raise KEMError(f"ML-KEM-768 encapsulation failed: {exc}") from exc

    return ciphertext, shared_secret


def decapsulate(secret_key: bytes, ciphertext: bytes) -> bytes:
    """Decapsulate an ML-KEM-768 ciphertext using the recipient's local secret key.

    Note: ML-KEM is implicitly rejecting; a mismatched secret key or corrupted
    ciphertext of valid length produces an unrelated pseudorandom shared secret,
    which will then fail downstream AEAD authentication when unwrapping the DEK.
    """
    raw_sk = _validate_secret_key(secret_key)
    raw_ct = _validate_ciphertext(ciphertext)
    try:
        with oqs.KeyEncapsulation(KEM_ALGORITHM, secret_key=raw_sk) as kem:
            return kem.decap_secret(raw_ct)
    except (ValueError, RuntimeError) as exc:
        raise KEMError(f"ML-KEM-768 decapsulation failed: {exc}") from exc
