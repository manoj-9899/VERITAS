"""Post-quantum digital signatures using ML-DSA-65 (NIST FIPS 204 via liboqs)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import oqs

from crypto_engine.exceptions import InvalidKeyError, SignatureError
from crypto_engine.hashing import public_key_fingerprint
from crypto_engine.serialization import canonical_serialize, domain_separate

SIGNATURE_ALGORITHM = "ML-DSA-65"
PUBLIC_KEY_BYTES = 1952
SECRET_KEY_BYTES = 4032
SIGNATURE_BYTES = 3309
DEFAULT_BYTES_DOMAIN = "VERITAS-BYTES-SIG-v1"
DEFAULT_PAYLOAD_DOMAIN = "VERITAS-PAYLOAD-SIG-v1"


@dataclass(frozen=True)
class SigningKeyPair:
    """Container for an ML-DSA-65 signing key pair.

    `secret_key` is excluded from `repr` to prevent accidental secret leakage in logs.
    """

    public_key: bytes
    secret_key: bytes = field(repr=False)
    algorithm: str = SIGNATURE_ALGORITHM

    def __repr__(self) -> str:
        fp = public_key_fingerprint(self.public_key)[:16]
        return f"SigningKeyPair(algorithm={self.algorithm!r}, public_key_fp={fp!r})"


def _validate_public_key(public_key: bytes) -> bytes:
    if not isinstance(public_key, (bytes, bytearray)):
        raise InvalidKeyError("ML-DSA-65 public key must be bytes.")
    raw = bytes(public_key)
    if len(raw) != PUBLIC_KEY_BYTES:
        raise InvalidKeyError(
            f"ML-DSA-65 public key must be {PUBLIC_KEY_BYTES} bytes, got {len(raw)}."
        )
    return raw


def _validate_secret_key(secret_key: bytes) -> bytes:
    if not isinstance(secret_key, (bytes, bytearray)):
        raise InvalidKeyError("ML-DSA-65 secret key must be bytes.")
    raw = bytes(secret_key)
    if len(raw) != SECRET_KEY_BYTES:
        raise InvalidKeyError(
            f"ML-DSA-65 secret key must be {SECRET_KEY_BYTES} bytes, got {len(raw)}."
        )
    return raw


def generate_signing_keypair() -> SigningKeyPair:
    """Generate a fresh ML-DSA-65 signing key pair."""
    try:
        with oqs.Signature(SIGNATURE_ALGORITHM) as signer:
            public_key = signer.generate_keypair()
            secret_key = signer.export_secret_key()
    except Exception as exc:  # pragma: no cover - defensive wrapper around C library
        raise SignatureError(f"ML-DSA-65 key generation failed: {exc}") from exc

    return SigningKeyPair(public_key=public_key, secret_key=secret_key)


def export_signing_public_key(keypair: SigningKeyPair) -> bytes:
    """Export only the public verification key from a SigningKeyPair."""
    if not isinstance(keypair, SigningKeyPair):
        raise InvalidKeyError("Expected a SigningKeyPair instance.")
    return _validate_public_key(keypair.public_key)


def sign_bytes(
    secret_key: bytes,
    message: bytes,
    *,
    domain: str = DEFAULT_BYTES_DOMAIN,
) -> bytes:
    """Sign raw bytes with domain separation using ML-DSA-65."""
    raw_sk = _validate_secret_key(secret_key)
    if not isinstance(message, (bytes, bytearray)):
        raise SignatureError("Message to sign must be bytes or bytearray.")

    framed = domain_separate(domain, bytes(message))
    try:
        with oqs.Signature(SIGNATURE_ALGORITHM, secret_key=raw_sk) as signer:
            return signer.sign(framed)
    except (ValueError, RuntimeError) as exc:
        raise SignatureError(f"ML-DSA-65 signing failed: {exc}") from exc


def verify_bytes(
    public_key: bytes,
    message: bytes,
    signature: bytes,
    *,
    domain: str = DEFAULT_BYTES_DOMAIN,
) -> bool:
    """Verify an ML-DSA-65 signature over domain-separated bytes.

    Returns False for invalid signatures or modified messages; raises
    InvalidKeyError / SignatureError for malformed key or non-bytes types.
    """
    raw_pk = _validate_public_key(public_key)
    if not isinstance(message, (bytes, bytearray)):
        raise SignatureError("Message to verify must be bytes or bytearray.")
    if not isinstance(signature, (bytes, bytearray)):
        raise SignatureError("Signature must be bytes or bytearray.")

    raw_sig = bytes(signature)
    if not raw_sig:
        return False

    framed = domain_separate(domain, bytes(message))
    try:
        with oqs.Signature(SIGNATURE_ALGORITHM) as verifier:
            return bool(verifier.verify(framed, raw_sig, raw_pk))
    except (ValueError, RuntimeError):
        return False


def sign_payload(
    secret_key: bytes,
    payload: Any,
    *,
    domain: str = DEFAULT_PAYLOAD_DOMAIN,
) -> bytes:
    """Canonically serialize a JSON-compatible payload and sign it with ML-DSA-65."""
    canonical_bytes = canonical_serialize(payload)
    return sign_bytes(secret_key, canonical_bytes, domain=domain)


def verify_payload(
    public_key: bytes,
    payload: Any,
    signature: bytes,
    *,
    domain: str = DEFAULT_PAYLOAD_DOMAIN,
) -> bool:
    """Verify an ML-DSA-65 signature over a canonically serialized payload."""
    canonical_bytes = canonical_serialize(payload)
    return verify_bytes(public_key, canonical_bytes, signature, domain=domain)
