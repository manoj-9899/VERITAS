"""Recipient-specific ML-KEM-768 + HKDF-SHA256 + AES-256-GCM key envelopes."""

from __future__ import annotations

import base64
import os
from dataclasses import dataclass
from typing import Any

from crypto_engine.exceptions import EnvelopeError, SymmetricCryptoError
from crypto_engine.hashing import hash_document_bytes, hash_encrypted_bytes
from crypto_engine.kem import KEM_ALGORITHM, decapsulate, encapsulate
from crypto_engine.key_derivation import (
    DEFAULT_KEK_LENGTH,
    ENVELOPE_HKDF_DOMAIN,
    HKDF_ALGORITHM,
    derive_kek,
)
from crypto_engine.serialization import canonical_serialize
from crypto_engine.symmetric import (
    SYMMETRIC_ALGORITHM,
    decrypt_aes_gcm,
    encrypt_aes_gcm,
    generate_dek,
)

ENVELOPE_VERSION = "veritas-env-v1"
HKDF_SALT_BYTES = 32


def _b64_encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64_decode(value: str, field_name: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise EnvelopeError(f"Envelope field '{field_name}' must be a non-empty base64 string.")
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except Exception as exc:
        raise EnvelopeError(f"Envelope field '{field_name}' is not valid base64.") from exc


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise EnvelopeError(f"Field '{field_name}' must be a non-empty string.")
    return value


@dataclass(frozen=True)
class EncryptedDocumentBundle:
    """Single AES-256-GCM encrypted document shared across all authorized recipients."""

    version: str
    document_id: str
    algorithm: str
    nonce: bytes
    ciphertext: bytes
    plaintext_sha256: str
    ciphertext_sha256: str
    aad_metadata: dict[str, str]

    def to_dict(self) -> dict[str, Any]:
        """Convert to a JSON-serializable dictionary using base64 for binary fields."""
        return {
            "version": self.version,
            "document_id": self.document_id,
            "algorithm": self.algorithm,
            "nonce_b64": _b64_encode(self.nonce),
            "ciphertext_b64": _b64_encode(self.ciphertext),
            "plaintext_sha256": self.plaintext_sha256,
            "ciphertext_sha256": self.ciphertext_sha256,
            "aad_metadata": dict(self.aad_metadata),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> EncryptedDocumentBundle:
        """Reconstruct an EncryptedDocumentBundle from a serialized dictionary."""
        if not isinstance(data, dict):
            raise EnvelopeError("EncryptedDocumentBundle data must be a dict.")
        return cls(
            version=_require_non_empty_str(data.get("version"), "version"),
            document_id=_require_non_empty_str(data.get("document_id"), "document_id"),
            algorithm=_require_non_empty_str(data.get("algorithm"), "algorithm"),
            nonce=_b64_decode(data.get("nonce_b64", ""), "nonce_b64"),
            ciphertext=_b64_decode(data.get("ciphertext_b64", ""), "ciphertext_b64"),
            plaintext_sha256=_require_non_empty_str(
                data.get("plaintext_sha256"), "plaintext_sha256"
            ),
            ciphertext_sha256=_require_non_empty_str(
                data.get("ciphertext_sha256"), "ciphertext_sha256"
            ),
            aad_metadata=dict(data.get("aad_metadata") or {}),
        )


@dataclass(frozen=True)
class RecipientKeyEnvelope:
    """Per-recipient wrapped DEK envelope containing only public recovery metadata."""

    version: str
    document_id: str
    recipient_id: str
    kem_algorithm: str
    kem_ciphertext: bytes
    hkdf_algorithm: str
    hkdf_salt: bytes
    hkdf_domain: str
    hkdf_output_length: int
    wrapping_algorithm: str
    wrapping_nonce: bytes
    wrapped_dek: bytes
    authenticated_metadata: dict[str, str]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the envelope into a JSON-safe dictionary."""
        return {
            "version": self.version,
            "document_id": self.document_id,
            "recipient_id": self.recipient_id,
            "kem_algorithm": self.kem_algorithm,
            "kem_ciphertext_b64": _b64_encode(self.kem_ciphertext),
            "hkdf_algorithm": self.hkdf_algorithm,
            "hkdf_salt_b64": _b64_encode(self.hkdf_salt),
            "hkdf_domain": self.hkdf_domain,
            "hkdf_output_length": self.hkdf_output_length,
            "wrapping_algorithm": self.wrapping_algorithm,
            "wrapping_nonce_b64": _b64_encode(self.wrapping_nonce),
            "wrapped_dek_b64": _b64_encode(self.wrapped_dek),
            "authenticated_metadata": dict(self.authenticated_metadata),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> RecipientKeyEnvelope:
        """Deserialize a RecipientKeyEnvelope from a dictionary."""
        if not isinstance(data, dict):
            raise EnvelopeError("RecipientKeyEnvelope data must be a dict.")
        hkdf_len = data.get("hkdf_output_length")
        if not isinstance(hkdf_len, int):
            raise EnvelopeError("hkdf_output_length must be an integer.")

        return cls(
            version=_require_non_empty_str(data.get("version"), "version"),
            document_id=_require_non_empty_str(data.get("document_id"), "document_id"),
            recipient_id=_require_non_empty_str(data.get("recipient_id"), "recipient_id"),
            kem_algorithm=_require_non_empty_str(
                data.get("kem_algorithm"), "kem_algorithm"
            ),
            kem_ciphertext=_b64_decode(
                data.get("kem_ciphertext_b64", ""), "kem_ciphertext_b64"
            ),
            hkdf_algorithm=_require_non_empty_str(
                data.get("hkdf_algorithm"), "hkdf_algorithm"
            ),
            hkdf_salt=_b64_decode(data.get("hkdf_salt_b64", ""), "hkdf_salt_b64"),
            hkdf_domain=_require_non_empty_str(data.get("hkdf_domain"), "hkdf_domain"),
            hkdf_output_length=hkdf_len,
            wrapping_algorithm=_require_non_empty_str(
                data.get("wrapping_algorithm"), "wrapping_algorithm"
            ),
            wrapping_nonce=_b64_decode(
                data.get("wrapping_nonce_b64", ""), "wrapping_nonce_b64"
            ),
            wrapped_dek=_b64_decode(data.get("wrapped_dek_b64", ""), "wrapped_dek_b64"),
            authenticated_metadata=dict(data.get("authenticated_metadata") or {}),
        )


def _build_document_aad(document_id: str, plaintext_sha256: str) -> dict[str, str]:
    return {
        "alg": SYMMETRIC_ALGORITHM,
        "doc_id": document_id,
        "doc_sha256": plaintext_sha256,
        "ver": ENVELOPE_VERSION,
    }


def _build_envelope_aad(
    *,
    document_id: str,
    recipient_id: str,
    document_sha256: str,
) -> dict[str, str]:
    return {
        "doc_id": document_id,
        "doc_sha256": document_sha256,
        "hkdf_alg": HKDF_ALGORITHM,
        "hkdf_domain": ENVELOPE_HKDF_DOMAIN,
        "kem_alg": KEM_ALGORITHM,
        "recipient_id": recipient_id,
        "ver": ENVELOPE_VERSION,
        "wrap_alg": SYMMETRIC_ALGORITHM,
    }


def create_recipient_envelope(
    *,
    dek: bytes,
    document_id: str,
    document_sha256: str,
    recipient_id: str,
    recipient_kem_public_key: bytes,
) -> RecipientKeyEnvelope:
    """Seal the document DEK inside an individual ML-KEM-768 key envelope."""
    _require_non_empty_str(document_id, "document_id")
    _require_non_empty_str(document_sha256, "document_sha256")
    _require_non_empty_str(recipient_id, "recipient_id")

    kem_ciphertext, shared_secret = encapsulate(recipient_kem_public_key)
    hkdf_salt = os.urandom(HKDF_SALT_BYTES)
    kek = derive_kek(
        shared_secret,
        salt=hkdf_salt,
        document_id=document_id,
        recipient_id=recipient_id,
        domain=ENVELOPE_HKDF_DOMAIN,
        length=DEFAULT_KEK_LENGTH,
    )

    auth_meta = _build_envelope_aad(
        document_id=document_id,
        recipient_id=recipient_id,
        document_sha256=document_sha256,
    )
    wrapping_nonce, wrapped_dek = encrypt_aes_gcm(
        kek,
        dek,
        associated_data=canonical_serialize(auth_meta),
    )

    return RecipientKeyEnvelope(
        version=ENVELOPE_VERSION,
        document_id=document_id,
        recipient_id=recipient_id,
        kem_algorithm=KEM_ALGORITHM,
        kem_ciphertext=kem_ciphertext,
        hkdf_algorithm=HKDF_ALGORITHM,
        hkdf_salt=hkdf_salt,
        hkdf_domain=ENVELOPE_HKDF_DOMAIN,
        hkdf_output_length=DEFAULT_KEK_LENGTH,
        wrapping_algorithm=SYMMETRIC_ALGORITHM,
        wrapping_nonce=wrapping_nonce,
        wrapped_dek=wrapped_dek,
        authenticated_metadata=auth_meta,
    )


def encrypt_document_for_recipients(
    *,
    plaintext: bytes,
    document_id: str,
    recipient_public_keys: dict[str, bytes],
) -> tuple[EncryptedDocumentBundle, dict[str, RecipientKeyEnvelope]]:
    """Encrypt document bytes once with a fresh DEK and wrap the DEK per recipient."""
    _require_non_empty_str(document_id, "document_id")
    if not isinstance(plaintext, (bytes, bytearray)):
        raise EnvelopeError("Document plaintext must be bytes or bytearray.")
    if not isinstance(recipient_public_keys, dict) or len(recipient_public_keys) == 0:
        raise EnvelopeError("At least one authorized recipient public key is required.")

    raw_plaintext = bytes(plaintext)
    plaintext_sha256 = hash_document_bytes(raw_plaintext)
    dek = generate_dek()
    doc_aad = _build_document_aad(document_id, plaintext_sha256)

    doc_nonce, doc_ciphertext = encrypt_aes_gcm(
        dek,
        raw_plaintext,
        associated_data=canonical_serialize(doc_aad),
    )
    ciphertext_sha256 = hash_encrypted_bytes(doc_ciphertext)

    bundle = EncryptedDocumentBundle(
        version=ENVELOPE_VERSION,
        document_id=document_id,
        algorithm=SYMMETRIC_ALGORITHM,
        nonce=doc_nonce,
        ciphertext=doc_ciphertext,
        plaintext_sha256=plaintext_sha256,
        ciphertext_sha256=ciphertext_sha256,
        aad_metadata=doc_aad,
    )

    envelopes: dict[str, RecipientKeyEnvelope] = {}
    for recipient_id, public_key in recipient_public_keys.items():
        envelopes[recipient_id] = create_recipient_envelope(
            dek=dek,
            document_id=document_id,
            document_sha256=plaintext_sha256,
            recipient_id=recipient_id,
            recipient_kem_public_key=public_key,
        )

    return bundle, envelopes


def _validate_envelope_consistency(
    envelope: RecipientKeyEnvelope,
    *,
    expected_recipient_id: str | None,
    expected_document_id: str | None,
) -> None:
    if envelope.version != ENVELOPE_VERSION:
        raise EnvelopeError(f"Unsupported envelope version: {envelope.version!r}.")
    if envelope.kem_algorithm != KEM_ALGORITHM:
        raise EnvelopeError(f"Unsupported KEM algorithm: {envelope.kem_algorithm!r}.")
    if envelope.hkdf_algorithm != HKDF_ALGORITHM:
        raise EnvelopeError(f"Unsupported HKDF algorithm: {envelope.hkdf_algorithm!r}.")
    if envelope.wrapping_algorithm != SYMMETRIC_ALGORITHM:
        raise EnvelopeError(
            f"Unsupported wrapping algorithm: {envelope.wrapping_algorithm!r}."
        )
    if envelope.hkdf_output_length != DEFAULT_KEK_LENGTH:
        raise EnvelopeError(
            f"Invalid HKDF output length: {envelope.hkdf_output_length}."
        )
    if len(envelope.hkdf_salt) == 0:
        raise EnvelopeError("Envelope HKDF salt must be non-empty.")

    if expected_recipient_id is not None and envelope.recipient_id != expected_recipient_id:
        raise EnvelopeError("Envelope recipient_id does not match expected recipient.")
    if expected_document_id is not None and envelope.document_id != expected_document_id:
        raise EnvelopeError("Envelope document_id does not match expected document.")

    meta = envelope.authenticated_metadata
    expected_meta_fields = {
        "doc_id": envelope.document_id,
        "recipient_id": envelope.recipient_id,
        "ver": envelope.version,
        "kem_alg": envelope.kem_algorithm,
        "hkdf_alg": envelope.hkdf_algorithm,
        "hkdf_domain": envelope.hkdf_domain,
        "wrap_alg": envelope.wrapping_algorithm,
    }
    for key, expected_val in expected_meta_fields.items():
        if meta.get(key) != expected_val:
            raise EnvelopeError(
                f"Envelope metadata mismatch for '{key}': envelope integrity check failed."
            )
    if not isinstance(meta.get("doc_sha256"), str) or not meta.get("doc_sha256"):
        raise EnvelopeError("Envelope authenticated_metadata missing 'doc_sha256'.")


def unwrap_dek_from_envelope(
    envelope: RecipientKeyEnvelope,
    recipient_kem_secret_key: bytes,
    *,
    expected_recipient_id: str | None = None,
    expected_document_id: str | None = None,
) -> bytes:
    """Recover the document DEK from a RecipientKeyEnvelope using the recipient's key."""
    if not isinstance(envelope, RecipientKeyEnvelope):
        raise EnvelopeError("Expected a RecipientKeyEnvelope instance.")

    _validate_envelope_consistency(
        envelope,
        expected_recipient_id=expected_recipient_id,
        expected_document_id=expected_document_id,
    )

    shared_secret = decapsulate(recipient_kem_secret_key, envelope.kem_ciphertext)
    kek = derive_kek(
        shared_secret,
        salt=envelope.hkdf_salt,
        document_id=envelope.document_id,
        recipient_id=envelope.recipient_id,
        domain=envelope.hkdf_domain,
        length=envelope.hkdf_output_length,
    )

    try:
        return decrypt_aes_gcm(
            kek,
            envelope.wrapping_nonce,
            envelope.wrapped_dek,
            associated_data=canonical_serialize(envelope.authenticated_metadata),
        )
    except SymmetricCryptoError as exc:
        raise EnvelopeError(
            "Failed to unwrap DEK: wrong recipient key or tampered envelope."
        ) from exc


def decrypt_document_with_envelope(
    document_bundle: EncryptedDocumentBundle,
    envelope: RecipientKeyEnvelope,
    recipient_kem_secret_key: bytes,
    *,
    expected_recipient_id: str | None = None,
) -> bytes:
    """Recover the DEK from an envelope and decrypt + verify the document bundle."""
    if not isinstance(document_bundle, EncryptedDocumentBundle):
        raise EnvelopeError("Expected an EncryptedDocumentBundle instance.")
    if document_bundle.version != ENVELOPE_VERSION:
        raise EnvelopeError(
            f"Unsupported document bundle version: {document_bundle.version!r}."
        )
    if document_bundle.algorithm != SYMMETRIC_ALGORITHM:
        raise EnvelopeError(
            f"Unsupported document algorithm: {document_bundle.algorithm!r}."
        )

    expected_aad = _build_document_aad(
        document_bundle.document_id,
        document_bundle.plaintext_sha256,
    )
    if document_bundle.aad_metadata != expected_aad:
        raise EnvelopeError("Document bundle AAD metadata mismatch.")

    if (
        envelope.authenticated_metadata.get("doc_sha256")
        != document_bundle.plaintext_sha256
    ):
        raise EnvelopeError(
            "Envelope document digest does not match encrypted document bundle."
        )

    dek = unwrap_dek_from_envelope(
        envelope,
        recipient_kem_secret_key,
        expected_recipient_id=expected_recipient_id,
        expected_document_id=document_bundle.document_id,
    )

    try:
        plaintext = decrypt_aes_gcm(
            dek,
            document_bundle.nonce,
            document_bundle.ciphertext,
            associated_data=canonical_serialize(document_bundle.aad_metadata),
        )
    except SymmetricCryptoError as exc:
        raise EnvelopeError(
            "Document decryption failed: ciphertext or metadata was tampered with."
        ) from exc

    if hash_document_bytes(plaintext) != document_bundle.plaintext_sha256:
        raise EnvelopeError("Decrypted document SHA-256 digest verification failed.")

    return plaintext
