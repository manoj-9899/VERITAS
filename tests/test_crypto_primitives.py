"""Comprehensive tests for ML-KEM-768, ML-DSA-65, AES-256-GCM, HKDF, hashing, and serialization."""

from __future__ import annotations

import os

import pytest

from crypto_engine.exceptions import (
    InvalidKeyError,
    KEMError,
    KeyDerivationError,
    SerializationError,
    SignatureError,
    SymmetricCryptoError,
)
from crypto_engine.hashing import (
    hash_canonical_payload,
    hash_document_bytes,
    hash_encrypted_bytes,
    public_key_fingerprint,
    sha256_bytes,
    sha256_hex,
)
from crypto_engine.kem import (
    CIPHERTEXT_BYTES,
    PUBLIC_KEY_BYTES as KEM_PK_BYTES,
    SECRET_KEY_BYTES as KEM_SK_BYTES,
    SHARED_SECRET_BYTES,
    decapsulate,
    encapsulate,
    export_kem_public_key,
    generate_kem_keypair,
)
from crypto_engine.key_derivation import derive_kek, hkdf_sha256
from crypto_engine.serialization import canonical_serialize, domain_separate
from crypto_engine.signatures import (
    PUBLIC_KEY_BYTES as DSA_PK_BYTES,
    SECRET_KEY_BYTES as DSA_SK_BYTES,
    export_signing_public_key,
    generate_signing_keypair,
    sign_bytes,
    sign_payload,
    verify_bytes,
    verify_payload,
)
from crypto_engine.symmetric import (
    AES_KEY_BYTES,
    GCM_NONCE_BYTES,
    decrypt_aes_gcm,
    encrypt_aes_gcm,
    generate_dek,
    generate_nonce,
)


def _flip_byte(data: bytes, index: int = 0) -> bytes:
    mutable = bytearray(data)
    mutable[index] ^= 0x01
    return bytes(mutable)


# --- ML-KEM-768 tests ---


def test_ml_kem_key_generation_and_export() -> None:
    kp = generate_kem_keypair()
    pk = export_kem_public_key(kp)
    assert len(pk) == KEM_PK_BYTES
    assert len(kp.secret_key) == KEM_SK_BYTES
    assert pk == kp.public_key
    assert "secret_key" not in repr(kp)


def test_ml_kem_encapsulation_and_decapsulation_roundtrip() -> None:
    kp = generate_kem_keypair()
    ciphertext, sender_ss = encapsulate(kp.public_key)
    recipient_ss = decapsulate(kp.secret_key, ciphertext)

    assert len(ciphertext) == CIPHERTEXT_BYTES
    assert len(sender_ss) == SHARED_SECRET_BYTES
    assert recipient_ss == sender_ss


def test_ml_kem_invalid_inputs_and_wrong_key() -> None:
    kp1 = generate_kem_keypair()
    kp2 = generate_kem_keypair()
    ciphertext, sender_ss = encapsulate(kp1.public_key)

    with pytest.raises(InvalidKeyError):
        encapsulate(b"short-public-key")

    with pytest.raises(InvalidKeyError):
        decapsulate(b"short-secret-key", ciphertext)

    with pytest.raises(KEMError):
        decapsulate(kp1.secret_key, b"short-ciphertext")

    wrong_ss = decapsulate(kp2.secret_key, ciphertext)
    assert wrong_ss != sender_ss


# --- ML-DSA-65 tests ---


def test_ml_dsa_sign_and_verify_bytes_and_payload() -> None:
    kp = generate_signing_keypair()
    pk = export_signing_public_key(kp)
    assert len(pk) == DSA_PK_BYTES
    assert len(kp.secret_key) == DSA_SK_BYTES
    assert "secret_key" not in repr(kp)

    msg = b"VERITAS-binary-message-\x00\xff"
    sig = sign_bytes(kp.secret_key, msg)
    assert verify_bytes(pk, msg, sig) is True

    payload = {
        "session_id": "sess-001",
        "recipient_id": "rec-a",
        "document_id": "doc-42",
    }
    payload_sig = sign_payload(kp.secret_key, payload)
    # Different insertion order must still verify canonically
    reordered_payload = {
        "document_id": "doc-42",
        "recipient_id": "rec-a",
        "session_id": "sess-001",
    }
    assert verify_payload(pk, reordered_payload, payload_sig) is True


def test_ml_dsa_rejects_modified_message_invalid_sig_and_wrong_key() -> None:
    kp1 = generate_signing_keypair()
    kp2 = generate_signing_keypair()

    msg = b"authentic provenance record"
    sig = sign_bytes(kp1.secret_key, msg)

    assert verify_bytes(kp1.public_key, b"tampered provenance record", sig) is False
    assert verify_bytes(kp1.public_key, msg, _flip_byte(sig, 10)) is False
    assert verify_bytes(kp1.public_key, msg, b"") is False
    assert verify_bytes(kp2.public_key, msg, sig) is False
    assert (
        verify_bytes(kp1.public_key, msg, sig, domain="DIFFERENT-DOMAIN") is False
    )

    payload_sig = sign_payload(kp1.secret_key, {"doc": "a", "seq": 1})
    assert verify_payload(kp1.public_key, {"doc": "a", "seq": 2}, payload_sig) is False

    with pytest.raises(InvalidKeyError):
        verify_bytes(b"bad-pk", msg, sig)
    with pytest.raises(SignatureError):
        sign_bytes(kp1.secret_key, "not-bytes")  # type: ignore[arg-type]


# --- Canonical serialization tests ---


def test_canonical_serialization_determinism_and_rejection() -> None:
    a = {"b": 2, "a": [True, None, "utf8-✓"]}
    b = {"a": [True, None, "utf8-✓"], "b": 2}
    assert canonical_serialize(a) == canonical_serialize(b)

    with pytest.raises(SerializationError):
        canonical_serialize({"score": 1.25})
    with pytest.raises(SerializationError):
        canonical_serialize({1: "non-string-key"})  # type: ignore[dict-item]
    with pytest.raises(SerializationError):
        canonical_serialize({"items": (1, 2)})

    assert domain_separate("DOM-A", b"xy") != domain_separate("DOM-AX", b"y")


# --- AES-256-GCM tests ---


def test_aes_gcm_encrypt_decrypt_binary_and_tamper_rejection() -> None:
    dek = generate_dek()
    assert len(dek) == AES_KEY_BYTES
    assert len(generate_nonce()) == GCM_NONCE_BYTES

    binary_doc = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n\x00\x01binary-body"
    aad = b"veritas-aad-v1"

    nonce, ciphertext = encrypt_aes_gcm(dek, binary_doc, associated_data=aad)
    recovered = decrypt_aes_gcm(dek, nonce, ciphertext, associated_data=aad)
    assert recovered == binary_doc

    # Modified ciphertext
    with pytest.raises(SymmetricCryptoError):
        decrypt_aes_gcm(dek, nonce, _flip_byte(ciphertext, 0), associated_data=aad)

    # Modified auth tag (last byte)
    with pytest.raises(SymmetricCryptoError):
        decrypt_aes_gcm(dek, nonce, _flip_byte(ciphertext, -1), associated_data=aad)

    # Modified nonce
    with pytest.raises(SymmetricCryptoError):
        decrypt_aes_gcm(dek, _flip_byte(nonce, 0), ciphertext, associated_data=aad)

    # Modified AAD
    with pytest.raises(SymmetricCryptoError):
        decrypt_aes_gcm(dek, nonce, ciphertext, associated_data=b"wrong-aad")

    # Wrong key
    with pytest.raises(SymmetricCryptoError):
        decrypt_aes_gcm(generate_dek(), nonce, ciphertext, associated_data=aad)


# --- HKDF-SHA-256 tests ---


def test_hkdf_determinism_and_domain_separation() -> None:
    ss = os.urandom(32)
    salt = os.urandom(32)

    kek1 = derive_kek(ss, salt=salt, document_id="doc-1", recipient_id="rec-a")
    kek2 = derive_kek(ss, salt=salt, document_id="doc-1", recipient_id="rec-a")
    assert len(kek1) == 32
    assert kek1 == kek2

    # Domain separation across recipient, document, domain string, and salt
    assert kek1 != derive_kek(ss, salt=salt, document_id="doc-1", recipient_id="rec-b")
    assert kek1 != derive_kek(ss, salt=salt, document_id="doc-2", recipient_id="rec-a")
    assert kek1 != derive_kek(
        ss, salt=salt, document_id="doc-1", recipient_id="rec-a", domain="OTHER-DOMAIN"
    )
    assert kek1 != derive_kek(ss, salt=os.urandom(32), document_id="doc-1", recipient_id="rec-a")

    with pytest.raises(KeyDerivationError):
        hkdf_sha256(b"", salt=salt, info=b"ctx")
    with pytest.raises(KeyDerivationError):
        hkdf_sha256(ss, salt=b"", info=b"ctx")


# --- SHA-256 hashing tests ---


def test_sha256_hashing_functions() -> None:
    sample = b"veritas-document-bytes"
    digest_bytes = sha256_bytes(sample)
    digest_hex = sha256_hex(sample)
    assert len(digest_bytes) == 32
    assert len(digest_hex) == 64
    assert digest_bytes.hex() == digest_hex
    assert hash_document_bytes(sample) == digest_hex
    assert hash_encrypted_bytes(sample) == digest_hex

    assert hash_canonical_payload({"b": 1, "a": 2}) == hash_canonical_payload(
        {"a": 2, "b": 1}
    )

    kp = generate_kem_keypair()
    fp = public_key_fingerprint(kp.public_key)
    assert len(fp) == 64
    assert fp == sha256_hex(kp.public_key)
