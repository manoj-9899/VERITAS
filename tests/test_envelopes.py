"""Tests for multi-recipient ML-KEM-768 key envelopes and E2E encrypted document recovery."""

from __future__ import annotations

from dataclasses import replace

import pytest

from crypto_engine.envelopes import (
    ENVELOPE_VERSION,
    EncryptedDocumentBundle,
    RecipientKeyEnvelope,
    decrypt_document_with_envelope,
    encrypt_document_for_recipients,
    unwrap_dek_from_envelope,
)
from crypto_engine.exceptions import EnvelopeError
from crypto_engine.kem import KEM_ALGORITHM, generate_kem_keypair
from crypto_engine.key_derivation import HKDF_ALGORITHM
from crypto_engine.symmetric import SYMMETRIC_ALGORITHM


def _flip_byte(data: bytes, index: int = 0) -> bytes:
    mutable = bytearray(data)
    mutable[index] ^= 0x01
    return bytes(mutable)


def test_multi_recipient_envelope_creation_and_recovery() -> None:
    alice = generate_kem_keypair()
    bob = generate_kem_keypair()
    document_bytes = b"%PDF-1.7\nConfidential VERITAS Prototype Test\n\x00\xfe\xff"

    bundle, envelopes = encrypt_document_for_recipients(
        plaintext=document_bytes,
        document_id="doc-2026-001",
        recipient_public_keys={
            "alice": alice.public_key,
            "bob": bob.public_key,
        },
    )

    assert set(envelopes.keys()) == {"alice", "bob"}
    env_a = envelopes["alice"]
    env_b = envelopes["bob"]

    # Both recipients share the exact same single document ciphertext
    assert bundle.algorithm == SYMMETRIC_ALGORITHM
    assert bundle.version == ENVELOPE_VERSION

    # Envelopes are distinct and contain required public metadata only
    assert env_a.kem_ciphertext != env_b.kem_ciphertext
    assert env_a.wrapped_dek != env_b.wrapped_dek
    assert env_a.kem_algorithm == KEM_ALGORITHM
    assert env_a.hkdf_algorithm == HKDF_ALGORITHM
    assert env_a.wrapping_algorithm == SYMMETRIC_ALGORITHM

    # Recover DEKs independently and verify they match
    dek_a = unwrap_dek_from_envelope(
        env_a,
        alice.secret_key,
        expected_recipient_id="alice",
        expected_document_id="doc-2026-001",
    )
    dek_b = unwrap_dek_from_envelope(
        env_b,
        bob.secret_key,
        expected_recipient_id="bob",
        expected_document_id="doc-2026-001",
    )
    assert dek_a == dek_b
    assert len(dek_a) == 32

    # Neither unwrapped DEK nor private keys appear in serialized envelopes
    env_a_dict = env_a.to_dict()
    assert "secret_key" not in str(env_a_dict)
    assert dek_a.hex() not in str(env_a_dict)


def test_wrong_recipient_cannot_unwrap_envelope() -> None:
    alice = generate_kem_keypair()
    bob = generate_kem_keypair()

    _, envelopes = encrypt_document_for_recipients(
        plaintext=b"sensitive binary payload",
        document_id="doc-2026-002",
        recipient_public_keys={"alice": alice.public_key, "bob": bob.public_key},
    )

    with pytest.raises(EnvelopeError):
        unwrap_dek_from_envelope(envelopes["bob"], alice.secret_key)

    with pytest.raises(EnvelopeError):
        unwrap_dek_from_envelope(
            envelopes["alice"],
            alice.secret_key,
            expected_recipient_id="bob",
        )


def test_modified_envelope_fields_fail_authentication() -> None:
    alice = generate_kem_keypair()
    bundle, envelopes = encrypt_document_for_recipients(
        plaintext=b"tamper-check-document",
        document_id="doc-2026-003",
        recipient_public_keys={"alice": alice.public_key},
    )
    env = envelopes["alice"]

    tampered_variants = [
        replace(env, wrapped_dek=_flip_byte(env.wrapped_dek, 0)),
        replace(env, wrapping_nonce=_flip_byte(env.wrapping_nonce, 0)),
        replace(env, kem_ciphertext=_flip_byte(env.kem_ciphertext, 42)),
        replace(env, hkdf_salt=_flip_byte(env.hkdf_salt, 5)),
        replace(env, recipient_id="mallory"),
        replace(env, document_id="doc-other"),
        replace(
            env,
            authenticated_metadata={
                **env.authenticated_metadata,
                "doc_sha256": "0" * 64,
            },
        ),
    ]

    for bad_env in tampered_variants:
        with pytest.raises(EnvelopeError):
            unwrap_dek_from_envelope(bad_env, alice.secret_key)

    # Also verify tampering with encrypted document bundle fails
    with pytest.raises(EnvelopeError):
        decrypt_document_with_envelope(
            replace(bundle, ciphertext=_flip_byte(bundle.ciphertext, 0)),
            env,
            alice.secret_key,
        )


def test_end_to_end_serialized_document_distribution_and_recovery() -> None:
    alice = generate_kem_keypair()
    bob = generate_kem_keypair()
    original_pdf = b"%PDF-1.7\n1 0 obj\n<< /Title (VERITAS Test) >>\nendobj\n"

    bundle, envelopes = encrypt_document_for_recipients(
        plaintext=original_pdf,
        document_id="doc-e2e-99",
        recipient_public_keys={"alice": alice.public_key, "bob": bob.public_key},
    )

    # Simulate JSON serialization across storage / offline transfer
    rehydrated_bundle = EncryptedDocumentBundle.from_dict(bundle.to_dict())
    rehydrated_env_alice = RecipientKeyEnvelope.from_dict(envelopes["alice"].to_dict())
    rehydrated_env_bob = RecipientKeyEnvelope.from_dict(envelopes["bob"].to_dict())

    recovered_alice = decrypt_document_with_envelope(
        rehydrated_bundle,
        rehydrated_env_alice,
        alice.secret_key,
        expected_recipient_id="alice",
    )
    recovered_bob = decrypt_document_with_envelope(
        rehydrated_bundle,
        rehydrated_env_bob,
        bob.secret_key,
        expected_recipient_id="bob",
    )

    assert recovered_alice == original_pdf
    assert recovered_bob == original_pdf
