"""Recipient identity verification, local decryption, and atomic PDF persistence."""

from __future__ import annotations

import os
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from crypto_engine.envelopes import decrypt_document_with_envelope
from crypto_engine.exceptions import CryptoError
from crypto_engine.hashing import hash_document_bytes
from desktop.app.exceptions import (
    DecryptionCancelledError,
    DestinationExistsError,
    IntegrityVerificationError,
    PackageSaveError,
    RecipientIdentityMismatchError,
    UnsupportedDocumentTypeError,
)
from desktop.app.package_importer import ParsedVeritasPackage
from desktop.app.vault import KeyVaultManager


@dataclass(frozen=True)
class DecryptedDocumentResult:
    """Verified in-memory decryption output ready for safe user-directed PDF saving."""

    document_id: str
    title: str
    original_filename: str
    recipient_id: str
    encryption_algorithm: str
    plaintext_sha256: str
    file_size_bytes: int
    verified_at: str
    plaintext_bytes: bytes = field(repr=False)

    def __repr__(self) -> str:
        return (
            f"DecryptedDocumentResult(document_id={self.document_id!r}, "
            f"title={self.title!r}, sha256={self.plaintext_sha256[:16]!r})"
        )


def sanitize_pdf_filename(raw_filename: str) -> str:
    """Produce a safe local PDF filename for save-file dialogs."""
    base = Path(raw_filename or "decrypted_document.pdf").name
    cleaned = "".join(ch for ch in base if ch.isprintable() and ch not in "/\\<>:\"|?*")
    cleaned = cleaned.strip()
    if not cleaned:
        cleaned = "decrypted_document.pdf"
    if not cleaned.lower().endswith(".pdf"):
        cleaned = f"{cleaned}.pdf"
    return cleaned


def decrypt_verified_package(
    package: ParsedVeritasPackage,
    vault_manager: KeyVaultManager,
    *,
    cancel_check: Callable[[], bool] | None = None,
    stage_callback: Callable[[str], None] | None = None,
) -> DecryptedDocumentResult:
    """Verify recipient identity binding, recover DEK via ML-KEM-768, and decrypt PDF."""
    unlocked = vault_manager.get_unlocked_identity()

    bound_recipient_id = vault_manager.get_registered_recipient_id()
    if bound_recipient_id is None:
        raise RecipientIdentityMismatchError(
            "No backend Recipient UUID is bound to this local vault yet. "
            "Bind your registered Recipient UUID in 'My Cryptographic Keys' first."
        )

    if (
        package.envelope.recipient_id != bound_recipient_id
        or package.recipient_id != bound_recipient_id
    ):
        raise RecipientIdentityMismatchError(
            "Package recipient ID does not match the Recipient UUID bound to this vault."
        )

    if cancel_check and cancel_check():
        raise DecryptionCancelledError("Decryption cancelled by user.")

    if stage_callback:
        stage_callback("Decrypting")

    try:
        plaintext = decrypt_document_with_envelope(
            package.document_bundle,
            package.envelope,
            unlocked.kem_keypair.secret_key,
            expected_recipient_id=bound_recipient_id,
        )
    except CryptoError as exc:
        raise IntegrityVerificationError(
            f"Cryptographic authentication or decryption failed: {exc}"
        ) from exc

    if cancel_check and cancel_check():
        del plaintext
        raise DecryptionCancelledError("Decryption cancelled by user.")

    if stage_callback:
        stage_callback("Integrity verification")

    expected_sha256 = package.manifest["plaintext_sha256"]
    actual_sha256 = hash_document_bytes(plaintext)
    if actual_sha256 != expected_sha256:
        del plaintext
        raise IntegrityVerificationError(
            "Decrypted plaintext SHA-256 does not match authenticated manifest."
        )

    if len(plaintext) != package.manifest["file_size_bytes"]:
        del plaintext
        raise IntegrityVerificationError(
            "Decrypted file size does not match authenticated manifest."
        )

    if not plaintext.startswith(b"%PDF-"):
        del plaintext
        raise UnsupportedDocumentTypeError(
            "Decrypted content is not a valid PDF document (%PDF- header missing)."
        )

    return DecryptedDocumentResult(
        document_id=package.document_id,
        title=package.title,
        original_filename=sanitize_pdf_filename(package.original_filename),
        recipient_id=bound_recipient_id,
        encryption_algorithm=package.document_bundle.algorithm,
        plaintext_sha256=actual_sha256,
        file_size_bytes=len(plaintext),
        verified_at=datetime.now(timezone.utc).isoformat(),
        plaintext_bytes=plaintext,
    )


def save_verified_pdf(
    plaintext_bytes: bytes,
    destination: Path,
    *,
    allow_overwrite: bool = False,
) -> Path:
    """Atomically write verified PDF bytes to destination with restrictive permissions."""
    if not isinstance(plaintext_bytes, (bytes, bytearray)) or not plaintext_bytes.startswith(
        b"%PDF-"
    ):
        raise UnsupportedDocumentTypeError("Refusing to save non-PDF decrypted payload.")

    target = Path(destination).resolve()
    if target.suffix.lower() != ".pdf":
        raise UnsupportedDocumentTypeError("Destination filename must end with '.pdf'.")

    if target.exists() and not allow_overwrite:
        raise DestinationExistsError(
            f"Destination file already exists: {target.name}"
        )

    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target.parent / f".tmp-{uuid.uuid4().hex}.pdf"
    try:
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(bytes(plaintext_bytes))
                handle.flush()
                os.fsync(handle.fileno())
        except Exception:
            raise

        if target.exists() and not allow_overwrite:
            raise DestinationExistsError(f"Destination file already exists: {target.name}")

        os.replace(tmp_path, target)
        try:
            os.chmod(target, 0o600)
        except OSError:
            pass
        return target
    except DestinationExistsError:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise
    except OSError as exc:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise PackageSaveError(f"Failed to save decrypted PDF: {exc}") from exc
