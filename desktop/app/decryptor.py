"""Recipient identity verification, decryption, mandatory watermarking, and atomic save."""

from __future__ import annotations

import os
import uuid
from dataclasses import dataclass, field, replace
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
    ProvenanceError,
    ProvenanceOutboxError,
    ProvenanceSigningError,
    RecipientIdentityMismatchError,
    UnsupportedDocumentTypeError,
    WatermarkVerificationError,
)
from desktop.app.package_importer import ParsedVeritasPackage
from desktop.app.provenance_outbox import ProvenanceOutboxStore
from desktop.app.vault import KeyVaultManager
from shared.provenance import (
    PROVENANCE_SCHEMA_VERSION,
    ProvenanceValidationError,
    SignedProvenanceRecord,
    WATERMARK_ALGORITHM_ID,
    build_provenance_event,
    normalize_utc_timestamp,
    sign_provenance_event,
)
from watermark_engine import (
    WatermarkError,
    create_watermark_payload,
    embed_watermark_bytes,
    extract_watermark_bytes,
)


@dataclass(frozen=True)
class DecryptedDocumentResult:
    """Verified, watermarked in-memory PDF ready for safe local persistence.

    Only watermarked PDF bytes are retained; unwatermarked plaintext is discarded
    immediately after in-memory watermark embedding.
    """

    document_id: str
    title: str
    original_filename: str
    recipient_id: str
    encryption_algorithm: str
    original_sha256: str
    watermarked_sha256: str
    original_file_size_bytes: int
    watermarked_file_size_bytes: int
    watermark_id_hex: str
    watermark_version: int
    watermark_status: str
    watermark_confidence: float
    watermark_bit_agreement: float
    verified_at: str
    watermarked_bytes: bytes = field(repr=False)
    session_id: str = ""
    provenance_event_id: str = ""
    signing_key_fingerprint: str = ""
    provenance_status: str = ""
    signed_provenance: SignedProvenanceRecord | None = field(default=None, repr=False)
    receipt_committed: bool = False
    receipt_exported_path: str | None = None

    def __repr__(self) -> str:
        return (
            f"DecryptedDocumentResult(document_id={self.document_id!r}, "
            f"watermark_id_hex={self.watermark_id_hex!r}, "
            f"watermark_status={self.watermark_status!r}, "
            f"provenance_event_id={self.provenance_event_id!r})"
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
    outbox_store: ProvenanceOutboxStore | None = None,
    cancel_check: Callable[[], bool] | None = None,
    stage_callback: Callable[[str], None] | None = None,
) -> DecryptedDocumentResult:
    """Decrypt package in memory, embed & verify watermark, sign provenance, and persist to outbox."""
    if stage_callback:
        stage_callback("Recipient identity verification")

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
        stage_callback("Document decryption")

    plaintext: bytes | None = None
    watermarked_bytes: bytes | None = None
    try:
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
            raise DecryptionCancelledError("Decryption cancelled by user.")

        if stage_callback:
            stage_callback("Original document integrity verification")

        expected_sha256 = package.manifest["plaintext_sha256"]
        actual_sha256 = hash_document_bytes(plaintext)
        if actual_sha256 != expected_sha256:
            raise IntegrityVerificationError(
                "Decrypted plaintext SHA-256 does not match authenticated manifest."
            )

        if len(plaintext) != package.manifest["file_size_bytes"]:
            raise IntegrityVerificationError(
                "Decrypted file size does not match authenticated manifest."
            )

        if not plaintext.startswith(b"%PDF-"):
            raise UnsupportedDocumentTypeError(
                "Decrypted content is not a valid PDF document (%PDF- header missing)."
            )

        original_size = len(plaintext)

        if cancel_check and cancel_check():
            raise DecryptionCancelledError("Decryption cancelled by user.")

        if stage_callback:
            stage_callback("Session watermark generation")

        # Session-unique 128-bit CSPRNG watermark ID (unkeyed v2 until ML-DSA provenance milestone;
        # never uses a shared HMAC secret across recipients).
        wm_payload = create_watermark_payload()

        if cancel_check and cancel_check():
            raise DecryptionCancelledError("Decryption cancelled by user.")

        if stage_callback:
            stage_callback("Watermark embedding")

        try:
            watermarked_bytes, _ = embed_watermark_bytes(plaintext, wm_payload)
        except WatermarkError as exc:
            raise WatermarkVerificationError(
                f"Failed to embed session watermark into PDF: {exc}"
            ) from exc

        # Release unwatermarked plaintext immediately once watermarked copy exists
        plaintext = None

        if cancel_check and cancel_check():
            raise DecryptionCancelledError("Decryption cancelled by user.")

        if stage_callback:
            stage_callback("Watermark extraction and verification")

        try:
            extraction = extract_watermark_bytes(watermarked_bytes)
        except WatermarkError as exc:
            raise WatermarkVerificationError(
                f"Failed to verify embedded session watermark: {exc}"
            ) from exc

        if (
            extraction.status != "EXTRACTED"
            or extraction.payload is None
            or extraction.watermark_id_hex != wm_payload.watermark_id_hex
            or extraction.payload_version != wm_payload.version
        ):
            raise WatermarkVerificationError(
                "Embedded watermark verification failed: extracted ID did not match session ID."
            )

        if cancel_check and cancel_check():
            raise DecryptionCancelledError("Decryption cancelled by user.")

        watermarked_sha256 = hash_document_bytes(watermarked_bytes)
        verified_at = normalize_utc_timestamp()
        session_id = str(uuid.uuid4())
        event_id = str(uuid.uuid4())

        if stage_callback:
            stage_callback("Provenance signing")

        try:
            provenance_event = build_provenance_event(
                event_id=event_id,
                document_id=package.document_id,
                recipient_id=bound_recipient_id,
                session_id=session_id,
                watermark_id=wm_payload.watermark_id_hex,
                original_sha256=actual_sha256,
                watermarked_sha256=watermarked_sha256,
                key_fingerprint=unlocked.metadata.dsa_key_fingerprint,
                event_timestamp=verified_at,
                watermark_version=wm_payload.version,
                encryption_algorithm=package.document_bundle.algorithm,
                kem_algorithm=package.envelope.kem_algorithm,
                kdf_algorithm=package.envelope.hkdf_algorithm,
                signature_algorithm=unlocked.metadata.dsa_algorithm,
                watermark_algorithm=WATERMARK_ALGORITHM_ID,
            )
            signed_record = sign_provenance_event(
                provenance_event,
                dsa_secret_key=unlocked.dsa_keypair.secret_key,
                dsa_public_key=unlocked.metadata.dsa_public_key,
            )
        except (ProvenanceValidationError, CryptoError) as exc:
            raise ProvenanceSigningError(
                f"Failed to create or verify ML-DSA-65 decryption provenance record: {exc}"
            ) from exc

        if cancel_check and cancel_check():
            raise DecryptionCancelledError("Decryption cancelled by user.")

        if stage_callback:
            stage_callback("Provenance outbox persistence")

        target_outbox = outbox_store or ProvenanceOutboxStore(vault_manager.config)
        try:
            outbox_item = target_outbox.save_signed_record(
                signed_record,
                dsa_public_key=unlocked.metadata.dsa_public_key,
            )
        except ProvenanceError:
            raise
        except OSError as exc:
            raise ProvenanceOutboxError(
                f"Failed to persist signed provenance event to local outbox: {exc}"
            ) from exc

        result = DecryptedDocumentResult(
            document_id=package.document_id,
            title=package.title,
            original_filename=sanitize_pdf_filename(package.original_filename),
            recipient_id=bound_recipient_id,
            encryption_algorithm=package.document_bundle.algorithm,
            original_sha256=actual_sha256,
            watermarked_sha256=watermarked_sha256,
            original_file_size_bytes=original_size,
            watermarked_file_size_bytes=len(watermarked_bytes),
            watermark_id_hex=wm_payload.watermark_id_hex,
            watermark_version=wm_payload.version,
            watermark_status=extraction.status,
            watermark_confidence=extraction.confidence,
            watermark_bit_agreement=extraction.bit_agreement_ratio,
            verified_at=verified_at,
            watermarked_bytes=watermarked_bytes,
            session_id=session_id,
            provenance_event_id=outbox_item.event_id,
            signing_key_fingerprint=unlocked.metadata.dsa_key_fingerprint,
            provenance_status="SIGNED_OUTBOX",
            signed_provenance=signed_record,
        )
        watermarked_bytes = None
        return result
    finally:
        # Release transient references; Python immutable bytes cannot be deterministically zeroed in RAM.
        plaintext = None
        watermarked_bytes = None


def mark_receipt_committed(
    result: DecryptedDocumentResult,
    *,
    outbox_store: ProvenanceOutboxStore | None = None,
    exported_path: Path | None = None,
) -> DecryptedDocumentResult:
    """Confirm outbox receipt persistence/export before saving the watermarked PDF."""
    if not isinstance(result, DecryptedDocumentResult):
        raise WatermarkVerificationError(
            "Only a verified DecryptedDocumentResult can confirm receipt commitment."
        )
    if (
        result.provenance_status != "SIGNED_OUTBOX"
        or result.signed_provenance is None
        or not result.provenance_event_id
        or result.signed_provenance.event.schema_version != PROVENANCE_SCHEMA_VERSION
    ):
        raise ProvenanceSigningError(
            "Cannot confirm receipt commitment without a verified ML-DSA-65 provenance outbox record."
        )
    if outbox_store is not None:
        item = outbox_store.load_item(result.provenance_event_id)
        if item.event_hash_hex != result.signed_provenance.event_hash_hex():
            raise ProvenanceOutboxError(
                "Stored outbox provenance record does not match the in-memory signed event."
            )
    resolved_path = (
        str(Path(exported_path).resolve())
        if exported_path is not None
        else result.receipt_exported_path
    )
    return replace(
        result,
        receipt_committed=True,
        receipt_exported_path=resolved_path,
    )


def commit_provenance_receipt(
    result: DecryptedDocumentResult,
    destination: Path,
    *,
    outbox_store: ProvenanceOutboxStore,
    allow_overwrite: bool = False,
) -> tuple[Path, DecryptedDocumentResult]:
    """Export the signed provenance receipt JSON atomically (0600) and mark commitment."""
    verified = mark_receipt_committed(result, outbox_store=outbox_store)
    exported = outbox_store.export_signed_record(
        verified.provenance_event_id,
        destination,
        allow_overwrite=allow_overwrite,
    )
    committed = mark_receipt_committed(
        verified,
        outbox_store=outbox_store,
        exported_path=exported,
    )
    return exported, committed


def save_verified_pdf(
    result: DecryptedDocumentResult,
    destination: Path,
    *,
    allow_overwrite: bool = False,
    require_receipt_commitment: bool = False,
    outbox_store: ProvenanceOutboxStore | None = None,
) -> Path:
    """Atomically write only a watermark-verified PDF result to destination (0600)."""
    if not isinstance(result, DecryptedDocumentResult):
        raise WatermarkVerificationError(
            "Only a verified DecryptedDocumentResult can be saved."
        )
    if result.watermark_status != "EXTRACTED" or not result.watermark_id_hex:
        raise WatermarkVerificationError(
            "Refusing to save document without verified forensic watermark."
        )
    if (
        result.provenance_status != "SIGNED_OUTBOX"
        or result.signed_provenance is None
        or not result.provenance_event_id
        or result.signed_provenance.event.schema_version != PROVENANCE_SCHEMA_VERSION
    ):
        raise ProvenanceSigningError(
            "Refusing to save document without verified ML-DSA-65 provenance outbox record."
        )
    if outbox_store is not None:
        item = outbox_store.load_item(result.provenance_event_id)
        if item.event_hash_hex != result.signed_provenance.event_hash_hex():
            raise ProvenanceOutboxError(
                "Refusing to save document: provenance outbox record mismatches signed event."
            )
    if require_receipt_commitment and not result.receipt_committed:
        raise ProvenanceSigningError(
            "Receipt commitment policy requires exporting or confirming the signed "
            "DECRYPTION_PROVENANCE receipt before saving the watermarked PDF."
        )

    pdf_bytes = result.watermarked_bytes
    if not isinstance(pdf_bytes, (bytes, bytearray)) or not pdf_bytes.startswith(b"%PDF-"):
        raise UnsupportedDocumentTypeError("Refusing to save non-PDF payload.")
    if hash_document_bytes(pdf_bytes) != result.watermarked_sha256:
        raise WatermarkVerificationError(
            "Watermarked PDF bytes failed in-memory digest verification before save."
        )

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
        with os.fdopen(fd, "wb") as handle:
            handle.write(bytes(pdf_bytes))
            handle.flush()
            os.fsync(handle.fileno())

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
        raise PackageSaveError(f"Failed to save watermarked PDF: {exc}") from exc
