"""Backend verification and persistence for ML-DSA-65 signed decryption provenance."""

from __future__ import annotations

import json
from uuid import UUID

from fastapi import status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.app.core.exceptions import VeritasAPIError
from backend.app.models.distribution import DocumentDistribution
from backend.app.models.document import Document
from backend.app.models.provenance import ProvenanceEventRecord
from backend.app.models.recipient import Recipient
from backend.app.schemas.provenance import (
    ProvenanceEventPayload,
    ProvenanceListResponse,
    ProvenanceRecordResponse,
    ProvenanceSubmissionRequest,
)
from shared.provenance import (
    ProvenanceValidationError,
    SignedProvenanceRecord,
    verify_signed_provenance_record,
)


def _record_to_response(
    row: ProvenanceEventRecord,
    *,
    idempotent_replay: bool = False,
) -> ProvenanceRecordResponse:
    event_dict = json.loads(row.canonical_event_json)
    event_payload = ProvenanceEventPayload.model_validate(event_dict)
    return ProvenanceRecordResponse(
        id=row.id,
        event_id=row.event_id,
        event_type=row.event_type,
        schema_version=row.schema_version,
        document_id=row.document_id,
        recipient_id=row.recipient_id,
        session_id=row.session_id,
        watermark_id=row.watermark_id,
        watermark_version=row.watermark_version,
        original_sha256=row.original_sha256,
        watermarked_sha256=row.watermarked_sha256,
        signature_algorithm=row.signature_algorithm,
        key_fingerprint=row.key_fingerprint,
        encryption_algorithm=row.encryption_algorithm,
        kem_algorithm=row.kem_algorithm,
        kdf_algorithm=row.kdf_algorithm,
        watermark_algorithm=row.watermark_algorithm,
        event_timestamp=row.event_timestamp,
        canonical_event_hash=row.canonical_event_hash,
        signature_domain=row.signature_domain,
        signature_b64=row.signature_b64,
        verified_by_server=row.verified_by_server,
        ledger_status=row.ledger_status,  # type: ignore[arg-type]
        anchored_block_height=row.anchored_block_height,
        anchored_block_hash=row.anchored_block_hash,
        anchored_at=row.anchored_at,
        quorum_signatures_count=row.quorum_signatures_count,
        ledger_error_message=row.ledger_error_message,
        received_at=row.received_at,
        idempotent_replay=idempotent_replay,
        event=event_payload,
    )


def submit_provenance_event(
    db: Session,
    submission: ProvenanceSubmissionRequest,
) -> tuple[ProvenanceRecordResponse, bool]:
    """Verify a signed DECRYPTION_PROVENANCE submission and persist as pending ledger anchoring.

    Returns `(response, created)` where `created` is `True` for a newly persisted
    record (HTTP 201) and `False` for an identical idempotent replay (HTTP 200).
    """
    try:
        signed_record = SignedProvenanceRecord.from_dict(submission.model_dump())
    except ProvenanceValidationError as exc:
        raise VeritasAPIError(
            str(exc),
            code="INVALID_PROVENANCE_PAYLOAD",
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        ) from exc

    ev = signed_record.event
    document = db.scalar(select(Document).where(Document.id == ev.document_id))
    if document is None:
        raise VeritasAPIError(
            f"Document '{ev.document_id}' was not found.",
            code="DOCUMENT_NOT_FOUND",
            status_code=status.HTTP_404_NOT_FOUND,
        )

    if ev.original_sha256 != document.original_sha256:
        raise VeritasAPIError(
            "Provenance original_sha256 does not match the registered document hash.",
            code="DOCUMENT_HASH_MISMATCH",
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        )

    recipient = db.scalar(select(Recipient).where(Recipient.id == ev.recipient_id))
    if recipient is None:
        raise VeritasAPIError(
            f"Recipient '{ev.recipient_id}' was not found.",
            code="RECIPIENT_NOT_FOUND",
            status_code=status.HTTP_404_NOT_FOUND,
        )

    distribution = db.scalar(
        select(DocumentDistribution).where(
            DocumentDistribution.document_id == document.id,
            DocumentDistribution.recipient_id == recipient.id,
        )
    )
    if distribution is None:
        raise VeritasAPIError(
            "No distribution authorization binds this recipient to the specified document.",
            code="DISTRIBUTION_NOT_FOUND",
            status_code=status.HTTP_404_NOT_FOUND,
        )

    if (
        ev.encryption_algorithm != document.encryption_algorithm
        or ev.kem_algorithm != distribution.kem_algorithm
        or ev.kdf_algorithm != distribution.hkdf_algorithm
    ):
        raise VeritasAPIError(
            "Provenance cryptographic parameters do not match the distributed document envelope.",
            code="CRYPTO_PARAM_MISMATCH",
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        )

    if (
        recipient.dsa_algorithm != signed_record.signature_algorithm
        or recipient.dsa_key_fingerprint != signed_record.key_fingerprint
    ):
        raise VeritasAPIError(
            "Provenance signing key fingerprint does not match the recipient's registered ML-DSA-65 public key.",
            code="KEY_FINGERPRINT_MISMATCH",
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    if not verify_signed_provenance_record(
        signed_record,
        dsa_public_key=recipient.dsa_public_key,
        expected_fingerprint=recipient.dsa_key_fingerprint,
    ):
        raise VeritasAPIError(
            "ML-DSA-65 signature verification failed against the recipient's registered public key.",
            code="INVALID_PROVENANCE_SIGNATURE",
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    canonical_hash = signed_record.event_hash_hex()
    existing = db.scalar(
        select(ProvenanceEventRecord).where(ProvenanceEventRecord.event_id == ev.event_id)
    )
    if existing is not None:
        if (
            existing.canonical_event_hash == canonical_hash
            and existing.signature_b64 == signed_record.signature_b64
        ):
            return _record_to_response(existing, idempotent_replay=True), False
        raise VeritasAPIError(
            f"Provenance event_id '{ev.event_id}' already exists with a conflicting payload or signature.",
            code="PROVENANCE_CONFLICT",
            status_code=status.HTTP_409_CONFLICT,
        )

    row = ProvenanceEventRecord(
        event_id=ev.event_id,
        event_type=ev.event_type,
        schema_version=ev.schema_version,
        document_id=ev.document_id,
        recipient_id=ev.recipient_id,
        session_id=ev.session_id,
        watermark_id=ev.watermark_id,
        watermark_version=ev.watermark_version,
        original_sha256=ev.original_sha256,
        watermarked_sha256=ev.watermarked_sha256,
        signature_algorithm=ev.signature_algorithm,
        key_fingerprint=ev.key_fingerprint,
        encryption_algorithm=ev.encryption_algorithm,
        kem_algorithm=ev.kem_algorithm,
        kdf_algorithm=ev.kdf_algorithm,
        watermark_algorithm=ev.watermark_algorithm,
        event_timestamp=ev.event_timestamp,
        canonical_event_hash=canonical_hash,
        canonical_event_json=ev.canonical_json(),
        signature_domain=signed_record.domain,
        signature_b64=signed_record.signature_b64,
        verified_by_server=True,
        ledger_status="pending_ledger",
    )
    db.add(row)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raced = db.scalar(
            select(ProvenanceEventRecord).where(ProvenanceEventRecord.event_id == ev.event_id)
        )
        if raced is not None:
            if (
                raced.canonical_event_hash == canonical_hash
                and raced.signature_b64 == signed_record.signature_b64
            ):
                return _record_to_response(raced, idempotent_replay=True), False
            raise VeritasAPIError(
                f"Provenance event_id '{ev.event_id}' already exists with a conflicting payload or signature.",
                code="PROVENANCE_CONFLICT",
                status_code=status.HTTP_409_CONFLICT,
            ) from exc
        raise VeritasAPIError(
            "Failed to persist verified provenance record.",
            code="PROVENANCE_PERSISTENCE_ERROR",
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        ) from exc

    db.refresh(row)
    return _record_to_response(row, idempotent_replay=False), True


def get_provenance_event(db: Session, event_id: UUID) -> ProvenanceRecordResponse:
    """Return one stored provenance record by canonical event_id."""
    row = db.scalar(
        select(ProvenanceEventRecord).where(ProvenanceEventRecord.event_id == str(event_id))
    )
    if row is None:
        raise VeritasAPIError(
            f"Provenance event '{event_id}' was not found.",
            code="PROVENANCE_NOT_FOUND",
            status_code=status.HTTP_404_NOT_FOUND,
        )
    return _record_to_response(row)


def list_provenance_events(
    db: Session,
    *,
    page: int = 1,
    page_size: int = 20,
    document_id: UUID | None = None,
    recipient_id: UUID | None = None,
    watermark_id: str | None = None,
    ledger_status: str | None = None,
) -> ProvenanceListResponse:
    """List verified provenance records with optional filtering and pagination."""
    stmt = select(ProvenanceEventRecord)
    if document_id is not None:
        stmt = stmt.where(ProvenanceEventRecord.document_id == str(document_id))
    if recipient_id is not None:
        stmt = stmt.where(ProvenanceEventRecord.recipient_id == str(recipient_id))
    if watermark_id is not None:
        stmt = stmt.where(ProvenanceEventRecord.watermark_id == watermark_id.lower())
    if ledger_status is not None:
        stmt = stmt.where(ProvenanceEventRecord.ledger_status == ledger_status)

    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.scalars(
        stmt.order_by(ProvenanceEventRecord.received_at.desc(), ProvenanceEventRecord.event_id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()

    return ProvenanceListResponse(
        items=[_record_to_response(row) for row in rows],
        total=int(total),
        page=page,
        page_size=page_size,
    )
