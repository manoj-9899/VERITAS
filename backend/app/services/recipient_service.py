"""Business logic for recipient registration, validation, and revocation."""

from __future__ import annotations

import base64
import binascii
import logging
import math
from datetime import datetime, timezone
from uuid import UUID

from fastapi import status
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from backend.app.core.exceptions import VeritasAPIError
from backend.app.models.recipient import Recipient
from backend.app.schemas.recipient import (
    RecipientCreateRequest,
    RecipientKeyInfoResponse,
    RecipientListResponse,
    RecipientResponse,
    RecipientRevokeRequest,
    RecipientStatus,
    RecipientUpdateRequest,
)
from crypto_engine.hashing import public_key_fingerprint
from crypto_engine.kem import (
    KEM_ALGORITHM,
    PUBLIC_KEY_BYTES as KEM_PUBLIC_KEY_BYTES,
)
from crypto_engine.signatures import (
    PUBLIC_KEY_BYTES as DSA_PUBLIC_KEY_BYTES,
    SIGNATURE_ALGORITHM,
)


logger = logging.getLogger("veritas.recipients")


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _decode_and_validate_public_key(
    key_b64: str,
    *,
    algorithm: str,
    expected_algorithm: str,
    expected_length: int,
    key_label: str,
) -> bytes:
    """Decode base64 public key material and verify algorithm + byte length."""
    if algorithm != expected_algorithm:
        raise VeritasAPIError(
            f"Unsupported {key_label} algorithm '{algorithm}'. Expected '{expected_algorithm}'.",
            code="UNSUPPORTED_KEY_ALGORITHM",
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        )

    try:
        raw_key = base64.b64decode(key_b64.strip().encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error) as exc:
        raise VeritasAPIError(
            f"Malformed base64 encoding for {key_label} public key.",
            code="INVALID_PUBLIC_KEY",
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        ) from exc

    if len(raw_key) != expected_length:
        raise VeritasAPIError(
            f"Invalid {expected_algorithm} public key size: expected {expected_length} bytes, got {len(raw_key)}.",
            code="INVALID_PUBLIC_KEY",
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        )

    return raw_key


def _to_recipient_response(recipient: Recipient) -> RecipientResponse:
    return RecipientResponse(
        id=UUID(recipient.id),
        recipient_code=recipient.recipient_code,
        full_name=recipient.full_name,
        email=recipient.email,
        department=recipient.department,
        designation=recipient.designation,
        status=recipient.status,  # type: ignore[arg-type]
        eligible_for_distribution=(recipient.status == "active"),
        kem_algorithm=recipient.kem_algorithm,
        kem_key_fingerprint=recipient.kem_key_fingerprint,
        dsa_algorithm=recipient.dsa_algorithm,
        dsa_key_fingerprint=recipient.dsa_key_fingerprint,
        key_registered_at=recipient.key_registered_at,
        revoked_at=recipient.revoked_at,
        revocation_reason=recipient.revocation_reason,
        created_at=recipient.created_at,
        updated_at=recipient.updated_at,
    )


def register_recipient(db: Session, payload: RecipientCreateRequest) -> RecipientResponse:
    """Register a new recipient with validated ML-KEM-768 and ML-DSA-65 public keys."""
    kem_pk = _decode_and_validate_public_key(
        payload.kem_public_key_b64,
        algorithm=payload.kem_algorithm,
        expected_algorithm=KEM_ALGORITHM,
        expected_length=KEM_PUBLIC_KEY_BYTES,
        key_label="ML-KEM",
    )
    dsa_pk = _decode_and_validate_public_key(
        payload.dsa_public_key_b64,
        algorithm=payload.dsa_algorithm,
        expected_algorithm=SIGNATURE_ALGORITHM,
        expected_length=DSA_PUBLIC_KEY_BYTES,
        key_label="ML-DSA",
    )

    kem_fingerprint = public_key_fingerprint(kem_pk)
    dsa_fingerprint = public_key_fingerprint(dsa_pk)

    if (
        payload.kem_key_fingerprint is not None
        and payload.kem_key_fingerprint != kem_fingerprint
    ):
        raise VeritasAPIError(
            "Provided ML-KEM-768 key fingerprint does not match the supplied public key.",
            code="KEY_FINGERPRINT_MISMATCH",
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        )
    if (
        payload.dsa_key_fingerprint is not None
        and payload.dsa_key_fingerprint != dsa_fingerprint
    ):
        raise VeritasAPIError(
            "Provided ML-DSA-65 key fingerprint does not match the supplied public key.",
            code="KEY_FINGERPRINT_MISMATCH",
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        )

    existing_code = db.scalar(
        select(Recipient).where(Recipient.recipient_code == payload.recipient_code)
    )
    if existing_code is not None:
        raise VeritasAPIError(
            f"Recipient code '{payload.recipient_code}' is already registered.",
            code="DUPLICATE_RECIPIENT_CODE",
            status_code=status.HTTP_409_CONFLICT,
        )

    if payload.email is not None:
        existing_email = db.scalar(
            select(Recipient).where(Recipient.email == payload.email)
        )
        if existing_email is not None:
            raise VeritasAPIError(
                f"Email address '{payload.email}' is already registered to another recipient.",
                code="DUPLICATE_EMAIL",
                status_code=status.HTTP_409_CONFLICT,
            )

    existing_keys = db.scalar(
        select(Recipient).where(
            or_(
                Recipient.kem_key_fingerprint == kem_fingerprint,
                Recipient.dsa_key_fingerprint == dsa_fingerprint,
            )
        )
    )
    if existing_keys is not None:
        raise VeritasAPIError(
            f"A recipient with the same cryptographic key fingerprint is already registered ('{existing_keys.recipient_code}').",
            code="DUPLICATE_PUBLIC_KEY",
            status_code=status.HTTP_409_CONFLICT,
        )

    now = _utc_now()
    recipient = Recipient(
        recipient_code=payload.recipient_code,
        full_name=payload.full_name,
        email=payload.email,
        department=payload.department,
        designation=payload.designation,
        status="active",
        kem_algorithm=KEM_ALGORITHM,
        kem_public_key=kem_pk,
        kem_key_fingerprint=kem_fingerprint,
        dsa_algorithm=SIGNATURE_ALGORITHM,
        dsa_public_key=dsa_pk,
        dsa_key_fingerprint=dsa_fingerprint,
        key_registered_at=now,
        created_at=now,
        updated_at=now,
    )

    db.add(recipient)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise VeritasAPIError(
            "Recipient violates a uniqueness constraint.",
            code="RECIPIENT_CONFLICT",
            status_code=status.HTTP_409_CONFLICT,
        ) from exc
    except SQLAlchemyError as exc:
        db.rollback()
        logger.exception(
            "Database failure while committing recipient '%s'",
            payload.recipient_code,
        )
        raise VeritasAPIError(
            "Database error while persisting recipient registration.",
            code="DATABASE_ERROR",
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        ) from exc

    db.refresh(recipient)
    return _to_recipient_response(recipient)


def _get_recipient_orm(db: Session, recipient_id: UUID) -> Recipient:
    recipient = db.get(Recipient, str(recipient_id))
    if recipient is None:
        raise VeritasAPIError(
            f"Recipient '{recipient_id}' was not found.",
            code="RECIPIENT_NOT_FOUND",
            status_code=status.HTTP_404_NOT_FOUND,
        )
    return recipient


def list_recipients(
    db: Session,
    *,
    page: int = 1,
    page_size: int = 20,
    search: str | None = None,
    status_filter: RecipientStatus | None = None,
) -> RecipientListResponse:
    """List recipients with pagination, optional text search, and status filter."""
    filters = []
    if status_filter is not None:
        filters.append(Recipient.status == status_filter)

    if search is not None and search.strip():
        pattern = f"%{search.strip()}%"
        filters.append(
            or_(
                Recipient.recipient_code.ilike(pattern),
                Recipient.full_name.ilike(pattern),
                Recipient.email.ilike(pattern),
                Recipient.department.ilike(pattern),
                Recipient.designation.ilike(pattern),
            )
        )

    count_stmt = select(func.count(Recipient.id)).where(*filters)
    total = int(db.scalar(count_stmt) or 0)
    total_pages = max(1, math.ceil(total / page_size)) if total > 0 else 0

    offset = (page - 1) * page_size
    rows_stmt = (
        select(Recipient)
        .where(*filters)
        .order_by(Recipient.created_at.desc(), Recipient.recipient_code.asc())
        .offset(offset)
        .limit(page_size)
    )
    rows = db.scalars(rows_stmt).all()

    return RecipientListResponse(
        items=[_to_recipient_response(row) for row in rows],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


def get_recipient(db: Session, recipient_id: UUID) -> RecipientResponse:
    """Retrieve a single recipient by UUID."""
    return _to_recipient_response(_get_recipient_orm(db, recipient_id))


def update_recipient_profile(
    db: Session,
    recipient_id: UUID,
    payload: RecipientUpdateRequest,
) -> RecipientResponse:
    """Update permitted profile fields without modifying cryptographic keys."""
    recipient = _get_recipient_orm(db, recipient_id)
    if recipient.status == "revoked":
        raise VeritasAPIError(
            "Revoked recipients cannot be modified or reactivated.",
            code="RECIPIENT_REVOKED",
            status_code=status.HTTP_409_CONFLICT,
        )

    fields_set = payload.model_fields_set

    if "email" in fields_set and payload.email is not None:
        conflict = db.scalar(
            select(Recipient).where(
                Recipient.email == payload.email,
                Recipient.id != recipient.id,
            )
        )
        if conflict is not None:
            raise VeritasAPIError(
                f"Email address '{payload.email}' is already registered to another recipient.",
                code="DUPLICATE_EMAIL",
                status_code=status.HTTP_409_CONFLICT,
            )

    if "full_name" in fields_set and payload.full_name is not None:
        recipient.full_name = payload.full_name
    if "email" in fields_set:
        recipient.email = payload.email
    if "department" in fields_set:
        recipient.department = payload.department
    if "designation" in fields_set:
        recipient.designation = payload.designation
    if "status" in fields_set and payload.status is not None:
        recipient.status = payload.status

    recipient.updated_at = _utc_now()
    db.commit()
    db.refresh(recipient)
    return _to_recipient_response(recipient)


def revoke_recipient(
    db: Session,
    recipient_id: UUID,
    payload: RecipientRevokeRequest | None = None,
) -> RecipientResponse:
    """Permanently revoke a recipient so they are ineligible for future distributions."""
    recipient = _get_recipient_orm(db, recipient_id)
    if recipient.status == "revoked":
        raise VeritasAPIError(
            f"Recipient '{recipient_id}' is already revoked.",
            code="RECIPIENT_ALREADY_REVOKED",
            status_code=status.HTTP_409_CONFLICT,
        )

    now = _utc_now()
    recipient.status = "revoked"
    recipient.revoked_at = now
    recipient.revocation_reason = payload.reason if payload else None
    recipient.updated_at = now

    db.commit()
    db.refresh(recipient)
    return _to_recipient_response(recipient)


def get_recipient_key_info(db: Session, recipient_id: UUID) -> RecipientKeyInfoResponse:
    """Return public-key algorithms, byte sizes, fingerprints, and base64 keys."""
    recipient = _get_recipient_orm(db, recipient_id)
    return RecipientKeyInfoResponse(
        recipient_id=UUID(recipient.id),
        recipient_code=recipient.recipient_code,
        status=recipient.status,  # type: ignore[arg-type]
        eligible_for_distribution=(recipient.status == "active"),
        kem_algorithm=recipient.kem_algorithm,
        kem_key_fingerprint=recipient.kem_key_fingerprint,
        kem_public_key_bytes=len(recipient.kem_public_key),
        kem_public_key_b64=base64.b64encode(recipient.kem_public_key).decode("ascii"),
        dsa_algorithm=recipient.dsa_algorithm,
        dsa_key_fingerprint=recipient.dsa_key_fingerprint,
        dsa_public_key_bytes=len(recipient.dsa_public_key),
        dsa_public_key_b64=base64.b64encode(recipient.dsa_public_key).decode("ascii"),
        key_registered_at=recipient.key_registered_at,
    )


def ensure_recipient_eligible_for_distribution(
    db: Session,
    recipient_id: UUID,
) -> Recipient:
    """Verify a recipient exists and is active (rejecting revoked or inactive recipients)."""
    recipient = _get_recipient_orm(db, recipient_id)
    if recipient.status == "revoked":
        raise VeritasAPIError(
            f"Recipient '{recipient.recipient_code}' is revoked and ineligible for distribution.",
            code="RECIPIENT_REVOKED",
            status_code=status.HTTP_409_CONFLICT,
        )
    if recipient.status != "active":
        raise VeritasAPIError(
            f"Recipient '{recipient.recipient_code}' is '{recipient.status}' and ineligible for distribution.",
            code="RECIPIENT_NOT_ACTIVE",
            status_code=status.HTTP_409_CONFLICT,
        )
    return recipient
