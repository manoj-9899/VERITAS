"""REST API routes for managing authorized VERITAS recipients."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Body, Depends, Query, status
from sqlalchemy.orm import Session

from backend.app.core.auth import require_role
from backend.app.db.session import get_db
from backend.app.schemas.recipient import (
    RecipientCreateRequest,
    RecipientKeyInfoResponse,
    RecipientListResponse,
    RecipientResponse,
    RecipientRevokeRequest,
    RecipientStatus,
    RecipientUpdateRequest,
)
from backend.app.services import recipient_service

router = APIRouter(
    prefix="/recipients",
    tags=["Recipients"],
    dependencies=[Depends(require_role("administrator"))],
)


@router.get(
    "",
    response_model=RecipientListResponse,
    summary="List registered recipients with pagination and filtering",
)
def list_recipients(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    search: str | None = Query(default=None, max_length=120),
    status_filter: RecipientStatus | None = Query(default=None, alias="status"),
    db: Session = Depends(get_db),
) -> RecipientListResponse:
    """Return a paginated list of recipients."""
    return recipient_service.list_recipients(
        db,
        page=page,
        page_size=page_size,
        search=search,
        status_filter=status_filter,
    )


@router.post(
    "",
    response_model=RecipientResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new recipient and validate their post-quantum public keys",
)
def register_recipient(
    payload: RecipientCreateRequest,
    db: Session = Depends(get_db),
) -> RecipientResponse:
    """Register an authorized recipient with ML-KEM-768 and ML-DSA-65 public keys."""
    return recipient_service.register_recipient(db, payload)


@router.get(
    "/{recipient_id}",
    response_model=RecipientResponse,
    summary="Retrieve recipient details",
)
def get_recipient(
    recipient_id: UUID,
    db: Session = Depends(get_db),
) -> RecipientResponse:
    """Retrieve a single recipient by UUID."""
    return recipient_service.get_recipient(db, recipient_id)


@router.patch(
    "/{recipient_id}",
    response_model=RecipientResponse,
    summary="Update permitted recipient profile fields",
)
def update_recipient(
    recipient_id: UUID,
    payload: RecipientUpdateRequest,
    db: Session = Depends(get_db),
) -> RecipientResponse:
    """Update profile fields without altering registered cryptographic keys."""
    return recipient_service.update_recipient_profile(db, recipient_id, payload)


@router.post(
    "/{recipient_id}/revoke",
    response_model=RecipientResponse,
    summary="Revoke a recipient's access",
)
def revoke_recipient(
    recipient_id: UUID,
    payload: RecipientRevokeRequest | None = Body(default=None),
    db: Session = Depends(get_db),
) -> RecipientResponse:
    """Revoke a recipient so they cannot receive future document distributions."""
    return recipient_service.revoke_recipient(db, recipient_id, payload)


@router.get(
    "/{recipient_id}/key-info",
    response_model=RecipientKeyInfoResponse,
    summary="Retrieve recipient public-key fingerprints and algorithms",
)
def get_recipient_key_info(
    recipient_id: UUID,
    db: Session = Depends(get_db),
) -> RecipientKeyInfoResponse:
    """Return algorithm metadata, byte lengths, and SHA-256 fingerprints."""
    return recipient_service.get_recipient_key_info(db, recipient_id)
