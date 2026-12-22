"""REST API routes for submitting and inspecting signed DECRYPTION_PROVENANCE events."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Query, Response, status
from sqlalchemy.orm import Session

from backend.app.core.auth import require_role
from backend.app.db.session import get_db
from backend.app.schemas.provenance import (
    LedgerStatus,
    ProvenanceListResponse,
    ProvenanceRecordResponse,
    ProvenanceSubmissionRequest,
)
from backend.app.services import provenance_service

router = APIRouter(
    prefix="/provenance",
    tags=["Provenance"],
    dependencies=[Depends(require_role("administrator"))],
)


@router.post(
    "",
    response_model=ProvenanceRecordResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Verify an ML-DSA-65 signed DECRYPTION_PROVENANCE event and queue it for ledger anchoring",
)
def submit_provenance(
    payload: ProvenanceSubmissionRequest,
    response: Response,
    db: Session = Depends(get_db),
) -> ProvenanceRecordResponse:
    """Verify recipient signature against registered public key and store pending ledger anchoring."""
    result, created = provenance_service.submit_provenance_event(db, payload)
    response.status_code = status.HTTP_201_CREATED if created else status.HTTP_200_OK
    return result


@router.get(
    "",
    response_model=ProvenanceListResponse,
    summary="List verified decryption provenance events",
)
def list_provenance(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    document_id: UUID | None = Query(default=None),
    recipient_id: UUID | None = Query(default=None),
    watermark_id: str | None = Query(default=None, min_length=32, max_length=32),
    ledger_status: LedgerStatus | None = Query(default=None),
    db: Session = Depends(get_db),
) -> ProvenanceListResponse:
    """Return paginated verified provenance events."""
    return provenance_service.list_provenance_events(
        db,
        page=page,
        page_size=page_size,
        document_id=document_id,
        recipient_id=recipient_id,
        watermark_id=watermark_id,
        ledger_status=ledger_status,
    )


@router.get(
    "/{event_id}",
    response_model=ProvenanceRecordResponse,
    summary="Get one verified decryption provenance record by event_id",
)
def get_provenance(
    event_id: UUID,
    db: Session = Depends(get_db),
) -> ProvenanceRecordResponse:
    """Return a stored provenance record by its event UUID."""
    return provenance_service.get_provenance_event(db, event_id)
