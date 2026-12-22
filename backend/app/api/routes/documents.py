"""REST API routes for encrypted document upload, metadata, and package download."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, File, Form, Query, Response, UploadFile, status
from sqlalchemy.orm import Session

from backend.app.core.auth import require_role
from backend.app.core.config import Settings, get_settings
from backend.app.db.session import get_db
from backend.app.schemas.document import (
    DocumentDetailResponse,
    DocumentDistributionsResponse,
    DocumentListResponse,
    DocumentStatus,
)
from backend.app.services import document_service

router = APIRouter(
    prefix="/documents",
    tags=["Documents"],
    dependencies=[Depends(require_role("administrator"))],
)


@router.post(
    "",
    response_model=DocumentDetailResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Upload, encrypt once with AES-256-GCM, and seal per-recipient ML-KEM-768 envelopes",
)
async def upload_and_distribute_document(
    file: UploadFile = File(...),
    title: str = Form(...),
    description: str | None = Form(default=None),
    recipient_ids: list[str] = Form(...),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> DocumentDetailResponse:
    """Encrypt an uploaded binary document once and distribute individual envelopes."""
    return await document_service.upload_encrypt_and_distribute_document(
        db,
        settings,
        file=file,
        title=title,
        description=description,
        raw_recipient_ids=recipient_ids,
    )


@router.get(
    "",
    response_model=DocumentListResponse,
    summary="List encrypted documents with pagination, search, and status filter",
)
def list_documents(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    search: str | None = Query(default=None, max_length=120),
    status_filter: DocumentStatus | None = Query(default=None, alias="status"),
    db: Session = Depends(get_db),
) -> DocumentListResponse:
    """Return paginated document metadata without encrypted bytes or envelopes."""
    return document_service.list_documents(
        db,
        page=page,
        page_size=page_size,
        search=search,
        status_filter=status_filter,
    )


@router.get(
    "/{document_id}",
    response_model=DocumentDetailResponse,
    summary="Retrieve encrypted document metadata and distribution summary",
)
def get_document_details(
    document_id: UUID,
    db: Session = Depends(get_db),
) -> DocumentDetailResponse:
    """Return metadata, SHA-256 hashes, and distribution summary for a document."""
    return document_service.get_document_detail(db, document_id)


@router.get(
    "/{document_id}/distributions",
    response_model=DocumentDistributionsResponse,
    summary="List recipient distributions for a document",
)
def list_document_distributions(
    document_id: UUID,
    db: Session = Depends(get_db),
) -> DocumentDistributionsResponse:
    """Return recipient distribution statuses for a document without key material."""
    return document_service.get_document_distributions(db, document_id)


@router.get(
    "/{document_id}/distributions/{recipient_id}/package",
    summary="Download a recipient-specific encrypted .zip distribution package",
)
def download_recipient_package(
    document_id: UUID,
    recipient_id: UUID,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> Response:
    """Stream an offline ZIP containing encrypted_document.bin, manifest.json, and recipient_envelope.json."""
    zip_bytes, filename = document_service.build_recipient_package_zip(
        db,
        settings,
        document_id=document_id,
        recipient_id=recipient_id,
    )
    return Response(
        content=zip_bytes,
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store",
        },
    )
