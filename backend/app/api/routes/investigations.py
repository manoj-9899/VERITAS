"""REST API routes for forensic PDF leak attribution and evidence inspection."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, File, Query, Response, UploadFile
from sqlalchemy.orm import Session

from backend.app.api.routes.ledger import get_ledger_client_factory
from backend.app.core.auth import require_role
from backend.app.core.config import Settings, get_settings
from backend.app.db.session import get_db
from backend.app.schemas.investigation import (
    ForensicAttributionReport,
    InvestigationEvidenceResponse,
    InvestigationListResponse,
    OverallAttributionStatus,
)
from backend.app.services import attribution_service
from ledger.coordinator import ClientFactory

router = APIRouter(
    prefix="/investigations",
    tags=["Investigations"],
    dependencies=[Depends(require_role("investigator"))],
)


@router.get(
    "",
    response_model=InvestigationListResponse,
    summary="List metadata-only forensic investigation reports",
)
def list_reports(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    status_filter: OverallAttributionStatus | None = Query(default=None, alias="status"),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> InvestigationListResponse:
    """List persisted investigation summaries ordered newest first without exposing PDF contents."""
    return attribution_service.list_investigation_reports(
        db,
        settings,
        page=page,
        page_size=page_size,
        status_filter=status_filter,
    )


@router.post(
    "/attribute",
    response_model=ForensicAttributionReport,
    summary="Analyze an uploaded PDF and attribute it across watermark, ML-DSA-65 provenance, and 4-validator ledger",
)
async def attribute_leaked_pdf(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    client_factory: ClientFactory | None = Depends(get_ledger_client_factory),
) -> ForensicAttributionReport:
    """Safely validate the uploaded PDF in memory, run full cryptographic attribution, and return metadata-only findings."""
    pdf_bytes = await attribution_service.read_and_validate_pdf_upload(
        file,
        max_upload_bytes=settings.max_upload_bytes,
    )
    return attribution_service.attribute_pdf_bytes(
        db,
        settings,
        pdf_bytes=pdf_bytes,
        client_factory=client_factory,
    )


@router.get(
    "/{report_id}",
    response_model=ForensicAttributionReport,
    summary="Retrieve a metadata-only forensic attribution report by UUID",
)
def get_report(
    report_id: UUID,
    db: Session = Depends(get_db),
) -> ForensicAttributionReport:
    return attribution_service.get_investigation_report(db, report_id)


@router.get(
    "/{report_id}/evidence",
    response_model=InvestigationEvidenceResponse,
    summary="Retrieve structured cryptographic evidence and limitations for an attribution report",
)
def get_report_evidence(
    report_id: UUID,
    db: Session = Depends(get_db),
) -> InvestigationEvidenceResponse:
    return attribution_service.get_investigation_evidence(db, report_id)


@router.get(
    "/{report_id}/export/pdf",
    summary="Download a human-readable PDF version of a verified forensic attribution report",
)
def export_report_pdf(
    report_id: UUID,
    db: Session = Depends(get_db),
) -> Response:
    pdf_bytes, filename = attribution_service.render_investigation_report_pdf_bytes(db, report_id)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store",
        },
    )
