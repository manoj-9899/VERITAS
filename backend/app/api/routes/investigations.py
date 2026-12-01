"""REST API routes for forensic PDF leak attribution and evidence inspection."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, File, UploadFile
from sqlalchemy.orm import Session

from backend.app.api.routes.ledger import get_ledger_client_factory
from backend.app.core.config import Settings, get_settings
from backend.app.db.session import get_db
from backend.app.schemas.investigation import (
    ForensicAttributionReport,
    InvestigationEvidenceResponse,
)
from backend.app.services import attribution_service
from ledger.coordinator import ClientFactory

router = APIRouter(prefix="/investigations", tags=["Investigations"])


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
