"""Pydantic schemas for encrypted document upload and recipient distribution."""

from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel

DocumentStatus = Literal["encrypted", "archived", "revoked"]
DistributionStatus = Literal["active", "revoked"]


class DistributionSummaryItem(BaseModel):
    """Non-secret summary of one recipient's distribution record for a document."""

    distribution_id: UUID
    recipient_id: UUID
    recipient_code: str
    full_name: str
    recipient_status: str
    distribution_status: DistributionStatus
    envelope_version: str
    kem_algorithm: str
    hkdf_algorithm: str
    wrapping_algorithm: str
    created_at: datetime


class DocumentSummaryItem(BaseModel):
    """Document metadata item returned in paginated document listings."""

    id: UUID
    title: str
    original_filename: str
    description: str | None
    original_sha256: str
    encrypted_sha256: str
    encryption_algorithm: str
    envelope_version: str
    file_size_bytes: int
    encrypted_size_bytes: int | None
    status: DocumentStatus
    distribution_count: int
    created_at: datetime
    updated_at: datetime


class DocumentListResponse(BaseModel):
    """Paginated response for GET /api/documents."""

    items: list[DocumentSummaryItem]
    total: int
    page: int
    page_size: int
    total_pages: int


class DocumentDetailResponse(BaseModel):
    """Detailed document metadata and recipient distribution summary."""

    id: UUID
    title: str
    original_filename: str
    description: str | None
    original_sha256: str
    encrypted_sha256: str
    encryption_algorithm: str
    envelope_version: str
    file_size_bytes: int
    encrypted_size_bytes: int | None
    status: DocumentStatus
    distribution_count: int
    distributions: list[DistributionSummaryItem]
    created_at: datetime
    updated_at: datetime


class DocumentDistributionsResponse(BaseModel):
    """Response for GET /api/documents/{document_id}/distributions."""

    document_id: UUID
    title: str
    status: DocumentStatus
    distributions: list[DistributionSummaryItem]
