"""Pydantic schemas for ML-DSA-65 signed decryption provenance verification & storage."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from shared.provenance import PROVENANCE_SIGNATURE_DOMAIN

LedgerStatus = Literal["pending_ledger", "proposed", "anchored", "ledger_error", "rejected"]


class ProvenanceEventPayload(BaseModel):
    """Strict schema matching canonical `DECRYPTION_PROVENANCE` events."""

    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(..., min_length=36, max_length=36)
    event_type: str = Field(..., min_length=1, max_length=64)
    schema_version: str = Field(..., min_length=1, max_length=64)
    document_id: str = Field(..., min_length=36, max_length=36)
    recipient_id: str = Field(..., min_length=36, max_length=36)
    session_id: str = Field(..., min_length=36, max_length=36)
    watermark_id: str = Field(..., min_length=32, max_length=32)
    watermark_version: int = Field(..., ge=1)
    original_sha256: str = Field(..., min_length=64, max_length=64)
    watermarked_sha256: str = Field(..., min_length=64, max_length=64)
    signature_algorithm: str = Field(..., min_length=1, max_length=32)
    key_fingerprint: str = Field(..., min_length=64, max_length=64)
    encryption_algorithm: str = Field(..., min_length=1, max_length=32)
    kem_algorithm: str = Field(..., min_length=1, max_length=32)
    kdf_algorithm: str = Field(..., min_length=1, max_length=32)
    watermark_algorithm: str = Field(..., min_length=1, max_length=64)
    event_timestamp: str = Field(..., min_length=20, max_length=40)


class ProvenanceSubmissionRequest(BaseModel):
    """Detached ML-DSA-65 signature envelope submitted to `POST /api/provenance`."""

    model_config = ConfigDict(extra="forbid")

    event: ProvenanceEventPayload
    signature_algorithm: str = Field(..., min_length=1, max_length=32)
    key_fingerprint: str = Field(..., min_length=64, max_length=64)
    signature_b64: str = Field(..., min_length=16, max_length=16384)
    domain: str = Field(default=PROVENANCE_SIGNATURE_DOMAIN, min_length=1, max_length=64)


class ProvenanceRecordResponse(BaseModel):
    """Verified provenance record persisted as pending ledger anchoring."""

    id: str
    event_id: str
    event_type: str
    schema_version: str
    document_id: str
    recipient_id: str
    session_id: str
    watermark_id: str
    watermark_version: int
    original_sha256: str
    watermarked_sha256: str
    signature_algorithm: str
    key_fingerprint: str
    encryption_algorithm: str
    kem_algorithm: str
    kdf_algorithm: str
    watermark_algorithm: str
    event_timestamp: str
    canonical_event_hash: str
    signature_domain: str
    signature_b64: str
    verified_by_server: bool
    ledger_status: LedgerStatus
    anchored_block_height: int | None = None
    anchored_block_hash: str | None = None
    anchored_at: datetime | None = None
    quorum_signatures_count: int | None = None
    ledger_error_message: str | None = None
    received_at: datetime
    idempotent_replay: bool = False
    event: ProvenanceEventPayload


class ProvenanceListResponse(BaseModel):
    """Paginated response listing stored decryption provenance records."""

    items: list[ProvenanceRecordResponse]
    total: int
    page: int
    page_size: int
