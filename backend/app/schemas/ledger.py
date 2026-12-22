"""Pydantic schemas for coordinator orchestration and querying the 4-validator provenance ledger."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class LedgerAnchorRequest(BaseModel):
    """Optional targeted event ID list for `POST /api/ledger/anchor`."""

    model_config = ConfigDict(extra="forbid")

    event_ids: list[UUID] | None = Field(default=None, min_length=1, max_length=250)


class ValidatorStatusItem(BaseModel):
    validator_id: str
    endpoint_url: str
    expected_fingerprint: str
    reported_fingerprint: str | None = None
    fingerprint_verified: bool | None = None
    reachable: bool
    tls_verification_failed: bool = False
    status: str
    height: int | None = None
    tip_hash: str | None = None
    anchored_events_count: int | None = None
    error: str | None = None


class ValidatorsStatusResponse(BaseModel):
    chain_id: str
    quorum_threshold: int
    validator_count: int
    reachable_count: int
    validators: list[ValidatorStatusItem]


class LedgerStatusResponse(BaseModel):
    chain_id: str
    quorum_threshold: int
    validator_count: int
    reachable_validators: int
    healthy_for_commit: bool
    committed_height: int
    tip_hash: str
    genesis_block_hash: str
    registry_authority_fingerprint: str
    pending_events_count: int
    proposed_events_count: int
    anchored_events_count: int
    error_events_count: int
    validators: list[ValidatorStatusItem]


class LedgerAnchorResponse(BaseModel):
    status: str
    idempotent_replay: bool
    new_block_committed: bool
    events_anchored: int
    anchored_event_ids: list[str]
    block_height: int
    block_hash: str
    merkle_root: str | None = None
    quorum_signatures_count: int | None = None
    signing_validators: list[str] = Field(default_factory=list)
    replicated_validators: list[str] = Field(default_factory=list)
    replication_warnings: dict[str, str] = Field(default_factory=dict)
    vote_warnings: dict[str, str] = Field(default_factory=dict)
    catchup_applied: list[dict[str, Any]] = Field(default_factory=list)


class LedgerBlockSummary(BaseModel):
    height: int
    chain_id: str
    block_hash: str
    previous_block_hash: str
    block_timestamp: str
    proposer_id: str
    event_count: int
    event_ids: list[str]
    merkle_root: str
    registry_snapshot_hash: str
    quorum_signatures_count: int | None = None
    signing_validators: list[str] = Field(default_factory=list)


class LedgerBlockListResponse(BaseModel):
    chain_id: str
    total: int
    items: list[LedgerBlockSummary]


class LedgerEventStatusResponse(BaseModel):
    event_id: str
    document_id: str
    recipient_id: str
    watermark_id: str
    canonical_event_hash: str
    verified_by_server: bool
    ledger_status: str
    anchored_block_height: int | None = None
    anchored_block_hash: str | None = None
    anchored_at: datetime | None = None
    quorum_signatures_count: int | None = None
    signing_validators: list[str] = Field(default_factory=list)
    ledger_error_message: str | None = None


class LedgerVerifyResponse(BaseModel):
    valid: bool
    conflict_detected: bool
    backend_receipt_mismatch: bool
    tampered_validators: list[str]
    tls_failed_validators: list[str] = Field(default_factory=list)
    unreachable_validators: list[str]
    reachable_verified_count: int
    quorum_threshold: int
    validators: list[dict[str, Any]]
