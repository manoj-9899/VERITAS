"""REST API routes coordinating and inspecting the 4-validator provenance ledger."""

from __future__ import annotations

from typing import Any
from uuid import UUID

from fastapi import APIRouter, Body, Depends
from sqlalchemy.orm import Session

from backend.app.core.auth import require_role
from backend.app.core.config import Settings, get_settings
from backend.app.db.session import get_db
from backend.app.schemas.ledger import (
    LedgerAnchorRequest,
    LedgerAnchorResponse,
    LedgerBlockListResponse,
    LedgerEventStatusResponse,
    LedgerStatusResponse,
    LedgerVerifyResponse,
    ValidatorsStatusResponse,
)
from backend.app.services import ledger_service

from ledger.coordinator import ClientFactory

router = APIRouter(prefix="/ledger", tags=["Ledger"])


def get_ledger_client_factory() -> ClientFactory | None:
    """Dependency hook allowing tests to inject ASGITransport clients; None uses real HTTP sockets."""
    return None


@router.get(
    "/status",
    response_model=LedgerStatusResponse,
    summary="Inspect 4-validator ledger tip, quorum readiness, and provenance counts",
    dependencies=[Depends(require_role("administrator", "investigator"))],
)
def get_ledger_status(
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    client_factory: ClientFactory | None = Depends(get_ledger_client_factory),
) -> LedgerStatusResponse:
    return ledger_service.get_ledger_status(db, settings, client_factory=client_factory)


@router.get(
    "/validators",
    response_model=ValidatorsStatusResponse,
    summary="Inspect health, public-key fingerprints, and heights of all 4 validators",
    dependencies=[Depends(require_role("administrator"))],
)
def get_validators(
    settings: Settings = Depends(get_settings),
    client_factory: ClientFactory | None = Depends(get_ledger_client_factory),
) -> ValidatorsStatusResponse:
    return ledger_service.get_validators_status(settings, client_factory=client_factory)


@router.get(
    "/blocks",
    response_model=LedgerBlockListResponse,
    summary="List committed ledger blocks and 3-of-4 certificate summaries",
    dependencies=[Depends(require_role("administrator"))],
)
def list_blocks(
    settings: Settings = Depends(get_settings),
    client_factory: ClientFactory | None = Depends(get_ledger_client_factory),
) -> LedgerBlockListResponse:
    return ledger_service.list_ledger_blocks(settings, client_factory=client_factory)


@router.get(
    "/blocks/{height}",
    summary="Inspect full committed block, quorum certificate, and events at a block height",
    dependencies=[Depends(require_role("administrator"))],
)
def get_block_detail(
    height: int,
    settings: Settings = Depends(get_settings),
    client_factory: ClientFactory | None = Depends(get_ledger_client_factory),
) -> dict[str, Any]:
    return ledger_service.get_ledger_block_detail(
        settings, height, client_factory=client_factory
    )


@router.get(
    "/events/{event_id}",
    response_model=LedgerEventStatusResponse,
    summary="Inspect anchoring status and 3-of-4 quorum receipt for a provenance event",
    dependencies=[Depends(require_role("administrator"))],
)
def get_event_status(
    event_id: UUID,
    db: Session = Depends(get_db),
) -> LedgerEventStatusResponse:
    return ledger_service.get_event_ledger_status(db, event_id)


@router.post(
    "/anchor",
    response_model=LedgerAnchorResponse,
    summary="Anchor pending verified provenance events via 3-of-4 validator quorum",
    dependencies=[Depends(require_role("administrator"))],
)
def anchor_pending_events(
    payload: LedgerAnchorRequest | None = Body(default=None),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    client_factory: ClientFactory | None = Depends(get_ledger_client_factory),
) -> LedgerAnchorResponse:
    event_ids = payload.event_ids if payload is not None else None
    return ledger_service.anchor_provenance_events(
        db, settings, event_ids=event_ids, client_factory=client_factory
    )


@router.get(
    "/verify",
    response_model=LedgerVerifyResponse,
    summary="Run full hash-chain, Merkle root, and 3-of-4 ML-DSA-65 certificate verification across all validators",
    dependencies=[Depends(require_role("administrator", "investigator"))],
)
def verify_cluster(
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    client_factory: ClientFactory | None = Depends(get_ledger_client_factory),
) -> LedgerVerifyResponse:
    return ledger_service.verify_ledger_cluster(db, settings, client_factory=client_factory)
