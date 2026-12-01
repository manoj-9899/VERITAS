"""System health and metadata API routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Response, status
from sqlalchemy.orm import Session

from backend.app.core.config import Settings, get_settings
from backend.app.db.session import get_db
from backend.app.schemas.system import SystemHealthResponse, SystemInfoResponse
from backend.app.services.system_service import get_system_health, get_system_info

router = APIRouter(prefix="/system", tags=["System"])


@router.get(
    "/health",
    response_model=SystemHealthResponse,
    summary="Check VERITAS backend and SQLite health",
)
def read_system_health(
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> SystemHealthResponse:
    """Return live backend and SQLite connectivity status."""
    health = get_system_health(db=db, settings=settings)
    if health.status != "online":
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    return health


@router.get(
    "/info",
    response_model=SystemInfoResponse,
    summary="Retrieve application metadata and module readiness",
)
def read_system_info(
    settings: Settings = Depends(get_settings),
) -> SystemInfoResponse:
    """Return VERITAS metadata and current milestone module readiness."""
    return get_system_info(settings=settings)
