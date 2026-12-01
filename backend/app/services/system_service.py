"""Service layer for system health checks and foundation metadata."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from backend.app.core.config import Settings
from backend.app.models.system import SystemMetadata
from backend.app.schemas.system import (
    DatabaseStatus,
    ModuleReadiness,
    SystemHealthResponse,
    SystemInfoResponse,
)


def get_system_health(db: Session, settings: Settings) -> SystemHealthResponse:
    """Verify database connectivity and return live system health."""
    db_status: DatabaseStatus
    overall_status: str = "online"

    try:
        db.execute(text("SELECT 1"))
        schema_row = db.get(SystemMetadata, "schema_version")
        db_status = DatabaseStatus(
            status="connected",
            engine="sqlite",
            schema_version=schema_row.value if schema_row else None,
        )
    except SQLAlchemyError:
        overall_status = "degraded"
        db_status = DatabaseStatus(
            status="error",
            engine="sqlite",
            schema_version=None,
        )

    return SystemHealthResponse(
        status=overall_status,  # type: ignore[arg-type]
        application=settings.app_name,
        version=settings.app_version,
        mode=settings.mode,
        database=db_status,
        timestamp=datetime.now(timezone.utc),
    )


def get_system_info(settings: Settings) -> SystemInfoResponse:
    """Return honest subsystem readiness metadata without fabricated metrics."""
    modules = [
        ModuleReadiness(
            key="foundation",
            name="Core API & SQLite Storage",
            status="active",
            milestone="Milestone 1",
            description="FastAPI service, environment configuration, and SQLite initialization.",
        ),
        ModuleReadiness(
            key="crypto",
            name="Post-Quantum Crypto Engine",
            status="coming_soon",
            milestone="Milestone 2",
            description="AES-256-GCM encryption, ML-KEM-768 key envelopes, and ML-DSA-65 signatures.",
        ),
        ModuleReadiness(
            key="watermark",
            name="Forensic Watermark Engine",
            status="coming_soon",
            milestone="Milestone 3",
            description="Per-session invisible PDF watermarking and extraction.",
        ),
        ModuleReadiness(
            key="ledger",
            name="4-Node Audit Ledger",
            status="coming_soon",
            milestone="Milestone 4",
            description="Hash-chained local validator nodes with 3-of-4 signature quorum.",
        ),
        ModuleReadiness(
            key="desktop",
            name="Recipient Desktop Client",
            status="coming_soon",
            milestone="Milestone 5",
            description="PySide6 local decryption, session watermarking, and provenance signing.",
        ),
    ]

    return SystemInfoResponse(
        application=settings.app_name,
        full_name=settings.app_full_name,
        version=settings.app_version,
        mode=settings.mode,
        environment=settings.environment,
        modules=modules,
    )
