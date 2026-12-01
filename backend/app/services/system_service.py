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
    """Return honest subsystem readiness metadata reflecting implemented prototype modules."""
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
            status="active",
            milestone="Milestone 2–3",
            description="AES-256-GCM single-ciphertext storage, ML-KEM-768 key envelopes, HKDF-SHA256, and ML-DSA-65 signatures.",
        ),
        ModuleReadiness(
            key="watermark",
            name="Forensic Watermark Engine",
            status="active",
            milestone="Milestone 5",
            description="Unkeyed CSPRNG v2 session watermarking via 2D DCT and Hamming(7,4) ECC.",
        ),
        ModuleReadiness(
            key="desktop",
            name="Recipient Desktop Client",
            status="active",
            milestone="Milestone 4–6",
            description="PySide6 offline key vault (Argon2id), verified decryption, mandatory watermarking, and ML-DSA-65 provenance outbox.",
        ),
        ModuleReadiness(
            key="ledger",
            name="4-Node Audit Ledger",
            status="active",
            milestone="Milestone 6",
            description="Four independent localhost validator processes enforcing per-height vote locks and 3-of-4 ML-DSA-65 certificates.",
        ),
        ModuleReadiness(
            key="attribution",
            name="Forensic Attribution & Console",
            status="active",
            milestone="Milestone 7",
            description="In-memory leaked PDF inspection linking watermarks, ML-DSA-65 provenance, and 3-of-4 ledger proofs.",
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
