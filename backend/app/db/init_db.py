"""Database initialization helpers for local development and tests."""

from __future__ import annotations

from sqlalchemy import Engine
from sqlalchemy.orm import Session, sessionmaker

import backend.app.models  # noqa: F401  Ensure all ORM models register with Base.metadata
from backend.app.core.config import Settings, get_settings
from backend.app.db.base import Base
from backend.app.db.session import SessionLocal, engine
from backend.app.models.system import SystemMetadata


def init_db(
    db_engine: Engine | None = None,
    session_factory: sessionmaker[Session] | None = None,
    settings: Settings | None = None,
) -> None:
    """Create database tables if missing and seed baseline system metadata."""
    target_engine = db_engine or engine
    target_session_factory = session_factory or SessionLocal
    app_settings = settings or get_settings()

    Base.metadata.create_all(bind=target_engine)

    defaults = {
        "application": app_settings.app_name,
        "schema_version": app_settings.app_version,
        "mode": app_settings.mode,
    }

    with target_session_factory() as db:
        for key, value in defaults.items():
            existing = db.get(SystemMetadata, key)
            if existing is None:
                db.add(SystemMetadata(key=key, value=value))
            elif existing.value != value:
                existing.value = value
        db.commit()
