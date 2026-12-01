"""Database initialization helpers for local development and tests."""

from __future__ import annotations

from sqlalchemy import Engine, inspect, text
from sqlalchemy.orm import Session, sessionmaker

import backend.app.models  # noqa: F401  Ensure all ORM models register with Base.metadata
from backend.app.core.config import Settings, get_settings
from backend.app.db.base import Base
from backend.app.db.session import SessionLocal, engine
from backend.app.models.system import SystemMetadata


def _sync_document_columns_if_needed(target_engine: Engine) -> None:
    """Add new Document columns to pre-existing dev SQLite tables without data loss."""
    inspector = inspect(target_engine)
    if "documents" not in inspector.get_table_names():
        return

    existing_cols = {col["name"] for col in inspector.get_columns("documents")}
    ddl_statements = [
        (
            "envelope_version",
            "ALTER TABLE documents ADD COLUMN envelope_version VARCHAR(32) NOT NULL DEFAULT 'veritas-env-v1'",
        ),
        (
            "encryption_nonce_b64",
            "ALTER TABLE documents ADD COLUMN encryption_nonce_b64 VARCHAR(32)",
        ),
        (
            "storage_filename",
            "ALTER TABLE documents ADD COLUMN storage_filename VARCHAR(128)",
        ),
        (
            "encrypted_size_bytes",
            "ALTER TABLE documents ADD COLUMN encrypted_size_bytes INTEGER",
        ),
    ]
    with target_engine.begin() as conn:
        for col_name, sql in ddl_statements:
            if col_name not in existing_cols:
                conn.execute(text(sql))
        conn.execute(
            text(
                "CREATE UNIQUE INDEX IF NOT EXISTS ix_documents_storage_filename "
                "ON documents (storage_filename)"
            )
        )


def init_db(
    db_engine: Engine | None = None,
    session_factory: sessionmaker[Session] | None = None,
    settings: Settings | None = None,
) -> None:
    """Create database tables if missing, sync dev columns, and seed system metadata."""
    target_engine = db_engine or engine
    target_session_factory = session_factory or SessionLocal
    app_settings = settings or get_settings()

    app_settings.encrypted_storage_dir.mkdir(parents=True, exist_ok=True)
    Base.metadata.create_all(bind=target_engine)
    _sync_document_columns_if_needed(target_engine)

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
