"""Database initialization helpers for local development and tests."""

from __future__ import annotations

from sqlalchemy import Engine, inspect, select, text
from sqlalchemy.orm import Session, sessionmaker

import backend.app.models  # noqa: F401  Ensure all ORM models register with Base.metadata
from backend.app.core.auth import hash_password
from backend.app.core.config import Settings, get_settings
from backend.app.db.base import Base
from backend.app.db.session import SessionLocal, engine
from backend.app.models.auth import AuthUser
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


def _sync_provenance_columns_if_needed(target_engine: Engine) -> None:
    """Upgrade pre-existing dev `provenance_events` tables to include ledger anchoring columns."""
    inspector = inspect(target_engine)
    if "provenance_events" not in inspector.get_table_names():
        return

    existing_cols = {col["name"] for col in inspector.get_columns("provenance_events")}
    if "anchored_block_height" in existing_cols:
        return

    ddl_columns = [
        ("anchored_block_height", "ALTER TABLE provenance_events ADD COLUMN anchored_block_height INTEGER"),
        ("anchored_block_hash", "ALTER TABLE provenance_events ADD COLUMN anchored_block_hash VARCHAR(64)"),
        ("anchored_at", "ALTER TABLE provenance_events ADD COLUMN anchored_at DATETIME"),
        ("quorum_signatures_count", "ALTER TABLE provenance_events ADD COLUMN quorum_signatures_count INTEGER"),
        ("ledger_error_message", "ALTER TABLE provenance_events ADD COLUMN ledger_error_message TEXT"),
    ]
    with target_engine.begin() as conn:
        for col_name, sql in ddl_columns:
            if col_name not in existing_cols:
                conn.execute(text(sql))
        conn.execute(
            text(
                "CREATE INDEX IF NOT EXISTS ix_provenance_events_anchored_block_height "
                "ON provenance_events (anchored_block_height)"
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
    _sync_provenance_columns_if_needed(target_engine)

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

        seeded_users = [
            (
                app_settings.auth_admin_username,
                "VERITAS Administrator",
                "administrator",
                app_settings.auth_admin_password,
            ),
            (
                app_settings.auth_investigator_username,
                "VERITAS Investigator",
                "investigator",
                app_settings.auth_investigator_password,
            ),
        ]
        for username, display_name, role, raw_password in seeded_users:
            if not username or not raw_password:
                continue
            existing_user = db.scalar(select(AuthUser).where(AuthUser.username == username))
            if existing_user is None:
                db.add(
                    AuthUser(
                        username=username,
                        display_name=display_name,
                        role=role,
                        password_hash=hash_password(raw_password, settings=app_settings),
                        is_active=True,
                    )
                )
        db.commit()
