"""SQLite and SQLAlchemy initialization tests for VERITAS."""

from __future__ import annotations

from pathlib import Path

from sqlalchemy import inspect

from backend.app.core.config import Settings
from backend.app.db.init_db import init_db
from backend.app.db.session import build_engine, create_session_factory
from backend.app.models.system import SystemMetadata


def test_database_initializes_directory_tables_and_metadata(tmp_path: Path) -> None:
    db_file = tmp_path / "storage" / "database" / "veritas.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    settings = Settings(
        app_name="VERITAS",
        app_full_name="Verified Encrypted Records, Immutable Tracking & Attribution System",
        app_version="0.1.0",
        mode="offline",
        environment="test",
        host="127.0.0.1",
        port=8000,
        database_path=db_file,
        database_url=db_url,
        cors_origins=("http://127.0.0.1:5173",),
    )

    test_engine = build_engine(db_url, fallback_path=db_file)
    session_factory = create_session_factory(test_engine)

    try:
        init_db(
            db_engine=test_engine,
            session_factory=session_factory,
            settings=settings,
        )

        assert db_file.exists()
        inspector = inspect(test_engine)
        table_names = set(inspector.get_table_names())
        assert "system_metadata" in table_names

        # Ensure sensitive tables are never created in Milestone 1
        assert "private_keys" not in table_names
        assert "decrypted_documents" not in table_names

        with session_factory() as db:
            app_row = db.get(SystemMetadata, "application")
            ver_row = db.get(SystemMetadata, "schema_version")
            mode_row = db.get(SystemMetadata, "mode")
            assert app_row is not None and app_row.value == "VERITAS"
            assert ver_row is not None and ver_row.value == "0.1.0"
            assert mode_row is not None and mode_row.value == "offline"
    finally:
        test_engine.dispose()
