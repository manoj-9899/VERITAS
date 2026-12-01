"""Database engine and session management for SQLite via SQLAlchemy."""

from __future__ import annotations

from collections.abc import Generator
import os
from pathlib import Path

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import Session, sessionmaker

from backend.app.core.config import Settings, get_settings


def _ensure_sqlite_directory(database_url: str, fallback_path: Path | None = None) -> None:
    """Create parent directory for file-backed SQLite databases with owner-only permissions."""
    if database_url.startswith("sqlite:///"):
        raw_path = database_url.removeprefix("sqlite:///")
        if raw_path and raw_path != ":memory:":
            parent = Path(raw_path).parent
            parent.mkdir(parents=True, exist_ok=True)
            os.chmod(parent, 0o700)
            return
    if fallback_path is not None:
        fallback_path.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(fallback_path.parent, 0o700)


def build_engine(database_url: str, fallback_path: Path | None = None) -> Engine:
    """Create a configured SQLite SQLAlchemy engine with foreign keys enabled."""
    _ensure_sqlite_directory(database_url, fallback_path=fallback_path)
    connect_args = {"check_same_thread": False} if database_url.startswith("sqlite") else {}
    db_engine = create_engine(database_url, connect_args=connect_args, future=True)

    if database_url.startswith("sqlite"):
        @event.listens_for(db_engine, "connect")
        def _set_sqlite_pragmas(dbapi_connection, _connection_record) -> None:
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON;")
            cursor.close()

    return db_engine


def create_session_factory(db_engine: Engine) -> sessionmaker[Session]:
    """Return a configured sessionmaker bound to the provided engine."""
    return sessionmaker(autocommit=False, autoflush=False, bind=db_engine)


_settings: Settings = get_settings()
engine: Engine = build_engine(_settings.database_url, fallback_path=_settings.database_path)
SessionLocal: sessionmaker[Session] = create_session_factory(engine)


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency yielding a SQLAlchemy session and closing it safely."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
