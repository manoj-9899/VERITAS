"""Environment-based configuration for the VERITAS backend."""

from __future__ import annotations

import os
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from dotenv import load_dotenv

REPO_ROOT = Path(__file__).resolve().parents[3]
load_dotenv(REPO_ROOT / ".env", override=False)


def _parse_cors_origins(raw: str) -> list[str]:
    """Parse a comma-separated CORS origin string into a clean list."""
    return [origin.strip() for origin in raw.split(",") if origin.strip()]


@dataclass(frozen=True)
class Settings:
    """Immutable application settings loaded from environment variables."""

    app_name: str
    app_full_name: str
    app_version: str
    mode: str
    environment: str
    host: str
    port: int
    database_path: Path
    database_url: str
    cors_origins: tuple[str, ...]


def load_settings() -> Settings:
    """Build settings from environment variables with safe local defaults."""
    raw_db_path = os.getenv("VERITAS_DATABASE_PATH", "storage/database/veritas.db")
    db_path = Path(raw_db_path)
    if not db_path.is_absolute():
        db_path = (REPO_ROOT / db_path).resolve()

    default_url = f"sqlite:///{db_path.as_posix()}"
    database_url = os.getenv("VERITAS_DATABASE_URL", default_url)

    cors_raw = os.getenv(
        "VERITAS_CORS_ORIGINS",
        "http://localhost:5173,http://127.0.0.1:5173",
    )

    return Settings(
        app_name=os.getenv("VERITAS_APP_NAME", "VERITAS"),
        app_full_name=os.getenv(
            "VERITAS_APP_FULL_NAME",
            "Verified Encrypted Records, Immutable Tracking & Attribution System",
        ),
        app_version=os.getenv("VERITAS_APP_VERSION", "0.1.0"),
        mode=os.getenv("VERITAS_MODE", "offline"),
        environment=os.getenv("VERITAS_ENVIRONMENT", "development"),
        host=os.getenv("VERITAS_BACKEND_HOST", "127.0.0.1"),
        port=int(os.getenv("VERITAS_BACKEND_PORT", "8000")),
        database_path=db_path,
        database_url=database_url,
        cors_origins=tuple(_parse_cors_origins(cors_raw)),
    )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached Settings instance for runtime use."""
    return load_settings()
