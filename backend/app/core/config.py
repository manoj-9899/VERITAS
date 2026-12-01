"""Environment-based configuration for the VERITAS backend."""

from __future__ import annotations

import os
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from dotenv import load_dotenv

REPO_ROOT = Path(__file__).resolve().parents[3]
load_dotenv(REPO_ROOT / ".env", override=False)

DEFAULT_MAX_UPLOAD_BYTES = 25 * 1024 * 1024  # 25 MiB


def _parse_cors_origins(raw: str) -> list[str]:
    """Parse a comma-separated CORS origin string into a clean list."""
    return [origin.strip() for origin in raw.split(",") if origin.strip()]


def _resolve_repo_path(raw_path: str) -> Path:
    path = Path(raw_path)
    if not path.is_absolute():
        path = (REPO_ROOT / path).resolve()
    return path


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
    encrypted_storage_dir: Path = REPO_ROOT / "storage" / "encrypted_documents"
    max_upload_bytes: int = DEFAULT_MAX_UPLOAD_BYTES
    validators_dir: Path = REPO_ROOT / "storage" / "validators"
    genesis_config_path: Path = REPO_ROOT / "storage" / "validators" / "genesis_config.json"
    registry_authority_dir: Path = REPO_ROOT / "storage" / "registry_authority"
    ledger_request_timeout_seconds: float = 5.0


def load_settings() -> Settings:
    """Build settings from environment variables with safe local defaults."""
    db_path = _resolve_repo_path(
        os.getenv("VERITAS_DATABASE_PATH", "storage/database/veritas.db")
    )
    default_url = f"sqlite:///{db_path.as_posix()}"
    database_url = os.getenv("VERITAS_DATABASE_URL", default_url)

    encrypted_storage_dir = _resolve_repo_path(
        os.getenv("VERITAS_ENCRYPTED_STORAGE_DIR", "storage/encrypted_documents")
    )
    max_upload_bytes = int(
        os.getenv("VERITAS_MAX_UPLOAD_BYTES", str(DEFAULT_MAX_UPLOAD_BYTES))
    )
    validators_dir = _resolve_repo_path(
        os.getenv("VERITAS_VALIDATORS_DIR", "storage/validators")
    )
    genesis_config_path = _resolve_repo_path(
        os.getenv(
            "VERITAS_GENESIS_CONFIG_PATH",
            str((validators_dir / "genesis_config.json")),
        )
    )
    registry_authority_dir = _resolve_repo_path(
        os.getenv("VERITAS_REGISTRY_AUTHORITY_DIR", "storage/registry_authority")
    )
    ledger_timeout = float(os.getenv("VERITAS_LEDGER_TIMEOUT_SECONDS", "5.0"))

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
        encrypted_storage_dir=encrypted_storage_dir,
        max_upload_bytes=max_upload_bytes,
        validators_dir=validators_dir,
        genesis_config_path=genesis_config_path,
        registry_authority_dir=registry_authority_dir,
        ledger_request_timeout_seconds=ledger_timeout,
        cors_origins=tuple(_parse_cors_origins(cors_raw)),
    )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached Settings instance for runtime use."""
    return load_settings()
