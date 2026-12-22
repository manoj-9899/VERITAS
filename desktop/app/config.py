"""Local per-user Linux configuration and storage paths for VERITAS Desktop."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

APP_NAME = "VERITAS"
APP_SUBTITLE = "Recipient Key & Decryption Client"
APP_VERSION = "0.1.0"
DEFAULT_DIR_NAME = "veritas-desktop"
VAULT_FILENAME = "identity_vault.json"
BINDING_FILENAME = "identity_binding.json"
HISTORY_FILENAME = "decryption_history.json"
OUTBOX_DIRNAME = "provenance_outbox"


def default_linux_data_dir() -> Path:
    """Resolve the per-user XDG application data directory outside the repository."""
    xdg_data_home = os.environ.get("XDG_DATA_HOME", "").strip()
    if xdg_data_home:
        base = Path(xdg_data_home).expanduser()
    else:
        base = Path.home() / ".local" / "share"
    return (base / DEFAULT_DIR_NAME).resolve()


def default_require_receipt_commitment() -> bool:
    """Resolve optional strict receipt-commitment policy from environment."""
    raw = os.environ.get("VERITAS_REQUIRE_RECEIPT_COMMITMENT", "").strip().lower()
    return raw in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class DesktopConfig:
    """Runtime configuration for local desktop storage paths."""

    app_name: str = APP_NAME
    app_subtitle: str = APP_SUBTITLE
    app_version: str = APP_VERSION
    data_dir: Path | None = None
    require_receipt_commitment: bool = False

    def __post_init__(self) -> None:
        if not self.require_receipt_commitment and default_require_receipt_commitment():
            object.__setattr__(self, "require_receipt_commitment", True)

    @property
    def resolved_data_dir(self) -> Path:
        return (self.data_dir or default_linux_data_dir()).resolve()

    @property
    def vault_path(self) -> Path:
        return self.resolved_data_dir / VAULT_FILENAME

    @property
    def binding_path(self) -> Path:
        return self.resolved_data_dir / BINDING_FILENAME

    @property
    def history_path(self) -> Path:
        return self.resolved_data_dir / HISTORY_FILENAME

    @property
    def outbox_dir(self) -> Path:
        return self.resolved_data_dir / OUTBOX_DIRNAME

    def ensure_secure_data_dir(self) -> Path:
        """Create the local vault directory with owner-only permissions (0700)."""
        target = self.resolved_data_dir
        target.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(target, 0o700)
        except OSError:
            pass
        return target

    def ensure_secure_outbox_dir(self) -> Path:
        """Create the local provenance outbox directory with 0700 permissions."""
        self.ensure_secure_data_dir()
        target = self.outbox_dir
        target.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(target, 0o700)
        except OSError:
            pass
        return target
