"""Entry point for the VERITAS Recipient Desktop Application."""

from __future__ import annotations

import sys

from PySide6.QtWidgets import QApplication, QMessageBox

from desktop.app.config import DesktopConfig
from desktop.app.theme import LIGHT_EDITORIAL_QSS
from desktop.app.ui.main_window import VeritasDesktopWindow
from desktop.app.vault import KeyVaultManager


def create_desktop_app(
    argv: list[str] | None = None,
    *,
    vault_manager: KeyVaultManager | None = None,
) -> tuple[QApplication, VeritasDesktopWindow]:
    """Initialize QApplication, apply Light Editorial theme, and build main window."""
    app = QApplication.instance() or QApplication(argv if argv is not None else sys.argv)
    app.setApplicationName("VERITAS Desktop")
    app.setStyleSheet(LIGHT_EDITORIAL_QSS)

    manager = vault_manager or KeyVaultManager(DesktopConfig())
    window = VeritasDesktopWindow(vault_manager=manager)
    app.aboutToQuit.connect(manager.lock)
    return app, window


def main() -> int:
    """Launch the VERITAS Recipient Desktop GUI."""
    try:
        app, window = create_desktop_app()
        window.show()
        return app.exec()
    except Exception as exc:
        if QApplication.instance() is not None:
            QMessageBox.critical(
                None,
                "VERITAS Startup Error",
                f"Failed to start VERITAS Recipient Desktop: {exc}",
            )
        else:
            print(f"VERITAS Desktop startup error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
