"""Main PySide6 application window for VERITAS Recipient Desktop."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import (
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QPushButton,
    QScrollArea,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from desktop.app.config import DesktopConfig
from desktop.app.ui.screens.keys_screen import KeysScreen
from desktop.app.ui.screens.overview_screen import OverviewScreen
from desktop.app.ui.screens.placeholder_screens import ComingSoonScreen
from desktop.app.ui.screens.settings_screen import SettingsScreen
from desktop.app.vault import KeyVaultManager


class VeritasDesktopWindow(QMainWindow):
    """Main desktop window with sidebar navigation, vault status header, and auto-lock."""

    def __init__(self, vault_manager: KeyVaultManager | None = None) -> None:
        super().__init__()
        self.vault_manager = vault_manager or KeyVaultManager(DesktopConfig())

        self.setWindowTitle("VERITAS — Recipient Desktop Client")
        self.resize(1080, 720)
        self.setMinimumSize(860, 580)

        root = QWidget()
        root.setObjectName("RootContainer")
        self.setCentralWidget(root)

        root_layout = QHBoxLayout(root)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        # Sidebar
        sidebar = QWidget()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(240)
        sb_layout = QVBoxLayout(sidebar)
        sb_layout.setContentsMargins(14, 18, 14, 16)
        sb_layout.setSpacing(6)

        brand_title = QLabel("VERITAS")
        brand_title.setObjectName("BrandTitle")
        sb_layout.addWidget(brand_title)

        brand_sub = QLabel("Offline Recipient Client")
        brand_sub.setObjectName("BrandSubtitle")
        sb_layout.addWidget(brand_sub)
        sb_layout.addSpacing(14)

        self._nav_buttons: dict[str, QPushButton] = {}
        nav_specs = [
            ("overview", "Overview"),
            ("keys", "My Cryptographic Keys"),
            ("import", "Import Document Package"),
            ("decrypted", "Decrypted Documents"),
            ("settings", "Settings"),
        ]
        for key, label in nav_specs:
            btn = QPushButton(label)
            btn.setObjectName("NavButton")
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda _=False, k=key: self.navigate_to(k))
            sb_layout.addWidget(btn)
            self._nav_buttons[key] = btn

        sb_layout.addStretch()
        footer_lbl = QLabel("Offline Mode · v0.1.0")
        footer_lbl.setObjectName("MutedText")
        sb_layout.addWidget(footer_lbl)
        root_layout.addWidget(sidebar)

        # Main right pane
        right_pane = QWidget()
        right_layout = QVBoxLayout(right_pane)
        right_layout.setContentsMargins(0, 0, 0, 0)
        right_layout.setSpacing(0)

        # Header bar
        header = QWidget()
        header.setObjectName("TopHeader")
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(24, 12, 24, 12)

        self.header_title = QLabel("Overview")
        self.header_title.setObjectName("SectionTitle")
        header_layout.addWidget(self.header_title)
        header_layout.addStretch()

        self.vault_badge = QLabel()
        self.vault_badge.setObjectName("StatusPill")
        header_layout.addWidget(self.vault_badge)

        self.header_lock_btn = QPushButton("Lock Vault")
        self.header_lock_btn.setObjectName("SecondaryButton")
        self.header_lock_btn.clicked.connect(self._lock_from_header)
        header_layout.addWidget(self.header_lock_btn)

        right_layout.addWidget(header)

        # Scrollable stacked pages
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        self.stack = QStackedWidget()
        stack_host = QWidget()
        stack_host_layout = QVBoxLayout(stack_host)
        stack_host_layout.setContentsMargins(24, 22, 24, 24)
        stack_host_layout.addWidget(self.stack)
        scroll.setWidget(stack_host)
        right_layout.addWidget(scroll)

        root_layout.addWidget(right_pane, stretch=1)

        # Screens
        self.overview_screen = OverviewScreen(self.vault_manager)
        self.keys_screen = KeysScreen(self.vault_manager)
        self.import_screen = ComingSoonScreen(
            "Import Document Package",
            "Milestone 4, Prompt 2",
            "Offline .zip package verification, ML-KEM-768 decapsulation, and AES-256-GCM decryption.",
            [
                "Open recipient .zip packages exported by the VERITAS backend",
                "Unwrap the document DEK locally using your unlocked ML-KEM-768 secret key",
                "Verify ciphertext and plaintext SHA-256 integrity hashes before rendering",
            ],
        )
        self.decrypted_screen = ComingSoonScreen(
            "Decrypted Documents",
            "Milestone 4–5",
            "Local in-memory PDF viewing with per-session invisible forensic watermarking and ML-DSA-65 provenance signing.",
            [
                "Embed a unique invisible watermark per decryption session",
                "Sign canonical decryption provenance records with ML-DSA-65",
                "View decrypted documents safely without persisting unwatermarked plaintext",
            ],
        )
        self.settings_screen = SettingsScreen(self.vault_manager)

        self._screens: dict[str, tuple[QWidget, str]] = {
            "overview": (self.overview_screen, "Overview"),
            "keys": (self.keys_screen, "My Cryptographic Keys"),
            "import": (self.import_screen, "Import Document Package"),
            "decrypted": (self.decrypted_screen, "Decrypted Documents"),
            "settings": (self.settings_screen, "Settings"),
        }
        for widget, _ in self._screens.values():
            self.stack.addWidget(widget)

        self.overview_screen.navigate_requested.connect(self.navigate_to)
        self.keys_screen.vault_state_changed.connect(self._on_vault_state_changed)

        self.navigate_to("overview")
        self._update_vault_badge()

    def navigate_to(self, key: str) -> None:
        if key not in self._screens:
            return
        widget, label = self._screens[key]
        self.stack.setCurrentWidget(widget)
        self.header_title.setText(label)

        for btn_key, btn in self._nav_buttons.items():
            btn.setProperty("active", btn_key == key)
            btn.style().unpolish(btn)
            btn.style().polish(btn)

        if key == "overview":
            self.overview_screen.refresh()
        elif key == "keys":
            self.keys_screen.refresh()

    def _on_vault_state_changed(self) -> None:
        self._update_vault_badge()
        self.overview_screen.refresh()

    def _lock_from_header(self) -> None:
        self.vault_manager.lock()
        self._update_vault_badge()
        self.overview_screen.refresh()
        self.keys_screen.refresh()

    def _update_vault_badge(self) -> None:
        if not self.vault_manager.vault_exists():
            state = "uninitialized"
            text = "Vault: Not Created"
            self.header_lock_btn.hide()
        elif self.vault_manager.is_unlocked():
            state = "unlocked"
            text = "Vault: Unlocked"
            self.header_lock_btn.show()
        else:
            state = "locked"
            text = "Vault: Locked"
            self.header_lock_btn.hide()

        self.vault_badge.setText(text)
        self.vault_badge.setProperty("state", state)
        self.vault_badge.style().unpolish(self.vault_badge)
        self.vault_badge.style().polish(self.vault_badge)

    def closeEvent(self, event: QCloseEvent) -> None:
        """Automatically lock the key vault and clear key references on exit."""
        self.vault_manager.lock()
        super().closeEvent(event)
