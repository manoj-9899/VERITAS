"""Main PySide6 application window for VERITAS Recipient Desktop."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import (
    QFrame,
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
from desktop.app.history import DecryptionHistoryStore
from desktop.app.provenance_outbox import ProvenanceOutboxStore
from desktop.app.ui.screens.decrypted_screen import DecryptedDocumentsScreen
from desktop.app.ui.screens.import_screen import ImportPackageScreen
from desktop.app.ui.screens.keys_screen import KeysScreen
from desktop.app.ui.screens.overview_screen import OverviewScreen
from desktop.app.ui.screens.settings_screen import SettingsScreen
from desktop.app.ui.screens.verify_watermark_screen import VerifyWatermarkScreen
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
        sidebar.setFixedWidth(256)
        sb_layout = QVBoxLayout(sidebar)
        sb_layout.setContentsMargins(14, 16, 14, 16)
        sb_layout.setSpacing(6)

        brand_row = QHBoxLayout()
        brand_row.setSpacing(10)
        brand_mark = QFrame()
        brand_mark.setObjectName("BrandMark")
        brand_mark.setFixedSize(32, 32)
        mark_layout = QVBoxLayout(brand_mark)
        mark_layout.setContentsMargins(0, 0, 0, 0)
        mark_lbl = QLabel("V")
        mark_lbl.setObjectName("BrandMarkText")
        mark_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        mark_layout.addWidget(mark_lbl)
        brand_row.addWidget(brand_mark)

        brand_text_col = QVBoxLayout()
        brand_text_col.setSpacing(1)
        brand_title = QLabel("VERITAS")
        brand_title.setObjectName("BrandTitle")
        brand_text_col.addWidget(brand_title)

        brand_sub = QLabel("POST-QUANTUM CUSTODY")
        brand_sub.setObjectName("BrandSubtitle")
        brand_text_col.addWidget(brand_sub)
        brand_row.addLayout(brand_text_col)
        brand_row.addStretch()
        sb_layout.addLayout(brand_row)
        sb_layout.addSpacing(14)

        nav_group_lbl = QLabel("RECIPIENT ENCLAVE")
        nav_group_lbl.setObjectName("NavGroupLabel")
        nav_group_lbl.setContentsMargins(6, 0, 0, 4)
        sb_layout.addWidget(nav_group_lbl)

        self._nav_buttons: dict[str, QPushButton] = {}
        nav_specs = [
            ("overview", "Overview"),
            ("keys", "My Cryptographic Keys"),
            ("import", "Import Document Package"),
            ("decrypted", "Decrypted Documents"),
            ("verify", "Verify Watermark"),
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
        footer_lbl = QLabel("Offline Enclave · PQC Vault\nML-KEM-768 / ML-DSA-65 · v0.1.0")
        footer_lbl.setObjectName("MutedText")
        footer_lbl.setWordWrap(True)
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
        self.header_title.setObjectName("HeaderTitle")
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
        self.history_store = DecryptionHistoryStore(self.vault_manager.config)
        self.outbox_store = ProvenanceOutboxStore(self.vault_manager.config)
        self.overview_screen = OverviewScreen(self.vault_manager)
        self.keys_screen = KeysScreen(self.vault_manager)
        self.import_screen = ImportPackageScreen(
            self.vault_manager,
            self.history_store,
            outbox_store=self.outbox_store,
        )
        self.decrypted_screen = DecryptedDocumentsScreen(
            self.history_store,
            outbox_store=self.outbox_store,
        )
        self.verify_screen = VerifyWatermarkScreen()
        self.settings_screen = SettingsScreen(self.vault_manager)

        self._screens: dict[str, tuple[QWidget, str]] = {
            "overview": (self.overview_screen, "Overview"),
            "keys": (self.keys_screen, "My Cryptographic Keys"),
            "import": (self.import_screen, "Import Document Package"),
            "decrypted": (self.decrypted_screen, "Decrypted Documents"),
            "verify": (self.verify_screen, "Verify Watermark"),
            "settings": (self.settings_screen, "Settings"),
        }
        for widget, _ in self._screens.values():
            self.stack.addWidget(widget)

        self.overview_screen.navigate_requested.connect(self.navigate_to)
        self.keys_screen.vault_state_changed.connect(self._on_vault_state_changed)
        self.import_screen.vault_state_changed.connect(self._on_vault_state_changed)
        self.import_screen.decryption_recorded.connect(self.decrypted_screen.refresh)
        self.import_screen.open_keys_requested.connect(lambda: self.navigate_to("keys"))
        self.decrypted_screen.verify_watermark_requested.connect(
            lambda: self.navigate_to("verify")
        )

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
        elif key == "import":
            self.import_screen.refresh()
        elif key == "decrypted":
            self.decrypted_screen.refresh()

    def _on_vault_state_changed(self) -> None:
        self._update_vault_badge()
        self.overview_screen.refresh()
        self.keys_screen.refresh()
        self.import_screen.refresh()

    def _lock_from_header(self) -> None:
        self.import_screen.clear_transient_plaintext()
        self.vault_manager.lock()
        self._update_vault_badge()
        self.overview_screen.refresh()
        self.keys_screen.refresh()
        self.import_screen.refresh()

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
        self.import_screen.clear_transient_plaintext()
        self.vault_manager.lock()
        super().closeEvent(event)
