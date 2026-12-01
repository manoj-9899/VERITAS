"""Overview screen for the VERITAS recipient desktop application."""

from __future__ import annotations

from PySide6.QtCore import Signal
from PySide6.QtWidgets import QHBoxLayout, QLabel, QPushButton, QVBoxLayout, QWidget

from desktop.app.ui.widgets import create_card
from desktop.app.vault import KeyVaultManager


class OverviewScreen(QWidget):
    """Displays local vault status, offline posture, and navigation shortcuts."""

    navigate_requested = Signal(str)

    def __init__(self, vault_manager: KeyVaultManager, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.vault_manager = vault_manager

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(16)

        title = QLabel("Recipient Security Overview")
        title.setObjectName("PageTitle")
        layout.addWidget(title)

        subtitle = QLabel(
            "Manage your local post-quantum cryptographic identity offline. "
            "Private keys are generated and sealed on this device only."
        )
        subtitle.setObjectName("MutedText")
        subtitle.setWordWrap(True)
        layout.addWidget(subtitle)

        status_card, status_layout = create_card(
            "Local Key Vault & Identity Status",
            "Argon2id + AES-256-GCM encrypted vault protecting ML-KEM-768 and ML-DSA-65 private keys.",
        )
        self.vault_state_label = QLabel()
        self.vault_state_label.setObjectName("MonoValue")
        status_layout.addWidget(self.vault_state_label)

        self.identity_summary_label = QLabel()
        self.identity_summary_label.setObjectName("MutedText")
        self.identity_summary_label.setWordWrap(True)
        status_layout.addWidget(self.identity_summary_label)

        btn_row = QHBoxLayout()
        manage_btn = QPushButton("Open My Cryptographic Keys")
        manage_btn.setObjectName("PrimaryButton")
        manage_btn.clicked.connect(lambda: self.navigate_requested.emit("keys"))
        btn_row.addWidget(manage_btn)
        btn_row.addStretch()
        status_layout.addLayout(btn_row)
        layout.addWidget(status_card)

        boundary_card, boundary_layout = create_card(
            "Offline Security Boundaries",
            "Milestone 4, Prompt 1 establishes local key generation, encrypted storage, and public-key export.",
        )
        for line in (
            "• ML-KEM-768 (encapsulation) and ML-DSA-65 (signatures) keys are generated locally via liboqs.",
            "• Private keys never leave your device and are never transmitted to the VERITAS backend.",
            "• Document package decryption, session watermarking, and provenance signing arrive in subsequent milestones.",
        ):
            lbl = QLabel(line)
            lbl.setObjectName("MutedText")
            lbl.setWordWrap(True)
            boundary_layout.addWidget(lbl)
        layout.addWidget(boundary_card)
        layout.addStretch()

        self.refresh()

    def refresh(self) -> None:
        """Synchronize displayed summary with current vault state."""
        if not self.vault_manager.vault_exists():
            self.vault_state_label.setText("Vault State: NOT INITIALIZED")
            self.identity_summary_label.setText(
                "No cryptographic identity exists on this device yet. "
                "Open 'My Cryptographic Keys' to generate your ML-KEM-768 and ML-DSA-65 keys."
            )
            return

        try:
            meta = self.vault_manager.get_public_metadata()
            state_txt = "UNLOCKED" if self.vault_manager.is_unlocked() else "LOCKED"
            self.vault_state_label.setText(
                f"Vault State: {state_txt}  |  Identity ID: {meta.identity_id}"
            )
            self.identity_summary_label.setText(
                f"ML-KEM-768 FP: {meta.kem_key_fingerprint[:24]}...  |  "
                f"ML-DSA-65 FP: {meta.dsa_key_fingerprint[:24]}..."
            )
        except Exception as exc:
            self.vault_state_label.setText("Vault State: ERROR")
            self.identity_summary_label.setText(str(exc))
