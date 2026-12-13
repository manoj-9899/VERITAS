"""Overview screen for the VERITAS recipient desktop application."""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QHBoxLayout, QLabel, QPushButton, QVBoxLayout, QWidget

from desktop.app.ui.widgets import create_card
from desktop.app.vault import KeyVaultManager


class OverviewScreen(QWidget):
    """Displays local vault status, offline posture, and step-by-step recipient shortcuts."""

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
            "Offline recipient workstation for post-quantum key custody, verified PDF decryption, "
            "invisible forensic watermarking, and ML-DSA-65 provenance signing."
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
        self.vault_state_label.setWordWrap(True)
        status_layout.addWidget(self.vault_state_label)

        self.identity_summary_label = QLabel()
        self.identity_summary_label.setObjectName("MutedText")
        self.identity_summary_label.setWordWrap(True)
        status_layout.addWidget(self.identity_summary_label)

        self.next_step_label = QLabel()
        self.next_step_label.setStyleSheet("color: #286454; font-size: 12px; font-weight: 600;")
        self.next_step_label.setWordWrap(True)
        status_layout.addWidget(self.next_step_label)

        btn_row = QHBoxLayout()
        manage_btn = QPushButton("Manage Cryptographic Keys")
        manage_btn.setObjectName("PrimaryButton")
        manage_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        manage_btn.clicked.connect(lambda: self.navigate_requested.emit("keys"))
        btn_row.addWidget(manage_btn)

        import_btn = QPushButton("Import && Decrypt Package")
        import_btn.setObjectName("SecondaryButton")
        import_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        import_btn.clicked.connect(lambda: self.navigate_requested.emit("import"))
        btn_row.addWidget(import_btn)

        verify_btn = QPushButton("Verify PDF Watermark")
        verify_btn.setObjectName("SecondaryButton")
        verify_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        verify_btn.clicked.connect(lambda: self.navigate_requested.emit("verify"))
        btn_row.addWidget(verify_btn)

        btn_row.addStretch()
        status_layout.addLayout(btn_row)
        layout.addWidget(status_card)

        workflow_card, workflow_layout = create_card(
            "Recipient Custody Workflow",
            "Follow these four offline-safe steps when handling VERITAS encrypted distributions:",
        )
        for line in (
            "1. Generate ML-KEM-768 & ML-DSA-65 keys locally in 'My Cryptographic Keys' and export only veritas_public_identity.json.",
            "2. Once an administrator registers your public keys, bind your assigned Recipient UUID inside 'My Cryptographic Keys'.",
            "3. Open 'Import Document Package' to decrypt authorized .zip bundles, embed your session watermark, and save cleanly.",
            "4. Export the ML-DSA-65 signed provenance receipt from 'Decrypted Documents' for 4-validator ledger anchoring.",
        ):
            lbl = QLabel(line)
            lbl.setObjectName("MutedText")
            lbl.setWordWrap(True)
            workflow_layout.addWidget(lbl)
        layout.addWidget(workflow_card)

        boundary_card, boundary_layout = create_card(
            "Local Security Guarantees",
            "Cryptographic isolation enforced across every desktop screen.",
        )
        for line in (
            "• Private keys are sealed under Argon2id + AES-256-GCM with 0600 permissions and never leave this machine.",
            "• Unwatermarked plaintext PDFs are never saved to disk; watermark extraction must pass before saving is enabled.",
            "• Locking the vault clears in-memory decryption keys and any held transient plaintext PDF bytes.",
        ):
            lbl = QLabel(line)
            lbl.setObjectName("MutedText")
            lbl.setWordWrap(True)
            boundary_layout.addWidget(lbl)
        layout.addWidget(boundary_card)
        layout.addStretch()

        self.refresh()

    def refresh(self) -> None:
        """Synchronize displayed summary with current vault and binding state."""
        if not self.vault_manager.vault_exists():
            self.vault_state_label.setText("Vault State: NOT INITIALIZED")
            self.identity_summary_label.setText(
                "No cryptographic identity exists on this device yet. "
                "Open 'My Cryptographic Keys' to generate your ML-KEM-768 and ML-DSA-65 keys."
            )
            self.next_step_label.setText(
                "Recommended Next Step: Step 1 → Click 'Manage Cryptographic Keys' below to create your passphrase-protected vault."
            )
            return

        try:
            meta = self.vault_manager.get_public_metadata()
            state_txt = "UNLOCKED" if self.vault_manager.is_unlocked() else "LOCKED"
            bound_id = None
            try:
                binding = self.vault_manager.get_bound_recipient()
                bound_id = binding.recipient_id if binding is not None else None
            except Exception:
                bound_id = None

            self.vault_state_label.setText(
                f"Vault State: {state_txt}  |  Identity ID: {meta.identity_id}"
                + (f"  |  Bound Recipient UUID: {bound_id}" if bound_id else "  |  Recipient UUID: Unbound")
            )
            self.identity_summary_label.setText(
                f"ML-KEM-768 FP: {meta.kem_key_fingerprint[:24]}...  |  "
                f"ML-DSA-65 FP: {meta.dsa_key_fingerprint[:24]}..."
            )
            if not self.vault_manager.is_unlocked():
                self.next_step_label.setText(
                    "Recommended Next Step: Unlock your vault in 'My Cryptographic Keys' or 'Import Document Package' to decrypt packages or bind your UUID."
                )
            elif bound_id is None:
                self.next_step_label.setText(
                    "Recommended Next Step: Step 2 → Export public identity JSON, register it in Web Console → Recipients, and paste your Recipient UUID in 'My Cryptographic Keys'."
                )
            else:
                self.next_step_label.setText(
                    "Recommended Next Step: Ready! Click 'Import & Decrypt Package' below to open a .zip package and stamp your watermark."
                )
        except Exception as exc:
            self.vault_state_label.setText("Vault State: ERROR")
            self.identity_summary_label.setText(str(exc))
            self.next_step_label.setText("")
