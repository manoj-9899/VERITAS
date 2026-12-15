"""Overview screen for the VERITAS recipient desktop application."""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QHBoxLayout, QLabel, QPushButton, QVBoxLayout, QWidget

from desktop.app.ui.widgets import create_card
from desktop.app.vault import KeyVaultManager


class OverviewScreen(QWidget):
    """Displays calm local vault status, one contextual action, and a 4-step workflow guide."""

    navigate_requested = Signal(str)

    def __init__(self, vault_manager: KeyVaultManager, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.vault_manager = vault_manager
        self._primary_target = "keys"

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(18)

        title = QLabel("Recipient Security Overview")
        title.setObjectName("PageTitle")
        layout.addWidget(title)

        subtitle = QLabel(
            "Your offline workspace for opening confidential documents safely and verifying their origin."
        )
        subtitle.setObjectName("MutedText")
        subtitle.setWordWrap(True)
        layout.addWidget(subtitle)

        status_card, status_layout = create_card(
            "Local Key Vault & Identity Status",
            "Your private keys stay encrypted and locked on this device.",
        )
        self.vault_state_label = QLabel()
        self.vault_state_label.setObjectName("MonoValue")
        self.vault_state_label.setWordWrap(True)
        status_layout.addWidget(self.vault_state_label)

        self.identity_summary_label = QLabel()
        self.identity_summary_label.setObjectName("MutedText")
        self.identity_summary_label.setWordWrap(True)
        status_layout.addWidget(self.identity_summary_label)

        btn_row = QHBoxLayout()
        self.primary_action_btn = QPushButton("Create Vault & Keys")
        self.primary_action_btn.setObjectName("PrimaryButton")
        self.primary_action_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.primary_action_btn.clicked.connect(self._handle_primary_action)
        btn_row.addWidget(self.primary_action_btn)
        btn_row.addStretch()
        status_layout.addLayout(btn_row)
        layout.addWidget(status_card)

        workflow_card, workflow_layout = create_card(
            "How It Works (4 Simple Steps)",
            "Follow these steps whenever you receive or open a protected file:",
        )
        for step_text in (
            "<b>1. Create Keys:</b> Generate your personal vault offline and export your public identity file.",
            "<b>2. Link Account:</b> Paste the Recipient UUID given by your administrator.",
            "<b>3. Unlock &amp; Watermark:</b> Import your .zip package to decrypt and apply your invisible watermark.",
            "<b>4. Export Receipt:</b> Save the signed receipt so the network can record your access.",
        ):
            lbl = QLabel(step_text)
            lbl.setTextFormat(Qt.TextFormat.RichText)
            lbl.setObjectName("MutedText")
            lbl.setWordWrap(True)
            workflow_layout.addWidget(lbl)
        layout.addWidget(workflow_card)
        layout.addStretch()

        self.refresh()

    def _handle_primary_action(self) -> None:
        self.navigate_requested.emit(self._primary_target)

    def refresh(self) -> None:
        """Synchronize displayed summary and single primary action with vault and binding state."""
        if not self.vault_manager.vault_exists():
            self._primary_target = "keys"
            self.vault_state_label.setText("Vault State: Not Created Yet")
            self.identity_summary_label.setText(
                "Create a passphrase-protected vault on this device to get started."
            )
            self.primary_action_btn.setText("Create Vault && Keys")
            return

        try:
            meta = self.vault_manager.get_public_metadata()
            state_txt = "Unlocked" if self.vault_manager.is_unlocked() else "Locked"
            bound_id = self.vault_manager.get_registered_recipient_id()

            if bound_id is None:
                self._primary_target = "keys"
                self.vault_state_label.setText(
                    f"Vault State: {state_txt}  ·  Account Not Linked Yet"
                )
                self.identity_summary_label.setText(
                    f"Public identity ready ({meta.kem_key_fingerprint[:12]}...). "
                    "Next: paste the Recipient UUID from your administrator."
                )
                self.primary_action_btn.setText("Bind Recipient UUID")
            else:
                self._primary_target = "import"
                self.vault_state_label.setText(
                    f"Vault State: {state_txt}  ·  Account Linked"
                )
                self.identity_summary_label.setText(
                    f"Linked Recipient UUID: {bound_id}"
                )
                self.primary_action_btn.setText("Import Document Package")
        except Exception as exc:
            self._primary_target = "keys"
            self.vault_state_label.setText("Vault State: Attention Needed")
            self.identity_summary_label.setText(str(exc))
            self.primary_action_btn.setText("Manage Cryptographic Keys")
