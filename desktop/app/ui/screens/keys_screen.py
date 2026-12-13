"""Cryptographic keys, encrypted vault unlock/lock, and public-key export screen."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from desktop.app.exceptions import DesktopError
from desktop.app.ui.widgets import FingerprintRow, create_card
from desktop.app.vault import KeyVaultManager, MIN_PASSPHRASE_LENGTH


class _ProtectedResetDialog(QDialog):
    """Modal confirmation dialog requiring typed 'RESET' and a new passphrase."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Protected Identity Reset")
        self.setMinimumWidth(440)

        layout = QVBoxLayout(self)
        layout.setSpacing(10)

        warning = QLabel(
            "Warning: Replacing your cryptographic identity deletes the existing "
            "encrypted vault. Packages encrypted for your previous public key will no "
            "longer be decryptable with the new key."
        )
        warning.setWordWrap(True)
        warning.setObjectName("MutedText")
        layout.addWidget(warning)

        layout.addWidget(QLabel("Type RESET to confirm:"))
        self.confirm_input = QLineEdit()
        self.confirm_input.setPlaceholderText("RESET")
        layout.addWidget(self.confirm_input)

        layout.addWidget(
            QLabel(f"New vault passphrase (minimum {MIN_PASSPHRASE_LENGTH} characters):")
        )
        self.passphrase_input = QLineEdit()
        self.passphrase_input.setEchoMode(QLineEdit.EchoMode.Password)
        layout.addWidget(self.passphrase_input)

        layout.addWidget(QLabel("Confirm new passphrase:"))
        self.passphrase_confirm_input = QLineEdit()
        self.passphrase_confirm_input.setEchoMode(QLineEdit.EchoMode.Password)
        layout.addWidget(self.passphrase_confirm_input)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)


class KeysScreen(QWidget):
    """Screen for PQC key generation, vault lock/unlock, fingerprints, and export."""

    vault_state_changed = Signal()

    def __init__(self, vault_manager: KeyVaultManager, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.vault_manager = vault_manager

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(16)

        title = QLabel("My Cryptographic Keys")
        title.setObjectName("PageTitle")
        layout.addWidget(title)

        subtitle = QLabel(
            "Generate and manage your ML-KEM-768 and ML-DSA-65 identity inside an "
            "Argon2id + AES-256-GCM encrypted vault. Private keys are never displayed or exported."
        )
        subtitle.setObjectName("MutedText")
        subtitle.setWordWrap(True)
        layout.addWidget(subtitle)

        # 1. First-time creation card
        self.create_card, create_layout = create_card(
            "Create Local Cryptographic Identity",
            f"Choose a strong vault passphrase (at least {MIN_PASSPHRASE_LENGTH} characters). "
            "It is never saved anywhere on disk.",
        )
        self.new_pass_input = QLineEdit()
        self.new_pass_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.new_pass_input.setPlaceholderText("Enter vault passphrase")
        create_layout.addWidget(self.new_pass_input)

        self.confirm_pass_input = QLineEdit()
        self.confirm_pass_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.confirm_pass_input.setPlaceholderText("Confirm vault passphrase")
        create_layout.addWidget(self.confirm_pass_input)

        self.create_btn = QPushButton("Generate PQC Keys && Create Encrypted Vault")
        self.create_btn.setObjectName("PrimaryButton")
        self.create_btn.clicked.connect(self._handle_create_vault)
        create_layout.addWidget(self.create_btn, alignment=Qt.AlignmentFlag.AlignLeft)
        layout.addWidget(self.create_card)

        # 2. Unlock card (shown only when vault exists and is locked; Lock Vault lives in top header)
        self.unlock_card, unlock_layout = create_card(
            "Unlock Local Key Vault",
            "Enter your passphrase to unlock decryption and UUID binding in memory. Use 'Lock Vault' in the top bar when finished.",
        )
        unlock_row = QHBoxLayout()
        self.unlock_pass_input = QLineEdit()
        self.unlock_pass_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.unlock_pass_input.setPlaceholderText("Enter passphrase to unlock vault")
        unlock_row.addWidget(self.unlock_pass_input, stretch=1)

        self.unlock_btn = QPushButton("Unlock Vault")
        self.unlock_btn.setObjectName("PrimaryButton")
        self.unlock_btn.clicked.connect(self._handle_unlock)
        unlock_row.addWidget(self.unlock_btn)

        self.lock_btn = QPushButton("Lock Vault")
        self.lock_btn.setObjectName("SecondaryButton")
        self.lock_btn.clicked.connect(self._handle_lock)
        unlock_row.addWidget(self.lock_btn)
        unlock_layout.addLayout(unlock_row)
        layout.addWidget(self.unlock_card)

        # 3. Identity & Fingerprint card
        self.identity_card, id_layout = create_card(
            "Step 1: Public Identity & Fingerprints",
            "Export veritas_public_identity.json and upload it in Web Console → Recipients (private keys stay in this vault).",
        )
        self.meta_label = QLabel()
        self.meta_label.setObjectName("MonoValue")
        self.meta_label.setWordWrap(True)
        id_layout.addWidget(self.meta_label)

        self.reg_status_label = QLabel()
        self.reg_status_label.setObjectName("MutedText")
        id_layout.addWidget(self.reg_status_label)

        self.kem_fp_row = FingerprintRow("ML-KEM-768 Public Key SHA-256 Fingerprint")
        self.dsa_fp_row = FingerprintRow("ML-DSA-65 Public Key SHA-256 Fingerprint")
        id_layout.addWidget(self.kem_fp_row)
        id_layout.addWidget(self.dsa_fp_row)

        actions_row = QHBoxLayout()
        self.export_btn = QPushButton("Export Public Identity JSON")
        self.export_btn.setObjectName("PrimaryButton")
        self.export_btn.clicked.connect(self._handle_export_public_identity)
        actions_row.addWidget(self.export_btn)

        self.reset_btn = QPushButton("Protected Reset Identity...")
        self.reset_btn.setObjectName("DangerButton")
        self.reset_btn.clicked.connect(self._handle_protected_reset)
        actions_row.addWidget(self.reset_btn)
        actions_row.addStretch()
        id_layout.addLayout(actions_row)
        layout.addWidget(self.identity_card)

        # 4. Backend Recipient UUID binding card
        self.binding_card, bind_layout = create_card(
            "Step 2: Bind Registered Backend Recipient UUID",
            "After registering your exported JSON in Web Console → Recipients, copy your assigned Recipient UUID "
            "and paste it below while the vault is unlocked.",
        )
        self.bound_id_label = QLabel("Bound Recipient UUID: Not bound yet")
        self.bound_id_label.setObjectName("MonoValue")
        self.bound_id_label.setWordWrap(True)
        bind_layout.addWidget(self.bound_id_label)

        bind_row = QHBoxLayout()
        self.recipient_id_input = QLineEdit()
        self.recipient_id_input.setPlaceholderText(
            "Paste verified backend Recipient UUID (e.g. b7c0c376-6f73-4f8e-9a4e-690cb6ec2925)"
        )
        bind_row.addWidget(self.recipient_id_input, stretch=1)

        self.bind_btn = QPushButton("Bind Recipient UUID")
        self.bind_btn.setObjectName("PrimaryButton")
        self.bind_btn.clicked.connect(self._handle_bind_recipient_id)
        bind_row.addWidget(self.bind_btn)
        bind_layout.addLayout(bind_row)
        layout.addWidget(self.binding_card)

        # Feedback banner
        self.feedback_frame = QFrame()
        self.feedback_frame.setObjectName("SubCard")
        fb_layout = QVBoxLayout(self.feedback_frame)
        fb_layout.setContentsMargins(12, 10, 12, 10)
        self.feedback_label = QLabel()
        self.feedback_label.setWordWrap(True)
        fb_layout.addWidget(self.feedback_label)
        self.feedback_frame.hide()
        layout.addWidget(self.feedback_frame)

        layout.addStretch()
        self.refresh()

    def _show_feedback(self, message: str, *, is_error: bool = False) -> None:
        color = "#C34D4D" if is_error else "#27845B"
        self.feedback_label.setStyleSheet(f"color: {color}; font-size: 12px;")
        self.feedback_label.setText(message)
        self.feedback_frame.show()

    def refresh(self) -> None:
        """Update visible cards and button states to match current vault state."""
        exists = self.vault_manager.vault_exists()
        unlocked = self.vault_manager.is_unlocked()

        self.create_card.setVisible(not exists)
        self.unlock_card.setVisible(exists and not unlocked)
        self.identity_card.setVisible(exists)
        self.binding_card.setVisible(exists)

        self.unlock_pass_input.setVisible(exists and not unlocked)
        self.unlock_btn.setVisible(exists and not unlocked)
        self.lock_btn.setVisible(False)  # Top header Lock Vault handles locking without duplicate UI buttons
        self.recipient_id_input.setEnabled(unlocked)
        self.bind_btn.setEnabled(unlocked)

        if not exists:
            return

        try:
            meta = self.vault_manager.get_public_metadata()
            bound_id = self.vault_manager.get_registered_recipient_id()
            self.meta_label.setText(
                f"Identity ID: {meta.identity_id}   |   "
                f"Generated: {meta.created_at}   |   "
                f"Vault: {'UNLOCKED' if unlocked else 'LOCKED'}"
            )
            self.bound_id_label.setText(
                f"Bound Recipient UUID: {bound_id}"
                if bound_id
                else "Bound Recipient UUID: Not bound yet (unlock vault to bind)"
            )
            self.reg_status_label.setText(
                "Registration Status: Bound to Recipient UUID & Ready for Package Decryption."
                if bound_id
                else "Registration Status: Export public JSON above → register in Web Console → Recipients → paste your UUID below."
            )
            self.kem_fp_row.set_fingerprint(meta.kem_key_fingerprint)
            self.dsa_fp_row.set_fingerprint(meta.dsa_key_fingerprint)
        except DesktopError as exc:
            self._show_feedback(str(exc), is_error=True)

    def _handle_create_vault(self) -> None:
        pw = self.new_pass_input.text()
        confirm = self.confirm_pass_input.text()
        if pw != confirm:
            self._show_feedback("Passphrases do not match.", is_error=True)
            return
        try:
            self.vault_manager.create_identity(pw)
            self.new_pass_input.clear()
            self.confirm_pass_input.clear()
            self._show_feedback(
                "Generated ML-KEM-768 and ML-DSA-65 keypairs and created encrypted local vault."
            )
            self.refresh()
            self.vault_state_changed.emit()
        except DesktopError as exc:
            self._show_feedback(str(exc), is_error=True)

    def _handle_unlock(self) -> None:
        pw = self.unlock_pass_input.text()
        try:
            self.vault_manager.unlock(pw)
            self.unlock_pass_input.clear()
            self._show_feedback("Vault unlocked in memory.")
            self.refresh()
            self.vault_state_changed.emit()
        except DesktopError as exc:
            self.unlock_pass_input.clear()
            self._show_feedback(str(exc), is_error=True)

    def _handle_lock(self) -> None:
        self.vault_manager.lock()
        self._show_feedback("Vault locked and in-memory key references cleared.")
        self.refresh()
        self.vault_state_changed.emit()

    def _handle_bind_recipient_id(self) -> None:
        raw_id = self.recipient_id_input.text()
        try:
            bound = self.vault_manager.bind_registered_recipient_id(raw_id)
            self.recipient_id_input.clear()
            self._show_feedback(
                f"Bound verified Recipient UUID '{bound}' with local ML-DSA-65 signature."
            )
            self.refresh()
            self.vault_state_changed.emit()
        except DesktopError as exc:
            self._show_feedback(str(exc), is_error=True)

    def _handle_export_public_identity(self) -> None:
        default_path = str(Path.home() / "veritas_public_identity.json")
        file_path, _ = QFileDialog.getSaveFileName(
            self,
            "Export VERITAS Public Identity JSON",
            default_path,
            "JSON Files (*.json)",
        )
        if not file_path:
            return
        try:
            written = self.vault_manager.export_public_identity_file(Path(file_path))
            self._show_feedback(
                f"Exported public identity (without private keys) to: {written}"
            )
        except Exception as exc:
            self._show_feedback(f"Failed to export public identity: {exc}", is_error=True)

    def _handle_protected_reset(self) -> None:
        dlg = _ProtectedResetDialog(self)
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return

        if dlg.passphrase_input.text() != dlg.passphrase_confirm_input.text():
            self._show_feedback("New passphrases do not match.", is_error=True)
            return

        try:
            self.vault_manager.reset_identity(
                dlg.passphrase_input.text(),
                confirmation_text=dlg.confirm_input.text(),
            )
            self._show_feedback("Identity reset complete. New PQC keypairs sealed in vault.")
            self.refresh()
            self.vault_state_changed.emit()
        except DesktopError as exc:
            QMessageBox.warning(self, "Protected Reset Failed", str(exc))
            self._show_feedback(str(exc), is_error=True)
