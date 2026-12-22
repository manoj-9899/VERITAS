"""Import Document Package, decrypt, watermark, verify, and save screen."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QObject, QThread, Signal
from PySide6.QtWidgets import (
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

from desktop.app.decryptor import (
    DecryptedDocumentResult,
    decrypt_verified_package,
    mark_receipt_committed,
    sanitize_pdf_filename,
    save_verified_pdf,
)
from desktop.app.exceptions import DesktopError, DestinationExistsError
from desktop.app.history import DecryptionHistoryStore
from desktop.app.package_importer import ParsedVeritasPackage, inspect_and_load_package
from desktop.app.provenance_outbox import ProvenanceOutboxStore
from desktop.app.ui.widgets import CollapsibleSection, create_card
from desktop.app.vault import KeyVaultManager


class DecryptionWorker(QObject):
    """Runs decryption, watermarking, verification, and provenance signing off the UI thread."""

    stage_changed = Signal(str)
    succeeded = Signal(object)
    failed = Signal(str)
    finished = Signal()

    def __init__(
        self,
        package: ParsedVeritasPackage,
        vault_manager: KeyVaultManager,
        outbox_store: ProvenanceOutboxStore | None = None,
    ) -> None:
        super().__init__()
        self._package = package
        self._vault_manager = vault_manager
        self._outbox_store = outbox_store
        self._cancelled = False

    def cancel(self) -> None:
        self._cancelled = True

    def run(self) -> None:
        try:
            result = decrypt_verified_package(
                self._package,
                self._vault_manager,
                outbox_store=self._outbox_store,
                cancel_check=lambda: self._cancelled,
                stage_callback=self.stage_changed.emit,
            )
            self.succeeded.emit(result)
        except DesktopError as exc:
            self.failed.emit(str(exc))
        except Exception:
            self.failed.emit("Unexpected error during package decryption and watermarking.")
        finally:
            self.finished.emit()


class ImportPackageScreen(QWidget):
    """Workflow screen for importing a ZIP package, watermarking, and saving verified PDF."""

    vault_state_changed = Signal()
    decryption_recorded = Signal()
    open_keys_requested = Signal()

    def __init__(
        self,
        vault_manager: KeyVaultManager,
        history_store: DecryptionHistoryStore,
        parent: QWidget | None = None,
        *,
        outbox_store: ProvenanceOutboxStore | None = None,
    ) -> None:
        super().__init__(parent)
        self.vault_manager = vault_manager
        self.history_store = history_store
        self.outbox_store = outbox_store or ProvenanceOutboxStore(self.vault_manager.config)

        self._parsed_package: ParsedVeritasPackage | None = None
        self._decrypted_result: DecryptedDocumentResult | None = None
        self._last_provenance_event_id: str | None = None
        self._pdf_saved: bool = False
        self._provenance_exported: bool = False
        self._worker_thread: QThread | None = None
        self._worker: DecryptionWorker | None = None
        self._current_state = "No package selected"

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(16)

        title = QLabel("Import Document Package")
        title.setObjectName("PageTitle")
        layout.addWidget(title)

        subtitle = QLabel(
            "Select an encrypted VERITAS distribution ZIP package, verify integrity, embed a "
            "unique session watermark, verify extraction, and save both the watermarked PDF and signed provenance JSON."
        )
        subtitle.setObjectName("MutedText")
        subtitle.setWordWrap(True)
        layout.addWidget(subtitle)

        self.steps_label = QLabel()
        self.steps_label.setStyleSheet(
            "background: #FFFFFF; border: 1px solid #E5E5DE; border-radius: 6px; "
            "padding: 8px 12px; color: #202824; font-size: 12px;"
        )
        self.steps_label.setWordWrap(True)
        layout.addWidget(self.steps_label)

        # 1. Package selection + State banner
        pkg_card, pkg_layout = create_card(
            "1. Select & Validate Distribution Package",
            "Only ZIP packages containing encrypted_document.bin, manifest.json, and recipient_envelope.json are accepted.",
        )
        picker_row = QHBoxLayout()
        self.package_path_label = QLabel("No package selected")
        self.package_path_label.setObjectName("MonoValue")
        self.package_path_label.setWordWrap(True)
        picker_row.addWidget(self.package_path_label, stretch=1)

        self.select_btn = QPushButton("Select Package ZIP...")
        self.select_btn.setObjectName("PrimaryButton")
        self.select_btn.clicked.connect(self._handle_select_package)
        picker_row.addWidget(self.select_btn)
        pkg_layout.addLayout(picker_row)

        self.state_label = QLabel("State: No package selected")
        self.state_label.setObjectName("MonoValue")
        pkg_layout.addWidget(self.state_label)
        layout.addWidget(pkg_card)

        # 2. Package Summary & collapsible technical verification details (hidden until ZIP picked)
        self.meta_card, meta_layout = create_card(
            "2. Package Details & Verification",
            "Only verified, watermarked documents can be saved.",
        )
        self.summary_status_label = QLabel("No package loaded.")
        self.summary_status_label.setObjectName("MonoValue")
        self.summary_status_label.setWordWrap(True)
        meta_layout.addWidget(self.summary_status_label)

        self.tech_details_section = CollapsibleSection("Show Technical Verification Details")
        self.meta_details_label = QLabel("No package loaded.")
        self.meta_details_label.setObjectName("MonoValue")
        self.meta_details_label.setWordWrap(True)
        self.tech_details_section.content_layout.addWidget(self.meta_details_label)

        self.watermark_details_label = QLabel(
            "Session Watermark: Pending decryption & embedding"
        )
        self.watermark_details_label.setObjectName("MonoValue")
        self.watermark_details_label.setWordWrap(True)
        self.tech_details_section.content_layout.addWidget(self.watermark_details_label)

        self.integrity_label = QLabel("Verification Result: Pending")
        self.integrity_label.setObjectName("MutedText")
        self.integrity_label.setWordWrap(True)
        self.tech_details_section.content_layout.addWidget(self.integrity_label)

        self.provenance_label = QLabel(
            "Decryption Provenance: Pending ML-DSA-65 signature"
        )
        self.provenance_label.setObjectName("MonoValue")
        self.provenance_label.setWordWrap(True)
        self.tech_details_section.content_layout.addWidget(self.provenance_label)
        meta_layout.addWidget(self.tech_details_section)
        layout.addWidget(self.meta_card)

        # 3. Inline Vault Unlock / Binding prompt
        self.unlock_prompt_card, unlock_layout = create_card(
            "Vault & Identity Requirement",
            "Unlock your local vault (and ensure your backend Recipient UUID is bound) to decrypt.",
        )
        self.binding_warning_label = QLabel()
        self.binding_warning_label.setObjectName("MutedText")
        self.binding_warning_label.setWordWrap(True)
        unlock_layout.addWidget(self.binding_warning_label)

        unlock_row = QHBoxLayout()
        self.inline_pass_input = QLineEdit()
        self.inline_pass_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.inline_pass_input.setPlaceholderText("Enter vault passphrase")
        unlock_row.addWidget(self.inline_pass_input, stretch=1)

        self.inline_unlock_btn = QPushButton("Unlock Vault")
        self.inline_unlock_btn.setObjectName("PrimaryButton")
        self.inline_unlock_btn.clicked.connect(self._handle_inline_unlock)
        unlock_row.addWidget(self.inline_unlock_btn)

        self.go_keys_btn = QPushButton("Open My Cryptographic Keys")
        self.go_keys_btn.setObjectName("SecondaryButton")
        self.go_keys_btn.clicked.connect(self.open_keys_requested.emit)
        unlock_row.addWidget(self.go_keys_btn)
        unlock_layout.addLayout(unlock_row)
        layout.addWidget(self.unlock_prompt_card)

        # 4. Decrypt, Watermark & Save controls
        action_card, action_layout = create_card(
            "3. Decrypt, Watermark & Save PDF",
            "Decrypts locally via ML-KEM-768 + AES-256-GCM, embeds a unique session watermark, and verifies extraction.",
        )
        btn_row = QHBoxLayout()
        self.decrypt_btn = QPushButton("Decrypt && Watermark Document")
        self.decrypt_btn.setObjectName("PrimaryButton")
        self.decrypt_btn.clicked.connect(self._handle_start_decryption)
        btn_row.addWidget(self.decrypt_btn)

        self.cancel_btn = QPushButton("Cancel")
        self.cancel_btn.setObjectName("DangerButton")
        self.cancel_btn.clicked.connect(self._handle_cancel_decryption)
        self.cancel_btn.hide()
        btn_row.addWidget(self.cancel_btn)

        self.save_pdf_btn = QPushButton("Save Watermarked PDF...")
        self.save_pdf_btn.setObjectName("PrimaryButton")
        self.save_pdf_btn.clicked.connect(self._handle_save_pdf)
        self.save_pdf_btn.setEnabled(False)
        btn_row.addWidget(self.save_pdf_btn)

        self.export_provenance_btn = QPushButton("Export Signed Provenance JSON...")
        self.export_provenance_btn.setObjectName("SecondaryButton")
        self.export_provenance_btn.clicked.connect(self._handle_export_provenance)
        self.export_provenance_btn.setEnabled(False)
        btn_row.addWidget(self.export_provenance_btn)

        btn_row.addStretch()
        action_layout.addLayout(btn_row)
        layout.addWidget(action_card)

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

    def clear_transient_plaintext(self) -> None:
        """Discard any decrypted/watermarked PDF bytes held transiently in memory."""
        self._decrypted_result = None
        self.save_pdf_btn.setEnabled(False)

    def _set_state(self, state_name: str) -> None:
        self._current_state = state_name
        self.state_label.setText(f"State: {state_name}")

    def _show_feedback(self, message: str, *, is_error: bool = False) -> None:
        color = "#C34D4D" if is_error else "#27845B"
        self.feedback_label.setStyleSheet(f"color: {color}; font-size: 12px;")
        self.feedback_label.setText(message)
        self.feedback_frame.show()

    def load_package_from_path(self, zip_path: Path) -> None:
        """Inspect and validate a distribution ZIP package into UI state."""
        self.clear_transient_plaintext()
        self._parsed_package = None
        self._last_provenance_event_id = None
        self._pdf_saved = False
        self._provenance_exported = False
        self._set_state("Package validation")
        self.package_path_label.setText(str(zip_path))

        try:
            parsed = inspect_and_load_package(zip_path)
        except DesktopError as exc:
            self._set_state("Decryption failed")
            self.summary_status_label.setText("This ZIP package could not be validated.")
            self.meta_details_label.setText("Package validation failed.")
            self.watermark_details_label.setText("Session Watermark: Not generated")
            self.integrity_label.setText("Verification Result: Package validation failed")
            self._show_feedback(str(exc), is_error=True)
            self.refresh()
            return

        self._parsed_package = parsed
        m = parsed.manifest
        self.summary_status_label.setText(
            f"Document: {m['title']} ({m['original_filename']})\n"
            "Integrity verified. Unlock your vault (if locked) and click 'Decrypt & Watermark Document'."
        )
        self.meta_details_label.setText(
            f"Document Title: {m['title']}\n"
            f"Original Filename: {m['original_filename']}\n"
            f"Document ID: {m['document_id']}\n"
            f"Distribution Recipient ID: {m['recipient_id']}\n"
            f"Encryption Algorithm: {m['encryption_algorithm']} + "
            f"{parsed.envelope.kem_algorithm} ({parsed.envelope.hkdf_algorithm})\n"
            f"Declared Plaintext Size: {m['file_size_bytes']} bytes"
        )
        self.watermark_details_label.setText(
            "Session Watermark: Pending decryption & embedding"
        )
        self.integrity_label.setText(
            "Verification Result: Ciphertext SHA-256 verified; awaiting local decryption & session watermarking"
        )
        self.provenance_label.setText(
            "Decryption Provenance: Pending ML-DSA-65 signature"
        )
        self.feedback_frame.hide()
        self.refresh()

    def refresh(self) -> None:
        """Synchronize button availability and state indicators with vault & package state."""
        is_busy = self._worker_thread is not None and self._worker_thread.isRunning()
        vault_exists = self.vault_manager.vault_exists()
        unlocked = self.vault_manager.is_unlocked()
        bound_id = None
        if vault_exists:
            try:
                bound_id = self.vault_manager.get_registered_recipient_id()
            except DesktopError:
                bound_id = None

        needs_unlock = vault_exists and not unlocked
        needs_binding = vault_exists and bound_id is None
        self.unlock_prompt_card.setVisible((not vault_exists) or needs_unlock or needs_binding)
        self.inline_pass_input.setVisible(needs_unlock)
        self.inline_unlock_btn.setVisible(needs_unlock)

        if not vault_exists:
            self.binding_warning_label.setText(
                "No local key vault exists yet. Create your identity in 'My Cryptographic Keys' first."
            )
        elif needs_unlock:
            self.binding_warning_label.setText(
                "Your key vault is currently locked. Unlock it below to enable decryption."
            )
        elif needs_binding:
            self.binding_warning_label.setText(
                "Your local vault does not have a bound backend Recipient UUID yet. "
                "Open 'My Cryptographic Keys' to bind your registered Recipient UUID."
            )
        else:
            self.binding_warning_label.setText("")

        if not is_busy and self._decrypted_result is None:
            if self._parsed_package is None:
                if self._current_state != "Decryption failed":
                    self._set_state("No package selected")
            elif not vault_exists:
                self._set_state("Key vault not created")
            elif not unlocked:
                self._set_state("Vault locked")
            elif bound_id is None:
                self._set_state("Recipient UUID not bound")
            else:
                self._set_state("Ready to decrypt")

        require_commitment = self.vault_manager.config.require_receipt_commitment
        receipt_committed = self._provenance_exported or (
            self._decrypted_result is not None and self._decrypted_result.receipt_committed
        )

        step1_mark = "✓" if self._parsed_package is not None else "1"
        step2_mark = "✓" if (unlocked and bound_id is not None) else "2"
        step3_mark = "✓" if (self._last_provenance_event_id is not None) else "3"
        step4_mark = "✓" if (self._pdf_saved and receipt_committed) else "4"
        if require_commitment:
            step4_label = "Export Receipt (Required) & Save PDF"
        else:
            step4_label = "Save PDF & Export Provenance JSON"
        self.steps_label.setText(
            f"[{step1_mark}] Select Package ZIP   →   "
            f"[{step2_mark}] Unlock Vault & Bind UUID   →   "
            f"[{step3_mark}] Decrypt & Embed Watermark   →   "
            f"[{step4_mark}] {step4_label}"
        )

        can_decrypt = (
            self._parsed_package is not None
            and unlocked
            and bound_id is not None
            and not is_busy
        )
        self.decrypt_btn.setEnabled(can_decrypt)
        self.select_btn.setEnabled(not is_busy)
        self.cancel_btn.setVisible(is_busy)
        self.meta_card.setVisible(
            self._parsed_package is not None
            or self._current_state == "Decryption failed"
            or self._decrypted_result is not None
        )
        can_save_pdf = (
            self._decrypted_result is not None
            and not is_busy
            and (not require_commitment or receipt_committed)
        )
        self.save_pdf_btn.setEnabled(can_save_pdf)
        self.export_provenance_btn.setEnabled(
            self._last_provenance_event_id is not None and not is_busy
        )

    def _handle_select_package(self) -> None:
        file_path, _ = QFileDialog.getOpenFileName(
            self,
            "Select VERITAS Distribution Package",
            str(Path.home()),
            "VERITAS Packages (*.zip)",
        )
        if file_path:
            self.load_package_from_path(Path(file_path))

    def _handle_inline_unlock(self) -> None:
        pw = self.inline_pass_input.text()
        try:
            self.vault_manager.unlock(pw)
            self.inline_pass_input.clear()
            self._show_feedback("Vault unlocked in memory.")
            self.vault_state_changed.emit()
            self.refresh()
        except DesktopError as exc:
            self.inline_pass_input.clear()
            self._show_feedback(str(exc), is_error=True)

    def _handle_start_decryption(self) -> None:
        if self._parsed_package is None:
            return
        self.clear_transient_plaintext()
        self._last_provenance_event_id = None
        self._pdf_saved = False
        self._provenance_exported = False
        self._set_state("Recipient identity verification")
        self.watermark_details_label.setText("Session Watermark: Generating & embedding...")
        self.provenance_label.setText("Decryption Provenance: Pending ML-DSA-65 signature")
        self.feedback_frame.hide()

        thread = QThread(self)
        worker = DecryptionWorker(
            self._parsed_package,
            self.vault_manager,
            outbox_store=self.outbox_store,
        )
        worker.moveToThread(thread)

        thread.started.connect(worker.run)
        worker.stage_changed.connect(self._set_state)
        worker.succeeded.connect(self._on_decryption_succeeded)
        worker.failed.connect(self._on_decryption_failed)
        worker.finished.connect(thread.quit)
        worker.finished.connect(worker.deleteLater)
        thread.finished.connect(thread.deleteLater)
        thread.finished.connect(self._on_worker_finished)

        self._worker_thread = thread
        self._worker = worker
        self.refresh()
        thread.start()

    def _handle_cancel_decryption(self) -> None:
        if self._worker is not None:
            self._worker.cancel()

    def _on_decryption_succeeded(self, result: DecryptedDocumentResult) -> None:
        self._decrypted_result = result
        self._last_provenance_event_id = result.provenance_event_id
        self._pdf_saved = False
        self._provenance_exported = bool(result.receipt_committed)
        require_commitment = self.vault_manager.config.require_receipt_commitment

        if require_commitment and not self._provenance_exported:
            self._set_state("Receipt export required before saving watermarked PDF")
            receipt_state_line = (
                "Receipt Commitment: PENDING EXPORT (Required before saving PDF)  |  "
                "Outbox Status: PENDING_UPLOAD"
            )
            feedback_msg = (
                "Decryption, watermarking, and ML-DSA-65 outbox persistence succeeded. "
                "Strict receipt commitment is enabled: click 'Export Signed Provenance JSON...' "
                "first to unlock 'Save Watermarked PDF...'."
            )
        else:
            self._set_state("Final watermarked document ready to save")
            receipt_state_line = (
                "Receipt Commitment: CONFIRMED"
                if self._provenance_exported
                else "Receipt Commitment: PENDING EXPORT (Saved in Outbox — PENDING_UPLOAD)"
            )
            feedback_msg = (
                "Decryption, AEAD/SHA-256 integrity, session watermarking, watermark verification, "
                "and ML-DSA-65 provenance signing & outbox persistence all succeeded. "
                "Click 'Save Watermarked PDF...' or 'Export Signed Provenance JSON...'."
            )

        self.summary_status_label.setText(
            f"Document: {result.title} — Decrypted, Watermarked ({result.watermark_status}) & Signed\n"
            f"Session Watermark ID: {result.watermark_id_hex}"
        )
        self.watermark_details_label.setText(
            f"Session Watermark ID: {result.watermark_id_hex}\n"
            f"Watermark Format Version: v{result.watermark_version}  |  "
            f"Watermark Verification: {result.watermark_status} "
            f"(confidence {result.watermark_confidence:.2%}, agreement {result.watermark_bit_agreement:.2%})"
        )
        self.integrity_label.setText(
            f"Verification Result: PASSED (Original SHA-256 {result.original_sha256[:16]}... | "
            f"Watermarked SHA-256 {result.watermarked_sha256[:16]}...)"
        )
        self.provenance_label.setText(
            f"Signed Provenance Event ID: {result.provenance_event_id}\n"
            f"ML-DSA-65 Signing Fingerprint: {result.signing_key_fingerprint[:16]}...  |  "
            f"{receipt_state_line}"
        )
        self._show_feedback(feedback_msg)
        self.save_pdf_btn.setEnabled(not require_commitment or self._provenance_exported)
        self.export_provenance_btn.setEnabled(True)
        self.decryption_recorded.emit()

    def _on_decryption_failed(self, error_message: str) -> None:
        self.clear_transient_plaintext()
        self._last_provenance_event_id = None
        self._set_state("Decryption failed")
        self.summary_status_label.setText("Decryption failed. No unverified output was saved.")
        self.watermark_details_label.setText("Session Watermark: Failed / Discarded")
        self.integrity_label.setText(
            "Verification Result: FAILED (unwatermarked or unverified output discarded)"
        )
        self.provenance_label.setText("Decryption Provenance: Failed / Not recorded")
        self._show_feedback(error_message, is_error=True)

    def _on_worker_finished(self) -> None:
        self._worker = None
        self._worker_thread = None
        self.refresh()

    def _handle_save_pdf(self) -> None:
        if self._decrypted_result is None:
            return

        default_name = sanitize_pdf_filename(self._decrypted_result.original_filename)
        suggested_path = str(Path.home() / default_name)
        chosen_path, _ = QFileDialog.getSaveFileName(
            self,
            "Save Verified Watermarked PDF",
            suggested_path,
            "PDF Documents (*.pdf)",
        )
        if not chosen_path:
            return

        target = Path(chosen_path)
        allow_overwrite = False
        if target.exists():
            answer = QMessageBox.question(
                self,
                "Confirm Overwrite",
                f"The file '{target.name}' already exists. Do you want to overwrite it?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if answer != QMessageBox.StandardButton.Yes:
                return
            allow_overwrite = True

        try:
            saved = save_verified_pdf(
                self._decrypted_result,
                target,
                allow_overwrite=allow_overwrite,
                require_receipt_commitment=self.vault_manager.config.require_receipt_commitment,
                outbox_store=self.outbox_store,
            )
            self.history_store.add_entry(
                document_id=self._decrypted_result.document_id,
                title=self._decrypted_result.title,
                original_filename=self._decrypted_result.original_filename,
                recipient_id=self._decrypted_result.recipient_id,
                watermark_id=self._decrypted_result.watermark_id_hex,
                watermark_version=self._decrypted_result.watermark_version,
                watermark_status=self._decrypted_result.watermark_status,
                encryption_algorithm=self._decrypted_result.encryption_algorithm,
                original_sha256=self._decrypted_result.original_sha256,
                watermarked_sha256=self._decrypted_result.watermarked_sha256,
                original_file_size_bytes=self._decrypted_result.original_file_size_bytes,
                watermarked_file_size_bytes=self._decrypted_result.watermarked_file_size_bytes,
                saved_path=saved,
                decrypted_at=self._decrypted_result.verified_at,
            )
            self._pdf_saved = True
            self.clear_transient_plaintext()
            self.decryption_recorded.emit()
            if self._provenance_exported:
                self._show_feedback(
                    f"Verified watermarked PDF saved atomically to: {saved}. "
                    "Both PDF and signed provenance JSON are saved."
                )
            else:
                self._show_feedback(
                    f"Verified watermarked PDF saved atomically to: {saved}. "
                    "Next: Click 'Export Signed Provenance JSON...' so your administrator can upload it in Web Console → Audit Ledger."
                )
            self.refresh()
        except DestinationExistsError as exc:
            self._show_feedback(str(exc), is_error=True)
        except DesktopError as exc:
            self._show_feedback(str(exc), is_error=True)

    def _handle_export_provenance(self) -> None:
        if not self._last_provenance_event_id:
            return
        default_name = f"veritas_provenance_{self._last_provenance_event_id}.json"
        chosen_path, _ = QFileDialog.getSaveFileName(
            self,
            "Export Signed Decryption Provenance JSON",
            str(Path.home() / default_name),
            "JSON Files (*.json)",
        )
        if not chosen_path:
            return

        target = Path(chosen_path)
        allow_overwrite = False
        if target.exists():
            answer = QMessageBox.question(
                self,
                "Confirm Overwrite",
                f"The file '{target.name}' already exists. Do you want to overwrite it?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if answer != QMessageBox.StandardButton.Yes:
                return
            allow_overwrite = True

        try:
            exported = self.outbox_store.export_signed_record(
                self._last_provenance_event_id,
                target,
                allow_overwrite=allow_overwrite,
            )
            self._provenance_exported = True
            if self._decrypted_result is not None:
                self._decrypted_result = mark_receipt_committed(
                    self._decrypted_result,
                    outbox_store=self.outbox_store,
                    exported_path=exported,
                )
                self.provenance_label.setText(
                    f"Signed Provenance Event ID: {self._decrypted_result.provenance_event_id}\n"
                    f"ML-DSA-65 Signing Fingerprint: {self._decrypted_result.signing_key_fingerprint[:16]}...  |  "
                    f"Receipt Commitment: EXPORTED & CONFIRMED"
                )
                if self.vault_manager.config.require_receipt_commitment and not self._pdf_saved:
                    self._set_state("Receipt committed — ready to save watermarked PDF")
            next_hint = (
                "Next: Upload this receipt in Web Console → Audit Ledger → Import Provenance JSON."
                if self._pdf_saved
                else "Next: Click 'Save Watermarked PDF...' to save your PDF, then upload this receipt in Web Console → Audit Ledger."
            )
            self._show_feedback(
                f"Signed ML-DSA-65 provenance JSON exported to: {exported}. {next_hint}"
            )
            self.refresh()
        except DesktopError as exc:
            self._show_feedback(str(exc), is_error=True)
