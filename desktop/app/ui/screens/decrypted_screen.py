"""Decrypted Documents screen displaying metadata-only local watermarked history."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QApplication,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from desktop.app.exceptions import DesktopError
from desktop.app.history import DecryptionHistoryStore
from desktop.app.provenance_outbox import OutboxProvenanceItem, ProvenanceOutboxStore
from desktop.app.ui.widgets import CollapsibleSection, create_card


class DecryptedDocumentsScreen(QWidget):
    """Shows locally completed decryption metadata records (never plaintext or keys)."""

    verify_watermark_requested = Signal()

    def __init__(
        self,
        history_store: DecryptionHistoryStore,
        parent: QWidget | None = None,
        *,
        outbox_store: ProvenanceOutboxStore | None = None,
    ) -> None:
        super().__init__(parent)
        self.history_store = history_store
        self.outbox_store = outbox_store or ProvenanceOutboxStore(history_store.config)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(16)

        header_row = QHBoxLayout()
        title_box = QVBoxLayout()
        title = QLabel("Decrypted Documents")
        title.setObjectName("PageTitle")
        title_box.addWidget(title)

        subtitle = QLabel(
            "Your locally opened documents and signed receipts. Export a receipt below "
            "to let your administrator record it on the ledger."
        )
        subtitle.setObjectName("MutedText")
        subtitle.setWordWrap(True)
        title_box.addWidget(subtitle)
        header_row.addLayout(title_box, stretch=1)

        self.verify_btn = QPushButton("Verify PDF Watermark")
        self.verify_btn.setObjectName("PrimaryButton")
        self.verify_btn.clicked.connect(self.verify_watermark_requested.emit)
        header_row.addWidget(self.verify_btn)

        self.clear_btn = QPushButton("Clear History")
        self.clear_btn.setObjectName("SecondaryButton")
        self.clear_btn.clicked.connect(self._handle_clear)
        header_row.addWidget(self.clear_btn)
        layout.addLayout(header_row)

        self.list_card, self.list_layout = create_card(
            "Opened & Watermarked Documents",
            "Every saved PDF has been checked for integrity and stamped with a unique watermark ID.",
        )
        layout.addWidget(self.list_card)

        self.outbox_card, self.outbox_layout = create_card(
            "Signed Access Receipts (Outbox)",
            "Offline receipts stored safely on disk so you can share them with your administrator.",
        )
        layout.addWidget(self.outbox_card)
        layout.addStretch()
        self.refresh()

    def refresh(self) -> None:
        """Reload metadata-only decryption history entries."""
        while self.list_layout.count() > 2:
            item = self.list_layout.takeAt(2)
            widget = item.widget()
            if widget is not None:
                widget.deleteLater()

        entries = self.history_store.list_entries()
        self.clear_btn.setEnabled(bool(entries))

        if not entries:
            empty_lbl = QLabel(
                "No documents have been decrypted locally yet. "
                "Use 'Import Document Package' to decrypt and watermark a VERITAS distribution ZIP."
            )
            empty_lbl.setObjectName("MutedText")
            empty_lbl.setWordWrap(True)
            self.list_layout.addWidget(empty_lbl)
            self._refresh_outbox()
            return

        for entry in entries:
            row = QFrame()
            row.setObjectName("SubCard")
            row_layout = QVBoxLayout(row)
            row_layout.setContentsMargins(12, 10, 12, 10)
            row_layout.setSpacing(4)

            header_line = QHBoxLayout()
            heading = QLabel(f"{entry.title}  ({entry.original_filename})")
            heading.setObjectName("SectionTitle")
            header_line.addWidget(heading, stretch=1)

            copy_wm_btn = QPushButton("Copy Watermark ID")
            copy_wm_btn.setObjectName("SecondaryButton")
            copy_wm_btn.clicked.connect(
                lambda _checked=False, wm=entry.watermark_id, btn=copy_wm_btn: self._copy_watermark_id(wm, btn)
            )
            header_line.addWidget(copy_wm_btn)
            row_layout.addLayout(header_line)

            summary = QLabel(
                f"Saved To: {entry.saved_path}\n"
                f"Status: Verified & Watermarked ({entry.watermark_status})  ·  Watermark ID: {entry.watermark_id}"
            )
            summary.setObjectName("MutedText")
            summary.setWordWrap(True)
            row_layout.addWidget(summary)

            tech_section = CollapsibleSection("Show Technical Hashes & IDs")
            details = QLabel(
                f"Document ID: {entry.document_id}  |  Recipient ID: {entry.recipient_id}\n"
                f"Session Watermark ID: {entry.watermark_id}  (v{entry.watermark_version} · {entry.watermark_status})\n"
                f"Original SHA-256: {entry.original_sha256[:20]}...  |  Watermarked SHA-256: {entry.watermarked_sha256[:20]}...\n"
                f"Decrypted At: {entry.decrypted_at}"
            )
            details.setObjectName("MonoValue")
            details.setWordWrap(True)
            tech_section.content_layout.addWidget(details)
            row_layout.addWidget(tech_section)
            self.list_layout.addWidget(row)

        self._refresh_outbox()

    def _refresh_outbox(self) -> None:
        while self.outbox_layout.count() > 2:
            item = self.outbox_layout.takeAt(2)
            widget = item.widget()
            if widget is not None:
                widget.deleteLater()

        try:
            outbox_items = self.outbox_store.list_items()
        except DesktopError as exc:
            err_lbl = QLabel(f"Outbox validation warning: {exc}")
            err_lbl.setStyleSheet("color: #C34D4D; font-size: 12px;")
            err_lbl.setWordWrap(True)
            self.outbox_layout.addWidget(err_lbl)
            return

        if not outbox_items:
            empty_lbl = QLabel("No signed provenance events in local outbox yet.")
            empty_lbl.setObjectName("MutedText")
            empty_lbl.setWordWrap(True)
            self.outbox_layout.addWidget(empty_lbl)
            return

        for out_item in outbox_items:
            row = QFrame()
            row.setObjectName("SubCard")
            row_outer = QVBoxLayout(row)
            row_outer.setContentsMargins(12, 10, 12, 10)
            row_outer.setSpacing(6)

            top_line = QHBoxLayout()
            ev = out_item.signed_record.event
            status_text = (
                "Pending Upload" if out_item.sync_status == "PENDING_UPLOAD" else out_item.sync_status
            )
            summary_lbl = QLabel(
                f"Receipt for Watermark {ev.watermark_id[:12]}...  ·  {status_text}\n"
                f"Created: {ev.event_timestamp}"
            )
            summary_lbl.setObjectName("MutedText")
            summary_lbl.setWordWrap(True)
            top_line.addWidget(summary_lbl, stretch=1)

            export_btn = QPushButton("Export JSON...")
            export_btn.setObjectName("SecondaryButton")
            export_btn.clicked.connect(
                lambda _checked=False, item=out_item: self._handle_export_outbox_item(item)
            )
            top_line.addWidget(export_btn)
            row_outer.addLayout(top_line)

            sig_section = CollapsibleSection("Show Receipt Signatures & IDs")
            info = QLabel(
                f"Event ID: {ev.event_id}  |  Status: {out_item.sync_status}\n"
                f"Document ID: {ev.document_id}  |  Watermark ID: {ev.watermark_id}\n"
                f"Signing Key Fingerprint ({ev.signature_algorithm}): {ev.key_fingerprint[:24]}..."
            )
            info.setObjectName("MonoValue")
            info.setWordWrap(True)
            sig_section.content_layout.addWidget(info)
            row_outer.addWidget(sig_section)
            self.outbox_layout.addWidget(row)

    def _handle_export_outbox_item(self, item: OutboxProvenanceItem) -> None:
        default_name = f"veritas_provenance_{item.event_id}.json"
        chosen_path, _ = QFileDialog.getSaveFileName(
            self,
            "Export Signed Provenance Event JSON",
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
                item.event_id,
                target,
                allow_overwrite=allow_overwrite,
            )
            QMessageBox.information(
                self,
                "Provenance Exported",
                f"Signed provenance JSON exported cleanly to:\n{exported}",
            )
        except DesktopError as exc:
            QMessageBox.warning(self, "Export Failed", str(exc))

    def _copy_watermark_id(self, watermark_id: str, button: QPushButton) -> None:
        QApplication.clipboard().setText(watermark_id)
        button.setText("Copied!")

    def _handle_clear(self) -> None:
        self.history_store.clear()
        self.refresh()
