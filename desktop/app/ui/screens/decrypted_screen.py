"""Decrypted Documents screen displaying metadata-only local watermarked history."""

from __future__ import annotations

from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from desktop.app.history import DecryptionHistoryStore
from desktop.app.ui.widgets import create_card


class DecryptedDocumentsScreen(QWidget):
    """Shows locally completed decryption metadata records (never plaintext or keys)."""

    verify_watermark_requested = Signal()

    def __init__(
        self,
        history_store: DecryptionHistoryStore,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.history_store = history_store

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(16)

        header_row = QHBoxLayout()
        title_box = QVBoxLayout()
        title = QLabel("Decrypted Documents")
        title.setObjectName("PageTitle")
        title_box.addWidget(title)

        subtitle = QLabel(
            "Local history of verified, watermarked document decryptions. This local log is "
            "metadata-only (not tamper-proof); immutable provenance arrives with the audit ledger."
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
            "Completed Watermarked Decryption Records",
            "Verified with AES-256-GCM authentication, SHA-256 integrity, and session watermark round-trip checks.",
        )
        layout.addWidget(self.list_card)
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
            return

        for entry in entries:
            row = QFrame()
            row.setObjectName("SubCard")
            row_layout = QVBoxLayout(row)
            row_layout.setContentsMargins(12, 10, 12, 10)
            row_layout.setSpacing(4)

            heading = QLabel(f"{entry.title}  ({entry.original_filename})")
            heading.setObjectName("SectionTitle")
            row_layout.addWidget(heading)

            details = QLabel(
                f"Document ID: {entry.document_id}  |  Recipient ID: {entry.recipient_id}\n"
                f"Session Watermark ID: {entry.watermark_id}  (v{entry.watermark_version} · {entry.watermark_status})\n"
                f"Original SHA-256: {entry.original_sha256[:20]}...  |  Watermarked SHA-256: {entry.watermarked_sha256[:20]}...\n"
                f"Saved To: {entry.saved_path}  |  Decrypted At: {entry.decrypted_at}"
            )
            details.setObjectName("MonoValue")
            details.setWordWrap(True)
            row_layout.addWidget(details)
            self.list_layout.addWidget(row)

    def _handle_clear(self) -> None:
        self.history_store.clear()
        self.refresh()
