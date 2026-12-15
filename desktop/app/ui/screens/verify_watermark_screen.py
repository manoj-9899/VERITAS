"""Local PDF watermark extraction and verification screen."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QObject, QThread, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from desktop.app.ui.widgets import CollapsibleSection, create_card
from watermark_engine import WatermarkError, WatermarkExtractionResult, extract_watermark

_STATUS_HEADINGS = {
    "EXTRACTED": "Watermark successfully extracted",
    "NOT_FOUND": "Watermark not found",
    "CORRUPTED": "Watermark corrupted",
    "AUTH_FAILED": "Authentication failed",
    "UNSUPPORTED_VERSION": "Unsupported watermark version",
}


class WatermarkExtractWorker(QObject):
    """Runs PDF watermark extraction off the GUI thread."""

    succeeded = Signal(object)
    failed = Signal(str)
    finished = Signal()

    def __init__(self, pdf_path: Path, auth_key: bytes | None) -> None:
        super().__init__()
        self._pdf_path = pdf_path
        self._auth_key = auth_key

    def run(self) -> None:
        try:
            result = extract_watermark(self._pdf_path, auth_key=self._auth_key)
            self.succeeded.emit(result)
        except WatermarkError as exc:
            self.failed.emit(str(exc))
        except Exception:
            self.failed.emit("Unexpected error while inspecting PDF watermark.")
        finally:
            self.finished.emit()


class VerifyWatermarkScreen(QWidget):
    """Allows local extraction and inspection of forensic watermarks from PDF files."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._selected_pdf: Path | None = None
        self._worker_thread: QThread | None = None
        self._worker: WatermarkExtractWorker | None = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(16)

        title = QLabel("Verify Watermark")
        title.setObjectName("PageTitle")
        layout.addWidget(title)

        subtitle = QLabel(
            "Pick a PDF to check whether it contains an invisible VERITAS watermark ID."
        )
        subtitle.setObjectName("MutedText")
        subtitle.setWordWrap(True)
        layout.addWidget(subtitle)

        picker_card, picker_layout = create_card(
            "1. Select PDF to Check",
            "Choose any decrypted or suspected PDF file on your device.",
        )
        file_row = QHBoxLayout()
        self.pdf_path_label = QLabel("No PDF selected")
        self.pdf_path_label.setObjectName("MonoValue")
        self.pdf_path_label.setWordWrap(True)
        file_row.addWidget(self.pdf_path_label, stretch=1)

        self.browse_btn = QPushButton("Select PDF...")
        self.browse_btn.setObjectName("SecondaryButton")
        self.browse_btn.clicked.connect(self._handle_select_pdf)
        file_row.addWidget(self.browse_btn)

        self.extract_btn = QPushButton("Verify Watermark")
        self.extract_btn.setObjectName("PrimaryButton")
        self.extract_btn.setEnabled(False)
        self.extract_btn.clicked.connect(self._handle_extract)
        file_row.addWidget(self.extract_btn)
        picker_layout.addLayout(file_row)

        self.use_hmac_toggle = QCheckBox("Use custom HMAC authentication key (advanced)")
        self.use_hmac_toggle.toggled.connect(self._on_hmac_toggled)
        picker_layout.addWidget(self.use_hmac_toggle)

        self.auth_key_input = QLineEdit()
        self.auth_key_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.auth_key_input.setPlaceholderText("Enter optional HMAC key")
        self.auth_key_input.hide()
        picker_layout.addWidget(self.auth_key_input)
        layout.addWidget(picker_card)

        result_card, result_layout = create_card(
            "2. Verification Result",
            "Shows whether a valid session watermark was recovered from the PDF.",
        )
        self.status_label = QLabel("Status: Waiting for PDF selection")
        self.status_label.setObjectName("SectionTitle")
        result_layout.addWidget(self.status_label)

        self.summary_label = QLabel("Select a PDF and click Verify Watermark.")
        self.summary_label.setObjectName("MonoValue")
        self.summary_label.setWordWrap(True)
        result_layout.addWidget(self.summary_label)

        self.metrics_section = CollapsibleSection("Show Extraction Metrics")
        self.details_label = QLabel("No extraction executed yet.")
        self.details_label.setObjectName("MonoValue")
        self.details_label.setWordWrap(True)
        self.metrics_section.content_layout.addWidget(self.details_label)
        result_layout.addWidget(self.metrics_section)

        notice = QLabel(
            "Note: Finding a watermark ID identifies the session that created the copy. "
            "Full identity proof still relies on the signed receipt on the ledger."
        )
        notice.setObjectName("MutedText")
        notice.setWordWrap(True)
        result_layout.addWidget(notice)
        layout.addWidget(result_card)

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

    def _on_hmac_toggled(self, checked: bool) -> None:
        self.auth_key_input.setVisible(checked)
        if not checked:
            self.auth_key_input.clear()

    def set_pdf_path(self, pdf_path: Path) -> None:
        self._selected_pdf = pdf_path
        self.pdf_path_label.setText(str(pdf_path))
        self.extract_btn.setEnabled(True)
        self.feedback_frame.hide()

    def _handle_select_pdf(self) -> None:
        chosen, _ = QFileDialog.getOpenFileName(
            self,
            "Select PDF to Inspect",
            str(Path.home()),
            "PDF Documents (*.pdf)",
        )
        if chosen:
            self.set_pdf_path(Path(chosen))

    def _handle_extract(self) -> None:
        if self._selected_pdf is None:
            return
        if self._worker_thread is not None and self._worker_thread.isRunning():
            return

        raw_key_text = self.auth_key_input.text().strip()
        auth_key = raw_key_text.encode("utf-8") if raw_key_text else None
        self.auth_key_input.clear()

        self.status_label.setText("Status: Extracting watermark...")
        self.extract_btn.setEnabled(False)
        self.browse_btn.setEnabled(False)
        self.feedback_frame.hide()

        thread = QThread(self)
        worker = WatermarkExtractWorker(self._selected_pdf, auth_key)
        worker.moveToThread(thread)

        thread.started.connect(worker.run)
        worker.succeeded.connect(self.display_result)
        worker.failed.connect(self._on_extract_failed)
        worker.finished.connect(thread.quit)
        worker.finished.connect(worker.deleteLater)
        thread.finished.connect(thread.deleteLater)
        thread.finished.connect(self._on_worker_finished)

        self._worker_thread = thread
        self._worker = worker
        thread.start()

    def display_result(self, result: WatermarkExtractionResult) -> None:
        """Render structured extraction result fields in the UI."""
        friendly = _STATUS_HEADINGS.get(result.status, result.status)
        self.status_label.setText(f"Status: {friendly} ({result.status})")

        if result.authenticated:
            hmac_text = "Authenticated (HMAC-SHA256 verified)"
        elif result.status == "AUTH_FAILED":
            hmac_text = "Authentication failed (invalid or missing HMAC key)"
        elif result.payload is not None and not result.payload.authenticated:
            hmac_text = "Unkeyed session watermark (no HMAC tag; awaiting ledger provenance)"
        else:
            hmac_text = "N/A"

        version_text = (
            f"v{result.payload_version}" if result.payload_version is not None else "Unknown"
        )
        wm_id_text = result.watermark_id_hex or "None"
        self.summary_label.setText(
            f"Watermark ID: {wm_id_text}"
            if result.watermark_id_hex
            else f"Result: {friendly}"
        )

        self.details_label.setText(
            f"Extracted Watermark ID: {wm_id_text}\n"
            f"Payload Format Version: {version_text}\n"
            f"HMAC Authentication Status: {hmac_text}\n"
            f"Confidence: {result.confidence:.2%}  |  "
            f"Bit Agreement: {result.bit_agreement_ratio:.2%}  |  "
            f"ECC Corrected Bits: {result.ecc_corrected_bits}  |  "
            f"Pages Analyzed: {result.pages_analyzed}\n"
            f"Details: {result.message}"
        )

    def _on_extract_failed(self, error_msg: str) -> None:
        self.status_label.setText("Status: Extraction error")
        self.details_label.setText(error_msg)
        self.feedback_label.setStyleSheet("color: #C34D4D; font-size: 12px;")
        self.feedback_label.setText(error_msg)
        self.feedback_frame.show()

    def _on_worker_finished(self) -> None:
        self._worker = None
        self._worker_thread = None
        self.browse_btn.setEnabled(True)
        self.extract_btn.setEnabled(self._selected_pdf is not None)
