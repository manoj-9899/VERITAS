"""Reusable PySide6 UI components for the VERITAS desktop client."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QApplication,
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)


def create_card(title: str | None = None, subtitle: str | None = None) -> tuple[QFrame, QVBoxLayout]:
    """Create a bordered elevated Light Editorial surface card and return (card_frame, body_layout)."""
    card = QFrame()
    card.setObjectName("Card")
    layout = QVBoxLayout(card)
    layout.setContentsMargins(18, 16, 18, 16)
    layout.setSpacing(10)

    if title:
        heading = QLabel(title)
        heading.setObjectName("SectionTitle")
        layout.addWidget(heading)
    if subtitle:
        sub = QLabel(subtitle)
        sub.setObjectName("MutedText")
        sub.setWordWrap(True)
        layout.addWidget(sub)

    return card, layout


class FingerprintRow(QFrame):
    """Displays an algorithm label, SHA-256 fingerprint, and copy-to-clipboard button."""

    def __init__(self, label: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("SubCard")
        self._full_value = ""

        outer = QVBoxLayout(self)
        outer.setContentsMargins(12, 10, 12, 10)
        outer.setSpacing(4)

        top_row = QHBoxLayout()
        self.title_label = QLabel(label)
        self.title_label.setObjectName("MutedText")
        top_row.addWidget(self.title_label)
        top_row.addStretch()

        self.copy_button = QPushButton("Copy Fingerprint")
        self.copy_button.setObjectName("SecondaryButton")
        self.copy_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.copy_button.clicked.connect(self._copy_value)
        top_row.addWidget(self.copy_button)
        outer.addLayout(top_row)

        self.value_label = QLabel("Not generated")
        self.value_label.setObjectName("MonoValue")
        self.value_label.setWordWrap(True)
        self.value_label.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )
        outer.addWidget(self.value_label)

    def set_fingerprint(self, value: str) -> None:
        self._full_value = value
        self.value_label.setText(value if value else "Not generated")
        self.copy_button.setEnabled(bool(value))

    def _copy_value(self) -> None:
        if self._full_value:
            clipboard = QApplication.clipboard()
            if clipboard is not None:
                clipboard.setText(self._full_value)


class CollapsibleSection(QWidget):
    """Quiet expandable disclosure keeping dense technical details one click away."""

    def __init__(
        self,
        title: str,
        *,
        expanded: bool = False,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._title = title

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 2, 0, 0)
        outer.setSpacing(6)

        self.toggle_btn = QPushButton()
        self.toggle_btn.setObjectName("DisclosureButton")
        self.toggle_btn.setCheckable(True)
        self.toggle_btn.setChecked(expanded)
        self.toggle_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.toggle_btn.toggled.connect(self._on_toggled)
        outer.addWidget(self.toggle_btn)

        self.content_frame = QFrame()
        self.content_frame.setObjectName("SubCard")
        self.content_layout = QVBoxLayout(self.content_frame)
        self.content_layout.setContentsMargins(12, 10, 12, 10)
        self.content_layout.setSpacing(8)
        outer.addWidget(self.content_frame)

        self._on_toggled(expanded)

    def _on_toggled(self, checked: bool) -> None:
        arrow = "▾" if checked else "▸"
        self.toggle_btn.setText(f"{arrow}  {self._title}")
        self.content_frame.setVisible(checked)
