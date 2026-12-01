"""Honest placeholder screens for upcoming desktop decryption milestones."""

from __future__ import annotations

from PySide6.QtWidgets import QLabel, QVBoxLayout, QWidget

from desktop.app.ui.widgets import create_card


class ComingSoonScreen(QWidget):
    """Displays an honest, clear placeholder for deferred desktop workflows."""

    def __init__(
        self,
        title_text: str,
        milestone_label: str,
        summary_text: str,
        planned_items: list[str],
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(16)

        title = QLabel(title_text)
        title.setObjectName("PageTitle")
        layout.addWidget(title)

        sub = QLabel(f"Scheduled for {milestone_label} — Not implemented yet.")
        sub.setObjectName("MutedText")
        layout.addWidget(sub)

        card, card_layout = create_card("Planned Capabilities", summary_text)
        for item in planned_items:
            lbl = QLabel(f"• {item}")
            lbl.setObjectName("MutedText")
            lbl.setWordWrap(True)
            card_layout.addWidget(lbl)

        layout.addWidget(card)
        layout.addStretch()
