"""Unified dark obsidian cybersecurity QSS theme harmonized with DESIGN.md."""

DARK_NAVY_QSS = """
QMainWindow, QWidget#RootContainer {
    background-color: #060911;
    color: #eef2f7;
    font-family: "IBM Plex Sans", "Noto Sans", "Segoe UI", "Ubuntu", sans-serif;
    font-size: 13px;
}

QWidget#Sidebar {
    background-color: #0b101b;
    border-right: 1px solid #1c2638;
}

QWidget#TopHeader {
    background-color: #0b101b;
    border-bottom: 1px solid #1c2638;
}

QFrame#Card {
    background-color: #0b101b;
    border: 1px solid #1c2638;
    border-radius: 10px;
}

QFrame#SubCard {
    background-color: #101726;
    border: 1px solid #1c2638;
    border-radius: 8px;
}

QLabel#BrandTitle {
    color: #eef2f7;
    font-size: 16px;
    font-weight: 700;
    letter-spacing: 3px;
}

QLabel#BrandSubtitle {
    color: #93a3ba;
    font-size: 11px;
}

QLabel#PageTitle {
    color: #eef2f7;
    font-size: 20px;
    font-weight: 600;
}

QLabel#SectionTitle {
    color: #eef2f7;
    font-size: 14px;
    font-weight: 600;
}

QLabel#MutedText {
    color: #93a3ba;
    font-size: 12px;
}

QLabel#MonoValue {
    color: #bae6fd;
    font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace;
    font-size: 12px;
}

QPushButton#NavButton {
    text-align: left;
    padding: 10px 14px;
    border-radius: 6px;
    border: 1px solid transparent;
    background-color: transparent;
    color: #93a3ba;
    font-weight: 500;
}

QPushButton#NavButton:hover {
    background-color: #101726;
    border: 1px solid #1c2638;
    color: #eef2f7;
}

QPushButton#NavButton[active="true"] {
    background-color: rgba(56, 189, 248, 0.12);
    border: 1px solid rgba(56, 189, 248, 0.42);
    border-left: 3px solid #38bdf8;
    color: #bae6fd;
    font-weight: 600;
}

QPushButton#PrimaryButton {
    background-color: #0284c7;
    border: 1px solid #38bdf8;
    border-radius: 6px;
    color: #ffffff;
    font-weight: 600;
    padding: 8px 16px;
}

QPushButton#PrimaryButton:hover {
    background-color: #0ea5e9;
}

QPushButton#PrimaryButton:disabled {
    background-color: #151e2e;
    border-color: #1c2638;
    color: #64748b;
}

QPushButton#SecondaryButton {
    background-color: #101726;
    border: 1px solid #26344b;
    border-radius: 6px;
    color: #eef2f7;
    font-weight: 500;
    padding: 8px 14px;
}

QPushButton#SecondaryButton:hover {
    background-color: #162033;
    border-color: #394b69;
}

QPushButton#SecondaryButton:disabled {
    background-color: #0b101b;
    border-color: #1c2638;
    color: #64748b;
}

QPushButton#DangerButton {
    background-color: rgba(190, 18, 60, 0.16);
    border: 1px solid rgba(244, 63, 94, 0.45);
    border-radius: 6px;
    color: #fda4af;
    font-weight: 600;
    padding: 8px 14px;
}

QPushButton#DangerButton:hover {
    background-color: rgba(190, 18, 60, 0.28);
}

QLineEdit {
    background-color: #060911;
    border: 1px solid #26344b;
    border-radius: 6px;
    color: #eef2f7;
    padding: 8px 10px;
}

QLineEdit:focus {
    border: 1px solid #38bdf8;
}

QLabel#StatusPill {
    border-radius: 6px;
    padding: 4px 10px;
    font-size: 11px;
    font-weight: 600;
}

QLabel#StatusPill[state="unlocked"] {
    background-color: rgba(16, 185, 129, 0.14);
    border: 1px solid rgba(16, 185, 129, 0.4);
    color: #6ee7b7;
}

QLabel#StatusPill[state="locked"] {
    background-color: rgba(56, 189, 248, 0.12);
    border: 1px solid rgba(56, 189, 248, 0.35);
    color: #7dd3fc;
}

QLabel#StatusPill[state="uninitialized"] {
    background-color: rgba(245, 158, 11, 0.14);
    border: 1px solid rgba(245, 158, 11, 0.4);
    color: #fcd34d;
}

QScrollArea {
    border: none;
    background-color: transparent;
}

QScrollBar:vertical {
    background: #060911;
    width: 10px;
    margin: 0;
}

QScrollBar::handle:vertical {
    background: #26344b;
    border-radius: 5px;
    min-height: 24px;
}

QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0;
}

QDialog {
    background-color: #0b101b;
    color: #eef2f7;
}
"""
