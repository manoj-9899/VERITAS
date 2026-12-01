"""Dark navy cybersecurity QSS theme matching the VERITAS web console."""

DARK_NAVY_QSS = """
QMainWindow, QWidget#RootContainer {
    background-color: #070b14;
    color: #f1f5f9;
    font-family: "Inter", "Segoe UI", "Ubuntu", sans-serif;
    font-size: 13px;
}

QWidget#Sidebar {
    background-color: #0c1220;
    border-right: 1px solid #1e293b;
}

QWidget#TopHeader {
    background-color: #0c1220;
    border-bottom: 1px solid #1e293b;
}

QFrame#Card {
    background-color: #0c1220;
    border: 1px solid #1e293b;
    border-radius: 10px;
}

QFrame#SubCard {
    background-color: #090e1a;
    border: 1px solid #1e293b;
    border-radius: 8px;
}

QLabel#BrandTitle {
    color: #f8fafc;
    font-size: 16px;
    font-weight: 700;
    letter-spacing: 3px;
}

QLabel#BrandSubtitle {
    color: #94a3b8;
    font-size: 11px;
}

QLabel#PageTitle {
    color: #f8fafc;
    font-size: 20px;
    font-weight: 600;
}

QLabel#SectionTitle {
    color: #f1f5f9;
    font-size: 14px;
    font-weight: 600;
}

QLabel#MutedText {
    color: #94a3b8;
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
    border-radius: 8px;
    border: 1px solid transparent;
    background-color: transparent;
    color: #cbd5e1;
    font-weight: 500;
}

QPushButton#NavButton:hover {
    background-color: #162033;
    color: #f8fafc;
}

QPushButton#NavButton[active="true"] {
    background-color: rgba(14, 165, 233, 0.14);
    border: 1px solid rgba(56, 189, 248, 0.4);
    color: #7dd3fc;
}

QPushButton#PrimaryButton {
    background-color: #0284c7;
    border: 1px solid #0ea5e9;
    border-radius: 7px;
    color: #ffffff;
    font-weight: 600;
    padding: 8px 16px;
}

QPushButton#PrimaryButton:hover {
    background-color: #0ea5e9;
}

QPushButton#PrimaryButton:disabled {
    background-color: #1e293b;
    border-color: #334155;
    color: #64748b;
}

QPushButton#SecondaryButton {
    background-color: #111827;
    border: 1px solid #334155;
    border-radius: 7px;
    color: #e2e8f0;
    font-weight: 500;
    padding: 8px 14px;
}

QPushButton#SecondaryButton:hover {
    background-color: #1e293b;
    border-color: #475569;
}

QPushButton#DangerButton {
    background-color: rgba(190, 18, 60, 0.16);
    border: 1px solid rgba(244, 63, 94, 0.45);
    border-radius: 7px;
    color: #fda4af;
    font-weight: 600;
    padding: 8px 14px;
}

QPushButton#DangerButton:hover {
    background-color: rgba(190, 18, 60, 0.28);
}

QLineEdit {
    background-color: #070b14;
    border: 1px solid #334155;
    border-radius: 7px;
    color: #f8fafc;
    padding: 8px 10px;
}

QLineEdit:focus {
    border: 1px solid #38bdf8;
}

QLabel#StatusPill {
    border-radius: 11px;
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

QDialog {
    background-color: #0c1220;
    color: #f1f5f9;
}
"""
