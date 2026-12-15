"""Unified Light Editorial QSS theme matching the VERITAS web console."""

LIGHT_EDITORIAL_QSS = """
QMainWindow, QWidget#RootContainer {
    background-color: #F7F6F2;
    color: #202824;
    font-family: "Inter", "Noto Sans", "Ubuntu", "Segoe UI", sans-serif;
    font-size: 13px;
}

QWidget#Sidebar {
    background-color: #FFFFFF;
    border-right: 1px solid #E5E5DE;
}

QWidget#TopHeader {
    background-color: #FFFFFF;
    border-bottom: 1px solid #E5E5DE;
}

QFrame#Card {
    background-color: #FFFFFF;
    border: 1px solid #E5E5DE;
    border-radius: 8px;
}

QFrame#SubCard {
    background-color: #F7F6F2;
    border: 1px solid #E5E5DE;
    border-radius: 6px;
}

QFrame#BrandMark {
    background-color: #E8F1ED;
    border: 1px solid rgba(52, 122, 106, 0.30);
    border-radius: 6px;
}

QLabel#BrandMarkText {
    color: #347A6A;
    font-family: "Newsreader", "Georgia", "Times New Roman", serif;
    font-size: 15px;
    font-weight: 600;
}

QLabel#BrandTitle {
    color: #202824;
    font-family: "Newsreader", "Georgia", "Times New Roman", serif;
    font-size: 17px;
    font-weight: 500;
    letter-spacing: 0.5px;
}

QLabel#BrandSubtitle {
    color: #69736D;
    font-size: 10px;
    font-weight: 600;
    letter-spacing: 1px;
}

QLabel#NavGroupLabel {
    color: #69736D;
    font-size: 11px;
    font-weight: 600;
    letter-spacing: 0.8px;
}

QLabel#PageTitle {
    color: #202824;
    font-family: "Newsreader", "Georgia", "Times New Roman", serif;
    font-size: 26px;
    font-weight: 500;
}

QLabel#SectionTitle {
    color: #202824;
    font-family: "Newsreader", "Georgia", "Times New Roman", serif;
    font-size: 17px;
    font-weight: 500;
}

QLabel#HeaderTitle {
    color: #202824;
    font-size: 13px;
    font-weight: 600;
}

QLabel#MutedText {
    color: #69736D;
    font-size: 12px;
}

QLabel#MonoValue {
    color: #202824;
    font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace;
    font-size: 12px;
}

QPushButton#NavButton {
    text-align: left;
    padding: 9px 12px;
    border-radius: 6px;
    border: none;
    border-left: 3px solid transparent;
    background-color: transparent;
    color: #69736D;
    font-weight: 500;
}

QPushButton#NavButton:hover {
    background-color: #F0EFE9;
    color: #202824;
}

QPushButton#NavButton[active="true"] {
    background-color: #E8F1ED;
    border-top-left-radius: 0px;
    border-bottom-left-radius: 0px;
    border-top-right-radius: 6px;
    border-bottom-right-radius: 6px;
    border-left: 3px solid #347A6A;
    color: #202824;
    font-weight: 600;
}

QPushButton#PrimaryButton {
    background-color: #347A6A;
    border: 1px solid #347A6A;
    border-radius: 6px;
    color: #FFFFFF;
    font-weight: 500;
    padding: 8px 16px;
}

QPushButton#PrimaryButton:hover {
    background-color: #286454;
    border-color: #286454;
}

QPushButton#PrimaryButton:pressed {
    background-color: #215245;
}

QPushButton#PrimaryButton:disabled {
    background-color: #F0EFE9;
    border-color: #E5E5DE;
    color: #929A94;
}

QPushButton#SecondaryButton {
    background-color: #FFFFFF;
    border: 1px solid #E5E5DE;
    border-radius: 6px;
    color: #202824;
    font-weight: 500;
    padding: 7px 14px;
}

QPushButton#SecondaryButton:hover {
    background-color: #F0EFE9;
    border-color: #D4D4CC;
}

QPushButton#SecondaryButton:disabled {
    background-color: #F7F6F2;
    border-color: #E5E5DE;
    color: #929A94;
}

QPushButton#DangerButton {
    background-color: #FCEAEA;
    border: 1px solid rgba(195, 77, 77, 0.30);
    border-radius: 6px;
    color: #C34D4D;
    font-weight: 500;
    padding: 7px 14px;
}

QPushButton#DangerButton:hover {
    background-color: rgba(195, 77, 77, 0.16);
}

QPushButton#DisclosureButton {
    text-align: left;
    background-color: #F7F6F2;
    border: 1px solid #E5E5DE;
    border-radius: 6px;
    color: #347A6A;
    font-size: 12px;
    font-weight: 600;
    padding: 6px 12px;
}

QPushButton#DisclosureButton:hover {
    background-color: #E8F1ED;
    border-color: rgba(52, 122, 106, 0.35);
    color: #286454;
}

QCheckBox {
    color: #69736D;
    font-size: 12px;
    spacing: 8px;
}

QLineEdit {
    background-color: #FFFFFF;
    border: 1px solid #E5E5DE;
    border-radius: 6px;
    color: #202824;
    padding: 8px 10px;
}

QLineEdit:focus {
    border: 1px solid #347A6A;
}

QLabel#StatusPill {
    border-radius: 4px;
    padding: 4px 10px;
    font-size: 11px;
    font-weight: 600;
}

QLabel#StatusPill[state="unlocked"] {
    background-color: #EAF5EF;
    border: 1px solid rgba(39, 132, 91, 0.30);
    color: #27845B;
}

QLabel#StatusPill[state="locked"] {
    background-color: #E8F1ED;
    border: 1px solid rgba(52, 122, 106, 0.30);
    color: #347A6A;
}

QLabel#StatusPill[state="uninitialized"] {
    background-color: #FDF6E7;
    border: 1px solid rgba(183, 121, 31, 0.30);
    color: #B7791F;
}

QScrollArea {
    border: none;
    background-color: transparent;
}

QScrollBar:vertical {
    background: #F7F6F2;
    width: 10px;
    margin: 0;
}

QScrollBar::handle:vertical {
    background: #D4D4CC;
    border-radius: 5px;
    min-height: 24px;
}

QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0;
}

QDialog, QMessageBox {
    background-color: #FFFFFF;
    color: #202824;
}
"""

# Backwards-compatible alias for callers importing DARK_NAVY_QSS
DARK_NAVY_QSS = LIGHT_EDITORIAL_QSS
