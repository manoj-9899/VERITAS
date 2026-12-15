"""Settings screen displaying local vault paths, Argon2id parameters, and boundaries."""

from __future__ import annotations

from PySide6.QtWidgets import QLabel, QVBoxLayout, QWidget

from desktop.app.ui.widgets import create_card
from desktop.app.vault import KeyVaultManager, VAULT_FORMAT_VERSION


class SettingsScreen(QWidget):
    """Displays read-only local storage configuration and cryptographic vault parameters."""

    def __init__(self, vault_manager: KeyVaultManager, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.vault_manager = vault_manager

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(16)

        title = QLabel("Desktop Settings & Storage")
        title.setObjectName("PageTitle")
        layout.addWidget(title)

        subtitle = QLabel(
            "Read-only view of where your vault lives on this machine and how your keys are protected."
        )
        subtitle.setObjectName("MutedText")
        subtitle.setWordWrap(True)
        layout.addWidget(subtitle)

        storage_card, storage_layout = create_card(
            "Local Storage Location",
            "Private key vaults are stored outside the repository with owner-only permissions (0700 dir / 0600 file).",
        )
        self.dir_label = QLabel(
            f"Storage Folder: {self.vault_manager.config.resolved_data_dir}"
        )
        self.dir_label.setObjectName("MonoValue")
        self.dir_label.setWordWrap(True)
        storage_layout.addWidget(self.dir_label)

        self.vault_path_label = QLabel(f"Vault File: {self.vault_manager.vault_path}")
        self.vault_path_label.setObjectName("MonoValue")
        self.vault_path_label.setWordWrap(True)
        storage_layout.addWidget(self.vault_path_label)
        layout.addWidget(storage_card)

        kdf_card, kdf_layout = create_card(
            "Cryptographic Protection",
            "Versioned encryption and key derivation parameters protecting local private keys.",
        )
        p = self.vault_manager.argon2_params
        for line in (
            f"Vault Format: {VAULT_FORMAT_VERSION}",
            f"Key Protection: Argon2id (v{p.version}, time={p.time_cost}, mem={p.memory_cost} KiB, parallel={p.parallelism}, hash={p.hash_len} B) + HKDF-SHA256",
            "Vault Encryption: AES-256-GCM (random 96-bit nonce, canonical metadata AAD)",
            "Memory Boundary: Locking clears Python references and calls gc.collect(), though immutable Python bytes cannot be deterministically zeroed in RAM.",
        ):
            lbl = QLabel(line)
            lbl.setObjectName("MutedText")
            lbl.setWordWrap(True)
            kdf_layout.addWidget(lbl)
        layout.addWidget(kdf_card)

        guarantees_card, guarantees_layout = create_card(
            "Local Security Guarantees",
            "Cryptographic isolation enforced across every desktop screen.",
        )
        for line in (
            "• ML-KEM-768 and ML-DSA-65 private keys are sealed under Argon2id + AES-256-GCM (0600 permissions) and never leave this machine.",
            "• Unwatermarked plaintext PDFs are never saved to disk; watermark extraction verification must pass before saving is enabled.",
            "• Locking the vault clears in-memory decryption keys and any held transient plaintext PDF bytes.",
        ):
            lbl = QLabel(line)
            lbl.setObjectName("MutedText")
            lbl.setWordWrap(True)
            guarantees_layout.addWidget(lbl)
        layout.addWidget(guarantees_card)
        layout.addStretch()
