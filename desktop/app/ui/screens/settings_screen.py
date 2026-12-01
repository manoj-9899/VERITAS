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
            "Local Linux storage configuration and vault cryptographic parameters."
        )
        subtitle.setObjectName("MutedText")
        layout.addWidget(subtitle)

        storage_card, storage_layout = create_card(
            "Per-User Linux Vault Storage",
            "Private key vaults are stored outside the repository with owner-only permissions (0700 dir / 0600 file).",
        )
        self.dir_label = QLabel(
            f"Data Directory: {self.vault_manager.config.resolved_data_dir}"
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
            "Vault Encryption & Key Derivation",
            "Versioned parameters used to seal local private keys.",
        )
        p = self.vault_manager.argon2_params
        for line in (
            f"Vault Format Version: {VAULT_FORMAT_VERSION}",
            f"KDF: Argon2id (v{p.version}, time_cost={p.time_cost}, memory_cost={p.memory_cost} KiB, parallelism={p.parallelism}, hash_len={p.hash_len} B) + HKDF-SHA256",
            "Vault AEAD Cipher: AES-256-GCM (random 96-bit nonce, canonical metadata AAD)",
            "Memory Caveat: Locking clears Python references and calls gc.collect(), though Python immutable bytes cannot be deterministically zeroed in RAM.",
        ):
            lbl = QLabel(line)
            lbl.setObjectName("MutedText")
            lbl.setWordWrap(True)
            kdf_layout.addWidget(lbl)
        layout.addWidget(kdf_card)
        layout.addStretch()
