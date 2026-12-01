"""Typed exceptions for the VERITAS recipient desktop application and key vault."""


class DesktopError(Exception):
    """Base exception for all VERITAS desktop application errors."""


class VaultError(DesktopError):
    """Base exception for local encrypted key-vault operations."""


class VaultAlreadyExistsError(VaultError):
    """Raised when attempting to create an identity while a vault already exists."""


class VaultNotFoundError(VaultError):
    """Raised when no local identity vault exists yet."""


class VaultLockedError(VaultError):
    """Raised when an operation requires an unlocked vault."""


class InvalidPassphraseError(VaultError):
    """Raised when the provided passphrase fails vault decryption or policy checks."""


class VaultCorruptedError(VaultError):
    """Raised when the vault file is malformed, tampered with, or has invalid metadata."""
