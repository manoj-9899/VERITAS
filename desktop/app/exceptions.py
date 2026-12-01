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


class PackageError(DesktopError):
    """Base exception for VERITAS distribution ZIP package import and decryption."""


class PackageValidationError(PackageError):
    """Raised when a ZIP package has invalid structure, path traversal, bomb limits, or bad metadata."""


class RecipientIdentityMismatchError(PackageError):
    """Raised when the package recipient ID does not match the vault's bound backend recipient ID."""


class IntegrityVerificationError(PackageError):
    """Raised when AEAD authentication or SHA-256 verification fails."""


class UnsupportedDocumentTypeError(PackageError):
    """Raised when a package contains a non-PDF document."""


class PackageSaveError(PackageError):
    """Raised when saving the verified decrypted PDF fails."""


class DestinationExistsError(PackageSaveError):
    """Raised when the target PDF file already exists and overwrite was not confirmed."""


class DecryptionCancelledError(PackageError):
    """Raised when the user cancels an in-progress decryption operation."""


class WatermarkVerificationError(PackageError):
    """Raised when session watermark embedding, extraction, or ID verification fails."""


class ProvenanceError(DesktopError):
    """Base exception for decryption provenance signing and outbox persistence."""


class ProvenanceSigningError(ProvenanceError):
    """Raised when provenance construction, ML-DSA-65 signing, or local verification fails."""


class ProvenanceOutboxError(ProvenanceError):
    """Raised when local provenance outbox storage, export, or validation fails."""
