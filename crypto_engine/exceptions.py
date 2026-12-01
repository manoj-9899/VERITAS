"""Custom exceptions for the VERITAS cryptographic engine."""


class CryptoError(Exception):
    """Base exception for all VERITAS cryptographic failures."""


class InvalidKeyError(CryptoError):
    """Raised when a cryptographic key has an invalid type or length."""


class KEMError(CryptoError):
    """Raised when ML-KEM-768 key generation, encapsulation, or decapsulation fails."""


class SignatureError(CryptoError):
    """Raised when ML-DSA-65 signing or verification encounters invalid input."""


class SymmetricCryptoError(CryptoError):
    """Raised when AES-256-GCM encryption, decryption, or authentication fails."""


class KeyDerivationError(CryptoError):
    """Raised when HKDF-SHA256 inputs or parameters are invalid."""


class SerializationError(CryptoError):
    """Raised when a payload contains unsupported or ambiguous types for canonical JSON."""


class EnvelopeError(CryptoError):
    """Raised when a recipient key envelope is malformed, mismatched, or fails authentication."""
