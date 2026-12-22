"""Typed exceptions for the VERITAS four-validator replicated provenance ledger."""


class LedgerError(Exception):
    """Base exception for all ledger validator, storage, quorum, and coordinator errors."""


class ValidatorIdentityError(LedgerError):
    """Raised when validator keys, fingerprints, or genesis configuration are invalid or missing."""


class ValidatorStorageError(LedgerError):
    """Raised when persistent validator SQLite storage is missing, corrupted, or inaccessible."""


class VoteLockConflictError(LedgerError):
    """Raised when a validator is asked to vote for a conflicting block hash at an already-voted height."""


class ChainConflictError(LedgerError):
    """Raised when conflicting block hashes or diverging chain histories are detected."""


class ChainTamperError(LedgerError):
    """Raised when stored ledger blocks, certificates, event anchors, or hashes fail verification."""


class ProposalValidationError(LedgerError):
    """Raised when a proposed block fails height, hash, registry snapshot, or provenance checks."""


class QuorumError(LedgerError):
    """Raised when fewer than the required 3-of-4 distinct valid validator signatures are obtained."""


class ValidatorUnavailableError(LedgerError):
    """Raised when a validator endpoint cannot be reached or times out."""


class ValidatorTLSError(LedgerError):
    """Raised when validator TLS/mTLS configuration, certificates, or peer verification fails."""
