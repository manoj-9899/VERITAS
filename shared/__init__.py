"""Shared cross-component schemas and helpers for VERITAS."""

from shared.provenance import (
    ALLOWED_HASH_HEX_LEN,
    ALLOWED_WATERMARK_ID_HEX_LEN,
    EVENT_TYPE_DECRYPTION_PROVENANCE,
    PROVENANCE_SCHEMA_VERSION,
    PROVENANCE_SIGNATURE_DOMAIN,
    WATERMARK_ALGORITHM_ID,
    ProvenanceEvent,
    ProvenanceValidationError,
    SignedProvenanceRecord,
    build_provenance_event,
    canonical_event_bytes,
    event_hash_hex,
    normalize_utc_timestamp,
    sign_provenance_event,
    verify_signed_provenance_record,
)

__all__ = [
    "ALLOWED_HASH_HEX_LEN",
    "ALLOWED_WATERMARK_ID_HEX_LEN",
    "EVENT_TYPE_DECRYPTION_PROVENANCE",
    "PROVENANCE_SCHEMA_VERSION",
    "PROVENANCE_SIGNATURE_DOMAIN",
    "WATERMARK_ALGORITHM_ID",
    "ProvenanceEvent",
    "ProvenanceValidationError",
    "SignedProvenanceRecord",
    "build_provenance_event",
    "canonical_event_bytes",
    "event_hash_hex",
    "normalize_utc_timestamp",
    "sign_provenance_event",
    "verify_signed_provenance_record",
]
