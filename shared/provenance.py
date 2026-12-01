"""Canonical decryption provenance schema, ML-DSA-65 signing, and verification.

Shared cleanly between the offline PySide6 recipient desktop application and
the FastAPI backend so both sides serialize, hash, sign, and verify identical
canonical byte representations.
"""

from __future__ import annotations

import base64
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import re
from typing import Any
from uuid import UUID

from crypto_engine.hashing import hash_canonical_payload, public_key_fingerprint
from crypto_engine.kem import KEM_ALGORITHM
from crypto_engine.key_derivation import HKDF_ALGORITHM
from crypto_engine.serialization import canonical_json_str, canonical_serialize
from crypto_engine.signatures import (
    PUBLIC_KEY_BYTES,
    SIGNATURE_ALGORITHM,
    SIGNATURE_BYTES,
    sign_payload,
    verify_payload,
)
from crypto_engine.symmetric import SYMMETRIC_ALGORITHM

PROVENANCE_SCHEMA_VERSION = "veritas-provenance-v1"
EVENT_TYPE_DECRYPTION_PROVENANCE = "DECRYPTION_PROVENANCE"
PROVENANCE_SIGNATURE_DOMAIN = "VERITAS-DECRYPTION-PROVENANCE-v1"
WATERMARK_ALGORITHM_ID = "VERITAS-DCT-8x8-YCbCr-Hamming74-v2"

ALLOWED_HASH_HEX_LEN = 64
ALLOWED_WATERMARK_ID_HEX_LEN = 32
ALLOWED_WATERMARK_VERSION = 2

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_HEX32_RE = re.compile(r"^[0-9a-f]{32}$")

EVENT_FIELDS = (
    "event_id",
    "event_type",
    "schema_version",
    "document_id",
    "recipient_id",
    "session_id",
    "watermark_id",
    "watermark_version",
    "original_sha256",
    "watermarked_sha256",
    "signature_algorithm",
    "key_fingerprint",
    "encryption_algorithm",
    "kem_algorithm",
    "kdf_algorithm",
    "watermark_algorithm",
    "event_timestamp",
)

SIGNED_RECORD_FIELDS = (
    "event",
    "signature_algorithm",
    "key_fingerprint",
    "signature_b64",
    "domain",
)


class ProvenanceValidationError(ValueError):
    """Raised when a provenance event or signed record fails strict validation."""


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ProvenanceValidationError(f"{field_name} must be a non-empty string.")
    if value != value.strip():
        raise ProvenanceValidationError(
            f"{field_name} must not have leading or trailing whitespace."
        )
    return value


def _require_uuid_str(value: Any, field_name: str) -> str:
    text = _require_non_empty_str(value, field_name)
    try:
        parsed = UUID(text)
    except ValueError as exc:
        raise ProvenanceValidationError(f"{field_name} must be a valid UUID.") from exc
    if str(parsed) != text.lower():
        raise ProvenanceValidationError(
            f"{field_name} must be a canonical hyphenated UUID string."
        )
    return text.lower()


def _require_hex_str(value: Any, field_name: str, length: int) -> str:
    text = _require_non_empty_str(value, field_name)
    pattern = _HEX64_RE if length == 64 else _HEX32_RE
    if len(text) != length or not pattern.fullmatch(text):
        raise ProvenanceValidationError(
            f"{field_name} must be a {length}-character lowercase hexadecimal string."
        )
    return text


def normalize_utc_timestamp(value: str | datetime | None = None) -> str:
    """Validate and normalize a UTC timestamp to ISO-8601 `YYYY-MM-DDTHH:MM:SSZ`.

    Timestamps in recipient-signed provenance records are self-attested device
    clocks unless anchored by an external trusted ledger. Non-UTC offsets, naive
    datetimes, or malformed timestamps are strictly rejected.
    """
    if value is None:
        dt = datetime.now(timezone.utc)
    elif isinstance(value, datetime):
        if value.tzinfo is None or value.utcoffset() != timezone.utc.utcoffset(value):
            raise ProvenanceValidationError("event_timestamp must be timezone-aware UTC.")
        dt = value.astimezone(timezone.utc)
    elif isinstance(value, str):
        raw = value.strip()
        if not raw or raw != value:
            raise ProvenanceValidationError("event_timestamp must be a valid UTC ISO-8601 string.")
        if not (raw.endswith("Z") or raw.endswith("+00:00")):
            raise ProvenanceValidationError(
                "event_timestamp must explicitly specify UTC ('Z' or '+00:00')."
            )
        iso_candidate = f"{raw[:-1]}+00:00" if raw.endswith("Z") else raw
        try:
            parsed = datetime.fromisoformat(iso_candidate)
        except ValueError as exc:
            raise ProvenanceValidationError("event_timestamp is not valid ISO-8601.") from exc
        if parsed.tzinfo is None or parsed.utcoffset() != timezone.utc.utcoffset(parsed):
            raise ProvenanceValidationError("event_timestamp must resolve to UTC.")
        dt = parsed.astimezone(timezone.utc)
    else:
        raise ProvenanceValidationError("event_timestamp must be a UTC ISO-8601 string.")

    return dt.replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class ProvenanceEvent:
    """Canonical DECRYPTION_PROVENANCE event signed by a recipient's ML-DSA-65 key."""

    event_id: str
    event_type: str
    schema_version: str
    document_id: str
    recipient_id: str
    session_id: str
    watermark_id: str
    watermark_version: int
    original_sha256: str
    watermarked_sha256: str
    signature_algorithm: str
    key_fingerprint: str
    encryption_algorithm: str
    kem_algorithm: str
    kdf_algorithm: str
    watermark_algorithm: str
    event_timestamp: str

    def __post_init__(self) -> None:
        event_id = _require_uuid_str(self.event_id, "event_id")
        event_type = _require_non_empty_str(self.event_type, "event_type")
        if event_type != EVENT_TYPE_DECRYPTION_PROVENANCE:
            raise ProvenanceValidationError(
                f"Unsupported event_type {event_type!r}; expected {EVENT_TYPE_DECRYPTION_PROVENANCE!r}."
            )

        schema_version = _require_non_empty_str(self.schema_version, "schema_version")
        if schema_version != PROVENANCE_SCHEMA_VERSION:
            raise ProvenanceValidationError(
                f"Unsupported schema_version {schema_version!r}; expected {PROVENANCE_SCHEMA_VERSION!r}."
            )

        document_id = _require_uuid_str(self.document_id, "document_id")
        recipient_id = _require_uuid_str(self.recipient_id, "recipient_id")
        session_id = _require_uuid_str(self.session_id, "session_id")
        watermark_id = _require_hex_str(
            self.watermark_id, "watermark_id", ALLOWED_WATERMARK_ID_HEX_LEN
        )

        if isinstance(self.watermark_version, bool) or not isinstance(self.watermark_version, int):
            raise ProvenanceValidationError("watermark_version must be an integer.")
        if self.watermark_version != ALLOWED_WATERMARK_VERSION:
            raise ProvenanceValidationError(
                f"Unsupported watermark_version {self.watermark_version}; expected {ALLOWED_WATERMARK_VERSION}."
            )

        original_sha256 = _require_hex_str(
            self.original_sha256, "original_sha256", ALLOWED_HASH_HEX_LEN
        )
        watermarked_sha256 = _require_hex_str(
            self.watermarked_sha256, "watermarked_sha256", ALLOWED_HASH_HEX_LEN
        )

        signature_algorithm = _require_non_empty_str(
            self.signature_algorithm, "signature_algorithm"
        )
        if signature_algorithm != SIGNATURE_ALGORITHM:
            raise ProvenanceValidationError(
                f"Unsupported signature_algorithm {signature_algorithm!r}; expected {SIGNATURE_ALGORITHM!r}."
            )

        key_fingerprint = _require_hex_str(
            self.key_fingerprint, "key_fingerprint", ALLOWED_HASH_HEX_LEN
        )

        encryption_algorithm = _require_non_empty_str(
            self.encryption_algorithm, "encryption_algorithm"
        )
        if encryption_algorithm != SYMMETRIC_ALGORITHM:
            raise ProvenanceValidationError(
                f"Unsupported encryption_algorithm {encryption_algorithm!r}; expected {SYMMETRIC_ALGORITHM!r}."
            )

        kem_algorithm = _require_non_empty_str(self.kem_algorithm, "kem_algorithm")
        if kem_algorithm != KEM_ALGORITHM:
            raise ProvenanceValidationError(
                f"Unsupported kem_algorithm {kem_algorithm!r}; expected {KEM_ALGORITHM!r}."
            )

        kdf_algorithm = _require_non_empty_str(self.kdf_algorithm, "kdf_algorithm")
        if kdf_algorithm != HKDF_ALGORITHM:
            raise ProvenanceValidationError(
                f"Unsupported kdf_algorithm {kdf_algorithm!r}; expected {HKDF_ALGORITHM!r}."
            )

        watermark_algorithm = _require_non_empty_str(
            self.watermark_algorithm, "watermark_algorithm"
        )
        if watermark_algorithm != WATERMARK_ALGORITHM_ID:
            raise ProvenanceValidationError(
                f"Unsupported watermark_algorithm {watermark_algorithm!r}; expected {WATERMARK_ALGORITHM_ID!r}."
            )

        event_timestamp = normalize_utc_timestamp(self.event_timestamp)

        object.__setattr__(self, "event_id", event_id)
        object.__setattr__(self, "event_type", event_type)
        object.__setattr__(self, "schema_version", schema_version)
        object.__setattr__(self, "document_id", document_id)
        object.__setattr__(self, "recipient_id", recipient_id)
        object.__setattr__(self, "session_id", session_id)
        object.__setattr__(self, "watermark_id", watermark_id)
        object.__setattr__(self, "original_sha256", original_sha256)
        object.__setattr__(self, "watermarked_sha256", watermarked_sha256)
        object.__setattr__(self, "signature_algorithm", signature_algorithm)
        object.__setattr__(self, "key_fingerprint", key_fingerprint)
        object.__setattr__(self, "encryption_algorithm", encryption_algorithm)
        object.__setattr__(self, "kem_algorithm", kem_algorithm)
        object.__setattr__(self, "kdf_algorithm", kdf_algorithm)
        object.__setattr__(self, "watermark_algorithm", watermark_algorithm)
        object.__setattr__(self, "event_timestamp", event_timestamp)

    def to_dict(self) -> dict[str, Any]:
        """Return an ordered dictionary representation suitable for canonical JSON."""
        return asdict(self)

    def canonical_bytes(self) -> bytes:
        """Return deterministic UTF-8 canonical JSON bytes for this event."""
        return canonical_serialize(self.to_dict())

    def canonical_json(self) -> str:
        """Return deterministic canonical JSON string for this event."""
        return canonical_json_str(self.to_dict())

    def hash_hex(self) -> str:
        """Return the SHA-256 hex digest of the canonical event serialization."""
        return hash_canonical_payload(self.to_dict())

    @classmethod
    def from_dict(cls, data: Any) -> "ProvenanceEvent":
        """Strictly parse a dictionary into a validated `ProvenanceEvent`."""
        if not isinstance(data, dict):
            raise ProvenanceValidationError("Provenance event must be a JSON object.")
        keys = set(data.keys())
        expected = set(EVENT_FIELDS)
        missing = sorted(expected - keys)
        extra = sorted(keys - expected)
        if missing:
            raise ProvenanceValidationError(
                f"Provenance event is missing required fields: {', '.join(missing)}."
            )
        if extra:
            raise ProvenanceValidationError(
                f"Provenance event contains unexpected fields: {', '.join(extra)}."
            )
        return cls(**{name: data[name] for name in EVENT_FIELDS})


@dataclass(frozen=True)
class SignedProvenanceRecord:
    """Detached ML-DSA-65 signature envelope wrapping a canonical `ProvenanceEvent`."""

    event: ProvenanceEvent
    signature_algorithm: str
    key_fingerprint: str
    signature_b64: str
    domain: str = PROVENANCE_SIGNATURE_DOMAIN

    def __post_init__(self) -> None:
        if not isinstance(self.event, ProvenanceEvent):
            raise ProvenanceValidationError("event must be a ProvenanceEvent instance.")

        sig_alg = _require_non_empty_str(self.signature_algorithm, "signature_algorithm")
        if sig_alg != self.event.signature_algorithm:
            raise ProvenanceValidationError(
                "Record signature_algorithm does not match event.signature_algorithm."
            )

        fingerprint = _require_hex_str(
            self.key_fingerprint, "key_fingerprint", ALLOWED_HASH_HEX_LEN
        )
        if fingerprint != self.event.key_fingerprint:
            raise ProvenanceValidationError(
                "Record key_fingerprint does not match event.key_fingerprint."
            )

        domain = _require_non_empty_str(self.domain, "domain")
        if domain != PROVENANCE_SIGNATURE_DOMAIN:
            raise ProvenanceValidationError(
                f"Unsupported provenance signature domain {domain!r}."
            )

        signature_b64 = _require_non_empty_str(self.signature_b64, "signature_b64")
        raw_sig = decode_signature_b64(signature_b64)
        if len(raw_sig) != SIGNATURE_BYTES:
            raise ProvenanceValidationError(
                f"ML-DSA-65 signature must decode to {SIGNATURE_BYTES} bytes, got {len(raw_sig)}."
            )

        object.__setattr__(self, "signature_algorithm", sig_alg)
        object.__setattr__(self, "key_fingerprint", fingerprint)
        object.__setattr__(self, "signature_b64", signature_b64)
        object.__setattr__(self, "domain", domain)

    @property
    def signature_bytes(self) -> bytes:
        return decode_signature_b64(self.signature_b64)

    def event_hash_hex(self) -> str:
        return self.event.hash_hex()

    def to_dict(self) -> dict[str, Any]:
        return {
            "event": self.event.to_dict(),
            "signature_algorithm": self.signature_algorithm,
            "key_fingerprint": self.key_fingerprint,
            "signature_b64": self.signature_b64,
            "domain": self.domain,
        }

    def canonical_json(self) -> str:
        return canonical_json_str(self.to_dict())

    @classmethod
    def from_dict(cls, data: Any) -> "SignedProvenanceRecord":
        if not isinstance(data, dict):
            raise ProvenanceValidationError("Signed provenance record must be a JSON object.")
        keys = set(data.keys())
        expected = set(SIGNED_RECORD_FIELDS)
        missing = sorted(expected - keys)
        extra = sorted(keys - expected)
        if missing:
            raise ProvenanceValidationError(
                f"Signed provenance record is missing fields: {', '.join(missing)}."
            )
        if extra:
            raise ProvenanceValidationError(
                f"Signed provenance record contains unexpected fields: {', '.join(extra)}."
            )
        event = ProvenanceEvent.from_dict(data["event"])
        return cls(
            event=event,
            signature_algorithm=data["signature_algorithm"],
            key_fingerprint=data["key_fingerprint"],
            signature_b64=data["signature_b64"],
            domain=data["domain"],
        )


def decode_signature_b64(signature_b64: str) -> bytes:
    """Strictly decode a base64-encoded ML-DSA-65 signature."""
    if not isinstance(signature_b64, str) or not signature_b64.strip():
        raise ProvenanceValidationError("signature_b64 must be a non-empty base64 string.")
    try:
        decoded = base64.b64decode(signature_b64.encode("ascii"), validate=True)
    except Exception as exc:
        raise ProvenanceValidationError("signature_b64 is not valid base64.") from exc
    if not decoded:
        raise ProvenanceValidationError("Decoded signature must not be empty.")
    return decoded


def canonical_event_bytes(event: ProvenanceEvent) -> bytes:
    """Serialize a `ProvenanceEvent` into canonical UTF-8 JSON bytes."""
    if not isinstance(event, ProvenanceEvent):
        raise ProvenanceValidationError("Expected a ProvenanceEvent instance.")
    return event.canonical_bytes()


def event_hash_hex(event: ProvenanceEvent) -> str:
    """Compute SHA-256 hex digest of a canonical `ProvenanceEvent`."""
    if not isinstance(event, ProvenanceEvent):
        raise ProvenanceValidationError("Expected a ProvenanceEvent instance.")
    return event.hash_hex()


def build_provenance_event(
    *,
    event_id: str,
    document_id: str,
    recipient_id: str,
    session_id: str,
    watermark_id: str,
    original_sha256: str,
    watermarked_sha256: str,
    key_fingerprint: str,
    event_timestamp: str | datetime | None = None,
    watermark_version: int = ALLOWED_WATERMARK_VERSION,
    encryption_algorithm: str = SYMMETRIC_ALGORITHM,
    kem_algorithm: str = KEM_ALGORITHM,
    kdf_algorithm: str = HKDF_ALGORITHM,
    signature_algorithm: str = SIGNATURE_ALGORITHM,
    watermark_algorithm: str = WATERMARK_ALGORITHM_ID,
) -> ProvenanceEvent:
    """Construct and validate a canonical `DECRYPTION_PROVENANCE` event."""
    return ProvenanceEvent(
        event_id=event_id,
        event_type=EVENT_TYPE_DECRYPTION_PROVENANCE,
        schema_version=PROVENANCE_SCHEMA_VERSION,
        document_id=document_id,
        recipient_id=recipient_id,
        session_id=session_id,
        watermark_id=watermark_id,
        watermark_version=watermark_version,
        original_sha256=original_sha256,
        watermarked_sha256=watermarked_sha256,
        signature_algorithm=signature_algorithm,
        key_fingerprint=key_fingerprint,
        encryption_algorithm=encryption_algorithm,
        kem_algorithm=kem_algorithm,
        kdf_algorithm=kdf_algorithm,
        watermark_algorithm=watermark_algorithm,
        event_timestamp=normalize_utc_timestamp(event_timestamp),
    )


def sign_provenance_event(
    event: ProvenanceEvent,
    *,
    dsa_secret_key: bytes,
    dsa_public_key: bytes | None = None,
) -> SignedProvenanceRecord:
    """Sign a canonical `ProvenanceEvent` with ML-DSA-65 and verify locally if public key is given."""
    if not isinstance(event, ProvenanceEvent):
        raise ProvenanceValidationError("Expected a ProvenanceEvent instance.")
    if dsa_public_key is not None:
        derived_fingerprint = public_key_fingerprint(dsa_public_key)
        if derived_fingerprint != event.key_fingerprint:
            raise ProvenanceValidationError(
                "Provided ML-DSA-65 public key fingerprint does not match event.key_fingerprint."
            )

    signature = sign_payload(
        dsa_secret_key,
        event.to_dict(),
        domain=PROVENANCE_SIGNATURE_DOMAIN,
    )
    record = SignedProvenanceRecord(
        event=event,
        signature_algorithm=event.signature_algorithm,
        key_fingerprint=event.key_fingerprint,
        signature_b64=base64.b64encode(signature).decode("ascii"),
        domain=PROVENANCE_SIGNATURE_DOMAIN,
    )
    if dsa_public_key is not None and not verify_signed_provenance_record(
        record, dsa_public_key=dsa_public_key
    ):
        raise ProvenanceValidationError(
            "Local ML-DSA-65 verification of newly signed provenance event failed."
        )
    return record


def verify_signed_provenance_record(
    record: SignedProvenanceRecord,
    *,
    dsa_public_key: bytes,
    expected_fingerprint: str | None = None,
) -> bool:
    """Verify fingerprint binding and detached ML-DSA-65 signature over canonical event bytes."""
    if not isinstance(record, SignedProvenanceRecord):
        raise ProvenanceValidationError("Expected a SignedProvenanceRecord instance.")
    if not isinstance(dsa_public_key, (bytes, bytearray)) or len(dsa_public_key) != PUBLIC_KEY_BYTES:
        return False

    derived_fingerprint = public_key_fingerprint(bytes(dsa_public_key))
    if derived_fingerprint != record.key_fingerprint:
        return False
    if expected_fingerprint is not None and derived_fingerprint != expected_fingerprint:
        return False

    try:
        signature = record.signature_bytes
    except ProvenanceValidationError:
        return False

    return verify_payload(
        bytes(dsa_public_key),
        record.event.to_dict(),
        signature,
        domain=record.domain,
    )
