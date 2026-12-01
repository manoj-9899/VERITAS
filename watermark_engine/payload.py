"""Compact versioned binary forensic watermark payload with CRC-32 and optional HMAC-SHA256."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import struct
import zlib
from dataclasses import dataclass, field

from watermark_engine.exceptions import InvalidPayloadError, WatermarkAuthenticationError

PAYLOAD_MAGIC = b"VW"
PAYLOAD_VERSION = 1
FLAG_AUTHENTICATED = 0x01
WATERMARK_ID_BYTES = 16
HMAC_TAG_BYTES = 8
CRC32_BYTES = 4
PAYLOAD_BYTE_LENGTH = 32  # 2 (magic) + 1 (ver) + 1 (flags) + 16 (id) + 8 (hmac) + 4 (crc32)
PAYLOAD_BIT_LENGTH = PAYLOAD_BYTE_LENGTH * 8  # 256 bits
MIN_AUTH_KEY_BYTES = 16

_HEADER_STRUCT = struct.Struct(">2sBB16s8sI")


@dataclass(frozen=True)
class WatermarkPayload:
    """Compact 32-byte session watermark payload (contains zero PII or timestamps)."""

    version: int
    authenticated: bool
    watermark_id: bytes
    hmac_tag: bytes = field(repr=False)
    crc32: int

    @property
    def watermark_id_hex(self) -> str:
        """Return the 32-char lowercase hex representation of the 128-bit session ID."""
        return self.watermark_id.hex()

    def __repr__(self) -> str:
        return (
            f"WatermarkPayload(version={self.version}, "
            f"authenticated={self.authenticated}, "
            f"watermark_id_hex={self.watermark_id_hex!r})"
        )


def _compute_hmac_tag(
    auth_key: bytes,
    *,
    version: int,
    flags: int,
    watermark_id: bytes,
) -> bytes:
    message = struct.pack(">2sBB16s", PAYLOAD_MAGIC, version, flags, watermark_id)
    return hmac.new(auth_key, message, hashlib.sha256).digest()[:HMAC_TAG_BYTES]


def _validate_auth_key(auth_key: bytes) -> bytes:
    if not isinstance(auth_key, (bytes, bytearray)):
        raise InvalidPayloadError("Watermark authentication key must be bytes.")
    raw = bytes(auth_key)
    if len(raw) < MIN_AUTH_KEY_BYTES:
        raise InvalidPayloadError(
            f"Watermark authentication key must be at least {MIN_AUTH_KEY_BYTES} bytes."
        )
    return raw


def create_watermark_payload(
    *,
    auth_key: bytes | None = None,
    watermark_id: bytes | None = None,
) -> WatermarkPayload:
    """Create a versioned 32-byte watermark payload with a CSPRNG session identifier.

    If `auth_key` is provided, an 8-byte truncated HMAC-SHA256 tag is embedded.
    """
    if watermark_id is None:
        raw_id = secrets.token_bytes(WATERMARK_ID_BYTES)
    else:
        if not isinstance(watermark_id, (bytes, bytearray)) or len(watermark_id) != WATERMARK_ID_BYTES:
            raise InvalidPayloadError(
                f"watermark_id must be exactly {WATERMARK_ID_BYTES} bytes."
            )
        raw_id = bytes(watermark_id)

    if auth_key is not None:
        key_bytes = _validate_auth_key(auth_key)
        flags = FLAG_AUTHENTICATED
        hmac_tag = _compute_hmac_tag(
            key_bytes,
            version=PAYLOAD_VERSION,
            flags=flags,
            watermark_id=raw_id,
        )
        authenticated = True
    else:
        flags = 0
        hmac_tag = b"\x00" * HMAC_TAG_BYTES
        authenticated = False

    body_28 = struct.pack(">2sBB16s8s", PAYLOAD_MAGIC, PAYLOAD_VERSION, flags, raw_id, hmac_tag)
    crc32 = zlib.crc32(body_28) & 0xFFFFFFFF

    return WatermarkPayload(
        version=PAYLOAD_VERSION,
        authenticated=authenticated,
        watermark_id=raw_id,
        hmac_tag=hmac_tag,
        crc32=crc32,
    )


def serialize_payload(payload: WatermarkPayload) -> bytes:
    """Serialize a WatermarkPayload into its exact 32-byte binary representation."""
    if not isinstance(payload, WatermarkPayload):
        raise InvalidPayloadError("Expected a WatermarkPayload instance.")
    if payload.version != PAYLOAD_VERSION:
        raise InvalidPayloadError(f"Unsupported payload version: {payload.version}.")
    if len(payload.watermark_id) != WATERMARK_ID_BYTES:
        raise InvalidPayloadError("Invalid watermark_id length.")
    if len(payload.hmac_tag) != HMAC_TAG_BYTES:
        raise InvalidPayloadError("Invalid hmac_tag length.")

    flags = FLAG_AUTHENTICATED if payload.authenticated else 0
    return _HEADER_STRUCT.pack(
        PAYLOAD_MAGIC,
        payload.version,
        flags,
        payload.watermark_id,
        payload.hmac_tag,
        payload.crc32,
    )


def parse_payload(raw_bytes: bytes) -> WatermarkPayload:
    """Parse and checksum-verify a 32-byte binary watermark payload."""
    if not isinstance(raw_bytes, (bytes, bytearray)):
        raise InvalidPayloadError("Serialized watermark payload must be bytes.")
    raw = bytes(raw_bytes)
    if len(raw) != PAYLOAD_BYTE_LENGTH:
        raise InvalidPayloadError(
            f"Watermark payload must be {PAYLOAD_BYTE_LENGTH} bytes, got {len(raw)}."
        )

    magic, version, flags, watermark_id, hmac_tag, expected_crc = _HEADER_STRUCT.unpack(raw)
    if magic != PAYLOAD_MAGIC:
        raise InvalidPayloadError("Invalid watermark payload magic header.")
    if version != PAYLOAD_VERSION:
        raise InvalidPayloadError(f"Unsupported watermark payload version: {version}.")
    if flags not in (0, FLAG_AUTHENTICATED):
        raise InvalidPayloadError(f"Invalid watermark payload flags: {flags}.")

    actual_crc = zlib.crc32(raw[:28]) & 0xFFFFFFFF
    if actual_crc != expected_crc:
        raise InvalidPayloadError("Watermark payload CRC-32 checksum mismatch.")

    authenticated = flags == FLAG_AUTHENTICATED
    if not authenticated and hmac_tag != (b"\x00" * HMAC_TAG_BYTES):
        raise InvalidPayloadError("Unauthenticated payload contains non-zero HMAC tag.")

    return WatermarkPayload(
        version=version,
        authenticated=authenticated,
        watermark_id=watermark_id,
        hmac_tag=hmac_tag,
        crc32=expected_crc,
    )


def validate_watermark_payload(
    payload_or_bytes: WatermarkPayload | bytes,
    *,
    auth_key: bytes | None = None,
    require_auth: bool = False,
) -> WatermarkPayload:
    """Validate structure, version, CRC-32, and optional HMAC-SHA256 authentication."""
    if isinstance(payload_or_bytes, (bytes, bytearray)):
        payload = parse_payload(bytes(payload_or_bytes))
    elif isinstance(payload_or_bytes, WatermarkPayload):
        payload = parse_payload(serialize_payload(payload_or_bytes))
    else:
        raise InvalidPayloadError("Expected WatermarkPayload or 32-byte serialized payload.")

    if auth_key is not None:
        key_bytes = _validate_auth_key(auth_key)
        if not payload.authenticated:
            raise WatermarkAuthenticationError(
                "Watermark payload does not carry an HMAC authentication tag."
            )
        expected_tag = _compute_hmac_tag(
            key_bytes,
            version=payload.version,
            flags=FLAG_AUTHENTICATED,
            watermark_id=payload.watermark_id,
        )
        if not hmac.compare_digest(payload.hmac_tag, expected_tag):
            raise WatermarkAuthenticationError(
                "Watermark HMAC-SHA256 authentication tag verification failed."
            )
    elif require_auth:
        raise WatermarkAuthenticationError(
            "Authentication key is required to verify watermark authenticity."
        )

    return payload
