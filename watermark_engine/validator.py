"""Extraction result classification and confidence scoring."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from watermark_engine.exceptions import (
    InvalidPayloadError,
    UnsupportedWatermarkVersionError,
    WatermarkAuthenticationError,
)
from watermark_engine.payload import PAYLOAD_MAGIC, WatermarkPayload, validate_watermark_payload

ExtractionStatus = Literal[
    "EXTRACTED",
    "NOT_FOUND",
    "CORRUPTED",
    "AUTH_FAILED",
    "UNSUPPORTED_VERSION",
]


@dataclass(frozen=True)
class WatermarkExtractionResult:
    """Structured forensic watermark extraction output with reliability metrics."""

    status: ExtractionStatus
    payload: WatermarkPayload | None
    watermark_id_hex: str | None
    payload_version: int | None
    authenticated: bool
    confidence: float
    bit_agreement_ratio: float
    ecc_corrected_bits: int
    pages_analyzed: int
    message: str


def evaluate_extracted_bytes(
    decoded_bytes: bytes,
    *,
    ecc_corrected_bits: int,
    bit_agreement_ratio: float,
    signal_coverage: float = 1.0,
    pages_analyzed: int,
    auth_key: bytes | None = None,
    require_auth: bool = False,
) -> WatermarkExtractionResult:
    """Classify decoded candidate bytes into EXTRACTED, AUTH_FAILED, CORRUPTED, or NOT_FOUND."""
    # Guard against accidental false positives on unwatermarked/random pages
    min_reliable_agreement = 0.54
    min_signal_coverage = 0.15
    confidence = max(0.0, min(1.0, (bit_agreement_ratio - 0.5) * 2.0)) * min(
        1.0, signal_coverage / 0.5
    )

    if signal_coverage < min_signal_coverage:
        return WatermarkExtractionResult(
            status="NOT_FOUND",
            payload=None,
            watermark_id_hex=None,
            payload_version=None,
            authenticated=False,
            confidence=round(confidence, 4),
            bit_agreement_ratio=round(bit_agreement_ratio, 4),
            ecc_corrected_bits=ecc_corrected_bits,
            pages_analyzed=pages_analyzed,
            message="No whole-page VERITAS watermark signal detected in document.",
        )

    try:
        payload = validate_watermark_payload(
            decoded_bytes,
            auth_key=auth_key,
            require_auth=require_auth,
        )
        if bit_agreement_ratio < min_reliable_agreement:
            return WatermarkExtractionResult(
                status="CORRUPTED",
                payload=None,
                watermark_id_hex=None,
                payload_version=payload.version,
                authenticated=False,
                confidence=round(confidence, 4),
                bit_agreement_ratio=round(bit_agreement_ratio, 4),
                ecc_corrected_bits=ecc_corrected_bits,
                pages_analyzed=pages_analyzed,
                message="Candidate bits lacked sufficient spatial agreement across blocks.",
            )
        return WatermarkExtractionResult(
            status="EXTRACTED",
            payload=payload,
            watermark_id_hex=payload.watermark_id_hex,
            payload_version=payload.version,
            authenticated=payload.authenticated and (auth_key is not None),
            confidence=round(confidence, 4),
            bit_agreement_ratio=round(bit_agreement_ratio, 4),
            ecc_corrected_bits=ecc_corrected_bits,
            pages_analyzed=pages_analyzed,
            message="Watermark extracted and validated successfully.",
        )
    except UnsupportedWatermarkVersionError as exc:
        return WatermarkExtractionResult(
            status="UNSUPPORTED_VERSION",
            payload=None,
            watermark_id_hex=None,
            payload_version=int(decoded_bytes[2]) if len(decoded_bytes) > 2 else None,
            authenticated=False,
            confidence=round(confidence, 4),
            bit_agreement_ratio=round(bit_agreement_ratio, 4),
            ecc_corrected_bits=ecc_corrected_bits,
            pages_analyzed=pages_analyzed,
            message=str(exc),
        )
    except WatermarkAuthenticationError as exc:
        return WatermarkExtractionResult(
            status="AUTH_FAILED",
            payload=None,
            watermark_id_hex=None,
            payload_version=int(decoded_bytes[2]) if len(decoded_bytes) > 2 else None,
            authenticated=False,
            confidence=round(confidence, 4),
            bit_agreement_ratio=round(bit_agreement_ratio, 4),
            ecc_corrected_bits=ecc_corrected_bits,
            pages_analyzed=pages_analyzed,
            message=str(exc),
        )
    except InvalidPayloadError as exc:
        if bit_agreement_ratio >= 0.62:
            return WatermarkExtractionResult(
                status="CORRUPTED",
                payload=None,
                watermark_id_hex=None,
                payload_version=None,
                authenticated=False,
                confidence=round(confidence, 4),
                bit_agreement_ratio=round(bit_agreement_ratio, 4),
                ecc_corrected_bits=ecc_corrected_bits,
                pages_analyzed=pages_analyzed,
                message=f"Watermark signal detected but payload validation failed: {exc}",
            )
        return WatermarkExtractionResult(
            status="NOT_FOUND",
            payload=None,
            watermark_id_hex=None,
            payload_version=None,
            authenticated=False,
            confidence=round(confidence, 4),
            bit_agreement_ratio=round(bit_agreement_ratio, 4),
            ecc_corrected_bits=ecc_corrected_bits,
            pages_analyzed=pages_analyzed,
            message="No valid VERITAS forensic watermark found in document.",
        )
