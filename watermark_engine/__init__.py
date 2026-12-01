"""VERITAS standalone forensic PDF watermarking engine."""

from watermark_engine.dct import DEFAULT_STRENGTH
from watermark_engine.exceptions import (
    InvalidPDFError,
    InvalidPayloadError,
    ResourceLimitError,
    WatermarkAuthenticationError,
    WatermarkEmbedError,
    WatermarkError,
    WatermarkExtractError,
)
from watermark_engine.payload import (
    PAYLOAD_BYTE_LENGTH,
    PAYLOAD_VERSION,
    WATERMARK_ID_BYTES,
    WatermarkPayload,
    create_watermark_payload,
    parse_payload,
    serialize_payload,
    validate_watermark_payload,
)
from watermark_engine.pdf_pipeline import (
    DEFAULT_DPI,
    DEFAULT_MAX_PAGES,
    DEFAULT_MAX_PAGE_PIXELS,
    DEFAULT_MAX_PDF_BYTES,
    EmbedReport,
    embed_watermark,
    extract_watermark,
)
from watermark_engine.validator import ExtractionStatus, WatermarkExtractionResult

__all__ = [
    "DEFAULT_DPI",
    "DEFAULT_MAX_PAGES",
    "DEFAULT_MAX_PAGE_PIXELS",
    "DEFAULT_MAX_PDF_BYTES",
    "DEFAULT_STRENGTH",
    "EmbedReport",
    "ExtractionStatus",
    "InvalidPDFError",
    "InvalidPayloadError",
    "PAYLOAD_BYTE_LENGTH",
    "PAYLOAD_VERSION",
    "ResourceLimitError",
    "WATERMARK_ID_BYTES",
    "WatermarkAuthenticationError",
    "WatermarkEmbedError",
    "WatermarkError",
    "WatermarkExtractError",
    "WatermarkExtractionResult",
    "WatermarkPayload",
    "create_watermark_payload",
    "embed_watermark",
    "extract_watermark",
    "parse_payload",
    "serialize_payload",
    "validate_watermark_payload",
]
