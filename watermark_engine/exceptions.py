"""Typed exceptions for the VERITAS forensic PDF watermarking engine."""


class WatermarkError(Exception):
    """Base exception for all forensic watermarking errors."""


class InvalidPayloadError(WatermarkError):
    """Raised when a watermark payload is malformed, truncated, or fails checksum."""


class UnsupportedWatermarkVersionError(InvalidPayloadError):
    """Raised when a watermark payload carries an unsupported format version."""


class WatermarkAuthenticationError(WatermarkError):
    """Raised when HMAC-SHA256 authentication of a watermark payload fails."""


class InvalidPDFError(WatermarkError):
    """Raised when an input PDF is missing, empty, malformed, or password-protected."""


class ResourceLimitError(WatermarkError):
    """Raised when PDF file size, page count, or rendered pixel dimensions exceed limits."""


class WatermarkEmbedError(WatermarkError):
    """Raised when embedding a forensic watermark fails."""


class WatermarkExtractError(WatermarkError):
    """Raised when extracting a forensic watermark encounters an internal failure."""
