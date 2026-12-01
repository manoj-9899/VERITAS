"""PyMuPDF PDF rendering, validation, atomic watermark embedding, and extraction."""

from __future__ import annotations

import os
import uuid
from dataclasses import dataclass
from pathlib import Path

import cv2
import numpy as np
import pymupdf

from watermark_engine.dct import (
    DEFAULT_STRENGTH,
    embed_bits_into_image,
    extract_soft_margins_from_image,
)
from watermark_engine.ecc import CODED_BIT_COUNT, decode_payload_bits, encode_payload_bits
from watermark_engine.exceptions import (
    InvalidPDFError,
    ResourceLimitError,
    WatermarkEmbedError,
    WatermarkExtractError,
)
from watermark_engine.payload import (
    WatermarkPayload,
    serialize_payload,
    validate_watermark_payload,
)
from watermark_engine.validator import WatermarkExtractionResult, evaluate_extracted_bytes

DEFAULT_DPI = 150
DEFAULT_MAX_PDF_BYTES = 50 * 1024 * 1024  # 50 MiB
DEFAULT_MAX_PAGES = 100
DEFAULT_MAX_PAGE_PIXELS = 25_000_000  # 25 megapixels per rendered page


@dataclass(frozen=True)
class EmbedReport:
    """Summary returned after embedding a forensic watermark across a PDF."""

    output_path: Path
    pages_processed: int
    dpi: int
    strength: float
    watermark_id_hex: str


def _validate_and_open_pdf(
    pdf_path: Path,
    *,
    max_pdf_bytes: int,
    max_pages: int,
) -> pymupdf.Document:
    target = Path(pdf_path).resolve()
    if not target.is_file():
        raise InvalidPDFError(f"PDF file does not exist: {target.name}")

    file_size = target.stat().st_size
    if file_size == 0:
        raise InvalidPDFError("PDF file is empty.")
    if file_size > max_pdf_bytes:
        raise ResourceLimitError(
            f"PDF size ({file_size} bytes) exceeds limit ({max_pdf_bytes} bytes)."
        )

    with target.open("rb") as handle:
        header = handle.read(5)
    if header != b"%PDF-":
        raise InvalidPDFError("File is not a valid PDF (%PDF- header missing).")

    try:
        doc = pymupdf.open(str(target))
    except Exception as exc:
        raise InvalidPDFError(f"Unable to open PDF document: {exc}") from exc

    if doc.needs_pass:
        doc.close()
        raise InvalidPDFError("Encrypted or password-protected PDFs are not supported.")

    if doc.page_count == 0:
        doc.close()
        raise InvalidPDFError("PDF document contains zero pages.")

    if doc.page_count > max_pages:
        count = doc.page_count
        doc.close()
        raise ResourceLimitError(
            f"PDF page count ({count}) exceeds maximum allowed ({max_pages})."
        )

    return doc


def _pixmap_to_bgr(pix: pymupdf.Pixmap) -> np.ndarray:
    rgb = np.frombuffer(pix.samples, dtype=np.uint8).reshape(pix.height, pix.width, pix.n)
    if pix.n == 3:
        return cv2.cvtColor(rgb, cv2.COLOR_RGB2BGR)
    if pix.n == 1:
        return cv2.cvtColor(rgb, cv2.COLOR_GRAY2BGR)
    return cv2.cvtColor(rgb[:, :, :3], cv2.COLOR_RGB2BGR)


def _render_page_bgr(
    page: pymupdf.Page,
    *,
    dpi: int,
    max_page_pixels: int,
) -> np.ndarray:
    pix = page.get_pixmap(dpi=dpi, colorspace=pymupdf.csRGB, alpha=False)
    total_pixels = pix.width * pix.height
    if total_pixels > max_page_pixels:
        raise ResourceLimitError(
            f"Rendered page ({pix.width}x{pix.height}) exceeds pixel limit ({max_page_pixels})."
        )
    return _pixmap_to_bgr(pix)


def embed_watermark(
    input_pdf: Path | str,
    output_pdf: Path | str,
    payload: WatermarkPayload | bytes,
    *,
    strength: float = DEFAULT_STRENGTH,
    dpi: int = DEFAULT_DPI,
    max_pdf_bytes: int = DEFAULT_MAX_PDF_BYTES,
    max_pages: int = DEFAULT_MAX_PAGES,
    max_page_pixels: int = DEFAULT_MAX_PAGE_PIXELS,
) -> EmbedReport:
    """Embed an invisible session watermark into every page of a PDF and write atomically."""
    in_path = Path(input_pdf).resolve()
    out_path = Path(output_pdf).resolve()

    if in_path == out_path:
        raise WatermarkEmbedError(
            "Output PDF path must be different from input PDF path (never overwrite input)."
        )
    if out_path.suffix.lower() != ".pdf":
        raise WatermarkEmbedError("Output path must have a '.pdf' extension.")
    if dpi <= 0:
        raise WatermarkEmbedError("Rendering DPI must be positive.")

    validated_payload = validate_watermark_payload(payload)
    coded_bits = encode_payload_bits(serialize_payload(validated_payload))

    src_doc = _validate_and_open_pdf(
        in_path, max_pdf_bytes=max_pdf_bytes, max_pages=max_pages
    )
    out_doc = pymupdf.open()
    tmp_path = out_path.parent / f".tmp-{uuid.uuid4().hex}.pdf"

    try:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        pages_processed = 0

        for page in src_doc:
            bgr = _render_page_bgr(page, dpi=dpi, max_page_pixels=max_page_pixels)
            watermarked_bgr = embed_bits_into_image(bgr, coded_bits, strength=strength)

            ok, png_buf = cv2.imencode(".png", watermarked_bgr)
            if not ok:
                raise WatermarkEmbedError("Failed to encode watermarked page raster.")

            rect = page.rect
            new_page = out_doc.new_page(width=rect.width, height=rect.height)
            new_page.insert_image(new_page.rect, stream=png_buf.tobytes(), keep_proportion=False)
            pages_processed += 1

        out_doc.save(str(tmp_path), deflate=True)
        out_doc.close()
        os.replace(tmp_path, out_path)

        return EmbedReport(
            output_path=out_path,
            pages_processed=pages_processed,
            dpi=dpi,
            strength=strength,
            watermark_id_hex=validated_payload.watermark_id_hex,
        )
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise
    finally:
        src_doc.close()
        if not out_doc.is_closed:
            out_doc.close()


def extract_watermark(
    watermarked_pdf: Path | str,
    *,
    auth_key: bytes | None = None,
    require_auth: bool = False,
    dpi: int = DEFAULT_DPI,
    max_pdf_bytes: int = DEFAULT_MAX_PDF_BYTES,
    max_pages: int = DEFAULT_MAX_PAGES,
    max_page_pixels: int = DEFAULT_MAX_PAGE_PIXELS,
) -> WatermarkExtractionResult:
    """Extract and validate an invisible forensic watermark from a PDF document."""
    if dpi <= 0:
        raise WatermarkExtractError("Rendering DPI must be positive.")

    doc = _validate_and_open_pdf(
        Path(watermarked_pdf), max_pdf_bytes=max_pdf_bytes, max_pages=max_pages
    )

    margins_acc = np.zeros(CODED_BIT_COUNT, dtype=np.float64)
    pos_acc = np.zeros(CODED_BIT_COUNT, dtype=np.float64)
    tot_acc = np.zeros(CODED_BIT_COUNT, dtype=np.float64)
    total_blocks_acc = 0
    pages_analyzed = 0

    try:
        for page in doc:
            bgr = _render_page_bgr(page, dpi=dpi, max_page_pixels=max_page_pixels)
            margins, pos_votes, tot_votes, page_blocks = extract_soft_margins_from_image(
                bgr, CODED_BIT_COUNT
            )
            margins_acc += margins
            pos_acc += pos_votes
            tot_acc += tot_votes
            total_blocks_acc += page_blocks
            pages_analyzed += 1
    finally:
        doc.close()

    total_votes = float(np.sum(tot_acc))
    if total_votes == 0.0 or total_blocks_acc == 0:
        return WatermarkExtractionResult(
            status="NOT_FOUND",
            payload=None,
            watermark_id_hex=None,
            authenticated=False,
            confidence=0.0,
            bit_agreement_ratio=0.0,
            ecc_corrected_bits=0,
            pages_analyzed=pages_analyzed,
            message="No non-zero DCT differential signal found in document.",
        )

    signal_coverage = total_votes / float(total_blocks_acc)
    candidate_bits = (margins_acc >= 0.0).astype(np.uint8)
    agree_per_slot = np.where(candidate_bits == 1, pos_acc, tot_acc - pos_acc)
    bit_agreement_ratio = float(np.sum(agree_per_slot) / total_votes)

    decoded_bytes, ecc_corrected = decode_payload_bits(candidate_bits)
    return evaluate_extracted_bytes(
        decoded_bytes,
        ecc_corrected_bits=ecc_corrected,
        bit_agreement_ratio=bit_agreement_ratio,
        signal_coverage=signal_coverage,
        pages_analyzed=pages_analyzed,
        auth_key=auth_key,
        require_auth=require_auth,
    )
