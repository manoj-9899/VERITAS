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
    build_watermark_overlay_rgba,
    embed_bits_into_image,
    extract_soft_margins_from_image,
    extract_soft_margins_with_geometric_recovery,
)
from watermark_engine.ecc import (
    CODED_BIT_COUNT,
    CODED_BIT_COUNT_V1,
    decode_payload_bits,
    encode_payload_bits,
)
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

    output_path: Path | None
    pages_processed: int
    dpi: int
    strength: float
    watermark_id_hex: str
    payload_version: int
    preserved_vector_pages: int = 0
    raster_fallback_pages: int = 0


def _validate_opened_doc(
    doc: pymupdf.Document,
    *,
    max_pages: int,
) -> pymupdf.Document:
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


def _validate_and_open_pdf_file(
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

    return _validate_opened_doc(doc, max_pages=max_pages)


def _validate_and_open_pdf_bytes(
    pdf_bytes: bytes,
    *,
    max_pdf_bytes: int,
    max_pages: int,
) -> pymupdf.Document:
    if not isinstance(pdf_bytes, (bytes, bytearray)) or len(pdf_bytes) == 0:
        raise InvalidPDFError("PDF byte payload is empty.")
    raw = bytes(pdf_bytes)
    if len(raw) > max_pdf_bytes:
        raise ResourceLimitError(
            f"PDF size ({len(raw)} bytes) exceeds limit ({max_pdf_bytes} bytes)."
        )
    if not raw.startswith(b"%PDF-"):
        raise InvalidPDFError("Byte payload is not a valid PDF (%PDF- header missing).")

    try:
        doc = pymupdf.open(stream=raw, filetype="pdf")
    except Exception as exc:
        raise InvalidPDFError(f"Unable to open PDF byte stream: {exc}") from exc

    return _validate_opened_doc(doc, max_pages=max_pages)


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


def _page_overlay_agreement(
    page: pymupdf.Page,
    coded_bits: np.ndarray,
    *,
    dpi: int,
    max_page_pixels: int,
    carrier_auth_key: bytes | None,
) -> float:
    verify_bgr = _render_page_bgr(page, dpi=dpi, max_page_pixels=max_page_pixels)
    margins, _, _, _ = extract_soft_margins_from_image(
        verify_bgr, coded_bits.size, auth_key=carrier_auth_key
    )
    decoded_bits = (margins >= 0.0).astype(np.uint8)
    return float(np.mean(decoded_bits == coded_bits))


def _embed_into_new_doc(
    src_doc: pymupdf.Document,
    validated_payload: WatermarkPayload,
    *,
    strength: float,
    dpi: int,
    max_page_pixels: int,
    preserve_vectors: bool = True,
    carrier_auth_key: bytes | None = None,
) -> tuple[pymupdf.Document, int, int, int]:
    coded_bits = encode_payload_bits(serialize_payload(validated_payload))
    out_doc = pymupdf.open()
    pages_processed = 0
    preserved_vector_pages = 0
    raster_fallback_pages = 0

    try:
        if preserve_vectors:
            out_doc.insert_pdf(src_doc)
            for idx in range(out_doc.page_count):
                page = out_doc[idx]
                bgr = _render_page_bgr(page, dpi=dpi, max_page_pixels=max_page_pixels)
                overlay_applied = False
                try:
                    rgba_overlay = build_watermark_overlay_rgba(
                        bgr,
                        coded_bits,
                        strength=strength,
                        auth_key=carrier_auth_key,
                    )
                    ok, overlay_buf = cv2.imencode(".png", rgba_overlay)
                    if ok:
                        page.wrap_contents()
                        page.insert_image(
                            page.rect,
                            stream=overlay_buf.tobytes(),
                            keep_proportion=False,
                            overlay=True,
                        )
                        agree = _page_overlay_agreement(
                            page,
                            coded_bits,
                            dpi=dpi,
                            max_page_pixels=max_page_pixels,
                            carrier_auth_key=carrier_auth_key,
                        )
                        if agree >= 0.90:
                            overlay_applied = True
                except WatermarkEmbedError:
                    raise
                except Exception:
                    overlay_applied = False

                if overlay_applied:
                    preserved_vector_pages += 1
                else:
                    # Explicit fallback to full-page raster replacement if overlay cannot embed cleanly
                    watermarked_bgr = embed_bits_into_image(
                        bgr,
                        coded_bits,
                        strength=strength,
                        auth_key=carrier_auth_key,
                    )
                    ok, png_buf = cv2.imencode(".png", watermarked_bgr)
                    if not ok:
                        raise WatermarkEmbedError("Failed to encode watermarked page raster.")
                    rect = page.rect
                    out_doc.delete_page(idx)
                    fallback_page = out_doc.new_page(pno=idx, width=rect.width, height=rect.height)
                    fallback_page.insert_image(
                        fallback_page.rect, stream=png_buf.tobytes(), keep_proportion=False
                    )
                    raster_fallback_pages += 1
                pages_processed += 1
        else:
            for page in src_doc:
                bgr = _render_page_bgr(page, dpi=dpi, max_page_pixels=max_page_pixels)
                watermarked_bgr = embed_bits_into_image(
                    bgr,
                    coded_bits,
                    strength=strength,
                    auth_key=carrier_auth_key,
                )
                ok, png_buf = cv2.imencode(".png", watermarked_bgr)
                if not ok:
                    raise WatermarkEmbedError("Failed to encode watermarked page raster.")
                rect = page.rect
                new_page = out_doc.new_page(width=rect.width, height=rect.height)
                new_page.insert_image(
                    new_page.rect, stream=png_buf.tobytes(), keep_proportion=False
                )
                raster_fallback_pages += 1
                pages_processed += 1

        return out_doc, pages_processed, preserved_vector_pages, raster_fallback_pages
    except Exception:
        if not out_doc.is_closed:
            out_doc.close()
        raise


def embed_watermark_bytes(
    pdf_bytes: bytes,
    payload: WatermarkPayload | bytes,
    *,
    strength: float = DEFAULT_STRENGTH,
    dpi: int = DEFAULT_DPI,
    max_pdf_bytes: int = DEFAULT_MAX_PDF_BYTES,
    max_pages: int = DEFAULT_MAX_PAGES,
    max_page_pixels: int = DEFAULT_MAX_PAGE_PIXELS,
    preserve_vectors: bool = True,
    carrier_auth_key: bytes | None = None,
) -> tuple[bytes, EmbedReport]:
    """Embed an invisible forensic watermark into in-memory PDF bytes (never writes disk)."""
    if dpi <= 0:
        raise WatermarkEmbedError("Rendering DPI must be positive.")

    validated_payload = validate_watermark_payload(payload)
    src_doc = _validate_and_open_pdf_bytes(
        pdf_bytes, max_pdf_bytes=max_pdf_bytes, max_pages=max_pages
    )
    out_doc: pymupdf.Document | None = None
    try:
        (
            out_doc,
            pages_processed,
            preserved_vector_pages,
            raster_fallback_pages,
        ) = _embed_into_new_doc(
            src_doc,
            validated_payload,
            strength=strength,
            dpi=dpi,
            max_page_pixels=max_page_pixels,
            preserve_vectors=preserve_vectors,
            carrier_auth_key=carrier_auth_key,
        )
        out_bytes = out_doc.tobytes(deflate=True)
        return out_bytes, EmbedReport(
            output_path=None,
            pages_processed=pages_processed,
            dpi=dpi,
            strength=strength,
            watermark_id_hex=validated_payload.watermark_id_hex,
            payload_version=validated_payload.version,
            preserved_vector_pages=preserved_vector_pages,
            raster_fallback_pages=raster_fallback_pages,
        )
    finally:
        src_doc.close()
        if out_doc is not None and not out_doc.is_closed:
            out_doc.close()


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
    preserve_vectors: bool = True,
    carrier_auth_key: bytes | None = None,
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
    src_doc = _validate_and_open_pdf_file(
        in_path, max_pdf_bytes=max_pdf_bytes, max_pages=max_pages
    )
    out_doc: pymupdf.Document | None = None
    tmp_path = out_path.parent / f".tmp-{uuid.uuid4().hex}.pdf"

    try:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        (
            out_doc,
            pages_processed,
            preserved_vector_pages,
            raster_fallback_pages,
        ) = _embed_into_new_doc(
            src_doc,
            validated_payload,
            strength=strength,
            dpi=dpi,
            max_page_pixels=max_page_pixels,
            preserve_vectors=preserve_vectors,
            carrier_auth_key=carrier_auth_key,
        )
        out_doc.save(str(tmp_path), deflate=True)
        out_doc.close()
        os.replace(tmp_path, out_path)

        return EmbedReport(
            output_path=out_path,
            pages_processed=pages_processed,
            dpi=dpi,
            strength=strength,
            watermark_id_hex=validated_payload.watermark_id_hex,
            payload_version=validated_payload.version,
            preserved_vector_pages=preserved_vector_pages,
            raster_fallback_pages=raster_fallback_pages,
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
        if out_doc is not None and not out_doc.is_closed:
            out_doc.close()


def _evaluate_margins_bundle(
    margins_acc: np.ndarray,
    pos_acc: np.ndarray,
    tot_acc: np.ndarray,
    total_blocks_acc: int,
    *,
    pages_analyzed: int,
    auth_key: bytes | None,
    require_auth: bool,
) -> WatermarkExtractionResult:
    total_votes = float(np.sum(tot_acc))
    if total_votes == 0.0 or total_blocks_acc == 0:
        return WatermarkExtractionResult(
            status="NOT_FOUND",
            payload=None,
            watermark_id_hex=None,
            payload_version=None,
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


def _extract_from_rendered_pages(
    pages_bgr: list[np.ndarray],
    *,
    coded_bit_count: int,
    auth_key: bytes | None,
    require_auth: bool,
    carrier_auth_key: bytes | None = None,
    legacy_linear: bool = False,
    geometric_recovery: bool = False,
) -> WatermarkExtractionResult:
    margins_acc = np.zeros(coded_bit_count, dtype=np.float64)
    pos_acc = np.zeros(coded_bit_count, dtype=np.float64)
    tot_acc = np.zeros(coded_bit_count, dtype=np.float64)
    total_blocks_acc = 0

    def _accept_candidate(m: np.ndarray, p: np.ndarray, t: np.ndarray, n_blk: int) -> bool:
        ev = _evaluate_margins_bundle(
            m,
            p,
            t,
            n_blk,
            pages_analyzed=1,
            auth_key=auth_key,
            require_auth=require_auth,
        )
        return ev.status in ("EXTRACTED", "AUTH_FAILED", "UNSUPPORTED_VERSION")

    for bgr in pages_bgr:
        if geometric_recovery:
            margins, pos_votes, tot_votes, page_blocks, _ = (
                extract_soft_margins_with_geometric_recovery(
                    bgr,
                    coded_bit_count,
                    auth_key=carrier_auth_key,
                    candidate_accept_fn=_accept_candidate,
                )
            )
        else:
            margins, pos_votes, tot_votes, page_blocks = extract_soft_margins_from_image(
                bgr,
                coded_bit_count,
                auth_key=carrier_auth_key,
                legacy_linear=legacy_linear,
            )
        margins_acc += margins
        pos_acc += pos_votes
        tot_acc += tot_votes
        total_blocks_acc += page_blocks

    return _evaluate_margins_bundle(
        margins_acc,
        pos_acc,
        tot_acc,
        total_blocks_acc,
        pages_analyzed=len(pages_bgr),
        auth_key=auth_key,
        require_auth=require_auth,
    )


def _extract_from_doc(
    doc: pymupdf.Document,
    *,
    auth_key: bytes | None,
    require_auth: bool,
    dpi: int,
    max_page_pixels: int,
    allow_legacy_v1: bool,
    carrier_auth_key: bytes | None = None,
) -> WatermarkExtractionResult:
    pages_bgr: list[np.ndarray] = []
    try:
        for page in doc:
            pages_bgr.append(
                _render_page_bgr(page, dpi=dpi, max_page_pixels=max_page_pixels)
            )
    finally:
        doc.close()

    # 1. Fast path: current v2 (560-bit) 2D-tiled format without geometric warp
    v2_result = _extract_from_rendered_pages(
        pages_bgr,
        coded_bit_count=CODED_BIT_COUNT,
        auth_key=auth_key,
        require_auth=require_auth,
        carrier_auth_key=carrier_auth_key,
        legacy_linear=False,
        geometric_recovery=False,
    )
    if v2_result.status in ("EXTRACTED", "AUTH_FAILED", "UNSUPPORTED_VERSION"):
        return v2_result

    # 2. Geometric synchronization recovery (crop offset, quadrant rotation, minor skew, scaling)
    v2_geom = _extract_from_rendered_pages(
        pages_bgr,
        coded_bit_count=CODED_BIT_COUNT,
        auth_key=auth_key,
        require_auth=require_auth,
        carrier_auth_key=carrier_auth_key,
        legacy_linear=False,
        geometric_recovery=True,
    )
    if v2_geom.status in ("EXTRACTED", "AUTH_FAILED", "UNSUPPORTED_VERSION"):
        return v2_geom

    # 3. Legacy 1D linear layout compatibility (v2 560-bit & legacy v1 448-bit)
    if carrier_auth_key is None:
        v2_legacy = _extract_from_rendered_pages(
            pages_bgr,
            coded_bit_count=CODED_BIT_COUNT,
            auth_key=auth_key,
            require_auth=require_auth,
            legacy_linear=True,
        )
        if v2_legacy.status in ("EXTRACTED", "AUTH_FAILED", "UNSUPPORTED_VERSION"):
            return v2_legacy

    if allow_legacy_v1:
        v1_passes = (
            ((False, False), (True, False), (False, True))
            if v2_geom.status == "CORRUPTED"
            else ((False, False), (False, True))
        )
        for use_geom, use_legacy in v1_passes:
            if use_legacy and carrier_auth_key is not None:
                continue
            v1_result = _extract_from_rendered_pages(
                pages_bgr,
                coded_bit_count=CODED_BIT_COUNT_V1,
                auth_key=auth_key,
                require_auth=require_auth,
                carrier_auth_key=carrier_auth_key,
                legacy_linear=use_legacy,
                geometric_recovery=use_geom,
            )
            if v1_result.status in ("EXTRACTED", "AUTH_FAILED", "UNSUPPORTED_VERSION"):
                return v1_result

    if v2_geom.status == "CORRUPTED":
        return v2_geom
    return v2_result


def extract_watermark_bytes(
    pdf_bytes: bytes,
    *,
    auth_key: bytes | None = None,
    require_auth: bool = False,
    dpi: int = DEFAULT_DPI,
    max_pdf_bytes: int = DEFAULT_MAX_PDF_BYTES,
    max_pages: int = DEFAULT_MAX_PAGES,
    max_page_pixels: int = DEFAULT_MAX_PAGE_PIXELS,
    allow_legacy_v1: bool = True,
    carrier_auth_key: bytes | None = None,
) -> WatermarkExtractionResult:
    """Extract and validate a forensic watermark from in-memory PDF bytes."""
    if dpi <= 0:
        raise WatermarkExtractError("Rendering DPI must be positive.")

    doc = _validate_and_open_pdf_bytes(
        pdf_bytes, max_pdf_bytes=max_pdf_bytes, max_pages=max_pages
    )
    return _extract_from_doc(
        doc,
        auth_key=auth_key,
        require_auth=require_auth,
        dpi=dpi,
        max_page_pixels=max_page_pixels,
        allow_legacy_v1=allow_legacy_v1,
        carrier_auth_key=carrier_auth_key,
    )


def extract_watermark(
    watermarked_pdf: Path | str,
    *,
    auth_key: bytes | None = None,
    require_auth: bool = False,
    dpi: int = DEFAULT_DPI,
    max_pdf_bytes: int = DEFAULT_MAX_PDF_BYTES,
    max_pages: int = DEFAULT_MAX_PAGES,
    max_page_pixels: int = DEFAULT_MAX_PAGE_PIXELS,
    allow_legacy_v1: bool = True,
    carrier_auth_key: bytes | None = None,
) -> WatermarkExtractionResult:
    """Extract and validate an invisible forensic watermark from a PDF file."""
    if dpi <= 0:
        raise WatermarkExtractError("Rendering DPI must be positive.")

    doc = _validate_and_open_pdf_file(
        Path(watermarked_pdf), max_pdf_bytes=max_pdf_bytes, max_pages=max_pages
    )
    return _extract_from_doc(
        doc,
        auth_key=auth_key,
        require_auth=require_auth,
        dpi=dpi,
        max_page_pixels=max_page_pixels,
        allow_legacy_v1=allow_legacy_v1,
        carrier_auth_key=carrier_auth_key,
    )
