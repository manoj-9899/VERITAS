"""Comprehensive tests for VERITAS forensic PDF watermarking and robustness."""

from __future__ import annotations

import secrets
from pathlib import Path

import cv2
import numpy as np
import pymupdf
import pytest

import watermark_engine.pdf_pipeline as pdf_pipeline_module
from watermark_engine import (
    HMAC_TAG_BYTES,
    InvalidPDFError,
    InvalidPayloadError,
    PAYLOAD_BYTE_LENGTH,
    PAYLOAD_BYTE_LENGTH_V1,
    PAYLOAD_VERSION,
    PAYLOAD_VERSION_V1,
    ResourceLimitError,
    UnsupportedWatermarkVersionError,
    WatermarkAuthenticationError,
    WatermarkEmbedError,
    create_watermark_payload,
    embed_watermark,
    embed_watermark_bytes,
    extract_watermark,
    extract_watermark_bytes,
    parse_payload,
    serialize_payload,
    validate_watermark_payload,
)
from watermark_engine.ecc import (
    CODED_BIT_COUNT,
    CODED_BIT_COUNT_V1,
    decode_payload_bits,
    encode_payload_bits,
)


def _make_sample_pdf(
    path: Path,
    *,
    pages: list[tuple[float, float, str]] | None = None,
) -> Path:
    """Create a synthetic PDF fixture with text and vector shapes."""
    specs = pages or [(612.0, 792.0, "VERITAS Synthetic Audit Document — Page 1")]
    doc = pymupdf.open()
    for width, height, label in specs:
        page = doc.new_page(width=width, height=height)
        page.insert_text((72, 96), label, fontsize=16)
        page.insert_text(
            (72, 136),
            "Confidential Engineering Prototype Fixture (Synthetic Test Content)",
            fontsize=11,
        )
        page.draw_rect(pymupdf.Rect(72, 180, width - 72, height - 120), color=(0.1, 0.2, 0.4), width=1.5)
    doc.save(str(path))
    doc.close()
    return path


def _flip_byte(data: bytes, index: int = 0) -> bytes:
    buf = bytearray(data)
    buf[index] ^= 0x01
    return bytes(buf)


def _rasterize_and_reexport_pdf(
    src_pdf: Path,
    dst_pdf: Path,
    *,
    dpi: int = 150,
    jpeg_quality: int | None = None,
    scale_factor: float = 1.0,
) -> Path:
    """Simulate real-world PDF re-export, JPEG compression, or slight raster scaling."""
    src = pymupdf.open(str(src_pdf))
    dst = pymupdf.open()
    try:
        for page in src:
            pix = page.get_pixmap(dpi=dpi, colorspace=pymupdf.csRGB, alpha=False)
            rgb = np.frombuffer(pix.samples, dtype=np.uint8).reshape(
                pix.height, pix.width, 3
            )
            bgr = cv2.cvtColor(rgb, cv2.COLOR_RGB2BGR)

            if scale_factor != 1.0:
                new_w = max(8, int(round(bgr.shape[1] * scale_factor)))
                new_h = max(8, int(round(bgr.shape[0] * scale_factor)))
                bgr = cv2.resize(bgr, (new_w, new_h), interpolation=cv2.INTER_LINEAR)

            if jpeg_quality is not None:
                ok, buf = cv2.imencode(
                    ".jpg", bgr, [cv2.IMWRITE_JPEG_QUALITY, jpeg_quality]
                )
            else:
                ok, buf = cv2.imencode(".png", bgr)
            assert ok

            new_page = dst.new_page(width=page.rect.width, height=page.rect.height)
            new_page.insert_image(new_page.rect, stream=buf.tobytes(), keep_proportion=False)

        dst.save(str(dst_pdf), deflate=True)
        return dst_pdf
    finally:
        src.close()
        dst.close()


# --- Payload, ECC & HMAC tests ---


def test_payload_creation_uniqueness_and_roundtrip() -> None:
    auth_key = secrets.token_bytes(32)
    seen_ids: set[str] = set()
    for _ in range(250):
        p = create_watermark_payload(auth_key=auth_key)
        assert p.watermark_id_hex not in seen_ids
        seen_ids.add(p.watermark_id_hex)
        assert repr(auth_key) not in repr(p)

    payload = create_watermark_payload(auth_key=auth_key)
    raw = serialize_payload(payload)
    assert len(raw) == PAYLOAD_BYTE_LENGTH == 40
    assert payload.version == PAYLOAD_VERSION == 2
    assert len(payload.hmac_tag) == HMAC_TAG_BYTES == 16

    parsed = parse_payload(raw)
    assert parsed == payload
    validated = validate_watermark_payload(raw, auth_key=auth_key)
    assert validated.watermark_id == payload.watermark_id

    # Version-aware legacy v1 (32-byte) payload roundtrip
    v1_payload = create_watermark_payload(auth_key=auth_key, version=PAYLOAD_VERSION_V1)
    v1_raw = serialize_payload(v1_payload)
    assert len(v1_raw) == PAYLOAD_BYTE_LENGTH_V1 == 32
    assert parse_payload(v1_raw) == v1_payload
    assert validate_watermark_payload(v1_raw, auth_key=auth_key) == v1_payload

    # Unsupported version rejected explicitly
    bad_ver = bytearray(raw)
    bad_ver[2] = 99
    with pytest.raises(UnsupportedWatermarkVersionError):
        parse_payload(bytes(bad_ver))

    # Unkeyed payload roundtrip
    unkeyed = create_watermark_payload()
    assert unkeyed.authenticated is False
    assert parse_payload(serialize_payload(unkeyed)) == unkeyed


def test_invalid_payload_and_hmac_failures() -> None:
    auth_key = secrets.token_bytes(32)
    wrong_key = secrets.token_bytes(32)
    payload = create_watermark_payload(auth_key=auth_key)
    raw = serialize_payload(payload)

    with pytest.raises(InvalidPayloadError):
        parse_payload(b"too-short")
    with pytest.raises(InvalidPayloadError):
        parse_payload(b"XX" + raw[2:])  # Bad magic
    with pytest.raises(InvalidPayloadError):
        parse_payload(_flip_byte(raw, 10))  # CRC mismatch
    with pytest.raises(InvalidPayloadError):
        create_watermark_payload(auth_key=b"short")

    with pytest.raises(WatermarkAuthenticationError):
        validate_watermark_payload(raw, auth_key=wrong_key)

    unkeyed = create_watermark_payload()
    with pytest.raises(WatermarkAuthenticationError):
        validate_watermark_payload(unkeyed, auth_key=auth_key)
    with pytest.raises(WatermarkAuthenticationError):
        validate_watermark_payload(unkeyed, require_auth=True)


def test_ecc_hamming_interleaver_corrects_burst_and_single_bit_errors() -> None:
    payload = create_watermark_payload(auth_key=secrets.token_bytes(32))
    raw = serialize_payload(payload)
    coded = encode_payload_bits(raw)
    assert coded.size == CODED_BIT_COUNT == 560

    # Flip 1 bit inside every 80-bit interleaved stride (80 distinct codewords)
    noisy = coded.copy()
    for cw_idx in range(80):
        noisy[cw_idx] ^= 1

    recovered, corrected = decode_payload_bits(noisy)
    assert corrected == 80
    assert recovered == raw

    # Legacy v1 (448-bit) ECC compatibility
    v1_raw = serialize_payload(create_watermark_payload(version=PAYLOAD_VERSION_V1))
    v1_coded = encode_payload_bits(v1_raw)
    assert v1_coded.size == CODED_BIT_COUNT_V1 == 448
    assert decode_payload_bits(v1_coded)[0] == v1_raw


# --- PDF Embed, Extract, Metadata & Safety tests ---


def test_embed_and_extract_single_and_multipage_pdf_preserves_dimensions(
    tmp_path: Path,
) -> None:
    auth_key = secrets.token_bytes(32)
    in_pdf = _make_sample_pdf(
        tmp_path / "input.pdf",
        pages=[
            (612.0, 792.0, "Page 1 Portrait"),
            (792.0, 612.0, "Page 2 Landscape"),
            (595.0, 842.0, "Page 3 A4"),
        ],
    )
    out_pdf = tmp_path / "watermarked.pdf"
    payload = create_watermark_payload(auth_key=auth_key)

    report = embed_watermark(in_pdf, out_pdf, payload)
    assert report.pages_processed == 3
    assert report.preserved_vector_pages == 3
    assert report.raster_fallback_pages == 0
    assert out_pdf.is_file()
    assert [p.name for p in tmp_path.iterdir() if p.name.startswith(".tmp-")] == []

    # Verify page count, dimensions, orientation, preserved selectable text & vector graphics, and zero ID leakage
    src_doc = pymupdf.open(str(in_pdf))
    wm_doc = pymupdf.open(str(out_pdf))
    try:
        assert wm_doc.page_count == src_doc.page_count == 3
        assert payload.watermark_id_hex not in str(wm_doc.metadata)
        for idx in range(3):
            assert abs(wm_doc[idx].rect.width - src_doc[idx].rect.width) < 0.01
            assert abs(wm_doc[idx].rect.height - src_doc[idx].rect.height) < 0.01
            assert wm_doc[idx].get_text() == src_doc[idx].get_text()
            assert payload.watermark_id_hex not in wm_doc[idx].get_text()
            assert len(wm_doc[idx].get_drawings()) >= len(src_doc[idx].get_drawings())
            assert list(wm_doc[idx].annots() or []) == []
        assert "Page 1 Portrait" in wm_doc[0].get_text()
    finally:
        src_doc.close()
        wm_doc.close()

    # Visual imperceptibility check (PSNR >= 38 dB on rendered pages)
    src_doc = pymupdf.open(str(in_pdf))
    wm_doc = pymupdf.open(str(out_pdf))
    try:
        p0_src = np.frombuffer(
            src_doc[0].get_pixmap(dpi=150, alpha=False).samples, dtype=np.uint8
        ).astype(np.float64)
        p0_wm = np.frombuffer(
            wm_doc[0].get_pixmap(dpi=150, alpha=False).samples, dtype=np.uint8
        ).astype(np.float64)
        mse = np.mean((p0_src - p0_wm) ** 2)
        psnr = 10.0 * np.log10((255.0**2) / mse) if mse > 0 else 99.0
        assert psnr >= 38.0
    finally:
        src_doc.close()
        wm_doc.close()

    # Extract with valid key
    res = extract_watermark(out_pdf, auth_key=auth_key)
    assert res.status == "EXTRACTED"
    assert res.authenticated is True
    assert res.watermark_id_hex == payload.watermark_id_hex
    assert res.pages_analyzed == 3
    assert res.bit_agreement_ratio >= 0.95

    # Wrong authentication key must return AUTH_FAILED
    wrong_res = extract_watermark(out_pdf, auth_key=secrets.token_bytes(32))
    assert wrong_res.status == "AUTH_FAILED"
    assert wrong_res.authenticated is False
    assert wrong_res.payload is None


def test_watermark_free_pdf_and_corrupted_watermark_handling(tmp_path: Path) -> None:
    clean_pdf = _make_sample_pdf(tmp_path / "clean.pdf")
    clean_res = extract_watermark(clean_pdf)
    assert clean_res.status == "NOT_FOUND"
    assert clean_res.payload is None
    assert clean_res.watermark_id_hex is None

    # Heavily corrupt a watermarked PDF page by zeroing/replacing pixels with noise
    auth_key = secrets.token_bytes(32)
    wm_pdf = tmp_path / "wm.pdf"
    payload = create_watermark_payload(auth_key=auth_key)
    embed_watermark(clean_pdf, wm_pdf, payload)

    corrupted_pdf = tmp_path / "heavily_corrupted.pdf"
    doc = pymupdf.open(str(wm_pdf))
    out = pymupdf.open()
    rng = np.random.default_rng(42)
    try:
        page = doc[0]
        pix = page.get_pixmap(dpi=150, colorspace=pymupdf.csRGB, alpha=False)
        noisy = rng.integers(0, 256, size=(pix.height, pix.width, 3), dtype=np.uint8)
        ok, buf = cv2.imencode(".png", noisy)
        assert ok
        np_page = out.new_page(width=page.rect.width, height=page.rect.height)
        np_page.insert_image(np_page.rect, stream=buf.tobytes(), keep_proportion=False)
        out.save(str(corrupted_pdf))
    finally:
        doc.close()
        out.close()

    bad_res = extract_watermark(corrupted_pdf, auth_key=auth_key)
    assert bad_res.status in ("NOT_FOUND", "CORRUPTED")
    assert bad_res.payload is None


def test_pdf_validation_overwrite_guard_and_resource_limits(tmp_path: Path) -> None:
    auth_key = secrets.token_bytes(32)
    payload = create_watermark_payload(auth_key=auth_key)
    valid_pdf = _make_sample_pdf(tmp_path / "valid.pdf")

    # Refuse overwriting input file
    with pytest.raises(WatermarkEmbedError):
        embed_watermark(valid_pdf, valid_pdf, payload)

    # Missing, empty, malformed, encrypted PDFs
    with pytest.raises(InvalidPDFError):
        extract_watermark(tmp_path / "missing.pdf")

    empty_pdf = tmp_path / "empty.pdf"
    empty_pdf.write_bytes(b"")
    with pytest.raises(InvalidPDFError):
        extract_watermark(empty_pdf)

    not_pdf = tmp_path / "not.pdf"
    not_pdf.write_bytes(b"not a pdf file")
    with pytest.raises(InvalidPDFError):
        extract_watermark(not_pdf)

    enc_pdf = tmp_path / "encrypted.pdf"
    doc = pymupdf.open(str(valid_pdf))
    doc.save(
        str(enc_pdf),
        encryption=pymupdf.PDF_ENCRYPT_AES_256,
        user_pw="secret",
        owner_pw="owner",
    )
    doc.close()
    with pytest.raises(InvalidPDFError):
        extract_watermark(enc_pdf)

    # Resource limits: file size, page count, rendered pixels
    with pytest.raises(ResourceLimitError):
        embed_watermark(valid_pdf, tmp_path / "out1.pdf", payload, max_pdf_bytes=100)

    two_page_pdf = _make_sample_pdf(
        tmp_path / "two_page.pdf",
        pages=[(612.0, 792.0, "P1"), (612.0, 792.0, "P2")],
    )
    with pytest.raises(ResourceLimitError):
        embed_watermark(two_page_pdf, tmp_path / "out2.pdf", payload, max_pages=1)

    with pytest.raises(ResourceLimitError):
        embed_watermark(valid_pdf, tmp_path / "out3.pdf", payload, max_page_pixels=10_000)


# --- Controlled Robustness Tests ---


def test_robustness_jpeg_compression_raster_reexport_and_resizing(
    tmp_path: Path,
) -> None:
    auth_key = secrets.token_bytes(32)
    in_pdf = _make_sample_pdf(
        tmp_path / "src.pdf",
        pages=[
            (612.0, 792.0, "Robustness Page 1"),
            (612.0, 792.0, "Robustness Page 2"),
        ],
    )
    wm_pdf = tmp_path / "wm.pdf"
    payload = create_watermark_payload(auth_key=auth_key)
    embed_watermark(in_pdf, wm_pdf, payload)

    # 1. Moderate JPEG compression (Q=85 and Q=75)
    for quality in (85, 75):
        jpg_pdf = _rasterize_and_reexport_pdf(
            wm_pdf, tmp_path / f"reexport_q{quality}.pdf", dpi=150, jpeg_quality=quality
        )
        res = extract_watermark(jpg_pdf, auth_key=auth_key)
        assert res.status == "EXTRACTED", f"Failed JPEG Q={quality}: {res}"
        assert res.watermark_id_hex == payload.watermark_id_hex

    # 2. Moderate PDF rasterization / re-export at 200 DPI (mapped back to page rect)
    reexp_pdf = _rasterize_and_reexport_pdf(
        wm_pdf, tmp_path / "reexport_200dpi.pdf", dpi=200, jpeg_quality=None
    )
    res_reexp = extract_watermark(reexp_pdf, auth_key=auth_key)
    assert res_reexp.status == "EXTRACTED", f"Failed 200 DPI re-export: {res_reexp}"
    assert res_reexp.watermark_id_hex == payload.watermark_id_hex

    # 3. Small image resizing (95% and 105% raster resize inside page bounds)
    for scale in (0.95, 1.05):
        scaled_pdf = _rasterize_and_reexport_pdf(
            wm_pdf,
            tmp_path / f"scaled_{scale}.pdf",
            dpi=150,
            jpeg_quality=None,
            scale_factor=scale,
        )
        res_scaled = extract_watermark(scaled_pdf, auth_key=auth_key)
        assert res_scaled.status == "EXTRACTED", f"Failed scale={scale}: {res_scaled}"
        assert res_scaled.watermark_id_hex == payload.watermark_id_hex


def test_geometric_resilience_cropping_rotation_scaling_and_distortion_limits(
    tmp_path: Path,
) -> None:
    """Verify crop alignment, quadrant/skew rotation, pixel scale normalization, and limits."""
    auth_key = secrets.token_bytes(32)
    in_pdf = _make_sample_pdf(
        tmp_path / "geom_src.pdf",
        pages=[(612.0, 792.0, "Geometric Resilience Page 1")],
    )
    wm_pdf = tmp_path / "geom_wm.pdf"
    payload = create_watermark_payload(auth_key=auth_key)
    embed_watermark(in_pdf, wm_pdf, payload)

    src_doc = pymupdf.open(str(wm_pdf))
    try:
        pix = src_doc[0].get_pixmap(dpi=150, colorspace=pymupdf.csRGB, alpha=False)
        wm_bgr = cv2.cvtColor(
            np.frombuffer(pix.samples, dtype=np.uint8).reshape(pix.height, pix.width, 3),
            cv2.COLOR_RGB2BGR,
        )
        orig_w, orig_h = src_doc[0].rect.width, src_doc[0].rect.height
    finally:
        src_doc.close()

    def _pdf_from_bgr(img: np.ndarray, page_w: float, page_h: float) -> bytes:
        ok, buf = cv2.imencode(".png", img)
        assert ok
        d = pymupdf.open()
        p = d.new_page(width=page_w, height=page_h)
        p.insert_image(p.rect, stream=buf.tobytes(), keep_proportion=False)
        raw = d.tobytes(deflate=True)
        d.close()
        return raw

    # 1. Arbitrary non-8-aligned edge crop (37px top, 53px left, 41px right, 29px bottom)
    cropped_bgr = wm_bgr[37:-29, 53:-41]
    crop_pdf_bytes = _pdf_from_bgr(
        cropped_bgr,
        cropped_bgr.shape[1] * 72.0 / 150.0,
        cropped_bgr.shape[0] * 72.0 / 150.0,
    )
    crop_res = extract_watermark_bytes(crop_pdf_bytes, auth_key=auth_key)
    assert crop_res.status == "EXTRACTED", crop_res
    assert crop_res.watermark_id_hex == payload.watermark_id_hex

    # 2. Quadrant 90-degree rotation and mild +2.0 degree skew
    rot90_bgr = cv2.rotate(wm_bgr, cv2.ROTATE_90_CLOCKWISE)
    rot90_bytes = _pdf_from_bgr(rot90_bgr, orig_h, orig_w)
    rot90_res = extract_watermark_bytes(rot90_bytes, auth_key=auth_key)
    assert rot90_res.status == "EXTRACTED", rot90_res
    assert rot90_res.watermark_id_hex == payload.watermark_id_hex

    h, w = wm_bgr.shape[:2]
    mat_skew = cv2.getRotationMatrix2D((w / 2.0, h / 2.0), 2.0, 1.0)
    skew_bgr = cv2.warpAffine(
        wm_bgr, mat_skew, (w, h), flags=cv2.INTER_LINEAR, borderValue=(255, 255, 255)
    )
    skew_res = extract_watermark_bytes(_pdf_from_bgr(skew_bgr, orig_w, orig_h), auth_key=auth_key)
    assert skew_res.status == "EXTRACTED", skew_res
    assert skew_res.watermark_id_hex == payload.watermark_id_hex

    # 3. Unnormalized pixel scaling (0.94x preserved aspect in points so 150 DPI renders at 0.94x)
    scaled_bgr = cv2.resize(
        wm_bgr, (int(round(w * 0.94)), int(round(h * 0.94))), interpolation=cv2.INTER_LINEAR
    )
    scale_res = extract_watermark_bytes(
        _pdf_from_bgr(
            scaled_bgr,
            scaled_bgr.shape[1] * 72.0 / 150.0,
            scaled_bgr.shape[0] * 72.0 / 150.0,
        ),
        auth_key=auth_key,
    )
    assert scale_res.status == "EXTRACTED", scale_res
    assert scale_res.watermark_id_hex == payload.watermark_id_hex

    # 4. Excessive geometric distortion (25 degree rotation) stays safely non-verified (NOT_FOUND / CORRUPTED)
    mat_severe = cv2.getRotationMatrix2D((w / 2.0, h / 2.0), 25.0, 1.0)
    severe_bgr = cv2.warpAffine(
        wm_bgr, mat_severe, (w, h), flags=cv2.INTER_LINEAR, borderValue=(255, 255, 255)
    )
    severe_res = extract_watermark_bytes(
        _pdf_from_bgr(severe_bgr, orig_w, orig_h), auth_key=auth_key
    )
    assert severe_res.status in ("NOT_FOUND", "CORRUPTED")
    assert severe_res.payload is None


def test_optional_carrier_auth_key_and_raster_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify keyed DCT permutation binding and explicit fallback when overlay fails."""
    in_pdf = _make_sample_pdf(tmp_path / "carrier_src.pdf")
    payload_key = secrets.token_bytes(32)
    carrier_key = secrets.token_bytes(32)
    payload = create_watermark_payload(auth_key=payload_key)

    # 1. Keyed DCT carrier requires matching carrier_auth_key
    wm_bytes, report = embed_watermark_bytes(
        in_pdf.read_bytes(),
        payload,
        carrier_auth_key=carrier_key,
    )
    assert report.preserved_vector_pages == 1
    ok_res = extract_watermark_bytes(
        wm_bytes,
        auth_key=payload_key,
        carrier_auth_key=carrier_key,
    )
    assert ok_res.status == "EXTRACTED"
    assert ok_res.authenticated is True
    assert ok_res.watermark_id_hex == payload.watermark_id_hex

    wrong_carrier_res = extract_watermark_bytes(
        wm_bytes,
        auth_key=payload_key,
        carrier_auth_key=secrets.token_bytes(32),
    )
    assert wrong_carrier_res.status in ("NOT_FOUND", "CORRUPTED")
    assert wrong_carrier_res.payload is None

    # 2. Simulate overlay degradation -> automatic fallback to raster replacement preserves extraction
    monkeypatch.setattr(
        pdf_pipeline_module,
        "_page_overlay_agreement",
        lambda *args, **kwargs: 0.40,
    )
    fb_bytes, fb_report = embed_watermark_bytes(in_pdf.read_bytes(), payload)
    assert fb_report.preserved_vector_pages == 0
    assert fb_report.raster_fallback_pages == 1
    monkeypatch.undo()

    fb_res = extract_watermark_bytes(fb_bytes, auth_key=payload_key)
    assert fb_res.status == "EXTRACTED"
    assert fb_res.watermark_id_hex == payload.watermark_id_hex
