"""Tests for integrated session watermarking inside desktop decryption and local verification UI."""

from __future__ import annotations

import os
import secrets
import stat
from pathlib import Path

import numpy as np
import pymupdf
import pytest

import desktop.app.decryptor as decryptor_module
from crypto_engine.hashing import hash_document_bytes
from desktop.app.config import DesktopConfig
from desktop.app.decryptor import (
    DecryptedDocumentResult,
    commit_provenance_receipt,
    decrypt_verified_package,
    save_verified_pdf,
)
from desktop.app.exceptions import (
    DecryptionCancelledError,
    IntegrityVerificationError,
    ProvenanceSigningError,
    WatermarkVerificationError,
)
from desktop.app.history import DecryptionHistoryStore
from desktop.app.package_importer import inspect_and_load_package
from desktop.app.provenance_outbox import ProvenanceOutboxStore
from tests.test_desktop_decryption import _make_backend_package_files
from watermark_engine import (
    WatermarkError,
    WatermarkExtractionResult,
    create_watermark_payload,
    embed_watermark,
    extract_watermark,
)


def _make_multipage_pdf_bytes() -> bytes:
    doc = pymupdf.open()
    for width, height, text in (
        (612.0, 792.0, "VERITAS Multi-Page Integrated Test — Page 1"),
        (792.0, 612.0, "VERITAS Multi-Page Integrated Test — Page 2"),
    ):
        page = doc.new_page(width=width, height=height)
        page.insert_text((72, 96), text, fontsize=14)
        page.draw_rect(pymupdf.Rect(72, 140, width - 72, height - 100), color=(0.1, 0.2, 0.4), width=1.5)
    raw = doc.tobytes()
    doc.close()
    return raw


def test_repeated_sessions_produce_unique_watermarks_and_preserve_pdf_geometry(
    tmp_path: Path,
) -> None:
    pdf_bytes = _make_multipage_pdf_bytes()
    pkg_a, pkg_b, alice_mgr, bob_mgr, alice_rec, bob_rec = _make_backend_package_files(
        tmp_path, pdf_bytes=pdf_bytes
    )

    parsed_a = inspect_and_load_package(pkg_a)
    parsed_b = inspect_and_load_package(pkg_b)

    # Same recipient decrypting same document twice gets two distinct watermark IDs
    res_a1 = decrypt_verified_package(parsed_a, alice_mgr)
    res_a2 = decrypt_verified_package(parsed_a, alice_mgr)
    res_b1 = decrypt_verified_package(parsed_b, bob_mgr)

    assert len({res_a1.watermark_id_hex, res_a2.watermark_id_hex, res_b1.watermark_id_hex}) == 3
    assert res_a1.watermark_version == 2
    assert res_a1.watermark_status == "EXTRACTED"
    assert res_a1.original_sha256 == hash_document_bytes(pdf_bytes)
    assert res_a1.watermarked_sha256 == hash_document_bytes(res_a1.watermarked_bytes)
    assert res_a1.watermarked_bytes != pdf_bytes

    out_pdf = save_verified_pdf(res_a1, tmp_path / "out_a1.pdf")
    assert extract_watermark(out_pdf).watermark_id_hex == res_a1.watermark_id_hex

    # Verify page count, dimensions, selectable text/vector preservation, and visual PSNR comparability
    orig_doc = pymupdf.open(stream=pdf_bytes, filetype="pdf")
    wm_doc = pymupdf.open(str(out_pdf))
    try:
        assert wm_doc.page_count == orig_doc.page_count == 2
        for idx in range(2):
            assert abs(wm_doc[idx].rect.width - orig_doc[idx].rect.width) < 0.01
            assert abs(wm_doc[idx].rect.height - orig_doc[idx].rect.height) < 0.01
            assert wm_doc[idx].get_text() == orig_doc[idx].get_text()
            assert len(wm_doc[idx].get_drawings()) >= len(orig_doc[idx].get_drawings())
        assert "VERITAS Multi-Page Integrated Test" in wm_doc[0].get_text()

        p_orig = np.frombuffer(
            orig_doc[0].get_pixmap(dpi=150, alpha=False).samples, dtype=np.uint8
        ).astype(np.float64)
        p_wm = np.frombuffer(
            wm_doc[0].get_pixmap(dpi=150, alpha=False).samples, dtype=np.uint8
        ).astype(np.float64)
        mse = np.mean((p_orig - p_wm) ** 2)
        psnr = 10.0 * np.log10((255.0**2) / mse) if mse > 0 else 99.0
        assert psnr >= 38.0
    finally:
        orig_doc.close()
        wm_doc.close()


def test_embedding_extraction_mismatch_and_cancellation_prevent_save(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pdf_bytes = _make_multipage_pdf_bytes()
    pkg_a, _, alice_mgr, _, _, _ = _make_backend_package_files(
        tmp_path, pdf_bytes=pdf_bytes
    )
    parsed_a = inspect_and_load_package(pkg_a)

    # 1. Embedding failure prevents result and final save
    def fail_embed(*args, **kwargs):
        raise WatermarkError("simulated embed failure")

    monkeypatch.setattr(decryptor_module, "embed_watermark_bytes", fail_embed)
    with pytest.raises(WatermarkVerificationError):
        decrypt_verified_package(parsed_a, alice_mgr)
    monkeypatch.undo()

    # 2. Extraction failure prevents result and final save
    def fail_extract(*args, **kwargs):
        return WatermarkExtractionResult(
            status="CORRUPTED",
            payload=None,
            watermark_id_hex=None,
            payload_version=2,
            authenticated=False,
            confidence=0.1,
            bit_agreement_ratio=0.52,
            ecc_corrected_bits=0,
            pages_analyzed=2,
            message="simulated extraction failure",
        )

    monkeypatch.setattr(decryptor_module, "extract_watermark_bytes", fail_extract)
    with pytest.raises(WatermarkVerificationError):
        decrypt_verified_package(parsed_a, alice_mgr)
    monkeypatch.undo()

    # 3. Extracted ID mismatch prevents result and final save
    other_payload = create_watermark_payload()

    def mismatch_extract(*args, **kwargs):
        return WatermarkExtractionResult(
            status="EXTRACTED",
            payload=other_payload,
            watermark_id_hex=other_payload.watermark_id_hex,
            payload_version=other_payload.version,
            authenticated=False,
            confidence=0.99,
            bit_agreement_ratio=0.99,
            ecc_corrected_bits=0,
            pages_analyzed=2,
            message="mismatched id",
        )

    monkeypatch.setattr(decryptor_module, "extract_watermark_bytes", mismatch_extract)
    with pytest.raises(WatermarkVerificationError):
        decrypt_verified_package(parsed_a, alice_mgr)
    monkeypatch.undo()

    # 4. Cancellation during watermarking stage prevents result and save
    stages_seen: list[str] = []

    def cancel_after_decrypt() -> bool:
        return "Watermark embedding" in stages_seen

    with pytest.raises(DecryptionCancelledError):
        decrypt_verified_package(
            parsed_a,
            alice_mgr,
            cancel_check=cancel_after_decrypt,
            stage_callback=stages_seen.append,
        )

    # 5. save_verified_pdf refuses unverified/tampered DecryptedDocumentResult
    valid_res = decrypt_verified_package(parsed_a, alice_mgr)
    unverified_res = DecryptedDocumentResult(
        document_id=valid_res.document_id,
        title=valid_res.title,
        original_filename=valid_res.original_filename,
        recipient_id=valid_res.recipient_id,
        encryption_algorithm=valid_res.encryption_algorithm,
        original_sha256=valid_res.original_sha256,
        watermarked_sha256=valid_res.watermarked_sha256,
        original_file_size_bytes=valid_res.original_file_size_bytes,
        watermarked_file_size_bytes=valid_res.watermarked_file_size_bytes,
        watermark_id_hex=valid_res.watermark_id_hex,
        watermark_version=valid_res.watermark_version,
        watermark_status="CORRUPTED",
        watermark_confidence=0.0,
        watermark_bit_agreement=0.5,
        verified_at=valid_res.verified_at,
        watermarked_bytes=valid_res.watermarked_bytes,
    )
    target = tmp_path / "blocked.pdf"
    with pytest.raises(WatermarkVerificationError):
        save_verified_pdf(unverified_res, target)
    assert not target.exists()


def test_history_store_records_watermark_metadata_only_with_0600_permissions(
    tmp_path: Path,
) -> None:
    cfg = DesktopConfig(data_dir=tmp_path / "hist_dir")
    store = DecryptionHistoryStore(cfg)

    pdf_bytes = _make_multipage_pdf_bytes()
    pkg_a, _, alice_mgr, _, _, _ = _make_backend_package_files(
        tmp_path, pdf_bytes=pdf_bytes
    )
    res = decrypt_verified_package(inspect_and_load_package(pkg_a), alice_mgr)
    saved = save_verified_pdf(res, tmp_path / "saved_wm.pdf")

    entry = store.add_entry(
        document_id=res.document_id,
        title=res.title,
        original_filename=res.original_filename,
        recipient_id=res.recipient_id,
        watermark_id=res.watermark_id_hex,
        watermark_version=res.watermark_version,
        watermark_status=res.watermark_status,
        encryption_algorithm=res.encryption_algorithm,
        original_sha256=res.original_sha256,
        watermarked_sha256=res.watermarked_sha256,
        original_file_size_bytes=res.original_file_size_bytes,
        watermarked_file_size_bytes=res.watermarked_file_size_bytes,
        saved_path=saved,
        decrypted_at=res.verified_at,
    )

    assert stat.S_IMODE(os.stat(store.history_path).st_mode) == 0o600
    assert [p.name for p in cfg.resolved_data_dir.iterdir() if p.name.startswith(".tmp-")] == []

    raw_history = store.history_path.read_text(encoding="utf-8")
    assert "Multi-Page Integrated Test" not in raw_history
    assert res.watermark_id_hex in raw_history
    assert res.original_sha256 in raw_history
    assert res.watermarked_sha256 in raw_history

    loaded = store.list_entries()
    assert len(loaded) == 1
    assert loaded[0].watermark_id == res.watermark_id_hex
    prov = entry.to_canonical_provenance_dict()
    assert prov["watermark_id"] == res.watermark_id_hex
    assert prov["watermark_version"] == 2
    assert prov["watermarked_sha256"] == res.watermarked_sha256


def test_verify_watermark_screen_distinguishes_all_extraction_states(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    from desktop.main import create_desktop_app

    cfg = DesktopConfig(data_dir=tmp_path / "verify_ui_vault")
    app, window = create_desktop_app([])
    try:
        window.navigate_to("verify")
        vs = window.verify_screen

        # Real PDF watermark extraction via UI worker
        clean_pdf = tmp_path / "clean.pdf"
        clean_pdf.write_bytes(_make_multipage_pdf_bytes())
        wm_pdf = tmp_path / "wm_keyed.pdf"
        key = secrets.token_bytes(32)
        payload = create_watermark_payload(auth_key=key)
        embed_watermark(clean_pdf, wm_pdf, payload)

        vs.set_pdf_path(clean_pdf)
        vs._handle_extract()
        for _ in range(120):
            app.processEvents()
            if vs._worker_thread is None:
                break
            import time

            time.sleep(0.02)
        assert "Watermark not found" in vs.status_label.text()

        # Verify display_result distinguishes all 5 statuses explicitly
        for status_code, expected_heading in (
            ("EXTRACTED", "Watermark successfully extracted"),
            ("NOT_FOUND", "Watermark not found"),
            ("CORRUPTED", "Watermark corrupted"),
            ("AUTH_FAILED", "Authentication failed"),
            ("UNSUPPORTED_VERSION", "Unsupported watermark version"),
        ):
            vs.display_result(
                WatermarkExtractionResult(
                    status=status_code,  # type: ignore[arg-type]
                    payload=payload if status_code == "EXTRACTED" else None,
                    watermark_id_hex=payload.watermark_id_hex if status_code == "EXTRACTED" else None,
                    payload_version=2 if status_code != "NOT_FOUND" else None,
                    authenticated=(status_code == "EXTRACTED"),
                    confidence=0.95 if status_code == "EXTRACTED" else 0.0,
                    bit_agreement_ratio=0.98 if status_code == "EXTRACTED" else 0.5,
                    ecc_corrected_bits=0,
                    pages_analyzed=2,
                    message=expected_heading,
                )
            )
            assert expected_heading in vs.status_label.text()
    finally:
        window.close()
        window.deleteLater()
        app.processEvents()


def test_desktop_decryption_default_and_receipt_commitment_policy(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify outbox atomic write before PDF save and optional receipt-commitment policy gate."""
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication
    from desktop.app.ui.screens.import_screen import ImportPackageScreen

    pdf_bytes = _make_multipage_pdf_bytes()
    pkg_a, _, alice_mgr, _, _, _ = _make_backend_package_files(
        tmp_path, pdf_bytes=pdf_bytes
    )
    parsed_a = inspect_and_load_package(pkg_a)
    outbox_store = ProvenanceOutboxStore(alice_mgr.config)

    # 1. Default mode: DECRYPTION_PROVENANCE written atomically (0600) prior to PDF save; PDF save allowed.
    assert alice_mgr.config.require_receipt_commitment is False
    res_default = decrypt_verified_package(parsed_a, alice_mgr, outbox_store=outbox_store)
    outbox_item = outbox_store.load_item(res_default.provenance_event_id)
    assert stat.S_IMODE(os.stat(outbox_item.file_path).st_mode) == 0o600
    assert res_default.receipt_committed is False

    default_pdf = save_verified_pdf(
        res_default,
        tmp_path / "default_mode.pdf",
        require_receipt_commitment=alice_mgr.config.require_receipt_commitment,
        outbox_store=outbox_store,
    )
    assert stat.S_IMODE(os.stat(default_pdf).st_mode) == 0o600

    # 2. Enforced commitment mode: blocks PDF save until signed receipt is exported & confirmed.
    strict_cfg = DesktopConfig(
        data_dir=alice_mgr.config.data_dir,
        require_receipt_commitment=True,
    )
    assert strict_cfg.require_receipt_commitment is True
    strict_pdf_dest = tmp_path / "strict_mode.pdf"
    with pytest.raises(ProvenanceSigningError, match="Receipt commitment policy"):
        save_verified_pdf(
            res_default,
            strict_pdf_dest,
            require_receipt_commitment=strict_cfg.require_receipt_commitment,
            outbox_store=outbox_store,
        )
    assert not strict_pdf_dest.exists()

    exported_receipt, committed_res = commit_provenance_receipt(
        res_default,
        tmp_path / "alice_receipt.json",
        outbox_store=outbox_store,
    )
    assert committed_res.receipt_committed is True
    assert stat.S_IMODE(os.stat(exported_receipt).st_mode) == 0o600

    strict_saved = save_verified_pdf(
        committed_res,
        strict_pdf_dest,
        require_receipt_commitment=strict_cfg.require_receipt_commitment,
        outbox_store=outbox_store,
    )
    assert strict_saved.exists()
    assert stat.S_IMODE(os.stat(strict_saved).st_mode) == 0o600

    # 3. Desktop UI gate reflects pending vs committed receipt status cleanly.
    qt_app = QApplication.instance() or QApplication([])
    alice_mgr.config = strict_cfg  # type: ignore[misc]
    screen = ImportPackageScreen(
        alice_mgr,
        DecryptionHistoryStore(strict_cfg),
        outbox_store=outbox_store,
    )
    try:
        screen._on_decryption_succeeded(res_default)
        assert not screen.save_pdf_btn.isEnabled()
        assert screen.export_provenance_btn.isEnabled()
        assert "PENDING EXPORT" in screen.provenance_label.text()

        # Simulate receipt export & commitment
        screen._provenance_exported = True
        screen._decrypted_result = committed_res
        screen.refresh()
        assert screen.save_pdf_btn.isEnabled()
    finally:
        screen.close()
        screen.deleteLater()
        qt_app.processEvents()
