"""Tests for canonical DECRYPTION_PROVENANCE schema, ML-DSA-65 signing, and desktop outbox."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import stat
import time
import uuid
from pathlib import Path

import httpx
import pymupdf
import pytest

import desktop.app.decryptor as decryptor_module
from backend.app.core.config import Settings
from backend.app.db.init_db import init_db
from backend.app.db.session import build_engine, create_session_factory, get_db
from backend.app.main import create_app
from crypto_engine.hashing import hash_document_bytes, public_key_fingerprint
from crypto_engine.signatures import SIGNATURE_BYTES, generate_signing_keypair
from desktop.app.config import DesktopConfig
from desktop.app.decryptor import (
    DecryptedDocumentResult,
    decrypt_verified_package,
    save_verified_pdf,
)
from desktop.app.exceptions import (
    DecryptionCancelledError,
    ProvenanceOutboxError,
    ProvenanceSigningError,
)
from desktop.app.package_importer import inspect_and_load_package
from desktop.app.provenance_outbox import (
    STATUS_PENDING_UPLOAD,
    STATUS_SUBMITTED,
    ProvenanceOutboxStore,
)
from desktop.app.vault import Argon2idParams, KeyVaultManager
from shared.provenance import (
    PROVENANCE_SCHEMA_VERSION,
    PROVENANCE_SIGNATURE_DOMAIN,
    WATERMARK_ALGORITHM_ID,
    ProvenanceEvent,
    ProvenanceValidationError,
    SignedProvenanceRecord,
    build_provenance_event,
    sign_provenance_event,
    verify_signed_provenance_record,
)


def _fast_params() -> Argon2idParams:
    return Argon2idParams(time_cost=1, memory_cost=8192, parallelism=1)


def _make_pdf_bytes(text: str = "VERITAS Provenance Fixture") -> bytes:
    doc = pymupdf.open()
    for page_no in range(2):
        page = doc.new_page(width=612, height=792)
        page.insert_text((72, 96), f"{text} page {page_no + 1}", fontsize=14)
        page.draw_rect(pymupdf.Rect(72, 140, 540, 680), color=(0.1, 0.2, 0.4), width=1.5)
    raw = doc.tobytes()
    doc.close()
    return raw


def _request(app, method: str, url: str, **kwargs) -> httpx.Response:
    async def _run():
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            headers = dict(kwargs.pop("headers", {}) or {})
            if "Authorization" not in headers and not url.startswith("/api/auth/"):
                cached = getattr(app.state, "_test_admin_token", None)
                if not cached:
                    login_resp = await client.post(
                        "/api/auth/login",
                        json={"username": "admin", "password": "veritas-admin-local"},
                    )
                    assert login_resp.status_code == 200, login_resp.text
                    cached = login_resp.json()["access_token"]
                    app.state._test_admin_token = cached
                headers["Authorization"] = f"Bearer {cached}"
            return await client.request(method, url, headers=headers, **kwargs)

    return asyncio.run(_run())


def _create_package_and_vault(tmp_path: Path):
    db_file = tmp_path / "backend" / "veritas.db"
    enc_dir = tmp_path / "backend" / "encrypted_documents"
    settings = Settings(
        app_name="VERITAS",
        app_full_name="Verified Encrypted Records, Immutable Tracking & Attribution System",
        app_version="0.1.0",
        mode="offline",
        environment="test",
        host="127.0.0.1",
        port=8000,
        database_path=db_file,
        database_url=f"sqlite:///{db_file.as_posix()}",
        cors_origins=("http://127.0.0.1:5173",),
        encrypted_storage_dir=enc_dir,
        max_upload_bytes=10 * 1024 * 1024,
    )
    engine = build_engine(settings.database_url, fallback_path=db_file)
    session_factory = create_session_factory(engine)
    init_db(db_engine=engine, session_factory=session_factory, settings=settings)

    app = create_app(custom_settings=settings)

    def override_get_db():
        db = session_factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db

    alice_mgr = KeyVaultManager(
        DesktopConfig(data_dir=tmp_path / "alice_vault"),
        argon2_params=_fast_params(),
    )
    alice_mgr.create_identity("Alice-Strong-Pass!2026")
    alice_pub = alice_mgr.export_public_identity_dict()

    reg = _request(
        app,
        "POST",
        "/api/recipients",
        json={
            "recipient_code": "REC-PROV-001",
            "full_name": "Alice Provenance",
            "email": "alice.prov@veritas.local",
            **alice_pub["registration_payload"],
        },
    )
    assert reg.status_code == 201
    recipient_id = reg.json()["id"]
    alice_mgr.bind_registered_recipient_id(recipient_id)

    pdf_bytes = _make_pdf_bytes()
    upload = _request(
        app,
        "POST",
        "/api/documents",
        files={"file": ("quarterly_audit.pdf", pdf_bytes, "application/pdf")},
        data={
            "title": "Quarterly Audit",
            "recipient_ids": [recipient_id],
        },
    )
    assert upload.status_code == 201
    document_id = upload.json()["id"]

    dl = _request(
        app, "GET", f"/api/documents/{document_id}/distributions/{recipient_id}/package"
    )
    assert dl.status_code == 200
    pkg_path = tmp_path / "pkg_alice.zip"
    pkg_path.write_bytes(dl.content)

    return pkg_path, alice_mgr, document_id, recipient_id, pdf_bytes, app, engine


def test_canonical_provenance_schema_validation_and_ml_dsa_signing() -> None:
    kp_alice = generate_signing_keypair()
    kp_bob = generate_signing_keypair()
    alice_fp = public_key_fingerprint(kp_alice.public_key)

    event = build_provenance_event(
        event_id=str(uuid.uuid4()),
        document_id=str(uuid.uuid4()),
        recipient_id=str(uuid.uuid4()),
        session_id=str(uuid.uuid4()),
        watermark_id="a1" * 16,
        original_sha256="b2" * 32,
        watermarked_sha256="c3" * 32,
        key_fingerprint=alice_fp,
        event_timestamp="2026-12-01T17:30:00+00:00",
    )
    assert event.event_timestamp == "2026-12-01T17:30:00Z"
    assert event.schema_version == PROVENANCE_SCHEMA_VERSION
    assert event.watermark_algorithm == WATERMARK_ALGORITHM_ID

    # Deterministic canonical serialization and hashing across identical values
    same_event = ProvenanceEvent.from_dict(event.to_dict())
    assert event.canonical_bytes() == same_event.canonical_bytes()
    assert event.hash_hex() == same_event.hash_hex()

    # Sign and verify with ML-DSA-65
    signed = sign_provenance_event(
        event,
        dsa_secret_key=kp_alice.secret_key,
        dsa_public_key=kp_alice.public_key,
    )
    assert signed.domain == PROVENANCE_SIGNATURE_DOMAIN
    assert len(signed.signature_bytes) == SIGNATURE_BYTES
    assert verify_signed_provenance_record(signed, dsa_public_key=kp_alice.public_key)

    # Wrong key fails verification
    assert not verify_signed_provenance_record(signed, dsa_public_key=kp_bob.public_key)

    # Tampered fields invalidate signature
    for field_name, tampered_value in (
        ("watermark_id", "ff" * 16),
        ("watermarked_sha256", "ee" * 32),
        ("original_sha256", "dd" * 32),
        ("event_timestamp", "2026-12-01T17:30:01Z"),
        ("recipient_id", str(uuid.uuid4())),
        ("document_id", str(uuid.uuid4())),
    ):
        tampered_dict = signed.to_dict()
        tampered_dict["event"][field_name] = tampered_value
        tampered_record = SignedProvenanceRecord.from_dict(tampered_dict)
        assert not verify_signed_provenance_record(
            tampered_record, dsa_public_key=kp_alice.public_key
        )

    # Corrupt signature bytes rejected
    bad_sig_bytes = bytearray(signed.signature_bytes)
    bad_sig_bytes[10] ^= 0xFF
    bad_sig_dict = signed.to_dict()
    bad_sig_dict["signature_b64"] = base64.b64encode(bytes(bad_sig_bytes)).decode("ascii")
    bad_sig_record = SignedProvenanceRecord.from_dict(bad_sig_dict)
    assert not verify_signed_provenance_record(
        bad_sig_record, dsa_public_key=kp_alice.public_key
    )

    # Strict validation rejects missing/extra/bad fields and non-UTC timestamps
    with pytest.raises(ProvenanceValidationError):
        build_provenance_event(
            event_id=str(uuid.uuid4()),
            document_id=str(uuid.uuid4()),
            recipient_id=str(uuid.uuid4()),
            session_id=str(uuid.uuid4()),
            watermark_id="a1" * 16,
            original_sha256="b2" * 32,
            watermarked_sha256="c3" * 32,
            key_fingerprint=alice_fp,
            event_timestamp="2026-12-01T17:30:00",  # naive timestamp rejected
        )

    extra_dict = event.to_dict()
    extra_dict["private_key"] = "must_be_rejected"
    with pytest.raises(ProvenanceValidationError):
        ProvenanceEvent.from_dict(extra_dict)


def test_desktop_decryption_signs_provenance_persists_outbox_and_gates_save(
    tmp_path: Path,
) -> None:
    pkg_path, alice_mgr, document_id, recipient_id, pdf_bytes, _, engine = (
        _create_package_and_vault(tmp_path)
    )
    try:
        parsed = inspect_and_load_package(pkg_path)
        stages_1: list[str] = []
        res1 = decrypt_verified_package(
            parsed,
            alice_mgr,
            stage_callback=stages_1.append,
        )
        assert "Provenance signing" in stages_1
        assert "Provenance outbox persistence" in stages_1
        assert res1.provenance_status == "SIGNED_OUTBOX"
        assert res1.signed_provenance is not None
        assert res1.provenance_event_id == res1.signed_provenance.event.event_id

        ev1 = res1.signed_provenance.event
        assert ev1.document_id == document_id
        assert ev1.recipient_id == recipient_id
        assert ev1.watermark_id == res1.watermark_id_hex
        assert ev1.original_sha256 == hash_document_bytes(pdf_bytes)
        assert ev1.watermarked_sha256 == res1.watermarked_sha256
        assert ev1.original_sha256 != ev1.watermarked_sha256
        assert ev1.key_fingerprint == alice_mgr.get_unlocked_identity().metadata.dsa_key_fingerprint

        alice_dsa_pub = alice_mgr.get_unlocked_identity().metadata.dsa_public_key
        assert verify_signed_provenance_record(
            res1.signed_provenance, dsa_public_key=alice_dsa_pub
        )

        # Save verified PDF and verify disk hash matches signed provenance watermarked_sha256
        saved_pdf = save_verified_pdf(res1, tmp_path / "watermarked_1.pdf")
        assert hash_document_bytes(saved_pdf.read_bytes()) == ev1.watermarked_sha256

        # Second decryption creates unique event/session/watermark/signature
        res2 = decrypt_verified_package(inspect_and_load_package(pkg_path), alice_mgr)
        assert res2.provenance_event_id != res1.provenance_event_id
        assert res2.session_id != res1.session_id
        assert res2.watermark_id_hex != res1.watermark_id_hex
        assert res2.signed_provenance is not None
        assert res2.signed_provenance.signature_b64 != res1.signed_provenance.signature_b64

        # Outbox permissions and security checks (0700 dir, 0600 files, no secrets/PDFs)
        outbox = ProvenanceOutboxStore(alice_mgr.config)
        assert stat.S_IMODE(os.stat(outbox.outbox_dir).st_mode) == 0o700
        items = outbox.list_items(dsa_public_key=alice_dsa_pub)
        assert len(items) == 2
        for item in items:
            assert item.sync_status == STATUS_PENDING_UPLOAD
            assert stat.S_IMODE(os.stat(item.file_path).st_mode) == 0o600
            raw_text = item.file_path.read_text(encoding="utf-8")
            assert "secret_key" not in raw_text
            assert "%PDF-" not in raw_text

        # Export & import portable provenance JSON
        exported_path = outbox.export_signed_record(
            res1.provenance_event_id,
            tmp_path / "exported_prov.json",
            dsa_public_key=alice_dsa_pub,
        )
        assert stat.S_IMODE(os.stat(exported_path).st_mode) == 0o600
        imported = outbox.import_signed_record_file(exported_path, dsa_public_key=alice_dsa_pub)
        assert imported.event.event_id == res1.provenance_event_id

        # Failure on upload keeps outbox entry safely; mark_submitted records SUBMITTED without deleting
        failed_item = outbox.record_submission_failure(res1.provenance_event_id, "Network offline")
        assert failed_item.sync_status == STATUS_PENDING_UPLOAD
        assert failed_item.last_error == "Network offline"
        submitted_item = outbox.mark_submitted(res1.provenance_event_id)
        assert submitted_item.sync_status == STATUS_SUBMITTED
        assert outbox.load_item(res1.provenance_event_id).event_id == res1.provenance_event_id

        # Refuses to save PDF without valid signed provenance outbox status
        unsigned_result = DecryptedDocumentResult(
            document_id=res1.document_id,
            title=res1.title,
            original_filename=res1.original_filename,
            recipient_id=res1.recipient_id,
            encryption_algorithm=res1.encryption_algorithm,
            original_sha256=res1.original_sha256,
            watermarked_sha256=res1.watermarked_sha256,
            original_file_size_bytes=res1.original_file_size_bytes,
            watermarked_file_size_bytes=res1.watermarked_file_size_bytes,
            watermark_id_hex=res1.watermark_id_hex,
            watermark_version=res1.watermark_version,
            watermark_status=res1.watermark_status,
            watermark_confidence=res1.watermark_confidence,
            watermark_bit_agreement=res1.watermark_bit_agreement,
            verified_at=res1.verified_at,
            watermarked_bytes=res1.watermarked_bytes,
        )
        blocked_pdf = tmp_path / "blocked_unsigned.pdf"
        with pytest.raises(ProvenanceSigningError):
            save_verified_pdf(unsigned_result, blocked_pdf)
        assert not blocked_pdf.exists()
    finally:
        engine.dispose()


def test_provenance_signing_and_outbox_failures_block_completion_and_detect_tampering(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pkg_path, alice_mgr, _, _, _, _, engine = _create_package_and_vault(tmp_path)
    try:
        parsed = inspect_and_load_package(pkg_path)

        # Signing failure stops decryption flow cleanly
        def boom_sign(*args, **kwargs):
            raise ProvenanceValidationError("injected signing failure")

        monkeypatch.setattr(decryptor_module, "sign_provenance_event", boom_sign)
        with pytest.raises(ProvenanceSigningError):
            decrypt_verified_package(parsed, alice_mgr)
        monkeypatch.undo()

        # Cancellation before outbox save leaves no outbox file
        seen: list[str] = []

        def cancel_before_outbox() -> bool:
            return "Provenance signing" in seen

        with pytest.raises(DecryptionCancelledError):
            decrypt_verified_package(
                parsed,
                alice_mgr,
                cancel_check=cancel_before_outbox,
                stage_callback=seen.append,
            )
        assert ProvenanceOutboxStore(alice_mgr.config).list_items() == []

        # Outbox duplicate event_id conflict & tamper rejection
        res = decrypt_verified_package(parsed, alice_mgr)
        outbox = ProvenanceOutboxStore(alice_mgr.config)
        assert res.signed_provenance is not None

        # Identical save is idempotent
        same_item = outbox.save_signed_record(res.signed_provenance)
        assert same_item.event_id == res.provenance_event_id

        # Same event_id with altered payload triggers conflict rejection
        conflicting_dict = res.signed_provenance.to_dict()
        conflicting_dict["event"]["watermarked_sha256"] = "00" * 32
        conflicting_record = SignedProvenanceRecord.from_dict(conflicting_dict)
        with pytest.raises(ProvenanceOutboxError, match="conflicting"):
            outbox.save_signed_record(conflicting_record)

        # Outbox file corruption/tampering is rejected on load
        saved_json = json.loads(same_item.file_path.read_text(encoding="utf-8"))
        saved_json["signed_record"]["event"]["watermark_id"] = "99" * 16
        same_item.file_path.write_text(json.dumps(saved_json), encoding="utf-8")
        with pytest.raises(ProvenanceOutboxError):
            outbox.load_item(res.provenance_event_id)
    finally:
        engine.dispose()


def test_pyside6_ui_displays_signed_provenance_without_secrets(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    from desktop.main import create_desktop_app

    pkg_path, alice_mgr, _, _, _, _, engine = _create_package_and_vault(tmp_path)
    app, window = create_desktop_app([], vault_manager=alice_mgr)
    try:
        window.navigate_to("import")
        window.import_screen.load_package_from_path(pkg_path)
        window.import_screen._handle_start_decryption()
        for _ in range(150):
            app.processEvents()
            if window.import_screen._decrypted_result is not None:
                break
            time.sleep(0.02)

        res = window.import_screen._decrypted_result
        assert res is not None
        prov_text = window.import_screen.provenance_label.text()
        assert res.provenance_event_id in prov_text
        assert res.signing_key_fingerprint[:16] in prov_text
        assert window.import_screen.export_provenance_btn.isEnabled()

        # Exporting signed provenance JSON even after clearing transient plaintext works cleanly
        window.import_screen.clear_transient_plaintext()
        assert window.import_screen.export_provenance_btn.isEnabled()
        exported = window.import_screen.outbox_store.export_signed_record(
            res.provenance_event_id,
            tmp_path / "ui_exported_prov.json",
        )
        assert exported.is_file()

        # DecryptedDocumentsScreen reflects outbox entry cleanly
        window.decrypted_screen.refresh()
        items = window.decrypted_screen.outbox_store.list_items()
        assert len(items) == 1
        assert items[0].event_id == res.provenance_event_id
    finally:
        window.close()
        app.quit()
        engine.dispose()
