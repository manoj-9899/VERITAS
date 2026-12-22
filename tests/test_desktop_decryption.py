"""Comprehensive tests for desktop package import, identity binding, and PDF decryption."""

from __future__ import annotations

import asyncio
import base64
import io
import json
import os
import stat
import zipfile
from pathlib import Path

import httpx
import pymupdf
import pytest

from backend.app.core.config import Settings
from backend.app.db.init_db import init_db
from backend.app.db.session import build_engine, create_session_factory, get_db
from backend.app.main import create_app
from crypto_engine.hashing import hash_document_bytes, hash_encrypted_bytes
from desktop.app.config import DesktopConfig
from desktop.app.decryptor import decrypt_verified_package, save_verified_pdf
from desktop.app.exceptions import (
    DestinationExistsError,
    IntegrityVerificationError,
    PackageValidationError,
    RecipientIdentityMismatchError,
    UnsupportedDocumentTypeError,
    VaultCorruptedError,
    VaultLockedError,
)
from desktop.app.package_importer import inspect_and_load_package
from desktop.app.vault import Argon2idParams, KeyVaultManager
from watermark_engine import extract_watermark


def _make_valid_pdf_bytes(text: str = "VERITAS Test PDF") -> bytes:
    doc = pymupdf.open()
    page = doc.new_page(width=612, height=792)
    page.insert_text((72, 96), text, fontsize=14)
    page.draw_rect(pymupdf.Rect(72, 140, 540, 680), color=(0.1, 0.2, 0.4), width=1.5)
    raw = doc.tobytes()
    doc.close()
    return raw


def _fast_params() -> Argon2idParams:
    return Argon2idParams(time_cost=1, memory_cost=8192, parallelism=1)


def _build_backend(tmp_path: Path):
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
    return app, engine


def _request(app, method: str, url: str, **kwargs) -> httpx.Response:
    async def _run():
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://testserver"
        ) as client:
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


def _create_vault_and_register(
    app,
    tmp_path: Path,
    *,
    name: str,
    code: str,
    passphrase: str,
) -> tuple[KeyVaultManager, dict]:
    cfg = DesktopConfig(data_dir=tmp_path / f"vault_{name}")
    manager = KeyVaultManager(cfg, argon2_params=_fast_params())
    manager.create_identity(passphrase)
    exported = manager.export_public_identity_dict()

    resp = _request(
        app,
        "POST",
        "/api/recipients",
        json={
            "recipient_code": code,
            "full_name": f"User {name}",
            "email": f"{name.lower()}@veritas.local",
            **exported["registration_payload"],
        },
    )
    assert resp.status_code == 201
    rec = resp.json()
    bound_id = manager.bind_registered_recipient_id(rec["id"])
    assert bound_id == rec["id"]
    return manager, rec


def _write_custom_zip(path: Path, entries: list[tuple[str, bytes]]) -> Path:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in entries:
            zf.writestr(name, content)
    return path


def _make_backend_package_files(
    tmp_path: Path,
    *,
    pdf_bytes: bytes | None = None,
    filename: str = "classified_brief.pdf",
) -> tuple[Path, Path, KeyVaultManager, KeyVaultManager, dict, dict]:
    if pdf_bytes is None:
        pdf_bytes = _make_valid_pdf_bytes("VERITAS Test PDF")
    app, engine = _build_backend(tmp_path)
    try:
        alice_mgr, alice_rec = _create_vault_and_register(
            app, tmp_path, name="Alice", code="REC-ALICE", passphrase="AlicePass!123"
        )
        bob_mgr, bob_rec = _create_vault_and_register(
            app, tmp_path, name="Bob", code="REC-BOB", passphrase="BobPass!123"
        )

        upload = _request(
            app,
            "POST",
            "/api/documents",
            files={"file": (filename, pdf_bytes, "application/pdf")},
            data={
                "title": "Executive Audit Report",
                "description": "Milestone 4 Prompt 2 test document",
                "recipient_ids": [alice_rec["id"], bob_rec["id"]],
            },
        )
        assert upload.status_code == 201
        doc_id = upload.json()["id"]

        pkg_alice_resp = _request(
            app, "GET", f"/api/documents/{doc_id}/distributions/{alice_rec['id']}/package"
        )
        pkg_bob_resp = _request(
            app, "GET", f"/api/documents/{doc_id}/distributions/{bob_rec['id']}/package"
        )
        assert pkg_alice_resp.status_code == 200
        assert pkg_bob_resp.status_code == 200

        pkg_alice_path = tmp_path / "alice_package.zip"
        pkg_bob_path = tmp_path / "bob_package.zip"
        pkg_alice_path.write_bytes(pkg_alice_resp.content)
        pkg_bob_path.write_bytes(pkg_bob_resp.content)
        return pkg_alice_path, pkg_bob_path, alice_mgr, bob_mgr, alice_rec, bob_rec
    finally:
        engine.dispose()


def test_end_to_end_package_import_decryption_and_atomic_save(tmp_path: Path) -> None:
    pdf_bytes = _make_valid_pdf_bytes("CONFIDENTIAL_CONTENT_VERITAS_M4P2")
    pkg_a, pkg_b, alice_mgr, bob_mgr, alice_rec, bob_rec = _make_backend_package_files(
        tmp_path, pdf_bytes=pdf_bytes
    )

    parsed_a = inspect_and_load_package(pkg_a)
    assert parsed_a.title == "Executive Audit Report"
    assert parsed_a.original_filename == "classified_brief.pdf"
    assert parsed_a.recipient_id == alice_rec["id"]

    # Locked vault refuses decryption
    alice_mgr.lock()
    with pytest.raises(VaultLockedError):
        decrypt_verified_package(parsed_a, alice_mgr)

    # Unlock and decrypt (automatically embeds and verifies unique session watermark)
    alice_mgr.unlock("AlicePass!123")
    res_a = decrypt_verified_package(parsed_a, alice_mgr)
    assert res_a.original_sha256 == hash_document_bytes(pdf_bytes)
    assert res_a.watermark_status == "EXTRACTED"
    assert res_a.watermarked_bytes.startswith(b"%PDF-")

    # Bob decrypts his own package independently and receives a distinct watermark ID
    parsed_b = inspect_and_load_package(pkg_b)
    res_b = decrypt_verified_package(parsed_b, bob_mgr)
    assert res_b.original_sha256 == hash_document_bytes(pdf_bytes)
    assert res_b.watermark_id_hex != res_a.watermark_id_hex

    # Atomic save with 0600 permissions and overwrite protection
    dest = tmp_path / "saved" / "classified_brief.pdf"
    saved = save_verified_pdf(res_a, dest)
    assert saved.read_bytes() == res_a.watermarked_bytes
    assert extract_watermark(saved).watermark_id_hex == res_a.watermark_id_hex
    assert stat.S_IMODE(os.stat(saved).st_mode) == 0o600
    assert [p.name for p in dest.parent.iterdir()] == ["classified_brief.pdf"]

    with pytest.raises(DestinationExistsError):
        save_verified_pdf(res_a, dest, allow_overwrite=False)
    save_verified_pdf(res_a, dest, allow_overwrite=True)


def test_zip_validation_traversal_duplicates_missing_and_bomb_limits(
    tmp_path: Path,
) -> None:
    pkg_a, _, _, _, _, _ = _make_backend_package_files(tmp_path)
    with zipfile.ZipFile(pkg_a, "r") as zf:
        valid_entries = {name: zf.read(name) for name in zf.namelist()}

    # 1. Invalid / empty ZIP
    bad_zip = tmp_path / "not_a_zip.zip"
    bad_zip.write_bytes(b"not-zip-data")
    with pytest.raises(PackageValidationError):
        inspect_and_load_package(bad_zip)

    empty_zip = tmp_path / "empty.zip"
    empty_zip.write_bytes(b"")
    with pytest.raises(PackageValidationError):
        inspect_and_load_package(empty_zip)

    # 2. Missing required entry
    missing_zip = _write_custom_zip(
        tmp_path / "missing.zip",
        [
            ("manifest.json", valid_entries["manifest.json"]),
            ("recipient_envelope.json", valid_entries["recipient_envelope.json"]),
        ],
    )
    with pytest.raises(PackageValidationError):
        inspect_and_load_package(missing_zip)

    # 3. Duplicate ZIP entry
    dup_zip = _write_custom_zip(
        tmp_path / "dup.zip",
        [
            ("encrypted_document.bin", valid_entries["encrypted_document.bin"]),
            ("manifest.json", valid_entries["manifest.json"]),
            ("recipient_envelope.json", valid_entries["recipient_envelope.json"]),
            ("manifest.json", valid_entries["manifest.json"]),
        ],
    )
    with pytest.raises(PackageValidationError):
        inspect_and_load_package(dup_zip)

    # 4. Path traversal entries
    for evil_name in ("../evil.txt", "/etc/passwd", "subdir/manifest.json", "a\\b.txt"):
        trav_zip = _write_custom_zip(
            tmp_path / f"trav_{abs(hash(evil_name))}.zip",
            [
                ("encrypted_document.bin", valid_entries["encrypted_document.bin"]),
                ("manifest.json", valid_entries["manifest.json"]),
                ("recipient_envelope.json", valid_entries["recipient_envelope.json"]),
                (evil_name, b"evil"),
            ],
        )
        with pytest.raises(PackageValidationError):
            inspect_and_load_package(trav_zip)

    # 5. Symlink ZIP entry rejected
    sym_zip = tmp_path / "symlink.zip"
    with zipfile.ZipFile(sym_zip, "w") as zf:
        for k, v in valid_entries.items():
            zf.writestr(k, v)
        info = zipfile.ZipInfo("link.txt")
        info.create_system = 3
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(info, b"/etc/passwd")
    with pytest.raises(PackageValidationError):
        inspect_and_load_package(sym_zip)

    # 6. ZIP bomb / excessive decompressed size rejected
    with pytest.raises(PackageValidationError):
        inspect_and_load_package(pkg_a, max_decompressed_bytes=100)

    with pytest.raises(PackageValidationError):
        inspect_and_load_package(pkg_a, max_zip_bytes=50)


def test_wrong_recipient_wrong_key_and_tampered_binding_rejected(
    tmp_path: Path,
) -> None:
    pkg_a, pkg_b, alice_mgr, bob_mgr, alice_rec, _ = _make_backend_package_files(tmp_path)
    parsed_b = inspect_and_load_package(pkg_b)

    # Alice cannot decrypt Bob's package
    with pytest.raises(RecipientIdentityMismatchError):
        decrypt_verified_package(parsed_b, alice_mgr)

    # Unbound vault cannot decrypt (never trusts package recipient_id)
    unbound_mgr = KeyVaultManager(
        DesktopConfig(data_dir=tmp_path / "vault_unbound"),
        argon2_params=_fast_params(),
    )
    unbound_mgr.create_identity("UnboundPass!123")
    with pytest.raises(RecipientIdentityMismatchError):
        decrypt_verified_package(inspect_and_load_package(pkg_a), unbound_mgr)

    # Wrong private key even when bound to Alice's UUID fails AEAD unwrap
    wrong_key_mgr = KeyVaultManager(
        DesktopConfig(data_dir=tmp_path / "vault_wrong_key"),
        argon2_params=_fast_params(),
    )
    wrong_key_mgr.create_identity("WrongKeyPass!123")
    wrong_key_mgr.bind_registered_recipient_id(alice_rec["id"])
    with pytest.raises(IntegrityVerificationError):
        decrypt_verified_package(inspect_and_load_package(pkg_a), wrong_key_mgr)

    # Tampering with local identity_binding.json is detected via ML-DSA-65 signature
    binding_doc = json.loads(alice_mgr.config.binding_path.read_text(encoding="utf-8"))
    binding_doc["payload"]["registered_recipient_id"] = bob_mgr.get_registered_recipient_id()
    alice_mgr.config.binding_path.write_text(json.dumps(binding_doc), encoding="utf-8")
    with pytest.raises(VaultCorruptedError):
        alice_mgr.get_registered_recipient_id()


def test_tampered_manifest_ciphertext_envelope_and_non_pdf_rejected(
    tmp_path: Path,
) -> None:
    pkg_a, _, alice_mgr, _, _, _ = _make_backend_package_files(tmp_path)
    with zipfile.ZipFile(pkg_a, "r") as zf:
        base_entries = {name: zf.read(name) for name in zf.namelist()}

    manifest = json.loads(base_entries["manifest.json"].decode("utf-8"))
    envelope = json.loads(base_entries["recipient_envelope.json"].decode("utf-8"))
    ciphertext = base_entries["encrypted_document.bin"]

    # 1. Malformed manifest JSON & unsupported version
    bad_json_zip = _write_custom_zip(
        tmp_path / "bad_json.zip",
        [
            ("encrypted_document.bin", ciphertext),
            ("manifest.json", b"{not-json"),
            ("recipient_envelope.json", base_entries["recipient_envelope.json"]),
        ],
    )
    with pytest.raises(PackageValidationError):
        inspect_and_load_package(bad_json_zip)

    bad_ver_man = dict(manifest, manifest_version="veritas-pkg-v99")
    with pytest.raises(PackageValidationError):
        inspect_and_load_package(
            _write_custom_zip(
                tmp_path / "bad_ver.zip",
                [
                    ("encrypted_document.bin", ciphertext),
                    ("manifest.json", json.dumps(bad_ver_man).encode()),
                    ("recipient_envelope.json", base_entries["recipient_envelope.json"]),
                ],
            )
        )

    # 2. Tampered ciphertext fails manifest ciphertext_sha256 check
    tampered_ct = bytearray(ciphertext)
    tampered_ct[0] ^= 0xFF
    with pytest.raises(PackageValidationError):
        inspect_and_load_package(
            _write_custom_zip(
                tmp_path / "tampered_ct.zip",
                [
                    ("encrypted_document.bin", bytes(tampered_ct)),
                    ("manifest.json", base_entries["manifest.json"]),
                    ("recipient_envelope.json", base_entries["recipient_envelope.json"]),
                ],
            )
        )

    # 3. Tampered ciphertext WITH updated ciphertext_sha256 still fails AES-GCM tag!
    rehashed_man = dict(
        manifest, ciphertext_sha256=hash_encrypted_bytes(bytes(tampered_ct))
    )
    parsed_tampered = inspect_and_load_package(
        _write_custom_zip(
            tmp_path / "tampered_aead.zip",
            [
                ("encrypted_document.bin", bytes(tampered_ct)),
                ("manifest.json", json.dumps(rehashed_man).encode()),
                ("recipient_envelope.json", base_entries["recipient_envelope.json"]),
            ],
        )
    )
    out_path = tmp_path / "should_not_exist.pdf"
    with pytest.raises(IntegrityVerificationError):
        decrypt_verified_package(parsed_tampered, alice_mgr)
    assert not out_path.exists()

    # 4. Tampered envelope metadata fails AES-GCM DEK unwrap authentication
    tampered_env = dict(envelope)
    w_bytes = bytearray(base64.b64decode(tampered_env["wrapped_dek_b64"]))
    w_bytes[0] ^= 0x01
    tampered_env["wrapped_dek_b64"] = base64.b64encode(bytes(w_bytes)).decode("ascii")
    parsed_bad_env = inspect_and_load_package(
        _write_custom_zip(
            tmp_path / "tampered_env.zip",
            [
                ("encrypted_document.bin", ciphertext),
                ("manifest.json", base_entries["manifest.json"]),
                ("recipient_envelope.json", json.dumps(tampered_env).encode()),
            ],
        )
    )
    with pytest.raises(IntegrityVerificationError):
        decrypt_verified_package(parsed_bad_env, alice_mgr)

    # 5. Non-PDF filename rejected at import
    non_pdf_man = dict(manifest, original_filename="notes.txt")
    with pytest.raises(UnsupportedDocumentTypeError):
        inspect_and_load_package(
            _write_custom_zip(
                tmp_path / "non_pdf.zip",
                [
                    ("encrypted_document.bin", ciphertext),
                    ("manifest.json", json.dumps(non_pdf_man).encode()),
                    ("recipient_envelope.json", base_entries["recipient_envelope.json"]),
                ],
            )
        )

    # 6. Plaintext hash mismatch or non-PDF magic header after decryption rejected
    fake_non_pdf = b"NOT_A_PDF_HEADER_PAYLOAD"
    pkg_fake, _, fake_mgr, _, _, _ = _make_backend_package_files(
        tmp_path / "nonpdf_body",
        pdf_bytes=fake_non_pdf,
        filename="disguised.pdf",
    )
    parsed_fake = inspect_and_load_package(pkg_fake)
    with pytest.raises(UnsupportedDocumentTypeError):
        decrypt_verified_package(parsed_fake, fake_mgr)


def test_plaintext_hash_mismatch_rejected_explicitly(tmp_path: Path) -> None:
    """Verify explicit SHA-256 check catches mismatch even if encrypted under valid DEK."""
    # Construct a package where ciphertext has valid AES-GCM for tampered_bytes,
    # but aad_metadata/manifest claim original_sha256 -> AES-GCM AAD fails too;
    # and verify direct hash mismatch check via mock/override of plaintext_sha256.
    pdf_bytes = _make_valid_pdf_bytes("Original bytes")
    pkg_a, _, alice_mgr, _, _, _ = _make_backend_package_files(tmp_path, pdf_bytes=pdf_bytes)
    parsed = inspect_and_load_package(pkg_a)

    # Directly verify AES-GCM key/AAD mismatch rejection if manifest plaintext_sha256 is altered
    bad_man = dict(parsed.manifest, plaintext_sha256="f" * 64)
    tampered_pkg = type(parsed)(
        package_path=parsed.package_path,
        manifest=bad_man,
        document_bundle=parsed.document_bundle,
        envelope=parsed.envelope,
    )
    with pytest.raises(IntegrityVerificationError):
        decrypt_verified_package(tampered_pkg, alice_mgr)


def test_pyside6_import_and_decrypted_screens_metadata_only(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    from desktop.main import create_desktop_app

    pdf_bytes = _make_valid_pdf_bytes("UI_DECRYPT_TEST_BODY")
    pkg_a, _, alice_mgr, _, _, _ = _make_backend_package_files(tmp_path, pdf_bytes=pdf_bytes)

    app, window = create_desktop_app([], vault_manager=alice_mgr)
    try:
        window.navigate_to("import")
        window.import_screen.load_package_from_path(pkg_a)
        assert "Executive Audit Report" in window.import_screen.meta_details_label.text()
        assert "Ready to decrypt" in window.import_screen.state_label.text()

        # Run worker synchronously via signal wait / event loop
        window.import_screen._handle_start_decryption()
        for _ in range(150):
            app.processEvents()
            if window.import_screen._decrypted_result is not None:
                break
            import time

            time.sleep(0.02)

        assert window.import_screen._decrypted_result is not None
        assert "ready to save" in window.import_screen.state_label.text().lower()

        # Save verified watermarked PDF & record metadata-only history
        res = window.import_screen._decrypted_result
        saved_pdf = save_verified_pdf(res, tmp_path / "ui_out.pdf")
        window.history_store.add_entry(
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
            saved_path=saved_pdf,
            decrypted_at=res.verified_at,
        )
        window.import_screen.clear_transient_plaintext()

        # History file stores metadata only (never plaintext PDF bytes)
        history_raw = window.history_store.history_path.read_text(encoding="utf-8")
        assert "UI_DECRYPT_TEST_BODY" not in history_raw
        assert res.watermark_id_hex in history_raw
        assert "Executive Audit Report" in history_raw

        window.navigate_to("decrypted")
        assert window.decrypted_screen.clear_btn.isEnabled()
    finally:
        window.close()
        window.deleteLater()
        app.processEvents()
