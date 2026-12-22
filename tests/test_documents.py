"""Automated tests for encrypted document upload, storage, distribution, and packages."""

from __future__ import annotations

import asyncio
import base64
import io
import json
import zipfile
from pathlib import Path

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from backend.app.core.config import Settings
from backend.app.core.exceptions import VeritasAPIError
from backend.app.db.init_db import init_db
from backend.app.db.session import build_engine, create_session_factory, get_db
from backend.app.main import create_app
from backend.app.models.distribution import DocumentDistribution
from backend.app.models.document import Document
from backend.app.services.storage_service import EncryptedStorageService
from crypto_engine.envelopes import (
    EncryptedDocumentBundle,
    RecipientKeyEnvelope,
    decrypt_document_with_envelope,
    unwrap_dek_from_envelope,
)
from crypto_engine.exceptions import EnvelopeError
from crypto_engine.hashing import hash_document_bytes, hash_encrypted_bytes
from crypto_engine.kem import generate_kem_keypair
from crypto_engine.signatures import generate_signing_keypair


def _build_test_context(tmp_path: Path, *, max_upload_bytes: int = 1024 * 1024):
    db_file = tmp_path / "storage" / "database" / "veritas_docs_test.db"
    enc_dir = tmp_path / "storage" / "encrypted_documents"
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
        max_upload_bytes=max_upload_bytes,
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
    return app, engine, session_factory, settings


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


def _register_recipient(app, code: str, full_name: str, email: str | None):
    kem_kp = generate_kem_keypair()
    dsa_kp = generate_signing_keypair()
    resp = _request(
        app,
        "POST",
        "/api/recipients",
        json={
            "recipient_code": code,
            "full_name": full_name,
            "email": email,
            "kem_algorithm": "ML-KEM-768",
            "kem_public_key_b64": base64.b64encode(kem_kp.public_key).decode("ascii"),
            "dsa_algorithm": "ML-DSA-65",
            "dsa_public_key_b64": base64.b64encode(dsa_kp.public_key).decode("ascii"),
        },
    )
    assert resp.status_code == 201
    return resp.json(), kem_kp, dsa_kp


def _read_zip_package(zip_bytes: bytes) -> tuple[bytes, dict, dict]:
    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
        names = sorted(zf.namelist())
        assert names == [
            "encrypted_document.bin",
            "manifest.json",
            "recipient_envelope.json",
        ]
        ciphertext = zf.read("encrypted_document.bin")
        manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
        envelope = json.loads(zf.read("recipient_envelope.json").decode("utf-8"))
    return ciphertext, manifest, envelope


def _bundle_from_package(ciphertext: bytes, manifest: dict) -> EncryptedDocumentBundle:
    return EncryptedDocumentBundle(
        version=manifest["envelope_version"],
        document_id=manifest["document_id"],
        algorithm=manifest["encryption_algorithm"],
        nonce=base64.b64decode(manifest["nonce_b64"]),
        ciphertext=ciphertext,
        plaintext_sha256=manifest["plaintext_sha256"],
        ciphertext_sha256=manifest["ciphertext_sha256"],
        aad_metadata=manifest["aad_metadata"],
    )


def test_single_and_multi_recipient_upload_encrypt_once_and_recover(
    tmp_path: Path,
) -> None:
    app, engine, session_factory, settings = _build_test_context(tmp_path)
    try:
        alice, alice_kem, _ = _register_recipient(
            app, "REC-ALICE", "Alice Mercer", "alice@veritas.local"
        )
        bob, bob_kem, _ = _register_recipient(
            app, "REC-BOB", "Bob Vance", "bob@veritas.local"
        )

        # Single recipient upload
        single_bytes = b"%PDF-1.7\nSingle recipient secret payload\x00\x01\xff"
        single_resp = _request(
            app,
            "POST",
            "/api/documents",
            files={"file": ("single_secret.pdf", single_bytes, "application/pdf")},
            data={
                "title": "Single Recipient Brief",
                "description": "One recipient test",
                "recipient_ids": [alice["id"]],
            },
        )
        assert single_resp.status_code == 201
        assert single_resp.json()["distribution_count"] == 1

        # Multi-recipient upload (encrypt once, separate envelopes)
        multi_bytes = (
            b"%PDF-1.7\nUNIQUE_PLAINTEXT_MARKER_VERITAS_MULTI\n\x00\xfe\xff"
        )
        multi_resp = _request(
            app,
            "POST",
            "/api/documents",
            files={"file": ("../../evil/path/multi_report.pdf", multi_bytes, "application/pdf")},
            data={
                "title": "Board Security Report",
                "description": "Shared confidential PDF",
                "recipient_ids": [alice["id"], bob["id"]],
            },
        )
        assert multi_resp.status_code == 201
        doc_data = multi_resp.json()
        doc_id = doc_data["id"]

        assert doc_data["original_filename"] == "multi_report.pdf"
        assert doc_data["original_sha256"] == hash_document_bytes(multi_bytes)
        assert doc_data["file_size_bytes"] == len(multi_bytes)
        assert doc_data["distribution_count"] == 2

        # Exactly 2 encrypted files on disk (one per uploaded document, never per recipient)
        enc_files = list(settings.encrypted_storage_dir.iterdir())
        assert len(enc_files) == 2
        for enc_file in enc_files:
            assert enc_file.suffix == ".enc"
            raw_disk = enc_file.read_bytes()
            assert b"UNIQUE_PLAINTEXT_MARKER_VERITAS_MULTI" not in raw_disk
            assert single_bytes not in raw_disk

        # Download packages for Alice and Bob
        pkg_a_resp = _request(
            app, "GET", f"/api/documents/{doc_id}/distributions/{alice['id']}/package"
        )
        pkg_b_resp = _request(
            app, "GET", f"/api/documents/{doc_id}/distributions/{bob['id']}/package"
        )
        assert pkg_a_resp.status_code == 200
        assert pkg_b_resp.status_code == 200

        ct_a, man_a, env_a_dict = _read_zip_package(pkg_a_resp.content)
        ct_b, man_b, env_b_dict = _read_zip_package(pkg_b_resp.content)

        # Both recipients get identical encrypted document bytes & ciphertext hash
        assert ct_a == ct_b
        assert hash_encrypted_bytes(ct_a) == doc_data["encrypted_sha256"]
        assert man_a["ciphertext_sha256"] == man_b["ciphertext_sha256"]
        assert man_a["plaintext_sha256"] == hash_document_bytes(multi_bytes)

        # Each recipient gets a distinct key envelope
        assert env_a_dict["kem_ciphertext_b64"] != env_b_dict["kem_ciphertext_b64"]
        assert env_a_dict["hkdf_salt_b64"] != env_b_dict["hkdf_salt_b64"]
        assert env_a_dict["wrapping_nonce_b64"] != env_b_dict["wrapping_nonce_b64"]
        assert env_a_dict["wrapped_dek_b64"] != env_b_dict["wrapped_dek_b64"]

        env_a = RecipientKeyEnvelope.from_dict(env_a_dict)
        env_b = RecipientKeyEnvelope.from_dict(env_b_dict)

        # Each recipient recovers the exact same DEK independently
        dek_a = unwrap_dek_from_envelope(
            env_a, alice_kem.secret_key, expected_recipient_id=alice["id"]
        )
        dek_b = unwrap_dek_from_envelope(
            env_b, bob_kem.secret_key, expected_recipient_id=bob["id"]
        )
        assert dek_a == dek_b
        assert len(dek_a) == 32

        # Package must never contain plaintext, DEK, or secret keys
        assert multi_bytes not in pkg_a_resp.content
        assert dek_a not in pkg_a_resp.content
        assert dek_a.hex().encode("ascii") not in pkg_a_resp.content
        assert alice_kem.secret_key not in pkg_a_resp.content

        # Cross-recipient decryption must fail
        with pytest.raises(EnvelopeError):
            unwrap_dek_from_envelope(env_b, alice_kem.secret_key)

        # Full package decryption matches original uploaded bytes
        bundle_a = _bundle_from_package(ct_a, man_a)
        bundle_b = _bundle_from_package(ct_b, man_b)
        assert (
            decrypt_document_with_envelope(
                bundle_a, env_a, alice_kem.secret_key, expected_recipient_id=alice["id"]
            )
            == multi_bytes
        )
        assert (
            decrypt_document_with_envelope(
                bundle_b, env_b, bob_kem.secret_key, expected_recipient_id=bob["id"]
            )
            == multi_bytes
        )

        # Verify SQLite stores no private keys or plaintext
        with session_factory() as db:
            dist_rows = db.scalars(
                select(DocumentDistribution).where(
                    DocumentDistribution.document_id == doc_id
                )
            ).all()
            assert len(dist_rows) == 2
            for row in dist_rows:
                assert dek_a.hex() not in row.serialized_envelope_json
    finally:
        engine.dispose()


def test_eligibility_and_upload_validation_rejections(tmp_path: Path) -> None:
    app, engine, _, _ = _build_test_context(tmp_path, max_upload_bytes=128)
    try:
        active, _, _ = _register_recipient(app, "REC-ACT", "Active User", "a@v.local")
        inactive, _, _ = _register_recipient(
            app, "REC-INACT", "Inactive User", "i@v.local"
        )
        revoked, _, _ = _register_recipient(app, "REC-REV", "Revoked User", "r@v.local")

        assert (
            _request(
                app,
                "PATCH",
                f"/api/recipients/{inactive['id']}",
                json={"status": "inactive"},
            ).status_code
            == 200
        )
        assert (
            _request(
                app,
                "POST",
                f"/api/recipients/{revoked['id']}/revoke",
                json={"reason": "Left project"},
            ).status_code
            == 200
        )

        valid_file = ("doc.pdf", b"%PDF-1.7\nValid body", "application/pdf")

        # Inactive recipient rejected
        r_inact = _request(
            app,
            "POST",
            "/api/documents",
            files={"file": valid_file},
            data={"title": "Test Doc", "recipient_ids": [inactive["id"]]},
        )
        assert r_inact.status_code == 409
        assert r_inact.json()["error"]["code"] == "RECIPIENT_NOT_ACTIVE"

        # Revoked recipient rejected
        r_rev = _request(
            app,
            "POST",
            "/api/documents",
            files={"file": valid_file},
            data={"title": "Test Doc", "recipient_ids": [revoked["id"]]},
        )
        assert r_rev.status_code == 409
        assert r_rev.json()["error"]["code"] == "RECIPIENT_REVOKED"

        # Unknown recipient rejected
        r_unk = _request(
            app,
            "POST",
            "/api/documents",
            files={"file": valid_file},
            data={
                "title": "Test Doc",
                "recipient_ids": ["00000000-0000-0000-0000-000000000000"],
            },
        )
        assert r_unk.status_code == 404
        assert r_unk.json()["error"]["code"] == "RECIPIENT_NOT_FOUND"

        # Duplicate recipient IDs rejected
        r_dup = _request(
            app,
            "POST",
            "/api/documents",
            files={"file": valid_file},
            data={"title": "Test Doc", "recipient_ids": [active["id"], active["id"]]},
        )
        assert r_dup.status_code == 422
        assert r_dup.json()["error"]["code"] == "DUPLICATE_RECIPIENT_ID"

        # Empty recipient selection rejected
        r_empty_rec = _request(
            app,
            "POST",
            "/api/documents",
            files={"file": valid_file},
            data={"title": "Test Doc", "recipient_ids": ["   "]},
        )
        assert r_empty_rec.status_code == 422
        assert r_empty_rec.json()["error"]["code"] == "EMPTY_RECIPIENT_SELECTION"

        # Empty file rejected
        r_empty_file = _request(
            app,
            "POST",
            "/api/documents",
            files={"file": ("empty.pdf", b"", "application/pdf")},
            data={"title": "Test Doc", "recipient_ids": [active["id"]]},
        )
        assert r_empty_file.status_code == 422
        assert r_empty_file.json()["error"]["code"] == "EMPTY_FILE"

        # Oversized file rejected
        r_big = _request(
            app,
            "POST",
            "/api/documents",
            files={"file": ("big.pdf", b"A" * 256, "application/pdf")},
            data={"title": "Test Doc", "recipient_ids": [active["id"]]},
        )
        assert r_big.status_code == 413
        assert r_big.json()["error"]["code"] == "FILE_TOO_LARGE"

        # Invalid title rejected
        r_bad_title = _request(
            app,
            "POST",
            "/api/documents",
            files={"file": valid_file},
            data={"title": "X", "recipient_ids": [active["id"]]},
        )
        assert r_bad_title.status_code == 422
        assert r_bad_title.json()["error"]["code"] == "INVALID_DOCUMENT_TITLE"
    finally:
        engine.dispose()


def test_storage_tampering_rollback_and_path_traversal(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app, engine, session_factory, settings = _build_test_context(tmp_path)
    try:
        alice, alice_kem, _ = _register_recipient(
            app, "REC-STOR", "Storage Tester", "stor@veritas.local"
        )

        # Path traversal protection check
        storage = EncryptedStorageService(settings.encrypted_storage_dir)
        with pytest.raises(VeritasAPIError) as exc_info:
            storage.resolve_safe_path("../outside.enc")
        assert exc_info.value.code == "INVALID_STORAGE_PATH"

        # Simulated DB commit failure must leave zero orphaned files or DB rows
        from sqlalchemy.orm import Session as OrmSession

        original_commit = OrmSession.commit
        fail_next = {"flag": True}

        def failing_commit(self):
            if fail_next["flag"]:
                fail_next["flag"] = False
                raise SQLAlchemyError("simulated commit failure")
            return original_commit(self)

        monkeypatch.setattr(OrmSession, "commit", failing_commit)

        failed_resp = _request(
            app,
            "POST",
            "/api/documents",
            files={"file": ("rollback.pdf", b"%PDF-1.7\nRollback test", "application/pdf")},
            data={"title": "Rollback Document", "recipient_ids": [alice["id"]]},
        )
        assert failed_resp.status_code == 500
        assert list(settings.encrypted_storage_dir.iterdir()) == []
        with session_factory() as db:
            assert db.scalars(select(Document)).all() == []
            assert db.scalars(select(DocumentDistribution)).all() == []

        # Normal upload succeeds
        ok_resp = _request(
            app,
            "POST",
            "/api/documents",
            files={"file": ("ok.pdf", b"%PDF-1.7\nIntegrity test", "application/pdf")},
            data={"title": "Integrity Check Doc", "recipient_ids": [alice["id"]]},
        )
        assert ok_resp.status_code == 201
        doc_id = ok_resp.json()["id"]

        # Tamper with ciphertext file on disk
        enc_files = list(settings.encrypted_storage_dir.iterdir())
        assert len(enc_files) == 1
        tampered = bytearray(enc_files[0].read_bytes())
        tampered[0] ^= 0xFF
        enc_files[0].write_bytes(bytes(tampered))

        pkg_resp = _request(
            app, "GET", f"/api/documents/{doc_id}/distributions/{alice['id']}/package"
        )
        assert pkg_resp.status_code == 500
        assert pkg_resp.json()["error"]["code"] == "STORAGE_INTEGRITY_ERROR"

        # Direct bundle tamper rejection via crypto_engine
        with session_factory() as db:
            doc = db.get(Document, doc_id)
            dist = db.scalar(
                select(DocumentDistribution).where(
                    DocumentDistribution.document_id == doc_id
                )
            )
            assert doc is not None and dist is not None
            bundle = EncryptedDocumentBundle(
                version=doc.envelope_version,
                document_id=doc.id,
                algorithm=doc.encryption_algorithm,
                nonce=base64.b64decode(doc.encryption_nonce_b64 or ""),
                ciphertext=bytes(tampered),
                plaintext_sha256=doc.original_sha256,
                ciphertext_sha256=doc.encrypted_sha256,
                aad_metadata={
                    "alg": doc.encryption_algorithm,
                    "doc_id": doc.id,
                    "doc_sha256": doc.original_sha256,
                    "ver": doc.envelope_version,
                },
            )
            env = RecipientKeyEnvelope.from_dict(
                json.loads(dist.serialized_envelope_json)
            )
            with pytest.raises(EnvelopeError):
                decrypt_document_with_envelope(bundle, env, alice_kem.secret_key)
    finally:
        engine.dispose()


def test_document_listing_details_distributions_and_missing_errors(
    tmp_path: Path,
) -> None:
    app, engine, _, _ = _build_test_context(tmp_path)
    try:
        alice, _, _ = _register_recipient(
            app, "REC-LIST-1", "List User 1", "l1@veritas.local"
        )
        bob, _, _ = _register_recipient(
            app, "REC-LIST-2", "List User 2", "l2@veritas.local"
        )

        for idx, (title, fname) in enumerate(
            [
                ("Quarterly Risk Brief", "risk_q1.pdf"),
                ("Incident Playbook", "playbook.pdf"),
                ("Architecture Blueprint", "arch_v2.pdf"),
            ]
        ):
            resp = _request(
                app,
                "POST",
                "/api/documents",
                files={"file": (fname, f"%PDF-1.7\nDoc {idx}".encode(), "application/pdf")},
                data={"title": title, "recipient_ids": [alice["id"]]},
            )
            assert resp.status_code == 201

        # Pagination
        p1 = _request(app, "GET", "/api/documents?page=1&page_size=2")
        assert p1.status_code == 200
        body = p1.json()
        assert body["total"] == 3
        assert body["total_pages"] == 2
        assert len(body["items"]) == 2
        assert "serialized_envelope_json" not in str(body)

        # Search by title / filename
        s_resp = _request(app, "GET", "/api/documents?search=playbook")
        assert s_resp.status_code == 200
        assert s_resp.json()["total"] == 1
        doc_id = s_resp.json()["items"][0]["id"]

        # Detail & distributions endpoints
        detail = _request(app, "GET", f"/api/documents/{doc_id}")
        assert detail.status_code == 200
        assert detail.json()["distribution_count"] == 1

        dists = _request(app, "GET", f"/api/documents/{doc_id}/distributions")
        assert dists.status_code == 200
        assert len(dists.json()["distributions"]) == 1
        assert dists.json()["distributions"][0]["recipient_id"] == alice["id"]

        # Missing document, invalid UUID, and missing recipient distribution errors
        assert _request(app, "GET", "/api/documents/not-a-uuid").status_code == 422
        assert (
            _request(
                app, "GET", "/api/documents/00000000-0000-0000-0000-000000000000"
            ).status_code
            == 404
        )
        missing_pkg = _request(
            app, "GET", f"/api/documents/{doc_id}/distributions/{bob['id']}/package"
        )
        assert missing_pkg.status_code == 404
        assert missing_pkg.json()["error"]["code"] == "DISTRIBUTION_NOT_FOUND"
    finally:
        engine.dispose()


def test_package_download_filename_uses_doc_slug_recipient_code_and_short_id(
    tmp_path: Path,
) -> None:
    app, engine, _, _ = _build_test_context(tmp_path)
    try:
        alice, _, _ = _register_recipient(app, "ALICE-01", "Alice", "alice-fn@v.local")
        bob, _, _ = _register_recipient(app, "BOB-02", "Bob", "bob-fn@v.local")

        up = _request(
            app,
            "POST",
            "/api/documents",
            files={"file": ("board_deck.pdf", b"%PDF-1.7\nFilename test", "application/pdf")},
            data={
                "title": "Board Security Briefing: Q4 / Draft!",
                "recipient_ids": [alice["id"], bob["id"]],
            },
        )
        assert up.status_code == 201
        doc_id = up.json()["id"]
        short_id = doc_id.split("-")[0]

        alice_pkg = _request(
            app, "GET", f"/api/documents/{doc_id}/distributions/{alice['id']}/package"
        )
        assert alice_pkg.status_code == 200
        assert (
            alice_pkg.headers.get("content-disposition")
            == f'attachment; filename="board-security-briefing-q4-draft-ALICE-01-{short_id}.zip"'
        )

        bob_pkg = _request(
            app, "GET", f"/api/documents/{doc_id}/distributions/{bob['id']}/package"
        )
        assert bob_pkg.status_code == 200
        assert (
            bob_pkg.headers.get("content-disposition")
            == f'attachment; filename="board-security-briefing-q4-draft-BOB-02-{short_id}.zip"'
        )

        # Symbol-only title falls back safely to original PDF stem
        sym_up = _request(
            app,
            "POST",
            "/api/documents",
            files={"file": ("audit_schedule.pdf", b"%PDF-1.7\nSymbol title", "application/pdf")},
            data={"title": "!!!", "recipient_ids": [alice["id"]]},
        )
        assert sym_up.status_code == 201
        sym_id = sym_up.json()["id"]
        sym_short = sym_id.split("-")[0]
        sym_pkg = _request(
            app, "GET", f"/api/documents/{sym_id}/distributions/{alice['id']}/package"
        )
        assert sym_pkg.status_code == 200
        assert (
            sym_pkg.headers.get("content-disposition")
            == f'attachment; filename="audit-schedule-ALICE-01-{sym_short}.zip"'
        )
    finally:
        engine.dispose()
