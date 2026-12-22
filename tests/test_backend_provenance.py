"""Backend API verification, persistence, idempotency, and security tests for provenance events."""

from __future__ import annotations

import asyncio
import base64
import uuid
from pathlib import Path

import httpx
import pymupdf
from sqlalchemy import select

from backend.app.core.config import Settings
from backend.app.db.init_db import init_db
from backend.app.db.session import build_engine, create_session_factory, get_db
from backend.app.main import create_app
from backend.app.models.provenance import ProvenanceEventRecord
from desktop.app.config import DesktopConfig
from desktop.app.decryptor import decrypt_verified_package
from desktop.app.package_importer import inspect_and_load_package
from desktop.app.vault import Argon2idParams, KeyVaultManager
from shared.provenance import build_provenance_event, sign_provenance_event


def _fast_params() -> Argon2idParams:
    return Argon2idParams(time_cost=1, memory_cost=8192, parallelism=1)


def _make_pdf_bytes() -> bytes:
    doc = pymupdf.open()
    page = doc.new_page(width=612, height=792)
    page.insert_text((72, 96), "VERITAS Backend Provenance Verification PDF", fontsize=14)
    page.draw_rect(pymupdf.Rect(72, 140, 540, 680), color=(0.15, 0.25, 0.45), width=1.5)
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


def _setup_env(tmp_path: Path):
    db_file = tmp_path / "backend" / "veritas_prov.db"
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
    alice_mgr.create_identity("Alice-Backend-Prov!2026")
    alice_pub = alice_mgr.export_public_identity_dict()

    bob_mgr = KeyVaultManager(
        DesktopConfig(data_dir=tmp_path / "bob_vault"),
        argon2_params=_fast_params(),
    )
    bob_mgr.create_identity("Bob-Backend-Prov!2026")
    bob_pub = bob_mgr.export_public_identity_dict()

    reg_a = _request(
        app,
        "POST",
        "/api/recipients",
        json={
            "recipient_code": "REC-BK-A",
            "full_name": "Alice Backend",
            "email": "alice.backend@veritas.local",
            **alice_pub["registration_payload"],
        },
    )
    assert reg_a.status_code == 201
    alice_id = reg_a.json()["id"]
    alice_mgr.bind_registered_recipient_id(alice_id)

    reg_b = _request(
        app,
        "POST",
        "/api/recipients",
        json={
            "recipient_code": "REC-BK-B",
            "full_name": "Bob Backend",
            "email": "bob.backend@veritas.local",
            **bob_pub["registration_payload"],
        },
    )
    assert reg_b.status_code == 201
    bob_id = reg_b.json()["id"]
    bob_mgr.bind_registered_recipient_id(bob_id)

    # Upload encrypted document ONLY to Alice (Bob is NOT authorized for this doc)
    pdf_bytes = _make_pdf_bytes()
    upload = _request(
        app,
        "POST",
        "/api/documents",
        files={"file": ("secret_board_memo.pdf", pdf_bytes, "application/pdf")},
        data={"title": "Board Memo", "recipient_ids": [alice_id]},
    )
    assert upload.status_code == 201
    doc_data = upload.json()
    doc_id = doc_data["id"]

    pkg_resp = _request(
        app, "GET", f"/api/documents/{doc_id}/distributions/{alice_id}/package"
    )
    assert pkg_resp.status_code == 200
    pkg_path = tmp_path / "alice_board_memo.zip"
    pkg_path.write_bytes(pkg_resp.content)

    return app, session_factory, engine, alice_mgr, alice_id, bob_mgr, bob_id, doc_data, pkg_path


def test_backend_verifies_persists_pending_ledger_and_enforces_idempotency_conflicts(
    tmp_path: Path,
) -> None:
    app, session_factory, engine, alice_mgr, alice_id, _, _, doc_data, pkg_path = _setup_env(
        tmp_path
    )
    try:
        dec_result = decrypt_verified_package(inspect_and_load_package(pkg_path), alice_mgr)
        assert dec_result.signed_provenance is not None
        payload = dec_result.signed_provenance.to_dict()

        # 1. Valid submission -> 201 Created, pending_ledger, verified_by_server=True
        resp = _request(app, "POST", "/api/provenance", json=payload)
        assert resp.status_code == 201, resp.text
        body = resp.json()
        assert body["event_id"] == dec_result.provenance_event_id
        assert body["document_id"] == doc_data["id"]
        assert body["recipient_id"] == alice_id
        assert body["watermark_id"] == dec_result.watermark_id_hex
        assert body["ledger_status"] == "pending_ledger"
        assert body["verified_by_server"] is True
        assert body["idempotent_replay"] is False
        assert body["canonical_event_hash"] == dec_result.signed_provenance.event_hash_hex()

        # 2. Exact identical replay -> 200 OK, idempotent_replay=True, no duplicate DB row
        replay_resp = _request(app, "POST", "/api/provenance", json=payload)
        assert replay_resp.status_code == 200, replay_resp.text
        replay_body = replay_resp.json()
        assert replay_body["idempotent_replay"] is True
        assert replay_body["event_id"] == dec_result.provenance_event_id

        with session_factory() as db:
            rows = db.scalars(select(ProvenanceEventRecord)).all()
            assert len(rows) == 1

        # 3. Same event_id with DIFFERENT valid signature / altered watermark_id -> 409 Conflict
        alice_unlocked = alice_mgr.get_unlocked_identity()
        conflicting_event = build_provenance_event(
            event_id=dec_result.provenance_event_id,
            document_id=doc_data["id"],
            recipient_id=alice_id,
            session_id=str(uuid.uuid4()),
            watermark_id="ab" * 16,
            original_sha256=doc_data["original_sha256"],
            watermarked_sha256="cd" * 32,
            key_fingerprint=alice_unlocked.metadata.dsa_key_fingerprint,
        )
        conflicting_signed = sign_provenance_event(
            conflicting_event,
            dsa_secret_key=alice_unlocked.dsa_keypair.secret_key,
            dsa_public_key=alice_unlocked.metadata.dsa_public_key,
        )
        conflict_resp = _request(app, "POST", "/api/provenance", json=conflicting_signed.to_dict())
        assert conflict_resp.status_code == 409
        assert conflict_resp.json()["error"]["code"] == "PROVENANCE_CONFLICT"

        # 4. Retrieval endpoints GET /api/provenance and GET /api/provenance/{event_id}
        list_resp = _request(
            app,
            "GET",
            "/api/provenance",
            params={"document_id": doc_data["id"], "ledger_status": "pending_ledger"},
        )
        assert list_resp.status_code == 200
        assert list_resp.json()["total"] == 1
        assert list_resp.json()["items"][0]["event_id"] == dec_result.provenance_event_id

        detail_resp = _request(app, "GET", f"/api/provenance/{dec_result.provenance_event_id}")
        assert detail_resp.status_code == 200
        assert detail_resp.json()["canonical_event_hash"] == body["canonical_event_hash"]
    finally:
        engine.dispose()


def test_backend_rejects_forgeries_mismatches_unauthorized_recipients_and_accepts_revoked_history(
    tmp_path: Path,
) -> None:
    app, _, engine, alice_mgr, alice_id, bob_mgr, bob_id, doc_data, pkg_path = _setup_env(
        tmp_path
    )
    try:
        dec_result = decrypt_verified_package(inspect_and_load_package(pkg_path), alice_mgr)
        assert dec_result.signed_provenance is not None
        valid_payload = dec_result.signed_provenance.to_dict()

        # 1. Tampered event field with Alice's old signature -> 400 INVALID_PROVENANCE_SIGNATURE
        tampered = json_clone(valid_payload)
        tampered["event"]["event_id"] = str(uuid.uuid4())
        tampered["event"]["watermarked_sha256"] = "11" * 32
        r_tampered = _request(app, "POST", "/api/provenance", json=tampered)
        assert r_tampered.status_code == 400
        assert r_tampered.json()["error"]["code"] == "INVALID_PROVENANCE_SIGNATURE"

        # 2. Forged ML-DSA-65 signature (flipped byte) -> 400 INVALID_PROVENANCE_SIGNATURE
        forged = json_clone(valid_payload)
        forged["event"]["event_id"] = str(uuid.uuid4())
        sig_bytes = bytearray(base64.b64decode(forged["signature_b64"]))
        sig_bytes[5] ^= 0x55
        forged["signature_b64"] = base64.b64encode(bytes(sig_bytes)).decode("ascii")
        r_forged = _request(app, "POST", "/api/provenance", json=forged)
        assert r_forged.status_code == 400
        assert r_forged.json()["error"]["code"] == "INVALID_PROVENANCE_SIGNATURE"

        # 3. Signed by Bob while claiming Alice's recipient_id -> fingerprint / key mismatch (400)
        bob_unlocked = bob_mgr.get_unlocked_identity()
        impersonate_event = build_provenance_event(
            event_id=str(uuid.uuid4()),
            document_id=doc_data["id"],
            recipient_id=alice_id,
            session_id=str(uuid.uuid4()),
            watermark_id="22" * 16,
            original_sha256=doc_data["original_sha256"],
            watermarked_sha256="33" * 32,
            key_fingerprint=bob_unlocked.metadata.dsa_key_fingerprint,
        )
        impersonate_signed = sign_provenance_event(
            impersonate_event,
            dsa_secret_key=bob_unlocked.dsa_keypair.secret_key,
            dsa_public_key=bob_unlocked.metadata.dsa_public_key,
        )
        r_imp = _request(app, "POST", "/api/provenance", json=impersonate_signed.to_dict())
        assert r_imp.status_code == 400
        assert r_imp.json()["error"]["code"] == "KEY_FINGERPRINT_MISMATCH"

        # 4. Bob signing for himself against a document NOT distributed to Bob -> 404 DISTRIBUTION_NOT_FOUND
        bob_unauth_event = build_provenance_event(
            event_id=str(uuid.uuid4()),
            document_id=doc_data["id"],
            recipient_id=bob_id,
            session_id=str(uuid.uuid4()),
            watermark_id="44" * 16,
            original_sha256=doc_data["original_sha256"],
            watermarked_sha256="55" * 32,
            key_fingerprint=bob_unlocked.metadata.dsa_key_fingerprint,
        )
        bob_unauth_signed = sign_provenance_event(
            bob_unauth_event,
            dsa_secret_key=bob_unlocked.dsa_keypair.secret_key,
            dsa_public_key=bob_unlocked.metadata.dsa_public_key,
        )
        r_unauth = _request(app, "POST", "/api/provenance", json=bob_unauth_signed.to_dict())
        assert r_unauth.status_code == 404
        assert r_unauth.json()["error"]["code"] == "DISTRIBUTION_NOT_FOUND"

        # 5. Unknown document / recipient -> 404
        unknown_doc = json_clone(valid_payload)
        unknown_doc["event"]["document_id"] = str(uuid.uuid4())
        r_udoc = _request(app, "POST", "/api/provenance", json=unknown_doc)
        assert r_udoc.status_code == 404
        assert r_udoc.json()["error"]["code"] == "DOCUMENT_NOT_FOUND"

        # 6. Original SHA-256 mismatch -> 422
        bad_hash = json_clone(valid_payload)
        bad_hash["event"]["original_sha256"] = "00" * 32
        r_bhash = _request(app, "POST", "/api/provenance", json=bad_hash)
        assert r_bhash.status_code == 422
        assert r_bhash.json()["error"]["code"] == "DOCUMENT_HASH_MISMATCH"

        # 7. Reject unexpected secret field -> 422
        secret_field = json_clone(valid_payload)
        secret_field["event"]["dsa_secret_key"] = "forbidden"
        r_sec = _request(app, "POST", "/api/provenance", json=secret_field)
        assert r_sec.status_code == 422

        # 8. Valid signed provenance submitted AFTER recipient revocation is still accepted
        revoke_resp = _request(
            app,
            "POST",
            f"/api/recipients/{alice_id}/revoke",
            json={"reason": "Key rotation audit"},
        )
        assert revoke_resp.status_code == 200
        r_after_revoke = _request(app, "POST", "/api/provenance", json=valid_payload)
        assert r_after_revoke.status_code == 201
        assert r_after_revoke.json()["verified_by_server"] is True
        assert r_after_revoke.json()["ledger_status"] == "pending_ledger"
    finally:
        engine.dispose()


def json_clone(obj: dict) -> dict:
    import json

    return json.loads(json.dumps(obj))
