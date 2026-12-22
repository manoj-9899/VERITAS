"""Automated tests for recipient management, key validation, revocation, and DB constraints."""

from __future__ import annotations

import asyncio
import base64
from pathlib import Path
from uuid import UUID

import httpx
import pytest
from sqlalchemy import inspect
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from backend.app.core.config import Settings
from backend.app.db.init_db import init_db
from backend.app.db.session import build_engine, create_session_factory, get_db
from backend.app.main import create_app
from backend.app.models.document import Document
from backend.app.models.recipient import Recipient
from backend.app.services.recipient_service import ensure_recipient_eligible_for_distribution
from backend.app.core.exceptions import VeritasAPIError
from crypto_engine.hashing import public_key_fingerprint
from crypto_engine.kem import generate_kem_keypair
from crypto_engine.signatures import generate_signing_keypair


def _build_test_context(tmp_path: Path):
    """Create an isolated FastAPI app and SQLite session factory for recipient tests."""
    db_file = tmp_path / "storage" / "database" / "veritas_recipients_test.db"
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
    return app, engine, session_factory


def _make_registration_payload(
    code: str = "REC-001",
    full_name: str = "Alice Mercer",
    email: str | None = "alice@veritas.local",
    department: str | None = "Security Engineering",
    designation: str | None = "Lead Analyst",
) -> tuple[dict, bytes, bytes]:
    kem_kp = generate_kem_keypair()
    dsa_kp = generate_signing_keypair()
    payload = {
        "recipient_code": code,
        "full_name": full_name,
        "email": email,
        "department": department,
        "designation": designation,
        "kem_algorithm": "ML-KEM-768",
        "kem_public_key_b64": base64.b64encode(kem_kp.public_key).decode("ascii"),
        "dsa_algorithm": "ML-DSA-65",
        "dsa_public_key_b64": base64.b64encode(dsa_kp.public_key).decode("ascii"),
    }
    return payload, kem_kp.public_key, dsa_kp.public_key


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


def test_register_recipient_and_verify_fingerprints_and_key_info(tmp_path: Path) -> None:
    app, engine, _ = _build_test_context(tmp_path)
    try:
        payload, kem_pk, dsa_pk = _make_registration_payload()
        resp = _request(app, "POST", "/api/recipients", json=payload)
        assert resp.status_code == 201
        data = resp.json()

        assert data["recipient_code"] == "REC-001"
        assert data["full_name"] == "Alice Mercer"
        assert data["email"] == "alice@veritas.local"
        assert data["status"] == "active"
        assert data["eligible_for_distribution"] is True
        assert data["kem_algorithm"] == "ML-KEM-768"
        assert data["dsa_algorithm"] == "ML-DSA-65"
        assert data["kem_key_fingerprint"] == public_key_fingerprint(kem_pk)
        assert data["dsa_key_fingerprint"] == public_key_fingerprint(dsa_pk)

        key_info_resp = _request(
            app, "GET", f"/api/recipients/{data['id']}/key-info"
        )
        assert key_info_resp.status_code == 200
        key_info = key_info_resp.json()
        assert key_info["kem_public_key_bytes"] == 1184
        assert key_info["dsa_public_key_bytes"] == 1952
        assert key_info["kem_key_fingerprint"] == public_key_fingerprint(kem_pk)
        assert key_info["dsa_key_fingerprint"] == public_key_fingerprint(dsa_pk)
        assert key_info["eligible_for_distribution"] is True
    finally:
        engine.dispose()


def test_invalid_public_keys_are_rejected(tmp_path: Path) -> None:
    app, engine, _ = _build_test_context(tmp_path)
    try:
        # Wrong ML-KEM public key size
        bad_kem, _, _ = _make_registration_payload(code="REC-BAD-KEM")
        bad_kem["kem_public_key_b64"] = base64.b64encode(b"too-short").decode("ascii")
        resp = _request(app, "POST", "/api/recipients", json=bad_kem)
        assert resp.status_code == 422
        assert resp.json()["error"]["code"] == "INVALID_PUBLIC_KEY"

        # Wrong ML-DSA public key size
        bad_dsa, _, _ = _make_registration_payload(
            code="REC-BAD-DSA", email="dsa@veritas.local"
        )
        bad_dsa["dsa_public_key_b64"] = base64.b64encode(b"x" * 64).decode("ascii")
        resp = _request(app, "POST", "/api/recipients", json=bad_dsa)
        assert resp.status_code == 422
        assert resp.json()["error"]["code"] == "INVALID_PUBLIC_KEY"

        # Unsupported algorithm identifier
        bad_alg, _, _ = _make_registration_payload(
            code="REC-BAD-ALG", email="alg@veritas.local"
        )
        bad_alg["kem_algorithm"] = "RSA-2048"
        resp = _request(app, "POST", "/api/recipients", json=bad_alg)
        assert resp.status_code == 422
        assert resp.json()["error"]["code"] == "UNSUPPORTED_KEY_ALGORITHM"

        # Malformed base64
        bad_b64, _, _ = _make_registration_payload(
            code="REC-BAD-B64", email="b64@veritas.local"
        )
        bad_b64["dsa_public_key_b64"] = "%%%not-base64%%%"
        resp = _request(app, "POST", "/api/recipients", json=bad_b64)
        assert resp.status_code == 422
        assert resp.json()["error"]["code"] == "INVALID_PUBLIC_KEY"
    finally:
        engine.dispose()


def test_duplicate_code_and_duplicate_email_rejected(tmp_path: Path) -> None:
    app, engine, _ = _build_test_context(tmp_path)
    try:
        p1, _, _ = _make_registration_payload(code="REC-100", email="dup@veritas.local")
        assert _request(app, "POST", "/api/recipients", json=p1).status_code == 201

        # Duplicate recipient_code
        p2, _, _ = _make_registration_payload(code="REC-100", email="other@veritas.local")
        r2 = _request(app, "POST", "/api/recipients", json=p2)
        assert r2.status_code == 409
        assert r2.json()["error"]["code"] == "DUPLICATE_RECIPIENT_CODE"

        # Duplicate email (case-insensitive normalization)
        p3, _, _ = _make_registration_payload(code="REC-101", email="DUP@veritas.local")
        r3 = _request(app, "POST", "/api/recipients", json=p3)
        assert r3.status_code == 409
        assert r3.json()["error"]["code"] == "DUPLICATE_EMAIL"

        # Multiple recipients without email should succeed
        p4, _, _ = _make_registration_payload(code="REC-102", email=None)
        p5, _, _ = _make_registration_payload(code="REC-103", email=None)
        assert _request(app, "POST", "/api/recipients", json=p4).status_code == 201
        assert _request(app, "POST", "/api/recipients", json=p5).status_code == 201
    finally:
        engine.dispose()


def test_list_pagination_search_filtering_and_detail_retrieval(tmp_path: Path) -> None:
    app, engine, _ = _build_test_context(tmp_path)
    try:
        entries = [
            ("REC-A", "Alice Johnson", "alice@corp.local", "Forensics"),
            ("REC-B", "Bob Vance", "bob@corp.local", "Cryptography"),
            ("REC-C", "Charlie Day", "charlie@corp.local", "Forensics"),
        ]
        created_ids = []
        for code, name, mail, dept in entries:
            p, _, _ = _make_registration_payload(
                code=code, full_name=name, email=mail, department=dept
            )
            r = _request(app, "POST", "/api/recipients", json=p)
            assert r.status_code == 201
            created_ids.append(r.json()["id"])

        # Mark REC-B inactive
        patch_r = _request(
            app, "PATCH", f"/api/recipients/{created_ids[1]}", json={"status": "inactive"}
        )
        assert patch_r.status_code == 200

        # Pagination
        page1 = _request(app, "GET", "/api/recipients?page=1&page_size=2")
        assert page1.status_code == 200
        body1 = page1.json()
        assert body1["total"] == 3
        assert body1["total_pages"] == 2
        assert len(body1["items"]) == 2

        # Search
        search_r = _request(app, "GET", "/api/recipients?search=Forensics")
        assert search_r.status_code == 200
        assert search_r.json()["total"] == 2

        # Status filtering
        inactive_r = _request(app, "GET", "/api/recipients?status=inactive")
        assert inactive_r.status_code == 200
        assert inactive_r.json()["total"] == 1
        assert inactive_r.json()["items"][0]["recipient_code"] == "REC-B"

        # Detail retrieval & missing/invalid UUID handling
        detail_r = _request(app, "GET", f"/api/recipients/{created_ids[0]}")
        assert detail_r.status_code == 200
        assert detail_r.json()["recipient_code"] == "REC-A"

        assert _request(app, "GET", "/api/recipients/not-a-uuid").status_code == 422
        assert (
            _request(
                app, "GET", "/api/recipients/00000000-0000-0000-0000-000000000000"
            ).status_code
            == 404
        )
    finally:
        engine.dispose()


def test_profile_update_revocation_and_eligibility_rejection(tmp_path: Path) -> None:
    app, engine, session_factory = _build_test_context(tmp_path)
    try:
        p, _, _ = _make_registration_payload(code="REC-REV", email="rev@veritas.local")
        created = _request(app, "POST", "/api/recipients", json=p).json()
        rid = created["id"]

        # Update permitted fields
        upd = _request(
            app,
            "PATCH",
            f"/api/recipients/{rid}",
            json={"department": "Incident Response", "designation": "Auditor"},
        )
        assert upd.status_code == 200
        assert upd.json()["department"] == "Incident Response"
        assert upd.json()["kem_key_fingerprint"] == created["kem_key_fingerprint"]

        # Attempt silent public-key replacement via PATCH -> rejected
        bad_upd = _request(
            app,
            "PATCH",
            f"/api/recipients/{rid}",
            json={"kem_public_key_b64": "AAAA"},
        )
        assert bad_upd.status_code == 422

        # Eligible while active
        with session_factory() as db:
            eligible_rec = ensure_recipient_eligible_for_distribution(db, UUID(rid))
            assert eligible_rec.recipient_code == "REC-REV"

        # Revoke recipient
        rev = _request(
            app,
            "POST",
            f"/api/recipients/{rid}/revoke",
            json={"reason": "Device decommissioned"},
        )
        assert rev.status_code == 200
        rev_data = rev.json()
        assert rev_data["status"] == "revoked"
        assert rev_data["eligible_for_distribution"] is False
        assert rev_data["revoked_at"] is not None
        assert rev_data["revocation_reason"] == "Device decommissioned"

        # Double revocation rejected
        assert _request(app, "POST", f"/api/recipients/{rid}/revoke").status_code == 409

        # Reactivation via PATCH rejected
        assert (
            _request(app, "PATCH", f"/api/recipients/{rid}", json={"status": "active"}).status_code
            == 409
        )

        # Distribution eligibility service rejects revoked recipient
        with session_factory() as db:
            with pytest.raises(VeritasAPIError) as exc_info:
                ensure_recipient_eligible_for_distribution(db, UUID(rid))
            assert exc_info.value.code == "RECIPIENT_REVOKED"
    finally:
        engine.dispose()


def test_database_constraints_and_document_recipient_relationship(
    tmp_path: Path,
) -> None:
    _, engine, session_factory = _build_test_context(tmp_path)
    try:
        inspector = inspect(engine)
        tables = set(inspector.get_table_names())
        assert {"system_metadata", "recipients", "documents"}.issubset(tables)

        recipient_cols = {col["name"] for col in inspector.get_columns("recipients")}
        assert "kem_private_key" not in recipient_cols
        assert "dsa_private_key" not in recipient_cols

        kem_kp = generate_kem_keypair()
        dsa_kp = generate_signing_keypair()

        with session_factory() as db:
            rec = Recipient(
                recipient_code="REC-REL-1",
                full_name="Relation User",
                email="rel@veritas.local",
                status="active",
                kem_algorithm="ML-KEM-768",
                kem_public_key=kem_kp.public_key,
                kem_key_fingerprint=public_key_fingerprint(kem_kp.public_key),
                dsa_algorithm="ML-DSA-65",
                dsa_public_key=dsa_kp.public_key,
                dsa_key_fingerprint=public_key_fingerprint(dsa_kp.public_key),
            )
            db.add(rec)
            db.flush()

            doc = Document(
                title="Audit Charter",
                original_filename="charter.pdf",
                description="Prepared document metadata model test",
                original_sha256="a" * 64,
                encrypted_sha256="b" * 64,
                encryption_algorithm="AES-256-GCM",
                file_size_bytes=2048,
                status="encrypted",
                created_by="admin",
                created_by_recipient_id=rec.id,
            )
            db.add(doc)
            db.commit()

            db.refresh(rec)
            assert len(rec.created_documents) == 1
            assert rec.created_documents[0].title == "Audit Charter"

            # Violating CHECK constraint on Recipient.status must fail at SQLite level
            bad_rec = Recipient(
                recipient_code="REC-BAD-STATUS",
                full_name="Bad Status",
                status="compromised",
                kem_algorithm="ML-KEM-768",
                kem_public_key=kem_kp.public_key,
                kem_key_fingerprint=public_key_fingerprint(kem_kp.public_key),
                dsa_algorithm="ML-DSA-65",
                dsa_public_key=dsa_kp.public_key,
                dsa_key_fingerprint=public_key_fingerprint(dsa_kp.public_key),
            )
            db.add(bad_rec)
            with pytest.raises(IntegrityError):
                db.commit()
            db.rollback()
    finally:
        engine.dispose()


def test_validation_errors_malformed_json_fingerprints_and_cors_headers(
    tmp_path: Path,
) -> None:
    app, engine, _ = _build_test_context(tmp_path)
    allowed_origin = "http://127.0.0.1:5173"
    disallowed_origin = "http://evil.example:9999"
    try:
        # 1. Preflight OPTIONS succeeds with explicit allowed origin (no wildcard)
        pre = _request(
            app,
            "OPTIONS",
            "/api/recipients",
            headers={
                "Origin": allowed_origin,
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "content-type",
            },
        )
        assert pre.status_code == 200
        assert pre.headers.get("access-control-allow-origin") == allowed_origin

        # Disallowed origin preflight rejected without Access-Control-Allow-Origin
        bad_pre = _request(
            app,
            "OPTIONS",
            "/api/recipients",
            headers={
                "Origin": disallowed_origin,
                "Access-Control-Request-Method": "POST",
            },
        )
        assert bad_pre.status_code == 400
        assert "access-control-allow-origin" not in bad_pre.headers

        # 2. Pydantic field_validator ValueError (invalid email 'alice@demo') returns 422 JSON + CORS
        bad_email, _, _ = _make_registration_payload(
            code="REC-BAD-EMAIL", email="alice@demo"
        )
        r_email = _request(
            app,
            "POST",
            "/api/recipients",
            json=bad_email,
            headers={"Origin": allowed_origin},
        )
        assert r_email.status_code == 422
        assert r_email.headers.get("access-control-allow-origin") == allowed_origin
        err_email = r_email.json()["error"]
        assert err_email["code"] == "VALIDATION_ERROR"
        assert "Invalid email address format" in err_email["message"]
        assert isinstance(err_email["details"], list)

        # 3. Malformed JSON returns clean 422 + CORS
        r_malformed = _request(
            app,
            "POST",
            "/api/recipients",
            content=b"{not-valid-json",
            headers={
                "Content-Type": "application/json",
                "Origin": allowed_origin,
            },
        )
        assert r_malformed.status_code == 422
        assert r_malformed.headers.get("access-control-allow-origin") == allowed_origin
        assert r_malformed.json()["error"]["code"] == "VALIDATION_ERROR"

        # 4. Missing required fields returns 422 + CORS
        r_missing = _request(
            app,
            "POST",
            "/api/recipients",
            json={"recipient_code": "REC-ONLY-CODE"},
            headers={"Origin": allowed_origin},
        )
        assert r_missing.status_code == 422
        assert r_missing.headers.get("access-control-allow-origin") == allowed_origin
        assert r_missing.json()["error"]["code"] == "VALIDATION_ERROR"

        # 5. Private-key extra fields strictly forbidden
        with_secret, _, _ = _make_registration_payload(
            code="REC-SECRET", email="sec@veritas.local"
        )
        with_secret["kem_secret_key_b64"] = "AAAA"
        r_secret = _request(
            app,
            "POST",
            "/api/recipients",
            json=with_secret,
            headers={"Origin": allowed_origin},
        )
        assert r_secret.status_code == 422
        assert r_secret.headers.get("access-control-allow-origin") == allowed_origin

        # 6. Fingerprint verification: mismatched fingerprint rejected (422)
        bad_fp, kem_pk, dsa_pk = _make_registration_payload(
            code="REC-BAD-FP", email="fp@veritas.local"
        )
        bad_fp["kem_key_fingerprint"] = "0" * 64
        bad_fp["dsa_key_fingerprint"] = public_key_fingerprint(dsa_pk)
        r_fp = _request(
            app,
            "POST",
            "/api/recipients",
            json=bad_fp,
            headers={"Origin": allowed_origin},
        )
        assert r_fp.status_code == 422
        assert r_fp.headers.get("access-control-allow-origin") == allowed_origin
        assert r_fp.json()["error"]["code"] == "KEY_FINGERPRINT_MISMATCH"

        # 7. Matching fingerprints succeed (201), and re-registering same keys returns 409
        good_fp = dict(bad_fp)
        good_fp["recipient_code"] = "REC-GOOD-FP"
        good_fp["kem_key_fingerprint"] = public_key_fingerprint(kem_pk)
        r_ok = _request(
            app,
            "POST",
            "/api/recipients",
            json=good_fp,
            headers={"Origin": allowed_origin},
        )
        assert r_ok.status_code == 201
        assert r_ok.headers.get("access-control-allow-origin") == allowed_origin

        dup_keys = dict(good_fp)
        dup_keys["recipient_code"] = "REC-DUP-KEYS"
        dup_keys["email"] = "dupkeys@veritas.local"
        r_dup_keys = _request(
            app,
            "POST",
            "/api/recipients",
            json=dup_keys,
            headers={"Origin": allowed_origin},
        )
        assert r_dup_keys.status_code == 409
        assert r_dup_keys.headers.get("access-control-allow-origin") == allowed_origin
        assert r_dup_keys.json()["error"]["code"] == "DUPLICATE_PUBLIC_KEY"
    finally:
        engine.dispose()


def test_database_failure_and_unhandled_500_preserve_cors_headers(
    tmp_path: Path,
) -> None:
    app, engine, session_factory = _build_test_context(tmp_path)
    allowed_origin = "http://127.0.0.1:5173"

    def broken_db():
        session = session_factory()

        def failing_commit():
            raise SQLAlchemyError("simulated disk I/O error on /secret/veritas.db")

        session.commit = failing_commit  # type: ignore[method-assign]
        try:
            yield session
        finally:
            session.close()

    try:
        # Obtain and cache admin session before overriding get_db with broken_db
        assert _request(app, "GET", "/api/recipients").status_code == 200
        app.dependency_overrides[get_db] = broken_db
        payload, _, _ = _make_registration_payload(
            code="REC-DB-ERR", email="dberr@veritas.local"
        )
        r_db = _request(
            app,
            "POST",
            "/api/recipients",
            json=payload,
            headers={"Origin": allowed_origin},
        )
        assert r_db.status_code == 500
        assert r_db.headers.get("access-control-allow-origin") == allowed_origin
        body = r_db.json()["error"]
        assert body["code"] == "DATABASE_ERROR"
        assert "/secret/veritas.db" not in body["message"]

        # Also simulate an unexpected non-SQLAlchemy crash in a route
        @app.get("/api/_test-crash")
        def _crash():
            raise RuntimeError("sensitive internal traceback detail")

        r_crash = _request(
            app,
            "GET",
            "/api/_test-crash",
            headers={"Origin": allowed_origin},
        )
        assert r_crash.status_code == 500
        assert r_crash.headers.get("access-control-allow-origin") == allowed_origin
        crash_body = r_crash.json()["error"]
        assert crash_body["code"] == "INTERNAL_SERVER_ERROR"
        assert "sensitive internal" not in crash_body["message"]
    finally:
        engine.dispose()
