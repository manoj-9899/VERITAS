"""Tests for offline SQLite authentication, HMAC-SHA256 sessions, and strict RBAC."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from pathlib import Path
import uuid

import httpx

from backend.app.core.auth import AUTH_COOKIE_NAME, issue_signed_session_token
from backend.app.core.config import Settings
from backend.app.db.init_db import init_db
from backend.app.db.session import build_engine, create_session_factory, get_db
from backend.app.main import create_app
from backend.app.models.auth import AuthSession, AuthUser
from sqlalchemy import select


def _build_auth_app(tmp_path: Path):
    db_file = tmp_path / "backend" / "auth_rbac.db"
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
        auth_token_secret="test-auth-hmac-secret-at-least-32-bytes-long",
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


def _req(app, method: str, url: str, **kwargs) -> httpx.Response:
    cookies = kwargs.pop("cookies", None)

    async def _run():
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://testserver", cookies=cookies
        ) as client:
            return await client.request(method, url, **kwargs)

    return asyncio.run(_run())


def test_public_endpoints_remain_accessible_while_protected_routes_return_401(
    tmp_path: Path,
) -> None:
    app, engine, _, _ = _build_auth_app(tmp_path)
    try:
        assert _req(app, "GET", "/").status_code == 200
        assert _req(app, "GET", "/api/system/health").status_code == 200
        assert _req(app, "GET", "/api/system/info").status_code == 200

        protected_probes = [
            ("GET", "/api/auth/me"),
            ("GET", "/api/recipients"),
            ("POST", "/api/recipients"),
            ("GET", "/api/documents"),
            ("POST", "/api/documents"),
            ("GET", "/api/provenance"),
            ("POST", "/api/provenance"),
            ("GET", "/api/ledger/status"),
            ("GET", "/api/ledger/validators"),
            ("GET", "/api/ledger/blocks"),
            ("POST", "/api/ledger/anchor"),
            ("GET", "/api/ledger/verify"),
            ("GET", "/api/investigations"),
            ("POST", "/api/investigations/attribute"),
            ("GET", f"/api/investigations/{uuid.uuid4()}"),
            ("GET", f"/api/investigations/{uuid.uuid4()}/evidence"),
            ("GET", f"/api/investigations/{uuid.uuid4()}/export/pdf"),
        ]
        for method, path in protected_probes:
            resp = _req(app, method, path)
            assert resp.status_code == 401, f"Expected 401 for {method} {path}, got {resp.status_code}"
    finally:
        engine.dispose()


def test_login_logout_revocation_tamper_and_expiration(tmp_path: Path) -> None:
    app, engine, session_factory, settings = _build_auth_app(tmp_path)
    try:
        bad_login = _req(
            app,
            "POST",
            "/api/auth/login",
            json={"username": "admin", "password": "wrong-password"},
        )
        assert bad_login.status_code == 401

        login_resp = _req(
            app,
            "POST",
            "/api/auth/login",
            json={"username": "admin", "password": "veritas-admin-local"},
        )
        assert login_resp.status_code == 200
        body = login_resp.json()
        token = body["access_token"]
        assert body["token_type"] == "bearer"
        assert body["user"]["username"] == "admin"
        assert body["user"]["role"] == "administrator"
        assert AUTH_COOKIE_NAME in login_resp.cookies

        me_resp = _req(
            app,
            "GET",
            "/api/auth/me",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert me_resp.status_code == 200
        assert me_resp.json()["role"] == "administrator"

        # Tampered token signature is rejected with 401
        tampered_token = token[:-4] + ("AAAA" if not token.endswith("AAAA") else "BBBB")
        assert (
            _req(
                app,
                "GET",
                "/api/auth/me",
                headers={"Authorization": f"Bearer {tampered_token}"},
            ).status_code
            == 401
        )

        # Logout revokes the session server-side so reusing the Bearer token fails with 401
        logout_resp = _req(
            app,
            "POST",
            "/api/auth/logout",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert logout_resp.status_code == 200
        assert logout_resp.json()["logged_out"] is True
        assert (
            _req(
                app,
                "GET",
                "/api/auth/me",
                headers={"Authorization": f"Bearer {token}"},
            ).status_code
            == 401
        )

        # Expired session token is rejected with 401
        with session_factory() as db:
            admin_user = db.scalar(select(AuthUser).where(AuthUser.username == "admin"))
            assert admin_user is not None
            past_issued = datetime.now(timezone.utc) - timedelta(hours=2)
            past_exp = datetime.now(timezone.utc) - timedelta(minutes=5)
            expired_sid = str(uuid.uuid4())
            db.add(
                AuthSession(
                    id=expired_sid,
                    user_id=admin_user.id,
                    role=admin_user.role,
                    expires_at=past_exp,
                    created_at=past_issued,
                )
            )
            db.commit()
            expired_token = issue_signed_session_token(
                session_id=expired_sid,
                user=admin_user,
                issued_at=past_issued,
                expires_at=past_exp,
                settings=settings,
            )

        assert (
            _req(
                app,
                "GET",
                "/api/auth/me",
                headers={"Authorization": f"Bearer {expired_token}"},
            ).status_code
            == 401
        )
    finally:
        engine.dispose()


def test_cross_role_rbac_enforces_403_and_cookie_auth_works(tmp_path: Path) -> None:
    app, engine, _, _ = _build_auth_app(tmp_path)
    try:
        admin_login = _req(
            app,
            "POST",
            "/api/auth/login",
            json={"username": "admin", "password": "veritas-admin-local"},
        )
        assert admin_login.status_code == 200
        admin_token = admin_login.json()["access_token"]
        admin_headers = {"Authorization": f"Bearer {admin_token}"}

        inv_login = _req(
            app,
            "POST",
            "/api/auth/login",
            json={"username": "investigator", "password": "veritas-investigator-local"},
        )
        assert inv_login.status_code == 200
        inv_token = inv_login.json()["access_token"]
        inv_cookie = inv_login.cookies[AUTH_COOKIE_NAME]
        inv_headers = {"Authorization": f"Bearer {inv_token}"}

        # Administrator is blocked from Investigator endpoints (403 Forbidden)
        fake_id = str(uuid.uuid4())
        for method, path in [
            ("GET", "/api/investigations"),
            ("POST", "/api/investigations/attribute"),
            ("GET", f"/api/investigations/{fake_id}"),
            ("GET", f"/api/investigations/{fake_id}/evidence"),
            ("GET", f"/api/investigations/{fake_id}/export/pdf"),
        ]:
            resp = _req(app, method, path, headers=admin_headers)
            assert resp.status_code == 403, f"Admin should get 403 on {method} {path}, got {resp.status_code}"
            assert resp.json()["error"]["code"] == "FORBIDDEN"

        # Investigator is blocked from Administrator endpoints (403 Forbidden)
        for method, path in [
            ("GET", "/api/recipients"),
            ("POST", "/api/recipients"),
            ("GET", "/api/documents"),
            ("POST", "/api/documents"),
            ("GET", f"/api/documents/{fake_id}/distributions/{fake_id}/package"),
            ("GET", "/api/provenance"),
            ("POST", "/api/provenance"),
            ("GET", "/api/ledger/validators"),
            ("GET", "/api/ledger/blocks"),
            ("POST", "/api/ledger/anchor"),
        ]:
            resp = _req(app, method, path, headers=inv_headers)
            assert resp.status_code == 403, f"Investigator should get 403 on {method} {path}, got {resp.status_code}"
            assert resp.json()["error"]["code"] == "FORBIDDEN"

        # Allowed role requests work via Bearer OR HttpOnly cookie
        assert _req(app, "GET", "/api/recipients", headers=admin_headers).status_code == 200
        assert _req(app, "GET", "/api/investigations", headers=inv_headers).status_code == 200
        assert (
            _req(
                app,
                "GET",
                "/api/investigations",
                cookies={AUTH_COOKIE_NAME: inv_cookie},
            ).status_code
            == 200
        )
        assert (
            _req(
                app,
                "GET",
                "/api/recipients",
                cookies={AUTH_COOKIE_NAME: inv_cookie},
            ).status_code
            == 403
        )
    finally:
        engine.dispose()
