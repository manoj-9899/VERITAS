"""Backend API health, metadata, CORS, and error handling tests using HTTPX."""

from __future__ import annotations

import asyncio
from pathlib import Path

import httpx

from backend.app.core.config import Settings
from backend.app.db.init_db import init_db
from backend.app.db.session import build_engine, create_session_factory, get_db
from backend.app.main import create_app


def _build_test_app(tmp_path: Path):
    """Create an isolated FastAPI app backed by a temporary SQLite database."""
    db_file = tmp_path / "storage" / "database" / "veritas_test.db"
    test_settings = Settings(
        app_name="VERITAS",
        app_full_name="Verified Encrypted Records, Immutable Tracking & Attribution System",
        app_version="0.1.0",
        mode="offline",
        environment="test",
        host="127.0.0.1",
        port=8000,
        database_path=db_file,
        database_url=f"sqlite:///{db_file.as_posix()}",
        cors_origins=("http://127.0.0.1:5173", "http://localhost:5173"),
    )

    test_engine = build_engine(test_settings.database_url, fallback_path=db_file)
    test_session_factory = create_session_factory(test_engine)
    init_db(
        db_engine=test_engine,
        session_factory=test_session_factory,
        settings=test_settings,
    )

    app = create_app(custom_settings=test_settings)

    def override_get_db():
        db = test_session_factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    return app, test_engine


def test_health_endpoint_returns_online_offline_status(tmp_path: Path) -> None:
    app, test_engine = _build_test_app(tmp_path)

    async def _run():
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://testserver"
        ) as client:
            return await client.get("/api/system/health")

    try:
        response = asyncio.run(_run())
    finally:
        test_engine.dispose()

    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "online"
    assert payload["application"] == "VERITAS"
    assert payload["version"] == "0.1.0"
    assert payload["mode"] == "offline"
    assert payload["database"]["status"] == "connected"
    assert payload["database"]["engine"] == "sqlite"
    assert payload["database"]["schema_version"] == "0.1.0"
    assert "timestamp" in payload


def test_metadata_root_and_system_info_endpoints(tmp_path: Path) -> None:
    app, test_engine = _build_test_app(tmp_path)

    async def _run():
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://testserver"
        ) as client:
            root_resp = await client.get("/")
            info_resp = await client.get("/api/system/info")
            return root_resp, info_resp

    try:
        root_resp, info_resp = asyncio.run(_run())
    finally:
        test_engine.dispose()

    assert root_resp.status_code == 200
    assert info_resp.status_code == 200
    info_data = info_resp.json()
    assert info_data["application"] == "VERITAS"
    assert info_data["mode"] == "offline"
    assert any(m["key"] == "foundation" and m["status"] == "active" for m in info_data["modules"])


def test_cors_allows_local_frontend_and_unknown_route_uses_standard_error(
    tmp_path: Path,
) -> None:
    app, test_engine = _build_test_app(tmp_path)

    async def _run():
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://testserver"
        ) as client:
            health_resp = await client.get(
                "/api/system/health",
                headers={"Origin": "http://127.0.0.1:5173"},
            )
            missing_resp = await client.get("/api/nonexistent")
            return health_resp, missing_resp

    try:
        health_resp, missing_resp = asyncio.run(_run())
    finally:
        test_engine.dispose()

    assert health_resp.headers.get("access-control-allow-origin") == "http://127.0.0.1:5173"
    assert missing_resp.status_code == 404
    err = missing_resp.json()
    assert err["error"]["code"] == "HTTP_404"
