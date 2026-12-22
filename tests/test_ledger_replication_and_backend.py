"""End-to-end replication, outage, catch-up, tamper detection, and backend ledger integration tests."""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
import json
import sqlite3
from pathlib import Path

import httpx
import pymupdf
import pytest

from backend.app.api.routes.ledger import get_ledger_client_factory
from backend.app.core.config import Settings
from backend.app.db.init_db import init_db
from backend.app.db.session import build_engine, create_session_factory, get_db
from backend.app.main import create_app
from desktop.app.config import DesktopConfig
from desktop.app.decryptor import decrypt_verified_package
from desktop.app.package_importer import inspect_and_load_package
from desktop.app.vault import Argon2idParams, KeyVaultManager
from ledger.bootstrap import initialize_validator_cluster
from ledger.exceptions import ChainConflictError, ChainTamperError, ValidatorStorageError
from ledger.keystore import load_genesis_config
from ledger.storage import ValidatorLedgerStore
from ledger.validator_app import create_validator_app


def _fast_params() -> Argon2idParams:
    return Argon2idParams(time_cost=1, memory_cost=8192, parallelism=1)


def _make_pdf_bytes(text: str = "VERITAS Ledger E2E PDF") -> bytes:
    doc = pymupdf.open()
    page = doc.new_page(width=612, height=792)
    page.insert_text((72, 96), text, fontsize=14)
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


def _build_full_stack(tmp_path: Path):
    validators_dir = tmp_path / "validators"
    authority_dir = tmp_path / "authority"
    genesis = initialize_validator_cluster(
        validators_dir=validators_dir,
        registry_authority_dir=authority_dir,
    )
    genesis_path = validators_dir / "genesis_config.json"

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
        validators_dir=validators_dir,
        genesis_config_path=genesis_path,
        registry_authority_dir=authority_dir,
        ledger_request_timeout_seconds=5.0,
    )
    engine = build_engine(settings.database_url, fallback_path=db_file)
    session_factory = create_session_factory(engine)
    init_db(db_engine=engine, session_factory=session_factory, settings=settings)

    validator_apps = {
        entry.endpoint_url: create_validator_app(
            validator_id=entry.validator_id,
            validator_dir=validators_dir / entry.validator_id,
            genesis_config_path=genesis_path,
        )
        for entry in genesis.validators
    }
    offline_endpoints: set[str] = set()

    def client_factory(endpoint_url: str, timeout_seconds: float) -> httpx.Client:
        if endpoint_url in offline_endpoints:
            raise httpx.ConnectError(f"Simulated outage for {endpoint_url}")
        target_app = validator_apps[endpoint_url]

        class _SyncASGITransport(httpx.BaseTransport):
            def handle_request(self, request: httpx.Request) -> httpx.Response:
                body = request.read()

                async def _dispatch() -> httpx.Response:
                    transport = httpx.ASGITransport(app=target_app)
                    async with httpx.AsyncClient(
                        transport=transport,
                        base_url=endpoint_url,
                        timeout=timeout_seconds,
                    ) as ac:
                        resp = await ac.request(
                            method=request.method,
                            url=str(request.url),
                            headers=request.headers,
                            content=body,
                        )
                        return httpx.Response(
                            status_code=resp.status_code,
                            headers=resp.headers,
                            content=resp.content,
                        )

                with ThreadPoolExecutor(max_workers=1) as pool:
                    return pool.submit(asyncio.run, _dispatch()).result()

        return httpx.Client(
            transport=_SyncASGITransport(),
            base_url=endpoint_url,
            timeout=timeout_seconds,
        )

    app = create_app(custom_settings=settings)

    def override_get_db():
        db = session_factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_ledger_client_factory] = lambda: client_factory

    # Register recipient Alice, upload PDF, download encrypted package
    alice_mgr = KeyVaultManager(
        DesktopConfig(data_dir=tmp_path / "alice_vault"),
        argon2_params=_fast_params(),
    )
    alice_mgr.create_identity("Alice-Ledger-Pass!2026")
    alice_pub = alice_mgr.export_public_identity_dict()
    reg = _request(
        app,
        "POST",
        "/api/recipients",
        json={
            "recipient_code": "REC-LDG-A",
            "full_name": "Alice Ledger",
            "email": "alice.ledger@veritas.local",
            **alice_pub["registration_payload"],
        },
    )
    assert reg.status_code == 201
    alice_id = reg.json()["id"]
    alice_mgr.bind_registered_recipient_id(alice_id)

    up = _request(
        app,
        "POST",
        "/api/documents",
        files={"file": ("board_deck.pdf", _make_pdf_bytes(), "application/pdf")},
        data={"title": "Board Deck", "recipient_ids": [alice_id]},
    )
    assert up.status_code == 201
    doc_id = up.json()["id"]

    pkg_resp = _request(app, "GET", f"/api/documents/{doc_id}/distributions/{alice_id}/package")
    assert pkg_resp.status_code == 200
    pkg_path = tmp_path / "alice_board_deck.zip"
    pkg_path.write_bytes(pkg_resp.content)

    return app, engine, genesis, validators_dir, validator_apps, offline_endpoints, alice_mgr, pkg_path


def test_full_e2e_provenance_to_3_of_4_commit_outage_catchup_and_idempotency(
    tmp_path: Path,
) -> None:
    app, engine, genesis, validators_dir, validator_apps, offline_endpoints, alice_mgr, pkg_path = (
        _build_full_stack(tmp_path)
    )
    try:
        # Session 1 decrypt + sign provenance + submit to backend (pending_ledger)
        res1 = decrypt_verified_package(inspect_and_load_package(pkg_path), alice_mgr)
        assert res1.signed_provenance is not None
        sub1 = _request(app, "POST", "/api/provenance", json=res1.signed_provenance.to_dict())
        assert sub1.status_code == 201
        assert sub1.json()["ledger_status"] == "pending_ledger"

        # Anchor block height 1 across all 4 validators
        anchor1 = _request(app, "POST", "/api/ledger/anchor")
        assert anchor1.status_code == 200, anchor1.text
        a1 = anchor1.json()
        assert a1["status"] == "anchored"
        assert a1["new_block_committed"] is True
        assert a1["block_height"] == 1
        assert a1["quorum_signatures_count"] == 4
        assert set(a1["replicated_validators"]) == {
            "validator-1",
            "validator-2",
            "validator-3",
            "validator-4",
        }

        # Event receipt shows anchored with 4 signatures
        ev_status = _request(app, "GET", f"/api/ledger/events/{res1.provenance_event_id}")
        assert ev_status.status_code == 200
        assert ev_status.json()["ledger_status"] == "anchored"
        assert ev_status.json()["anchored_block_height"] == 1

        # Inspect /api/ledger/status, /validators, /blocks, and /blocks/1
        st = _request(app, "GET", "/api/ledger/status")
        assert st.status_code == 200
        assert st.json()["committed_height"] == 1
        assert st.json()["reachable_validators"] == 4
        assert st.json()["anchored_events_count"] == 1
        assert st.json()["pending_events_count"] == 0

        vals = _request(app, "GET", "/api/ledger/validators")
        assert vals.status_code == 200
        assert vals.json()["reachable_count"] == 4
        assert len({v["expected_fingerprint"] for v in vals.json()["validators"]}) == 4

        blks = _request(app, "GET", "/api/ledger/blocks")
        assert blks.status_code == 200
        assert blks.json()["total"] == 2  # genesis (0) + height 1
        blk1_detail = _request(app, "GET", "/api/ledger/blocks/1")
        assert blk1_detail.status_code == 200
        assert blk1_detail.json()["block"]["block_hash"] == a1["block_hash"]

        # Repeated anchoring is idempotent & explicit re-anchor rejects already-anchored events
        anchor_repeat = _request(app, "POST", "/api/ledger/anchor")
        assert anchor_repeat.status_code == 200
        assert anchor_repeat.json()["new_block_committed"] is False
        assert anchor_repeat.json()["events_anchored"] == 0

        re_include = _request(
            app,
            "POST",
            "/api/ledger/anchor",
            json={"event_ids": [res1.provenance_event_id]},
        )
        assert re_include.status_code == 409
        assert re_include.json()["error"]["code"] == "EVENT_ALREADY_ANCHORED"

        # Take 1 node (validator-4) offline -> 3-of-4 commit still succeeds for session 2!
        v4_url = genesis.get_validator("validator-4").endpoint_url
        offline_endpoints.add(v4_url)

        res2 = decrypt_verified_package(inspect_and_load_package(pkg_path), alice_mgr)
        assert res2.signed_provenance is not None
        sub2 = _request(app, "POST", "/api/provenance", json=res2.signed_provenance.to_dict())
        assert sub2.status_code == 201

        anchor2 = _request(app, "POST", "/api/ledger/anchor")
        assert anchor2.status_code == 200
        a2 = anchor2.json()
        assert a2["block_height"] == 2
        assert a2["quorum_signatures_count"] == 3
        assert a2["replicated_validators"] == ["validator-1", "validator-2", "validator-3"]

        # Take validator-3 offline too -> only 2 reachable -> anchor fails cleanly & event NOT anchored
        v3_url = genesis.get_validator("validator-3").endpoint_url
        offline_endpoints.add(v3_url)

        res3 = decrypt_verified_package(inspect_and_load_package(pkg_path), alice_mgr)
        assert res3.signed_provenance is not None
        sub3 = _request(app, "POST", "/api/provenance", json=res3.signed_provenance.to_dict())
        assert sub3.status_code == 201

        anchor3_fail = _request(app, "POST", "/api/ledger/anchor")
        assert anchor3_fail.status_code == 503
        assert anchor3_fail.json()["error"]["code"] == "LEDGER_QUORUM_UNREACHABLE"
        ev3_after_fail = _request(app, "GET", f"/api/ledger/events/{res3.provenance_event_id}")
        assert ev3_after_fail.json()["ledger_status"] == "ledger_error"

        # Recover both offline validators (restart simulator: clear offline set & recreate apps)
        offline_endpoints.clear()
        genesis_path = validators_dir / "genesis_config.json"
        for entry in genesis.validators:
            validator_apps[entry.endpoint_url] = create_validator_app(
                validator_id=entry.validator_id,
                validator_dir=validators_dir / entry.validator_id,
                genesis_config_path=genesis_path,
            )

        # Next anchor automatically catches validator-4 up to height 2 and commits height 3 on all 4!
        anchor3 = _request(app, "POST", "/api/ledger/anchor")
        assert anchor3.status_code == 200
        a3 = anchor3.json()
        assert a3["block_height"] == 3
        assert any(item["validator_id"] == "validator-4" for item in a3["catchup_applied"])
        assert len(a3["replicated_validators"]) == 4

        verify = _request(app, "GET", "/api/ledger/verify")
        assert verify.status_code == 200
        v_body = verify.json()
        assert v_body["valid"] is True
        assert v_body["reachable_verified_count"] == 4
        for node in v_body["validators"]:
            assert node["tip_height"] == 3
            assert node["tip_hash"] == a3["block_hash"]

        # Confirm zero validator private keys live inside backend SQLite DB file
        backend_db_bytes = (tmp_path / "backend" / "veritas.db").read_bytes()
        assert b"dsa_secret_key_b64" not in backend_db_bytes
    finally:
        engine.dispose()


def test_tamper_detection_missing_block_and_conflict_rejection(tmp_path: Path) -> None:
    app, engine, genesis, validators_dir, _, _, alice_mgr, pkg_path = _build_full_stack(tmp_path)
    try:
        res1 = decrypt_verified_package(inspect_and_load_package(pkg_path), alice_mgr)
        res2 = decrypt_verified_package(inspect_and_load_package(pkg_path), alice_mgr)
        assert res1.signed_provenance is not None and res2.signed_provenance is not None
        _request(app, "POST", "/api/provenance", json=res1.signed_provenance.to_dict())
        _request(app, "POST", "/api/ledger/anchor")
        _request(app, "POST", "/api/provenance", json=res2.signed_provenance.to_dict())
        _request(app, "POST", "/api/ledger/anchor")

        # 1. Tamper with stored block payload in validator-2's SQLite DB -> /api/ledger/verify catches it!
        v2_db = validators_dir / "validator-2" / "ledger" / "validator.db"
        conn = sqlite3.connect(str(v2_db))
        row = conn.execute("SELECT events_json FROM committed_blocks WHERE height = 1").fetchone()
        ev_list = json.loads(row[0])
        ev_list[0]["event"]["watermark_id"] = "99" * 16
        conn.execute(
            "UPDATE committed_blocks SET events_json = ? WHERE height = 1",
            (json.dumps(ev_list),),
        )
        conn.commit()
        conn.close()

        verify_resp = _request(app, "GET", "/api/ledger/verify")
        assert verify_resp.status_code == 200
        assert verify_resp.json()["valid"] is False
        assert "validator-2" in verify_resp.json()["tampered_validators"]

        # 2. Corrupting certificate on validator-3 detected directly by store.verify_chain_from_genesis()
        v3_db = validators_dir / "validator-3" / "ledger" / "validator.db"
        conn3 = sqlite3.connect(str(v3_db))
        cert_raw = json.loads(
            conn3.execute("SELECT certificate_json FROM committed_blocks WHERE height = 2").fetchone()[0]
        )
        cert_raw["signatures"] = cert_raw["signatures"][:2]  # Drop to 2-of-4
        conn3.execute(
            "UPDATE committed_blocks SET certificate_json = ? WHERE height = 2",
            (json.dumps(cert_raw),),
        )
        conn3.commit()
        conn3.close()

        store3 = ValidatorLedgerStore(v3_db, genesis_config=genesis, validator_id="validator-3")
        with pytest.raises(ChainTamperError):
            store3.verify_chain_from_genesis()

        # 3. Missing block height detected on validator-4
        v4_db = validators_dir / "validator-4" / "ledger" / "validator.db"
        conn4 = sqlite3.connect(str(v4_db))
        conn4.execute("PRAGMA foreign_keys=OFF;")
        conn4.execute("DELETE FROM committed_blocks WHERE height = 1")
        conn4.commit()
        conn4.close()

        store4 = ValidatorLedgerStore(v4_db, genesis_config=genesis, validator_id="validator-4")
        with pytest.raises(ChainTamperError, match="Missing block height 1"):
            store4.verify_chain_from_genesis()

        # 4. Conflicting commit history triggers ChainConflictError rather than overwriting
        v1_store = ValidatorLedgerStore(
            validators_dir / "validator-1" / "ledger" / "validator.db",
            genesis_config=genesis,
            validator_id="validator-1",
        )
        blk1 = v1_store.get_committed_block(1)
        assert blk1 is not None
        # Mutate validator-1 DB hash check vs an injected different committed block at height 1
        conn1 = sqlite3.connect(str(validators_dir / "validator-1" / "ledger" / "validator.db"))
        conn1.execute(
            "UPDATE committed_blocks SET block_hash = ? WHERE height = 1",
            ("f0" * 32,),
        )
        conn1.commit()
        conn1.close()
        with pytest.raises(ChainConflictError):
            v1_store.commit_blocks([blk1])

        # 5. Missing DB file refuses silent reset
        missing_store = ValidatorLedgerStore(
            tmp_path / "missing_v.db",
            genesis_config=genesis,
            validator_id="validator-1",
        )
        with pytest.raises(ValidatorStorageError):
            missing_store.verify_ready()
    finally:
        engine.dispose()
