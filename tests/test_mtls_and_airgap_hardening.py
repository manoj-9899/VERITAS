"""Tests for validator mTLS enforcement, peer error mapping, Registry Authority hooks, and trust posture."""

from __future__ import annotations

import asyncio
from dataclasses import replace
import json
from pathlib import Path
import socket
import ssl
import sys
import threading
import time

import httpx
import pymupdf
import pytest
import uvicorn

from backend.app.core.config import REPO_ROOT, Settings
from backend.app.db.init_db import init_db
from backend.app.db.session import build_engine, create_session_factory, get_db
from backend.app.main import create_app
from backend.app.schemas.investigation import verify_attribution_report_hash
from backend.app.services.ledger_service import build_mtls_config
from desktop.app.config import DesktopConfig
from desktop.app.decryptor import decrypt_verified_package, save_verified_pdf
from desktop.app.package_importer import inspect_and_load_package
from desktop.app.vault import Argon2idParams, KeyVaultManager
from ledger.bootstrap import DEFAULT_VALIDATOR_IDS, initialize_validator_cluster
from ledger.coordinator import LedgerCoordinator
from ledger.exceptions import ValidatorTLSError
from ledger.tls import ValidatorMTLSConfig, generate_cluster_mtls_pki
from ledger.validator_app import create_validator_app


def _alloc_ports(count: int) -> list[int]:
    """Allocate `count` contiguous free TCP ports on 127.0.0.1."""
    import random

    for _ in range(100):
        base = random.randint(22000, 48000)
        socks: list[socket.socket] = []
        ok = True
        for offset in range(count):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                s.bind(("127.0.0.1", base + offset))
                socks.append(s)
            except OSError:
                ok = False
                break
        for s in socks:
            s.close()
        if ok:
            return [base + offset for offset in range(count)]
    raise RuntimeError(f"Unable to allocate {count} contiguous free ports.")


def _alloc_single_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])
    finally:
        s.close()


class _BackgroundUvicorn:
    """Manage a real Uvicorn server in a background thread for mTLS / E2E tests."""

    def __init__(self, app, *, host: str, port: int, ssl_kwargs: dict | None = None) -> None:
        cfg = uvicorn.Config(
            app,
            host=host,
            port=port,
            log_level="error",
            **(ssl_kwargs or {}),
        )
        self.server = uvicorn.Server(cfg)
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    def start(self) -> None:
        self.thread.start()
        deadline = time.time() + 10.0
        while not self.server.started:
            if time.time() > deadline:
                raise RuntimeError("Background uvicorn server failed to start in time.")
            time.sleep(0.02)

    def stop(self) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=5.0)


def _make_pdf_bytes(label: str = "VERITAS Hardened Phase 4 Test Document") -> bytes:
    doc = pymupdf.open()
    page = doc.new_page(width=612, height=792)
    page.insert_text((72, 96), label, fontsize=15)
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
                role_key = "investigator" if url.startswith("/api/investigations") else "admin"
                tokens = getattr(app.state, "_test_role_tokens", None)
                if tokens is None:
                    tokens = {}
                    app.state._test_role_tokens = tokens
                token = tokens.get(role_key)
                if not token:
                    password = (
                        "veritas-investigator-local"
                        if role_key == "investigator"
                        else "veritas-admin-local"
                    )
                    login = await client.post(
                        "/api/auth/login",
                        json={"username": role_key, "password": password},
                    )
                    assert login.status_code == 200, login.text
                    token = login.json()["access_token"]
                    tokens[role_key] = token
                headers["Authorization"] = f"Bearer {token}"
            return await client.request(method, url, headers=headers, **kwargs)

    return asyncio.run(_run())


def test_validator_mtls_enforcement_and_failure_surfacing(tmp_path: Path) -> None:
    """Verify real 4-node HTTPS/mTLS transport, client-cert enforcement, and error mapping."""
    validators_dir = tmp_path / "validators"
    isolated_auth_dir = tmp_path / "airgap_authority"
    tls_dir = validators_dir / "tls"

    ports = _alloc_ports(4)
    base_port = ports[0]
    genesis = initialize_validator_cluster(
        validators_dir=validators_dir,
        registry_authority_dir=isolated_auth_dir,
        base_port=base_port,
        overwrite=True,
        enable_mtls=True,
    )
    from shared.ledger import GenesisValidatorEntry, create_genesis_config

    genesis_path = validators_dir / "genesis_config.json"

    # Start 4 real HTTPS/mTLS uvicorn validator servers
    servers: list[_BackgroundUvicorn] = []
    for idx, vid in enumerate(DEFAULT_VALIDATOR_IDS):
        v_app = create_validator_app(
            validator_id=vid,
            validator_dir=validators_dir / vid,
            genesis_config_path=genesis_path,
        )
        v_tls = ValidatorMTLSConfig(
            enabled=True,
            ca_cert_path=tls_dir / "ca_cert.pem",
            cert_path=tls_dir / vid / "validator_cert.pem",
            key_path=tls_dir / vid / "validator_key.pem",
        )
        srv = _BackgroundUvicorn(
            v_app,
            host="127.0.0.1",
            port=ports[idx],
            ssl_kwargs=v_tls.build_uvicorn_ssl_kwargs(),
        )
        srv.start()
        servers.append(srv)

    try:
        # 1. Server rejects TLS client lacking valid client certificate (CERT_REQUIRED)
        ca_only_ctx = ssl.create_default_context(
            ssl.Purpose.SERVER_AUTH, cafile=str(tls_dir / "ca_cert.pem")
        )
        with pytest.raises((httpx.ConnectError, httpx.ReadError, httpx.RemoteProtocolError, ssl.SSLError)):
            with httpx.Client(base_url=genesis.validators[0].endpoint_url, verify=ca_only_ctx) as no_cert_client:
                no_cert_client.get("/health")

        # 2. Coordinator with valid mTLS certs communicates cleanly over HTTPS
        coord_mtls = ValidatorMTLSConfig(
            enabled=True,
            ca_cert_path=tls_dir / "ca_cert.pem",
            cert_path=tls_dir / "coordinator_cert.pem",
            key_path=tls_dir / "coordinator_key.pem",
        )
        coordinator = LedgerCoordinator(genesis, mtls_config=coord_mtls)
        statuses = coordinator.get_validator_statuses()
        assert len(statuses) == 4
        assert all(s["reachable"] and s["fingerprint_verified"] for s in statuses)

        # 3. Coordinator with wrong CA fails peer verification cleanly & surfaces tls_verification_failed
        rogue_tls = generate_cluster_mtls_pki(
            tmp_path / "rogue_tls", validator_ids=DEFAULT_VALIDATOR_IDS, overwrite=True
        )
        bad_ca_mtls = ValidatorMTLSConfig(
            enabled=True,
            ca_cert_path=rogue_tls["ca_cert"],
            cert_path=rogue_tls["coordinator_cert"],
            key_path=rogue_tls["coordinator_key"],
        )
        bad_coordinator = LedgerCoordinator(genesis, mtls_config=bad_ca_mtls)
        bad_report = bad_coordinator.verify_cluster_chains()
        assert bad_report["valid"] is False
        assert len(bad_report["tls_failed_validators"]) == 4

        # 4. Backend integrated over mTLS + offline signing hook + trust_posture in forensic reports
        hook_script = tmp_path / "offline_sign_hook.py"
        authority_priv = isolated_auth_dir / "registry_authority_private.json"
        hook_script.write_text(
            f"""#!{sys.executable}
import base64, json, sys
from pathlib import Path
sys.path.insert(0, {str(REPO_ROOT)!r})
from shared.ledger import TrustedRegistrySnapshot, sign_registry_snapshot

priv = json.loads(Path({str(authority_priv)!r}).read_text(encoding="utf-8"))
snap = TrustedRegistrySnapshot.from_dict(json.loads(sys.stdin.read()))
signed = sign_registry_snapshot(
    snap,
    authority_id=priv["authority_id"],
    dsa_secret_key=base64.b64decode(priv["dsa_secret_key_b64"]),
    dsa_public_key=base64.b64decode(priv["dsa_public_key_b64"]),
)
sys.stdout.write(json.dumps(signed.to_dict()))
""",
            encoding="utf-8",
        )
        hook_script.chmod(0o700)

        db_path = tmp_path / "backend.db"
        settings = Settings(
            app_name="VERITAS",
            app_full_name="VERITAS Test",
            app_version="0.1.0",
            mode="offline",
            environment="testing",
            host="127.0.0.1",
            port=8000,
            database_path=db_path,
            database_url=f"sqlite:///{db_path.as_posix()}",
            cors_origins=("http://127.0.0.1:5173",),
            encrypted_storage_dir=tmp_path / "enc_docs",
            validators_dir=validators_dir,
            genesis_config_path=genesis_path,
            registry_authority_dir=isolated_auth_dir,
            validator_mtls_enabled=True,
            validator_mtls_ca_cert=tls_dir / "ca_cert.pem",
            validator_mtls_client_cert=tls_dir / "coordinator_cert.pem",
            validator_mtls_client_key=tls_dir / "coordinator_key.pem",
            registry_authority_signing_hook=str(hook_script),
            deployment_profile="airgapped_hardened",
            clock_trust_note="Air-gapped monotonic lab clock synchronized manually.",
        )
        assert build_mtls_config(settings).enabled is True

        engine = build_engine(settings.database_url, fallback_path=db_path)
        session_factory = create_session_factory(engine)
        init_db(db_engine=engine, session_factory=session_factory, settings=settings)
        app = create_app(custom_settings=settings)

        def override_db():
            with session_factory() as session:
                yield session

        app.dependency_overrides[get_db] = override_db

        try:
            # Register recipient, upload PDF, decrypt locally, submit provenance, anchor via mTLS + hook
            alice_mgr = KeyVaultManager(
                DesktopConfig(data_dir=tmp_path / "alice_vault"),
                argon2_params=Argon2idParams(time_cost=1, memory_cost=8192, parallelism=1),
            )
            alice_mgr.create_identity("AlicePass!23")
            alice_pub = alice_mgr.export_public_identity_dict()

            reg = _request(
                app,
                "POST",
                "/api/recipients",
                json={
                    "recipient_code": "MTLS-ALICE-01",
                    "full_name": "Alice Hardened",
                    "email": "alice@airgap.local",
                    **alice_pub["registration_payload"],
                },
            )
            assert reg.status_code == 201, reg.text
            alice_id = reg.json()["id"]
            alice_mgr.bind_registered_recipient_id(alice_id)

            up = _request(
                app,
                "POST",
                "/api/documents",
                files={"file": ("hardened.pdf", _make_pdf_bytes(), "application/pdf")},
                data={"title": "Hardened Dossier", "recipient_ids": [alice_id]},
            )
            assert up.status_code == 201, up.text
            doc_id = up.json()["id"]

            pkg_bytes = _request(
                app, "GET", f"/api/documents/{doc_id}/distributions/{alice_id}/package"
            ).content
            pkg_path = tmp_path / "pkg.zip"
            pkg_path.write_bytes(pkg_bytes)

            res = decrypt_verified_package(inspect_and_load_package(pkg_path), alice_mgr)
            leaked_pdf = save_verified_pdf(res, tmp_path / "leaked.pdf").read_bytes()
            assert res.signed_provenance is not None

            assert (
                _request(
                    app, "POST", "/api/provenance", json=res.signed_provenance.to_dict()
                ).status_code
                == 201
            )

            anchor_resp = _request(app, "POST", "/api/ledger/anchor")
            assert anchor_resp.status_code == 200, anchor_resp.text
            assert anchor_resp.json()["block_height"] == 1

            # Investigate leaked copy -> verify ATTRIBUTION_VERIFIED & trust_posture hardening metadata
            inv = _request(
                app,
                "POST",
                "/api/investigations/attribute",
                files={"file": ("leaked.pdf", leaked_pdf, "application/pdf")},
            )
            assert inv.status_code == 200, inv.text
            rep = inv.json()
            assert rep["overall_attribution_status"] == "ATTRIBUTION_VERIFIED"
            assert verify_attribution_report_hash(rep)
            posture = rep["trust_posture"]
            assert posture["deployment_profile"] == "airgapped_hardened"
            assert posture["registry_key_isolation"] == "external_signing_hook"
            assert posture["validator_transport"] == "mtls_enforced"
            assert posture["external_tsa_present"] is False
            assert "Air-gapped monotonic" in posture["clock_trust_note"]

            # Wrong CA on backend mTLS -> must explicitly return LEDGER_VERIFICATION_FAILED
            bad_settings = Settings(
                **{
                    **settings.__dict__,
                    "validator_mtls_ca_cert": rogue_tls["ca_cert"],
                    "validator_mtls_client_cert": rogue_tls["coordinator_cert"],
                    "validator_mtls_client_key": rogue_tls["coordinator_key"],
                }
            )
            bad_app = create_app(custom_settings=bad_settings)
            bad_app.dependency_overrides[get_db] = override_db

            bad_inv = _request(
                bad_app,
                "POST",
                "/api/investigations/attribute",
                files={"file": ("leaked_bad_tls.pdf", leaked_pdf, "application/pdf")},
            )
            assert bad_inv.status_code == 200
            assert bad_inv.json()["overall_attribution_status"] == "LEDGER_VERIFICATION_FAILED"

            bad_ledger = _request(bad_app, "GET", "/api/ledger/blocks")
            assert bad_ledger.status_code == 503
            assert bad_ledger.json()["error"]["code"] == "LEDGER_VERIFICATION_FAILED"

            # Downgrade guard: mTLS enabled against plain http:// genesis refuses plain HTTP
            http_entry = GenesisValidatorEntry(
                validator_id=genesis.validators[0].validator_id,
                endpoint_url=f"http://127.0.0.1:{ports[0]}",
                dsa_algorithm=genesis.validators[0].dsa_algorithm,
                dsa_public_key_b64=genesis.validators[0].dsa_public_key_b64,
                dsa_key_fingerprint=genesis.validators[0].dsa_key_fingerprint,
            )
            bad_http_genesis = create_genesis_config(
                validators=[http_entry, *genesis.validators[1:]],
                registry_authority=genesis.registry_authority,
            )
            with pytest.raises(ValidatorTLSError):
                with LedgerCoordinator(bad_http_genesis, mtls_config=coord_mtls)._client(
                    http_entry.endpoint_url
                ) as _:
                    pass
        finally:
            engine.dispose()
    finally:
        for srv in servers:
            srv.stop()
