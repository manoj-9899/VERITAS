"""Comprehensive unit & end-to-end tests for Milestone 7 Prompt 1 forensic leak attribution."""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
import json
import sqlite3
import tempfile
import uuid
from pathlib import Path

import httpx
import pymupdf
import pytest
from sqlalchemy import delete, select

from backend.app.api.routes.ledger import get_ledger_client_factory
from backend.app.core.config import Settings
from backend.app.db.init_db import init_db
from backend.app.db.session import build_engine, create_session_factory, get_db
from backend.app.main import create_app
from backend.app.models.distribution import DocumentDistribution
from backend.app.models.document import Document
from backend.app.models.investigation import InvestigationReport
from backend.app.models.provenance import ProvenanceEventRecord
from backend.app.models.recipient import Recipient
from backend.app.schemas.investigation import verify_attribution_report_hash
from crypto_engine.signatures import generate_signing_keypair
from desktop.app.config import DesktopConfig
from desktop.app.decryptor import decrypt_verified_package, save_verified_pdf
from desktop.app.package_importer import inspect_and_load_package
from desktop.app.vault import Argon2idParams, KeyVaultManager
from ledger.bootstrap import initialize_validator_cluster
from ledger.validator_app import create_validator_app
from watermark_engine import create_watermark_payload, embed_watermark_bytes
from watermark_engine.validator import WatermarkExtractionResult


def _fast_params() -> Argon2idParams:
    return Argon2idParams(time_cost=1, memory_cost=8192, parallelism=1)


def _make_pdf_bytes(text: str = "VERITAS Attribution Forensic Document") -> bytes:
    doc = pymupdf.open()
    for page_no in range(2):
        page = doc.new_page(width=612, height=792)
        page.insert_text((72, 96), f"{text} p{page_no + 1}", fontsize=14)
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
                    login_resp = await client.post(
                        "/api/auth/login",
                        json={"username": role_key, "password": password},
                    )
                    assert login_resp.status_code == 200, login_resp.text
                    token = login_resp.json()["access_token"]
                    tokens[role_key] = token
                headers["Authorization"] = f"Bearer {token}"
            return await client.request(method, url, headers=headers, **kwargs)

    return asyncio.run(_run())


def _setup_attribution_env(
    tmp_path: Path,
    *,
    max_upload_bytes: int = 10 * 1024 * 1024,
):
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
        max_upload_bytes=max_upload_bytes,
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

    alice_mgr = KeyVaultManager(
        DesktopConfig(data_dir=tmp_path / "alice_vault"),
        argon2_params=_fast_params(),
    )
    alice_mgr.create_identity("Alice-Attr-Pass!2026")
    alice_pub = alice_mgr.export_public_identity_dict()
    reg = _request(
        app,
        "POST",
        "/api/recipients",
        json={
            "recipient_code": "REC-ATTR-01",
            "full_name": "Alice Attribution",
            "email": "alice.attr@veritas.local",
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
        files={"file": ("secret_report.pdf", _make_pdf_bytes(), "application/pdf")},
        data={"title": "Secret Report", "recipient_ids": [alice_id]},
    )
    assert up.status_code == 201
    doc_id = up.json()["id"]
    pkg_bytes = _request(
        app, "GET", f"/api/documents/{doc_id}/distributions/{alice_id}/package"
    ).content
    pkg_path = tmp_path / "pkg_alice.zip"
    pkg_path.write_bytes(pkg_bytes)

    return (
        app,
        session_factory,
        engine,
        genesis,
        validators_dir,
        offline_endpoints,
        alice_mgr,
        alice_id,
        doc_id,
        pkg_path,
    )


def test_pdf_intake_validation_and_zero_pdf_persistence(tmp_path: Path) -> None:
    app, _, engine, _, _, _, _, _, _, _ = _setup_attribution_env(
        tmp_path, max_upload_bytes=16 * 1024
    )
    try:
        # 1. Empty upload rejected cleanly
        r_empty = _request(
            app,
            "POST",
            "/api/investigations/attribute",
            files={"file": ("empty.pdf", b"", "application/pdf")},
        )
        assert r_empty.status_code == 422

        # 2. Non-PDF extension rejected
        r_ext = _request(
            app,
            "POST",
            "/api/investigations/attribute",
            files={"file": ("notes.txt", b"%PDF-1.4 fake", "text/plain")},
        )
        assert r_ext.status_code == 422

        # 3. Spoofed non-PDF content with .pdf extension rejected
        r_spoof = _request(
            app,
            "POST",
            "/api/investigations/attribute",
            files={"file": ("fake.pdf", b"\x89PNG\r\n\x1a\nnot_a_pdf", "application/pdf")},
        )
        assert r_spoof.status_code == 422

        # 4. Oversized upload rejected
        oversized = b"%PDF-1.4\n" + (b"0" * (20 * 1024))
        r_big = _request(
            app,
            "POST",
            "/api/investigations/attribute",
            files={"file": ("huge.pdf", oversized, "application/pdf")},
        )
        assert r_big.status_code == 413

        # 5. Corrupted PDF structure fails cleanly without crashing API
        r_bad = _request(
            app,
            "POST",
            "/api/investigations/attribute",
            files={"file": ("corrupt.pdf", b"%PDF-1.7\ngarbage_not_valid_xref", "application/pdf")},
        )
        assert r_bad.status_code == 422

        # Confirm zero uploaded PDF files were saved inside repo/backend storage
        assert list((tmp_path / "backend").glob("*.pdf")) == []
    finally:
        engine.dispose()


def test_e2e_verified_attribution_report_integrity_and_negative_extractions(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app, session_factory, engine, _, _, _, alice_mgr, alice_id, doc_id, pkg_path = (
        _setup_attribution_env(tmp_path)
    )
    try:
        # Real desktop decrypt + watermark + ML-DSA-65 provenance -> backend -> 4-validator anchor
        dec_res = decrypt_verified_package(inspect_and_load_package(pkg_path), alice_mgr)
        leaked_pdf = save_verified_pdf(dec_res, tmp_path / "leaked_copy.pdf")
        assert dec_res.signed_provenance is not None

        sub = _request(app, "POST", "/api/provenance", json=dec_res.signed_provenance.to_dict())
        assert sub.status_code == 201
        anch = _request(app, "POST", "/api/ledger/anchor")
        assert anch.status_code == 200
        anchor_data = anch.json()

        # Attribute leaked PDF via API
        temp_before = set(Path(tempfile.gettempdir()).iterdir())
        leaked_bytes = leaked_pdf.read_bytes()
        r_attr = _request(
            app,
            "POST",
            "/api/investigations/attribute",
            files={"file": ("suspected_leak.pdf", leaked_bytes, "application/pdf")},
        )
        assert r_attr.status_code == 200, r_attr.text
        report = r_attr.json()
        temp_after = set(Path(tempfile.gettempdir()).iterdir())
        # Ensure no leaked *.pdf temp file was left in system temp dir
        new_pdfs = [p for p in (temp_after - temp_before) if p.suffix.lower() == ".pdf"]
        assert new_pdfs == []

        assert report["overall_attribution_status"] == "ATTRIBUTION_VERIFIED"
        assert report["extraction_status"] == "EXTRACTED"
        assert report["watermark_id"] == dec_res.watermark_id_hex
        assert report["event_id"] == dec_res.provenance_event_id
        assert report["document_id"] == doc_id
        assert report["recipient_id"] == alice_id
        assert report["recipient_key_fingerprint"] == dec_res.signing_key_fingerprint
        assert report["block_height"] == anchor_data["block_height"] == 1
        assert report["block_hash"] == anchor_data["block_hash"]
        assert report["provenance_signature_status"] == "VERIFIED"
        assert report["ledger_inclusion_status"] == "VERIFIED"
        assert report["chain_verification_status"] == "VERIFIED"
        assert report["quorum_signature_count"] == 4
        assert verify_attribution_report_hash(report)

        # Repeated investigation produces consistent cryptographic findings
        r_attr2 = _request(
            app,
            "POST",
            "/api/investigations/attribute",
            files={"file": ("suspected_leak_2.pdf", leaked_bytes, "application/pdf")},
        )
        assert r_attr2.status_code == 200
        rep2 = r_attr2.json()
        assert rep2["overall_attribution_status"] == "ATTRIBUTION_VERIFIED"
        assert rep2["watermark_id"] == report["watermark_id"]
        assert rep2["event_id"] == report["event_id"]
        assert rep2["block_hash"] == report["block_hash"]

        # Modifying canonical report payload invalidates report_hash
        modified_report = json.loads(json.dumps(report))
        modified_report["recipient_id"] = str(uuid.uuid4())
        assert not verify_attribution_report_hash(modified_report)

        # GET /api/investigations/{report_id} and /evidence return consistent verified data
        g_rep = _request(app, "GET", f"/api/investigations/{report['report_id']}")
        assert g_rep.status_code == 200
        assert g_rep.json()["report_hash"] == report["report_hash"]

        g_ev = _request(app, "GET", f"/api/investigations/{report['report_id']}/evidence")
        assert g_ev.status_code == 200
        assert g_ev.json()["report_hash_valid"] is True
        assert g_ev.json()["provenance_record_summary"]["event_id"] == dec_res.provenance_event_id
        assert g_ev.json()["ledger_certificate_summary"]["block_height"] == 1

        # GET /api/investigations history listing returns metadata-only summary with real counts
        g_list = _request(app, "GET", "/api/investigations")
        assert g_list.status_code == 200
        list_body = g_list.json()
        assert list_body["total"] >= 1
        assert list_body["verified_count"] >= 1
        assert list_body["max_upload_bytes"] > 0
        assert list_body["items"][0]["recipient_id"] == alice_id

        # GET /api/investigations/{report_id}/export/pdf produces valid readable PDF without saving to disk
        g_pdf = _request(app, "GET", f"/api/investigations/{report['report_id']}/export/pdf")
        assert g_pdf.status_code == 200
        assert g_pdf.headers["content-type"] == "application/pdf"
        assert g_pdf.content.startswith(b"%PDF-")
        exported_doc = pymupdf.open(stream=g_pdf.content, filetype="pdf")
        exported_text = "\n".join(page.get_text() for page in exported_doc)
        exported_doc.close()
        assert "ATTRIBUTION_VERIFIED" in exported_text
        assert report["report_hash"] in exported_text
        assert "NOT A VALIDATOR SIGNATURE" in exported_text

        # Backend DB stores only metadata (no %PDF- bytes in investigation_reports)
        db_bytes = (tmp_path / "backend" / "veritas.db").read_bytes()
        assert b"%PDF-" not in db_bytes

        # Tampering with stored InvestigationReport row fails GET verification
        with session_factory() as db:
            db_row = db.get(InvestigationReport, report["report_id"])
            assert db_row is not None
            tampered_json = json.loads(db_row.report_json)
            tampered_json["block_height"] = 99
            db_row.report_json = json.dumps(tampered_json)
            db.commit()
        g_tampered = _request(app, "GET", f"/api/investigations/{report['report_id']}")
        assert g_tampered.status_code == 500
        assert g_tampered.json()["error"]["code"] == "INVESTIGATION_REPORT_TAMPERED"

        # Negative Extraction Case 1: Clean unwatermarked PDF -> WATERMARK_NOT_FOUND
        r_clean = _request(
            app,
            "POST",
            "/api/investigations/attribute",
            files={"file": ("clean.pdf", _make_pdf_bytes("No Watermark Here"), "application/pdf")},
        )
        assert r_clean.status_code == 200
        assert r_clean.json()["overall_attribution_status"] == "WATERMARK_NOT_FOUND"
        assert r_clean.json()["extraction_status"] == "NOT_FOUND"
        assert r_clean.json()["recipient_id"] is None

        # Verify unverified reports expose recipient_id=None in GET /api/investigations list
        g_filtered = _request(
            app,
            "GET",
            "/api/investigations",
            params={"status": "WATERMARK_NOT_FOUND"},
        )
        assert g_filtered.status_code == 200
        assert g_filtered.json()["total"] == 1
        assert g_filtered.json()["items"][0]["recipient_id"] is None

        # Negative Extraction Case 2: Valid watermark never logged in provenance DB -> WATERMARK_FOUND_NO_EVENT
        unknown_wm_pdf, _ = embed_watermark_bytes(_make_pdf_bytes("Unknown Session"), create_watermark_payload())
        r_unknown = _request(
            app,
            "POST",
            "/api/investigations/attribute",
            files={"file": ("unknown_wm.pdf", unknown_wm_pdf, "application/pdf")},
        )
        assert r_unknown.status_code == 200
        assert r_unknown.json()["overall_attribution_status"] == "WATERMARK_FOUND_NO_EVENT"
        assert r_unknown.json()["watermark_id"] is not None
        assert r_unknown.json()["recipient_id"] is None

        # Negative Extraction Case 3: CORRUPTED watermark classification
        monkeypatch.setattr(
            "backend.app.services.attribution_service.extract_watermark_bytes",
            lambda *args, **kwargs: WatermarkExtractionResult(
                status="CORRUPTED",
                payload=None,
                watermark_id_hex=None,
                payload_version=2,
                authenticated=False,
                confidence=0.1,
                bit_agreement_ratio=0.51,
                ecc_corrected_bits=0,
                pages_analyzed=2,
                message="Checksum mismatch",
            ),
        )
        r_corrupt = _request(
            app,
            "POST",
            "/api/investigations/attribute",
            files={"file": ("corrupt_wm.pdf", _make_pdf_bytes(), "application/pdf")},
        )
        assert r_corrupt.status_code == 200
        assert r_corrupt.json()["overall_attribution_status"] == "WATERMARK_CORRUPTED"

        # Negative Extraction Case 4: UNSUPPORTED_VERSION classification
        monkeypatch.setattr(
            "backend.app.services.attribution_service.extract_watermark_bytes",
            lambda *args, **kwargs: WatermarkExtractionResult(
                status="UNSUPPORTED_VERSION",
                payload=None,
                watermark_id_hex=None,
                payload_version=9,
                authenticated=False,
                confidence=0.9,
                bit_agreement_ratio=0.95,
                ecc_corrected_bits=0,
                pages_analyzed=2,
                message="Unsupported payload version 9",
            ),
        )
        r_unsup = _request(
            app,
            "POST",
            "/api/investigations/attribute",
            files={"file": ("v9_wm.pdf", _make_pdf_bytes(), "application/pdf")},
        )
        assert r_unsup.status_code == 200
        assert r_unsup.json()["overall_attribution_status"] == "UNSUPPORTED_WATERMARK_VERSION"
    finally:
        engine.dispose()


def test_pending_event_signature_failures_ambiguous_match_and_ledger_failures(
    tmp_path: Path,
) -> None:
    (
        app,
        session_factory,
        engine,
        _,
        validators_dir,
        offline_endpoints,
        alice_mgr,
        alice_id,
        doc_id,
        pkg_path,
    ) = _setup_attribution_env(tmp_path)
    try:
        # Decrypt session 1 -> submit provenance, DO NOT anchor yet (pending_ledger)
        res1 = decrypt_verified_package(inspect_and_load_package(pkg_path), alice_mgr)
        pdf1 = save_verified_pdf(res1, tmp_path / "pending.pdf").read_bytes()
        assert res1.signed_provenance is not None
        assert _request(app, "POST", "/api/provenance", json=res1.signed_provenance.to_dict()).status_code == 201

        # 1. Pending event must return EVENT_NOT_ANCHORED (never ATTRIBUTION_VERIFIED)
        r_pending = _request(
            app,
            "POST",
            "/api/investigations/attribute",
            files={"file": ("pending.pdf", pdf1, "application/pdf")},
        )
        assert r_pending.status_code == 200
        assert r_pending.json()["overall_attribution_status"] == "EVENT_NOT_ANCHORED"
        assert r_pending.json()["provenance_signature_status"] == "VERIFIED"
        assert r_pending.json()["ledger_inclusion_status"] == "NOT_ANCHORED"

        # Now anchor session 1 cleanly across all 4 validators
        assert _request(app, "POST", "/api/ledger/anchor").status_code == 200

        # Also test session 2 anchored and verified cleanly after recipient revocation
        res2 = decrypt_verified_package(inspect_and_load_package(pkg_path), alice_mgr)
        pdf2 = save_verified_pdf(res2, tmp_path / "revoked_hist.pdf").read_bytes()
        assert res2.signed_provenance is not None
        _request(app, "POST", "/api/provenance", json=res2.signed_provenance.to_dict())
        _request(app, "POST", "/api/ledger/anchor")
        _request(app, "POST", f"/api/recipients/{alice_id}/revoke", json={"reason": "Post-leak audit"})
        r_hist = _request(
            app,
            "POST",
            "/api/investigations/attribute",
            files={"file": ("revoked_hist.pdf", pdf2, "application/pdf")},
        )
        assert r_hist.status_code == 200
        assert r_hist.json()["overall_attribution_status"] == "ATTRIBUTION_VERIFIED"

        # 2. Temporary validator outage (< 3 reachable) yields LEDGER_UNAVAILABLE (not tampering)
        from ledger.keystore import load_genesis_config

        genesis = load_genesis_config(validators_dir / "genesis_config.json")
        v3_url = genesis.get_validator("validator-3").endpoint_url
        v4_url = genesis.get_validator("validator-4").endpoint_url
        offline_endpoints.update({v3_url, v4_url})
        r_unavail = _request(
            app,
            "POST",
            "/api/investigations/attribute",
            files={"file": ("unavail.pdf", pdf1, "application/pdf")},
        )
        assert r_unavail.status_code == 200
        assert r_unavail.json()["overall_attribution_status"] == "LEDGER_UNAVAILABLE"
        assert r_unavail.json()["chain_verification_status"] == "UNAVAILABLE"
        offline_endpoints.clear()

        # 3. Altered validator block certificate (drop to 2 signatures) -> LEDGER_VERIFICATION_FAILED
        v2_db = validators_dir / "validator-2" / "ledger" / "validator.db"
        conn = sqlite3.connect(str(v2_db))
        cert = json.loads(
            conn.execute("SELECT certificate_json FROM committed_blocks WHERE height = 1").fetchone()[0]
        )
        orig_cert_json = json.dumps(cert)
        cert["signatures"] = cert["signatures"][:2]
        conn.execute(
            "UPDATE committed_blocks SET certificate_json = ? WHERE height = 1",
            (json.dumps(cert),),
        )
        conn.commit()
        r_bad_cert = _request(
            app,
            "POST",
            "/api/investigations/attribute",
            files={"file": ("bad_cert.pdf", pdf1, "application/pdf")},
        )
        assert r_bad_cert.status_code == 200
        assert r_bad_cert.json()["overall_attribution_status"] == "LEDGER_VERIFICATION_FAILED"
        # Restore valid cert for remaining checks
        conn.execute(
            "UPDATE committed_blocks SET certificate_json = ? WHERE height = 1",
            (orig_cert_json,),
        )
        conn.commit()
        conn.close()

        # 4. Modified canonical payload in backend DB (even while marked verified & anchored) -> PROVENANCE_SIGNATURE_INVALID
        with session_factory() as db:
            row1 = db.scalar(
                select(ProvenanceEventRecord).where(
                    ProvenanceEventRecord.event_id == res1.provenance_event_id
                )
            )
            assert row1 is not None
            orig_json = row1.canonical_event_json
            ev_dict = json.loads(orig_json)
            ev_dict["watermarked_sha256"] = "ee" * 32
            row1.canonical_event_json = json.dumps(ev_dict)
            db.commit()

        r_bad_sig = _request(
            app,
            "POST",
            "/api/investigations/attribute",
            files={"file": ("bad_sig.pdf", pdf1, "application/pdf")},
        )
        assert r_bad_sig.status_code == 200
        assert r_bad_sig.json()["overall_attribution_status"] == "PROVENANCE_SIGNATURE_INVALID"

        # Restore canonical JSON, verify invalid distribution binding triggers PROVENANCE_SIGNATURE_INVALID
        with session_factory() as db:
            row1 = db.scalar(
                select(ProvenanceEventRecord).where(
                    ProvenanceEventRecord.event_id == res1.provenance_event_id
                )
            )
            assert row1 is not None
            row1.canonical_event_json = orig_json
            dist = db.scalar(
                select(DocumentDistribution).where(
                    DocumentDistribution.document_id == doc_id,
                    DocumentDistribution.recipient_id == alice_id,
                )
            )
            assert dist is not None
            dist.kem_algorithm = "ML-KEM-1024-MISMATCH"
            db.commit()

        r_bad_dist = _request(
            app,
            "POST",
            "/api/investigations/attribute",
            files={"file": ("bad_dist.pdf", pdf1, "application/pdf")},
        )
        assert r_bad_dist.status_code == 200
        assert r_bad_dist.json()["overall_attribution_status"] == "PROVENANCE_SIGNATURE_INVALID"

        # 5. Multiple matching rows for same watermark_id -> AMBIGUOUS_MATCH
        with session_factory() as db:
            src_row = db.scalar(
                select(ProvenanceEventRecord).where(
                    ProvenanceEventRecord.event_id == res1.provenance_event_id
                )
            )
            assert src_row is not None
            dup_row = ProvenanceEventRecord(
                event_id=str(uuid.uuid4()),
                event_type=src_row.event_type,
                schema_version=src_row.schema_version,
                document_id=src_row.document_id,
                recipient_id=src_row.recipient_id,
                session_id=str(uuid.uuid4()),
                watermark_id=src_row.watermark_id,
                watermark_version=src_row.watermark_version,
                original_sha256=src_row.original_sha256,
                watermarked_sha256=src_row.watermarked_sha256,
                signature_algorithm=src_row.signature_algorithm,
                key_fingerprint=src_row.key_fingerprint,
                encryption_algorithm=src_row.encryption_algorithm,
                kem_algorithm=src_row.kem_algorithm,
                kdf_algorithm=src_row.kdf_algorithm,
                watermark_algorithm=src_row.watermark_algorithm,
                event_timestamp=src_row.event_timestamp,
                canonical_event_hash=src_row.canonical_event_hash,
                canonical_event_json=src_row.canonical_event_json,
                signature_domain=src_row.signature_domain,
                signature_b64=src_row.signature_b64,
                verified_by_server=True,
                ledger_status="pending_ledger",
            )
            db.add(dup_row)
            db.commit()

        r_amb = _request(
            app,
            "POST",
            "/api/investigations/attribute",
            files={"file": ("ambig.pdf", pdf1, "application/pdf")},
        )
        assert r_amb.status_code == 200
        assert r_amb.json()["overall_attribution_status"] == "AMBIGUOUS_MATCH"
    finally:
        engine.dispose()


def test_ledger_first_attribution_recovery_after_sqlite_clear(tmp_path: Path) -> None:
    """Recover ATTRIBUTION_VERIFIED directly from 4-validator blocks when SQLite rows are cleared."""
    (
        app,
        session_factory,
        engine,
        genesis,
        _validators_dir,
        offline_endpoints,
        alice_mgr,
        alice_id,
        doc_id,
        pkg_path,
    ) = _setup_attribution_env(tmp_path)
    try:
        res = decrypt_verified_package(inspect_and_load_package(pkg_path), alice_mgr)
        leaked_pdf = save_verified_pdf(res, tmp_path / "ledger_recovery_leak.pdf").read_bytes()
        assert res.signed_provenance is not None

        # Verify selectable text preserved through decryption & forensic watermarking
        leaked_doc = pymupdf.open(stream=leaked_pdf, filetype="pdf")
        try:
            assert "VERITAS Attribution Forensic Document" in leaked_doc[0].get_text()
        finally:
            leaked_doc.close()

        assert _request(app, "POST", "/api/provenance", json=res.signed_provenance.to_dict()).status_code == 201
        assert _request(app, "POST", "/api/ledger/anchor").status_code == 200

        # 1. Remove ProvenanceEventRecord from SQLite while recipient/document remain
        with session_factory() as db:
            db.execute(delete(ProvenanceEventRecord))
            db.commit()

        r_partial = _request(
            app,
            "POST",
            "/api/investigations/attribute",
            files={"file": ("recovered_partial.pdf", leaked_pdf, "application/pdf")},
        )
        assert r_partial.status_code == 200
        partial_data = r_partial.json()
        assert partial_data["overall_attribution_status"] == "ATTRIBUTION_VERIFIED"
        assert partial_data["recipient_id"] == alice_id
        assert partial_data["document_id"] == doc_id
        assert partial_data["event_id"] == res.provenance_event_id
        assert partial_data["provenance_signature_status"] == "VERIFIED"
        assert partial_data["ledger_inclusion_status"] == "VERIFIED"
        assert partial_data["chain_verification_status"] == "VERIFIED"
        assert partial_data["block_height"] == 1
        assert verify_attribution_report_hash(partial_data)

        # 2. Wipe distributions, documents, and recipients too (simulating rebuilt/empty SQLite)
        with session_factory() as db:
            db.execute(delete(DocumentDistribution))
            db.execute(delete(Document))
            db.execute(delete(Recipient))
            db.commit()

        r_full = _request(
            app,
            "POST",
            "/api/investigations/attribute",
            files={"file": ("recovered_full.pdf", leaked_pdf, "application/pdf")},
        )
        assert r_full.status_code == 200
        full_data = r_full.json()
        assert full_data["overall_attribution_status"] == "ATTRIBUTION_VERIFIED"
        assert full_data["recipient_id"] == alice_id
        assert full_data["document_id"] == doc_id
        assert full_data["event_id"] == res.provenance_event_id
        assert full_data["block_height"] == 1
        assert any(
            chk["step"] == "provenance_lookup" and chk["status"] == "RECOVERED_FROM_LEDGER"
            for chk in full_data["evidence_checks"]
        )
        assert verify_attribution_report_hash(full_data)

        # 3. Genuine unknown watermark stays WATERMARK_FOUND_NO_EVENT after scanning blocks
        unknown_wm_pdf, _ = embed_watermark_bytes(_make_pdf_bytes("Unknown Recovered Scan"), create_watermark_payload())
        r_unknown = _request(
            app,
            "POST",
            "/api/investigations/attribute",
            files={"file": ("unknown_wm.pdf", unknown_wm_pdf, "application/pdf")},
        )
        assert r_unknown.status_code == 200
        assert r_unknown.json()["overall_attribution_status"] == "WATERMARK_FOUND_NO_EVENT"
        assert r_unknown.json()["recipient_id"] is None

        # 4. Quorum outage during fallback reports LEDGER_UNAVAILABLE cleanly
        offline_endpoints.update(
            {
                genesis.get_validator("validator-3").endpoint_url,
                genesis.get_validator("validator-4").endpoint_url,
            }
        )
        r_unavail = _request(
            app,
            "POST",
            "/api/investigations/attribute",
            files={"file": ("recovered_outage.pdf", leaked_pdf, "application/pdf")},
        )
        assert r_unavail.status_code == 200
        assert r_unavail.json()["overall_attribution_status"] == "LEDGER_UNAVAILABLE"
    finally:
        engine.dispose()
