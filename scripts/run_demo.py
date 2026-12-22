#!/usr/bin/env python3
"""Repeatable end-to-end cryptographic demonstration of the full VERITAS lifecycle.

Exercises Steps A through J against real post-quantum cryptography (ML-KEM-768,
ML-DSA-65), AES-256-GCM encrypted storage, PyMuPDF/OpenCV forensic watermarking,
FastAPI + SQLite backend, and 4 independent validator nodes with 3-of-4 quorum.

By default, runs in an isolated temporary workspace bound to free localhost
ports so existing repository databases and validator state are untouched.
"""

from __future__ import annotations

import argparse
from contextlib import ExitStack
import io
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import zipfile

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import pymupdf  # noqa: E402
import httpx  # noqa: E402

from crypto_engine.hashing import hash_document_bytes  # noqa: E402
from desktop.app.config import DesktopConfig  # noqa: E402
from desktop.app.decryptor import decrypt_verified_package, save_verified_pdf  # noqa: E402
from desktop.app.package_importer import inspect_and_load_package  # noqa: E402
from desktop.app.vault import Argon2idParams, KeyVaultManager  # noqa: E402
from ledger.bootstrap import initialize_validator_cluster  # noqa: E402


def _banner(step: str, title: str) -> None:
    print(f"\n[{step}] {title}")
    print("-" * (len(step) + len(title) + 4))


def _find_free_port_block(count: int, *, start_port: int = 18100) -> int:
    """Locate `count` consecutive unused localhost TCP ports."""
    for base in range(start_port, 60000, 10):
        sockets: list[socket.socket] = []
        ok = True
        try:
            for offset in range(count):
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.bind(("127.0.0.1", base + offset))
                sockets.append(sock)
        except OSError:
            ok = False
        finally:
            for sock in sockets:
                sock.close()
        if ok:
            return base
    raise RuntimeError("Unable to locate free localhost ports for demo cluster.")


def _wait_http_ok(url: str, *, timeout: float = 20.0) -> None:
    deadline = time.monotonic() + timeout
    last_err: str | None = None
    with httpx.Client(timeout=2.0) as client:
        while time.monotonic() < deadline:
            try:
                resp = client.get(url)
                if resp.status_code == 200:
                    return
                last_err = f"HTTP {resp.status_code}"
            except Exception as exc:
                last_err = str(exc)
            time.sleep(0.25)
    raise RuntimeError(f"Service at {url} did not become healthy within {timeout}s ({last_err}).")


def _terminate_process(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=5.0)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=3.0)


def _build_synthetic_pdf_bytes() -> bytes:
    """Create a multi-page synthetic PDF with textured graphics for robust watermarking."""
    doc = pymupdf.open()
    for page_idx in range(3):
        page = doc.new_page(width=595, height=842)
        rect = pymupdf.Rect(54, 60, 541, 780)
        shape = page.new_shape()
        shape.draw_rect(rect)
        shape.finish(color=(0.15, 0.22, 0.35), fill=(0.96, 0.97, 0.99), width=1.2)
        shape.commit()

        # Subtle tiled background strokes give DWT/DCT blocks natural mid-frequency texture.
        grid = page.new_shape()
        for y in range(180, 740, 24):
            grid.draw_line(pymupdf.Point(72, y), pymupdf.Point(520, y))
        grid.finish(color=(0.88, 0.90, 0.94), width=0.5)
        grid.commit()

        page.insert_text(
            pymupdf.Point(72, 102),
            f"VERITAS SYNTHETIC CONFIDENTIAL BRIEF — PAGE {page_idx + 1}",
            fontsize=14,
            fontname="helv",
            color=(0.08, 0.14, 0.28),
        )
        page.insert_text(
            pymupdf.Point(72, 134),
            "Classification: LOCAL-DEMO-ONLY | Post-Quantum Encrypted Distribution",
            fontsize=10,
            fontname="helv",
            color=(0.25, 0.30, 0.42),
        )
        body = (
            "This synthetic PDF was generated locally by scripts/run_demo.py solely "
            "to exercise AES-256-GCM encryption, ML-KEM-768 key encapsulation, "
            "per-session forensic watermarking, ML-DSA-65 provenance signatures, and "
            "3-of-4 replicated validator quorum verification."
        )
        page.insert_textbox(
            pymupdf.Rect(72, 165, 520, 320),
            body,
            fontsize=11,
            fontname="helv",
            color=(0.12, 0.14, 0.20),
        )
    data = doc.tobytes(deflate=True)
    doc.close()
    return data


def _zip_encrypted_sha256_and_envelope(zip_bytes: bytes) -> tuple[str, dict]:
    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
        encrypted_bytes = zf.read("encrypted_document.bin")
        envelope = json.loads(zf.read("recipient_envelope.json").decode("utf-8"))
    return hash_document_bytes(encrypted_bytes), envelope


def _login_headers(client: httpx.Client, username: str, password: str) -> dict[str, str]:
    resp = client.post("/api/auth/login", json={"username": username, "password": password})
    resp.raise_for_status()
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def _run_workflow(api_base: str, work_dir: Path, *, expected_validators: bool = True) -> None:
    client = httpx.Client(base_url=api_base, timeout=30.0)
    try:
        # ------------------------------------------------------------------ A
        _banner("A", "Verify backend, authentication, and 4-validator quorum health")
        health = client.get("/api/system/health")
        health.raise_for_status()
        h_json = health.json()
        assert h_json["status"] == "online", f"Unexpected health: {h_json}"

        info = client.get("/api/system/info")
        info.raise_for_status()

        admin_headers = _login_headers(
            client,
            os.getenv("VERITAS_ADMIN_USERNAME", "admin"),
            os.getenv("VERITAS_ADMIN_PASSWORD", "veritas-admin-local"),
        )
        inv_headers = _login_headers(
            client,
            os.getenv("VERITAS_INVESTIGATOR_USERNAME", "investigator"),
            os.getenv("VERITAS_INVESTIGATOR_PASSWORD", "veritas-investigator-local"),
        )

        validators_resp = client.get("/api/ledger/validators", headers=admin_headers)
        validators_resp.raise_for_status()
        v_json = validators_resp.json()
        print(
            f"Backend: {h_json['application']} v{h_json['version']} | "
            f"Validators reachable: {v_json['reachable_count']}/{v_json['validator_count']} "
            f"(quorum {v_json['quorum_threshold']})"
        )
        if expected_validators:
            assert v_json["reachable_count"] == 4, "Expected all 4 validators reachable."

        # ------------------------------------------------------------------ B
        _banner("B", "Create offline recipient vaults & register Demo Alice + Demo Bob")
        suffix = secrets.token_hex(3).upper()
        argon_fast = Argon2idParams(time_cost=1, memory_cost=8192, parallelism=1)

        alice_vault = KeyVaultManager(
            DesktopConfig(data_dir=work_dir / "vault_alice"), argon2_params=argon_fast
        )
        alice_pass = secrets.token_urlsafe(18)
        alice_vault.create_identity(alice_pass)
        alice_pub = alice_vault.export_public_identity_dict()

        bob_vault = KeyVaultManager(
            DesktopConfig(data_dir=work_dir / "vault_bob"), argon2_params=argon_fast
        )
        bob_pass = secrets.token_urlsafe(18)
        bob_vault.create_identity(bob_pass)
        bob_pub = bob_vault.export_public_identity_dict()

        r_alice = client.post(
            "/api/recipients",
            headers=admin_headers,
            json={
                "recipient_code": f"DEMO-ALICE-{suffix}",
                "full_name": "Demo Alice",
                "email": f"alice.{suffix.lower()}@demo.local",
                **alice_pub["registration_payload"],
            },
        )
        r_alice.raise_for_status()
        alice_id = r_alice.json()["id"]
        alice_vault.bind_registered_recipient_id(alice_id)

        r_bob = client.post(
            "/api/recipients",
            headers=admin_headers,
            json={
                "recipient_code": f"DEMO-BOB-{suffix}",
                "full_name": "Demo Bob",
                "email": f"bob.{suffix.lower()}@demo.local",
                **bob_pub["registration_payload"],
            },
        )
        r_bob.raise_for_status()
        bob_id = r_bob.json()["id"]
        bob_vault.bind_registered_recipient_id(bob_id)

        print(f"Registered Demo Alice: {alice_id} (ML-DSA fp {alice_pub['dsa_key_fingerprint'][:16]}...)")
        print(f"Registered Demo Bob:   {bob_id} (ML-DSA fp {bob_pub['dsa_key_fingerprint'][:16]}...)")

        # ------------------------------------------------------------------ C
        _banner("C", "Upload sample PDF -> single AES-256-GCM encryption + per-recipient ML-KEM-768 envelopes")
        clean_pdf_bytes = _build_synthetic_pdf_bytes()
        clean_pdf_path = work_dir / "clean_sample.pdf"
        clean_pdf_path.write_bytes(clean_pdf_bytes)

        upload = client.post(
            "/api/documents",
            headers=admin_headers,
            files={"file": ("veritas_demo_brief.pdf", clean_pdf_bytes, "application/pdf")},
            data={
                "title": f"VERITAS Demo Brief {suffix}",
                "description": "Synthetic local demonstration document",
                "recipient_ids": [alice_id, bob_id],
            },
        )
        upload.raise_for_status()
        doc_detail = upload.json()
        doc_id = doc_detail["id"]

        pkg_alice_resp = client.get(
            f"/api/documents/{doc_id}/distributions/{alice_id}/package",
            headers=admin_headers,
        )
        pkg_alice_resp.raise_for_status()
        pkg_bob_resp = client.get(
            f"/api/documents/{doc_id}/distributions/{bob_id}/package",
            headers=admin_headers,
        )
        pkg_bob_resp.raise_for_status()

        alice_zip_path = work_dir / "alice_package.zip"
        bob_zip_path = work_dir / "bob_package.zip"
        alice_zip_path.write_bytes(pkg_alice_resp.content)
        bob_zip_path.write_bytes(pkg_bob_resp.content)

        enc_hash_a, env_a = _zip_encrypted_sha256_and_envelope(pkg_alice_resp.content)
        enc_hash_b, env_b = _zip_encrypted_sha256_and_envelope(pkg_bob_resp.content)
        assert enc_hash_a == enc_hash_b, "Encrypted document bytes must be identical across recipients!"
        assert env_a["kem_ciphertext_b64"] != env_b["kem_ciphertext_b64"], (
            "ML-KEM-768 ciphertexts must differ per recipient!"
        )
        print(f"Document ID: {doc_id} | Shared ciphertext SHA-256: {enc_hash_a[:16]}...")
        print("Confirmed single AES-256-GCM encryption and distinct ML-KEM-768 envelopes.")

        # ------------------------------------------------------------------ D
        _banner("D", "Demo Alice decrypts offline package & embeds verified forensic watermark")
        parsed_alice = inspect_and_load_package(alice_zip_path)
        res_alice = decrypt_verified_package(parsed_alice, alice_vault)
        assert res_alice.watermark_status == "EXTRACTED"
        assert res_alice.signed_provenance is not None
        alice_leaked_pdf = save_verified_pdf(res_alice, work_dir / "alice_decrypted_leaked.pdf")
        print(
            f"Alice session {res_alice.session_id} -> watermark_id={res_alice.watermark_id_hex} "
            f"(confidence={res_alice.watermark_confidence:.3f})"
        )

        # ------------------------------------------------------------------ E
        _banner("E", "Submit Alice's ML-DSA-65 signed DECRYPTION_PROVENANCE event")
        prov_a = client.post(
            "/api/provenance",
            headers=admin_headers,
            json=res_alice.signed_provenance.to_dict(),
        )
        prov_a.raise_for_status()
        prov_a_json = prov_a.json()
        assert prov_a_json["verified_by_server"] is True
        assert prov_a_json["ledger_status"] == "pending_ledger"
        print(
            f"Submitted event {prov_a_json['event_id']} -> verified_by_server=True, "
            f"ledger_status={prov_a_json['ledger_status']}"
        )

        # ------------------------------------------------------------------ F
        _banner("F", "Anchor Alice's provenance across 4-validator cluster (3-of-4 quorum)")
        anchor_a = client.post(
            "/api/ledger/anchor",
            headers=admin_headers,
            json={"event_ids": [prov_a_json["event_id"]]},
        )
        anchor_a.raise_for_status()
        anchor_a_json = anchor_a.json()
        assert anchor_a_json["events_anchored"] == 1
        assert (anchor_a_json["quorum_signatures_count"] or 0) >= 3
        print(
            f"Committed Block #{anchor_a_json['block_height']} "
            f"(votes={anchor_a_json['quorum_signatures_count']}/4, "
            f"hash={anchor_a_json['block_hash'][:16]}...)"
        )

        # ------------------------------------------------------------------ G
        _banner("G", "Investigator attributes Alice's suspected leaked PDF -> ATTRIBUTION_VERIFIED")
        attr_a = client.post(
            "/api/investigations/attribute",
            headers=inv_headers,
            files={"file": ("alice_leaked.pdf", alice_leaked_pdf.read_bytes(), "application/pdf")},
        )
        attr_a.raise_for_status()
        report_a = attr_a.json()
        assert report_a["overall_attribution_status"] == "ATTRIBUTION_VERIFIED", report_a
        assert report_a["recipient_id"] == alice_id
        assert report_a["watermark_id"] == res_alice.watermark_id_hex
        assert report_a["provenance_signature_status"] == "VERIFIED"
        assert report_a["ledger_inclusion_status"] == "VERIFIED"
        assert report_a["chain_verification_status"] == "VERIFIED"
        print(
            f"Report {report_a['report_id']} -> {report_a['overall_attribution_status']} "
            f"| Attributed recipient_id={report_a['recipient_id']} (block #{report_a['block_height']})"
        )

        # ------------------------------------------------------------------ H
        _banner("H", "Negative attribution test on unwatermarked original PDF -> WATERMARK_NOT_FOUND")
        attr_clean = client.post(
            "/api/investigations/attribute",
            headers=inv_headers,
            files={"file": ("clean_sample.pdf", clean_pdf_bytes, "application/pdf")},
        )
        attr_clean.raise_for_status()
        report_clean = attr_clean.json()
        assert report_clean["overall_attribution_status"] == "WATERMARK_NOT_FOUND", report_clean
        print(f"Clean PDF attribution result: {report_clean['overall_attribution_status']} (expected)")

        # ------------------------------------------------------------------ I
        _banner("I", "Bob decrypts + submits pending provenance -> EVENT_NOT_ANCHORED -> anchor -> verified")
        parsed_bob = inspect_and_load_package(bob_zip_path)
        res_bob = decrypt_verified_package(parsed_bob, bob_vault)
        assert res_bob.watermark_status == "EXTRACTED"
        assert res_bob.watermark_id_hex != res_alice.watermark_id_hex
        assert res_bob.signed_provenance is not None
        bob_leaked_pdf = save_verified_pdf(res_bob, work_dir / "bob_decrypted_leaked.pdf")

        prov_b = client.post(
            "/api/provenance",
            headers=admin_headers,
            json=res_bob.signed_provenance.to_dict(),
        )
        prov_b.raise_for_status()
        prov_b_json = prov_b.json()

        attr_b_pending = client.post(
            "/api/investigations/attribute",
            headers=inv_headers,
            files={"file": ("bob_leaked.pdf", bob_leaked_pdf.read_bytes(), "application/pdf")},
        )
        attr_b_pending.raise_for_status()
        assert attr_b_pending.json()["overall_attribution_status"] == "EVENT_NOT_ANCHORED"
        print("Unanchored Bob PDF -> EVENT_NOT_ANCHORED (refuses unanchored claim cleanly)")

        anchor_b = client.post(
            "/api/ledger/anchor",
            headers=admin_headers,
            json={"event_ids": [prov_b_json["event_id"]]},
        )
        anchor_b.raise_for_status()
        anchor_b_json = anchor_b.json()
        print(
            f"Committed Block #{anchor_b_json['block_height']} "
            f"(votes={anchor_b_json['quorum_signatures_count']}/4)"
        )

        attr_b_final = client.post(
            "/api/investigations/attribute",
            headers=inv_headers,
            files={"file": ("bob_leaked.pdf", bob_leaked_pdf.read_bytes(), "application/pdf")},
        )
        attr_b_final.raise_for_status()
        report_b = attr_b_final.json()
        assert report_b["overall_attribution_status"] == "ATTRIBUTION_VERIFIED"
        assert report_b["recipient_id"] == bob_id
        print(
            f"Re-verified Bob PDF -> {report_b['overall_attribution_status']} "
            f"| watermark_id={res_bob.watermark_id_hex} -> recipient_id={report_b['recipient_id']}"
        )

        # ------------------------------------------------------------------ J
        _banner("J", "Verify full ledger integrity, evidence report hash, and PDF report export")
        verify_resp = client.get("/api/ledger/verify", headers=inv_headers)
        verify_resp.raise_for_status()
        verify_json = verify_resp.json()
        assert verify_json["valid"] is True, verify_json
        assert verify_json["conflict_detected"] is False, verify_json

        status_resp = client.get("/api/ledger/status", headers=inv_headers)
        status_resp.raise_for_status()
        status_json = status_resp.json()
        assert status_json["committed_height"] >= 2

        evidence_resp = client.get(
            f"/api/investigations/{report_a['report_id']}/evidence",
            headers=inv_headers,
        )
        evidence_resp.raise_for_status()
        evidence_json = evidence_resp.json()
        assert evidence_json["report_hash_valid"] is True

        pdf_export = client.get(
            f"/api/investigations/{report_a['report_id']}/export/pdf",
            headers=inv_headers,
        )
        pdf_export.raise_for_status()
        assert pdf_export.content.startswith(b"%PDF-")

        print(
            f"Ledger valid={verify_json['valid']} (committed_height={status_json['committed_height']}, "
            f"verified_nodes={verify_json['reachable_verified_count']}/4) | "
            f"Report SHA-256 valid={evidence_json['report_hash_valid']} | "
            f"PDF export size={len(pdf_export.content)} bytes"
        )
    finally:
        client.close()


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run the repeatable VERITAS end-to-end cryptographic demonstration."
    )
    parser.add_argument(
        "--use-running-stack",
        action="store_true",
        help="Target an already-running stack instead of booting an isolated temporary cluster.",
    )
    parser.add_argument(
        "--api-url",
        default="http://127.0.0.1:8000",
        help="Backend base URL when --use-running-stack is specified.",
    )
    args = parser.parse_args()

    print("=== VERITAS End-to-End Local Demonstration ===")
    if args.use_running_stack:
        with tempfile.TemporaryDirectory(prefix="veritas-demo-client-") as tmp_dir:
            _run_workflow(args.api_url.rstrip("/"), Path(tmp_dir))
        print("\n=== Demo completed successfully against running stack ===")
        return 0

    with ExitStack() as stack:
        tmp_root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="veritas-demo-")))
        base_port = _find_free_port_block(6)
        validator_base = base_port
        backend_port = base_port + 5

        validators_dir = tmp_root / "validators"
        registry_dir = tmp_root / "registry_authority"
        db_path = tmp_root / "database" / "veritas_demo.db"
        encrypted_dir = tmp_root / "encrypted_documents"
        work_dir = tmp_root / "client_work"
        logs_dir = tmp_root / "logs"
        work_dir.mkdir(parents=True, exist_ok=True)
        logs_dir.mkdir(parents=True, exist_ok=True)

        initialize_validator_cluster(
            validators_dir=validators_dir,
            registry_authority_dir=registry_dir,
            base_port=validator_base,
            host="127.0.0.1",
            overwrite=False,
        )
        genesis_path = validators_dir / "genesis_config.json"

        procs: list[subprocess.Popen[bytes]] = []

        def _cleanup_procs() -> None:
            for proc in reversed(procs):
                _terminate_process(proc)

        stack.callback(_cleanup_procs)

        py_exe = sys.executable
        for idx, vid in enumerate(("validator-1", "validator-2", "validator-3", "validator-4")):
            vport = validator_base + idx
            log_handle = stack.enter_context(open(logs_dir / f"{vid}.log", "wb"))
            proc = subprocess.Popen(
                [
                    py_exe,
                    "-m",
                    "ledger.node_server",
                    "--validator-id",
                    vid,
                    "--validators-dir",
                    str(validators_dir),
                    "--genesis-config",
                    str(genesis_path),
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(vport),
                ],
                cwd=str(REPO_ROOT),
                stdout=log_handle,
                stderr=subprocess.STDOUT,
            )
            procs.append(proc)
            _wait_http_ok(f"http://127.0.0.1:{vport}/health", timeout=15.0)

        env = os.environ.copy()
        env.update(
            {
                "VERITAS_HOST": "127.0.0.1",
                "VERITAS_PORT": str(backend_port),
                "VERITAS_DATABASE_PATH": str(db_path),
                "VERITAS_DATABASE_URL": f"sqlite:///{db_path.as_posix()}",
                "VERITAS_ENCRYPTED_STORAGE_DIR": str(encrypted_dir),
                "VERITAS_VALIDATORS_DIR": str(validators_dir),
                "VERITAS_GENESIS_CONFIG_PATH": str(genesis_path),
                "VERITAS_REGISTRY_AUTHORITY_DIR": str(registry_dir),
            }
        )
        backend_log = stack.enter_context(open(logs_dir / "backend.log", "wb"))
        backend_proc = subprocess.Popen(
            [
                py_exe,
                "-m",
                "uvicorn",
                "backend.app.main:app",
                "--host",
                "127.0.0.1",
                "--port",
                str(backend_port),
            ],
            cwd=str(REPO_ROOT),
            env=env,
            stdout=backend_log,
            stderr=subprocess.STDOUT,
        )
        procs.append(backend_proc)
        api_base = f"http://127.0.0.1:{backend_port}"
        _wait_http_ok(f"{api_base}/api/system/health", timeout=20.0)

        _run_workflow(api_base, work_dir)

    print("\n=== Isolated demo passed and temporary processes/data cleaned up cleanly ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
