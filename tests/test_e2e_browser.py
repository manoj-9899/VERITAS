"""Full-stack headless Google Chrome E2E browser test suite against real backend, frontend & validators."""

from __future__ import annotations

import asyncio
from dataclasses import replace
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from typing import Any

import httpx
import pymupdf
import pytest
import websockets

from backend.app.core.config import REPO_ROOT, Settings
from backend.app.db.init_db import init_db
from backend.app.db.session import build_engine, create_session_factory, get_db
from backend.app.main import create_app
from desktop.app.config import DesktopConfig
from desktop.app.decryptor import (
    commit_provenance_receipt,
    decrypt_verified_package,
    save_verified_pdf,
)
from desktop.app.package_importer import inspect_and_load_package
from desktop.app.provenance_outbox import ProvenanceOutboxStore
from desktop.app.vault import Argon2idParams, KeyVaultManager
from ledger.bootstrap import DEFAULT_VALIDATOR_IDS, initialize_validator_cluster
from ledger.validator_app import create_validator_app
from tests.test_mtls_and_airgap_hardening import (
    _BackgroundUvicorn,
    _alloc_ports,
    _alloc_single_port,
)


class _SpaDistHandler(SimpleHTTPRequestHandler):
    """Serve built Vite SPA assets with clean fallback to index.html and backend API injection."""

    api_base_url: str = ""
    dist_dir: Path = REPO_ROOT / "frontend" / "dist"

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, directory=str(self.dist_dir), **kwargs)

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:  # noqa: N802
        rel = self.path.split("?", 1)[0].lstrip("/")
        candidate = (self.dist_dir / rel).resolve()
        if rel and str(candidate).startswith(str(self.dist_dir.resolve())) and candidate.is_file():
            super().do_GET()
            return

        html = (self.dist_dir / "index.html").read_text(encoding="utf-8")
        inject = f'<script>window.__VERITAS_API_BASE_URL__ = {json.dumps(self.api_base_url)};</script>'
        injected = html.replace("</head>", f"{inject}</head>", 1).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(injected)))
        self.end_headers()
        self.wfile.write(injected)


class _ChromeCDPClient:
    """Minimal synchronous-friendly CDP client driving headless Google Chrome over WebSocket."""

    def __init__(self, ws_url: str) -> None:
        self._ws_url = ws_url
        self._next_id = 1
        self._loop = asyncio.new_event_loop()
        self._ws = self._loop.run_until_complete(websockets.connect(ws_url, max_size=8 * 1024 * 1024))

    def call(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        req_id = self._next_id
        self._next_id += 1
        payload = {"id": req_id, "method": method, "params": params or {}}

        async def _send_and_recv() -> dict[str, Any]:
            await self._ws.send(json.dumps(payload))
            while True:
                raw = await asyncio.wait_for(self._ws.recv(), timeout=20.0)
                msg = json.loads(raw)
                if msg.get("id") == req_id:
                    if "error" in msg:
                        raise RuntimeError(f"CDP error for {method}: {msg['error']}")
                    return msg.get("result", {})

        return self._loop.run_until_complete(_send_and_recv())

    def eval_js(self, expression: str) -> Any:
        res = self.call(
            "Runtime.evaluate",
            {
                "expression": expression,
                "awaitPromise": True,
                "returnByValue": True,
            },
        )
        if "exceptionDetails" in res:
            raise RuntimeError(f"JS exception: {res['exceptionDetails']}")
        return res.get("result", {}).get("value")

    def wait_for_text(self, text: str, *, timeout: float = 15.0) -> str:
        deadline = time.time() + timeout
        last_body = ""
        while time.time() < deadline:
            last_body = str(self.eval_js("document.body ? document.body.innerText : ''") or "")
            if text in last_body:
                return last_body
            time.sleep(0.1)
        raise AssertionError(f"Timed out waiting for text {text!r}. Page body snippet:\n{last_body[:1200]}")

    def fill_input(self, selector: str, value: str) -> None:
        script = f"""
        (() => {{
            const el = document.querySelector({json.dumps(selector)});
            if (!el) throw new Error("Missing element: " + {json.dumps(selector)});
            const proto = el.tagName === 'TEXTAREA' ? window.HTMLTextAreaElement.prototype : window.HTMLInputElement.prototype;
            const setter = Object.getOwnPropertyDescriptor(proto, 'value').set;
            setter.call(el, {json.dumps(value)});
            el.dispatchEvent(new Event('input', {{ bubbles: true }}));
            el.dispatchEvent(new Event('change', {{ bubbles: true }}));
            return true;
        }})()
        """
        self.eval_js(script)

    def click_button(self, text_substring: str) -> None:
        script = f"""
        (() => {{
            const buttons = Array.from(document.querySelectorAll('button, a'));
            const match = buttons.find((b) => (b.innerText || '').includes({json.dumps(text_substring)}) && !b.disabled);
            if (!match) throw new Error("No enabled button/link matching: " + {json.dumps(text_substring)});
            match.click();
            return true;
        }})()
        """
        self.eval_js(script)

    def upload_file(self, selector: str, file_path: Path) -> None:
        doc = self.call("DOM.getDocument", {"depth": -1})
        node = self.call(
            "DOM.querySelector",
            {"nodeId": doc["root"]["nodeId"], "selector": selector},
        )
        node_id = node.get("nodeId")
        if not node_id:
            raise RuntimeError(f"Missing file input {selector!r}")
        self.call(
            "DOM.setFileInputFiles",
            {"nodeId": node_id, "files": [str(file_path.resolve())]},
        )

    def close(self) -> None:
        try:
            self._loop.run_until_complete(self._ws.close())
        finally:
            self._loop.close()


def _make_pdf(path: Path, title: str) -> Path:
    doc = pymupdf.open()
    for i in range(2):
        page = doc.new_page(width=612, height=792)
        page.insert_text((72, 96), f"{title} — Page {i + 1}", fontsize=15)
        page.draw_rect(pymupdf.Rect(72, 140, 540, 680), color=(0.1, 0.2, 0.4), width=1.5)
    doc.save(str(path))
    doc.close()
    return path


def test_fullstack_e2e_browser_workflow_rbac_encryption_ledger_and_attribution(
    tmp_path: Path,
) -> None:
    """Exercise login/RBAC, recipient registration, encryption, anchoring, and leak investigation in Chrome."""
    chrome_bin = shutil.which("google-chrome") or shutil.which("chromium")
    if chrome_bin is None:
        pytest.skip("Headless Chrome binary not available in test environment.")

    dist_dir = REPO_ROOT / "frontend" / "dist"
    if not (dist_dir / "index.html").is_file():
        subprocess.run(["npm", "--prefix", "frontend", "run", "build"], cwd=str(REPO_ROOT), check=True)

    # 1. Start isolated 4-validator cluster + backend + SPA static host on free loopback ports
    v_ports = _alloc_ports(4)
    backend_port = _alloc_single_port()
    frontend_port = _alloc_single_port()
    validators_dir = tmp_path / "validators"
    auth_dir = tmp_path / "authority"

    initialize_validator_cluster(
        validators_dir=validators_dir,
        registry_authority_dir=auth_dir,
        base_port=v_ports[0],
        overwrite=True,
    )
    genesis_path = validators_dir / "genesis_config.json"

    validator_servers: list[_BackgroundUvicorn] = []
    for idx, vid in enumerate(DEFAULT_VALIDATOR_IDS):
        v_app = create_validator_app(
            validator_id=vid,
            validator_dir=validators_dir / vid,
            genesis_config_path=genesis_path,
        )
        srv = _BackgroundUvicorn(v_app, host="127.0.0.1", port=v_ports[idx])
        srv.start()
        validator_servers.append(srv)

    db_path = tmp_path / "e2e.db"
    backend_url = f"http://127.0.0.1:{backend_port}"
    frontend_url = f"http://127.0.0.1:{frontend_port}"
    settings = Settings(
        app_name="VERITAS",
        app_full_name="VERITAS E2E",
        app_version="0.1.0",
        mode="offline",
        environment="testing",
        host="127.0.0.1",
        port=backend_port,
        database_path=db_path,
        database_url=f"sqlite:///{db_path.as_posix()}",
        cors_origins=(frontend_url,),
        encrypted_storage_dir=tmp_path / "encrypted_docs",
        validators_dir=validators_dir,
        genesis_config_path=genesis_path,
        registry_authority_dir=auth_dir,
    )
    engine = build_engine(settings.database_url, fallback_path=db_path)
    session_factory = create_session_factory(engine)
    init_db(db_engine=engine, session_factory=session_factory, settings=settings)
    app = create_app(custom_settings=settings)

    def override_db():
        with session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = override_db
    backend_srv = _BackgroundUvicorn(app, host="127.0.0.1", port=backend_port)
    backend_srv.start()

    target_api_url = backend_url
    target_dist_dir = dist_dir

    class _BoundSpaHandler(_SpaDistHandler):
        api_base_url = target_api_url
        dist_dir = target_dist_dir

    spa_server = ThreadingHTTPServer(("127.0.0.1", frontend_port), _BoundSpaHandler)
    spa_thread = threading.Thread(target=spa_server.serve_forever, daemon=True)
    spa_thread.start()

    chrome_user_dir = tmp_path / "chrome_profile"
    chrome_user_dir.mkdir()
    chrome_proc = subprocess.Popen(
        [
            chrome_bin,
            "--headless=new",
            "--no-sandbox",
            "--disable-gpu",
            "--disable-dev-shm-usage",
            "--remote-debugging-port=0",
            f"--user-data-dir={chrome_user_dir}",
            frontend_url,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    cdp: _ChromeCDPClient | None = None
    try:
        # Discover DevTools WebSocket port
        devtools_port = None
        deadline = time.time() + 12.0
        while time.time() < deadline:
            assert chrome_proc.stderr is not None
            line = chrome_proc.stderr.readline()
            if "DevTools listening on " in line:
                ws_part = line.split("DevTools listening on ", 1)[1].strip()
                devtools_port = ws_part.split(":")[2].split("/")[0]
                break
        assert devtools_port is not None, "Chrome did not expose DevTools port in time."

        page_ws = None
        deadline = time.time() + 10.0
        while time.time() < deadline:
            targets = httpx.get(f"http://127.0.0.1:{devtools_port}/json/list").json()
            pages = [t for t in targets if t.get("type") == "page"]
            if pages:
                page_ws = pages[0]["webSocketDebuggerUrl"]
                break
            time.sleep(0.1)
        assert page_ws is not None
        cdp = _ChromeCDPClient(page_ws)
        cdp.call("DOM.enable")
        cdp.call("Page.enable")

        # Prepare offline Alice vault + public identity JSON + confidential PDF
        alice_cfg = DesktopConfig(data_dir=tmp_path / "alice_vault", require_receipt_commitment=True)
        alice_mgr = KeyVaultManager(
            alice_cfg,
            argon2_params=Argon2idParams(time_cost=1, memory_cost=8192, parallelism=1),
        )
        alice_mgr.create_identity("AliceE2E!Pass")
        alice_pub_path = tmp_path / "alice_public_identity.json"
        alice_pub_path.write_text(
            json.dumps(alice_mgr.export_public_identity_dict(), indent=2),
            encoding="utf-8",
        )
        source_pdf = _make_pdf(tmp_path / "board_brief.pdf", "VERITAS E2E Browser Test Brief")

        # 2. Authenticate in Chrome as Administrator
        cdp.wait_for_text("Authenticate Operator Role")
        cdp.fill_input("#veritas-username", "admin")
        cdp.fill_input("#veritas-password", "veritas-admin-local")
        cdp.click_button("Sign In to VERITAS")
        admin_body = cdp.wait_for_text("Security Overview")
        assert "Administrator" in admin_body
        assert "New Investigation" not in admin_body

        # 3. Register Alice via the Recipients UI
        cdp.click_button("Recipients")
        cdp.wait_for_text("Recipient Directory")
        cdp.click_button("Register Recipient")
        cdp.wait_for_text("Register Post-Quantum Recipient Identity")
        cdp.upload_file('input[type="file"][accept*=".json"]', alice_pub_path)
        time.sleep(0.2)
        cdp.fill_input("#rec-code", "E2E-ALICE-01")
        cdp.fill_input("#rec-name", "Alice E2E")
        cdp.click_button("Register Public Identity")
        reg_text = cdp.wait_for_text("E2E-ALICE-01 registered cleanly")
        assert "E2E-ALICE-01" in reg_text

        # Query created recipient UUID directly from browser token via backend to simulate desktop UUID copy-paste
        admin_token = str(cdp.eval_js("window.sessionStorage.getItem('veritas_access_token')"))
        rec_list = httpx.get(
            f"{backend_url}/api/recipients",
            headers={"Authorization": f"Bearer {admin_token}"},
        ).json()["items"]
        alice_id = next(r["id"] for r in rec_list if r["recipient_code"] == "E2E-ALICE-01")
        alice_mgr.bind_registered_recipient_id(alice_id)

        # 4. Upload & encrypt confidential PDF in Documents UI
        cdp.click_button("Documents")
        cdp.wait_for_text("Upload, Encrypt & Seal Envelopes")
        cdp.upload_file("#doc-pdf-upload", source_pdf)
        cdp.fill_input("#doc-title", "E2E Strategic Brief")
        cdp.click_button("Select All Active")
        cdp.click_button("Encrypt & Seal Packages")
        cdp.wait_for_text("E2E Strategic Brief")

        docs = httpx.get(
            f"{backend_url}/api/documents",
            headers={"Authorization": f"Bearer {admin_token}"},
        ).json()["items"]
        doc_id = next(d["id"] for d in docs if d["title"] == "E2E Strategic Brief")
        pkg_resp = httpx.get(
            f"{backend_url}/api/documents/{doc_id}/distributions/{alice_id}/package",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert pkg_resp.status_code == 200
        pkg_path = tmp_path / "alice_e2e.zip"
        pkg_path.write_bytes(pkg_resp.content)

        # 5. Offline recipient decryption, receipt commitment export, and leaked PDF save
        outbox_store = ProvenanceOutboxStore(alice_cfg)
        dec = decrypt_verified_package(
            inspect_and_load_package(pkg_path),
            alice_mgr,
            outbox_store=outbox_store,
        )
        receipt_path, committed_dec = commit_provenance_receipt(
            dec,
            tmp_path / "alice_provenance.json",
            outbox_store=outbox_store,
        )
        leaked_pdf = save_verified_pdf(
            committed_dec,
            tmp_path / "alice_leaked_copy.pdf",
            require_receipt_commitment=True,
            outbox_store=outbox_store,
        )

        # 6. Import provenance receipt & anchor in Audit Ledger UI
        cdp.click_button("Audit Ledger")
        cdp.wait_for_text("Four-Validator Replicated Provenance Ledger")
        cdp.upload_file('input[type="file"][accept*=".json"]', receipt_path)
        cdp.wait_for_text("Anchor Pending (1)")
        cdp.click_button("Anchor Pending (1)")
        ledger_text = cdp.wait_for_text("Block #1", timeout=20.0)
        assert "Block #1" in ledger_text

        # 7. Sign out and sign in as Investigator (verify RBAC role switch in UI)
        cdp.click_button("Sign Out")
        cdp.wait_for_text("Authenticate Operator Role")
        cdp.fill_input("#veritas-username", "investigator")
        cdp.fill_input("#veritas-password", "veritas-investigator-local")
        cdp.click_button("Sign In to VERITAS")
        inv_home = cdp.wait_for_text("Investigator Forensic Overview")
        assert "Investigator" in inv_home
        assert "Audit Ledger" not in inv_home

        # 8. Investigate leaked PDF in New Investigation UI & verify ATTRIBUTION_VERIFIED
        cdp.click_button("New Investigation")
        cdp.wait_for_text("Privacy & Retention Policy")
        cdp.upload_file('input[type="file"][accept*=".pdf"]', leaked_pdf)
        cdp.wait_for_text("alice_leaked_copy.pdf")
        cdp.click_button("Start Investigation")
        report_text = cdp.wait_for_text("ATTRIBUTION_VERIFIED", timeout=20.0)
        assert alice_id in report_text
        assert dec.watermark_id_hex in report_text
    finally:
        if cdp is not None:
            cdp.close()
        chrome_proc.terminate()
        try:
            chrome_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            chrome_proc.kill()
        spa_server.shutdown()
        spa_server.server_close()
        backend_srv.stop()
        engine.dispose()
        for srv in validator_servers:
            srv.stop()
