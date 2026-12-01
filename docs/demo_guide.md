# VERITAS End-to-End Local Demonstration Guide

This guide documents two reproducible ways to demonstrate the complete VERITAS lifecycle on one Ubuntu Linux machine without internet access:

1. **Automated Isolated Demo (`./scripts/run_demo.sh`)** — Spins up an ephemeral, isolated 4-validator cluster + FastAPI backend on free `127.0.0.1` ports using temporary storage, exercises every cryptographic stage **A–J**, and cleans up automatically without touching existing database or validator state.
2. **Interactive Live Stack Demo (`./scripts/start_all.sh`)** — Runs the full local stack (Validators `8101–8104`, Backend `8000`, React/Vite Investigator Console `5173`, and the PySide6 Desktop app) so an operator or evaluator can walk through the UI and Swagger endpoints step by step.

---

## Option 1: Automated Isolated End-to-End Demo

Run from the repository root after setup (`./scripts/setup.sh`):

```bash
./scripts/run_demo.sh
```

To run the same A–J workflow against an already-running stack managed by `./scripts/start_all.sh`:

```bash
./scripts/run_demo.sh --use-running-stack
```

### What Steps A–J Verify

| Step | Action | Expected Cryptographic & System Result |
| --- | --- | --- |
| **A** | Verify cluster health | `GET /api/system/health` returns `"status": "online"`; `GET /api/ledger/validators` confirms `4/4` validators reachable with threshold `3`. |
| **B** | Create recipient vaults & register | Generates offline `ML-KEM-768` + `ML-DSA-65` keys inside two Argon2id+AES-256-GCM desktop vaults (**Demo Alice** & **Demo Bob**), submits only public keys to `POST /api/recipients`, and signs Recipient UUID bindings locally. |
| **C** | Single encryption & per-recipient envelopes | Generates a 3-page synthetic PDF, uploads via `POST /api/documents`, and downloads both ZIP packages. Verifies identical `encrypted_document.bin` SHA-256 alongside distinct per-recipient `ML-KEM-768` ciphertexts. |
| **D** | Offline recipient decryption & watermarking | Demo Alice decrypts `alice_package.zip` with her private `ML-KEM-768` key, verifies plaintext SHA-256, embeds a session-unique 128-bit DCT watermark, confirms `EXTRACTED`, and saves `alice_decrypted_leaked.pdf`. |
| **E** | ML-DSA-65 provenance signing & submission | Alice's local `ML-DSA-65` private key signs the canonical `DECRYPTION_PROVENANCE` record (`POST /api/provenance`); backend verifies signature and stores record as `pending_ledger`. |
| **F** | 4-validator quorum anchoring | `POST /api/ledger/anchor` proposes, threshold-signs (`>= 3/4` validator ML-DSA-65 signatures), and commits **Block #1**. |
| **G** | Investigator attribution (verified leak) | Uploads `alice_decrypted_leaked.pdf` to `POST /api/investigations/attribute`. Returns `ATTRIBUTION_VERIFIED`, Alice's `recipient_id`, extracted `watermark_id`, verified provenance signature, and verified ledger proof. |
| **H** | Negative check on clean unwatermarked PDF | Uploads the original clean PDF prior to watermarking. Returns `WATERMARK_NOT_FOUND` with no false recipient attribution. |
| **I** | Pending unanchored attribution -> anchor | Demo Bob decrypts & submits provenance (not yet anchored). Investigating Bob's PDF returns `EVENT_NOT_ANCHORED`. After anchoring **Block #2**, re-attributing Bob's PDF returns `ATTRIBUTION_VERIFIED` for Bob with a distinct `watermark_id`. |
| **J** | Ledger & forensic report integrity verification | `GET /api/ledger/verify` returns `valid=true` across all 4 nodes; `GET /api/investigations/{id}/evidence` returns `report_hash_valid=true`; `GET /api/investigations/{id}/export/pdf` emits a valid `%PDF-` report. |

---

## Option 2: Interactive Live UI & Desktop Walkthrough

### 1. Start All Local Services

```bash
./scripts/setup.sh      # Idempotent first-time setup (never overwrites existing validator state)
./scripts/start_all.sh  # Starts Validator 1..4 (8101..8104), Backend (8000), Frontend (5173)
./scripts/status.sh     # Verifies all local endpoints and port bindings
```

Local URLs:

- **Investigator & Operations Console:** `http://127.0.0.1:5173`
- **Investigator New Attribution Page:** `http://127.0.0.1:5173/investigations/new`
- **Backend API & Interactive Swagger Docs:** `http://127.0.0.1:8000/docs`

### 2. Launch the Recipient Desktop App

```bash
./scripts/start_desktop.sh
```

1. **Create Identity:** Enter a strong vault passphrase to generate `ML-KEM-768` and `ML-DSA-65` keys locally, then click **Export Public Identity** to save `veritas_public_identity.json` (private keys stay encrypted on disk).
2. **Register Recipient (Admin):** Register the exported public keys via `POST /api/recipients` in `http://127.0.0.1:8000/docs`, copy the returned Recipient UUID, and paste it into **Bind Recipient ID** in the Desktop App.
3. **Upload & Distribute Document (Admin):** Upload a PDF to `POST /api/documents` with target `recipient_ids`, then download the recipient `.zip` from `GET /api/documents/{document_id}/distributions/{recipient_id}/package`.
4. **Decrypt, Watermark & Sign Provenance (Recipient Desktop):** Open **Import & Decrypt Package**, select the downloaded `.zip`, unlock your vault, verify watermark extraction succeeds (`EXTRACTED`), and save the watermarked PDF. Export or submit the signed provenance JSON to `POST /api/provenance`.
5. **Anchor on Replicated Ledger:** Trigger `POST /api/ledger/anchor` in Swagger UI (or `curl -X POST http://127.0.0.1:8000/api/ledger/anchor`) to seal the event into the 4-validator blockchain.
6. **Investigate Leak (`http://127.0.0.1:5173/investigations/new`):** Drag and drop the saved watermarked PDF into the **Investigator Forensic Console**, run attribution, inspect the `ATTRIBUTION_VERIFIED` breakdown, check **Ledger Quorum Verification**, inspect **Report Integrity Hash**, and export JSON/PDF evidence.

### 3. Clean Shutdown

```bash
./scripts/stop_all.sh
./scripts/status.sh
```

---

## Verifying Tamper Detection Safely (Without Corrupting Persistent State)

To verify negative attribution states (`PROVENANCE_SIGNATURE_INVALID`, `LEDGER_VERIFICATION_FAILED`, `LEDGER_UNAVAILABLE`, `WATERMARK_CORRUPTED`, `AMBIGUOUS_MATCH`, etc.) safely on demand without modifying `storage/`, run the dedicated automated test suite:

```bash
.venv/bin/pytest -v tests/test_forensic_attribution.py tests/test_ledger_cluster.py
```

---

## Troubleshooting

- **Port already in use (`8000`, `5173`, `8101–8104`):** Run `./scripts/status.sh` to see whether managed processes are already running (`./scripts/stop_all.sh` stops only PIDs started by VERITAS scripts).
- **`liboqs` error or missing `.venv`:** Run `./scripts/setup.sh`; inspect `.venv/bin/python -c "import oqs; print(oqs.get_enabled_kem_mechanisms())"` if `liboqs-python` fails to locate the shared library.
- **Qt platform / headless display error on `./scripts/start_desktop.sh`:** PySide6 requires an X11/Wayland session (`DISPLAY` or `WAYLAND_DISPLAY`). On headless servers without a display, run PySide6 tests using `QT_QPA_PLATFORM=offscreen`.
