# VERITAS — Command Walkthrough Guide

Quick terminal commands to start, demo, reset, and test VERITAS locally (`127.0.0.1` only).

---

## 1. Check Status & Start All Local Services

Run from `/home/manoj/Projects/VERITAS`:

```bash
cd /home/manoj/Projects/VERITAS
./scripts/status.sh
./scripts/start_all.sh
./scripts/status.sh
```

Local URLs once all 6 services show `healthy`:
- **Web Console (Admin & Investigator):** `http://127.0.0.1:5173`
- **Investigator New Investigation:** `http://127.0.0.1:5173/investigations/new`
- **FastAPI Docs (Swagger):** `http://127.0.0.1:8000/docs`

---

## 2. Launch Recipient Desktop Apps (Alice & Bob)

**Alice (Default Local Vault `~/.local/share/veritas-desktop`):**
```bash
./scripts/start_desktop.sh
```

**Bob (Isolated Local Vault on the Same Machine, optionally enforcing receipt export before PDF save):**
```bash
XDG_DATA_HOME=~/veritas_test_files/bob_vault VERITAS_REQUIRE_RECEIPT_COMMITMENT=true ./scripts/start_desktop.sh
```

---

## 3. Ready-to-Use Demo Files (`~/veritas_test_files/`)

```bash
ls -lh ~/veritas_test_files/
```
- `confidential_board_briefing.pdf` — Sample document to encrypt & trace
- `unwatermarked_control.pdf` — Clean PDF to show `WATERMARK_NOT_FOUND` (`Withheld`)
- `not_a_pdf.txt` — Non-PDF upload check

---

## 4. End-to-End Walkthrough Steps

1. **Sign In as Administrator (`http://127.0.0.1:5173`):** Sign in with `admin` / `veritas-admin-local` (`POST /api/auth/login`).
2. **Create Keys Offline (Alice & Bob):** In each Desktop App → **My Cryptographic Keys**, create a vault (`AlicePass123` / `BobPass123`), export public identity JSONs to `~/veritas_test_files/exports/`.
3. **Register Recipients (`http://127.0.0.1:5173/recipients`):** Register Alice (`ALICE-01`) and Bob (`BOB-02`) from their public JSONs, then paste each assigned **Recipient UUID** back into their Desktop App.
4. **Encrypt & Download Packages (`http://127.0.0.1:5173/documents` & `/distribution`):** Upload `confidential_board_briefing.pdf`, check both recipients, click **Encrypt & Seal Packages**, and download their `.zip` bundles from **Distribution**.
5. **Decrypt, Watermark & Sign (Alice's Desktop App):** Open **Import Document Package**, select Alice's `.zip`, decrypt (`EXTRACTED`, preserving selectable text/vectors), save the watermarked PDF (`~/veritas_test_files/downloads/alice_leaked_briefing.pdf`), and export the signed provenance JSON (`~/veritas_test_files/exports/alice_provenance.json`).
6. **Anchor to 4-Validator Ledger (`http://127.0.0.1:5173/audit-ledger`):** Click **Import Provenance JSON** → click **Anchor Pending** → click **Verify Full Chain**.
7. **Sign In as Investigator & Investigate Leak (`http://127.0.0.1:5173/investigations/new`):** Click **Sign Out** in the top header, sign in with `investigator` / `veritas-investigator-local`, upload `alice_leaked_briefing.pdf` (`ATTRIBUTION_VERIFIED` → `ALICE-01`, including `trust_posture`), then upload `unwatermarked_control.pdf` (`WATERMARK_NOT_FOUND` → `Withheld`).

---

## 5. Useful Live Terminal Proof & Fault-Tolerance Commands

**Prove 0 unencrypted confidential or leaked PDFs sit on the server:**
```bash
find storage/ -name "*.pdf"
```

**Simulate 1 validator offline (3-of-4 quorum still works) and restore:**
```bash
./scripts/stop_validators.sh validator-4
./scripts/status.sh
./scripts/start_validators.sh validator-4
```

**Simulate loss of quorum (2 of 4 offline -> commits refuse safely):**
```bash
./scripts/stop_validators.sh validator-3 validator-4
./scripts/status.sh
./scripts/start_validators.sh validator-3 validator-4
```

---

## 6. One-Command Automated Demo & Test Suites

**Run automated end-to-end Python demo:**
```bash
./scripts/run_demo.sh
```

**Run full backend, desktop, mTLS, and headless Chrome E2E pytest suite (79 tests):**
```bash
QT_QPA_PLATFORM=offscreen .venv/bin/pytest -q
```

**Run mTLS/air-gap hardening & browser E2E suites specifically:**
```bash
QT_QPA_PLATFORM=offscreen .venv/bin/pytest tests/test_mtls_and_airgap_hardening.py tests/test_e2e_browser.py -v
```

For multi-host validator mTLS and external Registry Authority key isolation, see [docs/AIR_GAPPED_HARDENING.md](AIR_GAPPED_HARDENING.md).

**Run frontend unit/component tests & production build (9 tests):**
```bash
npm --prefix frontend test
npm --prefix frontend run build
```

**Rebuild LaTeX presentation slides & speaker notes:**
```bash
make -C presentation preview notes
```

---

## 7. Clean Stop & Blank Reset (Before a Live Demo)

**Stop all services cleanly:**
```bash
./scripts/stop_all.sh
./scripts/status.sh
```

**Reset database, validators, encrypted blobs, and test vaults back to blank height `#0`:**
```bash
./scripts/stop_all.sh
rm -rf storage/database/veritas.db* \
       storage/encrypted_documents/* \
       storage/registry_authority/* \
       storage/validators/* \
       ~/.local/share/veritas-desktop \
       ~/veritas_test_files/bob_vault \
       ~/veritas_test_files/downloads/* \
       ~/veritas_test_files/exports/* \
       ~/veritas_test_files/packages/*
./scripts/init_validators.sh
./scripts/start_all.sh
./scripts/status.sh
```
