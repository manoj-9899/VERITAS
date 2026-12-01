# VERITAS — Verified Encrypted Records, Immutable Tracking & Attribution System

VERITAS is an **offline-first secure document distribution and forensic attribution platform** built as a final-year engineering prototype. It combines post-quantum cryptography, per-recipient key envelopes, session-unique invisible PDF watermarking, recipient-signed decryption provenance, and a 4-node (3-of-4 quorum) tamper-evident local audit ledger to help trace leaked documents back to the exact decryption session.

> **Prototype Notice:** VERITAS is an educational engineering prototype designed to demonstrate defense-in-depth document attribution without cloud services or internet access. It is **not** formally audited or certified software. See [docs/threat_model.md](docs/threat_model.md) for explicit security assumptions and limitations.

---

## Core Capabilities

- **Milestone 1 (Implemented):** FastAPI backend foundation, SQLite/SQLAlchemy persistence (`storage/database/veritas.db`), environment configuration, health telemetry (`GET /api/system/health`), and React + Vite + Tailwind CSS security console.
- **Milestone 2 (Implemented):** Real post-quantum & symmetric cryptographic engine (`crypto_engine/`) using `AES-256-GCM`, `HKDF-SHA256`, `SHA-256`, `ML-KEM-768`, and `ML-DSA-65`.
- **Milestone 3, Prompt 1 (Implemented):** Recipient management REST API (`/api/recipients`), `ML-KEM-768` / `ML-DSA-65` public-key validation & fingerprinting, revocation enforcement, and SQLAlchemy `Recipient` + prepared `Document` models.
- **Milestone 3, Prompt 2 (Implemented):** Single-ciphertext `AES-256-GCM` document upload & encryption, per-recipient `ML-KEM-768` key-envelope sealing, atomic local ciphertext storage (`storage/encrypted_documents/`), `/api/documents` REST endpoints, and downloadable per-recipient ZIP packages.
- **Milestone 4, Prompt 1 (Implemented):** PySide6 Recipient Desktop Application (`desktop/`) with offline `ML-KEM-768` + `ML-DSA-65` key generation, `Argon2id` + `AES-256-GCM` local encrypted key vault, lock/auto-lock lifecycle, and public identity JSON export.
- **Milestone 4, Prompt 2 (Implemented):** Recipient distribution ZIP package import & validation (ZIP bomb/path-traversal protection), `ML-DSA-65`-signed Recipient UUID binding, background `QThread` local decryption (`ML-KEM-768` + `HKDF-SHA256` + `AES-256-GCM` + `SHA-256`), atomic verified `.pdf` saving, and metadata-only decryption history.
- **Milestone 5, Prompt 1 (Implemented):** Standalone forensic PDF watermarking engine (`watermark_engine/`) using `128-bit` CSPRNG session payloads + optional 128-bit `HMAC-SHA256` + `CRC-32` (`v2` 40-byte format, `v1`-compatible), `Hamming(7,4)` interleaved ECC, and vectorized `8x8` mid-band 2D DCT embedding/extraction via `pymupdf`, `opencv-python-headless`, and `numpy`.
- **Milestone 5, Prompt 2 (Implemented):** Integrated session watermarking and extraction verification into recipient desktop decryption (`desktop/`), with local PDF watermark verification UI (`Verify Watermark`) and canonical-ready metadata-only decryption history.
- **Milestone 6, Prompt 1 (Implemented):** Canonical `DECRYPTION_PROVENANCE` event schema (`shared/provenance.py`), recipient `ML-DSA-65` local provenance signing & `0600` offline outbox (`desktop/app/provenance_outbox.py`), portable signed JSON export, and backend signature verification + `pending_ledger` storage (`POST /api/provenance`, `GET /api/provenance`).
- **Milestone 6, Prompt 2 (Implemented):** Four-validator `3-of-4` ML-DSA-65 threshold-signed replicated append-only ledger (`ledger/`, `shared/ledger.py`) with independent per-node SQLite chains, durable per-height voting locks, signed registry snapshot verification, offline node catch-up, tamper detection, backend coordinator routes (`/api/ledger/*`), and `scripts/init_validators.sh` / `start_validators.sh` / `stop_validators.sh`.
- **Milestone 7, Prompt 1 (Implemented):** Backend forensic leak attribution engine (`backend/app/services/attribution_service.py`, `/api/investigations/attribute`, `/api/investigations/{report_id}`, `/api/investigations/{report_id}/evidence`) performing in-memory PDF intake, DCT watermark extraction, ML-DSA-65 provenance verification, independent 3-of-4 ledger proof verification, and canonical `report_hash` metadata-only reporting.
- **Milestone 7, Prompt 2 (Implemented):** Investigator Forensic Console (`frontend/src/pages/investigations/`, `/investigations`, `/investigations/new`, `/investigations/history`, `/investigations/reports/:reportId`) with drag-and-drop PDF validation, synchronous backend pipeline UI, 7-stage evidence chain, 3-of-4 validator readiness, `GET /api/investigations` metadata history, JSON & `GET /api/investigations/{report_id}/export/pdf` exports, and prominent forensic limitations.
- **Upcoming Milestones:**
  1. Final end-to-end integration & demonstration polish.

---

## Technology Stack

| Layer | Technology |
| --- | --- |
| Web Admin & Investigation UI | React, Vite, JavaScript, Tailwind CSS, React Router, Axios, Lucide React |
| Backend API & Persistence | Python 3.12, FastAPI, SQLite, SQLAlchemy |
| Recipient Desktop Client | Python 3.12, PySide6, Argon2id (`argon2-cffi`), `crypto_engine` |
| Cryptography *(Planned)* | `cryptography` (AES-256-GCM, HKDF, SHA-256, Scrypt), `liboqs` / `liboqs-python` (ML-KEM-768, ML-DSA-65) |
| PDF & Watermarking | PyMuPDF (`pymupdf`), OpenCV (`opencv-python-headless`), NumPy |
| Testing | Pytest, HTTPX |

---

## Repository Structure

```text
VERITAS/
├── backend/            # FastAPI app, SQLAlchemy models, Pydantic schemas, routes
├── frontend/           # React + Vite + Tailwind CSS security console
├── desktop/            # Planned: PySide6 recipient decryption client
├── crypto_engine/      # Planned: AES-256-GCM, HKDF, ML-KEM-768, ML-DSA-65
├── watermark_engine/   # Planned: Invisible PDF watermark embedder & extractor
├── ledger/             # 4-node independent ML-DSA-65 validator processes & 3-of-4 coordinator
├── shared/             # Shared canonical provenance, block, certificate & registry schemas
├── scripts/            # Local startup scripts (start_backend.sh, start_frontend.sh)
├── tests/              # Pytest + HTTPX tests
├── docs/               # Architecture, crypto design, threat model, roadmap
├── storage/            # Runtime SQLite DBs & local storage (gitignored)
├── .env.example        # Safe default backend environment variables
└── .gitignore          # Excludes .venv, node_modules, DBs, keys, PDFs, secrets
```

---

## Getting Started (Offline Local Development)

All commands below assume you are in the repository root (`/home/manoj/Projects/VERITAS`).

### 1. Environment Configuration (Optional Overrides)

Default settings work out of the box. To customize ports or paths locally:

```bash
cp .env.example .env
cp frontend/.env.example frontend/.env
```

### 2. Install Missing Dependencies

Python packages are already installed inside `.venv/`. For the frontend, install Node dependencies inside `frontend/`:

```bash
npm --prefix frontend install
```

### 3. Start the Backend (Terminal 1)

```bash
./scripts/start_backend.sh
# or:
.venv/bin/uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
```

Verify health endpoint:

```bash
curl http://127.0.0.1:8000/api/system/health
```

### 4. Start the Frontend (Terminal 2)

```bash
./scripts/start_frontend.sh
# or:
npm --prefix frontend run dev
```

### 5. Start the Recipient Desktop Client (Terminal 3)

```bash
./scripts/start_desktop.sh
# or:
.venv/bin/python -m desktop.main
```

### 6. Local URLs

- **Frontend Security Console:** `http://127.0.0.1:5173`
- **Backend API Root:** `http://127.0.0.1:8000`
- **Backend Health Endpoint:** `http://127.0.0.1:8000/api/system/health`
- **Interactive FastAPI Docs:** `http://127.0.0.1:8000/docs`

### 6. Run Tests & Production Build Check

```bash
.venv/bin/pytest -v
npm --prefix frontend run build
```

---

## Documentation

- [System Architecture](docs/architecture.md)
- [Cryptographic Design](docs/cryptographic_design.md)
- [Recipient Management & Database Foundation](docs/recipient_management.md)
- [Encrypted Document Distribution](docs/document_distribution.md)
- [Recipient Desktop & Secure Key Vault](docs/recipient_desktop.md)
- [Forensic PDF Watermarking Engine](docs/forensic_watermarking.md)
- [Decryption Provenance & ML-DSA-65 Signing](docs/decryption_provenance.md)
- [Replicated 4-Validator Provenance Ledger](docs/replicated_ledger.md)
- [Forensic Leak Attribution Engine](docs/forensic_attribution.md)
- [Investigator Forensic Console](docs/investigator_console.md)
- [Threat Model & Limitations](docs/threat_model.md)
- [8-Week Implementation Roadmap](docs/implementation_roadmap.md)
