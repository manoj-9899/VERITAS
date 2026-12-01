# VERITAS 8-Week Implementation Roadmap

This roadmap breaks VERITAS into **8 sequential milestones** tailored for a single developer working over ~8 weeks. Each milestone builds one independent, testable layer before wiring everything together.

---

## Milestone 0 — Initialization & Architecture (Completed Now)
- **Scope:** Inspect environment, design system & cryptographic architecture, document threat model, create monorepo skeleton, initialize Git with strict `.gitignore`.
- **Verification:** Repository tree clean, docs complete, no secrets or packages prematurely installed.

---

## Milestone 1 — Environment Setup, `shared/` Schemas & `crypto_engine/` (Week 1)
- **Prerequisites (with user approval):**
  - Install system build tools (`cmake`, `ninja-build`) needed to compile `liboqs`.
  - Create isolated Python `.venv` (pinning Python 3.12/3.13 via `uv` if Python 3.14 lacks wheels for any core library) and install core dependencies.
- **Deliverables:**
  - `shared/schemas.py`: Data models for `.veritas` bundle manifest, recipient key bundle, `DecryptionProvenanceRecord`, and `LedgerEntry`.
  - `shared/canonical.py`: Deterministic canonical JSON serializer (`canonical_dumps`).
  - `crypto_engine/symmetric.py`: AES-256-GCM encryption/decryption with AAD, HKDF-SHA256, Scrypt local keystore encryption.
  - `crypto_engine/pqc.py`: `ML-KEM-768` keygen/encaps/decaps and `ML-DSA-65` keygen/sign/verify via `liboqs-python`.
  - `crypto_engine/envelope.py`: Multi-recipient CEK generation, envelope sealing, and local decapsulation/unwrapping.
- **Tests (`pytest`):** Round-trip AES-GCM, HKDF determinism, ML-KEM-768 + ML-DSA-65 sign/verify, tamper rejection (modified ciphertext, wrong AAD, wrong recipient key).

---

## Milestone 2 — `watermark_engine/` (Week 2)
- **Deliverables:**
  - `watermark_engine/payload.py`: Compact binary encoding of `watermark_id` (e.g., 64-bit/128-bit ID + CRC/repetition ECC + sync preamble).
  - `watermark_engine/dct.py`: 2D DCT mid-band frequency embedding & extraction on page luminance channel using NumPy + OpenCV.
  - `watermark_engine/pdf_pipeline.py`: Render PDF pages with PyMuPDF (`fitz`), embed per-page watermarks, reconstruct watermarked PDF, and extract from PDF or standalone PNG/JPEG screenshots.
- **Tests (`pytest`):** Embed/extract round-trip across multi-page PDFs, uniqueness across different `session_id`s, robustness checks (JPEG quality 70–90, PDF re-export, slight brightness/contrast shift), and graceful failure on unwatermarked files.

---

## Milestone 3 — `ledger/` 4-Node Replicated Audit Ledger (Week 3)
- **Deliverables:**
  - `ledger/storage.py`: Append-only SQLite schema (`entries`, `validator_signatures`, `node_meta`) with SHA-256 hash-chain verification.
  - `ledger/node.py`: Lightweight FastAPI validator service verifying `prev_entry_hash`, sequence numbers, anti-replay `session_id`s, and recipient `ML-DSA-65` signatures before signing with the validator's own `ML-DSA-65` key.
  - `ledger/coordinator.py`: Broadcasts entries to all 4 validator nodes, collects signatures, enforces **3-of-4 quorum**, and exposes chain-audit & `watermark_id` lookup helpers.
  - `scripts/init_validators.py` & `scripts/run_validators.py`: Provision 4 validator keypairs/DBs in `storage/validators/` and run nodes on ports `8101`–`8104`.
- **Tests (`pytest` + `httpx`):** Commit succeeds with 4/4 nodes up; commit succeeds with 1 node down (3/4 quorum); commit fails cleanly with 2 nodes down; tampering with 1 node's SQLite DB is detected during audit.

---

## Milestone 4 — `backend/` FastAPI Distribution & Metadata Service (Week 4)
- **Deliverables:**
  - `backend/database.py` & `backend/models.py`: SQLAlchemy models for `Recipient` (public keys only), `Document` (metadata, `doc_sha256`, ciphertext path), and `KeyEnvelope`.
  - `backend/routes/recipients.py`: Register recipient (`pk_kem`, `pk_dsa`, proof-of-possession signature verification) and list recipients.
  - `backend/routes/documents.py`: Upload PDF -> encrypt in memory -> generate per-recipient envelopes -> discard plaintext -> store ciphertext in `storage/encrypted_docs/` -> log `DOCUMENT_REGISTERED` + `ENVELOPE_ISSUED` to ledger -> download/export `.veritas` bundle.
  - `backend/routes/provenance.py`: Accept recipient-signed `DecryptionProvenanceRecord`, forward to 4-node ledger coordinator, return quorum receipt.
- **Tests (`pytest` + `httpx`):** Full API tests verifying no plaintext PDF or private keys are stored in SQLite or `storage/encrypted_docs/`.

---

## Milestone 5 — `desktop/` PySide6 Recipient Application (Week 5)
- **Deliverables:**
  - `desktop/keystore.py`: Local encrypted keystore (Scrypt + AES-256-GCM) holding recipient `ML-KEM-768` + `ML-DSA-65` private keys; public-key bundle exporter.
  - `desktop/client.py`: Fetch `.veritas` bundles from local backend API or open local `.veritas` files offline; perform local decapsulation + in-memory decryption + `watermark_engine` embedding + `ML-DSA-65` provenance signing + ledger submission (with offline pending-sync queue).
  - `desktop/ui/`: Clean PySide6 GUI (Keystore unlock/setup screen, Document Library / File Open, Embedded Page Viewer with zoom/pagination, Provenance & Sync status bar).
- **Tests:** Automated non-GUI service layer tests (`desktop/keystore.py`, `desktop/client.py`) + manual PySide6 UI walkthrough.

---

## Milestone 6 — Forensic Leak Investigation Engine (Week 6)
- **Deliverables:**
  - `backend/services/investigator.py` & `backend/routes/investigate.py`:
    1. Accept suspected leaked PDF or page image.
    2. Extract `watermark_id` + confidence score via `watermark_engine`.
    3. Query all 4 `ledger/` validator nodes for the matching `DECRYPTION_SESSION`.
    4. Verify hash-chain continuity, $\ge 3\text{-of-}4$ validator `ML-DSA-65` signatures, and recipient `ML-DSA-65` provenance signature.
    5. Return a structured Forensic Attribution Report (and clearly flag tampered/inconclusive cases).
- **Tests (`pytest`):** End-to-end leak attribution test (encrypt -> recipient A & B decrypt -> leak A's watermarked PDF -> re-save/compress -> investigate -> accurately attributes to A's specific `session_id` with full signature verification).

---

## Milestone 7 — `frontend/` React + Vite + Tailwind CSS Console (Week 7)
- **Deliverables:**
  - Vite + React + Tailwind CSS app inside `frontend/`.
  - **Pages:**
    - Dashboard & Node Health (4 validator status indicators + chain tip hashes).
    - Recipients Directory (import public-key bundle, view fingerprints).
    - Document Protection & Distribution (upload PDF, select recipients, download `.veritas` bundle).
    - Audit Ledger Explorer (inspect hash-chained entries & 3-of-4 signature badges).
    - Forensic Investigation Console (upload leaked file, view extracted watermark metrics, ledger attribution, and signature verification checklist).
- **Tests:** Build check (`npm run build`), API integration smoke test against local FastAPI server.

---

## Milestone 8 — End-to-End Integration, Offline Demo & Polish (Week 8)
- **Deliverables:**
  - `scripts/run_all.sh` / Python launcher for local offline startup (validators + backend + frontend).
  - Full end-to-end test suite (`pytest` covering crypto, watermarking, 3-of-4 ledger fault tolerance, backend API, and leak investigation).
  - Offline air-gapped `.veritas` USB workflow demonstration script & guide.
  - Final documentation review (`README.md`, user guide, architecture sync with implemented code).
