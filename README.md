# VERITAS — Verified Encrypted Records, Immutable Tracking & Attribution System

VERITAS is an **offline-first, air-gapped post-quantum document distribution, cryptographic custody, and forensic leak attribution platform** running locally on Ubuntu Linux (`mode="offline"`). Designed for environments with zero dependency on external cloud KMS, external timestamping authorities, or public blockchains, VERITAS protects confidential PDFs through a multi-stage security pipeline:

1. **Single-pass AES-256-GCM encryption** paired with **per-recipient ML-KEM-768 key encapsulation envelopes** (`HKDF-SHA256` key derivation), discarding plaintext PDFs from memory immediately after encryption.
2. **Offline PySide6 recipient desktop client & isolated vault** (`XDG_DATA_HOME` / `~/.local/share/veritas-desktop/`), where `ML-KEM-768` decryption keys and `ML-DSA-65` signing keys are generated locally, sealed under `Argon2id + HKDF-SHA256 + AES-256-GCM` (`0700`/`0600`), and **never leave the recipient device**.
3. **Vector- and text-preserving invisible forensic watermarking** (`pymupdf` + `opencv-python-headless` vectorized `8x8` DCT with `Hamming(7,4)` interleaved ECC, `CRC-32`, 2D periodic `20×28` tiling, orthogonal `(4, 1)-(1, 4)` synchronization pilots, optional keyed `carrier_auth_key` / payload `HMAC-SHA256`, and automatic per-page raster fallback).
4. **Server-side RBAC & operator authentication** (`administrator` vs. `investigator` roles authenticated via SQLite `Argon2id` password hashes, signed bearer tokens + `HttpOnly` `veritas_session` cookies).
5. **Four-validator replicated provenance ledger** (`validator-1`..`validator-4`) enforcing a **3-of-4 `ML-DSA-65` quorum certificate**, persistent vote locks, signed Registry Authority snapshots, optional mutual TLS (`mTLS`), and ledger-first forensic attribution fallback if SQLite state is cleared.

> **Operational Scope:** By default, services run on local loopback (`127.0.0.1`) for evaluation and single-host demonstration (`deployment_profile="local_demo"`). For hardened air-gapped or multi-host operation with mTLS and isolated Registry Authority signing hooks, see [docs/AIR_GAPPED_HARDENING.md](docs/AIR_GAPPED_HARDENING.md) and [docs/threat_model.md](docs/threat_model.md).

---

## System Architecture & Security Controls

```mermaid
flowchart LR
    subgraph AuthRBAC["FastAPI Backend & Coordinator (127.0.0.1:8000)"]
        Auth["Auth & RBAC (/api/auth/*, require_role)"]
        API["Admin & Investigator REST Routes"]
        Enc["crypto_engine (AES-256-GCM + ML-KEM-768)"]
        Store[("Encrypted Blobs (.enc) & SQLite DB")]
        Attr["Ledger-First Attribution Engine"]
    end

    subgraph Desktop["Offline Recipient Desktop App (PySide6)"]
        Vault[("XDG_DATA_HOME Vault (Argon2id + AES-256-GCM)")]
        Dec["Decryptor + Vector-Preserving 8x8 DCT Watermark"]
        Outbox["Provenance Outbox (0600, optional commitment guard)"]
    end

    subgraph Quorum["4-Validator Replicated Ledger (127.0.0.1:8101..8104 HTTP or mTLS)"]
        V1["Validator 1"]
        V2["Validator 2"]
        V3["Validator 3"]
        V4["Validator 4"]
    end

    UI["React Web Console (127.0.0.1:5173)"]

    Vault -- "Public keys only" --> API
    Auth --> API --> Enc --> Store
    API -- "Offline .zip (shared ciphertext + ML-KEM envelope)" --> Dec
    Vault --> Dec --> Outbox
    Outbox -- "ML-DSA-65 Signed DECRYPTION_PROVENANCE JSON" --> API
    API -- "3-of-4 Propose / Vote / Commit (HTTP or mTLS)" --> V1 & V2 & V3 & V4
    UI -- "Authenticated Session + Suspected Leaked PDF" --> Attr
    Attr -- "SQLite Fast-Path + Validator Block Fallback" --> V1 & V2 & V3 & V4
```

### Cryptography, Memory & Vault Isolation
- **Post-Quantum & Symmetric Primitives (`crypto_engine/`):** `ML-KEM-768` (`liboqs`) for per-recipient key encapsulation, `ML-DSA-65` (`liboqs`) for recipient binding, decryption provenance signing, validator quorum votes, and Registry Authority snapshots, `HKDF-SHA256` for KEK/subkey derivation, and `AES-256-GCM` with canonical AAD for file and vault encryption.
- **Zero Plaintext Persistence:** Backend PDF uploads are encrypted in memory, written solely as ciphertext blobs in `storage/encrypted_documents/`, and unencrypted plaintext buffers are released immediately (`find storage/ -name "*.pdf"` remains empty). Investigation uploads (`/api/investigations/attribute`) are streamed and analyzed purely in memory without saving suspect PDFs on disk.
- **Desktop `XDG_DATA_HOME` Isolation:** Each desktop identity defaults to `~/.local/share/veritas-desktop/` (or any isolated path set via `XDG_DATA_HOME`, e.g., separate Alice and Bob vaults on one workstation). Private keys remain sealed in `identity_vault.json` (`0600`).

### Server-Side Authentication & Role-Based Access Control (RBAC)
- **Authentication Endpoints (`backend/app/api/routes/auth.py`):**
  - `POST /api/auth/login` — verifies local `Argon2id`-hashed operator credentials in SQLite and issues both a short-lived signed bearer token (`access_token`) and an `HttpOnly` `veritas_session` cookie (`SameSite=Lax`).
  - `POST /api/auth/logout` — revokes the active SQLite session record and clears `veritas_session`.
  - `GET /api/auth/me` — returns the verified operator identity and role resolved server-side.
- **Strict Route Enforcement (`require_role` in `backend/app/core/auth.py`):**
  - Returns `401 Unauthorized` when missing/invalid/expired and `403 Forbidden` when role permissions do not match.
  - **`administrator`:** `/api/recipients/*`, `/api/documents/*`, `/api/provenance/*`, and ledger mutation/detail routes (`/api/ledger/anchor`, `/api/ledger/blocks`, `/api/ledger/verify`, `/api/ledger/events/*`).
  - **`investigator`:** Forensic routes under `/api/investigations/*` (PDF leak attribution, saved reports, evidence inspection, JSON/PDF export).
  - **Shared authenticated telemetry:** `GET /api/ledger/status` and `GET /api/ledger/validators` allow both `administrator` and `investigator`.
  - **Local Default Accounts (configurable via environment variables):**
    - `admin` / `veritas-admin-local` (`VERITAS_ADMIN_USERNAME`, `VERITAS_ADMIN_PASSWORD`)
    - `investigator` / `veritas-investigator-local` (`VERITAS_INVESTIGATOR_USERNAME`, `VERITAS_INVESTIGATOR_PASSWORD`)
    - Session signing & TTL: `VERITAS_AUTH_SECRET`, `VERITAS_AUTH_TTL_MINUTES` (default `60`).

---

## Vector-Preserving Watermarking & Geometric Resilience

`watermark_engine/` embeds a unique, imperceptible session watermark during offline decryption without flattening normal PDFs into bitmaps:

- **Vector & Selectable Text Preservation (`watermark_engine/pdf_pipeline.py`):** `_embed_into_new_doc` copies source pages via `out_doc.insert_pdf(src_doc)`, generates an adaptive luminance-delta RGBA overlay (`build_watermark_overlay_rgba` in `watermark_engine/dct.py`) leaving dark glyphs untouched, wraps graphics state (`page.wrap_contents()`), and inserts the overlay (`page.insert_image(..., overlay=True)`). `_page_overlay_agreement` verifies `>= 0.90` round-trip bit agreement; if an unusual PDF structure degrades overlay extraction, that page falls back explicitly to full-page raster embedding (`embed_bits_into_image`).
- **2D Periodic Tiling & Synchronization Pilots (`watermark_engine/dct.py`):** Coded payload bits (`560`-bit `Hamming(7,4)` interleaved v2, `448`-bit v1 legacy compatibility) tile in a balanced 2D grid (`20×28` for v2, `16×28` for v1) inside symmetric mid-band `8×8` DCT pair `(3, 2)-(2, 3)` (`DEFAULT_STRENGTH = 14.0`). A sparse `1/4` subgrid synchronization pilot uses orthogonal pair `(4, 1)-(1, 4)` (`DEFAULT_SYNC_STRENGTH = 5.0`).
- **Geometric Recovery & Keyed Carriers:** When direct `(0, 0)` extraction yields `NOT_FOUND` or `CORRUPTED`, `extract_soft_margins_with_geometric_recovery` searches `{0°, 90°, 180°, 270°}` orientations, sub-block crop phases `(dy, dx) ∈ [0..7]^2`, 2D circular FFT tile shifts, mild skew (`±3.5°` with `±0.25°` refinement), and scaling (`0.90–1.10×`). Callers can also supply an optional `carrier_auth_key` for HMAC-derived slot permutation/polarity masking in `dct.py` alongside `auth_key` / `require_auth` payload `HMAC-SHA256` verification. Distortions beyond recovery bounds return explicit `WATERMARK_NOT_FOUND` or `WATERMARK_CORRUPTED`.

---

## Receipt Custody Guard & Ledger-First Attribution

### Offline Receipt Commitment Policy (`desktop/app/`)
- Immediately upon verified decryption and watermark extraction, `decrypt_verified_package` creates an `ML-DSA-65` signed `DECRYPTION_PROVENANCE` event and writes it atomically (`0600`) to `provenance_outbox/` inside the vault directory before returning `DecryptedDocumentResult`.
- Enabling **`require_receipt_commitment=True`** (`VERITAS_REQUIRE_RECEIPT_COMMITMENT=true` in environment or `DesktopConfig`) enforces exporting/confirming the signed receipt (`commit_provenance_receipt` / `mark_receipt_committed`) before `save_verified_pdf` and the desktop `ImportPackageScreen` unlock **Save Watermarked PDF**. Default mode remains `False` to preserve compatibility with standard local workflows.

### Ledger-First Attribution & Fallback (`backend/app/services/attribution_service.py`)
1. **SQLite Fast-Path + Validator-Block Fallback:** `attribute_pdf_bytes` extracts `watermark_id` and checks `ProvenanceEventRecord` in SQLite first. If no matching SQLite row exists (e.g., backend SQLite was cleared or rebuilt), `_load_and_audit_cluster_chains` audits genesis-to-tip block chains across `>= 3` reachable validators and `_scan_cluster_for_watermark` locates the committed `SignedProvenanceRecord` directly from validator blocks (`status="RECOVERED_FROM_LEDGER"`).
2. **Signature & Registry Snapshot Verification:** `_verify_recipient_signature_and_registry` checks recipient `ML-DSA-65` public keys, document SHA-256 hashes, and distribution bindings from SQLite when present—or falls back to the block's genesis-verified `SignedRegistrySnapshot` (`TrustedRegistrySnapshot`) if SQLite tables are empty.
3. **Explicit Outcome & Withheld States:** Returns `ATTRIBUTION_VERIFIED` only after passing watermark extraction, `ML-DSA-65` signature verification, Merkle inclusion, and 3-of-4 `QuorumCertificate` checks. Unverified or anomalous inputs explicitly withhold attribution via `WATERMARK_NOT_FOUND`, `WATERMARK_CORRUPTED`, `WATERMARK_FOUND_NO_EVENT`, `EVENT_NOT_ANCHORED`, `PROVENANCE_SIGNATURE_INVALID`, `AMBIGUOUS_MATCH`, `UNSUPPORTED_WATERMARK_VERSION`, `LEDGER_UNAVAILABLE`, or `LEDGER_VERIFICATION_FAILED`.
4. **Trust Posture & Limitations:** Every `ForensicAttributionReport` hashes canonical evidence (`report_hash`) alongside `FORENSIC_LIMITATIONS` and a `trust_posture` block reporting `deployment_profile`, `registry_key_isolation`, `validator_transport`, `timestamp_source`, `external_tsa_present`, `clock_trust_note`, and `report_signing`.

---

## mTLS Transport & Air-Gapped Hardening

By default, local development scripts launch validators on loopback HTTP (`http://127.0.0.1:8101..8104`). For hardened air-gapped or multi-host deployments (see **[docs/AIR_GAPPED_HARDENING.md](docs/AIR_GAPPED_HARDENING.md)** for full instructions):

- **Cluster mTLS Setup:** Run `.venv/bin/python -m ledger.bootstrap --enable-mtls` to generate an offline ECDSA P-256 CA, per-validator certs, coordinator client cert, and `https://` endpoints in `genesis_config.json`.
- **Enforced Validator & Coordinator TLS:** Start nodes with `.venv/bin/python -m ledger.node_server --validator-id validator-1 --mtls-enabled` (`--tls-ca-cert`, `--tls-cert`, `--tls-key` optional overrides) and configure backend `VERITAS_VALIDATOR_MTLS_ENABLED=true`, `VERITAS_VALIDATOR_MTLS_CA_CERT`, `VERITAS_VALIDATOR_MTLS_CLIENT_CERT`, `VERITAS_VALIDATOR_MTLS_CLIENT_KEY`. Peer verification failures or plain `http://` downgrades under mTLS fail explicitly with `ValidatorTLSError` / `LEDGER_VERIFICATION_FAILED`.
- **Registry Authority Isolation & Clock Boundaries:** Configure `VERITAS_REGISTRY_AUTHORITY_DIR` outside `storage/` or pass `VERITAS_REGISTRY_AUTHORITY_SIGNING_HOOK` (offline signer executable or `module:callable`) to keep the Registry Authority `ML-DSA-65` private key off the backend host. Local UTC clocks (`VERITAS_CLOCK_TRUST_NOTE`) and backend-computed `report_hash` boundaries are explicitly recorded in `trust_posture`.

---

## Repository Structure

```text
VERITAS/
├── backend/            # FastAPI routes, Auth/RBAC, SQLAlchemy models, services, attribution engine
├── crypto_engine/      # ML-KEM-768, ML-DSA-65, AES-256-GCM, HKDF-SHA256, SHA-256
├── watermark_engine/   # Vector/text-preserving 8x8 DCT + geometric sync + Hamming(7,4) + CRC-32
├── desktop/            # PySide6 recipient key vault, importer, decryptor, provenance outbox
├── ledger/             # 4-node independent validator HTTP/mTLS servers, bootstrap PKI & coordinator
├── shared/             # Canonical provenance, block, quorum certificate & registry snapshot schemas
├── frontend/           # React 19 + Vite + Tailwind CSS Console (local self-hosted fonts)
├── scripts/            # setup.sh, start_all.sh, stop_all.sh, status.sh, run_demo.sh, etc.
├── docs/               # Architecture, crypto, hardening, walkthrough & threat model docs
├── tests/              # Pytest unit, integration, RBAC, mTLS, watermarking & Chrome E2E suites
├── storage/            # Runtime SQLite DBs, validator state, encrypted blobs, logs/PIDs (gitignored)
└── requirements.txt    # Pinned Python runtime & test dependencies
```

---

## Prerequisites, Setup & Running Locally

- **OS:** Ubuntu Linux with Python `3.12+`, Node.js / npm, native `liboqs` shared library, and (for the desktop GUI) X11/Wayland graphical display libraries. Headless Chrome (`google-chrome` / `chromium`) is used optionally for the browser E2E test suite.
- **Bootstrap:**
  ```bash
  ./scripts/setup.sh
  ```
- **Start / Inspect / Stop Local Loopback Stack:**
  ```bash
  ./scripts/start_all.sh   # Starts validator-1..4 (8101..8104), backend (8000), frontend (5173)
  ./scripts/status.sh      # Inspects PIDs, ports, /health, and validator chain heights
  ./scripts/stop_all.sh    # Cleanly stops VERITAS-managed PIDs
  ```
- **Individual Services:** `./scripts/start_validators.sh`, `./scripts/start_backend.sh [--daemon]`, `./scripts/start_frontend.sh [--daemon]`, `./scripts/start_desktop.sh` (`XDG_DATA_HOME=...` for isolated vaults; `VERITAS_REQUIRE_RECEIPT_COMMITMENT=true` to enforce receipt commitment before PDF save).
- **Automated CLI Demo:** `./scripts/run_demo.sh` (or `./scripts/run_demo.sh --use-running-stack`).
- **Local Web URLs:**
  - **Web Console (`admin` & `investigator`):** `http://127.0.0.1:5173` (`/recipients`, `/documents`, `/distribution`, `/audit-ledger`, `/investigations`, `/investigations/new`, `/settings`)
  - **Backend API & Docs:** `http://127.0.0.1:8000/docs` and `http://127.0.0.1:8000/api/system/health`

---

## Testing & Production Verification

```bash
# Full Python unit, integration, RBAC, ledger recovery, watermarking, mTLS & headless Chrome E2E suite (79 tests)
QT_QPA_PLATFORM=offscreen .venv/bin/pytest -q

# Focused mTLS / air-gap hardening or Chrome E2E suites individually
QT_QPA_PLATFORM=offscreen .venv/bin/pytest tests/test_mtls_and_airgap_hardening.py tests/test_e2e_browser.py -v

# Frontend React unit & RBAC console suite (9 tests)
npm --prefix frontend test

# Production frontend build check
npm --prefix frontend run build
```

---

## Explicit Operational Boundaries

1. **Single-Host Loopback vs. Split-Trust Multi-Host:** `./scripts/start_all.sh` defaults to `127.0.0.1` loopback HTTP; use `--enable-mtls`, isolated `VERITAS_REGISTRY_AUTHORITY_DIR` / `VERITAS_REGISTRY_AUTHORITY_SIGNING_HOOK`, and separate hosts/privileges for split-trust production hardening.
2. **3-of-4 Byzantine Quorum Bound:** Quorum certificates tolerate at most 1 offline or compromised validator; 3 colluding validators can authorize arbitrary blocks.
3. **Key Custody vs. Physical Endpoint Leaks:** Verified attribution proves possession of a registered recipient's `ML-DSA-65` private key during decryption and watermarking, not human intent or downstream analog leaks (camera photos, print-and-scan noise, >25° rotation, or heavy pixel stripping).
4. **System Clocks & Report Signatures:** Timestamps reflect local host UTC clocks (`external_tsa_present: false`), and `ForensicAttributionReport` integrity relies on backend SHA-256 `report_hash` rather than external TSA notarization or validator co-signing.

---

## Detailed Design Documentation

- **[Complete Beginner's Guide (`docs/BEGINNER_GUIDE.md`)](docs/BEGINNER_GUIDE.md)** — plain-language walkthrough from zero setup to full leak attribution
- **[Air-Gapped Hardening & Validator mTLS Guide](docs/AIR_GAPPED_HARDENING.md)**
- **[Command Walkthrough Guide](docs/walkthrough_commands.md)**
- [Complete Step-by-Step Beginner Setup & Usage Guide](docs/complete_beginner_guide.md)
- [End-to-End Local Demo Guide](docs/demo_guide.md)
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
