# VERITAS — Verified Encrypted Records, Immutable Tracking & Attribution System

VERITAS is an **offline-first post-quantum secure document distribution and forensic leak attribution system** running locally on Ubuntu Linux. Designed for sensitive environments where cloud hosting and external network connectivity are unavailable or prohibited, VERITAS protects confidential PDFs through a layered cryptographic pipeline:

1. **Single-pass AES-256-GCM encryption** of uploaded documents paired with **per-recipient ML-KEM-768 key encapsulation envelopes** (`HKDF-SHA256` key derivation).
2. **Offline recipient desktop key vault** (PySide6) where private `ML-KEM-768` decryption keys and `ML-DSA-65` signing keys are generated locally, sealed under `Argon2id + AES-256-GCM`, and **never leave the recipient device**.
3. **Mandatory session-unique invisible forensic watermarking** (`pymupdf` + `opencv-python-headless` vectorized `8x8` mid-band 2D DCT with `Hamming(7,4)` interleaved ECC and `CRC-32` / optional `HMAC-SHA256`) embedded during local decryption before saving.
4. **ML-DSA-65 signed decryption provenance** binding the document hash, watermarked PDF hash, session watermark ID, recipient key fingerprint, and cryptographic parameters.
5. **Four-validator replicated provenance ledger** (`validator-1` through `validator-4`) enforcing a **3-of-4 ML-DSA-65 quorum certificate**, persistent per-height voting locks, signed Registry Authority snapshots, and offline catch-up synchronization.
6. **Investigator Forensic Console** (React + Vite + Tailwind CSS + FastAPI attribution engine) for uploading a suspected leaked PDF and verifying watermark extraction, ML-DSA-65 provenance, and independent 3-of-4 validator ledger proofs.

> **Prototype & Educational Disclaimer:** VERITAS is an engineering prototype intended to demonstrate end-to-end post-quantum secure distribution and forensic attribution on a single machine. It has **not** undergone third-party cryptographic audit or formal security certification. See [Explicit Prototype Limitations & Security Assumptions](#explicit-prototype-limitations--security-assumptions) and [docs/threat_model.md](docs/threat_model.md).

---

## System Architecture

```mermaid
flowchart LR
    subgraph Admin["Backend & Admin Control Plane (127.0.0.1:8000)"]
        API["FastAPI REST API"]
        Enc["crypto_engine (AES-256-GCM + ML-KEM-768)"]
        Store[("Encrypted Blobs & SQLite DB")]
        Attr["Forensic Attribution Engine"]
    end

    subgraph Desktop["Offline Recipient Desktop App (PySide6)"]
        Vault[("Argon2id + AES-256-GCM Vault")]
        Dec["Decryptor + PyMuPDF/OpenCV DCT Watermark"]
        Sign["ML-DSA-65 Provenance Signer"]
    end

    subgraph Quorum["4-Validator Replicated Ledger (127.0.0.1:8101..8104)"]
        V1["Validator 1"]
        V2["Validator 2"]
        V3["Validator 3"]
        V4["Validator 4"]
    end

    UI["React Investigator Console (127.0.0.1:5173)"]

    Vault -- "Public keys only" --> API
    API --> Enc --> Store
    API -- "Offline .zip (shared ciphertext + ML-KEM envelope)" --> Dec
    Vault --> Dec --> Sign
    Sign -- "Signed DECRYPTION_PROVENANCE JSON" --> API
    API -- "3-of-4 Propose / Vote / Commit" --> V1 & V2 & V3 & V4
    UI -- "Suspected Leaked PDF" --> Attr
    Attr -- "Verify Chain & Quorum Proofs" --> V1 & V2 & V3 & V4
```

---

## Technology Stack

| Layer | Technologies |
| --- | --- |
| **Post-Quantum & Symmetric Cryptography (`crypto_engine/`)** | `liboqs-python` / `liboqs` (`ML-KEM-768`, `ML-DSA-65`), `cryptography` (`AES-256-GCM`, `HKDF-SHA256`, `SHA-256`, `HMAC-SHA256`) |
| **Backend API & Coordinator (`backend/`)** | Python 3.12, FastAPI, Uvicorn, SQLAlchemy, SQLite, Pydantic v2, HTTPX, ReportLab |
| **Recipient Desktop Application (`desktop/`)** | PySide6, `argon2-cffi` (`Argon2id`), local encrypted JSON vault, background `QThread` workers |
| **Forensic PDF Watermarking (`watermark_engine/`)** | `pymupdf` (`fitz`), `opencv-python-headless`, `numpy`, `Hamming(7,4)` ECC + `CRC-32` + `8x8` 2D DCT |
| **Replicated Ledger (`ledger/`, `shared/`)** | 4 independent FastAPI/Uvicorn validator HTTP servers bound to `127.0.0.1:8101..8104`, independent SQLite DBs, `ML-DSA-65` block certificates |
| **Investigator Console (`frontend/`)** | React 19, Vite, Tailwind CSS, React Router, Axios, Lucide React |
| **Testing** | Pytest, HTTPX, Node test runner (`frontend/tests/`) |

---

## End-to-End Cryptographic Workflow

1. **Offline Key Generation (Recipient Desktop):** The recipient initializes a passphrase-protected vault. The desktop client generates an `ML-KEM-768` keypair (encapsulation/decryption) and an `ML-DSA-65` keypair (signing/verification) locally, seals private keys with an `Argon2id`-derived `AES-256-GCM` KEK, and writes only public keys to `veritas_public_identity.json`.
2. **Recipient Registration & Binding:** An administrator registers the recipient's `ML-KEM-768` and `ML-DSA-65` public keys via `POST /api/recipients`. The Registry Authority derives canonical SHA-256 key fingerprints; the recipient locally binds the returned UUID into their vault with an `ML-DSA-65` signature.
3. **Single Encryption & Per-Recipient Envelopes:** When an administrator uploads a PDF (`POST /api/documents`), the backend generates one random 256-bit `CEK`, encrypts the PDF **once** with `AES-256-GCM` using canonical document AAD, computes original/ciphertext `SHA-256` hashes, discards plaintext from memory, and seals a separate `ML-KEM-768` + `HKDF-SHA256` key envelope for each authorized active recipient.
4. **Offline Package Decryption & Forensic Watermarking:** The recipient imports their `.zip` package (`encrypted_document.bin`, `manifest.json`, `recipient_envelope.json`) in the desktop app, unlocks the vault, decapsulates the `CEK`, decrypts and integrity-checks the PDF (`original_sha256`), embeds a fresh CSPRNG 128-bit `watermark_id` across pages via `8x8` DCT coefficients + `Hamming(7,4)` ECC, re-extracts the watermark in memory to confirm `EXTRACTED`, and atomically saves only the watermarked PDF.
5. **Signed Provenance & 3-of-4 Validator Anchoring:** Immediately upon verified decryption, the desktop client constructs a canonical `DECRYPTION_PROVENANCE` payload linking `document_id`, `recipient_id`, `session_id`, `watermark_id`, `original_sha256`, and `watermarked_sha256`, signs it with `ML-DSA-65`, and writes it to a `0600` local outbox. Once submitted (`POST /api/provenance`), the backend verifies the signature and `POST /api/ledger/anchor` collects signed votes from **at least 3 of 4** independent validators to commit an immutable hash-chained block.
6. **Forensic Leak Attribution:** An investigator uploads a suspected leaked PDF to the **Investigator Console** (`http://127.0.0.1:5173/investigations/new`) or `POST /api/investigations/attribute`. The backend processes the PDF strictly in memory (never persisting uploaded suspect PDF bytes to disk), extracts `watermark_id`, matches the `DECRYPTION_PROVENANCE` event, re-verifies the recipient's `ML-DSA-65` signature against the registered public key, and queries the validator cluster to verify Merkle/block inclusion, chain continuity, and 3-of-4 quorum signatures before issuing a canonical `report_hash` report.

---

## Trust Boundaries & Local Storage Layout

- **Backend Control Plane (`storage/database/veritas.db`, `storage/encrypted_documents/`):** Never stores recipient `ML-KEM-768` or `ML-DSA-65` private keys, vault passphrases, unwatermarked plaintext PDFs at rest, or uploaded leaked suspect PDFs. Encrypted `.enc` artifacts and DB parent directories use `0700`/`0600` local filesystem permissions.
- **Recipient Vault (`~/.local/share/veritas-desktop/` or configured `desktop/data`):** Holds `identity_vault.json` (`0600`), `identity_binding.json`, `decryption_history.json`, and `provenance_outbox/` (`0600`). Requires vault passphrase unlock before decapsulating CEKs or signing provenance.
- **Validator Cluster (`storage/validators/validator-{1..4}/`, `storage/registry_authority/`):** Each validator maintains an independent `keys/validator_private.json` (`0600`) and `ledger/validator.db` (`blocks`, `block_events`, `vote_state`). `genesis_config.json` and `registry_authority` keys are initialized once and never overwritten automatically.

```text
VERITAS/
├── backend/            # FastAPI app, SQLAlchemy models, schemas, services, attribution engine
├── crypto_engine/      # ML-KEM-768, ML-DSA-65, AES-256-GCM, HKDF-SHA256, SHA-256
├── watermark_engine/   # Invisible 8x8 DCT + Hamming(7,4) + CRC-32 PDF watermarking
├── desktop/            # PySide6 recipient key vault, importer, decryptor, provenance outbox
├── ledger/             # 4-node independent validator HTTP servers & 3-of-4 coordinator
├── shared/             # Canonical provenance, block, quorum certificate & registry schemas
├── frontend/           # React + Vite + Tailwind CSS operations & Investigator Console
├── scripts/            # setup.sh, start_all.sh, stop_all.sh, status.sh, run_demo.sh, etc.
├── docs/               # Architecture, crypto, watermark, ledger, forensic & demo docs
├── tests/              # Comprehensive Pytest integration & unit suites
├── storage/            # Runtime SQLite DBs, validator state, encrypted blobs, logs/PIDs (gitignored)
└── requirements.txt    # Pinned Python runtime & test dependencies
```

---

## Prerequisites & Local Setup

- **OS:** Ubuntu Linux (tested on Ubuntu with Python 3.12 and Node.js / npm)
- **System Libraries:** Native `liboqs` shared library for `liboqs-python` (plus Qt/X11/Wayland desktop libraries if launching the PySide6 GUI)
- **Localhost Only:** All services bind strictly to `127.0.0.1` (`8000` backend, `5173` frontend, `8101–8104` validators).

Run the idempotent setup script from the repository root:

```bash
./scripts/setup.sh
```

`setup.sh` verifies Python `3.12+` / `.venv`, installs `requirements.txt` if packages are missing, verifies real `ML-KEM-768` and `ML-DSA-65` availability via `oqs`, installs `frontend/` npm packages if absent, prepares `.env` / `frontend/.env` without overwriting customized configs, and initializes the 4-validator cluster **only if** `storage/validators/genesis_config.json` does not already exist.

---

## Running VERITAS Locally

### Manage the Full Local Stack

```bash
./scripts/start_all.sh   # Starts validator-1..4 (8101..8104), backend (8000), frontend (5173)
./scripts/status.sh      # Inspects live process PIDs, ports, /health, and ledger quorum status
./scripts/stop_all.sh    # Cleanly stops only VERITAS-managed PIDs
```

### Individual Service Commands

- **Validators only:** `./scripts/start_validators.sh` / `./scripts/stop_validators.sh` / `./scripts/status_validators.sh`
- **Backend only:** `./scripts/start_backend.sh` (foreground `--reload` by default; pass `--daemon` for PID-tracked background mode) / `./scripts/stop_backend.sh`
- **Frontend only:** `./scripts/start_frontend.sh` (foreground by default; pass `--daemon` for PID-tracked background mode) / `./scripts/stop_frontend.sh`
- **Recipient Desktop App (GUI):** `./scripts/start_desktop.sh` (requires active X11/Wayland `DISPLAY` / `WAYLAND_DISPLAY`)

### Local URLs

- **Web Console & Investigator Forensic Console:** `http://127.0.0.1:5173`
- **New Forensic Investigation UI:** `http://127.0.0.1:5173/investigations/new`
- **Backend API & Interactive Swagger Docs:** `http://127.0.0.1:8000/docs`
- **Backend Health Endpoint:** `http://127.0.0.1:8000/api/system/health`
- **Validators 1–4 Health Endpoints:** `http://127.0.0.1:8101/health` .. `http://127.0.0.1:8104/health`

---

## End-to-End Local Demonstration

Execute the self-contained, repeatable cryptographic demo (isolated temporary workspace so persistent state is preserved):

```bash
./scripts/run_demo.sh
```

Or run the workflow against an already-running stack started with `./scripts/start_all.sh`:

```bash
./scripts/run_demo.sh --use-running-stack
```

See [docs/demo_guide.md](docs/demo_guide.md) for a step-by-step walkthrough of Steps A–J and interactive UI/Desktop demonstration instructions.

---

## Running Tests & Production Build

```bash
# Full Python unit & end-to-end integration test suite (requires offscreen Qt if headless)
QT_QPA_PLATFORM=offscreen .venv/bin/pytest -v

# Frontend unit tests
npm --prefix frontend test

# Frontend production bundle check
npm --prefix frontend run build
```

---

## Explicit Prototype Limitations & Security Assumptions

1. **Single-Machine Prototype Deployment:** Validators 1–4, the coordinator backend, and storage directories reside on one localhost machine (`127.0.0.1`) rather than separate administrative and cryptographic hardware domains.
2. **Trusted Genesis & Registry Authority:** Cluster security assumes secure execution of `ledger.bootstrap` (`./scripts/init_validators.sh`), intact `genesis_config.json`, and an uncompromised Registry Authority signing key when issuing registry snapshots.
3. **3-of-4 Quorum Byzantine Bound:** Quorum block certificates tolerate at most **1 Byzantine or offline validator**; if **3 or more** validator private keys are compromised or collude, arbitrary blocks can be signed.
4. **Recipient Key Possession vs. Human Intent:** A verified `ML-DSA-65` provenance signature proves that the registered recipient signing key decrypted and signed the event; it cannot determine whether a compromised endpoint, malware, or physical camera exfiltrated the file afterward.
5. **Unkeyed Watermark Extraction Boundary:** Frequency-domain watermarks use a fixed embedding carrier without per-session cryptographic authentication inside the image signal itself (v2 optional `HMAC-SHA256` supports keyed binding when configured), so forensic certainty rests on combining extraction with the signed provenance record and 3-of-4 anchored ledger.
6. **Watermark Robustness Limits:** Invisible `8x8` DCT watermarks tolerate moderate PDF re-saving and viewing, but aggressive raster cropping, rotation, heavy resizing, print-scan noise, or image stripping can degrade or destroy the embedded payload (`WATERMARK_CORRUPTED` or `WATERMARK_NOT_FOUND`).
7. **System Clock & Backend Report Hash Boundaries:** Event, block, and report timestamps use local host UTC clocks rather than an external RFC 3161 TSA; attribution reports are SHA-256 hashed by the backend investigation service itself rather than independently validator-signed.

---

## Troubleshooting

- **Ports already occupied (`8000`, `5173`, `8101–8104`):** Startup scripts fail cleanly rather than killing unrelated software. Run `./scripts/status.sh` and `./scripts/stop_all.sh` to clear prior VERITAS-managed instances.
- **Refusal to overwrite validators (`ValidatorIdentityError`):** `setup.sh` and `init_validators.sh` intentionally refuse to overwrite existing keys or chain history. Only reset intentionally if discarding local test chains.
- **PySide6 GUI fails in SSH/headless terminal:** GUI launch requires a local graphical display (`DISPLAY` or `WAYLAND_DISPLAY`). Use `QT_QPA_PLATFORM=offscreen` for automated pytest suites.
- **`liboqs` import failure:** Verify `liboqs` shared libraries are installed on Ubuntu and `LD_LIBRARY_PATH` (if custom-installed) resolves `liboqs.so`.

---

## Detailed Design Documentation

- **[Complete Step-by-Step Beginner Setup & Usage Guide](docs/complete_beginner_guide.md)**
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
- [8-Week Implementation Roadmap](docs/implementation_roadmap.md)
