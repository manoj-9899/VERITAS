# VERITAS System Architecture

This document describes the high-level architecture of **VERITAS**, how its modules communicate, how documents are protected and traced, and how the system operates completely offline.

---

## 1. Architectural Goals

1. **Zero Cloud / Zero Internet Runtime:** Every component runs locally on one workstation or across a trusted local area network (LAN). No cloud KMS, external APIs, or public blockchains are used.
2. **Strict Separation of Keys and Plaintext:**
   - The backend stores encrypted document blobs and **public keys only**.
   - Recipient private keys are generated and stored exclusively inside the recipient's local desktop keystore.
   - Plaintext documents are never persisted on the backend.
3. **Modular, Beginner-Friendly Design:** Each core capability (`crypto_engine`, `watermark_engine`, `ledger`, `backend`, `desktop`, `frontend`) lives in its own module with narrow, testable interfaces.
4. **Defense-in-Depth Attribution:** Combines encryption (access control), invisible session watermarking (leak trace signal), recipient digital signatures (non-repudiation of decryption), and a replicated 3-of-4 validator ledger (tamper-evident audit history).

---

## 2. Component Overview

```mermaid
flowchart TD
    Admin["Admin / Investigator Browser<br/>(frontend: React + Vite + Tailwind)"]
    Backend["Distribution & Investigation Server<br/>(backend: FastAPI + SQLite)"]
    Desktop["Recipient Desktop App<br/>(desktop: PySide6)"]
    Crypto["Cryptographic Engine<br/>(crypto_engine: AES-GCM, HKDF, ML-KEM-768, ML-DSA-65)"]
    Watermark["Watermark Engine<br/>(watermark_engine: PyMuPDF, OpenCV, NumPy)"]
    V1["Validator Node 1<br/>(SQLite + ML-DSA-65)"]
    V2["Validator Node 2<br/>(SQLite + ML-DSA-65)"]
    V3["Validator Node 3<br/>(SQLite + ML-DSA-65)"]
    V4["Validator Node 4<br/>(SQLite + ML-DSA-65)"]

    Admin <-->|Local HTTP JSON| Backend
    Desktop <-->|Local HTTP or .veritas file| Backend
    Backend --> Crypto
    Backend --> Watermark
    Desktop --> Crypto
    Desktop --> Watermark
    Backend <-->|Append & Query Ledger| V1
    Backend <-->|Append & Query Ledger| V2
    Backend <-->|Append & Query Ledger| V3
    Backend <-->|Append & Query Ledger| V4
```

### 2.1 `frontend/` — Admin & Forensic Investigation Console (React + Vite + Tailwind CSS)
- Registers recipients using their exported **public keys** (ML-KEM-768 + ML-DSA-65).
- Uploads PDF documents to be encrypted and selects authorized recipients.
- Exports offline `.veritas` distribution bundles or lets desktop clients fetch envelopes over the local API.
- Displays audit history fetched from the replicated ledger.
- Provides the **Leak Investigation** workflow: upload a suspected leaked PDF or page image and inspect the watermark extraction result, ledger match, and cryptographic signature checks.

### 2.2 `backend/` — Distribution & Coordination API (FastAPI + SQLite/SQLAlchemy)
- Maintains SQLite metadata (`storage/veritas.db`): documents, recipient directory (public keys only), wrapped key envelopes, and cached ledger references.
- Stores encrypted PDF ciphertexts on disk (`storage/encrypted_docs/`).
- During document upload, invokes `crypto_engine` to generate a random CEK, encrypt the PDF with AES-256-GCM, wrap the CEK for each authorized recipient using ML-KEM-768, and immediately discard the plaintext PDF and CEK from memory.
- Coordinates submissions to the 4 `ledger/` validator nodes and verifies 3-of-4 quorum responses.
- Exposes the investigation endpoint that invokes `watermark_engine` + `ledger/` + `crypto_engine` to attribute leaked files.

### 2.3 `desktop/` — Recipient Decryption & Viewing Client (Python + PySide6)
- Generates and stores the recipient's private identity keys (**ML-KEM-768** decapsulation key + **ML-DSA-65** signing key) in an encrypted local keystore protected by a user passphrase.
- Exports a public-key bundle (with a proof-of-possession signature) for registration in the backend.
- Opens `.veritas` bundles (via local API or offline file open):
  1. Unwraps the recipient's key envelope with ML-KEM-768 + HKDF-SHA256.
  2. Decrypts the document in memory with AES-256-GCM and verifies the SHA-256 document digest.
  3. Generates a unique `session_id` and `watermark_id`.
  4. Signs a canonical `DecryptionProvenanceRecord` with the recipient's ML-DSA-65 private key.
  5. Submits the provenance record to the ledger (online-LAN mode) or queues it locally (air-gapped mode).
  6. Embeds the session-unique invisible watermark via `watermark_engine` and displays the watermarked document inside the PySide6 viewer.

### 2.4 `crypto_engine/` — Cryptographic Primitives Library
- Stateless, pure Python wrapper over `cryptography` and `liboqs-python`.
- Provides AES-256-GCM authenticated encryption, HKDF-SHA256 key derivation, Scrypt keystore derivation, SHA-256 hashing, ML-KEM-768 key encapsulation, ML-DSA-65 signing/verification, and deterministic canonical JSON serialization.

### 2.5 `watermark_engine/` — Invisible Forensic Watermarking
- Renders PDF pages using PyMuPDF (`fitz`), embeds compact binary attribution payloads (`watermark_id` + error correction + sync pattern) into frequency-domain coefficients (2D DCT mid-band modulation) via NumPy and OpenCV, and outputs watermarked page rasters / PDFs.
- Extracts payloads from suspected leaked PDFs or rasterized screenshots/scans, returning the recovered `watermark_id` and a confidence metric.

### 2.6 `ledger/` — Replicated Local Audit Ledger (4 Nodes, 3-of-4 Threshold)
- Consists of 4 independent local validator services (e.g., loopback ports `8101`–`8104`), each with its own SQLite database (`storage/validators/node_{1..4}.db`) and its own ML-DSA-65 keypair.
- Maintains a SHA-256 hash-chained append-only log of document registrations, envelope issuances, and signed decryption provenance records.
- Every committed entry requires valid **ML-DSA-65** endorsements from at least **3 of the 4** validators.

### 2.7 `shared/` — Shared Schemas & Constants
- Houses shared data models (e.g., `.veritas` bundle manifest schema, envelope schema, canonical provenance payload, ledger entry structure, and protocol version constants).

---

## 3. Core Workflows

### 3.1 Document Encryption & Recipient Key Envelopes

```mermaid
sequenceDiagram
    participant A as Admin UI (React)
    participant B as Backend (FastAPI)
    participant C as crypto_engine
    participant L as Ledger (4 Validators)

    A->>B: Upload PDF + selected recipient IDs
    B->>C: Generate random 256-bit CEK & 96-bit nonce
    B->>C: AES-256-GCM encrypt PDF -> (ciphertext, tag)
    loop For each authorized recipient R_i
        B->>C: ML-KEM-768.Encaps(pk_kem_i) -> (ct_i, ss_i)
        B->>C: HKDF-SHA256(ss_i) -> KEK_i
        B->>C: AES-256-GCM wrap CEK with KEK_i -> envelope_i
    end
    B->>B: Zeroize CEK & discard plaintext PDF
    B->>B: Save encrypted blob + envelopes to storage/
    B->>L: Append DOCUMENT_REGISTERED + ENVELOPE_ISSUED
    L-->>B: Return >= 3-of-4 ML-DSA-65 validator signatures
    B-->>A: Document protected & registered
```

### 3.2 Recipient Local Decryption, Watermarking & Provenance Logging

```mermaid
sequenceDiagram
    participant D as Desktop Client (PySide6)
    participant C as crypto_engine
    participant W as watermark_engine
    participant B as Backend / Ledger Coordinator
    participant L as Ledger (4 Validators)

    D->>D: Unlock local keystore (passphrase -> Scrypt -> AES-GCM)
    D->>C: ML-KEM-768.Decaps(sk_kem, ct_i) -> ss_i
    D->>C: HKDF-SHA256(ss_i) -> KEK_i; unwrap CEK
    D->>C: AES-256-GCM decrypt document in memory + verify SHA-256
    D->>D: Generate fresh session_id & watermark_id
    D->>C: ML-DSA-65.Sign(sk_dsa, DecryptionProvenanceRecord)
    D->>B: Submit signed provenance record
    B->>L: Broadcast record to 4 validators
    L->>L: Verify prev_hash, recipient ML-DSA-65 sig, unique session_id
    L-->>B: Return >= 3-of-4 validator signatures
    B-->>D: Quorum receipt confirmed
    D->>W: Embed watermark_id into rendered pages (PyMuPDF + DCT)
    D->>D: Render watermarked PDF in PySide6 viewer
```

### 3.3 Forensic Leak Investigation & Attribution

```mermaid
sequenceDiagram
    participant I as Investigator (React UI)
    participant B as Backend (FastAPI)
    participant W as watermark_engine
    participant L as Ledger (4 Validators)
    participant C as crypto_engine

    I->>B: Upload suspected leaked PDF / page image
    B->>W: extract_watermark(file)
    W-->>B: watermark_id + ECC validity + confidence score
    B->>L: Query ledger entries matching watermark_id across 4 nodes
    L-->>B: Matching entry + hash-chain proof + validator signatures
    B->>C: Verify >= 3-of-4 validator ML-DSA-65 signatures
    B->>C: Verify recipient ML-DSA-65 signature using registered pk_dsa
    B->>C: Verify SHA-256 hash-chain continuity
    B-->>I: Attribution Report (recipient, document, session, timestamp, checks)
```

---

## 4. Offline Operation Modes

VERITAS supports two offline operating modes without external network dependencies:

1. **Localhost / Isolated LAN Mode (Default):**
   - The React UI, FastAPI backend, and 4 validator nodes run on `127.0.0.1` (or an offline local router).
   - The PySide6 desktop client fetches `.veritas` bundles and submits signed provenance records directly over local HTTP, receiving 3-of-4 validator confirmation before viewing.
2. **Air-Gapped File Transfer Mode (`.veritas` Bundle):**
   - The admin exports a self-contained `.veritas` archive (JSON manifest + encrypted document ciphertext + recipient envelopes) onto removable media (e.g., USB drive).
   - The recipient opens the `.veritas` file directly in the PySide6 desktop app with zero network interface active.
   - The desktop app performs decryption and watermarking locally and writes the signed `DecryptionProvenanceRecord` into a local pending-sync queue so it can be submitted when the device reconnects to the local ledger LAN.
   - *Trade-off:* In air-gapped mode, the ledger cannot record the decryption *before* viewing if no connection exists at view time. This limitation is documented in [docs/threat_model.md](threat_model.md).

---

## 5. Key Architectural Decisions & Rationale

| Decision | Choice | Why (for an 8-Week Beginner Prototype) |
| --- | --- | --- |
| **3-of-4 Threshold** | 4 independent ML-DSA-65 validator signatures (requiring $\ge 3$ valid signatures) | Uses standard FIPS 204 ML-DSA-65 from `liboqs` instead of complex, unvetted interactive threshold-signature MPC protocols. |
| **Watermark Payload** | Compact fixed-width `watermark_id` (64–128 bits + ECC) mapped to ledger metadata | Embedding a full JSON string directly into image pixels degrades robustness; a short ID with strong error correction survives compression far better. |
| **Single Ciphertext + Multi-Envelope** | Encrypt PDF once with CEK; wrap CEK per recipient via ML-KEM-768 | Scales cleanly when distributing large PDFs to multiple recipients without duplicating document ciphertext. |
| **Separate Local SQLite per Validator** | 4 SQLite DBs in `storage/validators/` | Simple to run and inspect without Docker/PostgreSQL, while accurately demonstrating replication, quorum, and single-node tamper detection. |
| **Clean Monorepo Modules** | Independent `crypto_engine`, `watermark_engine`, `ledger` packages | Each module can be unit-tested independently with `pytest` before integrating into FastAPI and PySide6. |
