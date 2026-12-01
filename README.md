# VERITAS — Verified Encrypted Records, Immutable Tracking & Attribution System

VERITAS is an **offline-first secure document distribution and forensic attribution platform** built as a final-year engineering prototype. It combines post-quantum cryptography, per-recipient key envelopes, session-unique invisible PDF watermarking, recipient-signed decryption provenance, and a 4-node (3-of-4 quorum) tamper-evident local audit ledger to help trace leaked documents back to the exact decryption session.

> **Prototype Notice:** VERITAS is an educational engineering prototype designed to demonstrate defense-in-depth document attribution without cloud services or internet access. It is **not** formally audited or certified software. See [docs/threat_model.md](docs/threat_model.md) for explicit security assumptions and limitations.

---

## Core Capabilities (Planned)

1. **AES-256-GCM Document Encryption:** Documents are encrypted once with a random 256-bit Content Encryption Key (CEK). Plaintext documents are never stored on the backend.
2. **Post-Quantum Key Encapsulation & Signatures:** Uses **ML-KEM-768** (FIPS 203) for wrapping recipient key envelopes and **ML-DSA-65** (FIPS 204) for recipient provenance signatures and validator endorsements.
3. **Individual Recipient Key Envelopes:** Each authorized recipient receives an independent ML-KEM-768 wrapped key envelope; recipient private keys remain strictly on the recipient's local machine.
4. **Desktop Decryption Client:** A **PySide6** desktop app performs local key decapsulation, in-memory PDF decryption, session watermarking, and provenance signing.
5. **Per-Session Invisible Forensic Watermarks:** Every decryption session embeds a unique invisible watermark into rendered PDF pages using **PyMuPDF**, **OpenCV**, and **NumPy**.
6. **Recipient-Signed Provenance:** Before or upon viewing, the desktop client signs a canonical decryption record (`document_id`, `recipient_id`, `session_id`, `watermark_id`, timestamp) with the recipient's ML-DSA-65 key.
7. **Replicated Local Audit Ledger (3-of-4 Quorum):** Four local validator nodes maintain hash-chained SQLite logs and attach independent ML-DSA-65 endorsements, requiring at least **3 of 4** valid validator signatures.
8. **Forensic Leak Investigation:** Suspected leaked PDFs or page images are analyzed to extract the watermark, look up the session in the replicated ledger, and cryptographically verify both validator quorum and recipient signatures.
9. **100% Offline Runtime Operation:** Operates entirely on localhost / local LAN (and supports offline `.veritas` bundle transfer) with zero cloud services or public blockchains.

---

## Technology Stack

| Layer | Technology |
| --- | --- |
| Web Admin & Investigation UI | React, Vite, JavaScript, Tailwind CSS |
| Backend API & Persistence | Python, FastAPI, SQLite, SQLAlchemy |
| Recipient Desktop Client | Python, PySide6 |
| Cryptography | `cryptography` (AES-256-GCM, HKDF, SHA-256, Scrypt), `liboqs` / `liboqs-python` (ML-KEM-768, ML-DSA-65) |
| PDF & Watermarking | PyMuPDF (`fitz`), OpenCV (`cv2`), NumPy |
| Audit Ledger | 4 local validator processes with SQLite + ML-DSA-65 quorum |
| Testing | Pytest, HTTPX |

---

## Repository Structure

```text
VERITAS/
├── frontend/          # React + Vite + Tailwind CSS Admin & Investigation Console
├── backend/           # FastAPI distribution API, SQLAlchemy models, investigation API
├── desktop/           # PySide6 recipient decryption & viewing client
├── crypto_engine/     # AES-256-GCM, HKDF, SHA-256, ML-KEM-768, ML-DSA-65 wrappers
├── watermark_engine/  # Frequency-domain invisible PDF watermark embedder & extractor
├── ledger/            # 4-node local validator service & 3-of-4 quorum coordinator
├── shared/            # Shared schemas, bundle formats, canonical JSON helpers
├── tests/             # Unit, integration, crypto, watermark, and ledger tests
├── scripts/           # Local startup, validator provisioning, and demo scripts
├── docs/              # Architecture, crypto design, threat model, roadmap
└── storage/           # Runtime-only SQLite DBs & encrypted bundles (gitignored)
```

---

## Documentation

- [System Architecture](docs/architecture.md) — Component responsibilities, communication flows, offline modes, and design trade-offs.
- [Cryptographic Design](docs/cryptographic_design.md) — Algorithms, key hierarchy, envelope math, signature schemas, and safety rules.
- [Threat Model & Limitations](docs/threat_model.md) — Assets, trust boundaries, attack vectors, mitigations, and honest prototype limitations.
- [8-Week Implementation Roadmap](docs/implementation_roadmap.md) — Phased milestone plan with deliverables and verification checks.

---

## Current Project Status

- **Phase:** Milestone 0 — Environment Inspection, Architecture, Repository Setup & Documentation.
- **Next Step:** Install required Python/Node dependencies (including `cmake` + `ninja-build` for `liboqs`) inside isolated project environments and begin Milestone 1 (`shared/` and `crypto_engine/`).
