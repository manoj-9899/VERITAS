# VERITAS Encrypted Document Distribution

This document explains how VERITAS uploads, encrypts, stores, and distributes documents using a **single-ciphertext / multi-envelope** architecture.

---

## 1. Core Architecture: Encrypt Once, Seal Per Recipient

VERITAS never encrypts a document separately for each recipient, and never stores plaintext documents, recipient private keys, unwrapped DEKs, ML-KEM shared secrets, or derived KEKs on the backend.

```mermaid
flowchart LR
    Upload["Uploaded File<br/>(In Memory)"] --> Hash["SHA-256(plaintext)"]
    Upload --> AES["AES-256-GCM Encrypt Once<br/>(Random 256-bit DEK + 96-bit Nonce)"]
    AES --> Disk["storage/encrypted_documents/<uuid>.enc<br/>(Atomic Write)"]
    AES --> WrapA["ML-KEM-768 + HKDF-SHA256<br/>Envelope for Recipient A"]
    AES --> WrapB["ML-KEM-768 + HKDF-SHA256<br/>Envelope for Recipient B"]
    WrapA --> DB["SQLite: documents +<br/>document_distributions"]
    WrapB --> DB
```

1. **Upload & Validation (`POST /api/documents`):**
   - Reads the uploaded file in bounded 64 KiB chunks up to `VERITAS_MAX_UPLOAD_BYTES` (default `26214400` bytes / 25 MiB) and rejects empty or oversized uploads.
   - Sanitizes the original filename for metadata only (`original_filename`); filesystem storage uses a server-generated UUID (`<uuid>.enc`).
   - Validates all selected recipient UUIDs (rejecting empty selections, duplicate UUIDs, unknown recipients, `inactive` recipients, and `revoked` recipients via `ensure_recipient_eligible_for_distribution`).
2. **Single-Ciphertext Encryption (`crypto_engine.encrypt_document_for_recipients`):**
   - Generates a fresh 256-bit random DEK (`os.urandom(32)`) and 96-bit nonce (`os.urandom(12)`).
   - Encrypts the binary document **once** with `AES-256-GCM`, binding `alg`, `doc_id`, `doc_sha256`, and `ver` in Additional Authenticated Data (AAD).
   - Computes `original_sha256` and `encrypted_sha256`.
3. **Per-Recipient Key Envelopes:**
   - For each eligible recipient, performs an independent `ML-KEM-768` encapsulation using their registered `kem_public_key`, derives a unique 256-bit KEK via `HKDF-SHA256` (with fresh 32-byte salt and canonical `document_id` + `recipient_id` context), and wraps the shared DEK with `AES-256-GCM`.
4. **Atomic Storage & Transactional Consistency:**
   - Writes only ciphertext bytes to `storage/encrypted_documents/<uuid>.enc` using a temporary file + `os.fsync` + atomic `os.replace`.
   - Commits `Document` and `DocumentDistribution` rows in SQLite. If the database transaction fails, the backend rolls back and deletes the temporary/newly written `.enc` file so no orphaned files remain.
   - Releases transient plaintext and key references immediately in `finally`.

---

## 2. Database Relationships

* **`documents` (`Document`):** Stores metadata (`title`, `original_filename`, `description`), `original_sha256`, `encrypted_sha256`, `encryption_algorithm`, `envelope_version`, `encryption_nonce_b64`, `storage_filename` (UUID `.enc`), `file_size_bytes`, `encrypted_size_bytes`, `status`, and timestamps.
* **`document_distributions` (`DocumentDistribution`):**
  * Foreign keys to `documents.id` and `recipients.id` with `ON DELETE RESTRICT` so historical distribution records are never silently wiped.
  * Stores `serialized_envelope_json` (the public `RecipientKeyEnvelope` fields), `envelope_version`, algorithm names, non-secret `distribution_metadata_json`, and `status` (`active` | `revoked`).
  * Partial unique index `uq_document_recipient_active` on `(document_id, recipient_id) WHERE status = 'active'` prevents duplicate active distributions for the same document and recipient.

---

## 3. REST API Endpoints (`/api/documents`)

### Upload & Distribute (`POST /api/documents`)
* **Content-Type:** `multipart/form-data`
* **Fields:** `file`, `title`, `description` (optional), `recipient_ids` (repeated fields, comma-separated UUIDs, or JSON UUID array).
* **Response (`201 Created`):** `DocumentDetailResponse` containing document metadata, SHA-256 hashes, and recipient distribution summaries (no ciphertext, DEK, or private keys).

### List Documents (`GET /api/documents?page=1&page_size=20&search=...&status=encrypted`)
* Returns paginated `DocumentSummaryItem` records with `distribution_count` (never returns encrypted bytes or envelopes).

### Document Details (`GET /api/documents/{document_id}`)
* Returns metadata, integrity hashes, sizes, and distribution summary for all associated recipients.

### Document Distributions (`GET /api/documents/{document_id}/distributions`)
* Returns recipient codes, names, statuses, and envelope algorithm metadata (no secret key material).

### Download Recipient Package (`GET /api/documents/{document_id}/distributions/{recipient_id}/package`)
* Verifies `Document` and active `DocumentDistribution` exist, reads the `.enc` ciphertext, verifies `SHA-256(ciphertext) == encrypted_sha256`, and streams an **in-memory ZIP** containing exactly three files:
  1. `encrypted_document.bin` — shared `AES-256-GCM` ciphertext (+ 16-byte tag).
  2. `manifest.json` — non-secret encryption metadata (`nonce_b64`, `plaintext_sha256`, `ciphertext_sha256`, `aad_metadata`, sizes, `document_id`, `recipient_id`).
  3. `recipient_envelope.json` — only that recipient's `RecipientKeyEnvelope`.

---

## 4. Security Boundaries & Prototype Limitations

* **Local-Only Prototype (No Admin Auth Yet):** The backend binds strictly to `127.0.0.1` with CORS restricted to local frontend origins (`localhost:5173` / `127.0.0.1:5173`). Administrator authentication is not yet implemented; this milestone assumes a trusted local operator workstation.
* **Why No Plaintext or Private Keys Persist:** Plaintext bytes are processed only in memory during upload encryption and never written to disk or SQLite; recipient private keys exist only on recipient devices.
* **Python Memory Limitation:** Python's immutable `bytes` objects cannot be deterministically zeroized in RAM immediately; references are released in `finally` blocks, while full memory scrubbing is outside Python's runtime guarantees.
* **Revocation Scope:** Revoking a recipient prevents *future* distributions; it cannot erase packages already downloaded prior to revocation.
