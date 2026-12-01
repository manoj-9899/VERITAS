# VERITAS Decryption Provenance Architecture & ML-DSA-65 Signing

This document specifies Milestone 6, Prompt 1 of VERITAS: canonical **`DECRYPTION_PROVENANCE`** event generation, recipient **ML-DSA-65** local signing, offline outbox persistence, and backend signature verification prior to 4-node ledger anchoring.

---

## 1. Purpose & End-to-End Flow

Every successful recipient decryption and session watermarking workflow in the PySide6 desktop client binds:

1. The distributed encrypted document (`document_id`, `original_sha256`).
2. The authorized recipient (`recipient_id`, registered ML-DSA-65 `key_fingerprint`).
3. The session-unique invisible watermark (`session_id`, `watermark_id`, `watermark_version`, `watermark_algorithm`).
4. The final watermarked PDF bytes (`watermarked_sha256`).
5. The cryptographic suite (`AES-256-GCM`, `ML-KEM-768`, `HKDF-SHA256`, `ML-DSA-65`).

The recipient signs this canonical record locally using the unlocked **ML-DSA-65** private key from their Argon2id-protected vault (`desktop/app/vault.py`) and persists it atomically to a local **Provenance Outbox** before `save_verified_pdf` allows writing the watermarked PDF. The backend verifies the signature solely using registered public metadata and queues the verified record as `pending_ledger` for Milestone 6 Prompt 2 (the replicated 4-node ledger).

```mermaid
sequenceDiagram
    participant Desktop as Recipient Desktop
    participant Vault as Key Vault (ML-DSA-65)
    participant Engine as Decryption & Watermark Engine
    participant Signer as Provenance Signer (shared/provenance)
    participant Outbox as Local Outbox (0700/0600)
    participant Backend as Backend Signature Verification
    participant Pending as Pending Ledger Record (SQLite)

    Desktop->>Vault: Unlock vault & verify bound recipient_id
    Vault-->>Desktop: UnlockedIdentity (KEM sk, DSA sk, DSA fp, DSA pk)
    Desktop->>Engine: Decrypt AES-256-GCM & embed unique v2 watermark
    Engine-->>Desktop: watermarked_bytes, watermark_id, original/watermarked SHA-256
    Desktop->>Signer: Build canonical DECRYPTION_PROVENANCE event
    Signer->>Vault: Sign canonical bytes with ML-DSA-65 (VERITAS-DECRYPTION-PROVENANCE-v1)
    Vault-->>Signer: Detached 3309-byte ML-DSA-65 signature
    Signer->>Signer: Verify signature locally against dsa_public_key
    Signer->>Outbox: Save SignedProvenanceRecord atomically (0600, PENDING_UPLOAD)
    Outbox-->>Desktop: Persisted outbox item -> Save Watermarked PDF unlocked
    Desktop->>Backend: POST /api/provenance (online or offline JSON export)
    Backend->>Backend: Lookup Document, Recipient & DocumentDistribution
    Backend->>Backend: Verify fingerprint & ML-DSA-65 signature over canonical event
    Backend->>Pending: Insert ProvenanceEventRecord (ledger_status="pending_ledger")
```

---

## 2. Canonical Event & Signature Envelope Schema

Defined once in `shared/provenance.py` and shared identically between desktop and backend:

* **`schema_version`:** `"veritas-provenance-v1"`
* **`event_type`:** `"DECRYPTION_PROVENANCE"`
* **`signature_domain`:** `"VERITAS-DECRYPTION-PROVENANCE-v1"` (passed to `crypto_engine.signatures.sign_payload` / `verify_payload`, which prefixes `4-byte big-endian length || domain || canonical UTF-8 JSON`)
* **`watermark_algorithm`:** `"VERITAS-DCT-8x8-YCbCr-Hamming74-v2"`

```json
{
  "event": {
    "event_id": "<uuid>",
    "event_type": "DECRYPTION_PROVENANCE",
    "schema_version": "veritas-provenance-v1",
    "document_id": "<uuid>",
    "recipient_id": "<uuid>",
    "session_id": "<uuid>",
    "watermark_id": "<32-char lowercase hex>",
    "watermark_version": 2,
    "original_sha256": "<64-char lowercase hex>",
    "watermarked_sha256": "<64-char lowercase hex>",
    "signature_algorithm": "ML-DSA-65",
    "key_fingerprint": "<64-char lowercase sha256 hex>",
    "encryption_algorithm": "AES-256-GCM",
    "kem_algorithm": "ML-KEM-768",
    "kdf_algorithm": "HKDF-SHA256",
    "watermark_algorithm": "VERITAS-DCT-8x8-YCbCr-Hamming74-v2",
    "event_timestamp": "2026-12-01T17:35:00Z"
  },
  "signature_algorithm": "ML-DSA-65",
  "key_fingerprint": "<64-char lowercase sha256 hex>",
  "signature_b64": "<base64 (3309 bytes)>",
  "domain": "VERITAS-DECRYPTION-PROVENANCE-v1"
}
```

### Canonicalization & Validation Rules (`crypto_engine/serialization.py`, `shared/provenance.py`)
* Deterministic JSON (`sort_keys=True`, `separators=(",", ":")`, `ensure_ascii=False`), rejecting floats, tuples, sets, and non-string keys.
* Strict `extra="forbid"` schemas reject unknown/secret fields (`dsa_secret_key`, `private_key`, etc.).
* `event_timestamp` requires explicit UTC timezone (`Z` or `+00:00`) and normalizes deterministically to `YYYY-MM-DDTHH:MM:SSZ`.
* Lowercase canonical UUID strings and exact fixed-width lowercase hex digests (`32` hex for 128-bit `watermark_id`, `64` hex for SHA-256 digests).

---

## 3. Local Signed Provenance Outbox (`desktop/app/provenance_outbox.py`)

* Stored separately from `decryption_history.json` under `$XDG_DATA_HOME/veritas-desktop/provenance_outbox/` (`0700` directory).
* Each signed event writes to `{event_id}.provenance.json` (`0600` owner-only file) using `os.open(O_WRONLY | O_CREAT | O_EXCL, 0o600)` + `os.fsync` + `os.replace`.
* Contains **only** non-secret signed event metadata (`SignedProvenanceRecord`, `sync_status`, `created_at`, `submitted_at`, `last_error`, `event_hash_hex`). **Never** contains private keys, unwrapped DEKs, KEKs, plaintext PDFs, or local filesystem paths.
* **Duplicate & Tamper Checks:** Saving an identical `event_id` returns idempotently; saving a conflicting payload/signature for the same `event_id` raises `ProvenanceOutboxError`. Loading validates envelope keys, filename-to-`event_id` match, `event_hash_hex`, and optionally the `ML-DSA-65` signature.
* **Offline Portability & Failure Resilience:** Recipients can export any signed event JSON (`export_signed_record`) for out-of-band backend submission (`ImportPackageScreen` / `DecryptedDocumentsScreen`). Failed uploads (`record_submission_failure`) retain the outbox file safely with `PENDING_UPLOAD`.

---

## 4. Backend Verification & Storage (`backend/app/`)

* **`POST /api/provenance`** (`backend/app/api/routes/provenance.py` & `backend/app/services/provenance_service.py`):
  1. Validates `SignedProvenanceRecord` strictly (`422` on malformed schema or unexpected secret keys).
  2. Verifies `Document`, `Recipient`, and `DocumentDistribution` binding exist (`404` if missing), plus `original_sha256` and envelope algorithms (`422` if mismatched).
  3. Verifies `recipient.dsa_key_fingerprint == key_fingerprint` (`400` if mismatched) and verifies the `3309`-byte **ML-DSA-65** signature over canonical event bytes with domain `VERITAS-DECRYPTION-PROVENANCE-v1` using `recipient.dsa_public_key` (`400` if invalid).
  4. **Historical Revocation Handling:** Provenance records signed by a key registered to a recipient remain verifiable even if that recipient is later revoked (revocation blocks *future* distributions, not historical attribution).
  5. **Idempotency vs. Conflict (`409`):** Re-submitting an identical `(event_id, canonical_event_hash, signature_b64)` returns `200 OK` (`idempotent_replay: true`) without duplicating database rows; submitting a different payload or signature under an existing `event_id` returns `409 Conflict` (`PROVENANCE_CONFLICT`).
  6. Persists verified records into `provenance_events` (`ProvenanceEventRecord`) with `verified_by_server = True` and `ledger_status = "pending_ledger"` (`201 Created`).
* **`GET /api/provenance`** & **`GET /api/provenance/{event_id}`**: Retrieve verified records awaiting 4-node ledger anchoring.

---

## 5. Security Boundaries & Explicit Limitations

* **No Server Signing of Recipient Provenance:** The backend neither possesses recipient private keys nor signs `DECRYPTION_PROVENANCE` events on behalf of recipients.
* **Self-Attested Client Timestamps:** `event_timestamp` in `ProvenanceEvent` originates from the recipient's local clock during offline decryption; externally ordered, quorum-witnessed timestamps only exist once anchored into the 4-node replicated ledger (`received_at` / validator blocks in Milestone 6 Prompt 2).
* **Cryptographic Key Possession vs. Human Intent:** A valid `ML-DSA-65` signature proves possession of the recipient's registered signing key at signing time (while their local vault was unlocked); it does not independently distinguish direct human intent from malware running with access to an unlocked recipient session.
* **Outbox Persistence Prior to Save:** A crash after `decrypt_verified_package` persists the outbox record leaves an intact, verified `PENDING_UPLOAD` provenance proof on disk even if the user had not yet saved the watermarked PDF; cancelling before outbox persistence prevents completion cleanly.
