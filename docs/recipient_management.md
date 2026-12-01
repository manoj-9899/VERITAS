# VERITAS Recipient Management & Database Foundation

This document describes how VERITAS registers authorized recipients, validates post-quantum public keys, enforces revocation, structures its SQLite database models, and exposes the `/api/recipients` REST API.

---

## 1. Recipient Registration Workflow

1. **Keypair Generation (Recipient Device Only):**
   - The recipient generates an `ML-KEM-768` keypair (1184-byte public key, 2400-byte secret key) and an `ML-DSA-65` keypair (1952-byte public key, 4032-byte secret key) locally.
   - Only the **public keys** are exported (Base64-encoded) for registration.
2. **Backend Validation & Storage (`POST /api/recipients`):**
   - Validates `recipient_code`, `full_name`, optional `email`, `department`, and `designation`.
   - Verifies `kem_algorithm == "ML-KEM-768"` and `dsa_algorithm == "ML-DSA-65"`.
   - Strictly decodes Base64 and checks exact byte sizes against `crypto_engine` (`1184` bytes for ML-KEM-768, `1952` bytes for ML-DSA-65).
   - Computes SHA-256 public-key fingerprints via `crypto_engine.public_key_fingerprint(...)`.
   - Enforces unique `recipient_code` and unique `email` (where provided, normalized to lowercase).
   - Stores public keys and fingerprints in `recipients` with `status = "active"`.

### Why Private Keys Never Enter the Backend

* **Zero Backend Decryption Capability:** If the backend stored `sk_kem`, a server breach or database dump would allow decrypting all distributed documents.
* **Non-Repudiable Provenance Signatures:** If the backend held `sk_dsa`, it could forge recipient decryption signatures. Keeping `sk_dsa` strictly on the recipient device ensures only the device holding that key can produce valid `ML-DSA-65` provenance records.

---

## 2. Profile Updates vs. Public-Key Protection & Revocation

* **Profile Updates (`PATCH /api/recipients/{recipient_id}`):**
  * Only permitted profile fields (`full_name`, `email`, `department`, `designation`, and `status` between `active`/`inactive`) are accepted.
  * `RecipientUpdateRequest` rejects extra fields (`extra="forbid"`), preventing silent replacement of `kem_public_key` or `dsa_public_key` during ordinary profile edits.
* **Recipient Revocation (`POST /api/recipients/{recipient_id}/revoke`):**
  * Transitions `status` to `"revoked"`, records UTC `revoked_at` and optional `revocation_reason`.
  * Revoked recipients **cannot** be reactivated via `PATCH`.
  * `ensure_recipient_eligible_for_distribution(...)` blocks `revoked` (and `inactive`) recipients from future document distributions (`409 RECIPIENT_REVOKED`).
  * *Limitation:* Revocation blocks *future* key-envelope issuance; it cannot retroactively erase ciphertexts or decrypted copies a recipient already possessed prior to revocation.

---

## 3. Database Models & Relationships

Implemented using SQLAlchemy 2.x in `backend/app/models/`:

```mermaid
erDiagram
    RECIPIENTS ||--o{ DOCUMENTS : "created_by_recipient_id (nullable FK, ON DELETE SET NULL)"
    RECIPIENTS {
        string id PK "UUID (36)"
        string recipient_code UK "Unique code"
        string full_name
        string email UK "Nullable unique"
        string status "active | inactive | revoked"
        blob kem_public_key "1184 bytes (ML-KEM-768)"
        string kem_key_fingerprint "SHA-256 hex"
        blob dsa_public_key "1952 bytes (ML-DSA-65)"
        string dsa_key_fingerprint "SHA-256 hex"
        datetime key_registered_at
        datetime revoked_at
        datetime created_at
        datetime updated_at
    }
    DOCUMENTS {
        string id PK "UUID (36)"
        string title
        string original_filename
        string original_sha256
        string encrypted_sha256 UK
        string encryption_algorithm "AES-256-GCM"
        int file_size_bytes
        string status "encrypted | archived | revoked"
        string created_by
        string created_by_recipient_id FK
        datetime created_at
        datetime updated_at
    }
```

* `system_metadata` (`backend/app/models/system.py`): System schema/version metadata.
* `recipients` (`backend/app/models/recipient.py`): Recipient directory, `CHECK (status IN ('active', 'inactive', 'revoked'))`, indexes on `recipient_code`, `email`, `status`, and key fingerprints.
* `documents` (`backend/app/models/document.py`): Prepared document metadata table with `ForeignKey("recipients.id", ondelete="SET NULL")` and `CHECK` constraints (document upload/encryption endpoints are scheduled for Milestone 3 Prompt 2).

---

## 4. `/api/recipients` REST API Examples

### Register Recipient (`POST /api/recipients`)

**Request:**
```json
{
  "recipient_code": "REC-001",
  "full_name": "Alice Mercer",
  "email": "alice@veritas.local",
  "department": "Security Engineering",
  "designation": "Lead Analyst",
  "kem_algorithm": "ML-KEM-768",
  "kem_public_key_b64": "<base64-encoded 1184-byte ML-KEM-768 public key>",
  "dsa_algorithm": "ML-DSA-65",
  "dsa_public_key_b64": "<base64-encoded 1952-byte ML-DSA-65 public key>"
}
```

**Response (`201 Created`):**
```json
{
  "id": "b7c0c376-6f73-4f8e-9a4e-690cb6ec2925",
  "recipient_code": "REC-001",
  "full_name": "Alice Mercer",
  "email": "alice@veritas.local",
  "department": "Security Engineering",
  "designation": "Lead Analyst",
  "status": "active",
  "eligible_for_distribution": true,
  "kem_algorithm": "ML-KEM-768",
  "kem_key_fingerprint": "<64-char sha256 hex>",
  "dsa_algorithm": "ML-DSA-65",
  "dsa_key_fingerprint": "<64-char sha256 hex>",
  "key_registered_at": "2026-12-01T16:55:00Z",
  "revoked_at": null,
  "revocation_reason": null,
  "created_at": "2026-12-01T16:55:00Z",
  "updated_at": "2026-12-01T16:55:00Z"
}
```

### List / Search / Filter (`GET /api/recipients?page=1&page_size=20&search=Forensics&status=active`)

Returns `{ "items": [...], "total": 1, "page": 1, "page_size": 20, "total_pages": 1 }`.

### Retrieve Details (`GET /api/recipients/{recipient_id}`)

Returns `200 OK` with `RecipientResponse`, `422` on malformed UUID, or `404` if not found.

### Update Profile (`PATCH /api/recipients/{recipient_id}`)

```json
{
  "department": "Incident Response",
  "designation": "Principal Auditor"
}
```

### Revoke Recipient (`POST /api/recipients/{recipient_id}/revoke`)

```json
{
  "reason": "Device decommissioned"
}
```

### Public-Key Info (`GET /api/recipients/{recipient_id}/key-info`)

Returns `kem_algorithm`, `kem_key_fingerprint`, `kem_public_key_bytes`, `kem_public_key_b64`, `dsa_algorithm`, `dsa_key_fingerprint`, `dsa_public_key_bytes`, `dsa_public_key_b64`, `key_registered_at`, and `eligible_for_distribution`.
