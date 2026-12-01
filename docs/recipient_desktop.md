# VERITAS Recipient Desktop Application & Key Vault

This document describes the architecture, key-generation workflow, encrypted vault format, Argon2id parameters, public-key export structure, and security boundaries of the **VERITAS Recipient Desktop Application** (`desktop/`).

---

## 1. Desktop Application Architecture

Built with **PySide6** using a dark navy cybersecurity layout matching the VERITAS web console:

* `desktop/main.py` — Entry point (`python -m desktop.main`) initializing `QApplication`, applying the dark theme, and wiring auto-lock on `aboutToQuit`.
* `desktop/app/config.py` — Resolves the per-user Linux XDG data directory outside the repository (`identity_vault.json`, `identity_binding.json`, `decryption_history.json`, `provenance_outbox/`).
* `desktop/app/vault.py` — `KeyVaultManager` handling `ML-KEM-768` / `ML-DSA-65` key generation via `crypto_engine`, Argon2id + HKDF-SHA256 + AES-256-GCM sealing/unsealing, `ML-DSA-65`-signed backend recipient UUID binding, lock/unlock lifecycle, protected identity reset, and public identity export.
* `desktop/app/package_importer.py` — Bounded ZIP validation (ZIP bomb protection, path traversal & symlink checks, duplicate/missing file checks, manifest & envelope schema verification).
* `desktop/app/decryptor.py` — Recipient identity verification, `ML-KEM-768` DEK recovery, `AES-256-GCM` decryption, SHA-256 verification, PDF validation, mandatory session watermarking (`embed_watermark_bytes` + `extract_watermark_bytes` verification), `ML-DSA-65` `DECRYPTION_PROVENANCE` signing (`shared/provenance.py`), outbox persistence, and atomic local watermarked PDF saving (`0600`).
* `desktop/app/provenance_outbox.py` — Atomic `0600` local outbox (`provenance_outbox/{event_id}.provenance.json`) persisting signed provenance records offline with duplicate/conflict checks and portable JSON export.
* `desktop/app/history.py` — Metadata-only local decryption history (`decryption_history.json`) recording `document_id`, `recipient_id`, `watermark_id`, `watermark_version`, `original_sha256`, `watermarked_sha256`, `watermark_status`, and `saved_path`.
* `desktop/app/ui/main_window.py` — `VeritasDesktopWindow` with 6 navigation views (`Overview`, `My Cryptographic Keys`, `Import Document Package`, `Decrypted Documents`, `Verify Watermark`, `Settings`), live vault status badge, and `closeEvent` auto-lock.
* `desktop/app/ui/screens/` — Modular screen implementations (`overview_screen.py`, `keys_screen.py`, `import_screen.py`, `decrypted_screen.py`, `verify_watermark_screen.py`, `settings_screen.py`).

---

## 2. Local Linux Storage & Permissions

* **Default Location:** `$XDG_DATA_HOME/veritas-desktop/` (falling back to `~/.local/share/veritas-desktop/`).
* **Vault File:** `identity_vault.json`.
* **Permissions:**
  * Data directory created with mode `0700` (owner read/write/execute only).
  * Vault file created atomically using `os.open(..., os.O_CREAT | os.O_EXCL, 0o600)`, `os.fsync()`, and `os.replace()` so unencrypted secrets or world-readable files never touch disk.
* **Repository Isolation:** Vaults are never created inside the Git repository, and `identity_vault.json`, `*.vault`, and `veritas_public_identity.json` are excluded in `.gitignore`.

---

## 3. PQC Key Generation & Secure Vault Format

### 3.1 Key Generation
When creating a new identity (or during a protected reset requiring typed `"RESET"` confirmation), `KeyVaultManager` generates two independent key pairs via `crypto_engine`:
* **ML-KEM-768** (`crypto_engine.kem.generate_kem_keypair`): 1184-byte public key, 2400-byte secret key.
* **ML-DSA-65** (`crypto_engine.signatures.generate_signing_keypair`): 1952-byte public key, 4032-byte secret key.

Public-key SHA-256 fingerprints are computed via `crypto_engine.hashing.public_key_fingerprint`. Private keys are never displayed in the UI, logged, or stored in SQLite/backend.

### 3.2 Argon2id Parameters & Key Derivation
To derive the 256-bit vault encryption key from the user's passphrase (minimum 8 characters; never persisted anywhere):
1. Generate a fresh 16-byte random salt (`os.urandom(16)`).
2. Run **Argon2id** (`argon2-cffi`, `Type.ID`, version `19`) with default desktop parameters:
   * `time_cost = 3`
   * `memory_cost = 65536` KiB (64 MiB)
   * `parallelism = 2`
   * `hash_len = 32` bytes
3. Domain-separate the Argon2id output with `crypto_engine.key_derivation.hkdf_sha256` (`salt=salt`, `info=b"VERITAS-VAULT-MASTER-KEY-v1"`, `length=32`).

### 3.3 AES-256-GCM Sealing & Authenticated Metadata
* Secret keys (`kem_secret_key_b64`, `dsa_secret_key_b64`) are canonically serialized and encrypted with `AES-256-GCM` (`crypto_engine.symmetric.encrypt_aes_gcm`) using a fresh 96-bit random nonce.
* Public vault header fields (`version = "veritas-vault-v1"`, `identity_id`, `created_at`, `kdf_algorithm`, `kdf_params`, `kem_algorithm`, `kem_public_key_b64`, `kem_key_fingerprint`, `dsa_algorithm`, `dsa_public_key_b64`, `dsa_key_fingerprint`) are canonically serialized and passed as **Additional Authenticated Data (AAD)**.
* Any tampering with the ciphertext, nonce, KDF parameters, salt, or public key metadata causes unlock authentication to fail cleanly (`InvalidPassphraseError` / `VaultCorruptedError`).

---

## 4. Public-Key Export Format

Exporting produces a JSON file (`veritas-identity-v1`) containing **only** public metadata and Base64-encoded public keys:

```json
{
  "identity_version": "veritas-identity-v1",
  "vault_version": "veritas-vault-v1",
  "identity_id": "<uuid>",
  "key_generated_at": "2026-12-01T17:05:00+00:00",
  "kem_algorithm": "ML-KEM-768",
  "kem_public_key_b64": "<base64 (1184 bytes)>",
  "kem_key_fingerprint": "<64-char sha256 hex>",
  "dsa_algorithm": "ML-DSA-65",
  "dsa_public_key_b64": "<base64 (1952 bytes)>",
  "dsa_key_fingerprint": "<64-char sha256 hex>",
  "registration_payload": {
    "kem_algorithm": "ML-KEM-768",
    "kem_public_key_b64": "<base64>",
    "dsa_algorithm": "ML-DSA-65",
    "dsa_public_key_b64": "<base64>"
  }
}
```

The `registration_payload` object matches the backend `POST /api/recipients` schema (`RecipientCreateRequest`) once paired with `recipient_code` and `full_name`.

---

## 5. Lock Behavior & Python Memory Limitations

* Private keys reside in memory (`UnlockedIdentity`) only while the vault is unlocked.
* Clicking **Lock Vault** or closing the desktop application automatically invokes `vault_manager.lock()`, clearing references to `UnlockedIdentity` and triggering `gc.collect()`.
* **Python Memory Zeroization Limitation:** Because Python `bytes` objects are immutable and managed by Python's garbage collector, freed memory buffers holding private keys or passphrases cannot be deterministically overwritten in RAM before reallocation. Passphrase `bytearray` input buffers are overwritten in `finally`, while `bytes` returned by C extensions (`liboqs`, `cryptography`) remain subject to Python's memory model.

---

## 6. Package Import, Identity Binding & Document Decryption Workflow

### 6.1 Distribution ZIP Package Format (`veritas-pkg-v1`)
The desktop importer (`desktop/app/package_importer.py`) accepts ZIP packages exported by `GET /api/documents/{document_id}/distributions/{recipient_id}/package`, requiring **exactly** three files at the archive root:
1. `encrypted_document.bin` — shared `AES-256-GCM` ciphertext (+ 16-byte tag).
2. `manifest.json` — `veritas-pkg-v1` metadata (`document_id`, `recipient_id`, `title`, `original_filename`, `nonce_b64`, `plaintext_sha256`, `ciphertext_sha256`, `file_size_bytes`, `encrypted_size_bytes`, `aad_metadata`).
3. `recipient_envelope.json` — recipient-specific `RecipientKeyEnvelope` (`veritas-env-v1`, `ML-KEM-768`, `HKDF-SHA256`, `AES-256-GCM`).

Before any cryptographic decryption begins, the importer enforces:
* Maximum compressed size (`64 MiB`), maximum decompressed total size (`64 MiB` streaming limit to block ZIP bombs), and `1 MiB` JSON limit.
* Strict entry-name checks rejecting path traversal (`..`, `/`, `\`), subdirectories, symbolic links, duplicate entries, and missing/extra files.
* `.pdf` document extension check (non-PDF packages are rejected).

### 6.2 Local Recipient Identity Binding
Because the backend assigns its own `Recipient.id` UUID during registration (`POST /api/recipients`), the recipient explicitly binds their verified backend Recipient UUID in **My Cryptographic Keys** while the vault is unlocked:
* `KeyVaultManager.bind_registered_recipient_id(recipient_id)` signs `{identity_id, registered_recipient_id, kem_key_fingerprint, dsa_key_fingerprint, bound_at}` with the recipient's local `ML-DSA-65` private key (`domain = "VERITAS-RECIPIENT-BINDING-v1"`) and writes `identity_binding.json` atomically (`0600`).
* Before decryption, `get_registered_recipient_id()` verifies the `ML-DSA-65` signature against `dsa_public_key` and confirms the package's `recipient_id` matches the bound UUID. **The desktop client never infers or trusts identity solely from an untrusted ZIP package.**

### 6.3 Decryption, Mandatory Session Watermarking & Integrity Sequence
1. **Package Validation:** Enforce ZIP limits, path safety, manifest fields, and `ciphertext_sha256`.
2. **Vault Unlock & Identity Match:** Confirm vault is unlocked and package `recipient_id` matches the locally bound UUID.
3. **ML-KEM-768 Decapsulation & HKDF:** Decapsulate `kem_ciphertext` with local `sk_kem` and re-derive the 256-bit `KEK` via `HKDF-SHA256` (`hkdf_salt`, `VERITAS-v1-CEK-WRAP`, `document_id`, `recipient_id`).
4. **DEK Unwrap (`AES-256-GCM`):** Unwrap the DEK while authenticating `canonical_serialize(authenticated_metadata)`.
5. **Document Decryption (`AES-256-GCM`):** Decrypt `encrypted_document.bin` in memory on a background `QThread` worker using `nonce_b64` and `canonical_serialize(aad_metadata)`.
6. **Original Plaintext Verification:** Verify `SHA-256(plaintext) == plaintext_sha256`, `len(plaintext) == file_size_bytes`, and `%PDF-` header magic bytes.
7. **Session Watermark Generation:** Generate a fresh 128-bit CSPRNG `v2` session watermark payload (`create_watermark_payload()`), containing zero PII and never reusing an earlier session's ID. *(Note: no shared HMAC key is embedded across recipients; cryptographic attribution is provided by the recipient's `ML-DSA-65` decryption provenance signature.)*
8. **In-Memory Watermark Embedding:** Embed the session watermark into the decrypted PDF in memory (`embed_watermark_bytes`) and immediately release the unwatermarked `plaintext` reference.
9. **Watermark Extraction & ID Verification:** Extract the watermark from the newly watermarked PDF bytes (`extract_watermark_bytes`) and verify `status == "EXTRACTED"`, `watermark_id_hex == generated_id`, and matching format version.
10. **ML-DSA-65 Provenance Signing & Local Verification:** Build a canonical `DECRYPTION_PROVENANCE` event binding `document_id`, `recipient_id`, `session_id`, `watermark_id`, `original_sha256`, `watermarked_sha256`, algorithms, and UTC timestamp (`shared/provenance.py`), sign with the vault's unlocked `ML-DSA-65` secret key (`domain = "VERITAS-DECRYPTION-PROVENANCE-v1"`), and verify locally against `dsa_public_key`.
11. **Outbox Persistence:** Save the signed provenance record atomically (`0600`) to `$XDG_DATA_HOME/veritas-desktop/provenance_outbox/{event_id}.provenance.json` (`PENDING_UPLOAD`). See [docs/decryption_provenance.md](decryption_provenance.md).
12. **Save Gate:** Only after watermark verification, provenance signing, and outbox persistence all succeed can `save_verified_pdf` save the **watermarked** PDF. Users can also export the signed provenance JSON for offline submission to `POST /api/provenance`.

> **Watermark Extraction vs. Cryptographic Attribution:**
> * **Local Watermark Verification (`Verify Watermark` screen)** extracts a `watermark_id` and reports reliability/HMAC status, distinguishing `EXTRACTED`, `NOT_FOUND`, `CORRUPTED`, `AUTH_FAILED`, and `UNSUPPORTED_VERSION`.
> * Extracting a watermark alone **does not prove recipient identity**; cryptographic attribution links that `watermark_id` to the recipient's verified `ML-DSA-65`-signed `DECRYPTION_PROVENANCE` record (`pending_ledger` in backend SQLite until anchored in the 4-node audit ledger).

### 6.4 Safe Local PDF Saving & Metadata History
* Verified **watermarked** PDF bytes are held transiently in memory until the user chooses a `.pdf` destination via save dialog (with explicit overwrite confirmation if the file already exists).
* `save_verified_pdf(...)` writes atomically (`O_CREAT | O_EXCL` temp file with `0600` + `os.fsync` + `os.replace`) **only after** decryption, watermarking, and extraction verification succeed. Failures or cancellations never save unwatermarked or partially watermarked PDFs.
* Completed decryptions record metadata only in `decryption_history.json` (`document_id`, `recipient_id`, `watermark_id`, `watermark_version`, `watermark_status`, `original_sha256`, `watermarked_sha256`, `saved_path`, `decrypted_at`). This local history is **not tamper-proof**; tamper-evident logging arrives with the 4-node audit ledger.

