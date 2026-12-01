# VERITAS Recipient Desktop Application & Key Vault

This document describes the architecture, key-generation workflow, encrypted vault format, Argon2id parameters, public-key export structure, and security boundaries of the **VERITAS Recipient Desktop Application** (`desktop/`).

---

## 1. Desktop Application Architecture

Built with **PySide6** using a dark navy cybersecurity layout matching the VERITAS web console:

* `desktop/main.py` — Entry point (`python -m desktop.main`) initializing `QApplication`, applying the dark theme, and wiring auto-lock on `aboutToQuit`.
* `desktop/app/config.py` — Resolves the per-user Linux XDG data directory outside the repository.
* `desktop/app/vault.py` — `KeyVaultManager` handling `ML-KEM-768` / `ML-DSA-65` key generation via `crypto_engine`, Argon2id + HKDF-SHA256 + AES-256-GCM sealing/unsealing, lock/unlock lifecycle, protected identity reset, and public identity export.
* `desktop/app/ui/main_window.py` — `VeritasDesktopWindow` with 5 navigation views (`Overview`, `My Cryptographic Keys`, `Import Document Package`, `Decrypted Documents`, `Settings`), live vault status badge, and `closeEvent` auto-lock.
* `desktop/app/ui/screens/` — Modular screen implementations (`overview_screen.py`, `keys_screen.py`, `placeholder_screens.py`, `settings_screen.py`).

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
