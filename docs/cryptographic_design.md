# VERITAS Cryptographic Design

This document specifies the cryptographic architecture, primitives, key hierarchy, envelope encryption workflow, signature verification rules, operational boundaries, and security limitations of **VERITAS** (`crypto_engine/`).

> **Important Rule:** VERITAS uses only standardized, peer-reviewed cryptographic primitives (`AES-256-GCM`, `HKDF-SHA256`, `SHA-256`, `ML-KEM-768`, and `ML-DSA-65`) provided by Python `cryptography` and `liboqs` (`0.16.0`). VERITAS is an engineering prototype, not certified software.

---

## 1. Cryptographic Architecture & Module Layout

All cryptographic primitives live inside `crypto_engine/` with strict separation between symmetric AEAD, post-quantum KEM, post-quantum signatures, key derivation, canonical serialization, and key-envelope orchestration:

| Module | Responsibility |
| --- | --- |
| `crypto_engine/kem.py` | **ML-KEM-768** (FIPS 203 via `liboqs`) keypair generation, public-key export, encapsulation, and decapsulation. |
| `crypto_engine/signatures.py` | **ML-DSA-65** (FIPS 204 via `liboqs`) keypair generation, public-key export, domain-separated signing, and verification. |
| `crypto_engine/key_derivation.py` | **HKDF-SHA256** (RFC 5869) with explicit salt, length-delimited domain separation, and canonical context binding. |
| `crypto_engine/symmetric.py` | Random 256-bit DEK generation (`os.urandom`), 96-bit nonces, and **AES-256-GCM** encryption/decryption with AAD. |
| `crypto_engine/envelopes.py` | Single-ciphertext document encryption + per-recipient `RecipientKeyEnvelope` sealing and unwrapping. |
| `crypto_engine/hashing.py` | **SHA-256** digests for original documents, encrypted ciphertexts, canonical payloads, and public-key fingerprints. |
| `crypto_engine/serialization.py` | Strict canonical JSON serializer (rejecting floats, non-string keys, and unsupported types) + domain framing. |
| `crypto_engine/exceptions.py` | Explicit typed exceptions (`InvalidKeyError`, `KEMError`, `SignatureError`, `SymmetricCryptoError`, `EnvelopeError`, etc.). |

---

## 2. Cryptographic Primitives & Standards

| Purpose | Algorithm | Standard | Implementation |
| --- | --- | --- | --- |
| Document & DEK Wrap AEAD | **AES-256-GCM** (256-bit key, 96-bit nonce, 128-bit tag) | NIST SP 800-38D | `cryptography` (`AESGCM`) |
| Key Encapsulation (PQC) | **ML-KEM-768** (Category 3: 1184 B pk, 2400 B sk, 1088 B ct, 32 B ss) | NIST FIPS 203 | `liboqs-python` (`liboqs 0.16.0`) |
| Digital Signatures (PQC) | **ML-DSA-65** (Category 3: 1952 B pk, 4032 B sk, 3309 B sig) | NIST FIPS 204 | `liboqs-python` (`liboqs 0.16.0`) |
| Key Derivation | **HKDF-SHA256** | RFC 5869 | `cryptography` (`HKDF`) |
| Hashing & Fingerprints | **SHA-256** | NIST FIPS 180-4 | `hashlib` |
| Randomness | OS CSPRNG | Linux `/dev/urandom` / `getrandom` | `os.urandom` |

---

## 3. Key Hierarchy & Device Boundaries

### 3.1 Key Hierarchy

1. **Recipient Identity Keys (Long-Term):**
   - **KEM Keypair (`ML-KEM-768`):** $(pk^{\text{KEM}}_R, sk^{\text{KEM}}_R)$ — used solely for establishing shared secrets to unwrap document DEKs.
   - **Signing Keypair (`ML-DSA-65`):** $(pk^{\text{DSA}}_R, sk^{\text{DSA}}_R)$ — used solely for signing decryption provenance and identity statements.
2. **Per-Document Data Encryption Key (`DEK`, Ephemeral):**
   - Random 256-bit key generated per document via `os.urandom(32)`. Never reused across documents and never included unwrapped in any envelope.
3. **Per-Recipient Key Encryption Key (`KEK`, Derived):**
   - Derived deterministically via **HKDF-SHA256** from the ML-KEM-768 shared secret, per-envelope 32-byte random salt, `document_id`, `recipient_id`, and protocol domain tag.
4. **Validator Node Signing Keys (`ML-DSA-65`, Planned Milestone 3–4):**
   - Four independent validator signing keypairs $(pk^{\text{DSA}}_{V_k}, sk^{\text{DSA}}_{V_k})$ for 3-of-4 ledger endorsements.

### 3.2 Server vs. Recipient Device Responsibilities

| Operation | Where It Executes | Key Material Present |
| --- | --- | --- |
| Recipient keypair generation (`ML-KEM-768`, `ML-DSA-65`) | **Recipient Device Only** | Public + Private keys (private stays local) |
| Public-key export & registration | **Recipient Device → Backend** | Public keys only (`pk_kem`, `pk_dsa`) |
| Document DEK generation & AES-256-GCM encryption | **Backend / Sender Ingestion** | Ephemeral `DEK` (discarded after sealing) |
| ML-KEM-768 encapsulation & KEK wrapping (`create_recipient_envelope`) | **Backend / Sender Ingestion** | Recipient `pk_kem` only |
| ML-KEM-768 decapsulation & DEK unwrapping | **Recipient Device Only** | Recipient `sk_kem` |
| In-memory AES-256-GCM document decryption & SHA-256 check | **Recipient Device Only** | Unwrapped `DEK` in memory |
| ML-DSA-65 provenance signing | **Recipient Device Only** | Recipient `sk_dsa` |
| ML-DSA-65 signature verification & SHA-256 checks | **Backend / Validators / Auditors** | Public keys only (`pk_dsa`) |

> **Strict Rule:** Recipient private keys (`sk_kem`, `sk_dsa`) must never be transmitted to or stored on the backend, and decrypted documents must never be stored on the backend.

---

## 4. ML-KEM-768 & HKDF-SHA256 Key Derivation

ML-KEM-768 is a **Key Encapsulation Mechanism (KEM)**, not general-purpose encryption:

1. Given a recipient's 1184-byte `pk_kem`, `encapsulate(pk_kem)` outputs a 1088-byte `kem_ciphertext` and a 32-byte `shared_secret`.
2. `shared_secret` is **never** used directly as an AES key. Instead, `derive_kek(...)` runs **HKDF-SHA256** with:
   - **`ikm`:** 32-byte ML-KEM-768 shared secret.
   - **`salt`:** 32-byte random salt (`os.urandom(32)`) stored publicly inside the recipient's envelope, binding the HKDF-Extract step uniquely per envelope.
   - **`info`:** Length-delimited domain tag `"VERITAS-v1-CEK-WRAP"` followed by canonical JSON `{"document_id": document_id, "recipient_id": recipient_id}`, preventing cross-protocol and cross-recipient/cross-document key reuse.
   - **`length`:** `32` bytes (256-bit `KEK`).

---

## 5. AES-256-GCM Document Encryption & Recipient Key Envelopes

### 5.1 Single-Ciphertext Document Encryption

For each protected document:

1. Compute $H_D = \text{SHA-256}(\text{plaintext})$.
2. Generate a fresh 256-bit `DEK` and 96-bit `doc_nonce`.
3. Build canonical `aad_metadata`:
   `{"alg":"AES-256-GCM","doc_id":document_id,"doc_sha256":H_D,"ver":"veritas-env-v1"}`.
4. Encrypt the binary document **once**: `(doc_nonce, doc_ciphertext) = AES-256-GCM(DEK, doc_nonce, plaintext, canonical(aad_metadata))`.

All authorized recipients share this single `EncryptedDocumentBundle`.

### 5.2 Recipient Key Envelope Structure (`RecipientKeyEnvelope`)

For each authorized recipient $R_i$, VERITAS seals the shared `DEK` inside an independent `RecipientKeyEnvelope`:

```json
{
  "version": "veritas-env-v1",
  "document_id": "<doc-uuid>",
  "recipient_id": "<recipient-id>",
  "kem_algorithm": "ML-KEM-768",
  "kem_ciphertext_b64": "<base64 (1088 bytes)>",
  "hkdf_algorithm": "HKDF-SHA256",
  "hkdf_salt_b64": "<base64 (32 bytes)>",
  "hkdf_domain": "VERITAS-v1-CEK-WRAP",
  "hkdf_output_length": 32,
  "wrapping_algorithm": "AES-256-GCM",
  "wrapping_nonce_b64": "<base64 (12 bytes)>",
  "wrapped_dek_b64": "<base64 (48 bytes: 32B DEK + 16B GCM tag)>",
  "authenticated_metadata": {
    "doc_id": "<doc-uuid>",
    "doc_sha256": "<hex SHA-256 of plaintext>",
    "hkdf_alg": "HKDF-SHA256",
    "hkdf_domain": "VERITAS-v1-CEK-WRAP",
    "kem_alg": "ML-KEM-768",
    "recipient_id": "<recipient-id>",
    "ver": "veritas-env-v1",
    "wrap_alg": "AES-256-GCM"
  }
}
```

* `canonical_serialize(authenticated_metadata)` is passed as AAD when wrapping and unwrapping `wrapped_dek`.
* During `unwrap_dek_from_envelope(...)`, top-level envelope fields are cross-checked against `authenticated_metadata` before AES-GCM decryption so tampering with *any* envelope field or swapping envelopes across recipients/documents fails authentication.
* Because ML-KEM-768 is implicitly rejecting, decapsulating with the wrong recipient's `sk_kem` yields an unrelated pseudorandom `shared_secret`, causing `AES-256-GCM` unwrapping of `wrapped_dek` to fail with `EnvelopeError`.

---

## 6. ML-DSA-65 Signatures & Canonical Serialization

1. **Canonical Serialization (`crypto_engine/serialization.py`):**
   - Keys sorted lexicographically (`sort_keys=True`), compact separators (`(",", ":")`), UTF-8 encoding (`ensure_ascii=False`).
   - Rejects `float` values (`NaN`, `Infinity`, precision ambiguity), non-string dictionary keys, tuples, sets, and arbitrary Python objects so two implementations never serialize ambiguous data differently.
2. **Domain Framing:**
   - Before signing or verifying, `domain_separate(domain, message)` prepends `len(domain_bytes) (4B big-endian) || domain_bytes || message` to prevent cross-context signature replay.
3. **Verification Rules:**
   - `verify_bytes` / `verify_payload` return `False` for modified messages, wrong-domain verifications, or invalid/corrupted signatures, and raise `InvalidKeyError` for malformed public key lengths.

---

## 7. Threat Assumptions & Security Limitations

1. **Prototype Scope:** `crypto_engine/` has not undergone formal cryptographic audit or side-channel hardening and is not certified software.
2. **Python Interpreter Memory Retention:** Python `bytes` objects are immutable and garbage-collected; sensitive values (`DEK`, `shared_secret`, `KEK`, decrypted plaintext) may persist in process memory until overwritten or collected by the runtime.
3. **Human Attribution Boundary:** A valid **ML-DSA-65** signature proves only that a message was signed using the corresponding private key held on a recipient's device; **it does not by itself prove that a specific human personally decrypted or leaked a document** (for example, an unlocked workstation, shared device, or endpoint malware could misuse a local key).
4. **Public-Key Authenticity Assumption:** Without an online CA, recipient public keys registered on the backend must be verified out-of-band (e.g., comparing `public_key_fingerprint(pk)`).
5. **Post-Decryption Endpoint Limits:** Encryption protects documents at rest and in transit; once decrypted on an authorized device, accountability relies on downstream session watermarking and provenance logging (upcoming milestones) and remains subject to endpoint/analog-hole limits documented in [docs/threat_model.md](threat_model.md).
