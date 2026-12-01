# VERITAS Cryptographic Design

This document specifies the cryptographic primitives, key hierarchy, envelope encryption workflow, signature verification rules, and ledger quorum design for VERITAS.

> **Important Rule:** VERITAS uses only standard, peer-reviewed cryptographic primitives (`AES-256-GCM`, `HKDF-SHA256`, `SHA-256`, `Scrypt`, `ML-KEM-768`, and `ML-DSA-65`) provided by `cryptography` and `liboqs`. Never invent custom ciphers or placeholder algorithms.

---

## 1. Cryptographic Primitives & Standards

| Purpose | Algorithm | Standard | Library |
| --- | --- | --- | --- |
| Document & Envelope AEAD | **AES-256-GCM** (256-bit key, 96-bit nonce, 128-bit tag) | NIST SP 800-38D | `cryptography` (`AESGCM`) |
| Key Encapsulation (PQC) | **ML-KEM-768** (NIST Category 3) | NIST FIPS 203 | `liboqs-python` (`KeyEncapsulation("ML-KEM-768")`) |
| Digital Signatures (PQC) | **ML-DSA-65** (NIST Category 3) | NIST FIPS 204 | `liboqs-python` (`Signature("ML-DSA-65")`) |
| Key Derivation | **HKDF-SHA256** | RFC 5869 | `cryptography` (`HKDF`) |
| Passphrase Key Derivation | **Scrypt** | RFC 7914 | `cryptography` (`Scrypt`) |
| Hashing & Hash Chaining | **SHA-256** | NIST FIPS 180-4 | `hashlib` / `cryptography` |
| Randomness | OS CSPRNG (`os.urandom`) | Linux `/dev/urandom` / `getrandom` | Python `os.urandom` |

---

## 2. Key Hierarchy & Ownership

1. **Recipient Identity Keys (Long-Term, Stored ONLY on Recipient Desktop)**
   - **KEM Keypair:** $(pk^{\text{KEM}}_R, sk^{\text{KEM}}_R) \leftarrow \text{ML-KEM-768.KeyGen}()$
   - **Signing Keypair:** $(pk^{\text{DSA}}_R, sk^{\text{DSA}}_R) \leftarrow \text{ML-DSA-65.KeyGen}()$
   - **At-Rest Protection:** Stored in a local keystore file encrypted with **AES-256-GCM**, using a 256-bit key derived from the recipient's passphrase via **Scrypt** (`n=2**15` or `2**16`, `r=8`, `p=1`, random 16-byte salt).
   - **Registration:** Only $(pk^{\text{KEM}}_R, pk^{\text{DSA}}_R)$ and a self-signed proof-of-possession signature over both public keys are registered with the backend. **Private keys never leave the recipient's device.**

2. **Per-Document Content Encryption Key (CEK, Ephemeral)**
   - Generated fresh per document upload: $\text{CEK} \leftarrow \text{os.urandom}(32)$ (256 bits).
   - Never reused across documents and never stored in plaintext.

3. **Per-Recipient Key Encryption Key (KEK, Derived)**
   - Derived independently for each `(document_id, recipient_id)` pair from the ML-KEM-768 shared secret via **HKDF-SHA256** with domain-separated `info`.

4. **Validator Node Keys (4 Independent Signing Keypairs)**
   - Each validator node $V_k \in \{V_1, V_2, V_3, V_4\}$ holds its own **ML-DSA-65** signing keypair $(pk^{\text{DSA}}_{V_k}, sk^{\text{DSA}}_{V_k})$ in its isolated validator configuration directory.
   - Public keys of all 4 validators are distributed to the backend, desktop clients, and auditors for offline verification.

---

## 3. Envelope Encryption & Decapsulation Protocol

### 3.1 Document Encryption (Backend Ingestion)

Given plaintext PDF bytes $D$, assigned `document_id`, and authorized recipients $\{R_1, \dots, R_m\}$:

1. Compute document hash:
   $$H_D = \text{SHA-256}(D)$$
2. Generate random CEK and document nonce:
   $$\text{CEK} \leftarrow \text{os.urandom}(32), \quad N_{\text{doc}} \leftarrow \text{os.urandom}(12)$$
3. Construct Additional Authenticated Data ($\text{AAD}_{\text{doc}}$) as canonical UTF-8 JSON:
   `{"alg":"AES-256-GCM","doc_id":document_id,"doc_sha256":hex(H_D),"ver":"veritas-v1"}`
4. Encrypt the document:
   $$C_D \| T_D = \text{AES-256-GCM.Encrypt}(\text{CEK}, N_{\text{doc}}, D, \text{AAD}_{\text{doc}})$$
5. For each authorized recipient $R_i$ with registered ML-KEM-768 public key $pk^{\text{KEM}}_i$:
   - Encapsulate a fresh shared secret:
     $$(ct_i, ss_i) \leftarrow \text{ML-KEM-768.Encaps}(pk^{\text{KEM}}_i)$$
   - Derive the per-recipient KEK:
     $$\text{KEK}_i = \text{HKDF-SHA256}(\text{ikm}=ss_i,\ \text{salt}=H_D,\ \text{info}=\text{"VERITAS-v1-CEK-WRAP"} \| \text{doc\_id} \| R_i,\ \text{len}=32)$$
   - Generate envelope nonce $N_i \leftarrow \text{os.urandom}(12)$ and wrap the CEK:
     $$\text{AAD}_{\text{env}, i} = \text{canonical\_json}(\{\text{"doc\_id"}: \text{doc\_id}, \text{"recipient\_id"}: R_i, \text{"ver"}: \text{"veritas-v1"}\})$$
     $$C_{\text{CEK}, i} \| T_{\text{CEK}, i} = \text{AES-256-GCM.Encrypt}(\text{KEK}_i, N_i, \text{CEK}, \text{AAD}_{\text{env}, i})$$
6. Store $(C_D \| T_D, N_{\text{doc}}, H_D)$ and recipient envelopes $\{(R_i, ct_i, N_i, C_{\text{CEK}, i} \| T_{\text{CEK}, i})\}$.
7. Discard plaintext $D$, $\text{CEK}$, $ss_i$, and $\text{KEK}_i$ from backend memory immediately.

### 3.2 Local Decryption (Desktop Client)

Given the bundle $(C_D \| T_D, N_{\text{doc}}, H_D)$ and recipient $R_i$'s envelope $(ct_i, N_i, C_{\text{CEK}, i} \| T_{\text{CEK}, i})$:

1. Decapsulate using the recipient's local ML-KEM-768 secret key:
   $$ss_i = \text{ML-KEM-768.Decaps}(sk^{\text{KEM}}_i, ct_i)$$
2. Re-derive $\text{KEK}_i$ using the exact same HKDF-SHA256 parameters (`salt=H_D`, `info`).
3. Unwrap and authenticate $\text{CEK}$ using $\text{AAD}_{\text{env}, i}$. If the GCM authentication tag fails, abort immediately.
4. Decrypt $C_D \| T_D$ in memory using $\text{CEK}$, $N_{\text{doc}}$, and $\text{AAD}_{\text{doc}}$.
5. Verify $\text{SHA-256}(D) == H_D$. If verification fails, abort immediately.

---

## 4. Canonical Serialization & Provenance Signatures

To avoid JSON formatting mismatches during signature verification across modules, all signed objects are serialized using **Canonical JSON**:
- UTF-8 encoding
- Object keys sorted lexicographically (`sort_keys=True`)
- Compact separators (`separators=(",", ":")`)
- Explicit domain-separation prefix string prepended to the canonical bytes before hashing/signing.

### 4.1 Decryption Provenance Record

When recipient $R_i$ opens a document, the desktop client creates:

```json
{
  "domain": "VERITAS-PROVENANCE-v1",
  "document_id": "<uuid>",
  "document_sha256": "<hex>",
  "recipient_id": "<recipient_uuid>",
  "session_id": "<uuid>",
  "watermark_id": "<16-byte-hex-or-base32>",
  "opened_at_utc": "2026-12-01T16:15:00Z"
}
```

The desktop client signs the canonical bytes $M_{\text{prov}}$ with its local ML-DSA-65 signing key:
$$\sigma_R = \text{ML-DSA-65.Sign}(sk^{\text{DSA}}_i, M_{\text{prov}})$$

Anyone with $pk^{\text{DSA}}_i$ can verify $\text{ML-DSA-65.Verify}(pk^{\text{DSA}}_i, M_{\text{prov}}, \sigma_R)$.

---

## 5. Audit Ledger Hash Chain & 3-of-4 Validator Quorum

### 5.1 Hash-Chained Entry Structure

Each ledger entry at sequence $seq \ge 1$ contains:
- `seq`: strictly increasing integer ($1, 2, 3, \dots$)
- `prev_entry_hash`: SHA-256 hex digest of entry $seq - 1$ (`"0" * 64` for genesis)
- `event_type`: `DOCUMENT_REGISTERED` | `ENVELOPE_ISSUED` | `DECRYPTION_SESSION`
- `payload`: event-specific canonical JSON (for `DECRYPTION_SESSION`, includes `provenance` + `recipient_signature`)
- `recorded_at_utc`: ISO-8601 UTC timestamp

The entry digest is:
$$E_{seq} = \text{SHA-256}(\text{"VERITAS-LEDGER-ENTRY-v1"} \| \text{canonical\_json}(\text{entry\_body}_{seq}))$$

### 5.2 3-of-4 Validator Endorsement

1. Each validator node $V_k \in \{1, 2, 3, 4\}$ independently checks:
   - `seq == local_tip_seq + 1` and `prev_entry_hash == local_tip_hash`.
   - For `DECRYPTION_SESSION`: `recipient_signature` verifies under the registered $pk^{\text{DSA}}_R$, and `session_id` / `watermark_id` has never been seen before.
2. If valid, $V_k$ signs $E_{seq}$:
   $$\sigma_{V_k} = \text{ML-DSA-65.Sign}(sk^{\text{DSA}}_{V_k}, E_{seq})$$
3. An entry is considered **quorum-committed** only when at least **3 distinct** validator signatures $\{\sigma_{V_a}, \sigma_{V_b}, \sigma_{V_c}\}$ verify against the known public keys $\{pk^{\text{DSA}}_{V_1}, \dots, pk^{\text{DSA}}_{V_4}\}$.

> **Clarification on "3-of-4 Signature Threshold":** VERITAS implements this threshold as a **3-of-4 multisignature quorum** of standard FIPS 204 ML-DSA-65 signatures from 4 independent validator nodes—not an experimental interactive threshold-lattice signature protocol. This keeps the cryptography strictly within standardized `liboqs` primitives.

---

## 6. Implementation Safeguards & Known Constraints

- **Nonce Uniqueness:** Every AES-256-GCM call generates a fresh 96-bit nonce via `os.urandom(12)`. For a given `(CEK)` or `(KEK_i)`, encryption happens **once** (no nonce reuse risk from counter drift).
- **No Unauthenticated Plaintext:** Every symmetric encryption uses AES-256-GCM with AAD binding context fields (`document_id`, `recipient_id`, protocol version) to prevent cross-document or cross-recipient ciphertext swapping.
- **Python Memory Caveat:** Python strings and immutable `bytes` objects cannot be reliably zeroized in place after use; `bytearray` buffers will be overwritten with zeros where feasible, while acknowledging this interpreter limitation in [docs/threat_model.md](threat_model.md).
