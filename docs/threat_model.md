# VERITAS Threat Model, Security Assumptions & Limitations

This document defines what VERITAS protects against, the trust boundaries of its components, and—just as importantly—its explicit **assumptions and limitations** as an engineering prototype.

---

## 1. Protected Assets

1. **Source Document Confidentiality:** Unauthorized users or compromised storage backups must not read encrypted PDFs without an authorized recipient's private key.
2. **Recipient Private Keys (`sk_kem`, `sk_dsa`):** Must never leave the recipient's local desktop environment or appear on the backend.
3. **Validator Signing Keys (`sk_dsa_V1..V4`):** Protect the integrity of ledger endorsements.
4. **Audit Ledger Integrity:** Past `DOCUMENT_REGISTERED` and `DECRYPTION_SESSION` entries must not be silently altered, reordered, or deleted.
5. **Forensic Watermark Binding:** Each decryption session's rendered output carries a unique `watermark_id` linked to a signed provenance record.

---

## 2. Trust Boundaries

| Component | Trusted For | NOT Trusted For |
| --- | --- | --- |
| **Backend (`backend/`)** | Encrypting uploaded PDFs accurately at ingestion; discarding plaintext & CEK afterward; serving bundles; relaying queries. | Holding recipient private keys; reading documents *after* encryption completes; unilaterally forging ledger history. |
| **Desktop Client (`desktop/`)** | Local key generation, decapsulation, provenance signing, and embedding watermarks for honest or semi-trusted endpoints. | Defending against a local attacker with root/debugger control over their own OS ("malicious endpoint" / "analog hole"). |
| **4 Validator Nodes (`ledger/`)** | Maintaining independent SQLite logs and validating hash-chain + recipient signatures (up to **1 faulty/compromised node** tolerated). | Defending if **2 or more** validators collude/are compromised, or if **2 or more** nodes are offline simultaneously (availability). |
| **Distribution Channel (LAN / USB)** | Carrying encrypted `.veritas` bundles (`AES-256-GCM` + `ML-KEM-768`). | Confidentiality relies on encryption, not channel secrecy (assuming recipient public keys were authentically registered). |

---

## 3. Threat Scenarios & Mitigations

### Threat 1: Stolen Storage / Database Dump (`storage/veritas.db` + `storage/encrypted_docs/`)
- **Risk:** An attacker steals the backend filesystem or USB `.veritas` archive.
- **Mitigation:** Documents are encrypted with `AES-256-GCM` under a random per-document CEK, wrapped per recipient with `ML-KEM-768` + `HKDF-SHA256`. Without a recipient's local `sk_kem` and keystore passphrase, ciphertext cannot be decrypted. Plaintext PDFs are not saved on the backend.

### Threat 2: Rogue Recipient Shares Decrypted Document (Leak Attribution)
- **Risk:** Authorized recipient $R_A$ opens a protected PDF in the desktop app and shares/leaks the viewed PDF or screenshots.
- **Mitigation:** Every decryption session generates a fresh `session_id` / `watermark_id`, embeds an invisible frequency-domain watermark into every rendered page, and records an `ML-DSA-65` provenance signature from $R_A$ on the 3-of-4 validator ledger. Investigating the leaked file extracts `watermark_id` and cryptographically ties it to $R_A$'s decryption session.

### Threat 3: Recipient Denies Opening the Document (Repudiation)
- **Risk:** After a leak is traced to $R_A$, $R_A$ claims the admin fabricated the log entry.
- **Mitigation:** The `DECRYPTION_SESSION` entry includes a canonical statement signed by $R_A$'s `ML-DSA-65` private key—which the backend never possessed—plus at least 3-of-4 validator `ML-DSA-65` endorsements.

### Threat 4: Single Compromised Validator Node or Tampered Ledger DB
- **Risk:** An attacker alters `node_1.db` to erase or rewrite a decryption record.
- **Mitigation:** Modifying any row breaks the SHA-256 hash chain (`prev_entry_hash`) and invalidates signatures. A single rogue node cannot forge 3-of-4 validator `ML-DSA-65` signatures, and cross-node verification against nodes 2, 3, and 4 immediately exposes the divergence.

### Threat 5: Tampered Key Envelope or Ciphertext Substitution
- **Risk:** Someone swaps a recipient's wrapped CEK from Document A into Document B, or modifies ciphertext bytes.
- **Mitigation:** `AES-256-GCM` authentication tags and `AAD` binding (`document_id`, `recipient_id`, `document_sha256`, `veritas-v1`) cause decapsulation/unwrapping or decryption to fail immediately on any modification.

---

## 4. Explicit Security Assumptions & Prototype Limitations

VERITAS is a final-year engineering prototype. The following limitations are **real and deliberate trade-offs**:

1. **Not Certified or Side-Channel Hardened:**
   - Written primarily in Python. Python objects (`bytes`, `str`) are garbage-collected and cannot be reliably wiped from RAM immediately. Side-channel resistance relies on the underlying C libraries (`cryptography`/OpenSSL and `liboqs`), not Python glue code.
2. **Backend Ingestion Plaintext Window:**
   - Because the admin uploads a plaintext PDF to the local FastAPI backend for encryption, the backend process holds the plaintext PDF and CEK in memory momentarily during encryption. This assumes the local admin server is trusted at upload time (whereas true sender-side encryption in the browser/desktop would close that window).
3. **Public Key Authenticity (Out-of-Band Registration):**
   - Without an external Certificate Authority (offline constraint), the admin must verify a recipient's public-key fingerprint out-of-band (e.g., in person or via verified local identity) when registering them. Otherwise, an attacker who swaps a public key before registration could intercept envelopes.
4. **Malicious Endpoint & Analog Hole:**
   - If a legitimate recipient has administrator/debugger privileges on their own machine, they can inspect RAM during decryption, modify the local Python client to skip watermarking, or photograph the screen with a camera. Watermarking deters casual leaks and captures standard PDF/image redistribution, **not** a determined attacker attacking their own unlocked desktop OS.
5. **Air-Gapped Offline Sync Gap:**
   - In pure air-gapped USB mode (no network connection to the 4 validators at decryption time), the desktop client queues the signed provenance record locally. A malicious recipient could delete the queued record before reconnecting. **Recommendation:** Use Local-LAN mode with pre-view ledger acknowledgment whenever strict pre-view accountability is required.
6. **Watermark Robustness Limits:**
   - Mid-band 2D DCT invisible watermarks survive moderate JPEG recompression, PDF re-export, and minor noise, but severe cropping, heavy geometric skew/rotation without alignment, aggressive downscaling, or printing/scanning at low DPI can destroy the watermark signal.
7. **Single-Host Validator Co-location in Dev/Demo:**
   - Running all 4 validator nodes on one workstation demonstrates the 3-of-4 protocol logic and tolerates 1 process failure, but does not protect against an attacker who gains root access to that single host. True Byzantine fault isolation requires running validators on separate hosts/accounts.
8. **Attribution ≠ Proof of Malicious Intent:**
   - Extracting a valid watermark proves *which decryption session's copy* leaked, not *who physically leaked it* (e.g., an unlocked workstation or malware on the recipient's PC could also explain a leak).
