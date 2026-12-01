# VERITAS Forensic Leak Attribution Engine & Investigation API

This document specifies **Milestone 7, Prompt 1** of VERITAS: the backend forensic attribution pipeline connecting a suspected leaked PDF through watermark extraction, canonical `ML-DSA-65` provenance verification, and independent `3-of-4` replicated ledger proof verification (`backend/app/services/attribution_service.py`, `backend/app/api/routes/investigations.py`).

---

## 1. Attribution Architecture & Evidence Chain

```mermaid
flowchart LR
    PDF["Leaked PDF (Memory Intake, SHA-256)"] --> WM["Watermark Extractor (DCT 8x8 / Hamming(7,4))"]
    WM -->|"EXTRACTED (watermark_id, v2/v1)"| MATCH["Provenance Lookup (Exact Match)"]
    WM -->|"NOT_FOUND / CORRUPTED / UNSUPPORTED"| FAIL_WM["Negative Report (No Attribution)"]
    MATCH -->|"1 Match"| SIG["Recipient ML-DSA-65 & Registry Verify"]
    MATCH -->|"0 Matches / >1 Matches"| FAIL_MATCH["WATERMARK_FOUND_NO_EVENT / AMBIGUOUS_MATCH"]
    SIG -->|"INVALID"| FAIL_SIG["PROVENANCE_SIGNATURE_INVALID"]
    SIG -->|"VERIFIED"| LEDGER["Independent 4-Validator Ledger Audit"]
    LEDGER -->|"Not Anchored"| PEND["EVENT_NOT_ANCHORED"]
    LEDGER -->|"< 3 Healthy Nodes"| UNAVAIL["LEDGER_UNAVAILABLE"]
    LEDGER -->|"Tampered / Fork / Invalid Cert"| FAIL_LDG["LEDGER_VERIFICATION_FAILED"]
    LEDGER -->|"Block + 3-of-4 Cert + Genesis Chain Valid"| OK["ATTRIBUTION_VERIFIED (+ SHA-256 report_hash)"]
```

**Evidence Chain Tracked in Every Verified Report:**
`Leaked PDF → Extracted Watermark ID → Signed Provenance Event → Recipient Public-Key Verification → Ledger Block → 3-of-4 Quorum Certificate → Verified Attribution Result`

---

## 2. Pipeline Stages & Verification Logic

1. **Safe PDF Intake (`read_and_validate_pdf_upload`):**
   * Accepts `.pdf` uploads only (`application/pdf` / `application/x-pdf`), enforces chunked upload caps (`min(settings.max_upload_bytes, 50 MiB)`), rejects empty/truncated/spoofed non-PDF files cleanly (`413` / `422`), and always closes `UploadFile` in `finally`.
   * Extraction runs directly on in-memory bytes via `extract_watermark_bytes` (`pymupdf.open(stream=..., filetype="pdf")`) rendering static bitmaps without executing embedded scripts or persisting leaked PDF files on disk or in SQLite.
   * **Retention Policy:** Suspected leaked PDF bytes are never persisted by default; only metadata-only canonical JSON attribution reports (`uploaded_file_sha256`, `uploaded_file_size_bytes`, verification outcomes, and `report_hash`) are stored in `investigation_reports`.
2. **Watermark Extraction & Classification:**
   * Reuses `watermark_engine.extract_watermark_bytes` (`v2` 560-bit and legacy `v1` 448-bit).
   * Explicitly distinguishes `EXTRACTED`, `NOT_FOUND`, `CORRUPTED` / `AUTH_FAILED`, and `UNSUPPORTED_VERSION`. Never fabricates a watermark ID or treats unkeyed v2 watermarks as cryptographic identity signatures.
3. **Provenance Event Matching:**
   * Matches exact lowercase 32-hex `watermark_id` across `provenance_events`: `0` matches yields `WATERMARK_FOUND_NO_EVENT`, `> 1` matches yields `AMBIGUOUS_MATCH`.
   * Re-parses canonical JSON into `SignedProvenanceRecord`, recomputes `event_hash_hex()`, and confirms `watermark_id` and `watermark_version` agree with extracted watermark metadata.
4. **Independent Recipient Signature & Distribution Verification:**
   * Never trusts `verified_by_server` alone; fetches `Recipient`, `Document`, and `DocumentDistribution` records, validates ML-DSA-65 public-key fingerprint, verifies `original_sha256` and `encryption/kem/kdf` algorithms, and calls `verify_signed_provenance_record` with domain `VERITAS-DECRYPTION-PROVENANCE-v1`.
   * Historical events from a subsequently revoked recipient remain verifiable if their registered key and distribution authorization validate cleanly.
5. **Independent Ledger Inclusion, Quorum Certificate & Chain Verification:**
   * Never trusts `ledger_status="anchored"` blindly. Events in `pending_ledger`, `proposed`, `ledger_error`, or `rejected` without a committed height cleanly return `EVENT_NOT_ANCHORED`.
   * Connects via `LedgerCoordinator` to configured localhost validators (`127.0.0.1:8101..8104`), runs full genesis-to-tip audits, confirms `>= 3` reachable validators agree on the committed block at `anchored_block_height`, recalculates `LedgerBlock` canonical `merkle_root` and `block_hash`, verifies `event_id` and `event_hash` inclusion, verifies `QuorumCertificate` (`>= 3` distinct genesis validators with valid ML-DSA-65 signatures), and distinguishes temporary node outages (`LEDGER_UNAVAILABLE`) from detected tampering or fork conflicts (`LEDGER_VERIFICATION_FAILED`).
6. **Canonical Report Hashing:**
   * Computes deterministic SHA-256 `report_hash` over canonical report JSON (normalizing telemetry ratios safely prior to `hash_canonical_payload`).
   * Clearly separates `provenance_record_summary` (recipient-signed), `ledger_certificate_summary` (validator-signed), and the investigator-generated report (`report_hash`), without claiming validators signed the investigation report itself.

---

## 3. API Usage & Endpoints (`127.0.0.1:8000`)

* **`POST /api/investigations/attribute`** (`multipart/form-data` with field `file`)
* **`GET /api/investigations/{report_id}`** — Retrieve persisted metadata-only report (`report_hash` checked on read).
* **`GET /api/investigations/{report_id}/evidence`** — Retrieve structured `observed_evidence`, `cryptographically_verified_evidence`, `provenance_record_summary`, `ledger_certificate_summary`, and `limitations`.

### Example Successful Attribution Response (`ATTRIBUTION_VERIFIED`)

```json
{
  "report_id": "2c8c9e4c-7b65-4e92-a38d-1f90f32d12aa",
  "report_version": "veritas-attribution-report-v1",
  "created_at": "2026-12-01T18:10:00Z",
  "timestamp_source": "investigator_backend_utc_clock_untrusted",
  "uploaded_file_sha256": "...",
  "uploaded_file_size_bytes": 184320,
  "extraction_status": "EXTRACTED",
  "watermark_id": "a1b2c3d4e5f60718293a4b5c6d7e8f90",
  "watermark_version": 2,
  "extraction_confidence": 0.96,
  "bit_agreement_ratio": 0.98,
  "event_id": "9f10b738-...",
  "document_id": "31a8d104-...",
  "recipient_id": "7b2e8e2a-...",
  "recipient_key_fingerprint": "...",
  "session_id": "4e8f0201-...",
  "provenance_signature_status": "VERIFIED",
  "ledger_inclusion_status": "VERIFIED",
  "block_height": 1,
  "block_hash": "...",
  "merkle_root": "...",
  "quorum_signature_count": 4,
  "validator_ids": ["validator-1", "validator-2", "validator-3", "validator-4"],
  "chain_verification_status": "VERIFIED",
  "overall_attribution_status": "ATTRIBUTION_VERIFIED",
  "evidence_chain": [
    "Leaked PDF (SHA-256 ...)",
    "Extracted Watermark ID (a1b2c3d4e5f60718293a4b5c6d7e8f90, v2)",
    "Signed Provenance Event (9f10b738-...)",
    "Recipient ML-DSA-65 Verified (...)",
    "Ledger Block (height 1, ...)",
    "3-of-4 Quorum Certificate (validator-1, validator-2, validator-3, validator-4)",
    "Verified Attribution Result (ATTRIBUTION_VERIFIED)"
  ],
  "report_hash": "..."
}
```

### Example Negative / Failure Outcomes
* `WATERMARK_NOT_FOUND` — Clean or unwatermarked PDF (`recipient_id: null`).
* `WATERMARK_FOUND_NO_EVENT` — Session ID extracted cleanly, but no matching provenance event recorded.
* `EVENT_NOT_ANCHORED` — Recipient ML-DSA-65 signature verified, event still `pending_ledger` / unanchored.
* `PROVENANCE_SIGNATURE_INVALID` — Tampered event payload, wrong key/fingerprint, or invalid distribution link.
* `LEDGER_VERIFICATION_FAILED` — Altered validator block, missing height, broken chain link, or `< 3` valid signatures.
* `LEDGER_UNAVAILABLE` — Fewer than 3 validators reachable cleanly (distinguished from tampering).
* `AMBIGUOUS_MATCH` — Multiple provenance records share the same extracted `watermark_id`.

---

## 4. Local Execution Instructions

```bash
# 1. Start the 4 independent validators & backend
./scripts/init_validators.sh   # first time only
./scripts/start_validators.sh
./scripts/start_backend.sh

# 2. Submit a suspected leaked PDF for forensic attribution
curl -sS -F "file=@/path/to/suspected_leak.pdf;type=application/pdf" \
  http://127.0.0.1:8000/api/investigations/attribute | jq
```

---

## 5. Forensic & Security Limitations

* Watermark extraction identifies a session candidate; **unkeyed watermarks carry no cryptographic signature**.
* A valid recipient `ML-DSA-65` signature proves possession of the private key while the recipient's vault was unlocked; it does **not** prove who physically handled/leaked the document or whether disclosure was intentional.
* Compromised recipient endpoints with access to an unlocked key vault can create signed events or leak unprotected decrypted outputs.
* Lossy compression, cropping, rotation, or aggressive transformation can degrade watermark signal extraction.
* Report, event, and block timestamps rely on local backend/node UTC system clocks (not an external trusted timestamping authority).
* Replicated ledger proofs inherit the 3-of-4 threshold, trusted genesis setup, and trusted Registry Authority boundaries documented in [docs/replicated_ledger.md](replicated_ledger.md).
