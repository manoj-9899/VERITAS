# VERITAS Investigator Forensic Console

This document covers **Milestone 7, Prompt 2** of VERITAS: the Investigator Forensic Console built inside `frontend/` (`React 19 + Vite + Tailwind CSS v4 + React Router + Axios`) backed by the Milestone 7 Prompt 1 forensic attribution engine.

---

## 1. Navigation & Workspace Structure

The sidebar (`frontend/src/components/layout/Sidebar.jsx`) preserves all existing **Platform Console** routes (`Overview`, `Documents`, `Recipients`, `Distribution`, `Audit Ledger`, `Settings`) and adds the **Investigator Console** section:

* **Investigator Overview** (`/investigations`) — Summarizes the attribution workflow, shows live backend report totals (`Total`, `Verified`, `Unverified / Negative`) from `GET /api/investigations`, shows live `4`-validator availability and committed chain height from `GET /api/ledger/status`, and lists recent investigation reports with direct **New Investigation** action.
* **New Investigation** (`/investigations/new`) — Suspected-leak PDF intake, local validation, explicit atomic execution, and immediate inspection of the full `ForensicAttributionReport`.
* **Investigation History** (`/investigations/history`) — Metadata-only searchable/filterable ledger of past attribution reports from SQLite (`GET /api/investigations`) without using browser `localStorage` as authoritative state.
* **Attribution Report Detail** (`/investigations/reports/:reportId`) — Dedicated inspector combining `GET /api/investigations/{report_id}` and `GET /api/investigations/{report_id}/evidence` with live backend `report_hash_valid` verification and JSON/PDF downloads.

---

## 2. Upload & Investigation Workflow (`/investigations/new`)

1. Drag and drop a suspected leaked `.pdf` file or click the keyboard-accessible dropzone (`Enter` / `Space` supported).
2. Client validation (`validateSelectedPdfFile`) enforces `.pdf` extension, allowed PDF MIME types, non-zero byte length, and the dynamic `max_upload_bytes` reported by the backend (`DEFAULT_MAX_UPLOAD_BYTES = 25 MiB` fallback).
3. Files are **never** uploaded automatically on selection; the investigator reviews filename/size and non-retention policy and explicitly clicks **Start Investigation**.
4. During execution, any stale previous report is cleared, duplicate clicks are blocked, and the UI displays an honest synchronous-execution panel rather than fabricated progress percentages.
5. Once complete, the selected file reference is cleared and the full structured `AttributionReportView` is displayed.

---

## 3. API Integration (`frontend/src/api/investigationsApi.js`)

All endpoints flow through the central `apiClient` and `normalizeApiError` in `frontend/src/api/client.js` configured via `VITE_API_BASE_URL`:

* `POST /api/investigations/attribute` (`multipart/form-data`, field `file`)
* `GET /api/investigations` (paginated metadata-only history, `verified_count`, `unverified_count`, `max_upload_bytes`)
* `GET /api/investigations/{report_id}` (full metadata-only report + canonical `report_hash` check)
* `GET /api/investigations/{report_id}/evidence` (structured evidence checks + `report_hash_valid`)
* `GET /api/investigations/{report_id}/export/pdf` (human-readable PDF export rendered in-memory from verified report metadata)
* `GET /api/ledger/status` (live 4-validator availability and committed tip height)

---

## 4. Attribution Result Interpretation & Evidence Chain

The UI displays the exact backend `overall_attribution_status` with strict color semantics:

* **Verified (Green):** `ATTRIBUTION_VERIFIED` — displays verified `recipient_id`, `document_id`, `watermark_id`, ledger block height/hash, and quorum count (`3/4` or `4/4`).
* **Warning / Incomplete (Amber):** `EVENT_NOT_ANCHORED`, `LEDGER_UNAVAILABLE`, `WATERMARK_NOT_FOUND`, `WATERMARK_FOUND_NO_EVENT` — explicitly indicates missing event, unanchored state, or temporarily unreachable validator quorum without mislabeling outages as corruption.
* **Invalid / Failed (Red):** `PROVENANCE_SIGNATURE_INVALID`, `LEDGER_VERIFICATION_FAILED`, `WATERMARK_CORRUPTED`, `UNSUPPORTED_WATERMARK_VERSION`, `AMBIGUOUS_MATCH`.

Each of the **7 Evidence Chain stages** (`Leaked PDF Intake` → `Session Watermark Extraction` → `Signed Provenance Event Lookup` → `Recipient ML-DSA-65 Signature Verification` → `Ledger Block Inclusion` → `3-of-4 Validator Quorum & Chain Audit` → `Final Attribution Decision`) reads directly from `evidence_checks`, explicitly tagging `Observed`, `Cryptographically Verified`, or `Unresolved / Boundary`.

---

## 5. Report Export, Integrity & Security Limitations

* **Download JSON:** Exports the exact canonical `ForensicAttributionReport` returned by the backend.
* **Download PDF:** Streams `GET /api/investigations/{report_id}/export/pdf`, preserving all cryptographic IDs, verification checks, canonical `report_hash`, and limitations.
* **Integrity vs. Signature Boundary:** Both views explicitly label `report_hash` as a SHA-256 post-generation integrity check, **not** an independent validator signature.
* **Interpretation Boundary Banner:** Every attribution report prominently displays:
  > *"VERITAS verifies cryptographic evidence linking an extracted session watermark to a recipient-signed provenance event and a validator-approved ledger record. This does not independently establish physical custody, human identity, or malicious intent."*

---

## 6. Local Execution & Testing

```bash
# Start 4 validators, backend, and React dev server
./scripts/init_validators.sh   # first time only
./scripts/start_validators.sh
./scripts/start_backend.sh
./scripts/start_frontend.sh

# Run frontend unit & Vite SSR component tests, production build, and full backend pytest suite
npm --prefix frontend test
npm --prefix frontend run build
.venv/bin/pytest -v
```
