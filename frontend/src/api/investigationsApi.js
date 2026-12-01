import { ENV } from "../config/env.js";
import { apiClient, normalizeApiError } from "./client.js";

export const DEFAULT_MAX_UPLOAD_BYTES = 25 * 1024 * 1024; // 25 MiB backend default

export const ATTRIBUTION_STATUS_META = Object.freeze({
  ATTRIBUTION_VERIFIED: {
    tone: "verified",
    label: "Attribution Verified",
    summaryLabel: "Cryptographically verified end-to-end across watermark, ML-DSA-65 provenance, and 3-of-4 ledger quorum.",
  },
  WATERMARK_FOUND_NO_EVENT: {
    tone: "warning",
    label: "Watermark Found · No Provenance Event",
    summaryLabel: "A valid watermark session ID was extracted, but no matching signed provenance record exists in the backend.",
  },
  EVENT_NOT_ANCHORED: {
    tone: "warning",
    label: "Event Not Anchored in Ledger",
    summaryLabel: "Recipient signature verified, but the provenance event has not yet been anchored into a committed ledger block.",
  },
  LEDGER_UNAVAILABLE: {
    tone: "warning",
    label: "Ledger Quorum Unavailable",
    summaryLabel: "Fewer than 3 of 4 independent validators were reachable to verify ledger inclusion and chain continuity.",
  },
  WATERMARK_NOT_FOUND: {
    tone: "warning",
    label: "Watermark Not Found",
    summaryLabel: "No VERITAS invisible session watermark signal was detected in this PDF.",
  },
  PROVENANCE_SIGNATURE_INVALID: {
    tone: "error",
    label: "Provenance Signature Invalid",
    summaryLabel: "Matched provenance record failed recipient ML-DSA-65 signature, payload, or distribution binding verification.",
  },
  LEDGER_VERIFICATION_FAILED: {
    tone: "error",
    label: "Ledger Verification Failed",
    summaryLabel: "Independent ledger block hash, 3-of-4 validator certificate, or chain verification detected tampering or mismatch.",
  },
  WATERMARK_CORRUPTED: {
    tone: "error",
    label: "Watermark Corrupted",
    summaryLabel: "Candidate watermark payload was damaged or failed checksum / authentication verification.",
  },
  UNSUPPORTED_WATERMARK_VERSION: {
    tone: "error",
    label: "Unsupported Watermark Version",
    summaryLabel: "Extracted watermark header specifies an unsupported payload format version.",
  },
  AMBIGUOUS_MATCH: {
    tone: "error",
    label: "Ambiguous Provenance Match",
    summaryLabel: "Multiple conflicting provenance records matched the extracted watermark identifier.",
  },
});

export const INVESTIGATION_PIPELINE_STAGES = Object.freeze([
  "PDF validation & header inspection",
  "DCT session watermark extraction",
  "Provenance event matching",
  "Recipient ML-DSA-65 signature verification",
  "Ledger block inclusion & 3-of-4 quorum audit",
  "Canonical SHA-256 report generation",
]);

export function formatBytes(bytes) {
  if (typeof bytes !== "number" || Number.isNaN(bytes) || bytes < 0) {
    return "0 B";
  }
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
}

export function formatUtcDisplay(ts) {
  if (!ts) return "—";
  return ts;
}

export function validateSelectedPdfFile(file, maxUploadBytes = DEFAULT_MAX_UPLOAD_BYTES) {
  if (!file) {
    return { valid: false, error: "Please select a suspected leaked PDF file first." };
  }
  const name = (file.name || "").trim();
  if (!name.toLowerCase().endsWith(".pdf")) {
    return {
      valid: false,
      error: "Only PDF documents (.pdf) are accepted for forensic attribution.",
    };
  }
  const allowedMimes = new Set([
    "",
    "application/pdf",
    "application/x-pdf",
    "application/octet-stream",
  ]);
  const mime = (file.type || "").toLowerCase().trim();
  if (mime && !allowedMimes.has(mime)) {
    return {
      valid: false,
      error: `Unsupported file type (${file.type}). Select a valid PDF document.`,
    };
  }
  if (typeof file.size !== "number" || file.size <= 0) {
    return {
      valid: false,
      error: "Selected PDF file is empty (0 bytes).",
    };
  }
  if (file.size > maxUploadBytes) {
    return {
      valid: false,
      error: `Selected file (${formatBytes(file.size)}) exceeds the backend limit of ${formatBytes(maxUploadBytes)}.`,
    };
  }
  return { valid: true, error: null };
}

export async function listInvestigations(
  { page = 1, pageSize = 20, status = "" } = {},
  client = apiClient
) {
  try {
    const params = { page, page_size: pageSize };
    if (status) params.status = status;
    const response = await client.get("/api/investigations", { params });
    return response.data;
  } catch (error) {
    throw normalizeApiError(error);
  }
}

export async function getLedgerStatus(client = apiClient) {
  try {
    const response = await client.get("/api/ledger/status");
    return response.data;
  } catch (error) {
    throw normalizeApiError(error);
  }
}

export async function verifyLedgerCluster(client = apiClient) {
  try {
    const response = await client.get("/api/ledger/verify");
    return response.data;
  } catch (error) {
    throw normalizeApiError(error);
  }
}

export async function attributeSuspectedPdf(file, client = apiClient) {
  const formData = new FormData();
  formData.append("file", file);
  try {
    const response = await client.post("/api/investigations/attribute", formData, {
      headers: {
        "Content-Type": "multipart/form-data",
      },
      timeout: 60000,
    });
    return response.data;
  } catch (error) {
    throw normalizeApiError(error);
  }
}

export async function getInvestigationReport(reportId, client = apiClient) {
  try {
    const response = await client.get(`/api/investigations/${encodeURIComponent(reportId)}`);
    return response.data;
  } catch (error) {
    throw normalizeApiError(error);
  }
}

export async function getInvestigationEvidence(reportId, client = apiClient) {
  try {
    const response = await client.get(
      `/api/investigations/${encodeURIComponent(reportId)}/evidence`
    );
    return response.data;
  } catch (error) {
    throw normalizeApiError(error);
  }
}

export function getInvestigationPdfExportUrl(reportId) {
  return `${ENV.API_BASE_URL}/api/investigations/${encodeURIComponent(reportId)}/export/pdf`;
}

export function downloadInvestigationJson(report) {
  if (!report) return;
  const serialized = `${JSON.stringify(report, null, 2)}\n`;
  const blob = new Blob([serialized], { type: "application/json;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = `veritas_attribution_${report.report_id || "report"}.json`;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  URL.revokeObjectURL(url);
}
