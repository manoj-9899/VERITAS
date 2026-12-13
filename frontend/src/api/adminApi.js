import { ENV } from "../config/env.js";
import { apiClient, normalizeApiError } from "./client.js";

/**
 * Administrator Control Plane & Replicated Ledger API helpers.
 * Strictly maps to existing FastAPI endpoints — no invented routes or simulated data.
 */

// ---------------------------------------------------------------------------
// Recipients
// ---------------------------------------------------------------------------

export async function listRecipients(
  { page = 1, pageSize = 20, search = "", status = "" } = {},
  client = apiClient
) {
  try {
    const params = { page, page_size: pageSize };
    if (search && search.trim()) params.search = search.trim();
    if (status) params.status = status;
    const response = await client.get("/api/recipients", { params });
    return response.data;
  } catch (error) {
    throw normalizeApiError(error);
  }
}

export async function registerRecipient(payload, client = apiClient) {
  try {
    const response = await client.post("/api/recipients", payload);
    return response.data;
  } catch (error) {
    throw normalizeApiError(error);
  }
}

export async function getRecipientKeyInfo(recipientId, client = apiClient) {
  try {
    const response = await client.get(
      `/api/recipients/${encodeURIComponent(recipientId)}/key-info`
    );
    return response.data;
  } catch (error) {
    throw normalizeApiError(error);
  }
}

export async function revokeRecipient(recipientId, reason = "", client = apiClient) {
  try {
    const body = reason && reason.trim() ? { reason: reason.trim() } : {};
    const response = await client.post(
      `/api/recipients/${encodeURIComponent(recipientId)}/revoke`,
      body
    );
    return response.data;
  } catch (error) {
    throw normalizeApiError(error);
  }
}

// ---------------------------------------------------------------------------
// Documents & Distribution Packages
// ---------------------------------------------------------------------------

export async function listDocuments(
  { page = 1, pageSize = 20, search = "", status = "" } = {},
  client = apiClient
) {
  try {
    const params = { page, page_size: pageSize };
    if (search && search.trim()) params.search = search.trim();
    if (status) params.status = status;
    const response = await client.get("/api/documents", { params });
    return response.data;
  } catch (error) {
    throw normalizeApiError(error);
  }
}

export async function uploadAndDistributeDocument(
  { file, title, description = "", recipientIds = [] },
  client = apiClient
) {
  const formData = new FormData();
  formData.append("file", file);
  formData.append("title", title.trim());
  if (description && description.trim()) {
    formData.append("description", description.trim());
  }
  for (const recipientId of recipientIds) {
    formData.append("recipient_ids", recipientId);
  }
  try {
    const response = await client.post("/api/documents", formData, {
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

export async function getDocumentDetails(documentId, client = apiClient) {
  try {
    const response = await client.get(
      `/api/documents/${encodeURIComponent(documentId)}`
    );
    return response.data;
  } catch (error) {
    throw normalizeApiError(error);
  }
}

export async function getDocumentDistributions(documentId, client = apiClient) {
  try {
    const response = await client.get(
      `/api/documents/${encodeURIComponent(documentId)}/distributions`
    );
    return response.data;
  } catch (error) {
    throw normalizeApiError(error);
  }
}

export function getDistributionPackageUrl(documentId, recipientId) {
  return `${ENV.API_BASE_URL}/api/documents/${encodeURIComponent(
    documentId
  )}/distributions/${encodeURIComponent(recipientId)}/package`;
}

// ---------------------------------------------------------------------------
// Provenance & Replicated 4-Validator Ledger
// ---------------------------------------------------------------------------

export async function listProvenanceEvents(
  { page = 1, pageSize = 10, ledgerStatus = "" } = {},
  client = apiClient
) {
  try {
    const params = { page, page_size: pageSize };
    if (ledgerStatus) params.ledger_status = ledgerStatus;
    const response = await client.get("/api/provenance", { params });
    return response.data;
  } catch (error) {
    throw normalizeApiError(error);
  }
}

export async function submitProvenanceEvent(signedProvenancePayload, client = apiClient) {
  try {
    const response = await client.post("/api/provenance", signedProvenancePayload);
    return response.data;
  } catch (error) {
    throw normalizeApiError(error);
  }
}

export async function getLedgerValidators(client = apiClient) {
  try {
    const response = await client.get("/api/ledger/validators");
    return response.data;
  } catch (error) {
    throw normalizeApiError(error);
  }
}

export async function listLedgerBlocks(client = apiClient) {
  try {
    const response = await client.get("/api/ledger/blocks");
    return response.data;
  } catch (error) {
    throw normalizeApiError(error);
  }
}

export async function getLedgerBlockDetail(height, client = apiClient) {
  try {
    const response = await client.get(`/api/ledger/blocks/${encodeURIComponent(height)}`);
    return response.data;
  } catch (error) {
    throw normalizeApiError(error);
  }
}

export async function anchorPendingLedgerEvents(eventIds = null, client = apiClient) {
  try {
    const body = Array.isArray(eventIds) && eventIds.length > 0 ? { event_ids: eventIds } : null;
    const response = await client.post("/api/ledger/anchor", body, { timeout: 30000 });
    return response.data;
  } catch (error) {
    throw normalizeApiError(error);
  }
}
