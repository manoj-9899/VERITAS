import axios from "axios";
import { ENV } from "../config/env.js";

/**
 * Central Axios client configured for local VERITAS FastAPI communication.
 */
export const apiClient = axios.create({
  baseURL: ENV.API_BASE_URL,
  timeout: 5000,
  headers: {
    Accept: "application/json",
    "Content-Type": "application/json",
  },
});

function formatValidationDetails(details) {
  if (!Array.isArray(details) || details.length === 0) {
    return null;
  }
  const formatted = details
    .slice(0, 3)
    .map((item) => {
      if (!item || typeof item !== "object") return null;
      const locParts = Array.isArray(item.loc)
        ? item.loc.map(String).filter((segment) => segment !== "body")
        : [];
      const field = locParts.join(".");
      const msg = String(item.msg || "Invalid value.")
        .replace(/^Value error,\s*/i, "")
        .trim();
      return field ? `${field}: ${msg}` : msg;
    })
    .filter(Boolean);

  if (formatted.length === 0) {
    return null;
  }
  const suffix = details.length > 3 ? ` (+${details.length - 3} more)` : "";
  return `${formatted.join("; ")}${suffix}`;
}

function isCrossOriginRequest() {
  if (typeof window === "undefined" || !window.location?.origin) {
    return false;
  }
  try {
    const targetOrigin = new URL(ENV.API_BASE_URL, window.location.origin).origin;
    return targetOrigin !== window.location.origin;
  } catch {
    return false;
  }
}

/**
 * Convert Axios errors into predictable, user-friendly diagnostics.
 */
export function normalizeApiError(error) {
  if (!error) {
    return {
      message: "Unknown communication error.",
      code: "UNKNOWN_ERROR",
      status: null,
      isNetworkError: false,
      isCorsError: false,
      isValidationError: false,
      isConflictError: false,
      isServerError: false,
    };
  }

  if (error.response) {
    const httpStatus = error.response.status;
    const serverError = error.response.data?.error;
    const detailSummary = formatValidationDetails(serverError?.details);

    if (httpStatus === 400 || httpStatus === 422) {
      const baseMsg =
        serverError?.message || `Validation failed (HTTP ${httpStatus}).`;
      const message =
        detailSummary && !baseMsg.includes(detailSummary)
          ? `${baseMsg} (${detailSummary})`
          : baseMsg;
      return {
        message,
        code: serverError?.code || `HTTP_${httpStatus}`,
        status: httpStatus,
        details: serverError?.details ?? null,
        isNetworkError: false,
        isCorsError: false,
        isValidationError: true,
        isConflictError: false,
        isServerError: false,
      };
    }

    if (httpStatus === 409) {
      return {
        message:
          serverError?.message ||
          "A duplicate or conflicting record already exists (HTTP 409).",
        code: serverError?.code || "CONFLICT",
        status: httpStatus,
        details: serverError?.details ?? null,
        isNetworkError: false,
        isCorsError: false,
        isValidationError: false,
        isConflictError: true,
        isServerError: false,
      };
    }

    if (httpStatus >= 500) {
      return {
        message:
          serverError?.message ||
          `VERITAS backend returned an internal server error (HTTP ${httpStatus}).`,
        code: serverError?.code || "INTERNAL_SERVER_ERROR",
        status: httpStatus,
        details: serverError?.details ?? null,
        isNetworkError: false,
        isCorsError: false,
        isValidationError: false,
        isConflictError: false,
        isServerError: true,
      };
    }

    return {
      message:
        serverError?.message ||
        `Backend responded with HTTP ${httpStatus}.`,
      code: serverError?.code || `HTTP_${httpStatus}`,
      status: httpStatus,
      details: serverError?.details ?? null,
      isNetworkError: false,
      isCorsError: false,
      isValidationError: false,
      isConflictError: false,
      isServerError: false,
    };
  }

  if (error.code === "ECONNABORTED") {
    return {
      message: `Request timed out reaching ${ENV.API_BASE_URL}.`,
      code: "TIMEOUT",
      status: null,
      isNetworkError: true,
      isCorsError: false,
      isValidationError: false,
      isConflictError: false,
      isServerError: false,
    };
  }

  const rawMsg = String(error.message || "").toLowerCase();
  const explicitCorsHint = rawMsg.includes("cors");
  const crossOrigin = isCrossOriginRequest();

  return {
    message: explicitCorsHint
      ? `Cross-origin request to ${ENV.API_BASE_URL} was blocked by browser CORS policy.`
      : crossOrigin
        ? `No readable response received from ${ENV.API_BASE_URL}. Verify the backend is running and browser CORS headers are allowed for ${window.location.origin}.`
        : `Unable to reach VERITAS backend at ${ENV.API_BASE_URL}. Ensure FastAPI is running locally.`,
    code: explicitCorsHint
      ? "CORS_BLOCKED"
      : crossOrigin
        ? "NETWORK_OR_CORS_ERROR"
        : "BACKEND_UNREACHABLE",
    status: null,
    isNetworkError: true,
    isCorsError: explicitCorsHint,
    isValidationError: false,
    isConflictError: false,
    isServerError: false,
  };
}

/**
 * Disambiguate a missing-response XHR failure by probing /api/system/health.
 */
export async function resolveSubmitErrorMessage(err, client = apiClient) {
  if (!err?.isNetworkError || err?.status) {
    return err?.message || "Failed to register recipient public keys.";
  }
  try {
    await client.get("/api/system/health");
    return `Backend health check succeeded, but the request to ${ENV.API_BASE_URL} did not return a readable response. Check CORS configuration or backend logs for a crash on this endpoint.`;
  } catch {
    return `Unable to reach VERITAS backend at ${ENV.API_BASE_URL}. Ensure FastAPI is running locally.`;
  }
}
