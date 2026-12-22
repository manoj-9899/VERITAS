import axios from "axios";
import { ENV } from "../config/env.js";

const AUTH_TOKEN_STORAGE_KEY = "veritas_access_token";
let inMemoryAuthToken = null;
let unauthorizedHandler = null;

export function getAuthToken() {
  if (inMemoryAuthToken) {
    return inMemoryAuthToken;
  }
  if (typeof window !== "undefined" && window.sessionStorage) {
    try {
      const stored = window.sessionStorage.getItem(AUTH_TOKEN_STORAGE_KEY);
      if (stored) {
        inMemoryAuthToken = stored;
        return stored;
      }
    } catch {
      // Ignore storage failures in restricted contexts.
    }
  }
  return null;
}

export function setAuthToken(token) {
  inMemoryAuthToken = token || null;
  if (typeof window !== "undefined" && window.sessionStorage) {
    try {
      if (token) {
        window.sessionStorage.setItem(AUTH_TOKEN_STORAGE_KEY, token);
      } else {
        window.sessionStorage.removeItem(AUTH_TOKEN_STORAGE_KEY);
      }
    } catch {
      // Ignore storage failures in restricted contexts.
    }
  }
}

export function clearAuthToken() {
  setAuthToken(null);
}

export function setUnauthorizedHandler(handler) {
  unauthorizedHandler = typeof handler === "function" ? handler : null;
}

/**
 * Central Axios client configured for local VERITAS FastAPI communication
 * with signed Bearer token support and HttpOnly session cookies.
 */
export const apiClient = axios.create({
  baseURL: ENV.API_BASE_URL,
  timeout: 5000,
  withCredentials: true,
  headers: {
    Accept: "application/json",
    "Content-Type": "application/json",
  },
});

apiClient.interceptors.request.use((config) => {
  const token = getAuthToken();
  if (token) {
    config.headers = config.headers || {};
    if (!config.headers.Authorization) {
      config.headers.Authorization = `Bearer ${token}`;
    }
  }
  return config;
});

apiClient.interceptors.response.use(
  (response) => response,
  (error) => {
    const reqUrl = String(error?.config?.url || "");
    const status = error?.response?.status;
    if (
      status === 401 &&
      !reqUrl.includes("/api/auth/login") &&
      !reqUrl.includes("/api/auth/logout")
    ) {
      clearAuthToken();
      if (unauthorizedHandler) {
        unauthorizedHandler();
      }
    }
    return Promise.reject(error);
  }
);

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
      isAuthError: false,
      isForbiddenError: false,
      isValidationError: false,
      isConflictError: false,
      isServerError: false,
    };
  }

  if (error.response) {
    const httpStatus = error.response.status;
    const serverError = error.response.data?.error;
    const detailSummary = formatValidationDetails(serverError?.details);

    if (httpStatus === 401) {
      return {
        message:
          serverError?.message ||
          "Authentication required. Sign in to continue.",
        code: serverError?.code || "UNAUTHORIZED",
        status: httpStatus,
        details: serverError?.details ?? null,
        isNetworkError: false,
        isCorsError: false,
        isAuthError: true,
        isForbiddenError: false,
        isValidationError: false,
        isConflictError: false,
        isServerError: false,
      };
    }

    if (httpStatus === 403) {
      return {
        message:
          serverError?.message ||
          "Your current role does not have permission for this action.",
        code: serverError?.code || "FORBIDDEN",
        status: httpStatus,
        details: serverError?.details ?? null,
        isNetworkError: false,
        isCorsError: false,
        isAuthError: false,
        isForbiddenError: true,
        isValidationError: false,
        isConflictError: false,
        isServerError: false,
      };
    }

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
        isAuthError: false,
        isForbiddenError: false,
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
        isAuthError: false,
        isForbiddenError: false,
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
        isAuthError: false,
        isForbiddenError: false,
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
      isAuthError: false,
      isForbiddenError: false,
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
      isAuthError: false,
      isForbiddenError: false,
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
    isAuthError: false,
    isForbiddenError: false,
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
