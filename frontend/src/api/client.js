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
    };
  }

  if (error.response) {
    const serverError = error.response.data?.error;
    return {
      message:
        serverError?.message ||
        `Backend responded with HTTP ${error.response.status}.`,
      code: serverError?.code || `HTTP_${error.response.status}`,
      status: error.response.status,
      isNetworkError: false,
    };
  }

  if (error.code === "ECONNABORTED") {
    return {
      message: `Request timed out reaching ${ENV.API_BASE_URL}.`,
      code: "TIMEOUT",
      status: null,
      isNetworkError: true,
    };
  }

  return {
    message: `Unable to reach VERITAS backend at ${ENV.API_BASE_URL}. Ensure FastAPI is running locally.`,
    code: "BACKEND_UNREACHABLE",
    status: null,
    isNetworkError: true,
  };
}
