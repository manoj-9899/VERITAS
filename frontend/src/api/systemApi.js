import { apiClient, normalizeApiError } from "./client.js";

/**
 * Retrieve live backend and SQLite health status.
 */
export async function getSystemHealth() {
  try {
    const response = await apiClient.get("/api/system/health");
    return response.data;
  } catch (error) {
    throw normalizeApiError(error);
  }
}

/**
 * Retrieve VERITAS application metadata and module readiness list.
 */
export async function getSystemInfo() {
  try {
    const response = await apiClient.get("/api/system/info");
    return response.data;
  } catch (error) {
    throw normalizeApiError(error);
  }
}
