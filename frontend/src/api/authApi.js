import { apiClient, clearAuthToken, normalizeApiError, setAuthToken } from "./client.js";

export async function loginWithCredentials({ username, password }, client = apiClient) {
  try {
    const response = await client.post("/api/auth/login", {
      username: String(username || "").trim(),
      password: String(password || ""),
    });
    if (response.data?.access_token) {
      setAuthToken(response.data.access_token);
    }
    return response.data;
  } catch (error) {
    throw normalizeApiError(error);
  }
}

export async function logoutSession(client = apiClient) {
  try {
    const response = await client.post("/api/auth/logout");
    return response.data;
  } catch (error) {
    throw normalizeApiError(error);
  } finally {
    clearAuthToken();
  }
}

export async function fetchCurrentSession(client = apiClient) {
  try {
    const response = await client.get("/api/auth/me");
    return response.data;
  } catch (error) {
    throw normalizeApiError(error);
  }
}
