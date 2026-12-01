/**
 * Central frontend environment configuration.
 * Reads Vite build-time / runtime variables with safe offline defaults.
 */

const rawBaseUrl = import.meta.env.VITE_API_BASE_URL || "http://127.0.0.1:8000";

export const ENV = Object.freeze({
  API_BASE_URL: rawBaseUrl.replace(/\/+$/, ""),
  APP_NAME: "VERITAS",
  APP_FULL_NAME: "Verified Encrypted Records, Immutable Tracking & Attribution System",
  HEALTH_POLL_INTERVAL_MS: 15000,
});
