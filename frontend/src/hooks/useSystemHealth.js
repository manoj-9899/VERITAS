import { useCallback, useEffect, useState } from "react";
import { getSystemHealth, getSystemInfo } from "../api/systemApi.js";
import { ENV } from "../config/env.js";

/**
 * Polls backend health and metadata, exposing actual API connectivity state:
 * "checking" | "connected" | "disconnected".
 */
export function useSystemHealth() {
  const [connectionState, setConnectionState] = useState("checking");
  const [healthData, setHealthData] = useState(null);
  const [infoData, setInfoData] = useState(null);
  const [error, setError] = useState(null);
  const [lastCheckedAt, setLastCheckedAt] = useState(null);

  const checkHealth = useCallback(async ({ silent = false } = {}) => {
    if (!silent) {
      setConnectionState("checking");
    }

    try {
      const [health, info] = await Promise.all([
        getSystemHealth(),
        getSystemInfo(),
      ]);
      setHealthData(health);
      setInfoData(info);
      setError(null);
      setConnectionState(health?.status === "online" ? "connected" : "disconnected");
      setLastCheckedAt(new Date().toISOString());
    } catch (err) {
      setError(err);
      setHealthData(null);
      setConnectionState("disconnected");
      setLastCheckedAt(new Date().toISOString());
    }
  }, []);

  useEffect(() => {
    checkHealth();
    const timer = window.setInterval(() => {
      checkHealth({ silent: true });
    }, ENV.HEALTH_POLL_INTERVAL_MS);

    return () => window.clearInterval(timer);
  }, [checkHealth]);

  return {
    connectionState,
    healthData,
    infoData,
    error,
    lastCheckedAt,
    refresh: () => checkHealth({ silent: false }),
  };
}
