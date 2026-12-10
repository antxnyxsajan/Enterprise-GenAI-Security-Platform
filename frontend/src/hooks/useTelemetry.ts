import { useCallback, useEffect, useState } from "react";

import { fetchHealth, fetchLogs, fetchStats } from "../api/client";
import type {
  HealthResponse,
  StatsResponse,
  ThreatLogEntry,
} from "../types/security";

export interface TelemetryState {
  stats: StatsResponse | null;
  logs: ThreatLogEntry[];
  health: HealthResponse | null;
  loading: boolean;
  error: string | null;
  lastUpdated: Date | null;
  refresh: () => Promise<void>;
}

const POLL_INTERVAL_MS = 5_000;

export function useTelemetry(limit = 100): TelemetryState {
  const [stats, setStats] = useState<StatsResponse | null>(null);
  const [logs, setLogs] = useState<ThreatLogEntry[]>([]);
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null);

  const refresh = useCallback(async () => {
    try {
      const [statsRes, logsRes, healthRes] = await Promise.all([
        fetchStats(),
        fetchLogs(limit),
        fetchHealth(),
      ]);
      setStats(statsRes);
      setLogs(logsRes);
      setHealth(healthRes);
      setError(null);
      setLastUpdated(new Date());
    } catch (err) {
      const message =
        err instanceof Error ? err.message : "Failed to connect to security backend.";
      setError(message);
    } finally {
      setLoading(false);
    }
  }, [limit]);

  useEffect(() => {
    void refresh();
    const timer = window.setInterval(() => {
      void refresh();
    }, POLL_INTERVAL_MS);
    return () => window.clearInterval(timer);
  }, [refresh]);

  return {
    stats,
    logs,
    health,
    loading,
    error,
    lastUpdated,
    refresh,
  };
}
