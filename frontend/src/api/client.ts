import axios from "axios";

import type {
  ActionDecision,
  ChatRequest,
  ChatResponse,
  HealthResponse,
  StatsResponse,
  ThreatLogEntry,
  UnbanResponse,
} from "../types/security";

const baseURL = import.meta.env.VITE_API_BASE_URL || "";

export const apiClient = axios.create({
  baseURL,
  timeout: 45_000,
  headers: {
    "Content-Type": "application/json",
  },
});

export async function fetchHealth(): Promise<HealthResponse> {
  const { data } = await apiClient.get<HealthResponse>("/api/health");
  return data;
}

export async function fetchStats(): Promise<StatsResponse> {
  const { data } = await apiClient.get<StatsResponse>("/api/stats");
  return data;
}

export async function fetchLogs(
  limit = 100,
  action?: ActionDecision
): Promise<ThreatLogEntry[]> {
  const params: Record<string, string | number> = { limit };
  if (action) {
    params.action = action;
  }
  const { data } = await apiClient.get<ThreatLogEntry[]>("/api/logs", { params });
  return data;
}

export async function sendChat(payload: ChatRequest): Promise<ChatResponse> {
  const { data } = await apiClient.post<ChatResponse>("/api/chat", payload);
  return data;
}

export async function unbanSession(userId: string): Promise<UnbanResponse> {
  const { data } = await apiClient.post<UnbanResponse>("/api/session/unban", {
    user_id: userId,
  });
  return data;
}
