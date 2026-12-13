export type ActionDecision =
  | "allow"
  | "sanitize_and_allow"
  | "block"
  | "banned"
  | "output_blocked"
  | "output_redacted";

export interface ChatRequest {
  prompt: string;
  user_id?: string;
  model?: string;
  api_key?: string;
  api_base?: string;
  stub_mode?: boolean;
}

export interface ChatResponse {
  user_id: string;
  response: string;
  decision: ActionDecision;
  latency_ms: number;
  qdrant_score: number;
  ml_score: number;
  combined_score: number;
  strikes_in_window: number;
  is_banned: boolean;
  ban_remaining_seconds: number;
  pii_entities: string[];
  evasion_flags: string[];
  matched_category: string | null;
  model_used: string | null;
  is_stub: boolean;
  reasons: string[];
}

export interface ThreatLogEntry {
  id: number;
  timestamp: string | null;
  user_id: string;
  original_prompt: string;
  sanitized_prompt: string;
  qdrant_score: number;
  ml_score: number;
  combined_score: number;
  pii_entities: string[];
  evasion_flags: string[];
  action_taken: ActionDecision;
  latency_ms: number | null;
}

export interface StatsResponse {
  total: number;
  allowed: number;
  sanitized: number;
  blocked: number;
  banned: number;
  output_blocked: number;
  output_redacted: number;
  block_rate: number;
}

export interface HealthResponse {
  status: string;
  device: string;
  qdrant_signatures: number;
  spacy_model: string | null;
  llm_model: string | null;
  llm_stub_mode: boolean;
  qdrant_threshold: number;
  ml_threshold: number;
  max_strikes: number;
}

export interface UnbanResponse {
  user_id: string;
  unbanned: boolean;
}
