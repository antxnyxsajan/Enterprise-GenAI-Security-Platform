"""Pydantic request and response schemas for Module 6 FastAPI endpoints."""

from typing import List, Optional

from pydantic import BaseModel, Field, field_validator


class ChatRequest(BaseModel):
    """Payload for POST /api/chat."""

    prompt: str = Field(..., min_length=1, description="Raw user prompt text.")
    user_id: str = Field(
        default="default-user",
        min_length=1,
        max_length=128,
        description="Session or user identifier for strike & ban tracking.",
    )
    model: Optional[str] = Field(
        default=None,
        description="Optional LiteLLM model override (defaults to backend .env LLM_MODEL).",
    )
    api_key: Optional[str] = Field(
        default=None,
        description="Optional per-request API key override.",
    )
    api_base: Optional[str] = Field(
        default=None,
        description="Optional custom endpoint base URL override.",
    )
    stub_mode: Optional[bool] = Field(
        default=None,
        description="Optional override to run offline stub echo mode.",
    )

    @field_validator("prompt")
    @classmethod
    def prompt_must_not_be_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Prompt must not be empty or whitespace-only.")
        return value

    @field_validator("user_id")
    @classmethod
    def normalize_user_id(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("user_id must not be blank.")
        return stripped


class ChatResponse(BaseModel):
    """Response returned by POST /api/chat with security telemetry."""

    user_id: str
    response: str
    decision: str
    latency_ms: float
    qdrant_score: float
    ml_score: float
    combined_score: float
    strikes_in_window: int
    is_banned: bool
    ban_remaining_seconds: float
    pii_entities: List[str] = Field(default_factory=list)
    evasion_flags: List[str] = Field(default_factory=list)
    matched_category: Optional[str] = None
    model_used: Optional[str] = None
    is_stub: bool = False
    reasons: List[str] = Field(default_factory=list)


class UnbanRequest(BaseModel):
    """Payload for POST /api/session/unban."""

    user_id: str = Field(default="default-user", min_length=1, max_length=128)


class UnbanResponse(BaseModel):
    """Confirmation payload for POST /api/session/unban."""

    user_id: str
    unbanned: bool


class ThreatLogEntry(BaseModel):
    """Serialized ThreatLog row returned by GET /api/logs."""

    id: int
    timestamp: Optional[str] = None
    user_id: str
    original_prompt: str
    sanitized_prompt: str
    qdrant_score: float
    ml_score: float
    combined_score: float
    pii_entities: List[str] = Field(default_factory=list)
    evasion_flags: List[str] = Field(default_factory=list)
    action_taken: str
    latency_ms: Optional[float] = None


class StatsResponse(BaseModel):
    """Aggregate telemetry statistics returned by GET /api/stats."""

    total: int
    allowed: int
    sanitized: int
    blocked: int
    banned: int
    output_blocked: int
    output_redacted: int
    block_rate: float


class HealthResponse(BaseModel):
    """Runtime readiness & model configuration returned by GET /api/health."""

    status: str
    device: str
    qdrant_signatures: int
    spacy_model: Optional[str] = None
    llm_model: Optional[str] = None
    llm_stub_mode: bool
    qdrant_threshold: float
    ml_threshold: float
    max_strikes: int
