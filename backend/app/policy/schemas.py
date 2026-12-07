"""Data contracts for Module 4: Security Policy Engine."""

from dataclasses import dataclass, field
from enum import Enum
from typing import List


class Decision(str, Enum):
    """Final enforcement action chosen by the Security Policy Engine."""

    ALLOW = "allow"
    SANITIZE_AND_ALLOW = "sanitize_and_allow"
    BLOCK = "block"
    BANNED = "banned"


@dataclass
class PolicyResult:
    """Structured policy decision and telemetry payload for Module 4.

    Consumed by Module 5 (LLM Gateway), Module 4 Logger (ThreatLogWriter),
    and Module 6 (FastAPI /api/chat response).
    """

    user_id: str
    decision: Decision
    effective_prompt: str
    combined_score: float
    qdrant_score: float
    ml_score: float
    strikes_in_window: int = 0
    is_user_banned: bool = False
    ban_remaining_seconds: float = 0.0
    reasons: List[str] = field(default_factory=list)
    pii_entities: List[str] = field(default_factory=list)
    evasion_flags: List[str] = field(default_factory=list)
    latency_ms: float = 0.0

    @property
    def should_call_llm(self) -> bool:
        """Returns True only when the request is permitted to reach the LLM."""
        return self.decision in (Decision.ALLOW, Decision.SANITIZE_AND_ALLOW)
