"""Data contracts for Module 5: LLM Gateway."""

from dataclasses import dataclass
from typing import Optional


@dataclass
class LLMResponse:
    """Structured response returned by LLMRouter."""

    text: str
    model: str
    latency_ms: float = 0.0
    is_stub: bool = False
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    finish_reason: Optional[str] = None
