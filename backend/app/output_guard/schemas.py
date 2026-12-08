"""Data contracts for Module 5B: Output Guard."""

from dataclasses import dataclass, field
from typing import List


@dataclass
class OutputGuardResult:
    """Structured safety inspection result for LLM-generated output."""

    original_text: str
    final_text: str
    was_blocked: bool
    was_redacted: bool
    leak_flags: List[str] = field(default_factory=list)
    redacted_entities: List[str] = field(default_factory=list)
    latency_ms: float = 0.0

    @property
    def is_safe(self) -> bool:
        """Returns True if the response passed without blocking or redaction."""
        return not self.was_blocked and not self.was_redacted
