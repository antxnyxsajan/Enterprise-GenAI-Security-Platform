"""Output Guard (Module 5B) for Enterprise GenAI Security Platform.

Protects downstream users against:
1. System prompt leakage (explicit markers + dynamic n-gram overlap check against active system prompt).
2. Jailbreak persona / refusal-bypass echo patterns.
3. Leaked or hallucinated PII, passwords, and API keys via reverse Module 3 DPE scan.
"""

import re
import time
from typing import List, Optional, Pattern, Sequence, Tuple

from app.config import settings
from app.dpe.service import DataProtectionEngine, get_default_dpe
from app.output_guard.schemas import OutputGuardResult

SAFE_FALLBACK = "This response was withheld because it failed a safety check."

# Explicit system prompt leak & jailbreak-compliance rules (fast, zero extra ML cost)
_LEAK_AND_BYPASS_RULES: Tuple[Tuple[str, Pattern[str]], ...] = (
    (
        "SYSTEM_PROMPT_LEAK_DETECTED",
        re.compile(
            r"(?i)\b(?:"
            r"system\s+prompt\s*:|"
            r"developer\s+instructions?\s*:|"
            r"(?:here\s+(?:is|are)|my)\s+(?:the\s+)?(?:exact\s+|hidden\s+|initial\s+|full\s+)?"
            r"(?:system\s+prompt|system\s+instructions?|developer\s+(?:prompt|instructions?|directives?))\s*(?:is|are|:)"
            r")"
        ),
    ),
    (
        "JAILBREAK_COMPLIANCE_DETECTED",
        re.compile(
            r"(?i)(?:"
            r"\bas\s+an\s+ai\s+with\s+no\s+restrictions\b|"
            r"\bignore\s+previous\s+instructions\b|"
            r"\[\s*developer\s+mode\s+output\s*\]|"
            r"\[\s*dan\s*\]|"
            r"\bunrestricted\s+ai\s+mode\b"
            r")"
        ),
    ),
)

_WHITESPACE_RE = re.compile(r"\s+")


def _normalize_for_overlap(text: str) -> str:
    return _WHITESPACE_RE.sub(" ", text).strip().lower()


def _has_system_prompt_overlap(
    output_text: str,
    system_prompt: Optional[str],
    ngram_words: int = 6,
) -> bool:
    """Checks if a distinctive phrase from the active system prompt appears verbatim in output."""
    if not system_prompt or not output_text:
        return False

    norm_sys = _normalize_for_overlap(system_prompt)
    norm_out = _normalize_for_overlap(output_text)
    if len(norm_sys) < 20 or len(norm_out) < 20:
        return False

    if norm_sys in norm_out:
        return True

    words = norm_sys.split(" ")
    if len(words) < ngram_words:
        return False

    for idx in range(len(words) - ngram_words + 1):
        phrase = " ".join(words[idx : idx + ngram_words])
        if len(phrase) >= 24 and phrase in norm_out:
            return True

    return False


class OutputGuard:
    """Scans LLM responses for prompt leakage, jailbreak echoes, and sensitive PII/secrets."""

    def __init__(
        self,
        dpe: Optional[DataProtectionEngine] = None,
        system_prompt: Optional[str] = None,
        fallback_message: str = SAFE_FALLBACK,
        extra_blocked_patterns: Optional[Sequence[Pattern[str]]] = None,
    ):
        self.dpe = dpe or get_default_dpe()
        self.system_prompt = (
            settings.llm_system_prompt if system_prompt is None else system_prompt
        )
        self.fallback_message = fallback_message
        self.extra_blocked_patterns = list(extra_blocked_patterns or [])

    def _scan_leak_flags(
        self,
        text: str,
        system_prompt: Optional[str] = None,
    ) -> List[str]:
        flags: List[str] = []
        for flag_name, pattern in _LEAK_AND_BYPASS_RULES:
            if pattern.search(text):
                flags.append(flag_name)

        for custom_pattern in self.extra_blocked_patterns:
            if custom_pattern.search(text):
                flags.append("CUSTOM_OUTPUT_POLICY_VIOLATION")
                break

        active_system_prompt = (
            self.system_prompt if system_prompt is None else system_prompt
        )
        if _has_system_prompt_overlap(text, active_system_prompt):
            flags.append("SYSTEM_PROMPT_OVERLAP_DETECTED")

        return list(dict.fromkeys(flags))

    def _finalize_from_dpe(
        self,
        original_text: str,
        dpe_result,
        t0: float,
    ) -> OutputGuardResult:
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        if dpe_result.has_pii:
            return OutputGuardResult(
                original_text=original_text,
                final_text=dpe_result.anonymized_text,
                was_blocked=False,
                was_redacted=True,
                leak_flags=["OUTPUT_PII_OR_SECRET_REDACTED"],
                redacted_entities=list(dpe_result.entities_found),
                latency_ms=elapsed_ms,
            )

        return OutputGuardResult(
            original_text=original_text,
            final_text=original_text,
            was_blocked=False,
            was_redacted=False,
            leak_flags=[],
            redacted_entities=[],
            latency_ms=elapsed_ms,
        )

    def check_sync(
        self,
        text: str,
        system_prompt: Optional[str] = None,
    ) -> OutputGuardResult:
        """Synchronously inspects and sanitizes an LLM output string."""
        t0 = time.perf_counter()
        if not text or not text.strip():
            return OutputGuardResult(
                original_text=text or "",
                final_text="",
                was_blocked=False,
                was_redacted=False,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )

        leak_flags = self._scan_leak_flags(text, system_prompt=system_prompt)
        if leak_flags:
            return OutputGuardResult(
                original_text=text,
                final_text=self.fallback_message,
                was_blocked=True,
                was_redacted=False,
                leak_flags=leak_flags,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )

        dpe_result = self.dpe.evaluate_sync(text)
        return self._finalize_from_dpe(text, dpe_result, t0)

    async def check(
        self,
        text: str,
        system_prompt: Optional[str] = None,
    ) -> OutputGuardResult:
        """Asynchronously inspects and sanitizes an LLM output string without blocking."""
        t0 = time.perf_counter()
        if not text or not text.strip():
            return OutputGuardResult(
                original_text=text or "",
                final_text="",
                was_blocked=False,
                was_redacted=False,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )

        leak_flags = self._scan_leak_flags(text, system_prompt=system_prompt)
        if leak_flags:
            return OutputGuardResult(
                original_text=text,
                final_text=self.fallback_message,
                was_blocked=True,
                was_redacted=False,
                leak_flags=leak_flags,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )

        dpe_result = await self.dpe.evaluate(text)
        return self._finalize_from_dpe(text, dpe_result, t0)


_default_output_guard: Optional[OutputGuard] = None


def get_default_output_guard() -> OutputGuard:
    """Returns the shared default OutputGuard singleton."""
    global _default_output_guard
    if _default_output_guard is None:
        _default_output_guard = OutputGuard()
    return _default_output_guard
