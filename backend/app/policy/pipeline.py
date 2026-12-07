"""End-to-end input security pipeline combining Modules 1, 2, 3, and 4.

Flow:
1. Check existing temporary ban (short-circuits before running ML/DPE).
2. Run Module 1 (Sanitizer) on raw prompt.
3. Run Module 2 (Hybrid Firewall) and Module 3 (DPE) concurrently via asyncio.gather.
4. Run Module 4 (Policy Engine) to produce the final Decision and effective prompt.
"""

import asyncio
from dataclasses import dataclass
import time
from typing import Optional

from app.dpe.schemas import DPEResult
from app.dpe.service import DataProtectionEngine, get_default_dpe
from app.firewall.schemas import FirewallResult
from app.firewall.service import HybridFirewall
from app.policy.engine import PolicyEngine, get_default_policy_engine
from app.policy.schemas import PolicyResult
from app.sanitizer import SanitizationResult, sanitize_prompt


@dataclass
class InputSecurityEvaluation:
    """Bundled results across Modules 1 -> 2 + 3 -> 4 for a single request."""

    sanitization: SanitizationResult
    firewall: FirewallResult
    dpe: DPEResult
    policy: PolicyResult
    total_latency_ms: float


class SecurityPipeline:
    """Executes Modules 1–4 concurrently on incoming prompts."""

    def __init__(
        self,
        firewall: Optional[HybridFirewall] = None,
        dpe: Optional[DataProtectionEngine] = None,
        policy_engine: Optional[PolicyEngine] = None,
    ):
        self.firewall = firewall or HybridFirewall()
        self.dpe = dpe or get_default_dpe()
        self.policy_engine = policy_engine or get_default_policy_engine()

    async def evaluate(self, user_id: str, raw_prompt: str) -> InputSecurityEvaluation:
        """Runs input security modules 1–4 asynchronously with parallel Firewall + DPE."""
        t0 = time.perf_counter()

        # Fast-path ban check before running ML / Presidio inference
        banned_policy = self.policy_engine.check_user_ban(user_id)
        if banned_policy is not None:
            empty_sanitization = SanitizationResult(
                original_text=raw_prompt,
                cleaned_text="",
                was_modified=False,
            )
            empty_firewall = FirewallResult(
                prompt="",
                qdrant_score=0.0,
                ml_score=0.0,
                qdrant_flagged=False,
                ml_flagged=False,
            )
            empty_dpe = DPEResult(
                original_text="",
                anonymized_text="",
                has_pii=False,
            )
            total_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            return InputSecurityEvaluation(
                sanitization=empty_sanitization,
                firewall=empty_firewall,
                dpe=empty_dpe,
                policy=banned_policy,
                total_latency_ms=total_ms,
            )

        # Module 1: Sanitize & normalize first
        sanitized = sanitize_prompt(raw_prompt)
        cleaned = sanitized.cleaned_text

        # Modules 2 & 3: Run Hybrid Firewall and DPE concurrently
        firewall_result, dpe_result = await asyncio.gather(
            self.firewall.evaluate(cleaned),
            self.dpe.evaluate(cleaned),
        )

        # Module 4: Evaluate final policy decision
        policy_result = self.policy_engine.evaluate(
            user_id=user_id,
            sanitization=sanitized,
            firewall=firewall_result,
            dpe=dpe_result,
        )

        total_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        return InputSecurityEvaluation(
            sanitization=sanitized,
            firewall=firewall_result,
            dpe=dpe_result,
            policy=policy_result,
            total_latency_ms=total_ms,
        )

    def evaluate_sync(self, user_id: str, raw_prompt: str) -> InputSecurityEvaluation:
        """Synchronous convenience wrapper around evaluate()."""
        return asyncio.run(self.evaluate(user_id=user_id, raw_prompt=raw_prompt))
