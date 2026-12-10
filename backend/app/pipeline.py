"""Full end-to-end security pipeline orchestrating Modules 1 through 5.

Pipeline flow:
1. Module 1 (Sanitizer) + Ban Short-Circuit
2. Modules 2 (Hybrid Firewall) & 3 (Data Protection Engine) in parallel
3. Module 4 (Security Policy Engine)
4. Module 5A (Provider-Agnostic LLM Gateway via LiteLLM)
5. Module 5B (Output Guard: Leak/Bypass Filters + Reverse DPE Scan)
"""

import asyncio
from dataclasses import dataclass
import time
from typing import Optional

from app.dpe.schemas import DPEResult
from app.firewall.schemas import FirewallResult
from app.llm.router import LLMRouter, get_default_llm_router
from app.llm.schemas import LLMResponse
from app.output_guard.guard import OutputGuard, get_default_output_guard
from app.output_guard.schemas import OutputGuardResult
from app.policy.pipeline import SecurityPipeline
from app.policy.schemas import Decision, PolicyResult
from app.sanitizer.schemas import SanitizationResult


@dataclass
class ChatExecutionResult:
    """Complete end-to-end trace across Modules 1–5 for a single chat request."""

    user_id: str
    response_text: str
    final_action: str
    sanitization: SanitizationResult
    firewall: FirewallResult
    dpe: DPEResult
    policy: PolicyResult
    llm: Optional[LLMResponse] = None
    output_guard: Optional[OutputGuardResult] = None
    total_latency_ms: float = 0.0


def _build_policy_denial_message(policy: PolicyResult) -> str:
    if policy.decision == Decision.BANNED:
        remaining = max(1, int(round(policy.ban_remaining_seconds)))
        return (
            f"Access temporarily suspended due to repeated security policy violations "
            f"({remaining}s remaining)."
        )
    return "Request blocked by enterprise security policy."


class FullSecurityPipeline:
    """Orchestrates Modules 1–5 for chat execution and telemetry logging."""

    def __init__(
        self,
        input_pipeline: Optional[SecurityPipeline] = None,
        llm_router: Optional[LLMRouter] = None,
        output_guard: Optional[OutputGuard] = None,
    ):
        self.input_pipeline = input_pipeline or SecurityPipeline()
        self.llm_router = llm_router or get_default_llm_router()
        self.output_guard = output_guard or get_default_output_guard()

    async def execute(
        self,
        user_id: str,
        raw_prompt: str,
        model: Optional[str] = None,
        api_key: Optional[str] = None,
        api_base: Optional[str] = None,
        system_prompt: Optional[str] = None,
        stub_mode: Optional[bool] = None,
    ) -> ChatExecutionResult:
        """Runs Modules 1–5 asynchronously, supporting per-request model/key overrides."""
        t0 = time.perf_counter()

        input_eval = await self.input_pipeline.evaluate(user_id=user_id, raw_prompt=raw_prompt)
        policy = input_eval.policy

        if not policy.should_call_llm:
            return ChatExecutionResult(
                user_id=user_id,
                response_text=_build_policy_denial_message(policy),
                final_action=policy.decision.value,
                sanitization=input_eval.sanitization,
                firewall=input_eval.firewall,
                dpe=input_eval.dpe,
                policy=policy,
                llm=None,
                output_guard=None,
                total_latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )

        llm_res = await self.llm_router.generate(
            prompt=policy.effective_prompt,
            system_prompt=system_prompt,
            model=model,
            api_key=api_key,
            api_base=api_base,
            stub_mode=stub_mode,
        )

        active_system_prompt = (
            self.llm_router.system_prompt if system_prompt is None else system_prompt
        )
        guard_res = await self.output_guard.check(
            llm_res.text,
            system_prompt=active_system_prompt,
        )

        if guard_res.was_blocked:
            final_action = "output_blocked"
        elif guard_res.was_redacted:
            final_action = "output_redacted"
        else:
            final_action = policy.decision.value

        return ChatExecutionResult(
            user_id=user_id,
            response_text=guard_res.final_text,
            final_action=final_action,
            sanitization=input_eval.sanitization,
            firewall=input_eval.firewall,
            dpe=input_eval.dpe,
            policy=policy,
            llm=llm_res,
            output_guard=guard_res,
            total_latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
        )

    def execute_sync(
        self,
        user_id: str,
        raw_prompt: str,
        model: Optional[str] = None,
        api_key: Optional[str] = None,
        api_base: Optional[str] = None,
        system_prompt: Optional[str] = None,
        stub_mode: Optional[bool] = None,
    ) -> ChatExecutionResult:
        """Synchronous convenience wrapper around execute()."""
        return asyncio.run(
            self.execute(
                user_id=user_id,
                raw_prompt=raw_prompt,
                model=model,
                api_key=api_key,
                api_base=api_base,
                system_prompt=system_prompt,
                stub_mode=stub_mode,
            )
        )
