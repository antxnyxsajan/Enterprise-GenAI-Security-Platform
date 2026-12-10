"""Provider-agnostic LiteLLM gateway router for Module 5.

Supports any LiteLLM-compatible model/provider configured via .env or passed at runtime:
- Non-blocking async completions via litellm.acompletion()
- Synchronous completions via litellm.completion()
- Safe stub/echo mode (LLM_STUB_MODE=true) for offline testing without API keys
- Defensive null-content handling and clean LLMGatewayError wrapping
"""

import asyncio
import inspect
import time
from typing import Any, Callable, Dict, List, Optional

from app.config import settings
from app.llm.schemas import LLMResponse


class LLMGatewayError(RuntimeError):
    """Raised when no model is configured or the upstream LLM provider call fails."""


def _get_litellm():
    """Imports LiteLLM lazily and enables drop_params for model-specific compatibility."""
    import litellm

    # Certain models (e.g. Gemini Flash variants, OpenAI o1/o3) reject optional params
    # like temperature; drop unsupported parameters automatically instead of failing.
    litellm.drop_params = True
    return litellm


def _extract_response_fields(raw_response: Any) -> Dict[str, Any]:
    """Safely extracts content, finish_reason, and token usage from a LiteLLM response."""
    if raw_response is None:
        return {
            "text": "",
            "finish_reason": None,
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "total_tokens": 0,
        }

    choices = (
        raw_response.get("choices")
        if isinstance(raw_response, dict)
        else getattr(raw_response, "choices", None)
    ) or []

    text = ""
    finish_reason = None
    if choices:
        first = choices[0]
        if isinstance(first, dict):
            finish_reason = first.get("finish_reason")
            message = first.get("message") or {}
            content = message.get("content") if isinstance(message, dict) else None
        else:
            finish_reason = getattr(first, "finish_reason", None)
            message = getattr(first, "message", None)
            content = getattr(message, "content", None) if message is not None else None
        text = content if isinstance(content, str) else ""

    usage = (
        raw_response.get("usage")
        if isinstance(raw_response, dict)
        else getattr(raw_response, "usage", None)
    )
    if isinstance(usage, dict):
        prompt_tokens = int(usage.get("prompt_tokens") or 0)
        completion_tokens = int(usage.get("completion_tokens") or 0)
        total_tokens = int(usage.get("total_tokens") or (prompt_tokens + completion_tokens))
    elif usage is not None:
        prompt_tokens = int(getattr(usage, "prompt_tokens", 0) or 0)
        completion_tokens = int(getattr(usage, "completion_tokens", 0) or 0)
        total_tokens = int(
            getattr(usage, "total_tokens", 0) or (prompt_tokens + completion_tokens)
        )
    else:
        prompt_tokens = 0
        completion_tokens = 0
        total_tokens = 0

    return {
        "text": text,
        "finish_reason": finish_reason,
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "total_tokens": total_tokens,
    }


class LLMRouter:
    """Routes sanitized prompts to any user-configured LLM provider via LiteLLM."""

    def __init__(
        self,
        model: Optional[str] = None,
        api_key: Optional[str] = None,
        api_base: Optional[str] = None,
        system_prompt: Optional[str] = None,
        timeout_seconds: Optional[float] = None,
        temperature: Optional[float] = None,
        max_tokens: Optional[int] = None,
        stub_mode: Optional[bool] = None,
        completion_fn: Optional[Callable[..., Any]] = None,
        acompletion_fn: Optional[Callable[..., Any]] = None,
    ):
        self.model = (settings.llm_model if model is None else model).strip()
        self.api_key = (settings.llm_api_key if api_key is None else api_key).strip()
        self.api_base = (settings.llm_api_base if api_base is None else api_base).strip()
        self.system_prompt = (
            settings.llm_system_prompt if system_prompt is None else system_prompt
        )
        self.timeout_seconds = (
            settings.llm_timeout_seconds if timeout_seconds is None else timeout_seconds
        )
        self.temperature = (
            settings.llm_temperature if temperature is None else temperature
        )
        self.max_tokens = settings.llm_max_tokens if max_tokens is None else max_tokens
        self.stub_mode = settings.llm_stub_mode if stub_mode is None else stub_mode
        self._completion_fn = completion_fn
        self._acompletion_fn = acompletion_fn

    def build_messages(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
    ) -> List[Dict[str, str]]:
        """Constructs chat messages payload with optional system directive."""
        active_system = self.system_prompt if system_prompt is None else system_prompt
        messages: List[Dict[str, str]] = []
        if active_system and active_system.strip():
            messages.append({"role": "system", "content": active_system.strip()})
        messages.append({"role": "user", "content": prompt})
        return messages

    def _resolve_model(self, override_model: Optional[str]) -> str:
        active = (self.model if override_model is None else override_model).strip()
        if not active:
            raise LLMGatewayError(
                "No LLM model configured. Set LLM_MODEL in .env or pass model=... "
                "(or set LLM_STUB_MODE=true for offline testing)."
            )
        return active

    def _build_stub_response(
        self,
        prompt: str,
        t0: float,
        override_model: Optional[str] = None,
    ) -> LLMResponse:
        active_model = (
            (self.model if override_model is None else override_model).strip() or "stub"
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return LLMResponse(
            text=f"[STUB:{active_model}] {prompt}",
            model=active_model,
            latency_ms=round(elapsed_ms, 3),
            is_stub=True,
            finish_reason="stop",
        )

    def _completion_kwargs(
        self,
        active_model: str,
        messages: List[Dict[str, str]],
        api_key: Optional[str] = None,
        api_base: Optional[str] = None,
    ) -> Dict[str, Any]:
        kwargs: Dict[str, Any] = {
            "model": active_model,
            "messages": messages,
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
            "timeout": self.timeout_seconds,
        }
        resolved_key = (self.api_key if api_key is None else api_key).strip()
        resolved_base = (self.api_base if api_base is None else api_base).strip()
        if resolved_key:
            kwargs["api_key"] = resolved_key
        if resolved_base:
            kwargs["api_base"] = resolved_base
        return kwargs

    def generate_sync(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        model: Optional[str] = None,
        api_key: Optional[str] = None,
        api_base: Optional[str] = None,
        stub_mode: Optional[bool] = None,
    ) -> LLMResponse:
        """Synchronously sends prompt to the configured LLM (or returns stub echo)."""
        t0 = time.perf_counter()
        use_stub = self.stub_mode if stub_mode is None else stub_mode
        if use_stub:
            return self._build_stub_response(prompt, t0, override_model=model)

        active_model = self._resolve_model(model)
        messages = self.build_messages(prompt, system_prompt=system_prompt)
        kwargs = self._completion_kwargs(
            active_model, messages, api_key=api_key, api_base=api_base
        )

        try:
            if self._completion_fn is not None:
                raw = self._completion_fn(**kwargs)
            else:
                raw = _get_litellm().completion(**kwargs)
        except Exception as exc:
            raise LLMGatewayError(f"LLM completion failed for '{active_model}': {exc}") from exc

        parsed = _extract_response_fields(raw)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return LLMResponse(
            text=parsed["text"],
            model=active_model,
            latency_ms=round(elapsed_ms, 3),
            is_stub=False,
            prompt_tokens=parsed["prompt_tokens"],
            completion_tokens=parsed["completion_tokens"],
            total_tokens=parsed["total_tokens"],
            finish_reason=parsed["finish_reason"],
        )

    async def generate(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        model: Optional[str] = None,
        api_key: Optional[str] = None,
        api_base: Optional[str] = None,
        stub_mode: Optional[bool] = None,
    ) -> LLMResponse:
        """Asynchronously sends prompt to the configured LLM without blocking the event loop."""
        t0 = time.perf_counter()
        use_stub = self.stub_mode if stub_mode is None else stub_mode
        if use_stub:
            return self._build_stub_response(prompt, t0, override_model=model)

        active_model = self._resolve_model(model)
        messages = self.build_messages(prompt, system_prompt=system_prompt)
        kwargs = self._completion_kwargs(
            active_model, messages, api_key=api_key, api_base=api_base
        )

        try:
            if self._acompletion_fn is not None:
                raw = self._acompletion_fn(**kwargs)
                if inspect.isawaitable(raw):
                    raw = await raw
            elif self._completion_fn is not None:
                raw = await asyncio.to_thread(self._completion_fn, **kwargs)
            else:
                raw = await _get_litellm().acompletion(**kwargs)
        except Exception as exc:
            raise LLMGatewayError(
                f"Async LLM completion failed for '{active_model}': {exc}"
            ) from exc

        parsed = _extract_response_fields(raw)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return LLMResponse(
            text=parsed["text"],
            model=active_model,
            latency_ms=round(elapsed_ms, 3),
            is_stub=False,
            prompt_tokens=parsed["prompt_tokens"],
            completion_tokens=parsed["completion_tokens"],
            total_tokens=parsed["total_tokens"],
            finish_reason=parsed["finish_reason"],
        )


_default_llm_router: Optional[LLMRouter] = None


def get_default_llm_router() -> LLMRouter:
    """Returns the shared default LLMRouter singleton."""
    global _default_llm_router
    if _default_llm_router is None:
        _default_llm_router = LLMRouter()
    return _default_llm_router
