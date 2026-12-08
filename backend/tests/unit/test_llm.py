"""Unit tests for Module 5 (Step 1): Provider-Agnostic LLM Gateway Router.

Offline unit tests verifying:
1. Stub mode echo behavior (sync and async, with or without model set)
2. Missing LLM_MODEL raises a clear LLMGatewayError when stub_mode=False
3. Per-call model/api_key/api_base overrides work for any provider
4. System + user message payload construction
5. Dict and object response parsing + token accounting
6. Defensive handling of None content and upstream error wrapping
"""

import asyncio
from types import SimpleNamespace
import unittest

from app.llm import LLMGatewayError, LLMResponse, LLMRouter


class TestLLMRouter(unittest.TestCase):
    """Tests provider-agnostic LiteLLM gateway routing, stub mode, and error handling."""

    def test_stub_mode_sync_and_async(self):
        """Stub mode returns deterministic echo response without requiring model or API key"""
        router = LLMRouter(model="", stub_mode=True)
        sync_res = router.generate_sync("Hello safe prompt")
        async_res = asyncio.run(router.generate("Hello async prompt", model="custom/test-model"))

        self.assertIsInstance(sync_res, LLMResponse)
        self.assertTrue(sync_res.is_stub)
        self.assertEqual(sync_res.text, "[STUB:stub] Hello safe prompt")

        self.assertTrue(async_res.is_stub)
        self.assertEqual(async_res.text, "[STUB:custom/test-model] Hello async prompt")

    def test_unconfigured_model_raises_clear_error(self):
        """Calling live completion with no model configured raises LLMGatewayError instead of guessing"""
        router = LLMRouter(model="", stub_mode=False)
        with self.assertRaises(LLMGatewayError):
            router.generate_sync("Hello")
        with self.assertRaises(LLMGatewayError):
            asyncio.run(router.generate("Hello"))

    def test_build_messages_with_and_without_system_prompt(self):
        """build_messages prepends system directive when configured and omits it when empty"""
        router = LLMRouter(system_prompt="Be secure.")
        with_sys = router.build_messages("Hi")
        self.assertEqual(
            with_sys,
            [
                {"role": "system", "content": "Be secure."},
                {"role": "user", "content": "Hi"},
            ],
        )

        no_sys = router.build_messages("Hi", system_prompt="")
        self.assertEqual(no_sys, [{"role": "user", "content": "Hi"}])

    def test_sync_completion_supports_any_provider_and_runtime_override(self):
        """Sync completion forwards custom model, api_key, api_base, and parses usage"""
        captured_kwargs = {}

        def fake_completion(**kwargs):
            captured_kwargs.update(kwargs)
            return {
                "choices": [
                    {
                        "message": {"content": "TLS uses asymmetric handshake then symmetric keys."},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {
                    "prompt_tokens": 18,
                    "completion_tokens": 12,
                    "total_tokens": 30,
                },
            }

        router = LLMRouter(
            model="openai/gpt-4o-mini",
            system_prompt="Enterprise guard.",
            stub_mode=False,
            completion_fn=fake_completion,
        )
        res = router.generate_sync(
            "Explain TLS",
            model="openrouter/anthropic/claude-3.5-sonnet",
            api_key="user-provided-key",
            api_base="https://custom.endpoint/v1",
        )

        self.assertFalse(res.is_stub)
        self.assertEqual(captured_kwargs["model"], "openrouter/anthropic/claude-3.5-sonnet")
        self.assertEqual(captured_kwargs["api_key"], "user-provided-key")
        self.assertEqual(captured_kwargs["api_base"], "https://custom.endpoint/v1")
        self.assertEqual(res.model, "openrouter/anthropic/claude-3.5-sonnet")
        self.assertEqual(res.text, "TLS uses asymmetric handshake then symmetric keys.")
        self.assertEqual(res.prompt_tokens, 18)
        self.assertEqual(res.completion_tokens, 12)
        self.assertEqual(res.total_tokens, 30)
        self.assertEqual(res.finish_reason, "stop")

    def test_async_completion_parses_object_response_and_handles_none_content(self):
        """Async completion handles object-style ModelResponse and None content without crashing"""

        async def fake_acompletion(**_kwargs):
            return SimpleNamespace(
                choices=[
                    SimpleNamespace(
                        message=SimpleNamespace(content=None),
                        finish_reason="content_filter",
                    )
                ],
                usage=SimpleNamespace(prompt_tokens=10, completion_tokens=0, total_tokens=10),
            )

        router = LLMRouter(
            model="gemini/gemini-2.5-flash",
            stub_mode=False,
            acompletion_fn=fake_acompletion,
        )
        res = asyncio.run(router.generate("Test null content"))
        self.assertEqual(res.text, "")
        self.assertEqual(res.finish_reason, "content_filter")
        self.assertEqual(res.total_tokens, 10)

    def test_upstream_failure_raises_llm_gateway_error(self):
        """Provider timeouts or exceptions are wrapped into LLMGatewayError"""

        def failing_completion(**_kwargs):
            raise TimeoutError("Upstream timed out")

        router = LLMRouter(model="any/model", stub_mode=False, completion_fn=failing_completion)
        with self.assertRaises(LLMGatewayError):
            router.generate_sync("Hello")


if __name__ == "__main__":
    unittest.main()
