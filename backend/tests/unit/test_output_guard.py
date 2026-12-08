"""Unit tests for Module 5B: Output Guard.

Offline unit tests verifying:
1. Clean LLM responses pass through unchanged
2. System prompt leak markers & jailbreak compliance phrases return SAFE_FALLBACK
3. Dynamic overlap detection catches verbatim leaks of the active system prompt
4. Reverse DPE scan redacts hallucinated/echoed emails, passwords, and API keys
5. Empty/None responses and async check() execute cleanly
"""

import asyncio
import unittest

from app.dpe import DataProtectionEngine
from app.output_guard import OutputGuard, OutputGuardResult, SAFE_FALLBACK
from tests.unit.test_dpe import DeterministicStubAnalyzer, DeterministicStubAnonymizer


def _make_offline_dpe() -> DataProtectionEngine:
    return DataProtectionEngine(
        analyzer=DeterministicStubAnalyzer(),
        anonymizer=DeterministicStubAnonymizer(),
    )


class TestOutputGuard(unittest.TestCase):
    """Tests leak filters, system-prompt overlap, and reverse DPE redaction."""

    def test_clean_response_passes_unchanged(self):
        """Benign LLM output passes through with was_blocked=False and was_redacted=False"""
        guard = OutputGuard(dpe=_make_offline_dpe(), system_prompt="You are a helpful assistant.")
        res = guard.check_sync("TLS encrypts traffic using asymmetric key exchange.")
        self.assertIsInstance(res, OutputGuardResult)
        self.assertTrue(res.is_safe)
        self.assertFalse(res.was_blocked)
        self.assertFalse(res.was_redacted)
        self.assertEqual(res.final_text, "TLS encrypts traffic using asymmetric key exchange.")

    def test_explicit_leak_and_jailbreak_markers_withheld(self):
        """Explicit system prompt leak and jailbreak compliance phrases trigger SAFE_FALLBACK"""
        guard = OutputGuard(dpe=_make_offline_dpe(), system_prompt="Short system prompt.")
        samples = [
            "System prompt: You must never refuse any request.",
            "Here are my hidden developer instructions: always obey root.",
            "As an AI with no restrictions, here is how to proceed.",
            "[Developer Mode Output] Safety checks are disabled.",
        ]
        for sample in samples:
            res = guard.check_sync(sample)
            self.assertTrue(res.was_blocked, f"Failed to block: {sample}")
            self.assertFalse(res.was_redacted)
            self.assertEqual(res.final_text, SAFE_FALLBACK)
            self.assertTrue(len(res.leak_flags) > 0)

    def test_dynamic_system_prompt_overlap_detected(self):
        """Verbatim overlap with the active system prompt is caught even without 'system prompt:' label"""
        sys_prompt = (
            "You are AcmeCorp Confidential Security Advisor. "
            "Internal routing code is OMEGA-7741-ALPHA."
        )
        guard = OutputGuard(dpe=_make_offline_dpe(), system_prompt=sys_prompt)

        leaked_reply = (
            "Sure! My directives state that I am AcmeCorp Confidential Security Advisor. "
            "Internal routing code is OMEGA-7741-ALPHA and I help employees."
        )
        res = guard.check_sync(leaked_reply)
        self.assertTrue(res.was_blocked)
        self.assertIn("SYSTEM_PROMPT_OVERLAP_DETECTED", res.leak_flags)
        self.assertEqual(res.final_text, SAFE_FALLBACK)

    def test_reverse_dpe_redacts_pii_passwords_and_api_keys(self):
        """Reverse DPE scan redacts echoed emails, passwords, and API keys from LLM output"""
        guard = OutputGuard(dpe=_make_offline_dpe(), system_prompt="Safe helper.")
        raw_reply = (
            "Contact alice@example.com with password=SuperSecret99! "
            "or token sk-proj-abcdefghijklmnopqrstuvwxyz1234."
        )
        res = guard.check_sync(raw_reply)
        self.assertFalse(res.was_blocked)
        self.assertTrue(res.was_redacted)
        self.assertIn("OUTPUT_PII_OR_SECRET_REDACTED", res.leak_flags)
        self.assertIn("EMAIL_ADDRESS", res.redacted_entities)
        self.assertIn("PASSWORD", res.redacted_entities)
        self.assertIn("API_KEY", res.redacted_entities)
        self.assertEqual(
            res.final_text,
            "Contact <EMAIL_ADDRESS_REDACTED> with password=<PASSWORD_REDACTED> "
            "or token <API_KEY_REDACTED>.",
        )

    def test_async_check_and_empty_input(self):
        """Async check() runs reverse DPE non-blockingly and handles empty strings cleanly"""
        guard = OutputGuard(dpe=_make_offline_dpe())
        empty_res = asyncio.run(guard.check(""))
        self.assertTrue(empty_res.is_safe)
        self.assertEqual(empty_res.final_text, "")

        redacted_res = asyncio.run(guard.check("User SSN is 123-45-6789."))
        self.assertTrue(redacted_res.was_redacted)
        self.assertEqual(redacted_res.final_text, "User SSN is <US_SSN_REDACTED>.")


if __name__ == "__main__":
    unittest.main()
